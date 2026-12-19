// Package githubsource acquires bounded, read-only GitHub repository snapshots.
// It never executes source code and never persists or logs the supplied installation token.
package githubsource

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/abhijeetjain4075/aegis-evolve/internal/manifest"
	"github.com/abhijeetjain4075/aegis-evolve/internal/repopath"
)

const (
	apiVersion                 = "2026-03-10"
	maxInstallationTokenLength = 16 << 10
	defaultHTTPTimeout         = 30 * time.Second
)

type TokenSource interface {
	InstallationToken(ctx context.Context, owner, repository string) (string, error)
}

type TokenSourceFunc func(ctx context.Context, owner, repository string) (string, error)

func (f TokenSourceFunc) InstallationToken(ctx context.Context, owner, repository string) (string, error) {
	return f(ctx, owner, repository)
}

type Limits struct {
	MaxTreeEntries   int
	MaxFiles         int
	MaxBlobBytes     int64
	MaxTotalBytes    int64
	MaxResponseBytes int64
}

func DefaultLimits() Limits {
	return Limits{
		MaxTreeEntries:   4096,
		MaxFiles:         1024,
		MaxBlobBytes:     8 << 20,
		MaxTotalBytes:    64 << 20,
		MaxResponseBytes: 16 << 20,
	}
}

type Client struct {
	baseURL    *url.URL
	httpClient *http.Client
	tokens     TokenSource
	limits     Limits
}

type Snapshot struct {
	RepositoryID string
	FullName     string
	Private      bool
	Branch       string
	CommitSHA    string
	TreeSHA      string
	Files        []manifest.InputFile
	Manifest     manifest.Manifest
}

type repositoryResponse struct {
	ID            uint64 `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
	Disabled      bool   `json:"disabled"`
}

type refResponse struct {
	Ref    string `json:"ref"`
	Object struct {
		SHA  string `json:"sha"`
		Type string `json:"type"`
	} `json:"object"`
}

type commitResponse struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

type treeResponse struct {
	SHA       string      `json:"sha"`
	Truncated bool        `json:"truncated"`
	Tree      []treeEntry `json:"tree"`
}

type treeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

type blobResponse struct {
	SHA      string `json:"sha"`
	Size     int64  `json:"size"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
}

// New creates a GitHub.com REST client. Non-GitHub hosts are rejected so a
// caller cannot accidentally send an installation bearer token to an arbitrary origin.
// HTTP is permitted only for loopback test servers. GitHub Enterprise requires
// a separately reviewed, explicit trusted-origin configuration.
func New(baseURL string, httpClient *http.Client, tokens TokenSource, limits Limits) (*Client, error) {
	if tokens == nil {
		return nil, fmt.Errorf("token source is required")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("invalid GitHub API base URL")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, fmt.Errorf("GitHub API base URL must not contain a path prefix")
	}
	if parsed.Scheme == "http" {
		if !isLoopback(parsed.Hostname()) {
			return nil, fmt.Errorf("HTTP is allowed only for loopback test servers")
		}
	} else if parsed.Scheme != "https" ||
		!strings.EqualFold(parsed.Hostname(), "api.github.com") ||
		(parsed.Port() != "" && parsed.Port() != "443") {
		return nil, fmt.Errorf("untrusted GitHub API origin; only api.github.com is enabled")
	}

	defaults := DefaultLimits()
	if limits == (Limits{}) {
		limits = defaults
	} else {
		if limits.MaxTreeEntries == 0 {
			limits.MaxTreeEntries = defaults.MaxTreeEntries
		}
		if limits.MaxFiles == 0 {
			limits.MaxFiles = defaults.MaxFiles
		}
		if limits.MaxBlobBytes == 0 {
			limits.MaxBlobBytes = defaults.MaxBlobBytes
		}
		if limits.MaxTotalBytes == 0 {
			limits.MaxTotalBytes = defaults.MaxTotalBytes
		}
		if limits.MaxResponseBytes == 0 {
			limits.MaxResponseBytes = defaults.MaxResponseBytes
		}
	}
	if limits.MaxTreeEntries < 1 || limits.MaxFiles < 1 ||
		limits.MaxFiles > limits.MaxTreeEntries ||
		limits.MaxBlobBytes < 1 || limits.MaxTotalBytes < limits.MaxBlobBytes ||
		limits.MaxResponseBytes < 1024 ||
		limits.MaxTreeEntries > defaults.MaxTreeEntries ||
		limits.MaxFiles > defaults.MaxFiles ||
		limits.MaxBlobBytes > defaults.MaxBlobBytes ||
		limits.MaxTotalBytes > defaults.MaxTotalBytes ||
		limits.MaxResponseBytes > defaults.MaxResponseBytes {
		return nil, fmt.Errorf("invalid snapshot resource limits: configured values may only lower the hard defaults")
	}

	if httpClient == nil {
		httpClient = &http.Client{}
	}
	clientCopy := *httpClient
	if clientCopy.Timeout <= 0 || clientCopy.Timeout > defaultHTTPTimeout {
		clientCopy.Timeout = defaultHTTPTimeout
	}
	// Never follow redirects with an Authorization header.
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &Client{
		baseURL:    &url.URL{Scheme: parsed.Scheme, Host: parsed.Host},
		httpClient: &clientCopy,
		tokens:     tokens,
		limits:     limits,
	}, nil
}

func countRegularFiles(entries []treeEntry) int {
	count := 0
	for _, entry := range entries {
		if entry.Type == "blob" && (entry.Mode == "100644" || entry.Mode == "100755") {
			count++
		}
	}
	return count
}

// FetchDefaultBranch resolves the default branch once, then reads only immutable
// commit/tree/blob object IDs. No repository source code is evaluated or executed.
func (c *Client) FetchDefaultBranch(ctx context.Context, owner, repository string) (Snapshot, error) {
	if !validOwner(owner) || !validRepository(repository) {
		return Snapshot{}, fmt.Errorf("invalid GitHub owner or repository name")
	}
	token, err := c.tokens.InstallationToken(ctx, owner, repository)
	if err != nil {
		return Snapshot{}, fmt.Errorf("obtain repository installation token: %w", err)
	}
	if !validToken(token) {
		return Snapshot{}, fmt.Errorf("token source returned an invalid token")
	}

	var repo repositoryResponse
	if err := c.getJSON(ctx, token, []string{"repos", owner, repository}, nil, &repo); err != nil {
		return Snapshot{}, err
	}
	if repo.ID == 0 || !strings.EqualFold(repo.FullName, owner+"/"+repository) {
		return Snapshot{}, fmt.Errorf("GitHub repository identity mismatch")
	}
	if repo.Archived || repo.Disabled {
		return Snapshot{}, fmt.Errorf("archived or disabled repositories are not snapshot candidates")
	}
	if !validBranchRef(repo.DefaultBranch) {
		return Snapshot{}, fmt.Errorf("repository default branch name is invalid")
	}

	refParts := []string{"repos", owner, repository, "git", "ref", "heads"}
	refParts = append(refParts, strings.Split(repo.DefaultBranch, "/")...)
	var ref refResponse
	if err := c.getJSON(ctx, token, refParts, nil, &ref); err != nil {
		return Snapshot{}, err
	}
	expectedRef := "refs/heads/" + repo.DefaultBranch
	if ref.Ref != expectedRef || ref.Object.Type != "commit" || !validObjectSHA(ref.Object.SHA) {
		return Snapshot{}, fmt.Errorf("default branch ref response does not match the requested branch")
	}

	var commit commitResponse
	if err := c.getJSON(ctx, token, []string{"repos", owner, repository, "git", "commits", ref.Object.SHA}, nil, &commit); err != nil {
		return Snapshot{}, err
	}
	if !strings.EqualFold(commit.SHA, ref.Object.SHA) || !validObjectSHA(commit.Tree.SHA) ||
		len(commit.SHA) != len(commit.Tree.SHA) {
		return Snapshot{}, fmt.Errorf("GitHub commit response does not match the resolved ref")
	}

	query := url.Values{"recursive": []string{"1"}}
	var tree treeResponse
	if err := c.getJSON(ctx, token, []string{"repos", owner, repository, "git", "trees", commit.Tree.SHA}, query, &tree); err != nil {
		return Snapshot{}, err
	}
	if !strings.EqualFold(tree.SHA, commit.Tree.SHA) {
		return Snapshot{}, fmt.Errorf("GitHub tree response SHA mismatch")
	}
	if tree.Truncated {
		return Snapshot{}, fmt.Errorf("GitHub returned a truncated recursive tree; refusing an incomplete snapshot")
	}
	if len(tree.Tree) == 0 || len(tree.Tree) > c.limits.MaxTreeEntries {
		return Snapshot{}, fmt.Errorf("repository tree entry count is outside configured limits")
	}
	if err := verifyRecursiveTree(tree.Tree, tree.SHA); err != nil {
		return Snapshot{}, fmt.Errorf("Git tree integrity verification failed: %w", err)
	}

	regularFileCount := countRegularFiles(tree.Tree)
	var estimatedTotalBytes, largestBlobBytes int64
	for _, entry := range tree.Tree {
		if entry.Type != "blob" || (entry.Mode != "100644" && entry.Mode != "100755") {
			continue
		}
		if entry.Size > 0 {
			if entry.Size > c.limits.MaxTotalBytes-estimatedTotalBytes {
				estimatedTotalBytes = c.limits.MaxTotalBytes + 1
			} else if estimatedTotalBytes <= c.limits.MaxTotalBytes {
				estimatedTotalBytes += entry.Size
			}
		}
		if entry.Size > largestBlobBytes {
			largestBlobBytes = entry.Size
		}
	}
	if regularFileCount > c.limits.MaxFiles {
		return Snapshot{}, fmt.Errorf("repository snapshot budget exceeded: files=%d (limit=%d), advertised_total_bytes=%d (limit=%d), largest_blob_bytes=%d (per-file_limit=%d)", regularFileCount, c.limits.MaxFiles, estimatedTotalBytes, c.limits.MaxTotalBytes, largestBlobBytes, c.limits.MaxBlobBytes)
	}

	fileEntries := make([]treeEntry, 0, regularFileCount)
	var totalBytes int64
	for _, entry := range tree.Tree {
		if entry.Type == "tree" && entry.Mode == "040000" {
			continue
		}
		if err := repopath.Validate(entry.Path); err != nil {
			return Snapshot{}, fmt.Errorf("unsafe Git tree path %q: %w", entry.Path, err)
		}
		if entry.Type != "blob" || (entry.Mode != "100644" && entry.Mode != "100755") {
			return Snapshot{}, fmt.Errorf("unsupported Git tree object %q (mode %s, type %s)", entry.Path, entry.Mode, entry.Type)
		}
		if !validObjectSHA(entry.SHA) || entry.Size < 0 || entry.Size > c.limits.MaxBlobBytes {
			return Snapshot{}, fmt.Errorf("blob %q has invalid identity or exceeds per-file limit", entry.Path)
		}
		if len(fileEntries) >= c.limits.MaxFiles {
			return Snapshot{}, fmt.Errorf("repository exceeds configured file-count limit")
		}
		totalBytes += entry.Size
		if totalBytes > c.limits.MaxTotalBytes {
			return Snapshot{}, fmt.Errorf("repository exceeds configured total-byte limit")
		}
		fileEntries = append(fileEntries, entry)
	}
	if len(fileEntries) == 0 {
		return Snapshot{}, fmt.Errorf("repository snapshot contains no regular files")
	}

	sort.Slice(fileEntries, func(i, j int) bool { return fileEntries[i].Path < fileEntries[j].Path })
	paths := make([]string, 0, len(fileEntries))
	for _, entry := range fileEntries {
		paths = append(paths, entry.Path)
	}
	if err := repopath.ValidateSet(paths); err != nil {
		return Snapshot{}, fmt.Errorf("Git tree contains colliding paths: %w", err)
	}

	files := make([]manifest.InputFile, 0, len(fileEntries))
	for _, entry := range fileEntries {
		content, err := c.fetchBlob(ctx, token, owner, repository, entry)
		if err != nil {
			return Snapshot{}, err
		}
		files = append(files, manifest.InputFile{Path: entry.Path, Mode: entry.Mode, Content: content})
	}

	repositoryID := strconv.FormatUint(repo.ID, 10)
	manifestValue, err := manifest.Build(repositoryID, strings.ToLower(commit.SHA), files)
	if err != nil {
		return Snapshot{}, fmt.Errorf("build repository manifest: %w", err)
	}
	if err := manifest.VerifyFiles(manifestValue, files); err != nil {
		return Snapshot{}, fmt.Errorf("verify repository snapshot: %w", err)
	}

	return Snapshot{
		RepositoryID: repositoryID,
		FullName:     repo.FullName,
		Private:      repo.Private,
		Branch:       repo.DefaultBranch,
		CommitSHA:    strings.ToLower(commit.SHA),
		TreeSHA:      strings.ToLower(commit.Tree.SHA),
		Files:        files,
		Manifest:     manifestValue,
	}, nil
}

func (c *Client) fetchBlob(ctx context.Context, token, owner, repository string, entry treeEntry) ([]byte, error) {
	var blob blobResponse
	if err := c.getJSON(ctx, token, []string{"repos", owner, repository, "git", "blobs", entry.SHA}, nil, &blob); err != nil {
		return nil, fmt.Errorf("fetch blob %q: %w", entry.Path, err)
	}
	if !strings.EqualFold(blob.SHA, entry.SHA) || blob.Size != entry.Size || blob.Encoding != "base64" {
		return nil, fmt.Errorf("blob metadata mismatch for %q", entry.Path)
	}
	compact := strings.Join(strings.Fields(blob.Content), "")
	content, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("decode blob %q: invalid base64 content", entry.Path)
	}
	if int64(len(content)) != entry.Size {
		return nil, fmt.Errorf("blob size mismatch for %q", entry.Path)
	}
	if err := verifyGitBlobSHA(entry.SHA, content); err != nil {
		return nil, fmt.Errorf("blob integrity failure for %q: %w", entry.Path, err)
	}
	return content, nil
}

func (c *Client) getJSON(ctx context.Context, token string, segments []string, query url.Values, target any) error {
	endpoint, err := c.endpoint(segments, query)
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("create GitHub request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", apiVersion)
	request.Header.Set("User-Agent", "Aegis-Evolve-Repository-Snapshotter")

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("GitHub API request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API returned HTTP %d (request id %s)", response.StatusCode, response.Header.Get("X-GitHub-Request-Id"))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, c.limits.MaxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read GitHub API response: %w", err)
	}
	if int64(len(body)) > c.limits.MaxResponseBytes {
		return fmt.Errorf("GitHub API response exceeded configured size limit")
	}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("decode GitHub API response: %w", err)
	}
	return nil
}

func (c *Client) endpoint(segments []string, query url.Values) (string, error) {
	if len(segments) == 0 {
		return "", fmt.Errorf("empty GitHub API endpoint")
	}
	escaped := make([]string, len(segments))
	for i, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("invalid GitHub API path segment")
		}
		escaped[i] = url.PathEscape(segment)
	}
	base := *c.baseURL
	rawPath := "/" + strings.Join(escaped, "/")
	decodedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", fmt.Errorf("encode GitHub API path: %w", err)
	}
	base.Path = decodedPath
	base.RawPath = rawPath
	if query != nil {
		base.RawQuery = query.Encode()
	}
	return base.String(), nil
}

type treeChild struct {
	name   string
	mode   string
	sha    string
	isTree bool
}

// verifyRecursiveTree reconstructs every Git tree object from the recursive
// GitHub response, binding the complete tree path/type/blob-SHA inventory
// to the immutable root tree ID resolved from the commit.
func verifyRecursiveTree(entries []treeEntry, expectedRootSHA string) error {
	if !validObjectSHA(expectedRootSHA) {
		return fmt.Errorf("invalid root tree SHA")
	}
	shaLength := len(expectedRootSHA)
	objects := make(map[string]treeEntry, len(entries))
	foldedPaths := make(map[string]string, len(entries))
	children := make(map[string][]treeEntry)

	for _, entry := range entries {
		if err := repopath.Validate(entry.Path); err != nil {
			return fmt.Errorf("unsafe tree path %q: %w", entry.Path, err)
		}
		for _, segment := range strings.Split(entry.Path, "/") {
			if strings.EqualFold(segment, ".git") {
				return fmt.Errorf("Git metadata path %q is not snapshot-safe", entry.Path)
			}
		}
		folded := strings.ToLower(entry.Path)
		if previous, exists := foldedPaths[folded]; exists {
			return fmt.Errorf("tree path collision between %q and %q", previous, entry.Path)
		}
		foldedPaths[folded] = entry.Path
		if !validObjectSHA(entry.SHA) || len(entry.SHA) != shaLength {
			return fmt.Errorf("tree object %q has an invalid or inconsistent object SHA", entry.Path)
		}
		switch {
		case entry.Type == "tree" && entry.Mode == "040000":
			if entry.Size != 0 {
				return fmt.Errorf("tree object %q unexpectedly declares a blob size", entry.Path)
			}
		case entry.Type == "blob" && (entry.Mode == "100644" || entry.Mode == "100755"):
			if entry.Size < 0 {
				return fmt.Errorf("blob %q has a negative size", entry.Path)
			}
		default:
			return fmt.Errorf("unsupported Git object %q (mode %s, type %s)", entry.Path, entry.Mode, entry.Type)
		}
		objects[entry.Path] = entry
	}

	for _, entry := range entries {
		parent := path.Dir(entry.Path)
		if parent != "." {
			parentObject, exists := objects[parent]
			if !exists || parentObject.Type != "tree" || parentObject.Mode != "040000" {
				return fmt.Errorf("tree path %q has a missing or non-directory parent %q", entry.Path, parent)
			}
			children[parent] = append(children[parent], entry)
		} else {
			children[""] = append(children[""], entry)
		}
	}
	for objectPath, entry := range objects {
		if entry.Type == "tree" && len(children[objectPath]) == 0 {
			return fmt.Errorf("empty or unreferenced directory object %q", objectPath)
		}
	}

	var buildTree func(string) (string, error)
	buildTree = func(directory string) (string, error) {
		direct := children[directory]
		if len(direct) == 0 {
			return "", fmt.Errorf("empty tree object %q", directory)
		}
		canonical := make([]treeChild, 0, len(direct))
		for _, entry := range direct {
			child := treeChild{
				name: path.Base(entry.Path), mode: entry.Mode,
				sha: strings.ToLower(entry.SHA), isTree: entry.Type == "tree",
			}
			if child.isTree {
				child.mode = "40000"
				computed, err := buildTree(entry.Path)
				if err != nil {
					return "", err
				}
				if computed != strings.ToLower(entry.SHA) {
					return "", fmt.Errorf("subtree SHA mismatch for %q", entry.Path)
				}
				child.sha = computed
			}
			canonical = append(canonical, child)
		}

		// Git orders a directory name as though it had a trailing slash and
		// a file name as though it ended in NUL.
		sort.Slice(canonical, func(i, j int) bool {
			a, b := canonical[i], canonical[j]
			limit := len(a.name)
			if len(b.name) < limit {
				limit = len(b.name)
			}
			for k := 0; k < limit; k++ {
				if a.name[k] != b.name[k] {
					return a.name[k] < b.name[k]
				}
			}
			if len(a.name) == len(b.name) {
				return false
			}
			aNext, bNext := byte(0), byte(0)
			if len(a.name) == limit && a.isTree {
				aNext = '/'
			} else if len(a.name) > limit {
				aNext = a.name[limit]
			}
			if len(b.name) == limit && b.isTree {
				bNext = '/'
			} else if len(b.name) > limit {
				bNext = b.name[limit]
			}
			return aNext < bNext
		})

		body := make([]byte, 0)
		for _, child := range canonical {
			body = append(body, child.mode...)
			body = append(body, ' ')
			body = append(body, child.name...)
			body = append(body, 0)
			rawSHA, err := hex.DecodeString(child.sha)
			if err != nil || len(rawSHA)*2 != shaLength {
				return "", fmt.Errorf("invalid child object SHA for %q", child.name)
			}
			body = append(body, rawSHA...)
		}
		return gitObjectSHA("tree", body, shaLength)
	}

	actualRoot, err := buildTree("")
	if err != nil {
		return err
	}
	if actualRoot != strings.ToLower(expectedRootSHA) {
		return fmt.Errorf("root tree SHA mismatch: reconstructed %s", actualRoot)
	}
	return nil
}

func gitObjectSHA(kind string, content []byte, shaLength int) (string, error) {
	header := []byte(fmt.Sprintf("%s %d%c", kind, len(content), 0))
	object := make([]byte, 0, len(header)+len(content))
	object = append(object, header...)
	object = append(object, content...)
	switch shaLength {
	case 40:
		sum := sha1.Sum(object)
		return hex.EncodeToString(sum[:]), nil
	case 64:
		sum := sha256.Sum256(object)
		return hex.EncodeToString(sum[:]), nil
	default:
		return "", fmt.Errorf("unsupported Git object hash length")
	}
}

func verifyGitBlobSHA(expected string, content []byte) error {
	actual, err := gitObjectSHA("blob", content, len(expected))
	if err != nil {
		return err
	}
	if actual != strings.ToLower(expected) {
		return fmt.Errorf("Git object SHA does not match content")
	}
	return nil
}

func validObjectSHA(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validToken(value string) bool {
	if value == "" || len(value) > maxInstallationTokenLength || strings.TrimSpace(value) != value {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func validOwner(value string) bool {
	if len(value) == 0 || len(value) > 39 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-') {
			return false
		}
		if i > 0 && b == '-' && value[i-1] == '-' {
			return false
		}
	}
	return true
}

func validRepository(value string) bool {
	if len(value) == 0 || len(value) > 100 || value == "." || value == ".." ||
		strings.HasSuffix(value, ".") {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	return true
}

func validBranchRef(value string) bool {
	if value == "" || value == "@" || strings.HasPrefix(value, "/") ||
		strings.HasSuffix(value, "/") || strings.Contains(value, "//") ||
		strings.Contains(value, "..") || strings.Contains(value, "@{") {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x21 || b > 0x7e || b == 92 || strings.ContainsRune("~^:?*[", rune(b)) {
			return false
		}
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." ||
			strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") ||
			strings.HasSuffix(strings.ToLower(part), ".lock") {
			return false
		}
	}
	return true
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
