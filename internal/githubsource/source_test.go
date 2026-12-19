package githubsource

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/abhijeetjain4075/aegis-evolve/internal/manifest"
)

const testCommitSHA = "0123456789abcdef0123456789abcdef01234567"

var testTreeSHA = func() string {
	blobSHA := gitBlobSHA1([]byte("tree-fixture"))
	return gitTreeSHAForEntries([]treeEntry{
		{Path: "fixture.txt", Mode: "100644", Type: "blob", SHA: blobSHA},
	})
}()

func gitBlobSHA1(content []byte) string {
	header := []byte(fmt.Sprintf("blob %d%c", len(content), 0))
	object := append(header, content...)
	sum := sha1.Sum(object)
	return hex.EncodeToString(sum[:])
}

func gitTreeSHAForEntries(entries []treeEntry) string {
	children := make([]treeChild, 0, len(entries))
	for _, entry := range entries {
		mode := entry.Mode
		isTree := entry.Type == "tree"
		if isTree {
			mode = "40000"
		}
		children = append(children, treeChild{
			name: path.Base(entry.Path), mode: mode, sha: strings.ToLower(entry.SHA), isTree: isTree,
		})
	}
	sort.Slice(children, func(i, j int) bool {
		a, b := children[i], children[j]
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
	for _, child := range children {
		body = append(body, child.mode...)
		body = append(body, ' ')
		body = append(body, child.name...)
		body = append(body, 0)
		raw, err := hex.DecodeString(child.sha)
		if err != nil {
			panic(err)
		}
		body = append(body, raw...)
	}
	digest, err := gitObjectSHA("tree", body, 40)
	if err != nil {
		panic(err)
	}
	return digest
}

func newTestClient(t *testing.T, handler http.HandlerFunc, tokenSource TokenSource, limits Limits) (*Client, *httptest.Server) {
	t.Helper()
	server := httptest.NewServer(handler)
	client, err := New(server.URL, server.Client(), tokenSource, limits)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	return client, server
}

func writeRepoMetadata(w http.ResponseWriter) {
	_ = json.NewEncoder(w).Encode(repositoryResponse{
		ID: 1502294273, FullName: "acme/sample", DefaultBranch: "main", Private: true,
	})
}

func writeRef(w http.ResponseWriter, branch string) {
	_ = json.NewEncoder(w).Encode(refResponse{
		Ref: "refs/heads/" + branch,
		Object: struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		}{SHA: testCommitSHA, Type: "commit"},
	})
}

func writeCommit(w http.ResponseWriter, treeSHA ...string) {
	value := commitResponse{SHA: testCommitSHA}
	value.Tree.SHA = testTreeSHA
	if len(treeSHA) == 1 {
		value.Tree.SHA = treeSHA[0]
	}
	_ = json.NewEncoder(w).Encode(value)
}

func TestCountRegularFiles(t *testing.T) {
	entries := []treeEntry{
		{Path: "a.go", Mode: "100644", Type: "blob"},
		{Path: "b.sh", Mode: "100755", Type: "blob"},
		{Path: "dir", Mode: "040000", Type: "tree"},
		{Path: "link", Mode: "120000", Type: "blob"},
		{Path: "submodule", Mode: "160000", Type: "commit"},
	}
	if got := countRegularFiles(entries); got != 2 {
		t.Fatalf("countRegularFiles() = %d, want 2", got)
	}
}

func TestFetchDefaultBranchBuildsDeterministicVerifiedSnapshot(t *testing.T) {
	content := []byte("source-content-v1")
	blobSHA := gitBlobSHA1(content)
	srcTreeSHA := gitTreeSHAForEntries([]treeEntry{
		{Path: "main.go", Mode: "100644", Type: "blob", SHA: blobSHA},
	})
	rootTreeSHA := gitTreeSHAForEntries([]treeEntry{
		{Path: "src", Mode: "040000", Type: "tree", SHA: srcTreeSHA},
		{Path: "z-last.txt", Mode: "100644", Type: "blob", SHA: blobSHA},
	})
	requests := 0

	handler := func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("unexpected authorization header")
		}
		if r.Header.Get("X-GitHub-Api-Version") != apiVersion {
			t.Errorf("missing GitHub API version")
		}
		switch r.URL.Path {
		case "/repos/acme/sample":
			writeRepoMetadata(w)
		case "/repos/acme/sample/git/ref/heads/main":
			writeRef(w, "main")
		case "/repos/acme/sample/git/commits/" + testCommitSHA:
			writeCommit(w, rootTreeSHA)
		case "/repos/acme/sample/git/trees/" + rootTreeSHA:
			if r.URL.Query().Get("recursive") != "1" {
				t.Errorf("recursive tree query missing")
			}
			_ = json.NewEncoder(w).Encode(treeResponse{
				SHA: rootTreeSHA,
				Tree: []treeEntry{
					{Path: "z-last.txt", Mode: "100644", Type: "blob", SHA: blobSHA, Size: int64(len(content))},
					{Path: "src/main.go", Mode: "100644", Type: "blob", SHA: blobSHA, Size: int64(len(content))},
					{Path: "src", Mode: "040000", Type: "tree", SHA: srcTreeSHA},
				},
			})
		case "/repos/acme/sample/git/blobs/" + blobSHA:
			_ = json.NewEncoder(w).Encode(blobResponse{
				SHA: blobSHA, Size: int64(len(content)), Encoding: "base64",
				Content: base64.StdEncoding.EncodeToString(content),
			})
		default:
			http.NotFound(w, r)
		}
	}

	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) {
		return "test-token", nil
	})
	client, server := newTestClient(t, handler, tokens, Limits{})
	defer server.Close()

	snapshot, err := client.FetchDefaultBranch(context.Background(), "acme", "sample")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.RepositoryID != "1502294273" || snapshot.CommitSHA != testCommitSHA ||
		snapshot.TreeSHA != rootTreeSHA {
		t.Fatalf("unexpected snapshot identity: %+v", snapshot)
	}
	if !snapshot.Private || snapshot.Branch != "main" || len(snapshot.Files) != 2 {
		t.Fatalf("unexpected snapshot metadata: %+v", snapshot)
	}
	if snapshot.Files[0].Path != "src/main.go" || snapshot.Files[1].Path != "z-last.txt" {
		t.Fatalf("snapshot paths are not deterministically sorted: %+v", snapshot.Files)
	}
	for _, file := range snapshot.Files {
		if string(file.Content) != string(content) {
			t.Fatalf("unexpected file content for %s", file.Path)
		}
	}
	if err := manifest.VerifyFiles(snapshot.Manifest, snapshot.Files); err != nil {
		t.Fatalf("snapshot manifest verification failed: %v", err)
	}
	if requests != 6 {
		t.Fatalf("request count = %d, want 6", requests)
	}
}

func TestFetchRejectsUnsafeTreeVariants(t *testing.T) {
	cases := []struct {
		name string
		tree treeResponse
	}{
		{"truncated", treeResponse{SHA: testTreeSHA, Truncated: true, Tree: []treeEntry{
			{Path: "file", Mode: "100644", Type: "blob", SHA: testCommitSHA, Size: 0},
		}}},
		{"symlink", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "link", Mode: "120000", Type: "blob", SHA: testCommitSHA, Size: 1},
		}}},
		{"submodule", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "module", Mode: "160000", Type: "commit", SHA: testCommitSHA, Size: 0},
		}}},
		{"traversal", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "../escape", Mode: "040000", Type: "tree", SHA: testTreeSHA, Size: 0},
		}}},
		{"case-collision", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "src/Main.go", Mode: "100644", Type: "blob", SHA: testCommitSHA, Size: 1},
			{Path: "src/main.go", Mode: "100644", Type: "blob", SHA: testCommitSHA, Size: 1},
		}}},
		{"prefix-collision", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "src", Mode: "100644", Type: "blob", SHA: testCommitSHA, Size: 0},
			{Path: "src/main.go", Mode: "100644", Type: "blob", SHA: testCommitSHA, Size: 0},
		}}},
		{"unsafe-directory", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "../bad-dir", Mode: "040000", Type: "tree", SHA: testTreeSHA, Size: 0},
		}}},
		{"bad-directory-sha", treeResponse{SHA: testTreeSHA, Tree: []treeEntry{
			{Path: "src", Mode: "040000", Type: "tree", SHA: "bad"},
		}}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/acme/sample":
					writeRepoMetadata(w)
				case "/repos/acme/sample/git/ref/heads/main":
					writeRef(w, "main")
				case "/repos/acme/sample/git/commits/" + testCommitSHA:
					writeCommit(w)
				case "/repos/acme/sample/git/trees/" + testTreeSHA:
					_ = json.NewEncoder(w).Encode(test.tree)
				default:
					http.NotFound(w, r)
				}
			}
			tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) {
				return "test-token", nil
			})
			client, server := newTestClient(t, handler, tokens, Limits{})
			defer server.Close()
			if _, err := client.FetchDefaultBranch(context.Background(), "acme", "sample"); err == nil {
				t.Fatalf("unsafe tree case %q was accepted", test.name)
			}
		})
	}
}

func TestValidTokenAcceptsVariableLengthStatelessInstallationToken(t *testing.T) {
	token := "ghs_12345_JWT." + strings.Repeat("Ab9_-", 80)
	if len(token) == 40 {
		t.Fatal("fixture must not be the historical 40-character token")
	}
	if !validToken(token) {
		t.Fatal("variable-length stateless installation token rejected")
	}
	if validToken(strings.Repeat("x", maxInstallationTokenLength+1)) {
		t.Fatal("token above configured size limit accepted")
	}
}

func TestVerifyRecursiveTreeMatchesGitMktree(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git executable is not available")
	}
	objectDir := t.TempDir()
	runGit := func(stdin []byte, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"--git-dir", objectDir}, args...)...)
		cmd.Stdin = bytes.NewReader(stdin)
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v: %s", args, err, output)
		}
		return strings.TrimSpace(string(output))
	}
	init := exec.Command(git, "init", "--bare", "--object-format=sha1", objectDir)
	if output, err := init.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v: %s", err, output)
	}

	mainBlob := runGit([]byte("package fixture\n"), "hash-object", "-w", "--stdin")
	otherBlob := runGit([]byte("readme\n"), "hash-object", "-w", "--stdin")
	subtree := runGit([]byte("100644 blob "+mainBlob+"\tmain.go\n"), "mktree")
	root := runGit([]byte(
		"040000 tree "+subtree+"\tsrc\n"+
			"100644 blob "+otherBlob+"\tz.txt\n",
	), "mktree")

	entries := []treeEntry{
		{Path: "src", Mode: "040000", Type: "tree", SHA: subtree},
		{Path: "src/main.go", Mode: "100644", Type: "blob", SHA: mainBlob, Size: int64(len("package fixture\n"))},
		{Path: "z.txt", Mode: "100644", Type: "blob", SHA: otherBlob, Size: int64(len("readme\n"))},
	}
	if err := verifyRecursiveTree(entries, root); err != nil {
		t.Fatalf("Aegis tree verifier disagrees with git mktree: %v", err)
	}

	entries[2].Path = "a.txt"
	if err := verifyRecursiveTree(entries, root); err == nil {
		t.Fatal("mutated path was accepted against the original Git tree SHA")
	}
}

func TestVerifyRecursiveTreeBindsAllEntriesToRootSHA(t *testing.T) {
	first := []byte("first")
	second := []byte("second")
	firstSHA, secondSHA := gitBlobSHA1(first), gitBlobSHA1(second)
	subTreeSHA := gitTreeSHAForEntries([]treeEntry{
		{Path: "main.go", Mode: "100644", Type: "blob", SHA: secondSHA},
	})
	entries := []treeEntry{
		{Path: "z.txt", Mode: "100644", Type: "blob", SHA: firstSHA},
		{Path: "src", Mode: "040000", Type: "tree", SHA: subTreeSHA},
		{Path: "src/main.go", Mode: "100644", Type: "blob", SHA: secondSHA},
	}
	rootSHA := gitTreeSHAForEntries([]treeEntry{
		{Path: "z.txt", Mode: "100644", Type: "blob", SHA: firstSHA},
		{Path: "src", Mode: "040000", Type: "tree", SHA: subTreeSHA},
	})
	if err := verifyRecursiveTree(entries, rootSHA); err != nil {
		t.Fatalf("valid nested Git tree rejected: %v", err)
	}
	if err := verifyRecursiveTree(entries, strings.Repeat("f", 40)); err == nil {
		t.Fatal("wrong root tree SHA accepted")
	}
	entries[2].SHA = firstSHA
	if err := verifyRecursiveTree(entries, rootSHA); err == nil {
		t.Fatal("changed descendant blob reference accepted")
	}
}

func TestVerifyRecursiveTreeRejectsUnlistedParentAndGitMetadata(t *testing.T) {
	blobSHA := gitBlobSHA1([]byte("x"))
	cases := [][]treeEntry{
		{{Path: "missing/file", Mode: "100644", Type: "blob", SHA: blobSHA, Size: 1}},
		{{Path: ".git/config", Mode: "100644", Type: "blob", SHA: blobSHA, Size: 1}},
	}
	for i, entries := range cases {
		if err := verifyRecursiveTree(entries, testTreeSHA); err == nil {
			t.Errorf("invalid tree case %d accepted", i)
		}
	}
}

func TestFetchRejectsBlobSubstitution(t *testing.T) {
	original := []byte("trusted")
	substituted := []byte("tampered")
	blobSHA := gitBlobSHA1(original)
	rootTreeSHA := gitTreeSHAForEntries([]treeEntry{
		{Path: "data.txt", Mode: "100644", Type: "blob", SHA: blobSHA},
	})
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/sample":
			writeRepoMetadata(w)
		case "/repos/acme/sample/git/ref/heads/main":
			writeRef(w, "main")
		case "/repos/acme/sample/git/commits/" + testCommitSHA:
			writeCommit(w, rootTreeSHA)
		case "/repos/acme/sample/git/trees/" + rootTreeSHA:
			_ = json.NewEncoder(w).Encode(treeResponse{SHA: rootTreeSHA, Tree: []treeEntry{
				{Path: "data.txt", Mode: "100644", Type: "blob", SHA: blobSHA, Size: int64(len(original))},
			}})
		case "/repos/acme/sample/git/blobs/" + blobSHA:
			_ = json.NewEncoder(w).Encode(blobResponse{
				SHA: blobSHA, Size: int64(len(substituted)), Encoding: "base64",
				Content: base64.StdEncoding.EncodeToString(substituted),
			})
		default:
			http.NotFound(w, r)
		}
	}
	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) {
		return "test-token", nil
	})
	client, server := newTestClient(t, handler, tokens, Limits{})
	defer server.Close()
	if _, err := client.FetchDefaultBranch(context.Background(), "acme", "sample"); err == nil {
		t.Fatal("substituted blob content was accepted")
	}
}

func TestFetchRejectsWrongResolvedRefAndRepositoryState(t *testing.T) {
	for _, test := range []struct {
		name string
		repo repositoryResponse
		ref  refResponse
	}{
		{name: "wrong-ref", repo: repositoryResponse{ID: 1502294273, FullName: "acme/sample", DefaultBranch: "main"}, ref: refResponse{
			Ref: "refs/heads/other",
			Object: struct {
				SHA  string `json:"sha"`
				Type string `json:"type"`
			}{SHA: testCommitSHA, Type: "commit"},
		}},
		{name: "archived", repo: repositoryResponse{ID: 1502294273, FullName: "acme/sample", DefaultBranch: "main", Archived: true}},
		{name: "disabled", repo: repositoryResponse{ID: 1502294273, FullName: "acme/sample", DefaultBranch: "main", Disabled: true}},
		{name: "identity-mismatch", repo: repositoryResponse{ID: 1502294273, FullName: "other/repo", DefaultBranch: "main"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/repos/acme/sample":
					_ = json.NewEncoder(w).Encode(test.repo)
				case "/repos/acme/sample/git/ref/heads/main":
					_ = json.NewEncoder(w).Encode(test.ref)
				default:
					http.NotFound(w, r)
				}
			}
			tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) { return "test-token", nil })
			client, server := newTestClient(t, handler, tokens, Limits{})
			defer server.Close()
			if _, err := client.FetchDefaultBranch(context.Background(), "acme", "sample"); err == nil {
				t.Fatalf("invalid repository state %q accepted", test.name)
			}
		})
	}
}

func TestNewRejectsUntrustedOriginsAndInvalidNames(t *testing.T) {
	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) { return "test-token", nil })
	for _, base := range []string{
		"http://example.com", "ftp://api.github.com", "https://user:pass@api.github.com",
		"https://attacker.example", "https://api.github.com:444", "https://api.github.com/path",
	} {
		if _, err := New(base, nil, tokens, Limits{}); err == nil {
			t.Errorf("accepted unsafe API base URL %q", base)
		}
	}
	for _, limits := range []Limits{
		{MaxFiles: DefaultLimits().MaxFiles + 1},
		{MaxBlobBytes: DefaultLimits().MaxBlobBytes + 1},
		{MaxTotalBytes: DefaultLimits().MaxTotalBytes + 1},
		{MaxTreeEntries: DefaultLimits().MaxTreeEntries + 1},
	} {
		if _, err := New("https://api.github.com", nil, tokens, limits); err == nil {
			t.Errorf("accepted resource limits above the hard defaults: %+v", limits)
		}
	}
	client, err := New("https://api.github.com", nil, tokens, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"../owner", "owner/name", "bad owner", "-bad", "bad-"} {
		if validOwner(owner) {
			t.Errorf("accepted invalid owner %q", owner)
		}
	}
	for _, repository := range []string{"../repo", "bad repo", "repo/", "repo."} {
		if validRepository(repository) {
			t.Errorf("accepted invalid repository %q", repository)
		}
	}
	for _, branch := range []string{"", "@", "../evil", "a//b", "a.lock", "foo?bar", " leading", "bad\branch", ".hidden"} {
		if validBranchRef(branch) {
			t.Errorf("accepted invalid branch ref %q", branch)
		}
	}
	for _, branch := range []string{"main", "release/v1.0", "feature-2026"} {
		if !validBranchRef(branch) {
			t.Errorf("rejected valid branch ref %q", branch)
		}
	}
	if _, err := client.endpoint(nil, nil); err == nil {
		t.Fatal("empty endpoint accepted")
	}
}

func TestTokenSourceErrorAndInvalidTokenStopBeforeHTTP(t *testing.T) {
	invalidTokens := []string{"", "  token", strings.Join([]string{"token", "injected"}, string(rune(10))), strings.Join([]string{"token", "invalid"}, string(rune(9))), strings.Repeat("a", maxInstallationTokenLength+1)}
	for _, returned := range invalidTokens {
		t.Run(fmt.Sprintf("token-length-%d", len(returned)), func(t *testing.T) {
			tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) {
				return returned, nil
			})
			handler := func(w http.ResponseWriter, r *http.Request) { t.Fatal("unexpected HTTP request") }
			client, server := newTestClient(t, handler, tokens, Limits{})
			defer server.Close()
			if _, err := client.FetchDefaultBranch(context.Background(), "acme", "sample"); err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}

	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) {
		return "", fmt.Errorf("not authorized")
	})
	handler := func(w http.ResponseWriter, r *http.Request) { t.Fatal("unexpected HTTP request") }
	client, server := newTestClient(t, handler, tokens, Limits{})
	defer server.Close()
	if _, err := client.FetchDefaultBranch(context.Background(), "acme", "sample"); err == nil {
		t.Fatal("token source failure ignored")
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	redirectHits := 0
	redirectServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectServer.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectServer.URL+"/steal", http.StatusFound)
	}))
	defer origin.Close()

	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) { return "test-token", nil })
	client, err := New(origin.URL, origin.Client(), tokens, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.FetchDefaultBranch(context.Background(), "acme", "sample"); err == nil {
		t.Fatal("redirect response unexpectedly accepted")
	}
	if redirectHits != 0 {
		t.Fatal("client followed redirect to a second origin")
	}
}

func TestResponseSizeLimit(t *testing.T) {
	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) { return "test-token", nil })
	handler := func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 2048)))
	}
	limits := DefaultLimits()
	limits.MaxResponseBytes = 1024
	client, server := newTestClient(t, handler, tokens, limits)
	defer server.Close()
	var result repositoryResponse
	err := client.getJSON(context.Background(), "test-token", []string{"repos", "acme", "sample"}, nil, &result)
	if err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized response did not fail closed: %v", err)
	}
}

func TestEndpointEscapesPathSegments(t *testing.T) {
	tokens := TokenSourceFunc(func(context.Context, string, string) (string, error) { return "test-token", nil })
	client, err := New("https://api.github.com", nil, tokens, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := client.endpoint([]string{"repos", "acme", "sample", "git", "ref", "heads", "feature", "x%y"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(endpoint, "/repos/acme/sample/git/ref/heads/feature/x%25y") {
		t.Fatalf("path segment was not escaped: %s", endpoint)
	}
}

func TestVerifyGitBlobHashFunctions(t *testing.T) {
	content := []byte("git object test")
	if err := verifyGitBlobSHA(gitBlobSHA1(content), content); err != nil {
		t.Fatalf("valid SHA-1 Git object rejected: %v", err)
	}
	header := []byte(fmt.Sprintf("blob %d%c", len(content), 0))
	object := append(header, content...)
	sum := sha256.Sum256(object)
	if err := verifyGitBlobSHA(hex.EncodeToString(sum[:]), content); err != nil {
		t.Fatalf("valid SHA-256 Git object rejected: %v", err)
	}
	if err := verifyGitBlobSHA(strings.Repeat("f", 64), content); err == nil {
		t.Fatal("incorrect SHA-256 object accepted")
	}
	if err := verifyGitBlobSHA(strings.Repeat("a", 39), content); err == nil {
		t.Fatal("invalid object hash length accepted")
	}
}

func FuzzValidateBranch(f *testing.F) {
	for _, seed := range []string{"main", "release/v1.0", "../escape", "a//b", "bad\\branch", "@", ".hidden", "topic.lock"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, branch string) {
		_ = validBranchRef(branch)
	})
}
