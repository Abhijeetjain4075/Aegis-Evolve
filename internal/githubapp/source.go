// Package githubapp mints short-lived, repository-scoped GitHub App installation tokens.
package githubapp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abhijeetjain4075/aegis-evolve/internal/githubsource"
)

const (
	apiVersion            = "2026-03-10"
	maxResponseBytes      = 1 << 20
	maxTokenLength        = 16 << 10
	maxPrivateKeyPEM      = 64 << 10
	jwtLifetime           = 9 * time.Minute
	cacheSafetyWindow     = 90 * time.Second
	requestTimeout        = 15 * time.Second
	maxCachedRepositories = 256
)

type permissionMap map[string]string

type tokenRequest struct {
	Repositories []string      `json:"repositories"`
	Permissions  permissionMap `json:"permissions"`
}

type installationResponse struct {
	ID      int64 `json:"id"`
	Account struct {
		Login string `json:"login"`
	} `json:"account"`
}

type repositoryRef struct {
	FullName string `json:"full_name"`
}

type accessTokenResponse struct {
	Token        string            `json:"token"`
	ExpiresAt    string            `json:"expires_at"`
	Permissions  map[string]string `json:"permissions"`
	Repositories []repositoryRef   `json:"repositories"`
}

type cachedToken struct {
	value     string
	expiresAt time.Time
}

type tokenCall struct {
	done  chan struct{}
	value string
	err   error
}

var _ githubsource.TokenSource = (*Source)(nil)

// Source is a TokenSource implementation compatible with githubsource.TokenSource.
// It requests access to one repository and only the contents:read / metadata:read
// permissions. It never logs or persists installation tokens.
type Source struct {
	issuer         string
	installationID int64
	privateKey     *rsa.PrivateKey
	baseURL        *url.URL
	client         *http.Client
	now            func() time.Time

	mu       sync.Mutex
	cache    map[string]cachedToken
	inflight map[string]*tokenCall
}

// New constructs a token source. The API URL is fixed to api.github.com in
// production; loopback HTTP is accepted only for local tests.
func New(issuer string, installationID int64, privateKeyPEM []byte, httpClient *http.Client, apiBaseURL string) (*Source, error) {
	if !validIssuer(issuer) || installationID <= 0 {
		return nil, fmt.Errorf("invalid GitHub App or installation ID")
	}
	privateKey, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	if apiBaseURL == "" {
		apiBaseURL = "https://api.github.com"
	}
	base, err := url.Parse(apiBaseURL)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" ||
		base.Fragment != "" || (base.Path != "" && base.Path != "/") {
		return nil, fmt.Errorf("invalid GitHub API base URL")
	}
	if base.Scheme == "http" {
		if !isLoopback(base.Hostname()) {
			return nil, fmt.Errorf("HTTP is allowed only for loopback tests")
		}
	} else if base.Scheme != "https" ||
		!strings.EqualFold(base.Hostname(), "api.github.com") ||
		(base.Port() != "" && base.Port() != "443") {
		return nil, fmt.Errorf("untrusted GitHub API origin")
	}
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	clientCopy := *httpClient
	if clientCopy.Timeout <= 0 || clientCopy.Timeout > requestTimeout {
		clientCopy.Timeout = requestTimeout
	}
	clientCopy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	return &Source{
		issuer:         issuer,
		installationID: installationID,
		privateKey:     privateKey,
		baseURL:        &url.URL{Scheme: base.Scheme, Host: base.Host},
		client:         &clientCopy,
		now:            time.Now,
		cache:          make(map[string]cachedToken),
		inflight:       make(map[string]*tokenCall),
	}, nil
}

// Environment variable names consumed by NewFromEnvironment. Values are never
// included in error messages or logs.
const (
	EnvIssuer        = "AEGIS_GITHUB_APP_ISSUER"
	EnvInstallation  = "AEGIS_GITHUB_INSTALLATION_ID"
	EnvPrivateKeyPEM = "AEGIS_GITHUB_APP_PRIVATE_KEY_PEM"
)

// NewFromEnvironment creates a token source from runtime-injected secrets.
// The private key should be mounted by a secret manager/Lightning secret store;
// do not place it in a repository file, command-line argument or chat message.
func NewFromEnvironment(httpClient *http.Client, apiBaseURL string) (*Source, error) {
	issuer, issuerOK := os.LookupEnv(EnvIssuer)
	installationValue, installationOK := os.LookupEnv(EnvInstallation)
	privateKeyPEM, keyOK := os.LookupEnv(EnvPrivateKeyPEM)
	if !issuerOK || !installationOK || !keyOK {
		return nil, fmt.Errorf("GitHub App credentials are not configured in the runtime secret environment")
	}
	if len(privateKeyPEM) == 0 || len(privateKeyPEM) > maxPrivateKeyPEM {
		return nil, fmt.Errorf("GitHub App private-key secret is missing or exceeds the configured size limit")
	}
	if !validPositiveDecimalID(installationValue, 19) {
		return nil, fmt.Errorf("GitHub App installation ID secret is invalid")
	}
	installationID, err := strconv.ParseInt(installationValue, 10, 64)
	if err != nil || installationID <= 0 {
		return nil, fmt.Errorf("GitHub App installation ID secret is invalid")
	}
	return New(issuer, installationID, []byte(privateKeyPEM), httpClient, apiBaseURL)
}

// InstallationToken returns a cached short-lived token or obtains a new one
// after verifying the repository's GitHub App installation and account owner.
func (s *Source) InstallationToken(ctx context.Context, owner, repository string) (string, error) {
	if !validOwner(owner) || !validRepository(repository) {
		return "", fmt.Errorf("invalid GitHub owner or repository name")
	}
	key := strings.ToLower(owner + "/" + repository)
	now := s.now()

	s.mu.Lock()
	if cached, ok := s.cache[key]; ok && cached.expiresAt.After(now.Add(cacheSafetyWindow)) {
		s.mu.Unlock()
		return cached.value, nil
	}
	if active, ok := s.inflight[key]; ok {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-active.done:
			return active.value, active.err
		}
	}

	active := &tokenCall{done: make(chan struct{})}
	s.inflight[key] = active
	s.mu.Unlock()

	value, expiresAt, err := s.mintRepositoryToken(ctx, owner, repository, now)

	cacheNow := s.now()
	s.mu.Lock()
	if err == nil {
		s.storeCachedToken(key, cachedToken{value: value, expiresAt: expiresAt}, cacheNow)
	}
	active.value = value
	active.err = err
	delete(s.inflight, key)
	close(active.done)
	s.mu.Unlock()

	return value, err
}

func (s *Source) storeCachedToken(key string, value cachedToken, now time.Time) {
	for repository, cached := range s.cache {
		if !cached.expiresAt.After(now) {
			delete(s.cache, repository)
		}
	}
	if _, exists := s.cache[key]; !exists && len(s.cache) >= maxCachedRepositories {
		var oldestKey string
		var oldestExpiry time.Time
		for repository, cached := range s.cache {
			if oldestKey == "" || cached.expiresAt.Before(oldestExpiry) {
				oldestKey = repository
				oldestExpiry = cached.expiresAt
			}
		}
		if oldestKey != "" {
			delete(s.cache, oldestKey)
		}
	}
	s.cache[key] = value
}

func (s *Source) mintRepositoryToken(
	ctx context.Context,
	owner string,
	repository string,
	now time.Time,
) (string, time.Time, error) {
	appJWT, err := s.makeAppJWT(now)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("create GitHub App authentication: %w", err)
	}
	installation, err := s.getInstallation(ctx, appJWT, owner, repository)
	if err != nil {
		return "", time.Time{}, err
	}
	if installation.ID != s.installationID ||
		!strings.EqualFold(installation.Account.Login, owner) {
		return "", time.Time{}, fmt.Errorf("repository is not attached to the configured GitHub App installation")
	}

	requestBody := tokenRequest{
		Repositories: []string{repository},
		Permissions: permissionMap{
			"contents": "read",
			"metadata": "read",
		},
	}
	var token accessTokenResponse
	segments := []string{"app", "installations", strconv.FormatInt(s.installationID, 10), "access_tokens"}
	if err := s.requestJSON(ctx, http.MethodPost, segments, appJWT, requestBody, &token); err != nil {
		return "", time.Time{}, fmt.Errorf("create repository installation token: %w", err)
	}
	expiresAt, err := s.validateTokenResponse(token, owner, repository, s.now())
	if err != nil {
		return "", time.Time{}, err
	}
	return token.Token, expiresAt, nil
}

func (s *Source) getInstallation(ctx context.Context, appJWT, owner, repository string) (installationResponse, error) {
	var installation installationResponse
	segments := []string{"repos", owner, repository, "installation"}
	if err := s.requestJSON(ctx, http.MethodGet, segments, appJWT, nil, &installation); err != nil {
		return installationResponse{}, fmt.Errorf("verify repository installation: %w", err)
	}
	if installation.ID <= 0 || installation.Account.Login == "" {
		return installationResponse{}, fmt.Errorf("GitHub returned incomplete installation identity")
	}
	return installation, nil
}

func (s *Source) validateTokenResponse(token accessTokenResponse, owner, repository string, now time.Time) (time.Time, error) {
	if !validToken(token.Token) {
		return time.Time{}, fmt.Errorf("GitHub returned an invalid installation token")
	}
	expiresAt, err := time.Parse(time.RFC3339, token.ExpiresAt)
	if err != nil || !expiresAt.After(now.Add(cacheSafetyWindow)) ||
		expiresAt.After(now.Add(70*time.Minute)) {
		return time.Time{}, fmt.Errorf("GitHub returned an invalid or unexpectedly short/long token lifetime")
	}
	if len(token.Permissions) != 2 ||
		token.Permissions["contents"] != "read" ||
		token.Permissions["metadata"] != "read" {
		return time.Time{}, fmt.Errorf("GitHub token permissions do not match the required read-only scope")
	}
	if len(token.Repositories) != 1 ||
		!strings.EqualFold(token.Repositories[0].FullName, owner+"/"+repository) {
		return time.Time{}, fmt.Errorf("GitHub token is not restricted to the requested repository")
	}
	return expiresAt, nil
}

func (s *Source) makeAppJWT(now time.Time) (string, error) {
	issuedAt := now.Add(-60 * time.Second).Unix()
	expiresAt := now.Add(jwtLifetime).Unix()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(struct {
		Issuer string `json:"iss"`
		Issued int64  `json:"iat"`
		Expiry int64  `json:"exp"`
	}{Issuer: s.issuer, Issued: issuedAt, Expiry: expiresAt})
	if err != nil {
		return "", err
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign App JWT: %w", err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (s *Source) requestJSON(
	ctx context.Context,
	method string,
	segments []string,
	bearer string,
	body any,
	target any,
) error {
	endpoint, err := s.endpoint(segments)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode GitHub request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return fmt.Errorf("create GitHub request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", apiVersion)
	request.Header.Set("User-Agent", "Aegis-Evolve-GitHub-App-Token-Source")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := s.client.Do(request)
	if err != nil {
		return fmt.Errorf("GitHub API request failed: %w", err)
	}
	defer response.Body.Close()
	expectedStatus := http.StatusOK
	if method == http.MethodPost {
		expectedStatus = http.StatusCreated
	}
	if response.StatusCode != expectedStatus {
		return fmt.Errorf("GitHub API returned HTTP %d (request id %s)",
			response.StatusCode, response.Header.Get("X-GitHub-Request-Id"))
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read GitHub API response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return fmt.Errorf("GitHub API response exceeded configured size limit")
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return fmt.Errorf("decode GitHub API response: %w", err)
	}
	return nil
}

func (s *Source) endpoint(segments []string) (string, error) {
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
	base := *s.baseURL
	rawPath := "/" + strings.Join(escaped, "/")
	decodedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", fmt.Errorf("encode GitHub API path: %w", err)
	}
	base.Path = decodedPath
	base.RawPath = rawPath
	return base.String(), nil
}

// normalizeSingleLinePEM supports secret stores that flatten a PEM value into
// one line. It accepts only an exact, whitespace-free PEM envelope with a
// valid base64 body; normal multiline PEM values pass through unchanged.
func normalizeSingleLinePEM(data []byte) []byte {
	if bytes.ContainsAny(data, "\r\n") {
		return data
	}
	value := strings.TrimSpace(string(data))
	const beginPrefix = "-----BEGIN "
	if !strings.HasPrefix(value, beginPrefix) {
		return data
	}
	headerEnd := strings.Index(value[len(beginPrefix):], "-----")
	if headerEnd < 0 {
		return data
	}
	headerEnd += len(beginPrefix)
	blockType := value[len(beginPrefix):headerEnd]
	if blockType != "RSA PRIVATE KEY" && blockType != "PRIVATE KEY" {
		return data
	}
	footer := "-----END " + blockType + "-----"
	if !strings.HasSuffix(value, footer) || len(value) <= headerEnd+5+len(footer) {
		return data
	}
	body := value[headerEnd+5 : len(value)-len(footer)]
	if _, err := base64.StdEncoding.Strict().DecodeString(body); err != nil {
		return data
	}
	return []byte(value[:headerEnd+5] + "\n" + body + "\n" + footer + "\n")
}

func parseRSAPrivateKey(data []byte) (*rsa.PrivateKey, error) {
	if len(data) == 0 || len(data) > maxPrivateKeyPEM {
		return nil, fmt.Errorf("GitHub App private-key PEM is empty or exceeds the size limit")
	}
	block, rest := pem.Decode(normalizeSingleLinePEM(data))
	if block == nil || strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("GitHub App private key must contain exactly one valid PEM block")
	}

	var key *rsa.PrivateKey
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err == nil {
			var ok bool
			key, ok = parsed.(*rsa.PrivateKey)
			if !ok {
				return nil, fmt.Errorf("GitHub App PKCS#8 private key is not RSA")
			}
		}
	default:
		return nil, fmt.Errorf("unsupported GitHub App private-key PEM type")
	}
	if err != nil || key == nil {
		return nil, fmt.Errorf("GitHub App private key could not be parsed")
	}
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("GitHub App RSA private key failed validation")
	}
	if key.N.BitLen() < 2048 {
		return nil, fmt.Errorf("GitHub App RSA key must be at least 2048 bits")
	}
	return key, nil
}

func validPositiveDecimalID(value string, maxLength int) bool {
	if value == "" || len(value) > maxLength || value[0] == '0' {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func validIssuer(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	isDecimal := true
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			isDecimal = false
			break
		}
	}
	if isDecimal {
		return len(value) <= 20 && value[0] != '0'
	}
	// GitHub App Client IDs use the Iv1. prefix. Support this documented
	// issuer form as well as the numeric App ID form.
	if !strings.HasPrefix(value, "Iv1.") || len(value) <= len("Iv1.") {
		return false
	}
	for i := len("Iv1."); i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

func validToken(value string) bool {
	if value == "" || len(value) > maxTokenLength || strings.TrimSpace(value) != value {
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
	if len(value) == 0 || len(value) > 100 || value == "." || value == ".." || strings.HasSuffix(value, ".") {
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

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
