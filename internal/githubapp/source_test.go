package githubapp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abhijeetjain4075/aegis-evolve/internal/githubsource"
)

func testKeyPEM(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func verifyAppJWT(t *testing.T, token string, publicKey *rsa.PublicKey, appID string, now time.Time) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("JWT does not have three segments")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]string
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		t.Fatal(err)
	}
	if header["alg"] != "RS256" || header["typ"] != "JWT" {
		t.Fatalf("unexpected JWT header: %+v", header)
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Issuer string `json:"iss"`
		Issued int64  `json:"iat"`
		Expiry int64  `json:"exp"`
	}
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != appID || claims.Issued > now.Unix() || claims.Issued < now.Add(-2*time.Minute).Unix() ||
		claims.Expiry <= now.Unix() || claims.Expiry > now.Add(10*time.Minute).Unix() {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatalf("JWT signature invalid: %v", err)
	}
}

func TestGitHubAppTokenSourceIntegratesWithSnapshotAdapter(t *testing.T) {
	key, keyPEM := testKeyPEM(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	commitSHA := strings.Repeat("1", 40)
	fileContent := []byte("package integrated\n\nconst Value = 42\n")
	blobObject := append([]byte(fmt.Sprintf("blob %d%c", len(fileContent), 0)), fileContent...)
	blobDigest := sha1.Sum(blobObject)
	blobSHA := hex.EncodeToString(blobDigest[:])
	treeBody := append([]byte("100644 main.go"), 0)
	rawBlobSHA, err := hex.DecodeString(blobSHA)
	if err != nil {
		t.Fatal(err)
	}
	treeBody = append(treeBody, rawBlobSHA...)
	treeObject := append([]byte(fmt.Sprintf("tree %d%c", len(treeBody), 0)), treeBody...)
	treeDigest := sha1.Sum(treeObject)
	treeSHA := hex.EncodeToString(treeDigest[:])

	var tokenRequestCount, snapshotRequestCount atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-GitHub-Api-Version") != apiVersion {
			t.Errorf("API version header = %q, want %q", r.Header.Get("X-GitHub-Api-Version"), apiVersion)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/installation":
			verifyAppJWT(t, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), &key.PublicKey, "12345", now)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      777,
				"account": map[string]string{"login": "acme"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/777/access_tokens":
			var request tokenRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode installation-token request: %v", err)
			}
			if len(request.Repositories) != 1 || request.Repositories[0] != "sample" ||
				len(request.Permissions) != 2 || request.Permissions["contents"] != "read" ||
				request.Permissions["metadata"] != "read" {
				t.Errorf("unsafe token request scope: %+v", request)
			}
			tokenRequestCount.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(accessTokenResponse{
				Token:        "ghs_integrated_snapshot_token",
				ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
				Permissions:  map[string]string{"contents": "read", "metadata": "read"},
				Repositories: []repositoryRef{{FullName: "acme/sample"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample":
			assertSnapshotBearer(t, r)
			snapshotRequestCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1502294273, "full_name": "acme/sample", "default_branch": "main", "private": true,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/git/ref/heads/main":
			assertSnapshotBearer(t, r)
			snapshotRequestCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ref":    "refs/heads/main",
				"object": map[string]any{"sha": commitSHA, "type": "commit"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/git/commits/"+commitSHA:
			assertSnapshotBearer(t, r)
			snapshotRequestCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": commitSHA, "tree": map[string]any{"sha": treeSHA},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/git/trees/"+treeSHA:
			assertSnapshotBearer(t, r)
			snapshotRequestCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": treeSHA,
				"tree": []map[string]any{{
					"path": "main.go", "mode": "100644", "type": "blob",
					"sha": blobSHA, "size": len(fileContent),
				}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/git/blobs/"+blobSHA:
			assertSnapshotBearer(t, r)
			snapshotRequestCount.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": blobSHA, "size": len(fileContent), "encoding": "base64",
				"content": base64.StdEncoding.EncodeToString(fileContent),
			})
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	tokenSource, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	tokenSource.now = func() time.Time { return now }

	snapshotClient, err := githubsource.New(server.URL, server.Client(), tokenSource, githubsource.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := snapshotClient.FetchDefaultBranch(context.Background(), "acme", "sample")
	if err != nil {
		t.Fatalf("integrated snapshot acquisition failed: %v", err)
	}
	if snapshot.RepositoryID != "1502294273" || snapshot.CommitSHA != commitSHA ||
		snapshot.TreeSHA != treeSHA || len(snapshot.Files) != 1 ||
		string(snapshot.Files[0].Content) != string(fileContent) {
		t.Fatalf("unexpected integrated snapshot: %+v", snapshot)
	}
	if tokenRequestCount.Load() != 1 || snapshotRequestCount.Load() != 5 {
		t.Fatalf("unexpected integrated request counts: token=%d snapshot=%d",
			tokenRequestCount.Load(), snapshotRequestCount.Load())
	}
}

func assertSnapshotBearer(t *testing.T, request *http.Request) {
	t.Helper()
	if request.Header.Get("Authorization") != "Bearer ghs_integrated_snapshot_token" {
		t.Errorf("snapshot request did not use the least-privilege installation token")
	}
}

func TestInstallationTokenIsRepositoryScopedAndCached(t *testing.T) {
	key, keyPEM := testKeyPEM(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var installationCalls, tokenCalls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-GitHub-Api-Version") != apiVersion {
			t.Errorf("GitHub API version header = %q, want %q", r.Header.Get("X-GitHub-Api-Version"), apiVersion)
		}
		if r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/installation" {
			installationCalls.Add(1)
			verifyAppJWT(t, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), &key.PublicKey, "12345", now)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      777,
				"account": map[string]string{"login": "acme"},
			})
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/app/installations/777/access_tokens" {
			tokenCalls.Add(1)
			var request tokenRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode token request: %v", err)
			}
			if len(request.Repositories) != 1 || request.Repositories[0] != "sample" {
				t.Errorf("requested repositories = %v", request.Repositories)
			}
			if len(request.Permissions) != 2 || request.Permissions["contents"] != "read" || request.Permissions["metadata"] != "read" {
				t.Errorf("requested permissions = %v", request.Permissions)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(accessTokenResponse{
				Token:        "ghs_test_installation_token",
				ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
				Permissions:  map[string]string{"contents": "read", "metadata": "read"},
				Repositories: []repositoryRef{{FullName: "acme/sample"}},
			})
			return
		}
		http.NotFound(w, r)
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source.now = func() time.Time { return now }

	first, err := source.InstallationToken(context.Background(), "acme", "sample")
	if err != nil {
		t.Fatal(err)
	}
	second, err := source.InstallationToken(context.Background(), "ACME", "SAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	if first != second || first != "ghs_test_installation_token" {
		t.Fatal("token cache returned unexpected token value")
	}
	if installationCalls.Load() != 1 || tokenCalls.Load() != 1 {
		t.Fatalf("cache miss calls: installation=%d token=%d", installationCalls.Load(), tokenCalls.Load())
	}
}

func TestInstallationTokenRejectsWrongInstallationOrAccount(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	for _, test := range []struct {
		name    string
		id      int
		account string
	}{
		{name: "wrong-id", id: 778, account: "acme"},
		{name: "wrong-account", id: 777, account: "other"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"id": test.id, "account": map[string]string{"login": test.account}})
			})
			server := httptest.NewServer(handler)
			defer server.Close()
			source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := source.InstallationToken(context.Background(), "acme", "sample"); err == nil {
				t.Fatal("wrong installation identity accepted")
			}
		})
	}
}

func TestInstallationTokenRejectsOverbroadPermissionsAndWrongRepository(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	for _, test := range []struct {
		name         string
		permissions  map[string]string
		repositories []repositoryRef
	}{
		{name: "write", permissions: map[string]string{"contents": "write", "metadata": "read"}, repositories: []repositoryRef{{FullName: "acme/sample"}}},
		{name: "extra-permission", permissions: map[string]string{"contents": "read", "metadata": "read", "issues": "read"}, repositories: []repositoryRef{{FullName: "acme/sample"}}},
		{name: "wrong-repo", permissions: map[string]string{"contents": "read", "metadata": "read"}, repositories: []repositoryRef{{FullName: "acme/other"}}},
		{name: "multiple-repos", permissions: map[string]string{"contents": "read", "metadata": "read"}, repositories: []repositoryRef{{FullName: "acme/sample"}, {FullName: "acme/other"}}},
		{name: "overlong-expiry", permissions: map[string]string{"contents": "read", "metadata": "read"}, repositories: []repositoryRef{{FullName: "acme/sample"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "account": map[string]string{"login": "acme"}})
					return
				}
				w.WriteHeader(http.StatusCreated)
				expiry := time.Now().Add(time.Hour)
				if test.name == "overlong-expiry" {
					expiry = time.Now().Add(3 * time.Hour)
				}
				_ = json.NewEncoder(w).Encode(accessTokenResponse{
					Token:       "ghs_test_installation_token",
					ExpiresAt:   expiry.Format(time.RFC3339),
					Permissions: test.permissions, Repositories: test.repositories,
				})
			})
			server := httptest.NewServer(handler)
			defer server.Close()
			source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := source.InstallationToken(context.Background(), "acme", "sample"); err == nil {
				t.Fatal("overbroad or wrong-scope token accepted")
			}
		})
	}
}

func TestInstallationTokenRejectsExpiredToken(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "account": map[string]string{"login": "acme"}})
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(accessTokenResponse{
			Token: "ghs_test_installation_token", ExpiresAt: now.Add(30 * time.Second).Format(time.RFC3339),
			Permissions:  map[string]string{"contents": "read", "metadata": "read"},
			Repositories: []repositoryRef{{FullName: "acme/sample"}},
		})
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source.now = func() time.Time { return now }
	if _, err := source.InstallationToken(context.Background(), "acme", "sample"); err == nil {
		t.Fatal("short-lived token accepted")
	}
}

func TestNewRejectsInvalidConfigurationAndKeys(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	for _, test := range []struct {
		appID        string
		installation int64
		pem          []byte
		base         string
	}{
		{"", 777, keyPEM, "https://api.github.com"},
		{"012", 777, keyPEM, "https://api.github.com"},
		{"abc", 777, keyPEM, "https://api.github.com"},
		{"123", 0, keyPEM, "https://api.github.com"},
		{"123", 777, []byte("bad-key"), "https://api.github.com"},
		{"123", 777, keyPEM, "https://attacker.example"},
		{"123", 777, keyPEM, "http://example.com"},
		{"123", 777, keyPEM, "https://api.github.com/path"},
	} {
		if _, err := New(test.appID, test.installation, test.pem, nil, test.base); err == nil {
			t.Errorf("accepted invalid configuration: %+v", test)
		}
	}
}

func TestNewFromEnvironmentLoadsRuntimeSecrets(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	t.Setenv(EnvIssuer, "Iv1.0123456789abcdef")
	t.Setenv(EnvInstallation, "777")
	t.Setenv(EnvPrivateKeyPEM, string(keyPEM))

	source, err := NewFromEnvironment(nil, "https://api.github.com")
	if err != nil {
		t.Fatalf("configured runtime secrets rejected: %v", err)
	}
	if source.installationID != 777 || source.issuer != "Iv1.0123456789abcdef" {
		t.Fatal("runtime GitHub App configuration was not loaded correctly")
	}
}

func TestNewFromEnvironmentFailsClosedWhenSecretMissing(t *testing.T) {
	names := []string{EnvIssuer, EnvInstallation, EnvPrivateKeyPEM}
	for _, missing := range names {
		t.Run(missing, func(t *testing.T) {
			for _, name := range names {
				t.Setenv(name, "placeholder")
			}
			previous, existed := os.LookupEnv(missing)
			if err := os.Unsetenv(missing); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if existed {
					_ = os.Setenv(missing, previous)
				} else {
					_ = os.Unsetenv(missing)
				}
			})
			if _, err := NewFromEnvironment(nil, "https://api.github.com"); err == nil {
				t.Fatal("missing runtime secret was accepted")
			}
		})
	}
}

func TestNewFromEnvironmentRejectsNonCanonicalInstallationIDs(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	t.Setenv(EnvIssuer, "12345")
	t.Setenv(EnvPrivateKeyPEM, string(keyPEM))
	for _, value := range []string{"+777", "0777", "7x7", "9223372036854775808"} {
		t.Setenv(EnvInstallation, value)
		if _, err := NewFromEnvironment(nil, "https://api.github.com"); err == nil {
			t.Errorf("accepted invalid installation ID %q", value)
		}
	}
}

func TestClientIDIsAcceptedAsJWTIssuer(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	issuer := "Iv1.0123456789abcdef"
	source, err := New(issuer, 777, keyPEM, nil, "https://api.github.com")
	if err != nil {
		t.Fatalf("valid GitHub App Client ID rejected: %v", err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	jwt, err := source.makeAppJWT(now)
	if err != nil {
		t.Fatal(err)
	}
	// The constructor stores the issuer verbatim; the JWT must preserve it.
	privateKey := source.privateKey
	verifyAppJWT(t, jwt, &privateKey.PublicKey, issuer, now)
}

func TestValidIssuerAcceptsOnlySupportedIssuerForms(t *testing.T) {
	for _, value := range []string{"123", "987654321", "Iv1.abcdef0123456789"} {
		if !validIssuer(value) {
			t.Errorf("valid issuer %q rejected", value)
		}
	}
	for _, value := range []string{"", "0123", "abc", "Iv1.", "Iv1.bad value", "Iv1.bad/slash", "123456789012345678901"} {
		if validIssuer(value) {
			t.Errorf("invalid issuer %q accepted", value)
		}
	}
}

func TestNewAcceptsRSAKeysInPKCS8Format(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	source, err := New("12345", 777, keyPEM, nil, "https://api.github.com")
	if err != nil {
		t.Fatalf("valid RSA PKCS#8 key rejected: %v", err)
	}
	if source == nil {
		t.Fatal("New returned a nil token source")
	}
}

func TestNewAcceptsFlattenedSingleLineRSAPEM(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	flattened := []byte(strings.ReplaceAll(string(keyPEM), "\n", ""))
	if strings.ContainsAny(string(flattened), "\r\n") {
		t.Fatal("test PEM was not flattened")
	}
	source, err := New("12345", 777, flattened, nil, "https://api.github.com")
	if err != nil {
		t.Fatalf("valid flattened RSA PEM rejected: %v", err)
	}
	if source == nil {
		t.Fatal("New returned a nil token source")
	}
}

func TestNewRejectsWeakAndAmbiguousPEMKeys(t *testing.T) {
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weakKey)})
	_, strongPEM := testKeyPEM(t)
	flattened := strings.ReplaceAll(string(strongPEM), "\n", "")
	malformedFlattened := strings.Replace(flattened, "M", " M", 1)
	mismatchedFooter := strings.Replace(flattened, "END RSA PRIVATE KEY", "END PRIVATE KEY", 1)
	cases := [][]byte{
		weakPEM,
		append(append([]byte(nil), strongPEM...), strongPEM...),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-pkcs8")}),
		[]byte(malformedFlattened),
		[]byte(mismatchedFooter),
		[]byte(flattened + "trailing-data"),
	}
	for i, keyPEM := range cases {
		if _, err := New("12345", 777, keyPEM, nil, "https://api.github.com"); err == nil {
			t.Errorf("accepted invalid private-key case %d", i)
		}
	}
}

func TestConcurrentCacheMissUsesOneTokenRequest(t *testing.T) {
	key, keyPEM := testKeyPEM(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var installationCalls, tokenCalls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/sample/installation":
			installationCalls.Add(1)
			verifyAppJWT(t, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), &key.PublicKey, "12345", now)
			time.Sleep(40 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "account": map[string]string{"login": "acme"}})
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/777/access_tokens":
			tokenCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(accessTokenResponse{
				Token:        "ghs_singleflight_token",
				ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
				Permissions:  map[string]string{"contents": "read", "metadata": "read"},
				Repositories: []repositoryRef{{FullName: "acme/sample"}},
			})
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source.now = func() time.Time { return now }

	const workers = 12
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	values := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			value, err := source.InstallationToken(context.Background(), "acme", "sample")
			if err != nil {
				errs <- err
				return
			}
			values <- value
		}()
	}
	wg.Wait()
	close(errs)
	close(values)
	for err := range errs {
		t.Errorf("concurrent token request failed: %v", err)
	}
	for value := range values {
		if value != "ghs_singleflight_token" {
			t.Errorf("unexpected token %q", value)
		}
	}
	if installationCalls.Load() != 1 || tokenCalls.Load() != 1 {
		t.Fatalf("singleflight made installation=%d token=%d requests; want one each",
			installationCalls.Load(), tokenCalls.Load())
	}
}

func TestExpiredCacheEntryIsRefreshed(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var tokenCalls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 777, "account": map[string]string{"login": "acme"}})
			return
		}
		next := tokenCalls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(accessTokenResponse{
			Token:        fmt.Sprintf("ghs_refresh_token_%d", next),
			ExpiresAt:    now.Add(time.Hour).Format(time.RFC3339),
			Permissions:  map[string]string{"contents": "read", "metadata": "read"},
			Repositories: []repositoryRef{{FullName: "acme/sample"}},
		})
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source.now = func() time.Time { return now }
	first, err := source.InstallationToken(context.Background(), "acme", "sample")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(60 * time.Minute)
	second, err := source.InstallationToken(context.Background(), "acme", "sample")
	if err != nil {
		t.Fatal(err)
	}
	if first == second || tokenCalls.Load() != 2 {
		t.Fatalf("token was not refreshed: first=%q second=%q calls=%d", first, second, tokenCalls.Load())
	}
}

func TestTokenCacheIsBoundedAndPrunesExpiredEntries(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	source, err := New("12345", 777, keyPEM, nil, "https://api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	source.cache["expired/repository"] = cachedToken{
		value:     "expired-token",
		expiresAt: now.Add(-time.Second),
	}
	for i := 0; i < maxCachedRepositories; i++ {
		name := fmt.Sprintf("owner/repo-%03d", i)
		source.cache[name] = cachedToken{value: "token", expiresAt: now.Add(time.Hour)}
	}
	source.storeCachedToken("owner/new-repo", cachedToken{value: "new", expiresAt: now.Add(time.Hour)}, now)
	if len(source.cache) != maxCachedRepositories {
		t.Fatalf("cache size = %d, want maximum %d", len(source.cache), maxCachedRepositories)
	}
	if _, ok := source.cache["expired/repository"]; ok {
		t.Fatal("expired cache entry was not pruned")
	}
	if _, ok := source.cache["owner/new-repo"]; !ok {
		t.Fatal("new cache entry was not retained")
	}
}

func TestPOSTRequiresCreatedStatus(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 200 OK is deliberately wrong for the installation-token creation endpoint.
		_, _ = w.Write([]byte(`{"token":"x"}`))
	}))
	defer server.Close()
	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var response accessTokenResponse
	err = source.requestJSON(context.Background(), http.MethodPost,
		[]string{"app", "installations", "777", "access_tokens"},
		"test-jwt", tokenRequest{Repositories: []string{"sample"}}, &response)
	if err == nil {
		t.Fatal("HTTP 200 accepted for a POST token-creation response")
	}
}

func TestTokenExpiryRecheckedAfterNetworkLatency(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	start := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	current := start
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 777, "account": map[string]string{"login": "acme"},
			})
			// Simulate the clock advancing during the network request.
			current = start.Add(100 * time.Second)
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(accessTokenResponse{
				Token:        "ghs_near_expiry",
				ExpiresAt:    start.Add(120 * time.Second).Format(time.RFC3339),
				Permissions:  map[string]string{"contents": "read", "metadata": "read"},
				Repositories: []repositoryRef{{FullName: "acme/sample"}},
			})
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source.now = func() time.Time { return current }
	if _, err := source.InstallationToken(context.Background(), "acme", "sample"); err == nil {
		t.Fatal("token that consumed its safety window during network latency was accepted")
	}
}

func TestTokenResponseRejectsLifetimesAboveOneHourTolerance(t *testing.T) {
	_, keyPEM := testKeyPEM(t)
	source, err := New("12345", 777, keyPEM, nil, "https://api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	token := accessTokenResponse{
		Token:        "ghs_overlong_expiry",
		ExpiresAt:    now.Add(90 * time.Minute).Format(time.RFC3339),
		Permissions:  map[string]string{"contents": "read", "metadata": "read"},
		Repositories: []repositoryRef{{FullName: "acme/sample"}},
	}
	if _, err := source.validateTokenResponse(token, "acme", "sample", now); err == nil {
		t.Fatal("unexpectedly long installation-token lifetime accepted")
	}
}

func TestValidTokenAcceptsStatelessInstallationTokenFormat(t *testing.T) {
	// GitHub's newer stateless installation-token format is not fixed at
	// the historical 40-character length.
	token := "ghs_12345_JWT." + strings.Repeat("aB9_-", 80)
	if len(token) == 40 {
		t.Fatal("test token unexpectedly has historical fixed length")
	}
	if !validToken(token) {
		t.Fatal("variable-length stateless installation token was rejected")
	}
	if validToken(strings.Repeat("a", maxTokenLength+1)) {
		t.Fatal("installation token above the hard size ceiling was accepted")
	}
}

func TestTokenSourceRejectsInvalidNamesWithoutHTTP(t *testing.T) {
	key, keyPEM := testKeyPEM(t)
	calls := atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	source, err := New("12345", 777, keyPEM, server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{"../owner", "repo"}, {"owner", "../repo"}, {"bad owner", "repo"}} {
		if _, err := source.InstallationToken(context.Background(), pair[0], pair[1]); err == nil {
			t.Errorf("accepted invalid repository selector %q/%q", pair[0], pair[1])
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("HTTP requests made for invalid names: %d", calls.Load())
	}
	_ = key
}

func TestTokenSourceRedirectIsNotFollowed(t *testing.T) {
	key, keyPEM := testKeyPEM(t)
	var destinationHits atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { destinationHits.Add(1) }))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, http.StatusFound) }))
	defer origin.Close()
	source, err := New("12345", 777, keyPEM, origin.Client(), origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.InstallationToken(context.Background(), "acme", "sample"); err == nil {
		t.Fatal("redirect unexpectedly accepted")
	}
	if destinationHits.Load() != 0 {
		t.Fatal("App JWT was forwarded to redirected destination")
	}
	_ = key
}
