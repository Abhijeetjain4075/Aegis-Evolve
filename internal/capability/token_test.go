package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

func fixture(t *testing.T, now time.Time) (ed25519.PrivateKey, ed25519.PublicKey, Claims) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jti, err := NewJTI()
	if err != nil {
		t.Fatal(err)
	}
	unix := now.Unix()
	claims := Claims{
		Version: Version, Issuer: "aegis-control-plane", Audience: "patch-worker",
		TenantID: "tenant-123", RepositoryID: "1502294273", BaseCommit: commit,
		PolicyVersion: "policy-v1", Operations: []string{"patch.propose", "verification.run"},
		PathPrefixes: []string{"src"}, IssuedAt: unix, NotBefore: unix,
		ExpiresAt: unix + 600, JTI: jti, MaxFiles: 2, MaxBytes: 1024,
	}
	return privateKey, publicKey, claims
}

func TestMintVerifyAndScope(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, publicKey, claims := fixture(t, now)
	token, err := Mint(privateKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(token, publicKey, "patch-worker", now)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{Issuer: "aegis-control-plane", Audience: "patch-worker", TenantID: claims.TenantID, RepositoryID: claims.RepositoryID, BaseCommit: claims.BaseCommit, PolicyVersion: claims.PolicyVersion}
	if _, err := VerifyBound(token, publicKey, binding, now); err != nil {
		t.Fatal(err)
	}
	if !verified.Allows("patch.propose", "src/main.go") {
		t.Fatal("expected in-scope patch operation")
	}
	if verified.Allows("delivery.open_pr", "src/main.go") {
		t.Fatal("unexpected operation authority")
	}
	if verified.Allows("patch.propose", "src-evil/main.go") {
		t.Fatal("path-prefix boundary bypass")
	}
	if verified.Allows("patch.propose", "../secret") {
		t.Fatal("unsafe path accepted")
	}
	if !verified.AllowsBatch("patch.propose", []string{"src/main.go", "src/util.go"}, 512) {
		t.Fatal("valid bounded batch rejected")
	}
	if verified.AllowsBatch("patch.propose", []string{"src/main.go", "src/util.go", "src/extra.go"}, 512) {
		t.Fatal("batch above MaxFiles accepted")
	}
	if verified.AllowsBatch("patch.propose", []string{"src/main.go"}, 1025) {
		t.Fatal("batch above MaxBytes accepted")
	}
	if verified.AllowsBatch("patch.propose", []string{"src/main.go", "src/main.go"}, 10) {
		t.Fatal("duplicate path batch accepted")
	}
}

func TestVerifyRejectsTamperingAndWrongAudience(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, publicKey, claims := fixture(t, now)
	token, err := Mint(privateKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	last := parts[0][len(parts[0])-1]
	if last == 'A' {
		parts[0] = parts[0][:len(parts[0])-1] + "B"
	} else {
		parts[0] = parts[0][:len(parts[0])-1] + "A"
	}
	if _, err := Verify(strings.Join(parts, "."), publicKey, "patch-worker", now); err == nil {
		t.Fatal("tampered token accepted")
	}
	token, err = Mint(privateKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, publicKey, "delivery-controller", now); err == nil {
		t.Fatal("wrong audience accepted")
	}
	binding := Binding{Issuer: "aegis-control-plane", Audience: "patch-worker", TenantID: claims.TenantID, RepositoryID: claims.RepositoryID, BaseCommit: claims.BaseCommit, PolicyVersion: claims.PolicyVersion}
	binding.Issuer = "different-control-plane"
	if _, err := VerifyBound(token, publicKey, binding, now); err == nil {
		t.Fatal("wrong issuer binding accepted")
	}
	binding.Issuer = "aegis-control-plane"
	binding.TenantID = "another-tenant"
	if _, err := VerifyBound(token, publicKey, binding, now); err == nil {
		t.Fatal("cross-tenant capability accepted")
	}
	binding.TenantID = claims.TenantID
	binding.RepositoryID = "99999"
	if _, err := VerifyBound(token, publicKey, binding, now); err == nil {
		t.Fatal("wrong repository binding accepted")
	}
	binding.RepositoryID = claims.RepositoryID
	binding.BaseCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, err := VerifyBound(token, publicKey, binding, now); err == nil {
		t.Fatal("wrong base commit binding accepted")
	}
	binding.BaseCommit = claims.BaseCommit
	binding.PolicyVersion = "policy-v2"
	if _, err := VerifyBound(token, publicKey, binding, now); err == nil {
		t.Fatal("wrong policy binding accepted")
	}
}

func TestVerifyRejectsExpiredAndInvalidTTL(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, publicKey, claims := fixture(t, now)
	token, err := Mint(privateKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, publicKey, "patch-worker", now.Add(11*time.Minute)); err == nil {
		t.Fatal("expired token accepted")
	}
	claims.ExpiresAt = claims.IssuedAt + int64(MaxTTL/time.Second) + 1
	if _, err := Mint(privateKey, claims); err == nil {
		t.Fatal("overlong token TTL accepted")
	}
}

func TestVerifyAndConsumeRejectsReplay(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, publicKey, claims := fixture(t, now)
	token, err := Mint(privateKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	guard := NewMemoryReplayGuard()
	binding := Binding{Issuer: "aegis-control-plane", Audience: "patch-worker", TenantID: claims.TenantID, RepositoryID: claims.RepositoryID, BaseCommit: claims.BaseCommit, PolicyVersion: claims.PolicyVersion}
	if _, err := VerifyAndConsume(token, publicKey, binding, now, guard); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAndConsume(token, publicKey, binding, now, guard); err == nil {
		t.Fatal("replayed token accepted")
	}
}

func TestVerifyRejectsFutureNotBefore(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, publicKey, claims := fixture(t, now)
	claims.NotBefore = now.Unix() + 1
	token, err := Mint(privateKey, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(token, publicKey, "patch-worker", now); err == nil {
		t.Fatal("future capability accepted")
	}
}

func TestZeroValueMemoryReplayGuard(t *testing.T) {
	var guard MemoryReplayGuard
	if err := guard.Consume("jti-zero-value", 200, 100); err != nil {
		t.Fatal(err)
	}
	if err := guard.Consume("jti-zero-value", 200, 100); err == nil {
		t.Fatal("zero-value replay guard accepted duplicate token")
	}
}

func TestMintRejectsWildcardAndNonCanonicalRepositoryScope(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, _, claims := fixture(t, now)
	claims.PathPrefixes = []string{"*"}
	if _, err := Mint(privateKey, claims); err == nil {
		t.Fatal("wildcard path scope accepted")
	}
	claims.PathPrefixes = []string{"src"}
	claims.RepositoryID = "0123"
	if _, err := Mint(privateKey, claims); err == nil {
		t.Fatal("non-canonical repository ID accepted")
	}
}

func FuzzVerify(f *testing.F) {
	for _, seed := range []string{"", ".", "a.b", "not-a-token", "eyJ2IjoxfQ.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		f.Add(seed)
	}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, token string) {
		if len(token) > MaxTokenBytes*2 {
			return
		}
		_, _ = Verify(token, publicKey, "patch-worker", time.Unix(1800000000, 0))
	})
}

func TestMintCanonicalizesCallerOrdering(t *testing.T) {
	now := time.Unix(1800000000, 0)
	privateKey, _, claims := fixture(t, now)
	claims.Operations = []string{"verification.run", "patch.propose"}
	if _, err := Mint(privateKey, claims); err != nil {
		t.Fatalf("Mint should canonicalize caller order: %v", err)
	}
}
