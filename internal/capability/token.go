// Package capability issues and verifies short-lived, narrowly scoped Ed25519 capabilities.
package capability

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abhijeetjain4075/aegis-evolve/internal/repopath"
)

const (
	Version       = 1
	MaxTokenBytes = 16 << 10
	MaxTTL        = 15 * time.Minute
	MaxFiles      = 100
	MaxBytes      = 2 << 20
)

type Claims struct {
	Version       int      `json:"v"`
	Issuer        string   `json:"iss"`
	Audience      string   `json:"aud"`
	TenantID      string   `json:"tenant_id"`
	RepositoryID  string   `json:"repository_id"`
	BaseCommit    string   `json:"base_commit"`
	PolicyVersion string   `json:"policy_version"`
	Operations    []string `json:"operations"`
	PathPrefixes  []string `json:"path_prefixes"`
	IssuedAt      int64    `json:"iat"`
	NotBefore     int64    `json:"nbf"`
	ExpiresAt     int64    `json:"exp"`
	JTI           string   `json:"jti"`
	MaxFiles      int      `json:"max_files"`
	MaxBytes      int64    `json:"max_bytes"`
}

type Binding struct {
	Issuer        string
	Audience      string
	TenantID      string
	RepositoryID  string
	BaseCommit    string
	PolicyVersion string
}

type ReplayGuard interface {
	Consume(jti string, expiresAt int64, now int64) error
}

type ContextReplayGuard interface {
	ConsumeContext(ctx context.Context, jti string, expiresAt int64, now int64) error
}

// MemoryReplayGuard is a single-process reference implementation, not a distributed production replay store.
type MemoryReplayGuard struct {
	mu       sync.Mutex
	consumed map[string]int64
}

func NewMemoryReplayGuard() *MemoryReplayGuard {
	return &MemoryReplayGuard{consumed: make(map[string]int64)}
}

func (g *MemoryReplayGuard) Consume(jti string, expiresAt int64, now int64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.consumed == nil {
		g.consumed = make(map[string]int64)
	}
	for key, expiry := range g.consumed {
		if expiry <= now {
			delete(g.consumed, key)
		}
	}
	if jti == "" || expiresAt <= now {
		return fmt.Errorf("invalid replay-guard input")
	}
	if _, exists := g.consumed[jti]; exists {
		return fmt.Errorf("capability has already been consumed")
	}
	g.consumed[jti] = expiresAt
	return nil
}

func (g *MemoryReplayGuard) ConsumeContext(ctx context.Context, jti string, expiresAt int64, now int64) error {
	if ctx == nil {
		return fmt.Errorf("context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return g.Consume(jti, expiresAt, now)
}

func NewJTI() (string, error) {
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random[:]), nil
}

func Mint(privateKey ed25519.PrivateKey, claims Claims) (string, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid Ed25519 private key")
	}
	claims.Operations = append([]string(nil), claims.Operations...)
	claims.PathPrefixes = append([]string(nil), claims.PathPrefixes...)
	sort.Strings(claims.Operations)
	sort.Strings(claims.PathPrefixes)
	if err := validateClaims(claims); err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	if len(payload) > MaxTokenBytes {
		return "", fmt.Errorf("capability payload too large")
	}
	signature := ed25519.Sign(privateKey, payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func Verify(token string, publicKey ed25519.PublicKey, audience string, now time.Time) (Claims, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return Claims{}, fmt.Errorf("invalid Ed25519 public key")
	}
	if len(token) == 0 || len(token) > MaxTokenBytes*2 {
		return Claims{}, fmt.Errorf("invalid capability length")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return Claims{}, fmt.Errorf("malformed capability")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(payload) > MaxTokenBytes {
		return Claims{}, fmt.Errorf("malformed capability payload")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Claims{}, fmt.Errorf("malformed capability signature")
	}
	if !ed25519.Verify(publicKey, payload, signature) {
		return Claims{}, fmt.Errorf("invalid capability signature")
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var claims Claims
	if err := decoder.Decode(&claims); err != nil {
		return Claims{}, fmt.Errorf("invalid capability claims: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return Claims{}, err
	}
	if err := validateClaims(claims); err != nil {
		return Claims{}, err
	}
	canonical, err := json.Marshal(claims)
	if err != nil || !bytes.Equal(payload, canonical) {
		return Claims{}, fmt.Errorf("non-canonical capability payload")
	}
	if claims.Audience != audience {
		return Claims{}, fmt.Errorf("capability audience mismatch")
	}
	unix := now.Unix()
	if unix < claims.NotBefore {
		return Claims{}, fmt.Errorf("capability is not active yet")
	}
	if unix >= claims.ExpiresAt {
		return Claims{}, fmt.Errorf("capability has expired")
	}
	return claims, nil
}

// VerifyBound validates signature/time and binds the token to the exact job context.
// Call this at every worker boundary; signature validity alone is not authorization.
func VerifyBound(token string, publicKey ed25519.PublicKey, expected Binding, now time.Time) (Claims, error) {
	if !validText(expected.Issuer, 128) || !validText(expected.Audience, 128) || !validText(expected.TenantID, 128) ||
		!validRepositoryID(expected.RepositoryID) || !validCommit(expected.BaseCommit) ||
		expected.BaseCommit != strings.ToLower(expected.BaseCommit) || !validText(expected.PolicyVersion, 64) {
		return Claims{}, fmt.Errorf("invalid expected capability binding")
	}
	claims, err := Verify(token, publicKey, expected.Audience, now)
	if err != nil {
		return Claims{}, err
	}
	if claims.Issuer != expected.Issuer || claims.TenantID != expected.TenantID || claims.RepositoryID != expected.RepositoryID ||
		claims.BaseCommit != expected.BaseCommit || claims.PolicyVersion != expected.PolicyVersion {
		return Claims{}, fmt.Errorf("capability job binding mismatch")
	}
	return claims, nil
}

func VerifyAndConsume(token string, publicKey ed25519.PublicKey, expected Binding, now time.Time, guard ReplayGuard) (Claims, error) {
	if guard == nil {
		return Claims{}, fmt.Errorf("replay guard is required")
	}
	claims, err := VerifyBound(token, publicKey, expected, now)
	if err != nil {
		return Claims{}, err
	}
	if err := guard.Consume(claims.JTI, claims.ExpiresAt, now.Unix()); err != nil {
		return Claims{}, err
	}
	return claims, nil
}

// VerifyAndConsumeContext is the request-scoped form for durable guards. It
// propagates cancellation/deadlines to the database serialization point.
func VerifyAndConsumeContext(ctx context.Context, token string, publicKey ed25519.PublicKey, expected Binding, now time.Time, guard ContextReplayGuard) (Claims, error) {
	if ctx == nil || guard == nil {
		return Claims{}, fmt.Errorf("context and replay guard are required")
	}
	claims, err := VerifyBound(token, publicKey, expected, now)
	if err != nil {
		return Claims{}, err
	}
	if err := guard.ConsumeContext(ctx, claims.JTI, claims.ExpiresAt, now.Unix()); err != nil {
		return Claims{}, err
	}
	return claims, nil
}

func (c Claims) Allows(operation, repositoryPath string) bool {
	if !contains(c.Operations, operation) || repopath.Validate(repositoryPath) != nil {
		return false
	}
	for _, prefix := range c.PathPrefixes {
		if repositoryPath == prefix || strings.HasPrefix(repositoryPath, prefix+"/") {
			return true
		}
	}
	return false
}

// AllowsBatch applies operation, path, file-count and total-byte limits to a proposed
// batch. Callers must still pass the same change set through the independent policy engine.
func (c Claims) AllowsBatch(operation string, paths []string, totalBytes int64) bool {
	if len(paths) == 0 || len(paths) > c.MaxFiles || totalBytes < 0 || totalBytes > c.MaxBytes {
		return false
	}
	if repopath.ValidateSet(paths) != nil {
		return false
	}
	for _, repositoryPath := range paths {
		if !c.Allows(operation, repositoryPath) {
			return false
		}
	}
	return true
}

func validateClaims(c Claims) error {
	if c.Version != Version || !validText(c.Issuer, 128) || !validText(c.Audience, 128) ||
		!validText(c.TenantID, 128) || !validRepositoryID(c.RepositoryID) ||
		!validText(c.BaseCommit, 64) || !validText(c.PolicyVersion, 64) || !validText(c.JTI, 128) {
		return fmt.Errorf("invalid required capability claim")
	}
	if !validCommit(c.BaseCommit) || c.BaseCommit != strings.ToLower(c.BaseCommit) {
		return fmt.Errorf("invalid or non-canonical base commit")
	}
	if c.IssuedAt <= 0 || c.NotBefore < c.IssuedAt || c.ExpiresAt <= c.NotBefore ||
		c.ExpiresAt-c.IssuedAt > int64(MaxTTL/time.Second) {
		return fmt.Errorf("invalid capability time window")
	}
	if c.MaxFiles < 1 || c.MaxFiles > MaxFiles || c.MaxBytes < 1 || c.MaxBytes > MaxBytes {
		return fmt.Errorf("capability resource scope exceeds hard limits")
	}
	if len(c.Operations) == 0 || len(c.Operations) > 8 {
		return fmt.Errorf("invalid operation scope")
	}
	allowed := map[string]bool{"repository.read": true, "patch.propose": true, "verification.run": true, "delivery.open_pr": true}
	for i, operation := range c.Operations {
		if !allowed[operation] || (i > 0 && c.Operations[i-1] >= operation) {
			return fmt.Errorf("invalid, duplicate or unsorted operation scope")
		}
	}
	if len(c.PathPrefixes) == 0 || len(c.PathPrefixes) > 32 {
		return fmt.Errorf("invalid path scope")
	}
	for i, prefix := range c.PathPrefixes {
		if err := repopath.Validate(prefix); err != nil {
			return fmt.Errorf("invalid path prefix: %w", err)
		}
		if i > 0 && c.PathPrefixes[i-1] >= prefix {
			return fmt.Errorf("duplicate or unsorted path prefixes")
		}
	}
	return nil
}

func validText(value string, max int) bool {
	if value == "" || len(value) > max || strings.TrimSpace(value) != value {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func validRepositoryID(value string) bool {
	if len(value) == 0 || len(value) > 32 || value[0] == '0' {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}

func validCommit(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("unexpected trailing capability data")
	}
	return nil
}
