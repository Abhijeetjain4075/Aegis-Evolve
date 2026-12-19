package githubwebhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type memoryStore struct {
	deliveries map[string]Delivery
	fail       bool
}

func (s *memoryStore) Record(_ context.Context, d Delivery) (bool, error) {
	if s.fail {
		return false, fmt.Errorf("store unavailable")
	}
	if s.deliveries == nil {
		s.deliveries = make(map[string]Delivery)
	}
	if old, ok := s.deliveries[d.ID]; ok {
		if old.Event != d.Event || old.Action != d.Action || old.InstallationID != d.InstallationID || old.RepositorySelection != d.RepositorySelection || old.PayloadSHA256 != d.PayloadSHA256 || !equalIDs(old.RepositoriesCurrent, d.RepositoriesCurrent) || !equalIDs(old.RepositoriesAdded, d.RepositoriesAdded) || !equalIDs(old.RepositoriesRemoved, d.RepositoriesRemoved) {
			return false, ErrDeliveryConflict
		}
		return false, nil
	}
	s.deliveries[d.ID] = d
	return true, nil
}

func signed(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifySignature(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	body := []byte(`{"action":"created"}`)
	if !VerifySignature(secret, body, signed(secret, body)) {
		t.Fatal("valid signature rejected")
	}
	for _, signature := range []string{"", "sha1=abcd", "sha256=xyz", signed(secret, []byte("tampered"))} {
		if VerifySignature(secret, body, signature) {
			t.Fatalf("invalid signature accepted: %q", signature)
		}
	}
	if VerifySignature([]byte("short"), body, signed(secret, body)) {
		t.Fatal("short secret accepted")
	}
}

func TestNormalizeEventAndRepositoryIDs(t *testing.T) {
	body := []byte(`{"action":"removed","installation":{"id":42},"repository_selection":"selected","repositories_added":[{"id":9}],"repositories_removed":[{"id":3}]}`)
	got, err := normalizeEvent("delivery-1", "installation_repositories", body)
	if err != nil {
		t.Fatal(err)
	}
	if got.InstallationID != 42 || got.Action != "removed" || len(got.RepositoriesAdded) != 1 || got.RepositoriesAdded[0] != 9 || len(got.RepositoriesRemoved) != 1 || got.RepositoriesRemoved[0] != 3 || got.RepositorySelection != "selected" {
		t.Fatalf("unexpected normalized event: %+v", got)
	}
}

func TestNormalizeEventRejectsMalformedOrAmbiguousPayload(t *testing.T) {
	cases := []struct{ name, event, body string }{
		{"invalid json", "installation", "{"},
		{"trailing JSON", "installation", `{"action":"created","installation":{"id":42}} {}`},
		{"missing installation", "installation", `{"action":"created"}`},
		{"invalid action", "installation", `{"action":"bad action","installation":{"id":42}}`},
		{"zero repository", "installation_repositories", `{"action":"added","installation":{"id":42},"repository_selection":"selected","repositories_added":[{"id":0}]}`},
		{"duplicate repository", "installation_repositories", `{"action":"added","installation":{"id":42},"repository_selection":"selected","repositories_added":[{"id":1}],"repositories_removed":[{"id":1}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := normalizeEvent("d1", tc.event, []byte(tc.body)); err == nil {
				t.Fatal("invalid payload accepted")
			}
		})
	}
}

func TestHandlerPersistsAndDeduplicatesVerifiedDelivery(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	body := []byte(`{"action":"created","installation":{"id":42}}`)
	store := &memoryStore{}
	h, err := NewHandler(secret, store)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{`"accepted"`, `"duplicate"`} {
		req := httptest.NewRequest(http.MethodPost, "/webhooks/github", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Hub-Signature-256", signed(secret, body))
		req.Header.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
		req.Header.Set("X-GitHub-Event", "installation")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("attempt %d: status=%d body=%q", i, w.Code, w.Body.String())
		}
	}
	if len(store.deliveries) != 1 {
		t.Fatalf("stored %d deliveries, want 1", len(store.deliveries))
	}
}

func TestMemoryStoreRejectsDeliveryIDReuseWithDifferentContent(t *testing.T) {
	store := &memoryStore{}
	first := Delivery{ID: "72d3162e-cc78-11e3-81ab-4c9367dc0958", Event: "installation", Action: "created", InstallationID: 42, RepositoriesCurrent: []int64{1}, PayloadSHA256: strings.Repeat("a", 64)}
	if inserted, err := store.Record(context.Background(), first); err != nil || !inserted {
		t.Fatalf("first insert: inserted=%v err=%v", inserted, err)
	}
	second := first
	second.PayloadSHA256 = strings.Repeat("b", 64)
	if _, err := store.Record(context.Background(), second); !errors.Is(err, ErrDeliveryConflict) {
		t.Fatalf("got %v, want delivery conflict", err)
	}
}

func TestHandlerRejectsInvalidSignatureAndDoesNotPersist(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	store := &memoryStore{}
	h, _ := NewHandler(secret, store)
	body := []byte(`{"action":"created","installation":{"id":42}}`)
	req := httptest.NewRequest(http.MethodPost, "/webhooks/github", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hub-Signature-256", "sha256="+strings.Repeat("0", 64))
	req.Header.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
	req.Header.Set("X-GitHub-Event", "installation")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || len(store.deliveries) != 0 {
		t.Fatalf("status=%d stored=%d", w.Code, len(store.deliveries))
	}
}

func TestHandlerRequiresPostJSONAndDeliveryID(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	h, _ := NewHandler(secret, &memoryStore{})
	cases := []struct {
		method, contentType, delivery string
		want                          int
	}{
		{http.MethodGet, "application/json", "72d3162e-cc78-11e3-81ab-4c9367dc0958", http.StatusMethodNotAllowed},
		{http.MethodPost, "text/plain", "72d3162e-cc78-11e3-81ab-4c9367dc0958", http.StatusUnsupportedMediaType},
		{http.MethodPost, "application/json", "bad\nvalue", http.StatusBadRequest},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, "/", strings.NewReader(`{"action":"created","installation":{"id":42}}`))
		req.Header.Set("Content-Type", tc.contentType)
		req.Header.Set("X-Hub-Signature-256", signed(secret, []byte(`{"action":"created","installation":{"id":42}}`)))
		req.Header.Set("X-GitHub-Delivery", tc.delivery)
		req.Header.Set("X-GitHub-Event", "installation")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("got status %d, want %d", w.Code, tc.want)
		}
	}
}

func TestHandlerReturnsRetryableFailureWhenStoreUnavailable(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	body := []byte(`{"action":"created","installation":{"id":42}}`)
	store := &memoryStore{fail: true}
	h, _ := NewHandler(secret, store)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hub-Signature-256", signed(secret, body))
	req.Header.Set("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
	req.Header.Set("X-GitHub-Event", "installation")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusServiceUnavailable)
	}
}
