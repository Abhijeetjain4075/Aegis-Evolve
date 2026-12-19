// Package githubwebhook verifies and durably records GitHub App lifecycle
// webhooks. It never treats an unverified event as authorization evidence.
package githubwebhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
)

const MaxBodyBytes int64 = 25_000_000
const maxConcurrentRequests = 4

var ErrInvalidSignature = errors.New("invalid GitHub webhook signature")
var ErrInvalidDelivery = errors.New("invalid GitHub webhook delivery")
var ErrUnsupportedEvent = errors.New("unsupported GitHub webhook event")
var ErrDeliveryConflict = errors.New("GitHub webhook delivery ID was reused with different content")

type Delivery struct {
	ID                  string
	Event               string
	Action              string
	InstallationID      int64
	RepositoriesCurrent []int64
	RepositoriesAdded   []int64
	RepositoriesRemoved []int64
	RepositorySelection string
	PayloadSHA256       string
}

type Store interface {
	Record(context.Context, Delivery) (inserted bool, err error)
}

type SQLStore struct{ db *sql.DB }

func NewSQLStore(db *sql.DB) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("GitHub webhook database is required")
	}
	return &SQLStore{db: db}, nil
}

func (s *SQLStore) Record(ctx context.Context, delivery Delivery) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("GitHub webhook store is not configured")
	}
	current, err := json.Marshal(delivery.RepositoriesCurrent)
	if err != nil {
		return false, fmt.Errorf("encode current repository IDs: %w", err)
	}
	added, err := json.Marshal(delivery.RepositoriesAdded)
	if err != nil {
		return false, fmt.Errorf("encode added repository IDs: %w", err)
	}
	removed, err := json.Marshal(delivery.RepositoriesRemoved)
	if err != nil {
		return false, fmt.Errorf("encode removed repository IDs: %w", err)
	}
	var inserted string
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO aegis_github_webhook_inbox
			(delivery_id, event_name, action, installation_id, repositories_current, repositories_added, repositories_removed, repository_selection, payload_sha256)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7::jsonb, NULLIF($8, ''), $9)
		ON CONFLICT (delivery_id) DO NOTHING
		RETURNING delivery_id
	`, delivery.ID, delivery.Event, delivery.Action, delivery.InstallationID, string(current), string(added), string(removed), delivery.RepositorySelection, delivery.PayloadSHA256).Scan(&inserted)
	if errors.Is(err, sql.ErrNoRows) {
		var existingEvent, existingAction, existingDigest string
		var existingSelection sql.NullString
		var existingInstallationID int64
		var existingCurrentJSON, existingAddedJSON, existingRemovedJSON []byte
		if err := s.db.QueryRowContext(ctx, `
			SELECT event_name, action, installation_id, repositories_current, repositories_added, repositories_removed, repository_selection, payload_sha256
			FROM aegis_github_webhook_inbox WHERE delivery_id = $1
		`, delivery.ID).Scan(&existingEvent, &existingAction, &existingInstallationID, &existingCurrentJSON, &existingAddedJSON, &existingRemovedJSON, &existingSelection, &existingDigest); err != nil {
			return false, fmt.Errorf("verify duplicate GitHub webhook delivery: %w", err)
		}
		var existingCurrent, existingAdded, existingRemoved []int64
		if err := json.Unmarshal(existingCurrentJSON, &existingCurrent); err != nil {
			return false, fmt.Errorf("decode existing current repository IDs: %w", err)
		}
		if err := json.Unmarshal(existingAddedJSON, &existingAdded); err != nil {
			return false, fmt.Errorf("decode existing added repository IDs: %w", err)
		}
		if err := json.Unmarshal(existingRemovedJSON, &existingRemoved); err != nil {
			return false, fmt.Errorf("decode existing removed repository IDs: %w", err)
		}
		if existingEvent != delivery.Event || existingAction != delivery.Action || existingInstallationID != delivery.InstallationID || existingDigest != delivery.PayloadSHA256 || existingSelection.String != delivery.RepositorySelection || !equalIDs(existingCurrent, delivery.RepositoriesCurrent) || !equalIDs(existingAdded, delivery.RepositoriesAdded) || !equalIDs(existingRemoved, delivery.RepositoriesRemoved) {
			return false, ErrDeliveryConflict
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("persist GitHub webhook delivery: %w", err)
	}
	return true, nil
}

type Handler struct {
	secret    []byte
	store     Store
	semaphore chan struct{}
}

func NewHandler(secret []byte, store Store) (*Handler, error) {
	if len(secret) < 32 {
		return nil, errors.New("GitHub webhook secret must contain at least 32 bytes")
	}
	if store == nil {
		return nil, errors.New("GitHub webhook store is required")
	}
	return &Handler{secret: append([]byte(nil), secret...), store: store, semaphore: make(chan struct{}, maxConcurrentRequests)}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.store == nil || len(h.secret) < 32 || h.semaphore == nil {
		http.Error(w, "webhook intake unavailable", http.StatusServiceUnavailable)
		return
	}
	select {
	case h.semaphore <- struct{}{}:
		defer func() { <-h.semaphore }()
	default:
		http.Error(w, "webhook intake is busy", http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if mediaType != "application/json" {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "webhook payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid webhook body", http.StatusBadRequest)
		return
	}
	if !VerifySignature(h.secret, body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "invalid webhook signature", http.StatusUnauthorized)
		return
	}
	eventName := strings.TrimSpace(r.Header.Get("X-GitHub-Event"))
	if eventName == "" {
		http.Error(w, "missing webhook event type", http.StatusBadRequest)
		return
	}
	deliveryID := strings.TrimSpace(r.Header.Get("X-GitHub-Delivery"))
	if !validDeliveryID(deliveryID) {
		http.Error(w, "invalid webhook delivery ID", http.StatusBadRequest)
		return
	}
	event, err := normalizeEvent(deliveryID, eventName, body)
	if errors.Is(err, ErrUnsupportedEvent) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		http.Error(w, "invalid webhook event", http.StatusBadRequest)
		return
	}
	digest := sha256.Sum256(body)
	event.PayloadSHA256 = hex.EncodeToString(digest[:])
	inserted, err := h.store.Record(r.Context(), event)
	if errors.Is(err, ErrDeliveryConflict) {
		http.Error(w, "webhook delivery ID conflict", http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, "webhook persistence unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if inserted {
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"status":"accepted"}`)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = io.WriteString(w, `{"status":"duplicate"}`)
}

func VerifySignature(secret, body []byte, header string) bool {
	if len(secret) < 32 || len(header) != len("sha256=")+sha256.Size*2 || !strings.HasPrefix(header, "sha256=") {
		return false
	}
	provided, err := hex.DecodeString(strings.TrimPrefix(header, "sha256="))
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	expected := mac.Sum(nil)
	return subtle.ConstantTimeCompare(provided, expected) == 1
}

func validDeliveryID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for i, r := range value {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

type repository struct {
	ID int64 `json:"id"`
}

type payload struct {
	Action       string `json:"action"`
	Installation struct {
		ID                  int64  `json:"id"`
		RepositorySelection string `json:"repository_selection"`
	} `json:"installation"`
	Repositories        []repository `json:"repositories"`
	Added               []repository `json:"repositories_added"`
	Removed             []repository `json:"repositories_removed"`
	RepositorySelection string       `json:"repository_selection"`
}

func normalizeEvent(deliveryID, eventName string, body []byte) (Delivery, error) {
	if eventName != "installation" && eventName != "installation_repositories" {
		return Delivery{}, ErrUnsupportedEvent
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	var p payload
	if err := decoder.Decode(&p); err != nil {
		return Delivery{}, fmt.Errorf("decode webhook payload: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Delivery{}, errors.New("webhook payload must contain exactly one JSON value")
	}
	if p.Installation.ID <= 0 || !validAction(p.Action) {
		return Delivery{}, errors.New("missing installation ID or invalid action")
	}
	selection := p.RepositorySelection
	if selection == "" {
		selection = p.Installation.RepositorySelection
	}
	if eventName == "installation" && !oneOf(p.Action, "created", "deleted", "suspend", "unsuspend", "new_permissions_accepted") {
		return Delivery{}, errors.New("unsupported installation action")
	}
	if eventName == "installation_repositories" && (!oneOf(p.Action, "added", "removed") || !oneOf(selection, "all", "selected")) {
		return Delivery{}, errors.New("invalid installation repository action or selection")
	}
	if len(p.Repositories)+len(p.Added)+len(p.Removed) > 10000 {
		return Delivery{}, errors.New("too many repository IDs in webhook")
	}
	convert := func(items []repository) ([]int64, error) {
		ids := make([]int64, 0, len(items))
		for _, item := range items {
			if item.ID <= 0 {
				return nil, errors.New("invalid repository ID in webhook")
			}
			ids = append(ids, item.ID)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for i := 1; i < len(ids); i++ {
			if ids[i-1] == ids[i] {
				return nil, errors.New("duplicate repository ID in webhook")
			}
		}
		return ids, nil
	}
	current, err := convert(p.Repositories)
	if err != nil {
		return Delivery{}, err
	}
	added, err := convert(p.Added)
	if err != nil {
		return Delivery{}, err
	}
	removed, err := convert(p.Removed)
	if err != nil {
		return Delivery{}, err
	}
	for _, id := range added {
		for _, removedID := range removed {
			if id == removedID {
				return Delivery{}, errors.New("repository cannot be both added and removed in one delivery")
			}
		}
	}
	return Delivery{ID: deliveryID, Event: eventName, Action: p.Action, InstallationID: p.Installation.ID, RepositoriesCurrent: current, RepositoriesAdded: added, RepositoriesRemoved: removed, RepositorySelection: selection}, nil
}

func equalIDs(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validAction(value string) bool {
	if value == "" || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_') {
			return false
		}
	}
	return true
}
