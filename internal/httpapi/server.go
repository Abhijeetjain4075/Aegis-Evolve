// Package httpapi exposes the native Aegis HTTP boundary. It deliberately
// mounts only health and verified GitHub webhook intake until authentication,
// tenant authorization and consent routes are implemented.
package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/abhijeetjain4075/aegis-evolve/internal/githubwebhook"
)

type Server struct {
	db  *sql.DB
	mux *http.ServeMux
}

func New(db *sql.DB, webhookSecret []byte) (*Server, error) {
	if db == nil {
		return nil, errors.New("HTTP API database is required")
	}
	webhookStore, err := githubwebhook.NewSQLStore(db)
	if err != nil {
		return nil, err
	}
	webhookHandler, err := githubwebhook.NewHandler(webhookSecret, webhookStore)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	server := &Server{db: db, mux: mux}
	mux.Handle("/webhooks/github", webhookHandler)
	mux.HandleFunc("/livez", server.livez)
	mux.HandleFunc("/readyz", server.readyz)
	return server, nil
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) livez(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("alive\n"))
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.db.PingContext(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	var inboxReady bool
	if err := s.db.QueryRowContext(ctx, `SELECT to_regclass('public.aegis_github_webhook_inbox') IS NOT NULL`).Scan(&inboxReady); err != nil || !inboxReady {
		http.Error(w, "webhook inbox schema unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready\n"))
}

// HTTPServer applies bounded transport timeouts and header size. TLS must be
// terminated by a trusted HTTPS ingress; the application must not be exposed
// directly to the public network without that boundary.
func HTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}
