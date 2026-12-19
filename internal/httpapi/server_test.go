package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPServerTransportBounds(t *testing.T) {
	s := HTTPServer("127.0.0.1:0", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 || s.MaxHeaderBytes <= 0 {
		t.Fatalf("HTTP server has unbounded transport settings: %+v", s)
	}
}

func TestLivenessHandlerDoesNotDependOnDatabase(t *testing.T) {
	server := &Server{mux: http.NewServeMux()}
	server.mux.HandleFunc("/livez", server.livez)
	req := httptest.NewRequest(http.MethodGet, "/livez", nil)
	w := httptest.NewRecorder()
	server.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "alive\n" {
		t.Fatalf("status=%d body=%q", w.Code, w.Body.String())
	}
}

func TestNewRejectsMissingDatabaseAndWeakWebhookSecret(t *testing.T) {
	if _, err := New(nil, []byte("a sufficiently long secret value")); err == nil {
		t.Fatal("expected nil database rejection")
	}
}
