package nat

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWebSocketMuxIsolated(t *testing.T) {
	mux := newWebSocketMux(nil, nil)
	if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, "/ws", nil)); pattern == "" {
		t.Fatal("WebSocket mux is missing /ws")
	}
	for _, path := range []string{"/debug/pprof/", "/debug/pprof/goroutine"} {
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		if res.Code != http.StatusNotFound {
			t.Errorf("WebSocket mux %s status = %d, want 404", path, res.Code)
		}
	}
}
