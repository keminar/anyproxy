package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPprofListenAddr(t *testing.T) {
	for input, want := range map[string]string{
		"5001":       "127.0.0.1:5001",
		":5001":      "127.0.0.1:5001",
		"[::1]:5001": "[::1]:5001",
	} {
		got, err := pprofListenAddr(input)
		if err != nil || got != want {
			t.Errorf("pprofListenAddr(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
}

func TestPprofMuxIsolated(t *testing.T) {
	mux := newPprofMux()
	if _, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil)); pattern == "" {
		t.Fatal("diagnostic mux is missing pprof")
	}
	res := httptest.NewRecorder()
	mux.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/ws", nil))
	if res.Code != http.StatusNotFound {
		t.Fatalf("diagnostic mux /ws status = %d, want 404", res.Code)
	}
}
