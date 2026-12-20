package main

import (
	"net/http/httptest"
	"testing"
)

func TestWebIntelValidation(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		status       int
	}{{"POST", "/api/web-intelligence", 405}, {"GET", "/api/web-intelligence?range=bad", 400}, {"GET", "/api/web-intelligence?source=bad", 400}} {
		w := httptest.NewRecorder()
		backendRoutes().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status {
			t.Errorf("%s: got %d want %d", tc.path, w.Code, tc.status)
		}
	}
}
