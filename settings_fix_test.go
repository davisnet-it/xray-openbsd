package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFritzHTTPProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login_sid.lua" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<SessionInfo><SID>0000000000000000</SID><Challenge>abc123</Challenge></SessionInfo>`))
	}))
	defer srv.Close()
	ok, detail := probeFritzHTTP(context.Background(), srv.URL)
	if !ok || !strings.Contains(detail, "reachable") {
		t.Fatalf("probe: %v %q", ok, detail)
	}
}

func TestFritzHTTPProbeRejectsUnexpectedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("not XML")) }))
	defer srv.Close()
	if ok, _ := probeFritzHTTP(context.Background(), srv.URL); ok {
		t.Fatal("invalid response accepted")
	}
}

func TestMemoryFromUVM(t *testing.T) {
	used, pct, ok := memoryFromUVM(4096*100, "vm.uvmexp=pagesize=4096, free=25")
	if !ok || used != 4096*75 || pct != 75 {
		t.Fatalf("memory: %d %v %v", used, pct, ok)
	}
	if _, _, ok := memoryFromUVM(4096*100, "no counters"); ok {
		t.Fatal("invalid UVM accepted")
	}
}
