package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestPreviewExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../xray.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var c XrayConfig
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if err := validateMainConfig(c); err != nil {
		t.Fatal(err)
	}
	if c.ReputationMode != "observe" {
		t.Fatal("example must not enable PF enforcement")
	}
	cases := []struct {
		name string
		change func(*XrayConfig)
	}{
		{"missing monitored IP", func(v *XrayConfig) { v.MonitoredIPv4 = "" }},
		{"invalid monitored IP", func(v *XrayConfig) { v.MonitoredIPv4 = "127.0.0.1" }},
		{"same interface", func(v *XrayConfig) { v.CaptureInterface = v.LANInterface }},
		{"invalid interface", func(v *XrayConfig) { v.CaptureInterface = "-i" }},
		{"invalid network", func(v *XrayConfig) { v.LocalNetworks = []string{"not-a-cidr"} }},
		{"invalid mode", func(v *XrayConfig) { v.ReputationMode = "yes" }},
		{"invalid score", func(v *XrayConfig) { v.ReputationThreshold = 101 }},
		{"invalid quota", func(v *XrayConfig) { v.ReputationDailyLimit = -1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := c
			tc.change(&v)
			if err := validateMainConfig(v); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestPreviewLoopbackHostOrigin(t *testing.T) {
	h := loopbackWebHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		host, origin string
		status int
	}{
		{"127.0.0.1:9091", "", http.StatusNoContent},
		{"localhost:9091", "http://localhost:9091", http.StatusNoContent},
		{"example.com:9091", "", http.StatusForbidden},
		{"127.0.0.1:9091", "https://example.com", http.StatusForbidden},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/", nil)
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("host=%s origin=%s: %d != %d", tc.host, tc.origin, w.Code, tc.status)
		}
	}
}

// This must return before accessing PF or SQLite.
func TestPreviewEnforcementDisabled(t *testing.T) {
	if cfg.ReputationMode == "enforce" {
		t.Fatal("unit test default must not enable enforcement")
	}
	if err := reputationPFEnsureBan("8.8.8.8", 100); err == nil {
		t.Fatal("ban permitted without explicit enforcement")
	}
	if err := reputationPFReconcile(); err == nil {
		t.Fatal("reconcile permitted without explicit enforcement")
	}
}
