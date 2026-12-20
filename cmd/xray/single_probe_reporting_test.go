package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/davisnet-it/xray-openbsd/internal/webintel"
)

func TestDev7SingleProbeMode(t *testing.T) {
	f := webintel.Finding{
		RuleID: webintel.RuleSensitivePath, Severity: webintel.SeverityMedium,
		ClientIP: "8.8.4.4", Occurrences: 1, FirstSeen: 100, LastSeen: 100,
		Paths: []string{"/synthetic-test"}, VHosts: []string{"private.example"},
	}
	mode, err := parseWebReportMode("on-medium-single\n")
	if err != nil || mode != reportSingleProbe {
		t.Fatalf("new mode not recognized: %q, %v", mode, err)
	}
	for _, m := range []webReportMode{reportOff, reportHighOnly, reportHighAndMedium, mode} {
		if _, ok := reportEligible(f, 100, nil, m); ok != (m == mode) {
			t.Fatalf("unexpected single probe eligibility for %q: %t", m, ok)
		}
	}
	for _, tc := range []struct {
		name string
		test func(webintel.Finding) bool
	}{
		{"allowlist", func(f webintel.Finding) bool {
			_, ok := reportEligible(f, 100, []netip.Prefix{netip.MustParsePrefix("8.8.4.0/24")}, mode)
			return ok
		}},
		{"before activation", func(f webintel.Finding) bool {
			_, ok := reportEligible(f, 101, nil, mode)
			return ok
		}},
		{"private IP", func(f webintel.Finding) bool {
			f.ClientIP = "192.168.1.7"
			_, ok := reportEligible(f, 100, nil, mode)
			return ok
		}},
		{"no path evidence", func(f webintel.Finding) bool {
			f.Paths = nil
			return reportRuleEligible(f, mode)
		}},
		{"CONNECT only", func(f webintel.Finding) bool {
			f.RuleID = webintel.RuleConnectAnomaly
			return reportRuleEligible(f, mode)
		}},
		{"ordinary 404", func(f webintel.Finding) bool {
			f.RuleID = webintel.RuleNotFoundScan
			return reportRuleEligible(f, mode)
		}},
		{"single authentication failure", func(f webintel.Finding) bool {
			f.RuleID = webintel.RuleAuthFailure
			return reportRuleEligible(f, mode)
		}},
		{"below repeated-auth threshold", func(f webintel.Finding) bool {
			f.RuleID = webintel.RuleRepeatedAuth
			f.WindowAuthFailures = 7
			return reportRuleEligible(f, mode)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.test(f) {
				t.Fatal("unexpected report eligibility")
			}
		})
	}

	t.Run("honest private payload", func(t *testing.T) {
		ip := netip.MustParseAddr(f.ClientIP)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			comment := r.Form.Get("comment")
			if r.Method != http.MethodPost || r.Form.Get("ip") != ip.String() ||
				r.Form.Get("categories") != "19" || !strings.Contains(comment, "1 observation at") ||
				strings.Contains(comment, "Repeated") || strings.Contains(comment, f.Paths[0]) ||
				strings.Contains(comment, f.VHosts[0]) {
				t.Errorf("unexpected form: %v", r.Form)
			}
			fmt.Fprintf(w, `{"data":{"ipAddress":%q}}`, ip.String())
		}))
		defer server.Close()
		if _, err := sendWebReport(context.Background(), server.Client(), server.URL, "fake-key", ip, f); err != nil {
			t.Fatal(err)
		}
	})
}
