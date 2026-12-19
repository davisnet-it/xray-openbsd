package webintel

import (
	"context"
	"fmt"
	"testing"
)

func TestSensitivePath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/.git/config", true},
		{"/.env", true},
		{"/.env.production", true},
		{"/app/.env", true},
		{"/apps/.env.local", true},
		{"/.aws/credentials", true},
		{"/.ssh/id_rsa", true},
		{"/wp-config.php", true},
		{"/phpinfo.php", true},
		{"/.htpasswd", true},
		{"/.ENV", true},
		{"/%2eenv", true},
		{"/%2Egit/config", true},
		{"/", false},
		{"/index.html", false},
		{"/images/avatar.webp", false},
		{"/netwatch/login", false},
		{"/environment", false},
		{"/.env-example", false},
		{"/github/config", false},
		{"", false},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			got := isSensitivePath(tc.path)

			if got != tc.want {
				t.Fatalf(
					"path=%q got=%v want=%v",
					tc.path, got, tc.want,
				)
			}
		})
	}
}

func TestUnexpectedNullPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/null", true},
		{"/images/null", true},
		{"/NULL", true},
		{"/%6eull", true},
		{"/null.html", false},
		{"/nullify", false},
		{"/null/image.png", false},
		{"/", false},
		{"", false},
	}

	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			got := isUnexpectedNullPath(tc.path)

			if got != tc.want {
				t.Fatalf(
					"path=%q got=%v want=%v",
					tc.path, got, tc.want,
				)
			}
		})
	}
}

func TestDetectionLoadEvents(t *testing.T) {
	d := NewDetector(newAggregationTestStorage(t))

	events, err := d.loadEvents(
		context.Background(),
		testWindow(1000, 1100),
		"all",
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(events) != 6 {
		t.Fatalf(
			"expected 6 events, got %d",
			len(events),
		)
	}

	var authFailures int

	for i, event := range events {
		if event.ID <= 0 {
			t.Fatal("invalid event ID")
		}

		authFailures += event.AuthFailure

		if i == 0 {
			continue
		}

		prev := events[i-1]

		if event.ClientIP < prev.ClientIP {
			t.Fatal("invalid client ordering")
		}

		if event.ClientIP == prev.ClientIP {
			if event.Timestamp < prev.Timestamp {
				t.Fatal("invalid timestamp ordering")
			}

			if event.Timestamp == prev.Timestamp &&
				event.ID <= prev.ID {
				t.Fatal("invalid event ID ordering")
			}
		}
	}

	if authFailures != 1 {
		t.Fatalf(
			"unexpected auth failures: %d",
			authFailures,
		)
	}
}

func TestDetectionSourceIsolation(t *testing.T) {
	d := NewDetector(newAggregationTestStorage(t))
	ctx := context.Background()

	tests := []struct {
		source string
		count  int
	}{
		{"access", 4},
		{"netwatch", 2},
	}

	for _, tc := range tests {
		t.Run(tc.source, func(t *testing.T) {
			events, err := d.loadEvents(
				ctx,
				testWindow(1000, 1100),
				tc.source,
			)

			if err != nil {
				t.Fatal(err)
			}

			if len(events) != tc.count {
				t.Fatalf(
					"expected %d events, got %d",
					tc.count, len(events),
				)
			}

			for _, event := range events {
				if event.Source != tc.source {
					t.Fatal("source leakage")
				}
			}
		})
	}
}

func TestDetectionWindow(t *testing.T) {
	d := NewDetector(newAggregationTestStorage(t))

	events, err := d.loadEvents(
		context.Background(),
		testWindow(1010, 1040),
		"all",
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(events) != 3 {
		t.Fatalf(
			"expected 3 events, got %d",
			len(events),
		)
	}

	for _, event := range events {
		if event.Timestamp < 1010 ||
			event.Timestamp >= 1040 {
			t.Fatal("event outside requested window")
		}
	}
}

func TestDetectionEmpty(t *testing.T) {
	d := NewDetector(newAggregationTestStorage(t))

	events, err := d.loadEvents(
		context.Background(),
		testWindow(3000, 4000),
		"all",
	)

	if err != nil {
		t.Fatal(err)
	}

	if events == nil || len(events) != 0 {
		t.Fatal("expected empty non-nil event array")
	}
}

func TestDetectionInvalidInput(t *testing.T) {
	d := NewDetector(newAggregationTestStorage(t))
	ctx := context.Background()

	tests := []struct {
		name   string
		window AggregationWindow
		source string
	}{
		{
			"empty window",
			testWindow(1000, 1000),
			"all",
		},
		{
			"reversed window",
			testWindow(1100, 1000),
			"all",
		},
		{
			"negative timestamp",
			testWindow(-100, 1000),
			"all",
		},
		{
			"invalid source",
			testWindow(1000, 1100),
			"invalid",
		},
		{
			"SQL injection source",
			testWindow(1000, 1100),
			"access' OR 1=1 --",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := d.loadEvents(
				ctx, tc.window, tc.source,
			)

			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
func TestDetectionSingleEvent(t *testing.T) {

	tests := []struct {
		name        string
		method      string
		path        string
		status      int
		authFailure int
		rules       []string
	}{
		{
			"normal request",
			"GET", "/", 200, 0,
			nil,
		},
		{
			"sensitive path",
			"GET", "/.git/config", 404, 0,
			[]string{RuleSensitivePath},
		},
		{
			"sensitive redirect",
			"GET", "/app/.env", 301, 0,
			[]string{RuleSensitivePath},
		},
		{
			"encoded sensitive path",
			"GET", "/%2eenv", 404, 0,
			[]string{RuleSensitivePath},
		},
		{
			"connect anomaly",
			"CONNECT", "example.org:443", 400, 0,
			[]string{RuleConnectAnomaly},
		},
		{
			"unknown method",
			"UNKNOWN", "", 400, 0,
			[]string{RuleUnknownMethod},
		},
		{
			"authentication failure",
			"POST", "/netwatch/login", 401, 1,
			[]string{RuleAuthFailure},
		},
		{
			"generic unauthorized request",
			"GET", "/private", 401, 0,
			nil,
		},
		{
			"null path",
			"GET", "/null", 404, 0,
			[]string{RuleUnexpectedNull},
		},
		{
			"multiple findings",
			"GET", "/.git/null", 404, 0,
			[]string{
				RuleSensitivePath,
				RuleUnexpectedNull,
			},
		},
		{
			"ordinary not found",
			"GET", "/missing.html", 404, 0,
			nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			event := DetectionEvent{
				ID:          42,
				Timestamp:   1000,
				Source:      "access",
				ClientIP:    "192.0.2.1",
				VHost:       "www.example.org",
				Method:      tc.method,
				Path:        tc.path,
				Status:      tc.status,
				AuthFailure: tc.authFailure,
			}

			if tc.authFailure == 1 {
				event.Source = "netwatch"
			}

			findings := detectSingleEvent(event)

			if findings == nil {
				t.Fatal("expected non-nil findings")
			}

			if len(findings) != len(tc.rules) {
				t.Fatalf(
					"got %d findings, want %d",
					len(findings), len(tc.rules),
				)
			}

			for i, finding := range findings {

				if finding.RuleID != tc.rules[i] {
					t.Fatalf(
						"got rule %s, want %s",
						finding.RuleID,
						tc.rules[i],
					)
				}

				if finding.ClientIP != event.ClientIP ||
					finding.FirstSeen != event.Timestamp ||
					finding.LastSeen != event.Timestamp ||
					finding.Occurrences != 1 {

					t.Fatal("invalid finding metadata")
				}

				if len(finding.EventIDs) != 1 ||
					finding.EventIDs[0] != event.ID {

					t.Fatal("invalid event evidence")
				}

				if len(finding.Sources) != 1 ||
					finding.Sources[0] != event.Source {

					t.Fatal("invalid source evidence")
				}

				if len(finding.VHosts) != 1 ||
					finding.VHosts[0] != event.VHost {

					t.Fatal("invalid vhost evidence")
				}

				if finding.Severity == "" ||
					finding.Category == "" ||
					finding.Description == "" {

					t.Fatal("incomplete finding")
				}

				if finding.Paths == nil {
					t.Fatal("expected non-nil paths")
				}

				if event.Path != "" {
					if len(finding.Paths) != 1 ||
						finding.Paths[0] != event.Path {

						t.Fatal("invalid path evidence")
					}
				} else if len(finding.Paths) != 0 {
					t.Fatal("unexpected path evidence")
				}
			}
		})
	}
}
func TestDetectionRollingWindow(t *testing.T) {

	events := []DetectionEvent{
		{
			ID: 1, Timestamp: 1000,
			Path: "/.env", Status: 404,
		},
		{
			ID: 2, Timestamp: 1010,
			Path: "/.env", Status: 404,
		},
		{
			ID: 3, Timestamp: 1020,
			Path: "/.git/config", Status: 404,
		},
		{
			ID: 4, Timestamp: 1030,
			Path: "/netwatch/login", Status: 401,
			AuthFailure: 1,
		},
		{
			ID: 5, Timestamp: 1059,
			Path: "/", Status: 200,
		},
		{
			ID: 6, Timestamp: 1060,
			Path: "/index.html", Status: 200,
		},
		{
			ID: 7, Timestamp: 1070,
			Path: "/index.html", Status: 200,
		},
		{
			ID: 8, Timestamp: 1090,
			Path: "/", Status: 200,
		},
		{
			ID: 9, Timestamp: 1200,
			Path: "/health", Status: 200,
		},
	}

	expected := []struct {
		requests  int
		paths     int
		sensitive int
		notFound  int
		auth      int
		firstID   int64
	}{
		{1, 1, 1, 1, 0, 1},
		{2, 1, 1, 2, 0, 1},
		{3, 2, 2, 3, 0, 1},
		{4, 3, 2, 3, 1, 1},
		{5, 4, 2, 3, 1, 1},
		{5, 5, 2, 2, 1, 2},
		{5, 4, 1, 1, 1, 3},
		{4, 2, 0, 0, 0, 5},
		{1, 1, 0, 0, 0, 9},
	}

	w := newRollingWindow(events)

	for i, want := range expected {

		if !w.advance() {
			t.Fatalf("step %d: premature end", i)
		}

		if w.requests() != want.requests ||
			len(w.paths) != want.paths ||
			len(w.sensitivePaths) != want.sensitive ||
			w.notFound != want.notFound ||
			w.authFailures != want.auth {

			t.Fatalf(
				"step %d: requests=%d paths=%d "+
					"sensitive=%d notFound=%d auth=%d "+
					"want=%+v",
				i,
				w.requests(),
				len(w.paths),
				len(w.sensitivePaths),
				w.notFound,
				w.authFailures,
				want,
			)
		}

		active := w.activeEvents()

		if len(active) != want.requests ||
			active[0].ID != want.firstID ||
			active[len(active)-1].ID != events[i].ID {

			t.Fatalf(
				"step %d: invalid active events", i,
			)
		}

		ratio := float64(want.notFound) /
			float64(want.requests)

		if w.notFoundRatio() != ratio {
			t.Fatalf(
				"step %d: invalid 404 ratio", i,
			)
		}
	}

	if w.advance() {
		t.Fatal("expected end of events")
	}
}

func TestDetectionRollingWindowEmpty(t *testing.T) {

	w := newRollingWindow(nil)

	if w.advance() {
		t.Fatal("unexpected event")
	}

	if w.requests() != 0 ||
		w.notFoundRatio() != 0 ||
		len(w.activeEvents()) != 0 ||
		len(w.paths) != 0 ||
		len(w.sensitivePaths) != 0 ||
		w.authFailures != 0 {

		t.Fatal("invalid empty window")
	}
}

func TestDetectionRollingWindowNormalization(t *testing.T) {

	events := []DetectionEvent{
		{
			ID: 1, Timestamp: 1000,
			Path: "/.env", Status: 404,
		},
		{
			ID: 2, Timestamp: 1000,
			Path: "/.ENV", Status: 404,
		},
		{
			ID: 3, Timestamp: 1000,
			Path: "/%2eenv", Status: 404,
		},
		{
			ID: 4, Timestamp: 1000,
			Path: "", Status: 400,
		},
	}

	w := newRollingWindow(events)

	for w.advance() {
	}

	if w.requests() != 4 ||
		len(w.paths) != 1 ||
		len(w.sensitivePaths) != 1 ||
		w.paths["/.env"] != 3 ||
		w.sensitivePaths["/.env"] != 3 ||
		w.notFound != 3 ||
		w.notFoundRatio() != 0.75 {

		t.Fatal("invalid normalized window counters")
	}
}

func TestDetectionRollingWindowBoundary(t *testing.T) {

	events := []DetectionEvent{
		{ID: 1, Timestamp: 1000, Path: "/a"},
		{ID: 2, Timestamp: 1059, Path: "/b"},
		{ID: 3, Timestamp: 1060, Path: "/c"},
	}

	w := newRollingWindow(events)

	w.advance()
	w.advance()

	if w.requests() != 2 {
		t.Fatal("59-second event must remain")
	}

	w.advance()

	if w.requests() != 2 {
		t.Fatal("60-second event must expire")
	}

	if w.activeEvents()[0].ID != 2 {
		t.Fatal("incorrect boundary eviction")
	}

	if _, exists := w.paths["/a"]; exists {
		t.Fatal("expired path still present")
	}
}
func TestDetectionBehavioralThresholds(t *testing.T) {

	tests := []struct {
		name      string
		paths     int
		sensitive int
		requests  int
		notFound  int
		auth      int
		want      []string
	}{
		{
			"below sensitive threshold",
			4, 4, 4, 4, 0,
			nil,
		},
		{
			"sensitive threshold",
			5, 5, 5, 5, 0,
			[]string{RuleSensitiveScan},
		},
		{
			"below path threshold",
			9, 0, 10, 10, 0,
			nil,
		},
		{
			"below 404 ratio",
			10, 0, 10, 6, 0,
			nil,
		},
		{
			"exact 404 threshold",
			10, 0, 10, 7, 0,
			[]string{RuleNotFoundScan},
		},
		{
			"below auth threshold",
			1, 0, 4, 0, 4,
			nil,
		},
		{
			"repeated authentication",
			1, 0, 5, 0, 5,
			[]string{RuleRepeatedAuth},
		},
		{
			"below brute force threshold",
			1, 0, 9, 0, 9,
			[]string{RuleRepeatedAuth},
		},
		{
			"brute force threshold",
			1, 0, 10, 0, 10,
			[]string{
				RuleRepeatedAuth,
				RuleBruteForce,
			},
		},
		{
			"multiple scanning rules",
			10, 5, 10, 8, 0,
			[]string{
				RuleSensitiveScan,
				RuleNotFoundScan,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			w := newRollingWindow(nil)

			w.right = tc.requests
			w.notFound = tc.notFound
			w.authFailures = tc.auth

			for i := 0; i < tc.paths; i++ {
				key := string(rune('a' + i))
				w.paths[key] = 1

				if i < tc.sensitive {
					w.sensitivePaths[key] = 1
				}
			}

			state := newBehavioralState()
			triggered := state.evaluate(w)

			if len(triggered) != len(tc.want) {
				t.Fatalf(
					"got %+v, want %v",
					triggered, tc.want,
				)
			}

			for i, rule := range triggered {
				if rule.ID != tc.want[i] {
					t.Fatalf(
						"got %s, want %s",
						rule.ID, tc.want[i],
					)
				}

				if !rule.Matched ||
					rule.Severity == "" ||
					rule.Category == "" ||
					rule.Description == "" {

					t.Fatal("invalid triggered rule")
				}
			}

			if again := state.evaluate(w); len(again) != 0 {
				t.Fatal("duplicate behavioral trigger")
			}
		})
	}
}

func TestDetectionBehavioralReactivation(t *testing.T) {

	events := make([]DetectionEvent, 0)

	for _, start := range []int64{1000, 1200} {
		for i := int64(0); i < 10; i++ {
			events = append(events, DetectionEvent{
				ID:          int64(len(events) + 1),
				Timestamp:   start + i,
				Path:        "/netwatch/login",
				Status:      401,
				AuthFailure: 1,
			})
		}
	}

	w := newRollingWindow(events)
	state := newBehavioralState()

	counts := make(map[string]int)

	for w.advance() {
		for _, rule := range state.evaluate(w) {
			counts[rule.ID]++
		}
	}

	if counts[RuleRepeatedAuth] != 2 {
		t.Fatalf(
			"expected two repeated-auth triggers: %v",
			counts,
		)
	}

	if counts[RuleBruteForce] != 2 {
		t.Fatalf(
			"expected two brute-force triggers: %v",
			counts,
		)
	}

	if len(counts) != 2 {
		t.Fatalf("unexpected rules: %v", counts)
	}
}

func TestDetectionBehavioralPersistentCondition(t *testing.T) {

	events := make([]DetectionEvent, 30)

	for i := range events {
		events[i] = DetectionEvent{
			ID:          int64(i + 1),
			Timestamp:   1000 + int64(i),
			Path:        "/netwatch/login",
			Status:      401,
			AuthFailure: 1,
		}
	}

	w := newRollingWindow(events)
	state := newBehavioralState()

	counts := make(map[string]int)

	for w.advance() {
		for _, rule := range state.evaluate(w) {
			counts[rule.ID]++
		}
	}

	if counts[RuleRepeatedAuth] != 1 ||
		counts[RuleBruteForce] != 1 ||
		len(counts) != 2 {

		t.Fatalf(
			"unexpected persistent triggers: %v",
			counts,
		)
	}
}

func TestDetectionBehavioralStateIsolation(t *testing.T) {

	w := newRollingWindow(nil)
	w.right = 5
	w.authFailures = 5

	first := newBehavioralState()
	second := newBehavioralState()

	a := first.evaluate(w)
	b := second.evaluate(w)

	if len(a) != 1 ||
		len(b) != 1 ||
		a[0].ID != RuleRepeatedAuth ||
		b[0].ID != RuleRepeatedAuth {

		t.Fatal("behavioral state leakage")
	}

	if len(first.evaluate(w)) != 0 ||
		len(second.evaluate(w)) != 0 {

		t.Fatal("duplicate behavioral trigger")
	}
}
func TestDetectionBehavioralFinding(t *testing.T) {

	events := []DetectionEvent{
		{
			ID: 1, Timestamp: 1000,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "old.example.org",
			Path:     "/.env", Status: 301,
		},
		{
			ID: 2, Timestamp: 1001,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/.git/config", Status: 404,
		},
		{
			ID: 3, Timestamp: 1002,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/app/.env", Status: 404,
		},
		{
			ID: 4, Timestamp: 1003,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/api/.env", Status: 404,
		},
		{
			ID: 5, Timestamp: 1004,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/web/.env", Status: 404,
		},
		{
			ID: 6, Timestamp: 1005,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/", Status: 200,
		},
	}

	w := newRollingWindow(events)

	for w.advance() {
	}

	state := newBehavioralState()
	rules := state.evaluate(w)

	if len(rules) != 1 ||
		rules[0].ID != RuleSensitiveScan {

		t.Fatalf("unexpected rules: %+v", rules)
	}

	f, err := newBehavioralFinding(rules[0], w)
	if err != nil {
		t.Fatal(err)
	}

	if f.RuleID != RuleSensitiveScan ||
		f.Severity != SeverityHigh ||
		f.ClientIP != "192.0.2.1" ||
		f.Occurrences != 5 ||
		f.FirstSeen != 1000 ||
		f.LastSeen != 1004 {

		t.Fatalf("invalid finding metadata: %+v", f)
	}

	if f.WindowRequests != 6 ||
		f.WindowUniquePaths != 6 ||
		f.WindowSensitivePaths != 5 ||
		f.WindowNotFound != 4 ||
		f.WindowNotFoundRatio != float64(4)/6 ||
		f.WindowAuthFailures != 0 {

		t.Fatalf("invalid window metrics: %+v", f)
	}

	if len(f.EventIDs) != 5 ||
		len(f.Paths) != 5 ||
		len(f.Sources) != 1 ||
		len(f.VHosts) != 2 {

		t.Fatalf("invalid evidence: %+v", f)
	}

	for i, id := range f.EventIDs {
		if id != int64(i+1) {
			t.Fatal("invalid event evidence ordering")
		}
	}

	if f.VHosts[0] != "old.example.org" ||
		f.VHosts[1] != "www.example.org" {

		t.Fatal("invalid vhost ordering")
	}

	if f.Sources[0] != "access" {
		t.Fatal("invalid source")
	}

	for i := 1; i < len(f.Paths); i++ {
		if f.Paths[i-1] >= f.Paths[i] {
			t.Fatal("invalid path ordering")
		}
	}
}

func TestDetectionBehavioralAuthFinding(t *testing.T) {

	events := make([]DetectionEvent, 0)

	for i := int64(0); i < 10; i++ {
		events = append(events, DetectionEvent{
			ID:          i + 1,
			Timestamp:   1000 + i,
			ClientIP:    "192.0.2.1",
			Source:      "netwatch",
			VHost:       "www.example.org",
			Path:        "/netwatch/login",
			Status:      401,
			AuthFailure: 1,
		})
	}

	events = append(events, DetectionEvent{
		ID:        11,
		Timestamp: 1010,
		ClientIP:  "192.0.2.1",
		Source:    "netwatch",
		VHost:     "www.example.org",
		Path:      "/netwatch/",
		Status:    200,
	})

	w := newRollingWindow(events)

	for w.advance() {
	}

	state := newBehavioralState()
	rules := state.evaluate(w)

	if len(rules) != 2 {
		t.Fatalf("unexpected rules: %+v", rules)
	}

	for _, rule := range rules {

		f, err := newBehavioralFinding(rule, w)
		if err != nil {
			t.Fatal(err)
		}

		if f.Occurrences != 10 ||
			f.WindowRequests != 11 ||
			f.WindowAuthFailures != 10 ||
			f.FirstSeen != 1000 ||
			f.LastSeen != 1009 ||
			len(f.EventIDs) != 10 ||
			len(f.Paths) != 1 ||
			f.Paths[0] != "/netwatch/login" {

			t.Fatalf("invalid auth finding: %+v", f)
		}

		for _, id := range f.EventIDs {
			if id == 11 {
				t.Fatal("unrelated event in auth evidence")
			}
		}
	}
}

func TestDetectionBehavioralFindingInvalid(t *testing.T) {

	w := newRollingWindow(nil)

	tests := []behavioralRule{
		{
			ID:      RuleSensitiveScan,
			Matched: false,
		},
		{
			ID:      RuleSensitiveScan,
			Matched: true,
		},
		{
			ID:      "INVALID",
			Matched: true,
		},
	}

	for _, rule := range tests {
		_, err := newBehavioralFinding(rule, w)

		if err == nil {
			t.Fatalf("expected error for %+v", rule)
		}
	}
}

func TestDetectionBehavioralFindingMixedClients(t *testing.T) {

	events := []DetectionEvent{
		{
			ID: 1, Timestamp: 1000,
			ClientIP: "192.0.2.1",
			Path:     "/.env",
		},
		{
			ID: 2, Timestamp: 1001,
			ClientIP: "192.0.2.2",
			Path:     "/.git/config",
		},
	}

	w := newRollingWindow(events)

	for w.advance() {
	}

	_, err := newBehavioralFinding(
		behavioralRule{
			ID:      RuleSensitiveScan,
			Matched: true,
		},
		w,
	)

	if err == nil {
		t.Fatal("expected mixed-client rejection")
	}
}

func TestDetectionBehavioralNotFoundFinding(t *testing.T) {

	events := make([]DetectionEvent, 10)

	for i := range events {

		status := 404
		if i >= 7 {
			status = 200
		}

		events[i] = DetectionEvent{
			ID:        int64(i + 1),
			Timestamp: 1000 + int64(i),
			ClientIP:  "192.0.2.1",
			Source:    "access",
			VHost:     "www.example.org",
			Path:      "/" + string(rune('a'+i)),
			Status:    status,
		}
	}

	w := newRollingWindow(events)

	for w.advance() {
	}

	rules := newBehavioralState().evaluate(w)

	if len(rules) != 1 ||
		rules[0].ID != RuleNotFoundScan {

		t.Fatalf("unexpected rules: %+v", rules)
	}

	f, err := newBehavioralFinding(rules[0], w)
	if err != nil {
		t.Fatal(err)
	}

	if f.Occurrences != 10 ||
		f.WindowRequests != 10 ||
		f.WindowUniquePaths != 10 ||
		f.WindowNotFound != 7 ||
		f.WindowNotFoundRatio != 0.70 ||
		len(f.EventIDs) != 10 {

		t.Fatalf("invalid 404 finding: %+v", f)
	}
}
func TestDetectionBehavioralExpiryReactivation(t *testing.T) {

	events := make([]DetectionEvent, 0, 6)

	for i := int64(0); i < 5; i++ {

		events = append(events, DetectionEvent{
			ID:          i + 1,
			Timestamp:   1000 + i,
			ClientIP:    "192.0.2.1",
			Path:        "/netwatch/login",
			Status:      401,
			AuthFailure: 1,
		})
	}

	events = append(events, DetectionEvent{
		ID:          6,
		Timestamp:   1060,
		ClientIP:    "192.0.2.1",
		Path:        "/netwatch/login",
		Status:      401,
		AuthFailure: 1,
	})

	w := newRollingWindow(events)
	state := newBehavioralState()

	var triggers int

	for {
		rules, ok := state.advance(w)

		if !ok {
			break
		}

		for _, rule := range rules {

			if rule.ID == RuleRepeatedAuth {
				triggers++
			}
		}
	}

	if triggers != 2 {
		t.Fatalf(
			"expected 2 auth triggers, got %d",
			triggers,
		)
	}

	if w.authFailures != 5 {
		t.Fatal("invalid final auth counter")
	}
}
func TestDetectionFindingAggregation(t *testing.T) {

	a := newFindingAccumulator()

	events := []DetectionEvent{
		{
			ID: 1, Timestamp: 1000,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "old.example.org",
			Path:     "/.env",
		},
		{
			ID: 2, Timestamp: 1010,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/.env",
		},
		{
			ID: 3, Timestamp: 1020,
			ClientIP: "192.0.2.1",
			Source:   "access",
			VHost:    "www.example.org",
			Path:     "/.git/config",
		},
	}

	for _, event := range events {
		for _, finding := range detectSingleEvent(event) {
			a.add(finding)
		}
	}

	result := a.results()

	if len(result) != 1 {
		t.Fatalf("expected one finding: %+v", result)
	}

	f := result[0]

	if f.RuleID != RuleSensitivePath ||
		f.ClientIP != "192.0.2.1" ||
		f.Occurrences != 3 ||
		f.FirstSeen != 1000 ||
		f.LastSeen != 1020 ||
		f.EvidenceTruncated {

		t.Fatalf("invalid aggregated finding: %+v", f)
	}

	if len(f.EventIDs) != 3 ||
		len(f.Paths) != 2 ||
		len(f.VHosts) != 2 ||
		len(f.Sources) != 1 {

		t.Fatalf("invalid aggregated evidence: %+v", f)
	}

	if f.Paths[0] != "/.env" ||
		f.Paths[1] != "/.git/config" {

		t.Fatal("invalid path ordering")
	}

	if f.VHosts[0] != "old.example.org" ||
		f.VHosts[1] != "www.example.org" {

		t.Fatal("invalid vhost ordering")
	}
}

func TestDetectionFindingIsolation(t *testing.T) {

	a := newFindingAccumulator()

	events := []DetectionEvent{
		{
			ID: 1, Timestamp: 1000,
			ClientIP: "192.0.2.1",
			Path:     "/.env",
		},
		{
			ID: 2, Timestamp: 1001,
			ClientIP: "192.0.2.2",
			Path:     "/.env",
		},
		{
			ID: 3, Timestamp: 1002,
			ClientIP: "192.0.2.1",
			Path:     "/null",
		},
	}

	for _, event := range events {
		for _, finding := range detectSingleEvent(event) {
			a.add(finding)
		}
	}

	result := a.results()

	if len(result) != 3 {
		t.Fatalf("expected three findings: %+v", result)
	}

	if result[0].ClientIP != "192.0.2.1" ||
		result[0].RuleID != RuleUnexpectedNull ||
		result[1].ClientIP != "192.0.2.1" ||
		result[1].RuleID != RuleSensitivePath ||
		result[2].ClientIP != "192.0.2.2" ||
		result[2].RuleID != RuleSensitivePath {

		t.Fatal("invalid finding isolation or ordering")
	}

	for _, f := range result {
		if f.Occurrences != 1 {
			t.Fatal("finding aggregation leakage")
		}
	}
}

func TestDetectionFindingEventLimit(t *testing.T) {

	a := newFindingAccumulator()

	for i := 0; i < 239; i++ {

		event := DetectionEvent{
			ID:        int64(i + 1),
			Timestamp: 1000 + int64(i),
			ClientIP:  "192.0.2.1",
			Source:    "access",
			VHost:     "www.example.org",
			Path:      "/null",
			Status:    404,
		}

		for _, finding := range detectSingleEvent(event) {
			a.add(finding)
		}
	}

	result := a.results()

	if len(result) != 1 {
		t.Fatal("expected one aggregated finding")
	}

	f := result[0]

	if f.Occurrences != 239 ||
		len(f.EventIDs) != maxFindingEventIDs ||
		!f.EvidenceTruncated ||
		len(f.Paths) != 1 ||
		f.FirstSeen != 1000 ||
		f.LastSeen != 1238 {

		t.Fatalf("invalid truncated finding: %+v", f)
	}

	for i, id := range f.EventIDs {
		if id != int64(i+1) {
			t.Fatal("incorrect retained evidence")
		}
	}
}

func TestDetectionFindingPathAndVHostLimits(t *testing.T) {

	a := newFindingAccumulator()

	for i := 0; i < 60; i++ {

		suffix := string(rune('A' + i))

		event := DetectionEvent{
			ID:        int64(i + 1),
			Timestamp: 1000 + int64(i),
			ClientIP:  "192.0.2.1",
			Source:    "access",
			VHost:     "host-" + suffix,
			Path:      "/.git/" + suffix,
			Status:    404,
		}

		for _, finding := range detectSingleEvent(event) {
			a.add(finding)
		}
	}

	result := a.results()

	if len(result) != 1 {
		t.Fatal("expected one finding")
	}

	f := result[0]

	if f.Occurrences != 60 ||
		len(f.EventIDs) != 60 ||
		len(f.Paths) != maxFindingPaths ||
		len(f.VHosts) != maxFindingVHosts ||
		!f.EvidenceTruncated {

		t.Fatalf("invalid evidence limits: %+v", f)
	}
}

func TestDetectionFindingEmpty(t *testing.T) {

	a := newFindingAccumulator()
	result := a.results()

	if result == nil || len(result) != 0 {
		t.Fatal("expected empty non-nil findings")
	}
}
func TestDetectionBehavioralEvidenceLimits(t *testing.T) {

	events := make([]DetectionEvent, 150)

	for i := range events {

		suffix := string(rune(0x100 + i))

		events[i] = DetectionEvent{
			ID:        int64(i + 1),
			Timestamp: 1000 + int64(i/10),
			ClientIP:  "192.0.2.1",
			Source:    "access",
			VHost:     "host-" + suffix,
			Path:      "/.git/" + suffix,
			Status:    404,
		}
	}

	w := newRollingWindow(events)

	for w.advance() {
	}

	rules := newBehavioralState().evaluate(w)

	if len(rules) != 2 {
		t.Fatalf("unexpected rules: %+v", rules)
	}

	for _, rule := range rules {

		f, err := newBehavioralFinding(rule, w)
		if err != nil {
			t.Fatal(err)
		}

		if f.Occurrences != 150 ||
			f.WindowRequests != 150 ||
			f.WindowNotFound != 150 ||
			f.WindowNotFoundRatio != 1.0 ||
			f.FirstSeen != 1000 ||
			f.LastSeen != 1014 {

			t.Fatalf("invalid finding metrics: %+v", f)
		}

		if len(f.EventIDs) != maxFindingEventIDs ||
			len(f.Paths) != maxFindingPaths ||
			len(f.VHosts) != maxFindingVHosts ||
			!f.EvidenceTruncated {

			t.Fatalf("invalid evidence limits: %+v", f)
		}

		for i, id := range f.EventIDs {
			if id != int64(i+1) {
				t.Fatal("invalid retained event evidence")
			}
		}
	}
}
func TestDetectionReport(t *testing.T) {

	storage := newAggregationTestStorage(t)
	detector := NewDetector(storage)

	report, err := detector.Detect(
		context.Background(),
		testWindow(900, 1100),
		"all",
		100,
	)

	if err != nil {
		t.Fatal(err)
	}

	if report.EventsAnalyzed != 6 ||
		report.TotalFindings != 1 ||
		report.Truncated ||
		len(report.Findings) != 1 {

		t.Fatalf("invalid detection report: %+v", report)
	}

	f := report.Findings[0]

	if f.RuleID != RuleAuthFailure ||
		f.Severity != SeverityInfo ||
		f.ClientIP != "192.0.2.1" ||
		f.Occurrences != 1 ||
		f.FirstSeen != 1040 ||
		f.LastSeen != 1040 {

		t.Fatalf("invalid authentication finding: %+v", f)
	}
}

func TestDetectionReportSourceIsolation(t *testing.T) {

	storage := newAggregationTestStorage(t)
	detector := NewDetector(storage)

	tests := []struct {
		source   string
		events   int64
		findings int64
	}{
		{"all", 6, 1},
		{"access", 4, 0},
		{"netwatch", 2, 1},
	}

	for _, tc := range tests {

		t.Run(tc.source, func(t *testing.T) {

			report, err := detector.Detect(
				context.Background(),
				testWindow(900, 1100),
				tc.source,
				100,
			)

			if err != nil {
				t.Fatal(err)
			}

			if report.EventsAnalyzed != tc.events ||
				report.TotalFindings != tc.findings ||
				report.Source != tc.source ||
				report.Truncated {

				t.Fatalf("invalid source report: %+v", report)
			}
		})
	}
}

func TestDetectionReportEmpty(t *testing.T) {

	storage := newAggregationTestStorage(t)
	detector := NewDetector(storage)

	report, err := detector.Detect(
		context.Background(),
		testWindow(2000, 2100),
		"all",
		100,
	)

	if err != nil {
		t.Fatal(err)
	}

	if report.EventsAnalyzed != 0 ||
		report.TotalFindings != 0 ||
		report.Truncated ||
		report.Findings == nil ||
		len(report.Findings) != 0 {

		t.Fatalf("invalid empty report: %+v", report)
	}
}

func TestDetectionReportInvalidLimit(t *testing.T) {

	storage := newAggregationTestStorage(t)
	detector := NewDetector(storage)

	for _, limit := range []int{
		-1, 0, maxReportFindings + 1,
	} {

		_, err := detector.Detect(
			context.Background(),
			testWindow(900, 1100),
			"all",
			limit,
		)

		if err == nil {
			t.Fatalf("accepted invalid limit: %d", limit)
		}
	}
}

func TestDetectionReportCancelled(t *testing.T) {

	storage := newAggregationTestStorage(t)
	detector := NewDetector(storage)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	_, err := detector.Detect(
		ctx,
		testWindow(900, 1100),
		"all",
		100,
	)

	if err == nil {
		t.Fatal("expected cancellation error")
	}
}

func TestDetectionSeverityOrdering(t *testing.T) {

	findings := []Finding{
		{Severity: SeverityInfo},
		{Severity: SeverityMedium, LastSeen: 1000},
		{Severity: SeverityLow},
		{Severity: SeverityHigh},
		{Severity: SeverityMedium, LastSeen: 2000},
		{Severity: "unknown"},
	}

	sortDetectionFindings(findings)

	expected := []string{
		SeverityHigh,
		SeverityMedium,
		SeverityMedium,
		SeverityLow,
		SeverityInfo,
		"unknown",
	}

	for i, severity := range expected {

		if findings[i].Severity != severity {
			t.Fatalf("invalid severity ordering: %+v", findings)
		}
	}

	if findings[1].LastSeen != 2000 ||
		findings[2].LastSeen != 1000 {

		t.Fatal("invalid chronological ordering")
	}
}
func newDetectionIntegrationStorage(t *testing.T) *Storage {

	t.Helper()

	storage := newAggregationTestStorage(t)
	ctx := context.Background()

	offset := int64(0)

	insert := func(
		source string,
		ip string,
		timestamp int64,
		method string,
		path string,
		status int,
		authFailure int,
	) {

		t.Helper()

		query := fmt.Sprintf(`
INSERT INTO http_events (
    source, inode, line_offset, timestamp,
    vhost, client_ip, method, path,
    protocol, status, response_bytes,
    referer, user_agent, has_query,
    auth_failure, imported_at
) VALUES (
    %s, 900, %d, %d,
    'www.example.org', %s, %s, %s,
    'HTTP/1.1', %d, 0,
    '', 'detection-test', 0,
    %d, 4000
);
`,
			sqlText(source),
			offset,
			timestamp,
			sqlText(ip),
			sqlText(method),
			sqlText(path),
			status,
			authFailure,
		)

		if _, err := storage.execute(ctx, query); err != nil {
			t.Fatal(err)
		}

		offset += 100
	}

	// Sensitive path scanning and HTTP 404 scanning.

	for i := 0; i < 12; i++ {

		insert(
			"access",
			"192.0.2.10",
			3000+int64(i),
			"GET",
			fmt.Sprintf("/app%d/.env", i),
			404,
			0,
		)
	}

	// Repeated authentication and potential brute force.

	for i := 0; i < 10; i++ {

		insert(
			"netwatch",
			"192.0.2.20",
			3000+int64(i),
			"POST",
			"/netwatch/login",
			401,
			1,
		)
	}

	// Protocol and application anomalies.

	insert(
		"access", "192.0.2.30", 3000,
		"CONNECT", "example.org:443", 400, 0,
	)

	insert(
		"access", "192.0.2.30", 3001,
		"UNKNOWN", "", 400, 0,
	)

	insert(
		"access", "192.0.2.30", 3002,
		"GET", "/null", 404, 0,
	)

	// Independent clients below behavioral thresholds.

	for _, ip := range []string{
		"192.0.2.40",
		"192.0.2.50",
	} {

		for i := 0; i < 4; i++ {

			insert(
				"netwatch",
				ip,
				3000+int64(i),
				"POST",
				"/netwatch/login",
				401,
				1,
			)
		}
	}

	return storage
}

func TestDetectionIntegrationAllRules(t *testing.T) {

	storage := newDetectionIntegrationStorage(t)
	detector := NewDetector(storage)

	report, err := detector.Detect(
		context.Background(),
		testWindow(3000, 3100),
		"all",
		100,
	)

	if err != nil {
		t.Fatal(err)
	}

	if report.EventsAnalyzed != 33 ||
		report.TotalFindings != 11 ||
		len(report.Findings) != 11 ||
		report.Truncated {

		t.Fatalf("invalid integration report: %+v", report)
	}

	expected := map[string]int{
		RuleSensitivePath:  1,
		RuleSensitiveScan:  1,
		RuleConnectAnomaly: 1,
		RuleUnknownMethod:  1,
		RuleNotFoundScan:   1,
		RuleAuthFailure:    3,
		RuleRepeatedAuth:   1,
		RuleBruteForce:     1,
		RuleUnexpectedNull: 1,
	}

	actual := make(map[string]int)

	for _, f := range report.Findings {

		actual[f.RuleID]++

		switch f.RuleID {

		case RuleSensitivePath:

			if f.ClientIP != "192.0.2.10" ||
				f.Occurrences != 12 {

				t.Fatalf("invalid sensitive finding: %+v", f)
			}

		case RuleSensitiveScan:

			if f.ClientIP != "192.0.2.10" ||
				f.Occurrences != 5 ||
				f.WindowSensitivePaths != 5 {

				t.Fatalf("invalid sensitive scan: %+v", f)
			}

		case RuleNotFoundScan:

			if f.ClientIP != "192.0.2.10" ||
				f.WindowRequests != 10 ||
				f.WindowUniquePaths != 10 ||
				f.WindowNotFoundRatio != 1.0 {

				t.Fatalf("invalid 404 scan: %+v", f)
			}

		case RuleRepeatedAuth:

			if f.ClientIP != "192.0.2.20" ||
				f.WindowAuthFailures != 5 ||
				f.Occurrences != 5 {

				t.Fatalf("invalid repeated auth: %+v", f)
			}

		case RuleBruteForce:

			if f.ClientIP != "192.0.2.20" ||
				f.WindowAuthFailures != 10 ||
				f.Occurrences != 10 {

				t.Fatalf("invalid brute force: %+v", f)
			}

		case RuleAuthFailure:

			var occurrences int64

			switch f.ClientIP {
			case "192.0.2.20":
				occurrences = 10
			case "192.0.2.40", "192.0.2.50":
				occurrences = 4
			default:
				t.Fatalf("unexpected auth client: %+v", f)
			}

			if f.Occurrences != occurrences {
				t.Fatalf("invalid auth count: %+v", f)
			}
		}

		if f.EvidenceTruncated {
			t.Fatalf("unexpected evidence truncation: %+v", f)
		}
	}

	if len(actual) != len(expected) {
		t.Fatalf("unexpected rule coverage: %+v", actual)
	}

	for rule, count := range expected {

		if actual[rule] != count {
			t.Fatalf(
				"rule %s: expected %d, got %d",
				rule, count, actual[rule],
			)
		}
	}

	for i := 1; i < len(report.Findings); i++ {

		if severityRank(report.Findings[i-1].Severity) <
			severityRank(report.Findings[i].Severity) {

			t.Fatal("invalid report severity ordering")
		}
	}
}

func TestDetectionIntegrationReportLimit(t *testing.T) {

	storage := newDetectionIntegrationStorage(t)
	detector := NewDetector(storage)

	report, err := detector.Detect(
		context.Background(),
		testWindow(3000, 3100),
		"all",
		2,
	)

	if err != nil {
		t.Fatal(err)
	}

	if report.EventsAnalyzed != 33 ||
		report.TotalFindings != 11 ||
		len(report.Findings) != 2 ||
		!report.Truncated {

		t.Fatalf("invalid truncated report: %+v", report)
	}

	for _, f := range report.Findings {

		if f.Severity != SeverityHigh {
			t.Fatalf("incorrect finding priority: %+v", f)
		}
	}

	if report.Findings[0].RuleID != RuleBruteForce ||
		report.Findings[1].RuleID != RuleSensitiveScan {

		t.Fatal("invalid high-severity ordering")
	}
}
