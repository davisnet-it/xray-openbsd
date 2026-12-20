package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/davisnet-it/xray-openbsd/internal/webintel"
)

func TestDev6MediumPolicy(t *testing.T) {
	base := webintel.Finding{
		Severity: webintel.SeverityMedium, ClientIP: "8.8.8.8",
		FirstSeen: 100, LastSeen: 135,
	}
	tests := []struct {
		name string
		rule string
		edit func(*webintel.Finding)
		want bool
	}{
		{"lone sensitive request", webintel.RuleSensitivePath, func(f *webintel.Finding) {
			f.Occurrences, f.Paths = 1, []string{"/hidden"}
		}, false},
		{"repeated same path", webintel.RuleSensitivePath, func(f *webintel.Finding) {
			f.Occurrences, f.Paths = 3, []string{"/hidden", "/Hidden"}
		}, false},
		{"distinct sensitive paths", webintel.RuleSensitivePath, func(f *webintel.Finding) {
			f.Occurrences, f.Paths = 3, []string{"/hidden", "/another"}
		}, true},
		{"connect alone", webintel.RuleConnectAnomaly, func(f *webintel.Finding) {
			f.Occurrences = 20
		}, false},
		{"404 scan alone", webintel.RuleNotFoundScan, func(f *webintel.Finding) {
			f.WindowUniquePaths, f.WindowNotFoundRatio = 12, 0.9
		}, false},
		{"corroborated 404 scan", webintel.RuleNotFoundScan, func(f *webintel.Finding) {
			f.WindowUniquePaths, f.WindowNotFoundRatio, f.WindowSensitivePaths = 12, 0.9, 2
		}, true},
		{"five auth failures", webintel.RuleRepeatedAuth, func(f *webintel.Finding) {
			f.WindowAuthFailures = 5
		}, false},
		{"eight auth failures", webintel.RuleRepeatedAuth, func(f *webintel.Finding) {
			f.WindowAuthFailures = 8
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			f.RuleID = tc.rule
			tc.edit(&f)
			if _, ok := reportEligible(f, 100, nil, reportHighAndMedium); ok != tc.want {
				t.Fatalf("medium eligibility = %t, want %t", ok, tc.want)
			}
			for _, mode := range []webReportMode{reportHighOnly, reportOff} {
				if _, ok := reportEligible(f, 100, nil, mode); ok {
					t.Fatalf("medium sent in mode %s", mode)
				}
			}
			if _, ok := reportEligible(f, 101, nil, reportHighAndMedium); ok {
				t.Fatal("medium finding from before activation")
			}
			if _, ok := reportEligible(f, 100, []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}, reportHighAndMedium); ok {
				t.Fatal("allowlisted medium finding")
			}
			f.Severity = webintel.SeverityLow
			if _, ok := reportEligible(f, 100, nil, reportHighAndMedium); ok {
				t.Fatal("low finding accepted")
			}
		})
	}
}

func TestDev6ReportMode(t *testing.T) {
	for _, want := range []webReportMode{reportHighOnly, reportHighAndMedium, reportOff} {
		got, err := parseWebReportMode(string(want) + "\n")
		if err != nil || got != want {
			t.Fatalf("mode = %q, err = %v; want %q", got, err, want)
		}
	}
	got, err := parseWebReportMode("invalid")
	if err == nil || got != reportOff {
		t.Fatal("invalid setting did not fail closed")
	}
}

func TestDev6LongSpikeStopsOnceAndRearmsAfterQuiet(t *testing.T) {
	start := time.Unix(1000, 0)
	c := &spikeCapture{
		event: SpikeEvent{ID: "test-spike", Direction: "download", Start: start, Status: "IN PROGRESS", PeakMbps: 210},
		lastAbove: start, captureStarted: true,
		progressEvery: 10 * time.Second, nextProgress: start.Add(10 * time.Second),
	}
	m := spikeMonitor{active: c, config: SpikeConfig{DurationSeconds: 5}}
	var notices []netwatchEvent
	var stops []string
	notify := func(event netwatchEvent) bool {
		notices = append(notices, event)
		return true
	}
	stop := func(id string) bool {
		stops = append(stops, id)
		return true
	}
	for sec := 1; sec <= 600; sec++ {
		now := start.Add(time.Duration(sec) * time.Second)
		c.lastAbove = now
		m.advance(now, notify, stop)
		if m.active != c || len(notices) != min(sec/10, 3) {
			t.Fatalf("second %d: unexpected lifecycle or %d notices", sec, len(notices))
		}
	}
	if len(stops) != 1 || stops[0] != "test-spike" || !c.event.CaptureLimitHit {
		t.Fatalf("unexpected stop requests: %v", stops)
	}
	for i, event := range notices {
		if event.Status != "start" || !strings.Contains(event.Target, "ancora in progress") ||
			strings.Contains(event.Target, "limite cattura PCAP") != (i == 2) ||
			i > 0 && event.ID == notices[i-1].ID {
			t.Fatalf("unexpected notice %d: %+v", i, event)
		}
	}
	m.advance(c.lastAbove.Add(4*time.Second), notify, stop)
	if m.active != c {
		t.Fatal("brief dip split the episode")
	}
	m.rxRun, m.txRun = 4, 4
	m.advance(c.lastAbove.Add(5*time.Second), notify, stop)
	if m.active != nil || len(m.events) != 1 || m.events[0].Status != "COMPLETED" ||
		!m.events[0].CaptureLimitHit || len(notices) != 3 || len(stops) != 1 || m.rxRun != 0 || m.txRun != 0 {
		t.Fatal("quiet reset did not close the episode without another notice")
	}
}

func TestDev6ShortSpikeAndNoCaptureDoNotSendProgress(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, capture := range []bool{true, false} {
		c := &spikeCapture{
			event: SpikeEvent{ID: "test-spike", Start: start, Status: "IN PROGRESS"},
			lastAbove: start, captureStarted: capture,
			progressEvery: 10 * time.Second, nextProgress: start.Add(10 * time.Second),
		}
		m := spikeMonitor{active: c, config: SpikeConfig{DurationSeconds: 5}}
		for sec := 1; sec <= 15; sec++ {
			now := start.Add(time.Duration(sec) * time.Second)
			if !capture || sec < 5 {
				c.lastAbove = now
			}
			m.advance(now, func(netwatchEvent) bool {
				t.Error("unexpected progress")
				return false
			}, func(string) bool {
				t.Error("unexpected stop")
				return false
			})
		}
	}
}

func TestDev6AutoStopNeverStopsManualOrOtherID(t *testing.T) {
	auto, manual := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		fritzState.Lock()
		fritzState.running, fritzState.activeID = false, ""
		fritzState.autoStop, fritzState.manualStop = nil, nil
		fritzState.Unlock()
	})
	fritzState.Lock()
	fritzState.running, fritzState.activeID, fritzState.manualStop = true, "manual", manual
	fritzState.Unlock()
	if stopAutomaticFritz("manual") {
		t.Fatal("manual session stopped")
	}
	fritzState.Lock()
	fritzState.activeID, fritzState.autoStop, fritzState.manualStop = "auto", auto, nil
	fritzState.Unlock()
	if stopAutomaticFritz("older") || !stopAutomaticFritz("auto") || !stopAutomaticFritz("auto") {
		t.Fatal("stop was not scoped to the current automatic session")
	}
	select {
	case <-manual:
		t.Fatal("manual stop channel closed")
	default:
	}
	select {
	case <-auto:
	default:
		t.Fatal("automatic stop channel not closed")
	}
}
