package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func testNetwatchDispatcher(endpoint string) *netwatchDispatcher {
	return &netwatchDispatcher{
		endpoint: endpoint,
		token:    "test-token",
		client:   &http.Client{Timeout: time.Second},
		queue:    make(chan netwatchEvent, 128),
	}
}

func TestNetWatchSEV1Delivery(t *testing.T) {
	var received atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("method = %s", r.Method)
			}
			if r.URL.Path != "/api/events/xray" {
				t.Errorf("path = %s", r.URL.Path)
			}
			if r.Header.Get("Authorization") != "Bearer test-token" {
				t.Error("invalid authorization")
			}

			var event netwatchEvent
			if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
				t.Errorf("decode: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			if event.Type != "suricata_sev1" ||
				event.Severity != "critical" ||
				event.Status != "start" {
				t.Errorf("unexpected event: %+v", event)
			}

			received.Add(1)
			w.WriteHeader(http.StatusAccepted)
		},
	))
	defer server.Close()

	d := testNetwatchDispatcher(server.URL + "/api/events/xray")

	err := d.deliver(context.Background(), netwatchEvent{
		ID:       "test-sev1",
		Source:   "xray",
		Type:     "suricata_sev1",
		Severity: "critical",
		Status:   "start",
		Target:   "192.0.2.10 -> 192.0.2.20:443",
	})

	if err != nil {
		t.Fatalf("delivery failed: %v", err)
	}
	if received.Load() != 1 {
		t.Fatalf("received %d requests, want 1", received.Load())
	}
}

func TestSuricataSeverityFilter(t *testing.T) {
	for _, tc := range []struct {
		severity int
		want     bool
	}{
		{1, true},
		{2, false},
		{3, false},
		{4, false},
	} {
		data, err := json.Marshal(map[string]int{
			"severity": tc.severity,
		})
		if err != nil {
			t.Fatal(err)
		}

		event := Event{
			Source: "suricata",
			Type:   "alert",
			Data:   data,
		}

		if got := isSuricataSEV1(event); got != tc.want {
			t.Errorf(
				"severity=%d: got %v, want %v",
				tc.severity, got, tc.want,
			)
		}
	}
}

func TestNetWatchRetry503(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		},
	))
	defer server.Close()

	d := testNetwatchDispatcher(server.URL)

	ctx, cancel := context.WithTimeout(
		context.Background(), 8*time.Second,
	)
	defer cancel()

	err := d.deliver(ctx, netwatchEvent{
		ID:       "retry-test",
		Source:   "xray",
		Type:     "suricata_sev1",
		Severity: "critical",
		Status:   "start",
	})

	if err != nil {
		t.Fatalf("retry delivery failed: %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("attempts=%d, want 3", attempts.Load())
	}
}

func TestNetWatchNoRetry401(t *testing.T) {
	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		},
	))
	defer server.Close()

	d := testNetwatchDispatcher(server.URL)

	err := d.deliver(context.Background(), netwatchEvent{
		ID:       "auth-test",
		Source:   "xray",
		Type:     "suricata_sev1",
		Severity: "critical",
		Status:   "start",
	})

	if err == nil {
		t.Fatal("expected HTTP 401 error")
	}
	if attempts.Load() != 1 {
		t.Fatalf("attempts=%d, want 1", attempts.Load())
	}
}
