package webintel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newAggregationTestStorage(t *testing.T) *Storage {
	t.Helper()

	storage := NewStorage(
		filepath.Join(t.TempDir(), "aggregation.db"),
	)

	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	if _, err := storage.execute(
		ctx, string(schema),
	); err != nil {
		t.Fatal(err)
	}

	_, err = storage.execute(ctx, `
INSERT INTO http_events (
    source, inode, line_offset, timestamp,
    vhost, client_ip, method, path,
    protocol, status, response_bytes,
    referer, user_agent, has_query,
    auth_failure, imported_at
) VALUES
(
    'access', 100, 0, 1000,
    'www.example.org', '192.0.2.1',
    'GET', '/', 'HTTP/1.1',
    200, 1024, '', 'test', 0, 0, 2000
),
(
    'access', 100, 100, 1010,
    'www.example.org', '192.0.2.1',
    'GET', '/missing', 'HTTP/1.1',
    404, 128, '', 'test', 0, 0, 2000
),
(
    'access', 100, 200, 1020,
    'old.example.org', '192.0.2.2',
    'GET', '/', 'HTTP/1.1',
    301, 0, '', 'test', 0, 0, 2000
),
(
    'access', 100, 300, 1030,
    'www.example.org', '192.0.2.3',
    'GET', '/error', 'HTTP/1.1',
    500, -1, '', 'test', 0, 0, 2000
),
(
    'netwatch', 200, 0, 1040,
    'www.example.org', '192.0.2.1',
    'POST', '/netwatch/login', 'HTTP/1.1',
    401, 0, '', 'test', 0, 1, 2000
),
(
    'netwatch', 200, 100, 1050,
    'www.example.org', '192.0.2.1',
    'GET', '/netwatch/', 'HTTP/1.1',
    200, 2048, '', 'test', 0, 0, 2000
);
`)
	if err != nil {
		t.Fatal(err)
	}

	return storage
}

func testWindow(from, to int64) AggregationWindow {
	return AggregationWindow{
		From: time.Unix(from, 0).UTC(),
		To:   time.Unix(to, 0).UTC(),
	}
}

func TestAggregationAll(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	window := testWindow(1000, 1100)

	r, err := a.Aggregate(
		context.Background(), window, "all",
	)
	if err != nil {
		t.Fatal(err)
	}

	expected := TrafficSummary{
		Requests:      6,
		UniqueIPs:     3,
		ResponseBytes: 3200,
		UnknownBytes:  1,
		Errors4xx:     2,
		Errors5xx:     1,
		AuthFailures:  1,
	}

	if r.Traffic != expected {
		t.Fatalf(
			"unexpected traffic: %+v",
			r.Traffic,
		)
	}

	if r.Source != "all" ||
		!r.Window.From.Equal(window.From) ||
		!r.Window.To.Equal(window.To) {
		t.Fatalf("unexpected report metadata")
	}

	if len(r.VHosts) != 3 {
		t.Fatalf("unexpected vhosts: %+v", r.VHosts)
	}

	if len(r.Status) != 6 {
		t.Fatalf("unexpected status: %+v", r.Status)
	}

	if len(r.Methods) != 3 {
		t.Fatalf("unexpected methods: %+v", r.Methods)
	}

	var vhostTotal, statusTotal, methodTotal int64

	for _, v := range r.VHosts {
		vhostTotal += v.Requests
	}

	for _, s := range r.Status {
		statusTotal += s.Requests
	}

	for _, m := range r.Methods {
		methodTotal += m.Requests
	}

	if vhostTotal != r.Traffic.Requests ||
		statusTotal != r.Traffic.Requests ||
		methodTotal != r.Traffic.Requests {
		t.Fatal("inconsistent aggregation totals")
	}
}

func TestAggregationSourceIsolation(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()
	window := testWindow(1000, 1100)

	tests := []struct {
		source   string
		expected TrafficSummary
	}{
		{
			source: "access",
			expected: TrafficSummary{
				Requests:      4,
				UniqueIPs:     3,
				ResponseBytes: 1152,
				UnknownBytes:  1,
				Errors4xx:     1,
				Errors5xx:     1,
			},
		},
		{
			source: "netwatch",
			expected: TrafficSummary{
				Requests:      2,
				UniqueIPs:     1,
				ResponseBytes: 2048,
				Errors4xx:     1,
				AuthFailures:  1,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.source, func(t *testing.T) {
			r, err := a.Aggregate(
				ctx, window, tc.source,
			)
			if err != nil {
				t.Fatal(err)
			}

			if r.Traffic != tc.expected {
				t.Fatalf(
					"unexpected traffic: %+v",
					r.Traffic,
				)
			}

			for _, v := range r.VHosts {
				if v.Source != tc.source {
					t.Fatal("vhost source leakage")
				}
			}

			for _, s := range r.Status {
				if s.Source != tc.source {
					t.Fatal("status source leakage")
				}
			}

			for _, m := range r.Methods {
				if m.Source != tc.source {
					t.Fatal("method source leakage")
				}
			}
		})
	}
}

func TestAggregationWindow(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.Aggregate(
		context.Background(),
		testWindow(1010, 1040),
		"all",
	)
	if err != nil {
		t.Fatal(err)
	}

	if r.Traffic.Requests != 3 ||
		r.Traffic.UniqueIPs != 3 ||
		r.Traffic.ResponseBytes != 128 ||
		r.Traffic.UnknownBytes != 1 ||
		r.Traffic.Errors4xx != 1 ||
		r.Traffic.Errors5xx != 1 ||
		r.Traffic.AuthFailures != 0 {

		t.Fatalf(
			"unexpected window result: %+v",
			r.Traffic,
		)
	}
}

func TestAggregationEmpty(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.Aggregate(
		context.Background(),
		testWindow(3000, 4000),
		"all",
	)
	if err != nil {
		t.Fatal(err)
	}

	if r.Traffic != (TrafficSummary{}) {
		t.Fatalf("expected empty traffic: %+v", r)
	}

	if len(r.VHosts) != 0 ||
		len(r.Status) != 0 ||
		len(r.Methods) != 0 {
		t.Fatal("expected empty collections")
	}

	if r.VHosts == nil ||
		r.Status == nil ||
		r.Methods == nil {
		t.Fatal("expected arrays, not null")
	}
}

func TestAggregationInvalidInput(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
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
			_, err := a.Aggregate(
				ctx, tc.window, tc.source,
			)

			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
