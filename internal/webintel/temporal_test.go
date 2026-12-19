package webintel

import (
	"context"
	"testing"
)

func TestTemporalMinute(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.AggregateTemporal(
		context.Background(),
		testWindow(1000, 1100),
		"all",
		"minute",
	)

	if err != nil {
		t.Fatal(err)
	}

	if r.BucketSize != 60 ||
		r.Granularity != "minute" ||
		r.Source != "all" ||
		len(r.Buckets) != 3 {
		t.Fatalf("unexpected report: %+v", r)
	}

	expected := []TemporalBucket{
		{
			Timestamp:     960,
			Requests:      2,
			UniqueIPs:     1,
			ResponseBytes: 1152,
			Errors4xx:     1,
			Errors404:     1,
		},
		{
			Timestamp:     1020,
			Requests:      4,
			UniqueIPs:     3,
			ResponseBytes: 2048,
			UnknownBytes:  1,
			Errors4xx:     1,
			Errors5xx:     1,
			AuthFailures:  1,
		},
		{
			Timestamp: 1080,
		},
	}

	for i, want := range expected {
		if r.Buckets[i] != want {
			t.Fatalf(
				"bucket %d: got %+v, want %+v",
				i, r.Buckets[i], want,
			)
		}
	}
}

func TestTemporalGranularity(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()

	tests := []struct {
		granularity string
		bucketSize  int64
	}{
		{"hour", 3600},
		{"day", 86400},
	}

	for _, tc := range tests {
		t.Run(tc.granularity, func(t *testing.T) {

			r, err := a.AggregateTemporal(
				ctx,
				testWindow(1000, 1100),
				"all",
				tc.granularity,
			)

			if err != nil {
				t.Fatal(err)
			}

			if r.BucketSize != tc.bucketSize ||
				len(r.Buckets) != 1 {
				t.Fatalf("unexpected report: %+v", r)
			}

			expected := TemporalBucket{
				Timestamp:     0,
				Requests:      6,
				UniqueIPs:     3,
				ResponseBytes: 3200,
				UnknownBytes:  1,
				Errors4xx:     2,
				Errors5xx:     1,
				Errors404:     1,
				AuthFailures:  1,
			}

			if r.Buckets[0] != expected {
				t.Fatalf(
					"unexpected bucket: %+v",
					r.Buckets[0],
				)
			}
		})
	}
}

func TestTemporalSourceIsolation(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()

	tests := []struct {
		source       string
		requests     int64
		authFailures int64
	}{
		{"access", 4, 0},
		{"netwatch", 2, 1},
	}

	for _, tc := range tests {
		t.Run(tc.source, func(t *testing.T) {

			r, err := a.AggregateTemporal(
				ctx,
				testWindow(1000, 1100),
				tc.source,
				"minute",
			)

			if err != nil {
				t.Fatal(err)
			}

			var requests, failures int64

			for _, b := range r.Buckets {
				requests += b.Requests
				failures += b.AuthFailures
			}

			if requests != tc.requests ||
				failures != tc.authFailures {
				t.Fatalf(
					"unexpected source totals: %+v",
					r,
				)
			}
		})
	}
}

func TestTemporalWindow(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.AggregateTemporal(
		context.Background(),
		testWindow(1010, 1040),
		"all",
		"minute",
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(r.Buckets) != 2 {
		t.Fatalf("unexpected buckets: %+v", r.Buckets)
	}

	if r.Buckets[0].Requests != 1 ||
		r.Buckets[1].Requests != 2 ||
		r.Buckets[0].Errors404 != 1 ||
		r.Buckets[1].Errors5xx != 1 ||
		r.Buckets[1].AuthFailures != 0 {

		t.Fatalf("unexpected window: %+v", r)
	}
}

func TestTemporalEmpty(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.AggregateTemporal(
		context.Background(),
		testWindow(3600, 3780),
		"all",
		"minute",
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(r.Buckets) != 3 {
		t.Fatalf("expected 3 empty buckets")
	}

	for i, b := range r.Buckets {
		expected := TemporalBucket{
			Timestamp: 3600 + int64(i)*60,
		}

		if b != expected {
			t.Fatalf("unexpected empty bucket: %+v", b)
		}
	}
}

func TestTemporalBucketLimit(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()

	r, err := a.AggregateTemporal(
		ctx,
		testWindow(0, 600000),
		"all",
		"minute",
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(r.Buckets) != 10000 {
		t.Fatalf(
			"unexpected bucket count: %d",
			len(r.Buckets),
		)
	}

	_, err = a.AggregateTemporal(
		ctx,
		testWindow(0, 600001),
		"all",
		"minute",
	)

	if err == nil {
		t.Fatal("expected bucket limit error")
	}
}

func TestTemporalInvalidInput(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()

	tests := []struct {
		name        string
		window      AggregationWindow
		source      string
		granularity string
	}{
		{
			"empty window",
			testWindow(1000, 1000),
			"all", "minute",
		},
		{
			"reversed window",
			testWindow(1100, 1000),
			"all", "minute",
		},
		{
			"negative timestamp",
			testWindow(-100, 1000),
			"all", "minute",
		},
		{
			"invalid source",
			testWindow(1000, 1100),
			"invalid", "minute",
		},
		{
			"SQL injection",
			testWindow(1000, 1100),
			"access' OR 1=1 --", "minute",
		},
		{
			"invalid granularity",
			testWindow(1000, 1100),
			"all", "second",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			_, err := a.AggregateTemporal(
				ctx,
				tc.window,
				tc.source,
				tc.granularity,
			)

			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
