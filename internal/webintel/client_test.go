package webintel

import (
	"context"
	"math"
	"testing"
)

func TestClientProfiles(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.ProfileClients(
		context.Background(),
		testWindow(1000, 1100),
		"all",
		100,
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(r.Clients) != 3 {
		t.Fatalf("expected 3 clients: %+v", r.Clients)
	}

	c := r.Clients[0]

	if c.ClientIP != "192.0.2.1" ||
		c.Requests != 4 ||
		c.UniquePaths != 4 ||
		c.UniqueVHosts != 1 ||
		c.UniqueUserAgents != 1 ||
		c.FirstSeen != 1000 ||
		c.LastSeen != 1050 ||
		c.ResponseBytes != 3200 ||
		c.Errors4xx != 2 ||
		c.Errors5xx != 0 ||
		c.Errors404 != 1 ||
		c.Redirects != 0 ||
		c.AuthFailures != 1 {

		t.Fatalf("unexpected client profile: %+v", c)
	}

	if math.Abs(c.PathDiversity-1.0) > 1e-9 ||
		math.Abs(c.NotFoundRatio-0.25) > 1e-9 {

		t.Fatalf("unexpected ratios: %+v", c)
	}

	if r.Clients[1].ClientIP != "192.0.2.2" ||
		r.Clients[1].Redirects != 1 {
		t.Fatal("unexpected redirect profile")
	}

	if r.Clients[2].ClientIP != "192.0.2.3" ||
		r.Clients[2].Errors5xx != 1 ||
		r.Clients[2].ResponseBytes != 0 {
		t.Fatal("unexpected server error profile")
	}
}

func TestClientSourceIsolation(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()
	window := testWindow(1000, 1100)

	t.Run("access", func(t *testing.T) {
		r, err := a.ProfileClients(
			ctx, window, "access", 100,
		)

		if err != nil {
			t.Fatal(err)
		}

		if len(r.Clients) != 3 {
			t.Fatal("expected 3 access clients")
		}

		c := r.Clients[0]

		if c.Requests != 2 ||
			c.AuthFailures != 0 ||
			c.Errors404 != 1 ||
			c.ResponseBytes != 1152 {
			t.Fatalf("unexpected access profile: %+v", c)
		}
	})

	t.Run("netwatch", func(t *testing.T) {
		r, err := a.ProfileClients(
			ctx, window, "netwatch", 100,
		)

		if err != nil {
			t.Fatal(err)
		}

		if len(r.Clients) != 1 {
			t.Fatal("expected 1 netwatch client")
		}

		c := r.Clients[0]

		if c.Requests != 2 ||
			c.AuthFailures != 1 ||
			c.Errors404 != 0 ||
			c.ResponseBytes != 2048 {
			t.Fatalf("unexpected netwatch profile: %+v", c)
		}
	})
}

func TestClientWindow(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.ProfileClients(
		context.Background(),
		testWindow(1010, 1040),
		"all",
		100,
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(r.Clients) != 3 {
		t.Fatal("expected 3 clients")
	}

	for _, c := range r.Clients {
		if c.Requests != 1 ||
			c.FirstSeen < 1010 ||
			c.LastSeen >= 1040 ||
			c.AuthFailures != 0 {
			t.Fatalf("unexpected window profile: %+v", c)
		}
	}
}

func TestClientLimit(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.ProfileClients(
		context.Background(),
		testWindow(1000, 1100),
		"all",
		1,
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(r.Clients) != 1 ||
		r.Clients[0].ClientIP != "192.0.2.1" ||
		r.Limit != 1 {
		t.Fatalf("unexpected limited report: %+v", r)
	}
}

func TestClientEmpty(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))

	r, err := a.ProfileClients(
		context.Background(),
		testWindow(3000, 4000),
		"all",
		100,
	)

	if err != nil {
		t.Fatal(err)
	}

	if r.Clients == nil || len(r.Clients) != 0 {
		t.Fatal("expected empty client array")
	}
}

func TestClientInvalidInput(t *testing.T) {
	a := NewAggregator(newAggregationTestStorage(t))
	ctx := context.Background()

	tests := []struct {
		name   string
		window AggregationWindow
		source string
		limit  int
	}{
		{
			"empty window",
			testWindow(1000, 1000),
			"all", 100,
		},
		{
			"reversed window",
			testWindow(1100, 1000),
			"all", 100,
		},
		{
			"invalid source",
			testWindow(1000, 1100),
			"invalid", 100,
		},
		{
			"SQL injection",
			testWindow(1000, 1100),
			"access' OR 1=1 --", 100,
		},
		{
			"zero limit",
			testWindow(1000, 1100),
			"all", 0,
		},
		{
			"negative limit",
			testWindow(1000, 1100),
			"all", -1,
		},
		{
			"excessive limit",
			testWindow(1000, 1100),
			"all", 10001,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := a.ProfileClients(
				ctx,
				tc.window,
				tc.source,
				tc.limit,
			)

			if err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
