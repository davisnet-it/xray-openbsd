package webintel

import (
	"errors"
	"testing"
)

func TestParseAccess(t *testing.T) {
	line := `www.example.com 192.0.2.95 - - [06/Dec/2026:00:19:27 +0100] "GET /assets/example.webp HTTP/1.1" 304 0 "https://www.example.com/" "Mozilla/5.0"`

	e, err := parseHTTPLine("access", line)
	if err != nil {
		t.Fatal(err)
	}

	if e.Source != "access" ||
		e.VHost != "www.example.com" ||
		e.ClientIP != "192.0.2.95" ||
		e.Method != "GET" ||
		e.Path != "/assets/example.webp" ||
		e.Protocol != "HTTP/1.1" ||
		e.Status != 304 ||
		e.Bytes != 0 ||
		e.StatusClass() != 3 {
		t.Fatalf("unexpected event: %+v", e)
	}

	if e.Timestamp.Format("2006-01-02T15:04:05Z") !=
		"2026-12-05T23:19:27Z" {
		t.Fatalf("invalid UTC timestamp: %s", e.Timestamp)
	}
}

func TestParseIPv6(t *testing.T) {
	line := `www.example.com 2001:db8::1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/2.0" 200 6156 "" "TestAgent"`

	e, err := parseHTTPLine("access", line)
	if err != nil {
		t.Fatal(err)
	}

	if e.ClientIP != "2001:db8::1" ||
		e.Status != 200 ||
		e.Bytes != 6156 {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestAuthFailure(t *testing.T) {
	line := `www.example.com 198.51.100.110 - - [05/Oct/2026:15:52:18 +0200] "POST /netwatch/login HTTP/1.1" 401 0 "" "Mozilla/5.0"`

	e, err := parseHTTPLine("netwatch", line)
	if err != nil {
		t.Fatal(err)
	}

	if !e.IsAuthFailure() {
		t.Fatal("authentication failure not detected")
	}

	e.Status = 303
	if e.IsAuthFailure() {
		t.Fatal("redirect classified as authentication failure")
	}

	e.Status = 200
	e.Method = "GET"
	if e.IsAuthFailure() {
		t.Fatal("login page classified as authentication failure")
	}
}

func TestQuerySanitization(t *testing.T) {
	line := `www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET /api/test?token=secret HTTP/1.1" 404 128 "https://example.com/?session=secret" "TestAgent"`

	e, err := parseHTTPLine("access", line)
	if err != nil {
		t.Fatal(err)
	}

	if e.Path != "/api/test" ||
		e.Referer != "https://example.com/" ||
		!e.HasQuery ||
		e.Status != 404 {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestRotationMarker(t *testing.T) {
	line := `2026-12-05T23:00:01.219Z web-example newsyslog[40155]: logfile turned over`

	_, err := parseHTTPLine("access", line)

	if !errors.Is(err, ErrRotation) {
		t.Fatalf("expected rotation marker, got %v", err)
	}
}

func TestUnknownResponseSize(t *testing.T) {
	line := `www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 200 - "" "TestAgent"`

	e, err := parseHTTPLine("access", line)
	if err != nil {
		t.Fatal(err)
	}

	if e.Bytes != -1 {
		t.Fatalf("expected unknown size, got %d", e.Bytes)
	}
}

func TestMalformedLines(t *testing.T) {
	lines := []string{
		`invalid log line`,
		`www.example.com invalid-ip - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 200 0 "" "TestAgent"`,
		`www.example.com 192.0.2.1 - - [invalid-date] "GET / HTTP/1.1" 200 0 "" "TestAgent"`,
		`www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 999 0 "" "TestAgent"`,
		`www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 200 -20 "" "TestAgent"`,
	}

	for _, line := range lines {
		_, err := parseHTTPLine("access", line)
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("expected malformed error for %q, got %v",
				line, err)
		}
	}
}

func TestEmptyLine(t *testing.T) {
	_, err := parseHTTPLine("access", "\r\n")
	if !errors.Is(err, ErrEmptyLine) {
		t.Fatalf("expected empty line error, got %v", err)
	}
}

func TestUnsupportedSource(t *testing.T) {
	_, err := parseHTTPLine("error", "test")
	if err == nil {
		t.Fatal("unsupported source accepted")
	}
}
func TestShortRedirectLog(t *testing.T) {
	line := `legacy.example.com 203.0.113.212 - - [07/Dec/2026:01:08:11 +0100] "GET /app/.env HTTP/1.1" 301 0`

	e, err := parseHTTPLine("access", line)
	if err != nil {
		t.Fatal(err)
	}

	if e.VHost != "legacy.example.com" ||
		e.ClientIP != "203.0.113.212" ||
		e.Method != "GET" ||
		e.Path != "/app/.env" ||
		e.Status != 301 ||
		e.Referer != "" ||
		e.UserAgent != "" {
		t.Fatalf("unexpected event: %+v", e)
	}
}

func TestUnknownHTTPRequest(t *testing.T) {
	line := `www.example.com 192.0.2.126 - - [06/Dec/2026:01:48:54 +0100] "<UNKNOWN> " 400 0 "" ""`

	e, err := parseHTTPLine("access", line)
	if err != nil {
		t.Fatal(err)
	}

	if e.Method != "UNKNOWN" ||
		e.Status != 400 ||
		e.Path != "" ||
		e.ClientIP != "192.0.2.126" {
		t.Fatalf("unexpected event: %+v", e)
	}
}
