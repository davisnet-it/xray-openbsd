package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestSecurityIntelligenceGroupsAndCorrelatesSQLiteHistory(t *testing.T) {
	db := filepath.Join(t.TempDir(), "xray.db")
	if err := initScanHistory(db); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	alert := Event{
		Timestamp: now, Source: "suricata", Type: "alert", SrcIP: "2001:db8::10", DestIP: "2001:db8::20",
		SrcPort: 50000, DestPort: 443, Protocol: "TCP",
		Data: json.RawMessage(`{"signature_id":42,"signature":"Example rule","action":"allowed"}`),
	}
	repeat := alert
	repeat.Timestamp = now.Add(time.Second)
	block := Event{
		Timestamp: now.Add(2 * time.Second), Source: "pf", Type: "block",
		SrcIP: alert.DestIP, DestIP: alert.SrcIP,
		Data: json.RawMessage(`{"direction":"INBOUND","detail":"rule 1/(match) block out on re0: 2001:db8::20.443 > 2001:db8::10.50000: Flags [S]"}`),
	}
	unrelated := alert
	unrelated.DestPort = 8443
	unrelated.Timestamp = now.Add(3 * time.Second)
	outside := block
	outside.Timestamp = now.Add(61 * time.Second)
	if err := persistEvents([]Event{alert, alert, repeat, block, unrelated, outside}, "", nil); err != nil {
		t.Fatal(err)
	}
	if err := initScanHistory(db); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	securityIntelligenceAPI(rec, httptest.NewRequest(http.MethodGet, "/api/security-intelligence?view=correlated", nil))
	var response struct{ Groups []securityGroup }
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &response) != nil || len(response.Groups) != 1 {
		t.Fatalf("unexpected groups: %d %s", rec.Code, rec.Body)
	}
	group := response.Groups[0]
	if !group.Correlated || group.Count != 3 || len(group.Signals) != 2 ||
		group.Signals[0].Count != 2 || group.Signals[0].EventID != 3 || group.Signals[1].EventID != 4 ||
		!reflect.DeepEqual(group.Signals[0].EventIDs, []int64{2, 3}) ||
		!reflect.DeepEqual(group.Signals[1].EventIDs, []int64{4}) {
		t.Fatalf("wrong counts, sources or correlation: %+v", group)
	}
	events, _, _ := eventPage(t, "?after=0")
	if len(events) != 6 {
		t.Fatalf("grouping changed raw feed: %+v", events)
	}
	matches, next, more := eventPage(t, "?q=EXAMPLE+rule&source=suricata&after=2&limit=1")
	if len(matches) != 1 || matches[0].ID != 3 || next != 3 || !more {
		t.Fatalf("unexpected search page: %+v, next=%d, more=%t", matches, next, more)
	}
	matches, _, _ = eventPage(t, "?q=%27+OR+1%3D1")
	if len(matches) != 0 {
		t.Fatalf("search term was not treated literally: %+v", matches)
	}
}

func TestSecurityActivityUsesStoredEventTimestamps(t *testing.T) {
	if err := initScanHistory(filepath.Join(t.TempDir(), "xray.db")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Hour)
	when := now.Add(-2 * time.Hour)
	alert := Event{Timestamp: when.In(time.FixedZone("offset", 7200)), Source: "suricata", Type: "alert"}
	block := Event{Timestamp: when, Source: "pf", Type: "block"}
	old := Event{Timestamp: now.Add(-24 * time.Hour), Source: "pf", Type: "block"}
	flow := Event{Timestamp: when, Source: "suricata", Type: "flow"}
	future := Event{Timestamp: now.Add(2 * time.Hour), Source: "suricata", Type: "alert"}
	if err := persistEvents([]Event{alert, alert, block, block, old, flow, future}, "", nil); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	securityActivityAPI(rec, httptest.NewRequest(http.MethodGet, "/api/security-activity", nil))
	var activity struct {
		Buckets []securityActivityBucket
		Totals  securityActivityBucket
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &activity) != nil || len(activity.Buckets) != 24 {
		t.Fatalf("unexpected activity: %d %s", rec.Code, rec.Body)
	}
	for _, bucket := range activity.Buckets {
		if bucket.Start.Equal(when) {
			if bucket.SuricataAlerts != 1 || bucket.PFBlocks != 2 {
				t.Fatalf("wrong UTC bucket: %+v", bucket)
			}
		} else if bucket.SuricataAlerts != 0 || bucket.PFBlocks != 0 {
			t.Fatalf("unexpected activity outside the UTC bucket: %+v", bucket)
		}
	}
	if activity.Totals.SuricataAlerts != 1 || activity.Totals.PFBlocks != 2 {
		t.Fatalf("wrong totals: %+v", activity.Totals)
	}
}

func readSuricataHealthAPI(t *testing.T) eveHealth {
	t.Helper()
	rec := httptest.NewRecorder()
	healthAPI(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var health HealthData
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &health) != nil {
		t.Fatalf("unexpected health response: %d %s", rec.Code, rec.Body)
	}
	return health.Suricata
}

func TestSuricataOfflineWithFreshEveAndStalledImporter(t *testing.T) {
	dir := t.TempDir()
	if err := initScanHistory(filepath.Join(dir, "xray.db")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "eve.json")
	if err := os.WriteFile(path, []byte(eveLine("alert")), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runEveImporter(ctx, suricataConfig{EVEPath: path}, func(context.Context) (string, string) {
			return "stopped", "Suricata process not found"
		})
	}()
	defer func() {
		cancel()
		<-done
		publishEveHealth(eveHealth{Status: "disabled"})
	}()
	deadline := time.Now().Add(3 * time.Second)
	var health eveHealth
	for time.Now().Before(deadline) {
		health = currentEveHealth()
		if health.Status == "offline" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	health = readSuricataHealthAPI(t)
	if health.Status != "offline" || health.Process != "stopped" || health.EVE != "fresh" || health.Importer != "operational" {
		t.Fatalf("offline with fresh file: %+v", health)
	}
	cancel()
	<-done
	oldPoll := time.Now().Add(-time.Minute)
	health.LastPoll = &oldPoll
	publishEveHealth(health)
	if stalled := currentEveHealth(); stalled.Status != "degraded" || stalled.Importer != "stalled" {
		t.Fatalf("expired importer: %+v", stalled)
	}
}

func TestSuricataConfigKeepsExistingFileAndEnvFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray.json")
	t.Setenv("XRAY_EVE_PATH", "/var/log/suricata/eve.json")
	t.Setenv("XRAY_EVE_STALE_AFTER", "45s")
	conf, err := readSuricataConfig(path)
	if err != nil || conf.EVEPath != "/var/log/suricata/eve.json" || conf.StaleAfter != "45s" {
		t.Fatalf("legacy environment: %+v %v", conf, err)
	}
	if err := os.WriteFile(path, []byte(`{"suricata":{"enabled":false,"eve_path":"/custom/eve.json","stale_after":"2m"},"spike":{"duration_seconds":5}}`), 0600); err != nil {
		t.Fatal(err)
	}
	conf, err = readSuricataConfig(path)
	if err != nil || conf.Enabled == nil || *conf.Enabled || conf.EVEPath != "/custom/eve.json" || conf.StaleAfter != "2m" {
		t.Fatalf("existing configuration: %+v %v", conf, err)
	}
}
