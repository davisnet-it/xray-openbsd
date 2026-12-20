package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func dashboardTestData(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := initScanHistory(filepath.Join(dir, "xray.db")); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	client, remote := "192.168.20.2", "8.8.4.4"
	const flow = 18446744073709551615
	var events []Event
	add := func(when time.Duration, kind string, id uint64, fields string) {
		t.Helper()
		line := fmt.Sprintf(`{"timestamp":%q,"event_type":%q,"flow_id":%d,"src_ip":%q,"dest_ip":%q,"src_port":50000,"dest_port":443,"proto":"TCP",%s}`,
			now.Add(when).Format(time.RFC3339Nano), kind, id, client, remote, fields)
		event, invalid := parseEve([]byte(line))
		if invalid || event.Type == "" {
			t.Fatalf("invalid EVE fixture: %s", line)
		}
		events = append(events, event)
	}
	alert := `"alert":{"signature_id":41,"gid":1,"severity":1,"category":"Test category","signature":"A <script> alert"},"app_proto":"tls"`
	add(-4*time.Minute, "alert", flow, alert)
	add(-4*time.Minute+time.Second, "alert", flow, alert)
	add(-4*time.Minute+2*time.Second, "alert", flow-1, alert)
	add(-2*time.Minute, "alert", flow, alert)
	add(-2*time.Hour, "alert", flow, alert)
	add(-5*time.Minute, "alert", flow-2, `"alert":{"signature_id":2231000,"gid":1,"signature":"SURICATA QUIC failed decrypt","severity":3}`)
	add(-4*time.Minute, "dns", 3, `"dns":{"type":"query","rrname":"test.azurewebsites.net"}`)
	add(-4*time.Minute+2*time.Second, "tls", flow, `"tls":{"sni":"test.azurewebsites.net"}`)
	add(-4*time.Minute+3*time.Second, "tls", 4, `"tls":{"sni":"no-dns.azurewebsites.net"}`)
	add(-2*time.Minute, "tls", 5, `"tls":{"sni":"api.telegram.org"}`)
	add(-time.Minute, "flow", flow, `"flow":{"bytes_toserver":2000,"bytes_toclient":3000}`)
	events = append(events, Event{
		Timestamp: now.Add(-4*time.Minute + time.Second), Source: "pf", Type: "block", Protocol: "TCP",
		SrcIP: remote, SrcPort: 443, DestIP: client, DestPort: 50000, Data: json.RawMessage(`{"remote":"8.8.4.4"}`),
	})
	if err := persistEvents(events, "", nil); err != nil {
		t.Fatal(err)
	}
	start := now.Add(-4*time.Minute - 10*time.Second)
	id := start.Format("20060102T150405.000000000Z")
	path := filepath.Join(dir, "fritz-"+id+"-lan.pcap")
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(header[16:], 65535)
	binary.LittleEndian.PutUint32(header[20:], 1)
	if err := os.WriteFile(path, header, 0600); err != nil {
		t.Fatal(err)
	}
	entry := SpikeEvent{ID: id, Start: start, End: start.Add(30 * time.Second), Trigger: "manual", Target: "8.8.4.4/32"}
	if err := persistCaptureResults(id, []FritzCaptureResult{{Interface: "lan", PCAP: path}}, &entry); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		sampleStore.Samples = nil
		fritzState.cfg = FritzConfig{}
		publishEveHealth(eveHealth{Status: "disabled"})
		setSecurityStatus("Initializing")
	})
	fritzState.cfg = defaultFritzConfig()
	fritzState.cfg.Capture.OutputDirectory = dir
	setSecurityStatus("pflog0 monitoring active")
	publishEveHealth(eveHealth{Status: "online", Process: "running", EVE: "fresh", Importer: "operational"})
	states := uint64(23)
	sampleStore.Samples = []Sample{
		{Time: now.Add(-time.Minute), WAN: &wanCounters{Session: start}, PFStates: &states},
		{Time: now, WAN: &wanCounters{Session: start, RX: 60000000, TX: 30000000}, PFStates: &states},
	}
}

func TestDashboardRoutesFromSQLite(t *testing.T) {
	dashboardTestData(t)
	mux := backendRoutes()
	get := func(path string, target any) {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), target) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	var result struct {
		Active     int
		Correlated int
		Blocked    int `json:"blocked_ips"`
		Findings   []finding
		Buckets    []dashboardBucket
	}
	get("/api/findings?range=1h", &result)
	if result.Active != 6 || result.Correlated != 8 || result.Blocked != 1 || len(result.Buckets) != 12 {
		t.Fatalf("unexpected dashboard totals: %+v", result)
	}
	raw, correlated := 0, 0
	for _, bucket := range result.Buckets {
		raw += bucket.Raw
		correlated += bucket.Findings
	}
	if raw != 5 || correlated != result.Active {
		t.Fatalf("unexpected chart counts: %d, %d", raw, correlated)
	}
	get("/api/findings?range=1h&view=Diagnostics", &result)
	if len(result.Findings) != 1 || result.Findings[0].Signature != 2231000 {
		t.Fatalf("diagnostic filtering: %+v", result.Findings)
	}
	var investigation struct {
		Findings []finding
		EVE      []eveEvidence
		PF       []Event
		PCAP     []SpikeEvent
	}
	get("/api/investigations?range=1h&finding=1", &investigation)
	if len(investigation.Findings) != 1 || investigation.Findings[0].RawCount != 2 ||
		len(investigation.PF) != 1 || len(investigation.PCAP) != 1 {
		t.Fatalf("incomplete evidence chain: %+v", investigation)
	}
	hasFlow, hasRaw := false, false
	for _, event := range investigation.EVE {
		hasFlow = hasFlow || event.Type == "flow" && event.FlowID == "18446744073709551615"
		hasRaw = hasRaw || bytes.Contains([]byte(event.Raw), []byte(`"app_proto":"tls"`))
	}
	if !hasFlow || !hasRaw {
		t.Fatalf("missing flow or original EVE: %+v", investigation.EVE)
	}
	var network struct {
		Current   networkPoint
		Endpoints []flowEndpoint
	}
	get("/api/network-series?range=1h", &network)
	if network.Current.RX == nil || *network.Current.RX != 8 || len(network.Endpoints) != 2 || network.Endpoints[0].Bytes != 5000 {
		t.Fatalf("invalid WAN or EVE flow data: %+v", network)
	}
	get("/api/findings?range=7d", &result)
	if result.Active != 7 || len(result.Buckets) != 28 {
		t.Fatalf("unexpected 7-day aggregates: %+v", result)
	}
}

func TestFritzPCAPLimitKeepsCompleteRecords(t *testing.T) {
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header, 0xa1b2cd34)
	binary.LittleEndian.PutUint32(header[16:], 65535)
	record := make([]byte, 25)
	binary.LittleEndian.PutUint32(record[8:], 1)
	binary.LittleEndian.PutUint32(record[12:], 1)
	src := bytes.NewReader(append(append(header, record...), record...))
	var dst bytes.Buffer
	count, err := convertFritzPCAPBounded(&dst, src, 24+17)
	if count != 1 || !errors.Is(err, errPCAPLimit) || dst.Len() != 41 ||
		binary.LittleEndian.Uint32(dst.Bytes()) != 0xa1b2c3d4 {
		t.Fatalf("invalid bounded PCAP: count=%d, err=%v, len=%d", count, err, dst.Len())
	}
}
