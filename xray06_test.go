package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func eveLine(kind string) string {
	return fmt.Sprintf(`{"event_type":"%s","timestamp":"2026-11-08T23:00:00.123456+0100","src_ip":"2001:db8::1","dest_ip":"2001:db8::2","flow_id":18446744073709551615,"%s":{"sample":"l'evento"}}`, kind, kind) + "\n"
}

func eventPage(t *testing.T, query string) (events []Event, next int64, more bool) {
	t.Helper()
	w := httptest.NewRecorder()
	eventsAPI(w, httptest.NewRequest(http.MethodGet, "/api/events"+query, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("events API: %d %s", w.Code, w.Body)
	}
	var page struct {
		Events []Event `json:"events"`
		Next   int64   `json:"next_cursor"`
		More   bool    `json:"has_more"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return page.Events, page.Next, page.More
}

func TestEveCheckpointAndUnifiedEvents(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "xray.db")
	if err := initScanHistory(db); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "eve.json")
	reader := eveReader{path: path}
	if _, err := reader.poll(); !os.IsNotExist(err) {
		t.Fatalf("expected missing file: %v", err)
	}
	write := func(text string, flags int) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|flags, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(text)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("write EVE: %v %v", err, closeErr)
		}
	}
	drain := func() {
		t.Helper()
		for i := 0; i < 20; i++ {
			more, err := reader.poll()
			if err != nil {
				t.Fatal(err)
			}
			if !more {
				return
			}
		}
		t.Fatal("tail did not catch up")
	}
	dns := eveLine("dns")
	write(dns+strings.TrimSuffix(eveLine("tls"), "\n"), os.O_TRUNC)
	drain()
	if reader.checkpoint.Offset != int64(len(dns)) {
		t.Fatalf("partial line checkpoint: %+v", reader.checkpoint)
	}
	if err := reader.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := initScanHistory(db); err != nil {
		t.Fatal(err)
	}
	reader = eveReader{path: path}
	defer func() { _ = reader.file.Close() }()
	write("\n{broken}\n"+strings.Repeat("x", maxEveLine+1)+"\n"+eveLine("quic")+eveLine("stats"), os.O_APPEND)
	drain()
	if reader.health.Malformed != 2 || reader.health.Imported != 3 {
		t.Fatalf("unexpected ingest counters: %+v", reader.health)
	}
	// Keep unread events in a rotated file and recover them after a process restart.
	write(eveLine("flow"), os.O_APPEND)
	if err := reader.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	reader = eveReader{path: path}
	write(eveLine("alert"), os.O_TRUNC)
	drain()
	// Copytruncate can rewrite enough bytes that size alone cannot detect it.
	write(strings.Repeat(" ", 2048)+eveLine("flow"), os.O_TRUNC)
	drain()
	drain()
	nativeEventsEnabled.Store(true)
	t.Cleanup(func() { nativeEventsEnabled.Store(false) })
	observePFLog("2026-11-08 23:05:15.123456 rule 1/(match) block out on re0: 192.0.2.1.443 > 192.168.20.2.5000: Flags [S]")
	queueXrayEvent("spike", time.Now(), "", SpikeEvent{ID: "test"})
	flushNativeEvents()
	events, next, more := eventPage(t, "?limit=3")
	if len(events) != 3 || !more || events[0].Type != "dns" || events[1].Type != "tls" || events[2].Type != "quic" ||
		events[0].FlowID != "18446744073709551615" || events[0].Timestamp.Format(time.RFC3339Nano) != "2026-11-08T22:00:00.123456Z" {
		t.Fatalf("first page: %+v %d %v", events, next, more)
	}
	events, _, more = eventPage(t, fmt.Sprintf("?after=%d", next))
	if len(events) != 6 || more || events[0].Type != "stats" || len(events[0].EVE) == 0 || events[1].Type != "flow" || events[2].Type != "alert" || events[3].Type != "flow" ||
		events[4].Source != "pf" || events[5].Source != "xray" {
		t.Fatalf("second page: %+v", events)
	}
	events, _, _ = eventPage(t, "?source=suricata&type=alert")
	if len(events) != 1 || !strings.Contains(string(events[0].Data), "l'evento") {
		t.Fatalf("filtered alert: %+v", events)
	}
}

func TestManualFritzReusesCaptureAndBrowser(t *testing.T) {
	dir := t.TempDir()
	if err := initScanHistory(filepath.Join(dir, "xray.db")); err != nil {
		t.Fatal(err)
	}
	started := make(chan string, 2)
	stops := map[string]chan struct{}{"lan": make(chan struct{}, 1), "guest": make(chan struct{}, 1)}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if errors.Is(err, os.ErrPermission) {
		t.Skip("loopback listener unavailable in this environment")
	}
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/login_sid.lua":
			if q.Get("response") == "" {
				fmt.Fprint(w, "<SessionInfo><Challenge>1234</Challenge></SessionInfo>")
			} else {
				fmt.Fprint(w, "<SessionInfo><SID>1234567890123456</SID></SessionInfo>")
			}
		case q.Get("sid") != "1234567890123456" || stops[q.Get("iface")] == nil:
			http.Error(w, "invalid router request", http.StatusBadRequest)
		case q.Get("capture") == "Start":
			header := make([]byte, 24)
			binary.LittleEndian.PutUint32(header, 0xa1b2cd34)
			binary.LittleEndian.PutUint16(header[4:], 2)
			binary.LittleEndian.PutUint16(header[6:], 4)
			binary.LittleEndian.PutUint32(header[16:], 65535)
			binary.LittleEndian.PutUint32(header[20:], 1)
			_, _ = w.Write(header)
			w.(http.Flusher).Flush()
			select {
			case started <- q.Get("iface"):
			default:
			}
			select {
			case <-stops[q.Get("iface")]:
			case <-r.Context().Done():
			}
		case q.Get("capture") == "Stop":
			stops[q.Get("iface")] <- struct{}{}
		default:
			http.NotFound(w, r)
		}
	})
	router := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	router.Start()
	defer router.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		waitFritz()
		fritzState.Lock()
		fritzState.cfg, fritzState.ctx = FritzConfig{}, nil
		fritzState.spikeID, fritzState.results = "", nil
		fritzState.last, fritzState.done = time.Time{}, nil
		fritzState.Unlock()
	}()
	cfg := defaultFritzConfig()
	cfg.Enabled, cfg.URL, cfg.Password = true, router.URL, "test"
	cfg.Capture.OutputDirectory = dir
	cfg.Capture.DurationSeconds, cfg.Capture.CooldownSeconds = 1, 0
	fritzState.Lock()
	fritzState.cfg, fritzState.ctx = cfg, ctx
	fritzState.Unlock()
	command := func(method, action, contentType string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/fritz-capture/"+action, nil)
		req.Header.Set("Content-Type", contentType)
		response := httptest.NewRecorder()
		fritzControlAPI(response, req)
		if response.Code != want {
			t.Fatalf("%s: got %d want %d: %s", action, response.Code, want, response.Body)
		}
		return response
	}
	command(http.MethodGet, "start", "", 405)
	command(http.MethodPost, "start", "text/plain", 415)
	response := command(http.MethodPost, "start", "application/json", 202)
	var result struct{ ID string }
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.ID == "" {
		t.Fatalf("start response %s: %v", response.Body, err)
	}
	command(http.MethodPost, "start", "application/json", 409)
	if status := startFritz("spike", time.Now(), false); status != http.StatusConflict {
		t.Fatalf("automatic trigger overlapped manual capture: %d", status)
	}
	command(http.MethodPost, "stop?id=stale", "application/json", 409)
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("capture did not start")
		}
	}
	command(http.MethodPost, "stop?id="+result.ID, "application/json", 202)
	waitFritz()
	if err := initScanHistory(filepath.Join(dir, "xray.db")); err != nil {
		t.Fatal(err)
	}
	entries := fritzCaptureCatalog(spikeEventsWithCaptures(nil))
	if len(entries) != 1 || entries[0].ID != result.ID || entries[0].Trigger != "manual" || len(entries[0].FritzCaptures) != 2 {
		t.Fatalf("manual capture history: %+v", entries)
	}
	for _, capture := range entries[0].FritzCaptures {
		if _, err := os.Stat(capture.PCAP); err != nil || capture.Error != "" {
			t.Fatalf("capture: %+v %v", capture, err)
		}
		response := httptest.NewRecorder()
		fritzFlowsAPI(response, httptest.NewRequest(http.MethodGet, "/api/fritz-flows?spike_id="+result.ID+"&interface="+capture.Interface, nil))
		if response.Code != 200 || !strings.Contains(response.Body.String(), "selected capture window") {
			t.Fatalf("browser API: %d %s", response.Code, response.Body)
		}
	}
	// Trigger the same controller through the spike monitor and query the
	// finished capture while the spike itself is still active. Set the
	// independent recorder timeout long enough that it cannot cause the stop.
	fritzState.Lock()
	fritzState.cfg.Capture.DurationSeconds = 120
	fritzState.Unlock()
	spikes.Lock()
	spikes.start(time.Now(), "download", 200)
	spikeID := spikes.active.event.ID
	spikes.Unlock()
	defer func() {
		spikes.Lock()
		spikes.active = nil
		spikes.Unlock()
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("automatic capture did not start")
		}
	}
	spikes.Lock()
	c := spikes.active
	c.progressCount = spikeProgressLimit - 1
	c.nextProgress = c.event.Start.Add(30 * time.Second)
	c.lastAbove = c.nextProgress
	var notice netwatchEvent
	spikes.advance(c.nextProgress, func(event netwatchEvent) bool {
		notice = event
		return true
	}, stopAutomaticFritz)
	spikes.Unlock()
	if notice.Status != "start" || !strings.Contains(notice.Target, "limite cattura PCAP") {
		t.Fatalf("unexpected final notice: %+v", notice)
	}
	fritzState.Lock()
	done := fritzState.done
	fritzState.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("final notice did not stop the automatic capture")
	}
	response = httptest.NewRecorder()
	spikeAPI(response, httptest.NewRequest(http.MethodGet, "/api/spikes", nil))
	var catalog struct{ Captures []SpikeEvent }
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &catalog) != nil ||
		len(catalog.Captures) != 2 || catalog.Captures[0].ID != spikeID ||
		len(catalog.Captures[0].FritzCaptures) != 2 {
		t.Fatalf("spike capture catalog: %d %s", response.Code, response.Body)
	}
	response = httptest.NewRecorder()
	fritzFlowsAPI(response, httptest.NewRequest(http.MethodGet, "/api/fritz-flows?spike_id="+spikeID+"&interface=lan", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), "selected capture window") {
		t.Fatalf("spike query: %d %s", response.Code, response.Body)
	}

	spikes.Lock()
	spikes.finish(time.Now())
	spikes.Unlock()
	response = httptest.NewRecorder()
	captureArchiveAPI(response, httptest.NewRequest(http.MethodGet, "/api/capture-archive?range=1h", nil))
	entries = nil
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &entries) != nil ||
		len(entries) != 2 || entries[0].ID != spikeID || len(entries[0].FritzCaptures) != 2 {
		t.Fatalf("expected spike and manual PCAPs in the archive: %d %s", response.Code, response.Body)
	}
}

func TestSuricataHealthRecovers(t *testing.T) {
	dir := t.TempDir()
	if err := initScanHistory(filepath.Join(dir, "xray.db")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "eve.json")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runEveImporter(ctx, suricataConfig{EVEPath: path}, func(context.Context) (string, string) { return "running", "" })
	}()
	defer func() {
		cancel()
		<-done
		eveStatus.Lock()
		eveStatus.eveHealth = eveHealth{Status: "disabled"}
		eveStatus.Unlock()
	}()
	waitFor := func(status string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if currentEveHealth().Status == status {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("wanted %s, got %+v", status, currentEveHealth())
	}
	waitFor("degraded")
	if h := readSuricataHealthAPI(t); h.Status != "degraded" || h.Process != "running" || h.EVE != "unavailable" || h.Importer != "error" {
		t.Fatalf("missing EVE log: %+v", h)
	}
	if err := persistEvents([]Event{{Source: "pf", Type: "block", Timestamp: time.Now()}}, "", nil); err != nil {
		t.Fatal(err)
	}
	events, _, _ := eventPage(t, "?source=pf")
	if len(events) != 1 {
		t.Fatalf("PF feed during EVE outage: %+v", events)
	}
	if err := os.WriteFile(path, []byte(eveLine("alert")), 0600); err != nil {
		t.Fatal(err)
	}
	waitFor("online")
	if h := readSuricataHealthAPI(t); h.Status != "online" || h.Process != "running" || h.EVE != "fresh" || h.Importer != "operational" {
		t.Fatalf("recovered EVE log: %+v", h)
	}
	events, _, _ = eventPage(t, "?source=suricata")
	if len(events) != 1 || events[0].Type != "alert" {
		t.Fatalf("Suricata feed after recovery: %+v", events)
	}
	stale := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(path, stale, stale); err != nil {
		t.Fatal(err)
	}
	waitFor("degraded")
	if h := readSuricataHealthAPI(t); h.Status != "degraded" || h.Process != "running" || h.EVE != "stale" || h.Importer != "operational" {
		t.Fatalf("stale EVE log: %+v", h)
	}

}
