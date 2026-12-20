package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Event uses a stable envelope across producers. Data carries source-specific fields.
type Event struct {
	ID        int64           `json:"id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Source    string          `json:"source"`
	Type      string          `json:"type"`
	SrcIP     string          `json:"src_ip,omitempty"`
	DestIP    string          `json:"dest_ip,omitempty"`
	SrcPort   uint16          `json:"src_port,omitempty"`
	DestPort  uint16          `json:"dest_port,omitempty"`
	Protocol  string          `json:"proto,omitempty"`
	FlowID    string          `json:"flow_id,omitempty"`
	Summary   string          `json:"summary,omitempty"`
	EVE       json.RawMessage `json:"eve,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
}

const eventRetention = 100000

var nativeEvents = make(chan Event, 2048)
var nativeEventsEnabled atomic.Bool
var nativeEventsDropped atomic.Uint64
var nativeEventsFiltered atomic.Uint64

func isPFNoise(event Event) bool {
	if event.Source != "pf" || event.Type != "block" {
		return false
	}

	switch event.DestIP {
	case "224.0.0.251",
		"224.0.0.22",
		"224.0.0.1",
		"ff02::fb",
		"ff02::1:ff00:1",
		"ff02::2",
		"ff02::c":
	default:
		return false
	}

	var data struct {
		Detail string `json:"detail"`
	}

	if json.Unmarshal(event.Data, &data) != nil {
		return false
	}

	return cfg.ManagementInterface != "" && strings.Contains(data.Detail, " on "+cfg.ManagementInterface+":")
}

func queueEvent(event Event) {
	if !nativeEventsEnabled.Load() {
		return
	}

	if isPFNoise(event) {
		nativeEventsFiltered.Add(1)
		return
	}

	select {
	case nativeEvents <- event:
	default:
		nativeEventsDropped.Add(1)
	}
}

func queueXrayEvent(kind string, when time.Time, remote string, detail interface{}) {
	if !nativeEventsEnabled.Load() {
		return
	}
	data, err := json.Marshal(detail)
	if err == nil {
		queueEvent(Event{Timestamp: when.UTC(), Source: "xray", Type: kind, Summary: remote, Data: data})
	}
}

func writeNativeEvents(ctx context.Context) {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			for len(nativeEvents) != 0 {
				flushNativeEvents()
			}
			return
		case <-ticker.C:
			flushNativeEvents()
		}
	}
}

func flushNativeEvents() {
	count := min(len(nativeEvents), 256)
	if count == 0 {
		return
	}
	batch := make([]Event, 0, count)
	for i := 0; i < count; i++ {
		batch = append(batch, <-nativeEvents)
	}
	if err := persistEvents(batch, "", nil); err != nil {
		nativeEventsDropped.Add(uint64(len(batch)))
		log.Printf("X-RAY event history: %v", err)
	}
}

func eventsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	source, kind := q.Get("source"), q.Get("type")
	search := strings.TrimSpace(q.Get("q"))
	if len(search) > 256 || strings.ContainsRune(search, 0) {
		http.Error(w, "invalid search term", http.StatusBadRequest)
		return
	}
	switch source {
	case "", "pf", "xray", "suricata":
	default:
		http.Error(w, "invalid source", http.StatusBadRequest)
		return
	}
	switch kind {
	case "", "block", "spike", "port_scan", "pcap", "dns", "tls", "quic", "flow", "alert", "anomaly", "stats":
	default:
		http.Error(w, "invalid event type", http.StatusBadRequest)
		return
	}
	after := int64(0)
	if s := q.Get("after"); s != "" {
		var err error
		after, err = strconv.ParseInt(s, 10, 64)
		if err != nil || after < 0 {
			http.Error(w, "invalid cursor", http.StatusBadRequest)
			return
		}
	}
	limit := 100
	if s := q.Get("limit"); s != "" {
		var err error
		limit, err = strconv.Atoi(s)
		if err != nil || limit < 1 || limit > 200 {
			http.Error(w, "limit must be between 1 and 200", http.StatusBadRequest)
			return
		}
	}
	var filter strings.Builder
	if after > 0 {
		fmt.Fprintf(&filter, " WHERE id > %d", after)
	} else {
		filter.WriteString(" WHERE 1=1")
	}
	if source != "" {
		filter.WriteString(" AND source=" + sqlString(source))
	}
	if kind != "" {
		filter.WriteString(" AND kind=" + sqlString(kind))
	}
	if search != "" {
		filter.WriteString(" AND instr(lower(event_json), lower(" + sqlString(search) + ")) > 0")
	}
	rows, err := readTextRows("SELECT id,event_json FROM unified_events"+filter.String()+fmt.Sprintf(" ORDER BY id ASC LIMIT %d", limit+1), 2)
	if err != nil {
		http.Error(w, "event history unavailable", http.StatusServiceUnavailable)
		return
	}
	events := make([]Event, 0, min(limit, len(rows)))
	next := after
	for _, row := range rows[:min(limit, len(rows))] {
		var event Event
		id, err := strconv.ParseInt(row[0], 10, 64)
		if err != nil || json.Unmarshal([]byte(row[1]), &event) != nil {
			http.Error(w, "invalid stored event", http.StatusInternalServerError)
			return
		}
		event.ID, next = id, id
		events = append(events, event)
	}
	writeJSON(w, struct {
		Events []Event `json:"events"`
		Next   int64   `json:"next_cursor"`
		More   bool    `json:"has_more"`
	}{events, next, len(rows) > limit})
}
