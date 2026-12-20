package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRC44SpikeAndFritzPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray.db")
	if err := initScanHistory(path); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e := SpikeEvent{ID: "20261107T170307.003109775Z", Start: now, End: now.Add(85 * time.Second), Status: "COMPLETED", PeakMbps: 54.5, Direction: "download", DurationSeconds: 85}
	if err := persistSpikeEvent(e); err != nil {
		t.Fatal(err)
	}
	captures := []FritzCaptureResult{{Interface: "lan", PCAP: "/var/db/xray/captures/fritz-20261107T170307.003109775Z-lan.pcap", Packets: 123}, {Interface: "guest", PCAP: "/var/db/xray/captures/fritz-20261107T170307.003109775Z-guest.pcap", Packets: 8}}
	if err := persistFritzResults(e.ID, captures); err != nil {
		t.Fatal(err)
	}
	if err := initScanHistory(path); err != nil {
		t.Fatal(err)
	}
	events := spikeEventsWithCaptures(nil)
	if len(events) != 1 || events[0].ID != e.ID || len(events[0].FritzCaptures) != 2 {
		t.Fatalf("persistence mismatch: %+v", events)
	}
}
