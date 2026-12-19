package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestRC42ScanHistorySurvivesDetectionWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray.db")
	if err := initScanHistory(path); err != nil {
		t.Fatal(err)
	}
	observation := ScanObservation{Source: "192.168.20.2", Destination: "203.0.113.12", DistinctPorts: 988, LastSeen: time.Now().Add(-2 * time.Minute)}
	if err := persistScan(observation); err != nil {
		t.Fatal(err)
	}
	if err := initScanHistory(path); err != nil {
		t.Fatal(err)
	}
	scans := storedScans()
	if len(scans) != 1 || scans[0].DistinctPorts != 988 || scans[0].Source != observation.Source {
		t.Fatalf("history not persistent: %+v", scans)
	}
}
func TestRC42SpikeNoLocalPCAP(t *testing.T) {
	m := spikeMonitor{config: SpikeConfig{Directory: filepath.Join(t.TempDir(), "spikes"), PostSeconds: 30}}
	m.start(time.Now(), "download", 55)
	if m.active == nil || m.active.event.PCAP != "" {
		t.Fatalf("unexpected local capture: %+v", m.active)
	}
}
