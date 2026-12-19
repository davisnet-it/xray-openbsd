package main

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPFLogInboundBridge(t *testing.T) {
	security.Lock()
	security.Events = nil
	security.Threats = 0
	security.Inbound = 0
	security.Unknown = 0
	security.Unlock()
	observePFLog("2026-11-01 14:00:00 rule 7/(match) block out on re0: 192.0.2.33.60094 > 192.168.20.2.443: S")
	security.RLock()
	defer security.RUnlock()
	if security.Inbound != 1 || security.Unknown != 0 {
		t.Fatalf("inbound=%d unknown=%d", security.Inbound, security.Unknown)
	}
	if security.Events[0].Remote != "192.0.2.33" {
		t.Fatal(security.Events[0].Remote)
	}
}
func TestIntelligenceUnknown(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/intelligence", nil)
	w := httptest.NewRecorder()
	intelligenceAPI(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "hosts") {
		t.Fatal(w.Body.String())
	}
	var result map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
}

func TestLocalNetworkScope042(t *testing.T) {
	for _, v := range []struct {
		ip    string
		local bool
	}{
		{"192.168.10.7", true}, {"192.168.10.127", true}, {"192.168.10.128", false},
		{"192.168.20.1", true}, {"192.168.20.7", true}, {"192.168.20.8", false},
		{"192.168.30.22", true}, {"192.168.31.22", false},
		{"192.0.0.6", false}, {"8.8.8.8", false},
	} {
		if got := isLocalNetwork(net.ParseIP(v.ip)); got != v.local {
			t.Errorf("%s: got %v want %v", v.ip, got, v.local)
		}
	}
}
func TestPFLogTimestamp042(t *testing.T) {
	security.Lock()
	security.Events = nil
	security.Unlock()
	observePFLog("2026-11-01 20:13:13.003194 rule 7/(match) block out on re0: 198.51.100.40.51718 > 192.168.20.2.443: S")
	security.RLock()
	defer security.RUnlock()
	if len(security.Events) == 0 {
		t.Fatal("no events")
	}
	if !strings.HasPrefix(security.Events[0].Detail, "rule 7/") {
		t.Errorf("detail: %s", security.Events[0].Detail)
	}
}

func TestSpikePacketDirection(t *testing.T) {
	packet := make([]byte, 14+20+20)
	packet[12], packet[13] = 0x08, 0x00
	ip := packet[14:]
	ip[0] = 0x45
	ip[2] = 0
	ip[3] = 40
	ip[9] = 6
	copy(ip[12:16], net.ParseIP("8.8.8.8").To4())
	copy(ip[16:20], net.ParseIP("192.168.20.2").To4())
	ip[20] = 0x01
	ip[21] = 0xbb
	ip[22] = 0xc0
	ip[23] = 0x00
	spikes.Lock()
	spikes.second = time.Now().Add(time.Hour)
	spikes.rx, spikes.tx = 0, 0
	spikes.Unlock()
	processPacket(packet)
	copy(ip[12:16], net.ParseIP("192.168.20.2").To4())
	copy(ip[16:20], net.ParseIP("8.8.8.8").To4())
	processPacket(packet)
	spikes.Lock()
	defer spikes.Unlock()
	defer func() { spikes.second = time.Time{}; spikes.rx, spikes.tx = 0, 0 }()
	if spikes.rx != 40 || spikes.tx != 40 {
		t.Fatalf("spike bytes: download=%d upload=%d", spikes.rx, spikes.tx)
	}
}
