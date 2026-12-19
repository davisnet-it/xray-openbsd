package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/oschwald/maxminddb-golang"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Prefix attribution is explicitly configured. An ASN identifies the network
// operator, not necessarily the application/service running on it.
type PrefixRule struct {
	CIDR         string `json:"cidr"`
	ASN          string `json:"asn"`
	Organization string `json:"organization"`
	Service      string `json:"service"`
	Confidence   string `json:"confidence"`
}
type NetWatchConfig struct {
	Endpoint string `json:"endpoint"`
}
type XrayConfig struct {
	CaptureInterface string `json:"capture_interface"`
	LANInterface string `json:"lan_interface"`
	ManagementInterface string `json:"management_interface"`
	ManagementIPv4 string `json:"management_ipv4"`
	MonitoredIPv4 string `json:"monitored_ipv4"`
	FritzClientNetworks []string `json:"fritz_client_networks"`
	ReputationMode string `json:"reputation_mode"`
	ReputationThreshold int `json:"reputation_threshold"`
	ReputationDailyLimit int `json:"reputation_daily_limit"`
	Prevention    string            `json:"prevention_policy"`
	Interfaces    map[string]string `json:"interfaces"`
	Prefixes      []PrefixRule      `json:"prefixes"`
	HistoryFile   string            `json:"history_file"`
	ASNDatabase   string            `json:"asn_database"`
	LocalNetworks []string          `json:"local_networks"`
	Spike         SpikeConfig       `json:"spike"`
	NetWatch      NetWatchConfig    `json:"netwatch"`
}

// Synthetic defaults are for unit tests. Runtime startup requires an explicit config.
var cfg = XrayConfig{
	CaptureInterface: "em0", LANInterface: "re0", ManagementInterface: "vio0",
	MonitoredIPv4: "192.168.20.2", ReputationMode: "observe", Prevention: "observe",
	ReputationThreshold: 100, ReputationDailyLimit: 100,
	Interfaces: map[string]string{"em0": "WAN / External", "re0": "LAN / Internal", "vio0": "Management"},
	HistoryFile: "/var/db/xray/network-history.jsonl", ASNDatabase: "/var/db/xray/GeoLite2-ASN.mmdb",
	LocalNetworks: []string{"192.168.10.0/25", "192.168.20.0/29", "192.168.30.0/24"},
	FritzClientNetworks: []string{"192.168.10.0/25", "192.168.30.0/24"},
}

var interfaceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}$`)

func validateMainConfig(c XrayConfig) error {
	if !interfaceNamePattern.MatchString(c.CaptureInterface) || !interfaceNamePattern.MatchString(c.LANInterface) || c.CaptureInterface == c.LANInterface {
		return fmt.Errorf("configure distinct capture_interface and lan_interface")
	}
	if c.ManagementInterface != "" && !interfaceNamePattern.MatchString(c.ManagementInterface) {
		return fmt.Errorf("invalid management_interface")
	}
	validIPv4 := func(ip string) bool {
		a := net.ParseIP(ip)
		return a != nil && a.To4() != nil && a.String() == ip && a.IsGlobalUnicast()
	}
	if !validIPv4(c.MonitoredIPv4) || (c.ManagementIPv4 != "" && !validIPv4(c.ManagementIPv4)) {
		return fmt.Errorf("configure valid monitored_ipv4 and optional management_ipv4")
	}
	if c.ManagementIPv4 != "" && c.ManagementInterface == "" {
		return fmt.Errorf("management_ipv4 requires management_interface")
	}
	for _, networks := range [][]string{c.LocalNetworks, c.FritzClientNetworks} {
		for _, cidr := range networks {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return fmt.Errorf("invalid network CIDR: %q", cidr)
			}
		}
	}
	for name := range c.Interfaces {
		if !interfaceNamePattern.MatchString(name) {
			return fmt.Errorf("invalid interface label key: %q", name)
		}
	}
	switch c.ReputationMode {
	case "", "off", "observe", "enforce":
	default:
		return fmt.Errorf("reputation_mode must be off, observe or enforce")
	}
	if c.ReputationThreshold < 0 || c.ReputationThreshold > 100 {
		return fmt.Errorf("reputation_threshold must be 1-100 (0 uses the default)")
	}
	if c.ReputationDailyLimit < 0 || c.ReputationDailyLimit > 100000 {
		return fmt.Errorf("reputation_daily_limit must be 1-100000 (0 uses the default)")
	}
	switch c.Prevention {
	case "", "observe", "recommend":
	default:
		return fmt.Errorf("prevention_policy must be observe or recommend")
	}
	return nil
}

func loadConfig() error {
	const path = "/etc/xray.json"
	if _, err := trustedReportFile(path); err != nil {
		return fmt.Errorf("main config: %w", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var c XrayConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	if err := validateMainConfig(c); err != nil {
		return err
	}
	cfg.CaptureInterface, cfg.LANInterface = c.CaptureInterface, c.LANInterface
	cfg.ManagementInterface, cfg.ManagementIPv4 = c.ManagementInterface, c.ManagementIPv4
	cfg.MonitoredIPv4 = c.MonitoredIPv4
	cfg.LocalNetworks, cfg.FritzClientNetworks = c.LocalNetworks, c.FritzClientNetworks
	cfg.Interfaces = make(map[string]string)
	for name, label := range c.Interfaces {
		cfg.Interfaces[name] = label
	}
	for name, label := range map[string]string{c.CaptureInterface: "WAN / External", c.LANInterface: "LAN / Internal"} {
		if cfg.Interfaces[name] == "" {
			cfg.Interfaces[name] = label
		}
	}
	if c.ManagementInterface != "" && cfg.Interfaces[c.ManagementInterface] == "" {
		cfg.Interfaces[c.ManagementInterface] = "Management"
	}
	if c.ReputationMode != "" {
		cfg.ReputationMode = c.ReputationMode
	}
	if c.ReputationThreshold > 0 {
		cfg.ReputationThreshold = c.ReputationThreshold
	}
	if c.ReputationDailyLimit > 0 {
		cfg.ReputationDailyLimit = c.ReputationDailyLimit
	}
	spikes.Lock()
	if c.Spike.DownloadMbps > 0 {
		spikes.config.DownloadMbps = c.Spike.DownloadMbps
	}
	if c.Spike.UploadMbps > 0 {
		spikes.config.UploadMbps = c.Spike.UploadMbps
	}
	if c.Spike.DurationSeconds >= 1 && c.Spike.DurationSeconds <= 120 {
		spikes.config.DurationSeconds = c.Spike.DurationSeconds
	}
	if c.Spike.PreSeconds >= 1 && c.Spike.PreSeconds <= 30 {
		spikes.config.PreSeconds = c.Spike.PreSeconds
	}
	if c.Spike.PostSeconds >= 1 && c.Spike.PostSeconds <= 120 {
		spikes.config.PostSeconds = c.Spike.PostSeconds
	}
	if c.Spike.Directory != "" {
		spikes.config.Directory = c.Spike.Directory
	}
	spikes.Unlock()
	cfg.Prefixes = c.Prefixes
	if c.Prevention != "" {
		cfg.Prevention = c.Prevention
	}
	if c.HistoryFile != "" {
		cfg.HistoryFile = c.HistoryFile
	}
	if c.ASNDatabase != "" {
		cfg.ASNDatabase = c.ASNDatabase
	}
	cfg.NetWatch = c.NetWatch
	return nil
}

// Local scope is strictly the explicitly configured networks; RFC1918 alone is not local.
func isLocalNetwork(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range cfg.LocalNetworks {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

var asnDB *maxminddb.Reader

type ASNEntry struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

func openASNDatabase() {
	db, err := maxminddb.Open(cfg.ASNDatabase)
	if err != nil {
		log.Printf("ASN database unavailable (%s): %v", cfg.ASNDatabase, err)
		return
	}
	asnDB = db
	log.Printf("ASN database loaded: %s", cfg.ASNDatabase)
}

func asnAttribution(ip net.IP) (string, string, bool) {
	if asnDB == nil || ip == nil {
		return "", "", false
	}
	var entry ASNEntry
	if err := asnDB.Lookup(ip, &entry); err != nil || entry.Number == 0 {
		return "", "", false
	}
	org := entry.Organization
	if org == "" {
		org = "Unknown"
	}
	return fmt.Sprintf("AS%d", entry.Number), org, true
}

type Attribution struct {
	IP           string `json:"ip"`
	ASN          string `json:"asn"`
	Organization string `json:"organization"`
	Service      string `json:"service"`
	Confidence   string `json:"confidence"`
	RX           uint64 `json:"rx_bytes"`
	TX           uint64 `json:"tx_bytes"`
	Protocol     string `json:"protocol,omitempty"`
}

func intelligenceAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	state.RLock()
	hosts := ranked(state.Hosts, 100)
	state.RUnlock()
	rows := make([]Attribution, 0, len(hosts))
	for _, h := range hosts {
		a := Attribution{IP: h.Name, Organization: "Unknown", Service: "Unknown", Confidence: "unknown", RX: h.RX.Bytes, TX: h.TX.Bytes}
		ip := net.ParseIP(h.Name)
		if ip != nil {
			if asn, org, ok := asnAttribution(ip); ok {
				a.ASN, a.Organization, a.Confidence = asn, org, "asn-database"
			}
			best := -1
			for _, rule := range cfg.Prefixes {
				_, network, e := net.ParseCIDR(rule.CIDR)
				if e != nil || !network.Contains(ip) {
					continue
				}
				ones, _ := network.Mask.Size()
				if ones > best {
					best = ones
					a.ASN = rule.ASN
					a.Organization = rule.Organization
					a.Service = rule.Service
					a.Confidence = rule.Confidence
					if a.Confidence == "" {
						a.Confidence = "configured"
					}
				}
			}
		}
		rows = append(rows, a)
	}
	writeJSON(w, map[string]interface{}{"hosts": rows, "note": "ASN/organization from local GeoLite2 ASN database, optionally overridden by configured prefixes. Services come from configured prefixes."})
}
func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

type Anomaly struct {
	Key         string `json:"key"`
	Remote      string `json:"remote"`
	Direction   string `json:"direction"`
	Destination string `json:"destination"`
	Protocol    string `json:"protocol"`
	Count       uint64 `json:"packets"`
	First       string `json:"first"`
	Last        string `json:"last"`
	Raw         string `json:"raw"`
}

var anomalyStore = struct {
	sync.Mutex
	M map[string]*Anomaly
}{M: map[string]*Anomaly{}}
var endpointPattern = regexp.MustCompile(`([0-9]+(?:\.[0-9]+){3})\.(\d+)\s*>\s*([0-9]+(?:\.[0-9]+){3})\.(\d+)`)

func observeAnomaly(line, direction, remote string) {
	m := endpointPattern.FindStringSubmatch(line)
	dst := "unknown"
	proto := "IP"
	if len(m) > 4 {
		dst = m[3] + ":" + m[4]
		if strings.Contains(line, " S ") || strings.Contains(line, ": S") {
			proto = "TCP SYN"
		} else if strings.Contains(line, "UDP") {
			proto = "UDP"
		} else {
			proto = "TCP/other"
		}
	}
	key := direction + "|" + remote + "|" + dst + "|" + proto
	now := time.Now().Format(time.RFC3339)
	anomalyStore.Lock()
	defer anomalyStore.Unlock()
	a := anomalyStore.M[key]
	if a == nil {
		a = &Anomaly{Key: key, Remote: remote, Direction: direction, Destination: dst, Protocol: proto, First: now}
		anomalyStore.M[key] = a
	}
	a.Count++
	a.Last = now
	a.Raw = line
	if len(anomalyStore.M) > 1000 {
		var oldest string
		var t string
		for k, v := range anomalyStore.M {
			if oldest == "" || v.Last < t {
				oldest = k
				t = v.Last
			}
		}
		delete(anomalyStore.M, oldest)
	}
}
func anomalyAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	anomalyStore.Lock()
	rows := make([]Anomaly, 0, len(anomalyStore.M))
	for _, v := range anomalyStore.M {
		rows = append(rows, *v)
	}
	anomalyStore.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Last > rows[j].Last })
	if len(rows) > 250 {
		rows = rows[:250]
	}
	writeJSON(w, map[string]interface{}{"groups": rows, "note": "Repeated PF log packets are grouped per direction, remote IP, destination port and protocol. Packet count is not attack count."})
}

type CounterValue struct {
	Name  string `json:"name"`
	Value uint64 `json:"value"`
	Delta uint64 `json:"delta"`
}
type Sample struct {
	PFStates   *uint64           `json:"pf_states,omitempty"`
	WAN        *wanCounters      `json:"wan,omitempty"`
	Time       time.Time         `json:"time"`
	Interfaces []interfaceSample `json:"interfaces"`
	PF         []CounterValue    `json:"pf_counters"`
	Error      string            `json:"error,omitempty"`
}

var sampleStore = struct {
	sync.RWMutex
	Samples []Sample
	LastPF  map[string]uint64
}{LastPF: map[string]uint64{}}
var pfCounterLine = regexp.MustCompile(`^\s*([a-zA-Z][a-zA-Z0-9_-]+)\s+(\d+)\s`)

func samplePF() ([]CounterValue, *uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, "/sbin/pfctl", "-si").Output()
	if e != nil {
		return nil, nil
	}
	wanted := map[string]bool{"state-mismatch": true, "state-limit": true, "src-limit": true, "congestion": true, "memory": true, "fragment": true, "bad-offset": true, "short": true}
	res := []CounterValue{}
	var states *uint64
	sampleStore.Lock()
	defer sampleStore.Unlock()
	for _, line := range strings.Split(string(b), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "current entries"); ok && states == nil {
			fields := strings.Fields(value)
			if len(fields) > 0 {
				if n, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					states = &n
				}
			}
		}
		m := pfCounterLine.FindStringSubmatch(line)
		if len(m) < 3 || !wanted[m[1]] {
			continue
		}
		v, e := strconv.ParseUint(m[2], 10, 64)
		if e != nil {
			continue
		}
		old, ok := sampleStore.LastPF[m[1]]
		d := uint64(0)
		if ok && v >= old {
			d = v - old
		}
		sampleStore.LastPF[m[1]] = v
		res = append(res, CounterValue{Name: m[1], Value: v, Delta: d})
	}
	return res, states
}
func networkSampler(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	readHistory()
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		collectNetworkSample()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func collectNetworkSample() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	raw, e := exec.CommandContext(ctx, "/usr/bin/netstat", "-in").Output()
	s := Sample{Time: time.Now(), Interfaces: []interfaceSample{}, PF: []CounterValue{}}
	if e != nil {
		s.Error = e.Error()
	} else {
		netSamples.Lock()
		if netSamples.last == nil {
			netSamples.last = map[string][2]uint64{}
		}
		// netstat -in lists the same interface once per address family.
		// Coalesce before computing deltas; otherwise counters duplicate and deltas oscillate.
		current := make(map[string][2]uint64)
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 9 {
				continue
			}
			name := f[0]
			if _, ok := cfg.Interfaces[name]; !ok {
				continue
			}
			nums := f[len(f)-5:]
			rx, er := strconv.ParseUint(nums[1], 10, 64)
			tx, et := strconv.ParseUint(nums[3], 10, 64)
			if er != nil || et != nil {
				continue
			}
			v, ok := current[name]
			if !ok || rx > v[0] {
				v[0] = rx
			}
			if !ok || tx > v[1] {
				v[1] = tx
			}
			current[name] = v
		}
		names := make([]string, 0, len(current))
		for name := range current {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			counters := current[name]
			old, seen := netSamples.last[name]
			dr, dt := uint64(0), uint64(0)
			if seen && counters[0] >= old[0] {
				dr = counters[0] - old[0]
			}
			if seen && counters[1] >= old[1] {
				dt = counters[1] - old[1]
			}
			netSamples.last[name] = counters
			s.Interfaces = append(s.Interfaces, interfaceSample{name, cfg.Interfaces[name], counters[0], counters[1], dr, dt})
		}
		netSamples.Unlock()
	}
	s.PF, s.PFStates = samplePF()
	state.RLock()
	if state.CaptureOnline {
		s.WAN = &wanCounters{Session: state.CaptureStarted, RX: state.RX.Bytes, TX: state.TX.Bytes}
	}
	state.RUnlock()
	sampleStore.Lock()
	sampleStore.Samples = append(sampleStore.Samples, s)
	cut := time.Now().Add(-30 * 24 * time.Hour)
	for len(sampleStore.Samples) > 0 && sampleStore.Samples[0].Time.Before(cut) {
		sampleStore.Samples = sampleStore.Samples[1:]
	}
	sampleStore.Unlock()
	persistSample(s)
}
func persistSample(s Sample) {
	dir := cfg.HistoryFile
	if dir == "" {
		return
	}
	if e := os.MkdirAll(filepathDir(dir), 0700); e != nil {
		return
	}
	f, e := os.OpenFile(dir, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		return
	}
	defer f.Close()
	_ = json.NewEncoder(f).Encode(s)
	if st, e := f.Stat(); e == nil && st.Size() > 20*1024*1024 {
		compactHistory(dir)
	}
}
func compactHistory(path string) {
	sampleStore.RLock()
	samples := append([]Sample(nil), sampleStore.Samples...)
	sampleStore.RUnlock()
	tmp := path + ".tmp"
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return
	}
	enc := json.NewEncoder(f)
	for _, s := range samples {
		if enc.Encode(s) != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return
		}
	}
	if f.Sync() != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = f.Close()
	_ = os.Rename(tmp, path)
}
func filepathDir(path string) string {
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "."
	}
	return path[:i]
}
func readHistory() {
	b, e := os.ReadFile(cfg.HistoryFile)
	if e != nil {
		return
	}
	sampleStore.Lock()
	defer sampleStore.Unlock()
	cut := time.Now().Add(-30 * 24 * time.Hour)
	for _, line := range strings.Split(string(b), "\n") {
		var s Sample
		if json.Unmarshal([]byte(line), &s) == nil && s.Time.After(cut) {
			sampleStore.Samples = append(sampleStore.Samples, s)
		}
	}
	if len(sampleStore.Samples) > 43200 {
		sampleStore.Samples = sampleStore.Samples[len(sampleStore.Samples)-43200:]
	}
}
func networkHistoryAPI(w http.ResponseWriter, r *http.Request) {
	sampleStore.RLock()
	defer sampleStore.RUnlock()
	n := len(sampleStore.Samples)
	start := 0
	if n > 1440 {
		start = n - 1440
	}
	writeJSON(w, map[string]interface{}{"samples": sampleStore.Samples[start:], "retention_days": 30, "history_points_returned": n - start})
}
func latestNetworkHealth(w http.ResponseWriter, r *http.Request) {
	sampleStore.RLock()
	defer sampleStore.RUnlock()
	if len(sampleStore.Samples) == 0 {
		writeJSON(w, map[string]interface{}{"interfaces": []interface{}{}, "pf_counters": []interface{}{}})
		return
	}
	writeJSON(w, sampleStore.Samples[len(sampleStore.Samples)-1])
}
