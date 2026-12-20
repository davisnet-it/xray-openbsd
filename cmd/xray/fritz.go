package main

import (
	"bufio"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

const fritzConfigPath = "/etc/xray/fritzbox.json"

type FritzCaptureConfig struct {
	WANInterface       string   `json:"wan_interface,omitempty"`
	MaxMiB             int      `json:"max_mib"`
	ArchiveMiB         int      `json:"archive_mib"`
	RetentionDays      int      `json:"retention_days"`
	Interfaces         []string `json:"interfaces"`
	DurationSeconds    int      `json:"duration_seconds"`
	MaxDurationSeconds int      `json:"max_duration_seconds"`
	CooldownSeconds    int      `json:"cooldown_seconds"`
	OutputDirectory    string   `json:"output_directory"`
}
type FritzConfig struct {
	Enabled  bool               `json:"enabled"`
	URL      string             `json:"url"`
	Username string             `json:"username"`
	Password string             `json:"password"`
	Capture  FritzCaptureConfig `json:"capture"`
}
type fritzSession struct {
	SID       string `xml:"SID"`
	Challenge string `xml:"Challenge"`
}

func defaultFritzConfig() FritzConfig {
	return FritzConfig{URL: "http://fritz.box", Capture: FritzCaptureConfig{
		Interfaces: []string{"lan", "guest"}, DurationSeconds: 30, MaxDurationSeconds: 120,
		CooldownSeconds: 300, OutputDirectory: "/var/db/xray/captures", MaxMiB: 128,
		ArchiveMiB: 2048, RetentionDays: 7,
	}}
}

func readFritzConfig() (FritzConfig, error) {
	cfg := defaultFritzConfig()
	data, err := os.ReadFile("/etc/xray.json")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return cfg, err
	}
	var shared struct {
		Fritz json.RawMessage `json:"fritz"`
	}
	if err == nil {
		if err := json.Unmarshal(data, &shared); err != nil {
			return cfg, err
		}
	}
	path := "/etc/xray.json"
	data = shared.Fritz
	if len(data) == 0 {
		// Read the legacy file only for existing installations during migration.
		path = fritzConfigPath
		data, err = os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		if err != nil {
			return cfg, err
		}
	}
	if string(data) == "null" || json.Unmarshal(data, &cfg) != nil {
		return cfg, errors.New("invalid FRITZ configuration")
	}
	if cfg.Password != "" || cfg.Enabled {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm()&0077 != 0 {
			return cfg, fmt.Errorf("FRITZ config must be private (chmod 600): %s", path)
		}
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return cfg, errors.New("FRITZ URL must be http(s)://host")
	}
	if cfg.Enabled && (cfg.Password == "" || cfg.Username == "") {
		return cfg, errors.New("FRITZ enabled but username/password missing")
	}
	capture := cfg.Capture
	if capture.DurationSeconds < 1 || capture.DurationSeconds > 120 || capture.MaxDurationSeconds < 1 || capture.MaxDurationSeconds > 120 ||
		capture.CooldownSeconds < 0 || capture.MaxMiB < 1 || capture.MaxMiB > 128 || capture.ArchiveMiB < capture.MaxMiB ||
		capture.ArchiveMiB > 65536 || capture.RetentionDays < 1 || capture.RetentionDays > 365 || !filepath.IsAbs(capture.OutputDirectory) {
		return cfg, errors.New("invalid FRITZ capture limits or directory")
	}
	if len(capture.Interfaces) == 0 || len(capture.Interfaces) > 3 {
		return cfg, errors.New("invalid FRITZ interface list")
	}
	seen := make(map[string]bool)
	for _, iface := range capture.Interfaces {
		if !fritzInterface(iface) || seen[iface] || iface == "wan" && capture.WANInterface == "" {
			return cfg, errors.New("invalid or duplicate FRITZ interface")
		}
		seen[iface] = true
	}
	return cfg, nil
}

func fritzInterface(iface string) bool {
	return iface == "lan" || iface == "guest" || iface == "wan"
}

func capturePrefix(target string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(target); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	return netip.ParsePrefix(target)
}

func fritzLegacyResponse(challenge, password string) string {
	units := utf16.Encode([]rune(challenge + "-" + password))
	raw := make([]byte, len(units)*2)
	for i, c := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], c)
	}
	sum := md5.Sum(raw)
	return challenge + "-" + hex.EncodeToString(sum[:])
}

type fritzClient struct {
	cfg  FritzConfig
	http *http.Client
	sid  string
}

func (f *fritzClient) request(ctx context.Context, path string, params url.Values) (*http.Response, error) {
	u := strings.TrimRight(f.cfg.URL, "/") + path
	if params != nil {
		u += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, errors.New("FRITZ request failed or timed out")
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("FRITZ HTTP status %d", resp.StatusCode)
	}
	return resp, nil
}
func (f *fritzClient) login(ctx context.Context) error {
	resp, err := f.request(ctx, "/login_sid.lua", nil)
	if err != nil {
		return err
	}
	var challenge fritzSession
	err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&challenge)
	resp.Body.Close()
	if err != nil {
		return err
	}
	if challenge.Challenge == "" {
		return errors.New("FRITZ challenge missing")
	}
	params := url.Values{"username": {f.cfg.Username}, "response": {fritzLegacyResponse(challenge.Challenge, f.cfg.Password)}}
	resp, err = f.request(ctx, "/login_sid.lua", params)
	if err != nil {
		return err
	}
	var session fritzSession
	err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&session)
	resp.Body.Close()
	if err != nil {
		return err
	}
	if len(session.SID) != 16 || session.SID == "0000000000000000" {
		return errors.New("FRITZ authentication rejected")
	}
	f.sid = session.SID
	return nil
}
func (f *fritzClient) captureParams(iface, action string) url.Values {
	if iface == "wan" {
		iface = f.cfg.Capture.WANInterface
	}
	return url.Values{"iface": {iface}, "minor": {"-1"}, "type": {"1"}, "capture": {action}, "sid": {f.sid}, "useajax": {"1"}, "xhr": {"1"}}
}

// Convert the modified PCAP variant emitted by FRITZ!OS to standard PCAP.
// Each modified record has an 8-byte extension after its 16-byte timestamp/length header.
func convertFritzPCAP(dst io.Writer, src io.Reader) (int, error) {
	return convertFritzPCAPBounded(dst, src, 0)
}

var errPCAPLimit = errors.New("PCAP size limit reached")

func convertFritzPCAPBounded(dst io.Writer, src io.Reader, maxBytes int64) (int, error) {
	header := make([]byte, 24)
	if _, err := io.ReadFull(src, header); err != nil {
		return 0, err
	}
	var order binary.ByteOrder = binary.LittleEndian
	recordHeader := 16
	maxFraction := uint32(1000000)
	switch binary.LittleEndian.Uint32(header[:4]) {
	case 0xa1b2cd34:
		recordHeader = 24
		binary.LittleEndian.PutUint32(header[:4], 0xa1b2c3d4)
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		maxFraction = 1000000000
	default:
		order = binary.BigEndian
		switch order.Uint32(header[:4]) {
		case 0xa1b2c3d4:
		case 0xa1b23c4d:
			maxFraction = 1000000000
		default:
			return 0, errors.New("unsupported FRITZ PCAP format")
		}
	}
	snaplen := order.Uint32(header[16:20])
	if snaplen == 0 || snaplen > 65535 {
		return 0, errors.New("invalid PCAP snaplen")
	}
	if _, err := dst.Write(header); err != nil {
		return 0, err
	}
	n := 0
	written := int64(len(header))
	rec := make([]byte, recordHeader)
	for {
		_, err := io.ReadFull(src, rec)
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("truncated record %d: %w", n, err)
		}
		fraction := order.Uint32(rec[4:8])
		incl := order.Uint32(rec[8:12])
		orig := order.Uint32(rec[12:16])
		if fraction >= maxFraction || incl > snaplen || incl > orig {
			return n, fmt.Errorf("invalid record %d", n)
		}
		recordBytes := 16 + int64(incl)
		if maxBytes > 0 && written+recordBytes > maxBytes {
			return n, errPCAPLimit
		}
		if _, err = dst.Write(rec[:16]); err != nil {
			return n, err
		}
		if _, err = io.CopyN(dst, src, int64(incl)); err != nil {
			return n, fmt.Errorf("truncated payload %d: %w", n, err)
		}
		written += recordBytes
		n++
	}
}

type FritzCaptureResult struct {
	Bytes     int64  `json:"bytes,omitempty"`
	Interface string `json:"interface"`
	PCAP      string `json:"pcap,omitempty"`
	Packets   int    `json:"packets"`
	Error     string `json:"error,omitempty"`
}

// Capture streams run concurrently; failure on one interface does not cancel the other.
func captureFritzPair(parent context.Context, cfg FritzConfig, id string, stop <-chan struct{}) []FritzCaptureResult {
	results := make([]FritzCaptureResult, len(cfg.Capture.Interfaces))
	var wg sync.WaitGroup
	for i, iface := range cfg.Capture.Interfaces {
		wg.Add(1)
		go func(i int, iface string) {
			defer wg.Done()
			results[i] = captureFritzInterface(parent, cfg, id, iface, stop)
		}(i, iface)
	}
	wg.Wait()
	return results
}
func captureFritzInterface(parent context.Context, cfg FritzConfig, id, iface string, stop <-chan struct{}) (result FritzCaptureResult) {
	result.Interface = iface
	// The capture stream itself may be long lived. A separate stop request uses its own context.
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	defer transport.CloseIdleConnections()
	client := &fritzClient{cfg: cfg, http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	loginCtx, cancel := context.WithTimeout(parent, 8*time.Second)
	err := client.login(loginCtx)
	cancel()
	if err != nil {
		result.Error = err.Error()
		return
	}
	if err = os.MkdirAll(cfg.Capture.OutputDirectory, 0700); err != nil {
		result.Error = err.Error()
		return
	}
	path := filepath.Join(cfg.Capture.OutputDirectory, "fritz-"+id+"-"+iface+".pcap")
	file, err := os.OpenFile(path+".part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		result.Error = err.Error()
		return
	}
	defer func() {
		file.Close()
		if result.Error != "" {
			os.Remove(path + ".part")
		}
	}()
	captureCtx, stopStream := context.WithCancel(context.WithoutCancel(parent))
	defer stopStream()
	resp, err := client.request(captureCtx, "/cgi-bin/capture_notimeout", client.captureParams(iface, "Start"))
	if err != nil {
		result.Error = err.Error()
		return
	}
	done := make(chan error, 1)
	go func() {
		defer resp.Body.Close()
		w := bufio.NewWriterSize(file, 65536)
		limit := cfg.Capture.MaxMiB
		if limit == 0 {
			limit = defaultFritzConfig().Capture.MaxMiB
		}
		n, e := convertFritzPCAPBounded(w, resp.Body, int64(limit)<<20)
		result.Packets = n
		if flushErr := w.Flush(); flushErr != nil {
			e = flushErr
		}
		done <- e
	}()
	duration := time.Duration(cfg.Capture.DurationSeconds) * time.Second
	timer := time.NewTimer(duration)
	var convertErr error
	var converted bool
	select {
	case convertErr = <-done:
		converted = true
	case <-timer.C:
	case <-parent.Done():
	case <-stop:
	}
	timer.Stop()
	// Stop is sent independently of the streaming request and uses the same authenticated SID.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	stopResp, stopErr := client.request(stopCtx, "/cgi-bin/capture_notimeout", client.captureParams(iface, "Stop"))
	if stopErr == nil {
		io.Copy(io.Discard, io.LimitReader(stopResp.Body, 4096))
		stopResp.Body.Close()
	}
	stopCancel()
	if !converted {
		select {
		case convertErr = <-done:
		case <-time.After(5 * time.Second):
			stopStream()
			convertErr = <-done
		}
	}
	if convertErr != nil && !errors.Is(convertErr, errPCAPLimit) {
		result.Error = convertErr.Error()
		return
	}
	if err = file.Sync(); err != nil {
		result.Error = err.Error()
		return
	}
	if err = os.Rename(path+".part", path); err != nil {
		result.Error = err.Error()
		return
	}
	result.PCAP = path
	if convertErr != nil {
		result.Error = convertErr.Error()
	} else if stopErr != nil {
		result.Error = "FRITZ did not acknowledge capture stop"
	}
	return
}

var fritzState struct {
	sync.Mutex
	cfg         FritzConfig
	configError string
	ctx         context.Context
	last        time.Time
	running     bool
	results     []FritzCaptureResult
	spikeID     string
	activeID    string
	manualStop  chan struct{}
	autoStop    chan struct{}
	done        chan struct{}
}

func initFritz(ctx context.Context) {
	fritzState.ctx = ctx
	cfg, err := readFritzConfig()
	if err != nil {
		fritzState.configError = err.Error()
		log.Printf("FRITZ capture disabled: %v", err)
		return
	}
	if cfg.Capture.DurationSeconds == defaultFritzConfig().Capture.DurationSeconds {
		cfg.Capture.DurationSeconds = spikes.config.PostSeconds
	}
	spikes.config.PostSeconds = cfg.Capture.DurationSeconds
	fritzState.cfg = cfg
	if cfg.Enabled {
		pruneFritzArchive(cfg.Capture)
	}
}

type manualCaptureRequest struct {
	Interface string `json:"interface"`
	Duration  int    `json:"duration"`
	Target    string `json:"target"`
}

func startFritz(id string, now time.Time, manual bool) int {
	return startFritzCapture(id, now, manual, manualCaptureRequest{})
}

func startFritzCapture(id string, now time.Time, manual bool, request manualCaptureRequest) int {
	fritzState.Lock()
	defer fritzState.Unlock()
	cfg := fritzState.cfg
	ctx := fritzState.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if !cfg.Enabled || ctx.Err() != nil {
		return http.StatusServiceUnavailable
	}
	if fritzState.running || (!manual && now.Sub(fritzState.last) < time.Duration(cfg.Capture.CooldownSeconds)*time.Second) {
		return http.StatusConflict
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	if manual {
		limit := cfg.Capture.MaxDurationSeconds
		if limit < 1 || limit > 120 {
			limit = 120
		}
		if request.Duration != 0 {
			if request.Duration > limit {
				return http.StatusBadRequest
			}
			limit = request.Duration
		}
		if request.Interface != "" {
			if !containsString(cfg.Capture.Interfaces, request.Interface) &&
				!(request.Interface == "wan" && cfg.Capture.WANInterface != "") {
				return http.StatusBadRequest
			}
			cfg.Capture.Interfaces = []string{request.Interface}
		}
		cfg.Capture.DurationSeconds = limit
		fritzState.manualStop = stop
	} else {
		fritzState.autoStop = stop
	}
	fritzState.running = true
	fritzState.activeID = id
	fritzState.done = done
	fritzState.last = now
	go func() {
		results := captureFritzPair(ctx, cfg, id, stop)
		pruneFritzArchive(cfg.Capture)
		var capture *SpikeEvent
		if manual {
			end := time.Now()
			capture = &SpikeEvent{ID: id, Start: now, End: end, DurationSeconds: end.Sub(now).Seconds(), Status: "COMPLETED", Trigger: "manual", Target: request.Target}
		}
		if err := persistCaptureResults(id, results, capture); err != nil {
			log.Printf("FRITZ capture metadata persist: %v", err)
		}
		if manual {
			capture.FritzCaptures = results
			queueXrayEvent("pcap", capture.End, "", capture)
		}
		for _, result := range results {
			if result.Error != "" {
				log.Printf("FRITZ capture %s failed: %s", result.Interface, result.Error)
			}
		}
		fritzState.Lock()
		fritzState.results = results
		fritzState.spikeID = id
		fritzState.running = false
		fritzState.activeID = ""
		fritzState.manualStop = nil
		fritzState.autoStop = nil
		close(done)
		fritzState.Unlock()
	}()
	return http.StatusAccepted
}

// Only stop an automatic capture owned by this exact spike, never a manual
// capture or a newer session. Closing the channel is idempotent.
func stopAutomaticFritz(id string) bool {
	fritzState.Lock()
	defer fritzState.Unlock()
	if !fritzState.running || fritzState.activeID != id || fritzState.autoStop == nil {
		return false
	}
	select {
	case <-fritzState.autoStop:
	default:
		close(fritzState.autoStop)
	}
	return true
}

func waitFritz() {
	fritzState.Lock()
	done := fritzState.done
	fritzState.Unlock()
	if done != nil {
		<-done
	}
}

func fritzAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	fritzState.Lock()
	defer fritzState.Unlock()
	stopping := false
	select {
	case <-fritzState.manualStop:
		stopping = true
	case <-fritzState.autoStop:
		stopping = true
	default:
	}
	writeJSON(w, map[string]interface{}{
		"stopping": stopping,
		"enabled":  fritzState.cfg.Enabled, "running": fritzState.running,
		"last_capture": fritzState.last, "results": fritzState.results,
		"active_id": fritzState.activeID, "manual": fritzState.manualStop != nil,
		"interfaces":   manualInterfaces(fritzState.cfg.Capture),
		"max_duration": fritzState.cfg.Capture.MaxDurationSeconds, "post_trigger": fritzState.cfg.Capture.DurationSeconds,
		"max_mib": fritzState.cfg.Capture.MaxMiB, "archive_mib": fritzState.cfg.Capture.ArchiveMiB,
		"retention_days": fritzState.cfg.Capture.RetentionDays,
	})
}

func fritzControlAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Require a non-simple content type so a cross-origin form cannot issue commands.
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/json" {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return
	}
	if r.URL.Path == "/api/fritz-capture/start" {
		now := time.Now()
		id := now.UTC().Format("20060102T150405.000000000Z")
		var request manualCaptureRequest
		reader := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		reader.DisallowUnknownFields()
		if err := reader.Decode(&request); err != io.EOF && (err != nil || reader.Decode(new(any)) != io.EOF) {
			http.Error(w, "invalid capture request", http.StatusBadRequest)
			return
		}
		if request.Duration != 0 && request.Duration != 30 && request.Duration != 60 && request.Duration != 120 ||
			request.Interface != "" && !fritzInterface(request.Interface) {
			http.Error(w, "invalid capture duration or interface", http.StatusBadRequest)
			return
		}
		if request.Target != "" {
			prefix, err := capturePrefix(request.Target)
			if err != nil {
				http.Error(w, "target must be an IP address or CIDR", http.StatusBadRequest)
				return
			}
			request.Target = prefix.String()
		}
		status := startFritzCapture(id, now, true, request)
		if status != http.StatusAccepted {
			http.Error(w, http.StatusText(status), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": id})
		return
	}
	fritzState.Lock()
	defer fritzState.Unlock()
	if fritzState.manualStop == nil || r.URL.Query().Get("id") != fritzState.activeID {
		http.Error(w, "manual capture not active", http.StatusConflict)
		return
	}
	select {
	case <-fritzState.manualStop:
	default:
		close(fritzState.manualStop)
	}
	w.WriteHeader(http.StatusAccepted)
}

func manualInterfaces(c FritzCaptureConfig) []string {
	result := append([]string(nil), c.Interfaces...)
	if c.WANInterface != "" && !containsString(result, "wan") {
		result = append(result, "wan")
	}
	return result
}

func maintainFritzArchive() {
	fritzState.Lock()
	defer fritzState.Unlock()
	if fritzState.cfg.Enabled && !fritzState.running {
		pruneFritzArchive(fritzState.cfg.Capture)
	}
}

func pruneFritzArchive(cfg FritzCaptureConfig) {
	if cfg.RetentionDays <= 0 || cfg.ArchiveMiB <= 0 {
		return
	}
	dir, err := os.ReadDir(cfg.OutputDirectory)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("FRITZ archive retention: %v", err)
		}
		return
	}
	cutoff := time.Now().AddDate(0, 0, -cfg.RetentionDays)
	var files []os.FileInfo
	var total int64
	remove := func(file os.FileInfo) bool {
		if err := os.Remove(filepath.Join(cfg.OutputDirectory, file.Name())); err != nil {
			log.Printf("FRITZ archive retention: %v", err)
			return false
		}
		return true
	}
	for _, entry := range dir {
		base, ok := strings.CutPrefix(strings.TrimSuffix(entry.Name(), ".part"), "fritz-")
		if !ok || !strings.HasSuffix(base, ".pcap") {
			continue
		}
		id, iface, ok := strings.Cut(strings.TrimSuffix(base, ".pcap"), "-")
		if !ok || !fritzInterface(iface) {
			continue
		}
		if _, err := time.Parse("20060102T150405.000000000Z", id); err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.ModTime().Before(cutoff) && remove(info) {
			continue
		}
		files = append(files, info)
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime().Before(files[j].ModTime()) })
	for _, file := range files {
		if total <= int64(cfg.ArchiveMiB)<<20 {
			break
		}
		if remove(file) {
			total -= file.Size()
		}
	}
}
