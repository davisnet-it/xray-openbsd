package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	listenIP      = "127.0.0.1:9091"
	backendSocket = "/var/run/xray-backend.sock"
)

type Counter struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

type Flow struct {
	Name string  `json:"name"`
	RX   Counter `json:"rx"`
	TX   Counter `json:"tx"`
}

type Record struct {
	RX Counter
	TX Counter
}

type State struct {
	sync.RWMutex
	Started        time.Time
	RX             Counter
	TX             Counter
	Protocols      map[string]*Record
	Hosts          map[string]*Record
	LocalHosts     map[string]*Record
	SpecialHosts   map[string]*Record
	Networks       map[string]*Record
	Ports          map[string]*Record
	Services       map[string]*Record
	LastError      string
	CaptureOnline  bool
	CaptureStarted time.Time
}

var state = State{
	Started:      time.Now(),
	Protocols:    make(map[string]*Record),
	Hosts:        make(map[string]*Record),
	LocalHosts:   make(map[string]*Record),
	SpecialHosts: make(map[string]*Record),
	Networks:     make(map[string]*Record),
	Ports:        make(map[string]*Record),
	Services:     make(map[string]*Record),
}

func update(m map[string]*Record, key string, size uint64, inbound bool) {
	r := m[key]
	if r == nil {
		r = &Record{}
		m[key] = r
	}
	if inbound {
		r.RX.Packets++
		r.RX.Bytes += size
	} else {
		r.TX.Packets++
		r.TX.Bytes += size
	}
}

func isPublicIPv4(ip net.IP) bool {
	v := ip.To4()
	if v == nil {
		return false
	}

	// Exclude private, loopback, link-local, multicast,
	// documentation and other non-global IPv4 ranges.
	if v[0] == 0 || v[0] == 10 || v[0] == 127 ||
		v[0] >= 224 {
		return false
	}
	if v[0] == 100 && v[1] >= 64 && v[1] <= 127 {
		return false
	}
	if v[0] == 169 && v[1] == 254 {
		return false
	}
	if v[0] == 172 && v[1] >= 16 && v[1] <= 31 {
		return false
	}
	if v[0] == 192 {
		if v[1] == 168 || v[1] == 0 && v[2] == 0 ||
			v[1] == 0 && v[2] == 2 {
			return false
		}
	}
	if v[0] == 198 {
		if v[1] == 18 || v[1] == 19 ||
			v[1] == 51 && v[2] == 100 {
			return false
		}
	}
	if v[0] == 203 && v[1] == 0 && v[2] == 113 {
		return false
	}
	return true
}

func network24(ip net.IP) string {
	v := ip.To4()
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.0/24", v[0], v[1], v[2])
}

func classify(proto uint8, srcPort, dstPort uint16) string {
	if proto == 1 {
		return "ICMP"
	}
	if proto == 17 {
		switch {
		case srcPort == 4500 || dstPort == 4500:
			return "IPsec NAT-T"
		case srcPort == 443 || dstPort == 443:
			return "UDP 443 / QUIC probable"
		case srcPort == 53 || dstPort == 53:
			return "DNS"
		case srcPort == 123 || dstPort == 123:
			return "NTP"
		default:
			return "Other UDP"
		}
	}
	if proto == 6 {
		switch {
		case srcPort == 8883 || dstPort == 8883:
			return "MQTT TLS"
		case srcPort == 443 || dstPort == 443:
			return "HTTPS / TLS"
		case srcPort == 80 || dstPort == 80:
			return "HTTP"
		case srcPort == 53 || dstPort == 53:
			return "DNS TCP"
		default:
			return "Other TCP"
		}
	}
	return "Other IP"
}

func processPacket(data []byte) {
	if len(data) < 14 {
		return
	}

	offset := 14
	etherType := binary.BigEndian.Uint16(data[12:14])

	for etherType == 0x8100 || etherType == 0x88a8 {
		if len(data) < offset+4 {
			return
		}
		etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}

	if etherType != 0x0800 || len(data) < offset+20 {
		return
	}

	ip := data[offset:]
	if ip[0]>>4 != 4 {
		return
	}

	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl {
		return
	}

	size := uint64(binary.BigEndian.Uint16(ip[2:4]))
	if size < uint64(ihl) {
		return
	}

	proto := ip[9]
	srcIP := net.IP(ip[12:16])
	dstIP := net.IP(ip[16:20])
	src := srcIP.String()
	dst := dstIP.String()
	// Passive TCP SYN scan detection, including external traffic.
	// Passive TCP SYN scan detection and HTTPS handshake tracking.
	if proto == 6 && len(ip) >= ihl+20 {
		fragment := binary.BigEndian.Uint16(ip[6:8])

		if fragment&0x1fff == 0 {
			tcp := ip[ihl:]
			srcPort := binary.BigEndian.Uint16(tcp[0:2])
			dstPort := binary.BigEndian.Uint16(tcp[2:4])
			seq := binary.BigEndian.Uint32(tcp[4:8])
			ack := binary.BigEndian.Uint32(tcp[8:12])
			flags := tcp[13]
			now := time.Now()

			if flags&0x12 == 0x02 {
				observePortScan(src, dst, dstPort, now)
			}

			// Only inbound TCP handshakes for published HTTPS.
			if dst == cfg.MonitoredIPv4 &&
				dstPort == 443 &&
				isPublicIPv4(srcIP) {
				reputationHandshakeInbound(
					src, srcPort, seq, ack, flags, now,
				)
			}

			// SYN-ACK from the published HTTPS endpoint.
			if src == cfg.MonitoredIPv4 && srcPort == 443 &&
				isPublicIPv4(dstIP) {
				reputationHandshakeOutbound(
					dst, dstPort, seq, ack, flags, now,
				)
			}
		}
	}
	inbound := dst == cfg.MonitoredIPv4
	outbound := src == cfg.MonitoredIPv4

	if !inbound && !outbound {
		return
	}

	remoteIP := dstIP
	remote := dst
	if inbound {
		remoteIP = srcIP
		remote = src
	}

	var srcPort, dstPort uint16
	var port uint16

	fragment := binary.BigEndian.Uint16(ip[6:8])
	fragmentOffset := fragment & 0x1fff

	if fragmentOffset == 0 &&
		(proto == 6 || proto == 17) &&
		len(ip) >= ihl+4 {
		srcPort = binary.BigEndian.Uint16(ip[ihl : ihl+2])
		dstPort = binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
		if inbound {
			port = srcPort
		} else {
			port = dstPort
		}
	}
	protocolName := "OTHER"
	switch proto {
	case 6:
		protocolName = "TCP"
	case 17:
		protocolName = "UDP"
	case 1:
		protocolName = "ICMP"
	}

	service := classify(proto, srcPort, dstPort)
	if fragmentOffset != 0 {
		service = "IP Fragment"
	}

	state.Lock()

	if inbound {
		state.RX.Packets++
		state.RX.Bytes += size
	} else {
		state.TX.Packets++
		state.TX.Bytes += size
	}

	if isLocalNetwork(remoteIP) {
		update(state.LocalHosts, remote, size, inbound)
	} else {
		update(state.Hosts, remote, size, inbound)
		if isPublicIPv4(remoteIP) {
			update(state.Networks, network24(remoteIP), size, inbound)
		} else {
			update(state.SpecialHosts, remote, size, inbound)
		}
	}

	update(state.Protocols, protocolName, size, inbound)
	update(state.Services, service, size, inbound)

	if port != 0 {
		update(state.Ports,
			fmt.Sprintf("%s/%d", protocolName, port),
			size, inbound)
	}
	state.Unlock()
	observeSpike(remote, size, inbound)
}

const releaseVersion = "0.8.0-preview.1"

func readPCAP(r io.Reader) error {
	var header [24]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}

	var order binary.ByteOrder
	switch {
	case header[0] == 0xd4 && header[1] == 0xc3 &&
		header[2] == 0xb2 && header[3] == 0xa1:
		order = binary.LittleEndian
	case header[0] == 0xa1 && header[1] == 0xb2 &&
		header[2] == 0xc3 && header[3] == 0xd4:
		order = binary.BigEndian
	case header[0] == 0x4d && header[1] == 0x3c &&
		header[2] == 0xb2 && header[3] == 0xa1:
		order = binary.LittleEndian
	case header[0] == 0xa1 && header[1] == 0xb2 &&
		header[2] == 0x3c && header[3] == 0x4d:
		order = binary.BigEndian
	default:
		return errors.New("unsupported PCAP header")
	}

	linkType := order.Uint32(header[20:24])
	if linkType != 1 {
		return fmt.Errorf("unsupported PCAP link type: %d", linkType)
	}

	var record [16]byte
	for {
		if _, err := io.ReadFull(r, record[:]); err != nil {
			return err
		}

		incl := order.Uint32(record[8:12])
		if incl == 0 || incl > 65535 {
			return fmt.Errorf("invalid packet length: %d", incl)
		}

		packet := make([]byte, int(incl))
		if _, err := io.ReadFull(r, packet); err != nil {
			return err
		}
		processPacket(packet)
	}
}

func collector(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	for ctx.Err() == nil {
		cmd := exec.Command(
			"/usr/sbin/tcpdump",
			"-n",
			"-i", cfg.CaptureInterface,
			"-s", "86",
			"-w", "-",
			"ip",
		)

		out, err := cmd.StdoutPipe()
		if err != nil {
			log.Println(err)
			if !pause(ctx, 3*time.Second) {
				return
			}
			continue
		}
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

		if err := cmd.Start(); err != nil {
			log.Println(err)
			if !pause(ctx, 3*time.Second) {
				return
			}
			continue
		}

		state.Lock()
		state.LastError = ""
		state.CaptureOnline = true
		state.CaptureStarted = time.Now()
		state.Unlock()

		log.Printf("capturing on %s", cfg.CaptureInterface)
		finished := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				stopProcessGroup(cmd)
			case <-finished:
			}
		}()
		err = readPCAP(out)
		close(finished)

		state.Lock()
		state.LastError = fmt.Sprint(err)
		state.CaptureOnline = false
		state.Unlock()

		log.Println("capture stopped:", err)
		stopProcessGroup(cmd)
		_ = cmd.Wait()
		if !pause(ctx, 3*time.Second) {
			return
		}
	}
}

func ranked(m map[string]*Record, limit int) []Flow {
	rows := make([]Flow, 0, len(m))
	for name, record := range m {
		rows = append(rows, Flow{
			Name: name,
			RX:   record.RX,
			TX:   record.TX,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		a := rows[i].RX.Bytes + rows[i].TX.Bytes
		b := rows[j].RX.Bytes + rows[j].TX.Bytes
		if a == b {
			return rows[i].Name < rows[j].Name
		}
		return a > b
	})

	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

func api(w http.ResponseWriter, r *http.Request) {
	state.RLock()
	defer state.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"version":      releaseVersion,
		"uptime":       int(time.Since(state.Started).Seconds()),
		"rx":           state.RX,
		"tx":           state.TX,
		"hosts":        ranked(state.Hosts, 10),
		"localhosts":   ranked(state.LocalHosts, 10),
		"specialhosts": ranked(state.SpecialHosts, 10),
		"networks":     ranked(state.Networks, 10),
		"ports":        ranked(state.Ports, 10),
		"protocols":    ranked(state.Protocols, 10),
		"services":     ranked(state.Services, 12),
		"error":        state.LastError,
	})
}

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed dashboard.css
var dashboardCSS []byte

//go:embed dashboard.js
var dashboardJS []byte

func dashboard(w http.ResponseWriter, r *http.Request) {
	var content []byte
	switch r.URL.Path {
	case "/":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		content = dashboardHTML
	case "/dashboard.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		content = dashboardCSS
	case "/dashboard.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		content = dashboardJS
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(content)
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// A separate process group includes tcpdump's OpenBSD privilege-separation helper.
func stopProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	// Never signal unrelated processes: group is created exclusively for this collector.
}

// The public HTTP process is an unprivileged reverse proxy. Only the backend
// owns collectors and authorized PF operations; the Unix socket is mode 0600.
func loopbackWebHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != listenIP && r.Host != "localhost:9091" {
			http.Error(w, "use the local dashboard address", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "cross-origin access denied", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func webProcess() error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", backendSocket)
	}}
	target, _ := url.Parse("http://xray-backend")
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, e error) {
		http.Error(w, "X-RAY backend unavailable", http.StatusBadGateway)
	}
	srv := &http.Server{Addr: listenIP, Handler: loopbackWebHandler(proxy), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := applyWebPledge(); err != nil {
		return fmt.Errorf("web pledge: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
	case err := <-done:
		if err != nil && err != http.ErrServerClosed {
			return err
		}
	}
	timeout, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(timeout)
}

func backendRoutes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", dashboard)
	mux.HandleFunc("/api/stats", api)
	mux.HandleFunc("/api/web-intelligence", webIntelAPI)
	mux.HandleFunc("/api/spikes", spikeAPI)
	mux.HandleFunc("/api/fritz-capture", fritzAPI)
	mux.HandleFunc("/api/fritz-flows", fritzFlowsAPI)
	mux.HandleFunc("/api/fritz-capture/start", fritzControlAPI)
	mux.HandleFunc("/api/fritz-capture/stop", fritzControlAPI)
	mux.HandleFunc("/api/events", eventsAPI)
	mux.HandleFunc("/api/findings", findingsAPI)
	mux.HandleFunc("/api/soc", socAPI)
	mux.HandleFunc("/api/investigations", investigationsAPI)
	mux.HandleFunc("/api/sensors", sensorsAPI)
	mux.HandleFunc("/api/capture-archive", captureArchiveAPI)
	mux.HandleFunc("/api/network-series", networkSeriesAPI)
	mux.HandleFunc("/api/network-live", networkLiveAPI)
	mux.HandleFunc("/api/potential-scans", potentialScansAPI)
	mux.HandleFunc("/api/security-activity", securityActivityAPI)
	mux.HandleFunc("/api/security-intelligence", securityIntelligenceAPI)
	mux.HandleFunc("/api/security", securityAPI)
	mux.HandleFunc("/api/health", healthAPI)
	mux.HandleFunc("/api/pf", pfAPI)
	mux.HandleFunc("/api/network-health", latestNetworkHealth)
	mux.HandleFunc("/api/network-history", networkHistoryAPI)
	mux.HandleFunc("/api/intelligence", intelligenceAPI)
	mux.HandleFunc("/api/anomalies", anomalyAPI)
	return mux
}

func main() {
 if len(os.Args)>1 && os.Args[1]=="--web-report" {
  if len(os.Args)!=3 {log.Fatal("usage: xray --web-report on|on-medium|on-medium-single|off|status")}
  if err:=reportControl(os.Args[2]);err!=nil {log.Fatal(err)}
  return
 }

	if len(os.Args) > 1 && os.Args[1] == "--web" {
		if err := webProcess(); err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if os.Geteuid() != 0 {
		log.Fatal("backend must run as root for PF and tcpdump; web runs as _xray")
	}
	if err := loadConfig(); err != nil {
		log.Fatal("configuration: ", err)
	}
	usr, err := user.Lookup("_xray")
	if err != nil {
		log.Fatal("create unprivileged _xray account before starting: ", err)
	}
	uid, err := strconv.Atoi(usr.Uid)
	if err != nil {
		log.Fatal(err)
	}
	gid, err := strconv.Atoi(usr.Gid)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(backendSocket), 0755); err != nil {
		log.Fatal(err)
	}
	_ = os.Remove(backendSocket)
	listener, err := net.Listen("unix", backendSocket)
	if err != nil {
		log.Fatal(err)
	}
	defer os.Remove(backendSocket)
	if err := os.Chown(backendSocket, uid, gid); err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(backendSocket, 0600); err != nil {
		log.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(7)
	go networkSampler(ctx, &wg)
	go liveWANSampler(ctx, &wg)
	if err := initScanHistory("/var/db/xray/xray.db"); err != nil {
		log.Printf("SQLite history unavailable: %v", err)
	}
	if err := startReputationGuard(ctx); err != nil {
		log.Printf("Reputation Guard disabled: %v", err)
	} else {
		defer stopReputationGuard()
	}
	wg.Add(1)
	go runDev5Web(ctx, &wg)
	initNetWatch(ctx, &wg)
	initFritz(ctx)
	writerCtx, stopWriter := context.WithCancel(context.Background())
	writerDone := make(chan struct{})
	nativeEventsEnabled.Store(true)
	startScanWorker(ctx.Done(), &wg)
	go func() {
		defer close(writerDone)
		writeNativeEvents(writerCtx)
	}()
	retentionDone := make(chan struct{})
	go runEventRetention(writerCtx, retentionDone)
	go func() {
		defer wg.Done()
		runEve(ctx)
	}()
	openASNDatabase()
	if asnDB != nil {
		defer asnDB.Close()
	}
	go collector(ctx, &wg)
	go spikeTicker(ctx, &wg)
	go securityCollector(ctx, &wg)
	go securityRefresh(ctx, &wg)

	server := &http.Server{Handler: backendRoutes(), ReadHeaderTimeout: 5 * time.Second}
	serverErr := make(chan error, 1)
	go func() { serverErr <- server.Serve(listener) }()
	executable, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	web := exec.Command(executable, "--web")
	web.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	web.Stdout = os.Stdout
	web.Stderr = os.Stderr
	if err := web.Start(); err != nil {
		log.Fatal("web startup: ", err)
	}
	webDone := make(chan error, 1)
	go func() { webDone <- web.Wait() }()
	webExited := false
	log.Printf("X-RAY v%s web uid=%d at http://%s; backend unix socket", releaseVersion, uid, listenIP)
	select {
	case <-ctx.Done():
	case err := <-serverErr:
		log.Printf("backend stopped: %v", err)
		cancel()
	case err := <-webDone:
		webExited = true
		log.Printf("web stopped: %v", err)
		cancel()
	}
	timeout, stop := context.WithTimeout(context.Background(), 5*time.Second)
	_ = server.Shutdown(timeout)
	stop()
	if !webExited {
		_ = web.Process.Signal(syscall.SIGTERM)
		select {
		case <-webDone:
		case <-time.After(6 * time.Second):
			_ = web.Process.Kill()
		}
	}
	wg.Wait()
	waitFritz()
	nativeEventsEnabled.Store(false)
	stopWriter()
	<-retentionDone
	<-writerDone
	log.Printf("X-RAY v%s shutdown complete", releaseVersion)
}

// Security Intelligence: passive observation of PF logs and read-only PF table metadata.
// Never mutate PF from the HTTP dashboard.
type SecurityEvent struct {
	Time      string `json:"time"`
	Direction string `json:"direction"`
	Action    string `json:"action"`
	Remote    string `json:"remote"`
	Detail    string `json:"detail"`
}
type Suspicious struct {
	IP    string `json:"ip"`
	Count uint64 `json:"count"`
}
type SecurityState struct {
	sync.RWMutex
	Events                              []SecurityEvent
	In                                  map[string]uint64
	Out                                 map[string]uint64
	Threats, Inbound, Outbound, Unknown uint64
	StaticBlocks, DynamicBlocks         int
	FeedUpdated                         string
	FeedAgeHours                        *float64
	Allowlist                           []string
	Status                              string
}

var security = SecurityState{In: make(map[string]uint64), Out: make(map[string]uint64), Status: "Initializing"}
var pflogPattern = regexp.MustCompile(`(?i)\b(block|pass|match)\s+(in|out)\s+on\s+(\w+):\s+(\S+)\s+>\s+(\S+):\s+(.*)$`)
var pfRuleStart = regexp.MustCompile(`(?i)\brule\s+\d+/(?:\([^)]*\)|[^ ]+)\s+(?:block|pass|match)\s+`)
var pfTCPFlags = regexp.MustCompile(`^[FSRPAUEW.]+(?:\s|$)`)

func pfEndpoint(raw string) (string, uint16) {
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String(), 0
	}
	// tcpdump uses a final dot before the port for IPv4 and IPv6.
	if lastDot := strings.LastIndexByte(raw, '.'); lastDot >= 0 {
		host, port := raw[:lastDot], raw[lastDot+1:]
		addr, addrErr := netip.ParseAddr(host)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if addrErr == nil && portErr == nil {
			return addr.Unmap().String(), uint16(number)
		}
	}
	return "", 0
}

func parsePFEndpoints(line string) (Event, []string) {
	m := pflogPattern.FindStringSubmatch(line)
	if m == nil {
		return Event{}, nil
	}
	src, srcPort := pfEndpoint(m[4])
	dst, dstPort := pfEndpoint(m[5])
	if src == "" || dst == "" {
		return Event{}, nil
	}
	var protocol string
	description := strings.ToLower(m[6])
	switch {
	case strings.HasPrefix(description, "udp"):
		protocol = "UDP"
	case strings.HasPrefix(description, "tcp"), strings.HasPrefix(description, "flags ["), pfTCPFlags.MatchString(m[6]):
		protocol = "TCP"
	case strings.HasPrefix(description, "sctp"):
		protocol = "SCTP"
	case strings.HasPrefix(description, "icmp6"):
		protocol = "ICMPV6"
	case strings.HasPrefix(description, "icmp"):
		protocol = "ICMP"
	}
	return Event{SrcIP: src, DestIP: dst, SrcPort: srcPort, DestPort: dstPort, Protocol: protocol}, m
}

func observePFLog(line string) {
	if cfg.ManagementInterface != "" && cfg.ManagementIPv4 != "" &&
		strings.Contains(line, "block in on "+cfg.ManagementInterface+":") &&
		strings.Contains(line, "> "+cfg.ManagementIPv4+".9091:") {
		return
	}
	event, m := parsePFEndpoints(line)
	if m == nil || strings.ToLower(m[1]) != "block" {
		return
	}
	src, dst := event.SrcIP, event.DestIP
	// Direction is determined from the FRITZ WAN IP, not pflog's in/out flags.
	direction, remote := "UNKNOWN", ""
	switch {
	case src == cfg.MonitoredIPv4 && dst != cfg.MonitoredIPv4:
		direction, remote = "OUTBOUND", dst
	case dst == cfg.MonitoredIPv4 && src != cfg.MonitoredIPv4:
		direction, remote = "INBOUND", src
	case m[2] == "out" && m[3] == cfg.LANInterface:
		direction, remote = "INBOUND", src
	case m[2] == "out" && m[3] == cfg.CaptureInterface:
		direction, remote = "OUTBOUND", dst
	default:
		remote = src
	}
	when := time.Now()
	if fields := strings.Fields(line); len(fields) >= 2 {
		if logged, err := time.ParseInLocation("2006-01-02 15:04:05", fields[0]+" "+fields[1], time.Local); err == nil {
			when = logged
		}
	}
	timestamp := when.Format("15:04:05")
	detail := strings.TrimSpace(line)
	// Remove tcpdump's leading timestamp, including occasional epoch fragments.
	if loc := pfRuleStart.FindStringIndex(detail); loc != nil {
		detail = detail[loc[0]:]
	}
	if len(detail) > 200 {
		detail = detail[:200]
	}
	security.Lock()
	security.Threats++
	switch direction {
	case "INBOUND":
		security.Inbound++
		security.In[remote]++
	case "OUTBOUND":
		security.Outbound++
		security.Out[remote]++
	default:
		security.Unknown++
	}
	observeAnomaly(line, direction, remote)
	security.Events = append(security.Events, SecurityEvent{timestamp, direction, "BLOCK", remote, detail})
	if len(security.Events) > 80 {
		security.Events = append([]SecurityEvent(nil), security.Events[len(security.Events)-80:]...)
	}
	security.Unlock()
	if nativeEventsEnabled.Load() {
		data, _ := json.Marshal(SecurityEvent{timestamp, direction, "BLOCK", remote, detail})
		event.Timestamp, event.Source, event.Type = when.UTC(), "pf", "block"
		event.Summary, event.Data = direction+" "+detail, data
		queueEvent(event)
	}
}
func securityCollector(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	for ctx.Err() == nil {
		cmd := exec.Command("/usr/sbin/tcpdump", "-n", "-e", "-l", "-tttt", "-i", "pflog0")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		out, err := cmd.StdoutPipe()
		if err != nil {
			setSecurityStatus("pflog pipe: " + err.Error())
			if !pause(ctx, 5*time.Second) {
				return
			}
			continue
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err = cmd.Start(); err != nil {
			setSecurityStatus("pflog start: " + err.Error())
			if !pause(ctx, 5*time.Second) {
				return
			}
			continue
		}
		setSecurityStatus("pflog0 monitoring active")
		finished := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				stopProcessGroup(cmd)
			case <-finished:
			}
		}()
		scanner := bufio.NewScanner(out)
		scanner.Buffer(make([]byte, 4096), 256*1024)
		for scanner.Scan() {
			observePFLog(scanner.Text())
		}
		close(finished)
		if err = scanner.Err(); err != nil {
			setSecurityStatus("pflog read: " + err.Error())
		} else {
			setSecurityStatus("pflog stopped: " + stderr.String())
		}
		stopProcessGroup(cmd)
		_ = cmd.Wait()
		if !pause(ctx, 5*time.Second) {
			return
		}
	}
}
func setSecurityStatus(s string) { security.Lock(); security.Status = s; security.Unlock() }
func tableCount(name string) (int, error) {
	// Count only addresses actually installed in the kernel PF table.
	cmd := exec.Command("/sbin/pfctl", "-t", name, "-T", "show")
	b, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count, nil
}
func securityRefresh(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	for ctx.Err() == nil {
		static, err1 := tableCount("malicious")
		dynamic, err2 := tableCount("xray_dynamic")
		var age *float64
		updated := ""
		if st, err := os.Stat("/etc/pf.malicious"); err == nil {
			hours := time.Since(st.ModTime()).Hours()
			age = &hours
			updated = st.ModTime().Format(time.RFC3339)
		}
		allow := []string{}
		if b, err := os.ReadFile("/etc/xray.allowlist"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
				if line != "" {
					allow = append(allow, line)
				}
			}
		}
		security.Lock()
		if err1 == nil {
			security.StaticBlocks = static
		} else {
			security.StaticBlocks = 0
		}
		if err2 == nil {
			security.DynamicBlocks = dynamic
		} else {
			security.DynamicBlocks = 0
		}
		security.FeedAgeHours = age
		security.FeedUpdated = updated
		security.Allowlist = allow
		security.Unlock()
		if !pause(ctx, 30*time.Second) {
			return
		}
	}
}
func topSuspicious(m map[string]uint64) []Suspicious {
	result := make([]Suspicious, 0, len(m))
	for ip, count := range m {
		result = append(result, Suspicious{ip, count})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Count == result[j].Count {
			return result[i].IP < result[j].IP
		}
		return result[i].Count > result[j].Count
	})
	if len(result) > 10 {
		result = result[:10]
	}
	return result
}
func securityAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	security.RLock()
	events := make([]SecurityEvent, len(security.Events))
	for i := range security.Events {
		events[i] = security.Events[len(security.Events)-1-i]
	}
	allow := append([]string{}, security.Allowlist...)
	var age *float64
	if security.FeedAgeHours != nil {
		v := *security.FeedAgeHours
		age = &v
	}
	payload := struct {
		Threats       uint64          `json:"threats"`
		Inbound       uint64          `json:"inbound"`
		Outbound      uint64          `json:"outbound"`
		Unknown       uint64          `json:"unknown"`
		StaticBlocks  int             `json:"static_blocks"`
		DynamicBlocks int             `json:"dynamic_blocks"`
		FeedUpdated   string          `json:"feed_updated"`
		FeedAgeHours  *float64        `json:"feed_age_hours"`
		TopInbound    []Suspicious    `json:"top_inbound"`
		TopOutbound   []Suspicious    `json:"top_outbound"`
		Events        []SecurityEvent `json:"events"`
		Allowlist     []string        `json:"allowlist"`
		Status        string          `json:"status"`
	}{security.Threats, security.Inbound, security.Outbound, security.Unknown, security.StaticBlocks, security.DynamicBlocks, security.FeedUpdated, age, topSuspicious(security.In), topSuspicious(security.Out), events, allow, security.Status}
	security.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(payload)
}

// System Health: read OpenBSD sysctl sensors on demand, cached for 30 seconds.
// No third-party packages; unavailable sensors are represented as null.
type HealthData struct {
	Suricata            eveHealth `json:"suricata"`
	NativeEventsDropped uint64    `json:"native_events_dropped"`
	CPUC                *float64  `json:"cpu_temp_c"`
	ACPIC               *float64  `json:"acpi_temp_c"`
	MHz                 []float64 `json:"cpu_mhz"`
	Load                string    `json:"load_average"`
	MemoryTotalBytes    uint64    `json:"memory_total_bytes"`
	MemoryUsedBytes     uint64    `json:"memory_used_bytes"`
	MemoryUsedPct       *float64  `json:"memory_used_pct"`
	MemoryRealActive    string    `json:"memory_real_active"`
	MemoryRealTotal     string    `json:"memory_real_total"`
	MemoryCache         string    `json:"memory_cache"`
	Updated             string    `json:"updated"`
	Error               string    `json:"error,omitempty"`
}

var topMemoryRE = regexp.MustCompile(
	`Memory:\s+Real:\s*(\S+)/(\S+)\s+act/tot\s+Free:\s*\S+\s+Cache:\s*(\S+)`,
)

var healthCache struct {
	sync.Mutex
	data HealthData
	at   time.Time
}
var healthNumber = regexp.MustCompile(`[-+]?[0-9]+(?:\.[0-9]+)?`)

func sensorNumber(s string) *float64 {
	v := healthNumber.FindString(s)
	if v == "" {
		return nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return nil
	}
	return &f
}

// OpenBSD UVM reports free pages. Used here means non-free RAM, including
// file cache; this is not process RSS and must be labelled accordingly.
var uvmFreePages = regexp.MustCompile(`(?:^|[\s,=])free\s*[=:]\s*([0-9]+)`)
var uvmPageSize = regexp.MustCompile(`(?:^|[\s,=])pagesize\s*[=:]\s*([0-9]+)`)

func memoryFromUVM(total uint64, output string) (uint64, float64, bool) {
	freeMatch, pageMatch := uvmFreePages.FindStringSubmatch(output), uvmPageSize.FindStringSubmatch(output)
	if total == 0 || len(freeMatch) != 2 || len(pageMatch) != 2 {
		return 0, 0, false
	}
	free, err1 := strconv.ParseUint(freeMatch[1], 10, 64)
	size, err2 := strconv.ParseUint(pageMatch[1], 10, 64)
	if err1 != nil || err2 != nil || size == 0 || free > total/size {
		return 0, 0, false
	}
	used := total - free*size
	return used, 100 * float64(used) / float64(total), true
}

func readHealth() HealthData {
	h := HealthData{MHz: []float64{}, Updated: time.Now().Format(time.RFC3339)}
	out, err := exec.Command("/sbin/sysctl", "hw.sensors").Output()
	if err != nil {
		h.Error = "hw.sensors unavailable"
	} else {
		freqs := map[int]float64{}
		for _, line := range strings.Split(string(out), "\n") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) != 2 {
				continue
			}
			key, val := parts[0], parts[1]
			switch key {
			case "hw.sensors.cpu0.temp0":
				h.CPUC = sensorNumber(val)
			case "hw.sensors.acpitz0.temp0":
				h.ACPIC = sensorNumber(val)
			default:
				var n int
				if _, e := fmt.Sscanf(key, "hw.sensors.cpu%d.frequency0", &n); e == nil && n >= 0 && n < 64 {
					if hz := sensorNumber(val); hz != nil {
						freqs[n] = *hz / 1e6
					}
				}
			}
		}
		for n := 0; n < 64; n++ {
			if v, ok := freqs[n]; ok {
				h.MHz = append(h.MHz, v)
			}
		}
	}
	if out, err := exec.Command("/sbin/sysctl", "-n", "vm.loadavg").Output(); err == nil {
		h.Load = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("/sbin/sysctl", "-n", "hw.physmem").Output(); err == nil {
		h.MemoryTotalBytes, _ = strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	}
	if h.MemoryTotalBytes > 0 {
		if out, err := exec.Command("/sbin/sysctl", "vm.uvmexp").Output(); err == nil {
			if used, pct, ok := memoryFromUVM(h.MemoryTotalBytes, string(out)); ok {
				h.MemoryUsedBytes, h.MemoryUsedPct = used, &pct
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if out, err := exec.CommandContext(ctx, "/usr/bin/top", "-b", "-n", "1").Output(); err == nil {
		if m := topMemoryRE.FindStringSubmatch(string(out)); len(m) == 4 {
			h.MemoryRealActive = m[1]
			h.MemoryRealTotal = m[2]
			h.MemoryCache = m[3]
		}
	}
	return h
}
func healthAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	healthCache.Lock()
	if time.Since(healthCache.at) > 30*time.Second || healthCache.at.IsZero() {
		healthCache.data = readHealth()
		healthCache.at = time.Now()
	}
	h := healthCache.data
	healthCache.Unlock()
	h.Suricata = currentEveHealth()
	h.NativeEventsDropped = nativeEventsDropped.Load()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(h)
}

// PF and network health endpoints: strictly read-only.
func pfAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	read := func(args ...string) string {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		b, e := exec.CommandContext(ctx, "/sbin/pfctl", args...).CombinedOutput()
		if e != nil {
			return fmt.Sprintf("%s\n%v", string(b), e)
		}
		if len(b) > 200000 {
			b = b[:200000]
		}
		return string(b)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": read("-si"), "rules": read("-vvsr"), "tables": read("-s", "Tables"), "states": read("-ss")})
}

type interfaceSample struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	RX    uint64 `json:"rx_errors"`
	TX    uint64 `json:"tx_errors"`
	DRX   uint64 `json:"rx_delta"`
	DTX   uint64 `json:"tx_delta"`
}

var netSamples struct {
	sync.Mutex
	last map[string][2]uint64
}
var netLine = regexp.MustCompile(`^([a-z][a-z0-9]+)\s+`)

func networkHealthAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	raw, e := exec.CommandContext(ctx, "/usr/bin/netstat", "-i", "-n").Output()
	labels := cfg.Interfaces
	samples := []interfaceSample{}
	if e == nil {
		netSamples.Lock()
		if netSamples.last == nil {
			netSamples.last = make(map[string][2]uint64)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) < 8 {
				continue
			}
			name := f[0]
			label, ok := labels[name]
			if !ok {
				continue
			}
			// OpenBSD netstat -i: Name Mtu Network Address Ipkts Ierrs Opkts Oerrs Coll
			// Variable Network/Address fields: numeric counters are the trailing five columns.
			if len(f) < 9 {
				continue
			}
			nums := f[len(f)-5:]
			rx, er := strconv.ParseUint(nums[1], 10, 64)
			tx, et := strconv.ParseUint(nums[3], 10, 64)
			if er != nil || et != nil {
				continue
			}
			old, seen := netSamples.last[name]
			dRX, dTX := uint64(0), uint64(0)
			if seen && rx >= old[0] {
				dRX = rx - old[0]
			}
			if seen && tx >= old[1] {
				dTX = tx - old[1]
			}
			netSamples.last[name] = [2]uint64{rx, tx}
			samples = append(samples, interfaceSample{name, label, rx, tx, dRX, dTX})
		}
		netSamples.Unlock()
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"interfaces": samples, "pf_counters": []interface{}{}, "error": func() string {
		if e != nil {
			return e.Error()
		}
		return ""
	}()})
}
