package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
        "os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type finding struct {
	ID        int64     `json:"id"`
	Signature uint64    `json:"signature_id,omitempty"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Category  string    `json:"category"`
	View      string    `json:"view"`
	Domain    string    `json:"domain,omitempty"`
	FlowID    string    `json:"flow_id,omitempty"`
	Source    string    `json:"source"`
	Target    string    `json:"target"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	RawCount  int       `json:"raw_count"`
	PFCount   int       `json:"pf_count"`
	Recommend string    `json:"recommend,omitempty"`
	ids       []int64
	tuple     string
}

type dashboardBucket struct {
	Start    time.Time `json:"start"`
	Raw      int       `json:"raw"`
	Findings int       `json:"findings"`
	Blocks   int       `json:"blocks"`
}

type dashboardWindow struct {
	start, end time.Time
	step       time.Duration
}

func readDashboardWindow(r *http.Request) (dashboardWindow, bool) {
	var span, step time.Duration
	switch r.URL.Query().Get("range") {
	case "1h":
		span, step = time.Hour, 5*time.Minute
	case "", "24h":
		span, step = 24*time.Hour, time.Hour
	case "7d":
		span, step = 7*24*time.Hour, 6*time.Hour
	default:
		return dashboardWindow{}, false
	}
	now := time.Now().UTC()
	return dashboardWindow{now.Add(-span), now, step}, true
}

func dashboardEvents(ctx context.Context, window dashboardWindow, types string) ([]Event, error) {
	table := "unified_events"
	if types == "("+findingTypes+")" {
		table += " INDEXED BY unified_events_soc_time"
	}
	query := fmt.Sprintf(`SELECT id,json_remove(event_json,'$.eve') FROM %s WHERE %s
		AND julianday(json_extract(event_json,'$.timestamp')) BETWEEN julianday(%s) AND julianday(%s)`,
		table, types, sqlString(window.start.Format(time.RFC3339Nano)), sqlString(window.end.Format(time.RFC3339Nano)))
	var events []Event
	err := walkTextRows(query, 2, func(row []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var event Event
		var err error
		if event.ID, err = strconv.ParseInt(row[0], 10, 64); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(row[1]), &event); err != nil {
			return err
		}
		if !event.Timestamp.Before(window.start) && !event.Timestamp.After(window.end) {
			events = append(events, event)
		}
		return nil
	})
	sort.Slice(events, func(i, j int) bool {
		if events[i].Timestamp.Equal(events[j].Timestamp) {
			return events[i].ID < events[j].ID
		}
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
	return events, err
}

// PF has no Suricata flow ID. Match only a complete bidirectional tuple.
func eventTuple(event Event) string {
	if event.Source == "pf" && event.Protocol == "" {
		event = compactSecurityObservation(event).event
	}
	a, errA := netip.ParseAddr(event.SrcIP)
	b, errB := netip.ParseAddr(event.DestIP)
	proto := strings.ToUpper(event.Protocol)
	if errA != nil || errB != nil || event.SrcPort == 0 || event.DestPort == 0 ||
		(proto != "TCP" && proto != "UDP" && proto != "SCTP") {
		return ""
	}
	left := netip.AddrPortFrom(a.Unmap(), event.SrcPort).String()
	right := netip.AddrPortFrom(b.Unmap(), event.DestPort).String()
	if left > right {
		left, right = right, left
	}
	return left + "/" + right + "/" + proto
}

func domainName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func eveDomains(event Event) []string {
	var data struct {
		Name    string `json:"rrname"`
		SNI     string `json:"sni"`
		Queries []struct {
			Name string `json:"rrname"`
		} `json:"queries"`
	}
	if json.Unmarshal(event.Data, &data) != nil {
		return nil
	}
	if event.Type == "tls" {
		return []string{domainName(data.SNI)}
	}
	domains := make([]string, 0, len(data.Queries)+1)
	if data.Name != "" {
		domains = append(domains, domainName(data.Name))
	}
	for _, q := range data.Queries {
		name := domainName(q.Name)
		if name != "" && !containsString(domains, name) {
			domains = append(domains, name)
		}
	}
	return domains
}

func containsString(values []string, key string) bool {
	for _, value := range values {
		if value == key {
			return true
		}
	}
	return false
}

func buildFindings(events []Event) ([]finding, map[string][]Event) {
	type dnsKey struct{ client, domain string }
	type findingKey struct{ signature, flow string }
	dns := make(map[dnsKey]Event)
	latest := make(map[findingKey]int)
	blocks := make(map[string][]Event)
	results := make([]finding, 0)
	add := func(event Event, key string, item finding, evidence ...int64) {
		tuple := eventTuple(event)
		flow := event.FlowID
		if flow == "" {
			flow = tuple
		}
		if flow == "" {
			flow = fmt.Sprintf("record:%d", event.ID)
		}
		group := findingKey{key, flow}
		index, exists := latest[group]
		if !exists || event.Timestamp.Sub(results[index].First) >= securityWindow {
			item.ID, item.FlowID = event.ID, event.FlowID
			item.Source = endpointLabel(event.SrcIP, event.SrcPort)
			item.Target = endpointLabel(event.DestIP, event.DestPort)
			item.First, item.tuple = event.Timestamp, tuple
			index = len(results)
			latest[group] = index
			results = append(results, item)
		}
		match := &results[index]
		match.Last = event.Timestamp

		match.ids = append(match.ids, event.ID)
		match.ids = append(match.ids, evidence...)
	}
	for _, event := range events {
		if event.Source == "pf" && event.Type == "block" {
			if tuple := eventTuple(event); tuple != "" {
				blocks[tuple] = append(blocks[tuple], event)
			}
			continue
		}
		if event.Source != "suricata" {
			continue
		}
		switch event.Type {
		case "alert":
			var alert struct {
				GID      uint64 `json:"gid"`
				SID      uint64 `json:"signature_id"`
				Name     string `json:"signature"`
				Category string `json:"category"`
				Severity int    `json:"severity"`
			}
			_ = json.Unmarshal(event.Data, &alert)
			item := finding{Signature: alert.SID, Title: alert.Name, Category: alert.Category, View: "Review", Severity: "Unknown"}
			if item.Title == "" {
				item.Title = "Suricata alert"
			}
			if item.Category == "" {
				item.Category = "Uncategorized"
			}
			switch alert.Severity {
			case 1:
				item.Severity = "High"
			case 2:
				item.Severity = "Medium"
			case 3:
				item.Severity = "Low"
			}
			if alert.SID == 2231000 {
				item.Title, item.View, item.Severity = "QUIC failed decrypt", "Diagnostics", "Diagnostic"
			}
			key := fmt.Sprintf("%d:%d", alert.GID, alert.SID)
			if alert.SID == 0 {
				key += ":" + item.Title
			}
			add(event, key, item)
		case "dns", "tls":
			for _, domain := range eveDomains(event) {
				if domain == "" {
					continue
				}
				key := dnsKey{event.SrcIP, domain}
				if event.Type == "dns" {
					// DNS answers originate from the resolver, not the requesting client.
					var header struct {
						Type string `json:"type"`
					}
					_ = json.Unmarshal(event.Data, &header)
					if header.Type != "answer" && header.Type != "response" && event.SrcIP != "" {
						dns[key] = event
					}
				}
				if domain == "api.telegram.org" && (event.Type == "tls" || dns[key].ID == event.ID) {
					add(event, "telegram:"+domain, finding{Title: "Telegram API observed", Domain: domain, Category: "Domain observation", View: "All", Severity: "Informational"})
				}
				if event.Type == "tls" && azureHosting(domain) {
					if prior, ok := dns[key]; ok && event.Timestamp.Sub(prior.Timestamp) <= securityWindow {
						add(event, "azure:"+domain, finding{Title: "Azure hosting domain (DNS + TLS)", Domain: domain, Category: "Domain correlation", View: "Review", Severity: "Informational"}, prior.ID)
					}
				}
			}
		}
	}
	for i := range results {
		item := &results[i]
		sort.Slice(item.ids, func(i, j int) bool { return item.ids[i] < item.ids[j] })
		item.ids = slices.Compact(item.ids)
		item.RawCount = len(item.ids)
		item.PFCount = len(matchingPF(*item, blocks))
		if cfg.Prevention == "recommend" && item.Severity == "High" && item.PFCount == 0 {
			item.Recommend = recommendedAddress(*item)
		}
	}
	return results, blocks
}

func endpointLabel(ip string, port uint16) string {
	if port == 0 || ip == "" {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

func azureHosting(domain string) bool {
	for _, suffix := range []string{".azurewebsites.net", ".cloudapp.azure.com", ".blob.core.windows.net", ".azureedge.net"} {
		if strings.HasSuffix(domain, suffix) {
			return true
		}
	}
	return false
}

func matchingPF(item finding, blocks map[string][]Event) []Event {
	events := blocks[item.tuple]
	start, end := item.First.Add(-securityWindow), item.Last.Add(securityWindow)
	lo := sort.Search(len(events), func(i int) bool { return !events[i].Timestamp.Before(start) })
	hi := sort.Search(len(events), func(i int) bool { return events[i].Timestamp.After(end) })
	return events[lo:hi]
}

func recommendedAddress(item finding) string {
	var candidate string
	for _, endpoint := range []string{item.Source, item.Target} {
		if host, _, err := net.SplitHostPort(endpoint); err == nil {
			endpoint = host
		}
		ip := net.ParseIP(endpoint)
		if ip == nil || !isPublicIPv4(ip) || isLocalNetwork(ip) {
			continue
		}
		if candidate != "" {
			return "" // Ambiguous direction.
		}
		candidate = ip.String()
	}
	return candidate
}

const findingTypes = "(source='suricata' AND kind IN ('alert','dns','tls')) OR (source='pf' AND kind='block')"

func findingsAPIUncached(w http.ResponseWriter, r *http.Request) {
	window, ok := dashboardRequest(w, r)
	if !ok {
		return
	}
	events, err := dashboardEvents(r.Context(), window, "("+findingTypes+")")
	if err != nil {
		http.Error(w, "SQLite event history unavailable", http.StatusServiceUnavailable)
		return
	}
	findings, _ := buildFindings(events)
	buckets := make([]dashboardBucket, int(window.end.Sub(window.start)/window.step))
	for i := range buckets {
		buckets[i].Start = window.start.Add(time.Duration(i) * window.step)
	}
	bucket := func(t time.Time) *dashboardBucket {
		return &buckets[min(len(buckets)-1, int(t.Sub(window.start)/window.step))]
	}
	blocked := make(map[string]bool)
	for _, event := range events {
		switch event.Type {
		case "alert":
			bucket(event.Timestamp).Raw++
		case "block":
			bucket(event.Timestamp).Blocks++
			var detail SecurityEvent
			_ = json.Unmarshal(event.Data, &detail)
                       if ip, err := netip.ParseAddr(detail.Remote); err == nil {
    ip = ip.Unmap()

    if ip.Is4() && !ip.IsUnspecified() {
        blocked[ip.String()] = true
    }
}
		}
	}
	severity, category, signatures := map[string]int{}, map[string]int{}, map[string]int{}
	correlated := make(map[int64]bool)
	review := 0
	for _, item := range findings {
		if item.View == "Review" {
			review++
		}
		bucket(item.First).Findings++
		for _, id := range item.ids {
			correlated[id] = true
		}
	}
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Last.After(findings[j].Last) })
	view := r.URL.Query().Get("view")
	if view != "" && view != "All" && view != "Review" && view != "Diagnostics" {
		http.Error(w, "invalid view", http.StatusBadRequest)
		return
	}
	priority := append([]finding(nil), findings...)
	rank := map[string]int{"High": 0, "Medium": 1, "Low": 2, "Unknown": 3, "Informational": 4, "Diagnostic": 5}
	sort.SliceStable(priority, func(i, j int) bool { return rank[priority[i].Severity] < rank[priority[j].Severity] })
	filtered := findings[:0]
	for _, item := range findings {
		if view == "" || view == "All" || item.View == view {
			filtered = append(filtered, item)
			severity[item.Severity]++
			category[item.Category]++
			if item.Signature != 0 {
				signatures[strconv.FormatUint(item.Signature, 10)]++
			}
		}
	}

       // Include active Reputation Guard PF bans.
cmd := exec.Command("/sbin/pfctl", "-t", reputationPFTable, "-T", "show")
if output, err := cmd.Output(); err == nil {
    for _, line := range strings.Split(string(output), "\n") {
        if ip, err := netip.ParseAddr(strings.TrimSpace(line)); err == nil {
            ip = ip.Unmap()
            if ip.Is4() && !ip.IsUnspecified() {
                blocked[ip.String()] = true
            }
        }
    }
} 


        blockedIPs := make([]string, 0, len(blocked))
for ip := range blocked {
    blockedIPs = append(blockedIPs, ip)
}
sort.Slice(blockedIPs, func(i, j int) bool {
    a, _ := netip.ParseAddr(blockedIPs[i])
    b, _ := netip.ParseAddr(blockedIPs[j])
    return a.Less(b)
})
	writeJSON(w, map[string]interface{}{
		"buckets": buckets, "findings": filtered[:min(len(filtered), 200)], "total": len(filtered),
		"active": len(findings), "review": review, "correlated": len(correlated), "priority": priority[:min(4, len(priority))], "blocked_ips": len(blocked),"blocked_ip_list": blockedIPs,
		"severity": severity, "category": category, "signature": signatures,
	})
}

func dashboardRequest(w http.ResponseWriter, r *http.Request) (dashboardWindow, bool) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return dashboardWindow{}, false
	}
	window, ok := readDashboardWindow(r)
	if !ok {
		http.Error(w, "invalid time range", http.StatusBadRequest)
	}
	return window, ok
}

type eveEvidence struct {
	Event
	Raw string `json:"raw_eve,omitempty"`
}

func investigationsAPI(w http.ResponseWriter, r *http.Request) {
	window, ok := dashboardRequest(w, r)
	if !ok {
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	id, _ := strconv.ParseInt(r.URL.Query().Get("finding"), 10, 64)
	if (q == "" && id <= 0) || len(q) > 256 {
		http.Error(w, "enter an IP, signature, domain or flow ID", http.StatusBadRequest)
		return
	}
	events, err := dashboardEvents(r.Context(), window, "source IN ('suricata','pf')")
	if err != nil {
		http.Error(w, "SQLite event history unavailable", http.StatusServiceUnavailable)
		return
	}
	findings, blocks := buildFindings(events)
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Last.After(findings[j].Last) })
	selected := make([]finding, 0)
	evidence, pf := make([]Event, 0), make([]Event, 0)
	evidenceIDs := make(map[int64]bool)
	flowIDs := make(map[string]bool)
	for _, item := range findings {
		searchable := strings.ToLower(fmt.Sprintf("%s %s %d %s %s %s", item.Title, item.Domain, item.Signature, item.FlowID, item.Source, item.Target))
		if (id > 0 && item.ID != id) || (id <= 0 && !strings.Contains(searchable, q)) {
			continue
		}
		selected = append(selected, item)
		for _, rawID := range item.ids {
			evidenceIDs[rawID] = true
		}
		for _, block := range matchingPF(item, blocks) {
			evidenceIDs[block.ID] = true
		}
		if item.FlowID != "" {
			flowIDs[item.FlowID] = true
		}
	}
	for _, event := range events {
		if id > 0 || event.Source != "suricata" || !matchesEvidence(event, q) {
			continue
		}
		if event.FlowID != "" {
			flowIDs[event.FlowID] = true
		}
		for _, block := range matchingPF(finding{First: event.Timestamp, Last: event.Timestamp, tuple: eventTuple(event)}, blocks) {
			evidenceIDs[block.ID] = true
		}
	}
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		if !evidenceIDs[event.ID] && !(event.Source == "suricata" && flowIDs[event.FlowID]) &&
			!(id <= 0 && matchesEvidence(event, q)) {
			continue
		}
		if event.Source == "pf" && len(pf) < 200 {
			pf = append(pf, event)
		}
		if event.Source == "suricata" && len(evidence) < 200 {
			evidence = append(evidence, event)
		}
	}
	if err := hydrateEve(r.Context(), evidence); err != nil {
		http.Error(w, "SQLite evidence unavailable", http.StatusServiceUnavailable)
		return
	}
	related := make([]SpikeEvent, 0)
	// A matching time interval identifies candidate PCAPs. The operator can
	// open the archive query with an endpoint filter to examine packet evidence.
	type interval struct{ start, end time.Time }
	var intervals []interval
	for _, event := range evidence {
		span := interval{event.Timestamp, event.Timestamp}
		if event.Type == "flow" {
			var data struct {
				Start string `json:"start"`
				End   string `json:"end"`
			}
			_ = json.Unmarshal(event.Data, &data)
			start, errStart := parseEveTime(data.Start)
			end, errEnd := parseEveTime(data.End)
			if errStart == nil && errEnd == nil && !end.Before(start) {
				span = interval{start, end}
			}
		}
		intervals = append(intervals, span)
	}
	for _, event := range pf {
		intervals = append(intervals, interval{event.Timestamp, event.Timestamp})
	}
	for _, capture := range captureArchive(window) {
		for _, span := range intervals {
			if !span.end.Before(capture.Start) && !span.start.After(captureEnd(capture)) {
				related = append(related, capture)
				break
			}
		}
	}
	rawEvents := make([]eveEvidence, 0, len(evidence))
	for _, event := range evidence {
		raw := string(event.EVE)
		event.EVE = nil
		rawEvents = append(rawEvents, eveEvidence{Event: event, Raw: raw})
	}
	writeJSON(w, map[string]interface{}{
		"findings": selected[:min(200, len(selected))], "eve": rawEvents, "pf": pf, "pcap": related,
	})
}

// Fetch original EVE only for the response page. Keep the in-memory range
// scan independent of the size of original records and stats payloads.
func hydrateEve(ctx context.Context, events []Event) error {
	if len(events) == 0 {
		return nil
	}
	byID := make(map[string]*Event, len(events))
	ids := make([]string, 0, len(events))
	for i := range events {
		id := strconv.FormatInt(events[i].ID, 10)
		byID[id] = &events[i]
		ids = append(ids, id)
	}
	return walkTextRows("SELECT id,json_extract(event_json,'$.eve') FROM unified_events WHERE id IN ("+strings.Join(ids, ",")+")", 2, func(row []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		byID[row[0]].EVE = json.RawMessage(row[1])
		return nil
	})
}

func matchesEvidence(event Event, q string) bool {
	if addr, err := netip.ParseAddr(q); err == nil {
		return addr.String() == event.SrcIP || addr.String() == event.DestIP
	}
	if _, err := strconv.ParseUint(q, 10, 64); err == nil {
		if q == event.FlowID {
			return true
		}
		if event.Type == "alert" {
			var alert struct {
				SID uint64 `json:"signature_id"`
			}
			_ = json.Unmarshal(event.Data, &alert)
			return strconv.FormatUint(alert.SID, 10) == q
		}
		return false
	}
	return strings.Contains(strings.ToLower(event.Type+" "+event.FlowID+" "+event.Summary+" "+string(event.Data)), q)
}

func captureEnd(capture SpikeEvent) time.Time {
	if capture.End.IsZero() {
		return capture.Start.Add(time.Duration(capture.DurationSeconds * float64(time.Second)))
	}
	return capture.End
}

// FRITZ availability is independent of whether a PCAP was ever captured.
// A bounded unauthenticated GET validates the FRITZ login endpoint and XML.
// Cache the result to avoid polling the router on every dashboard refresh.
var fritzProbeCache struct {
	sync.Mutex
	url    string
	at     time.Time
	ok     bool
	detail string
}

func probeFritzHTTP(ctx context.Context, baseURL string) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/login_sid.lua", nil)
	if err != nil {
		return false, "Invalid FRITZ URL"
	}
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false, "FRITZ HTTP probe failed: " + err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("FRITZ HTTP status %d", resp.StatusCode)
	}
	var session fritzSession
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&session); err != nil || session.Challenge == "" {
		return false, "FRITZ login endpoint returned invalid XML/challenge"
	}
	return true, "FRITZ HTTP login endpoint reachable (capture not tested)"
}

func fritzReachable(ctx context.Context, baseURL string) (bool, string) {
	fritzProbeCache.Lock()
	defer fritzProbeCache.Unlock()
	if fritzProbeCache.url == baseURL && time.Since(fritzProbeCache.at) < 30*time.Second {
		return fritzProbeCache.ok, fritzProbeCache.detail
	}
	ok, detail := probeFritzHTTP(ctx, baseURL)
	fritzProbeCache.url, fritzProbeCache.at = baseURL, time.Now()
	fritzProbeCache.ok, fritzProbeCache.detail = ok, detail
	return ok, detail
}

func sensorStatus() map[string]interface{} {
	suricata := currentEveHealth()
	security.RLock()
	pfDetail := security.Status
	security.RUnlock()
	pf := "degraded"
	if pfDetail == "pflog0 monitoring active" {
		pf = "online"
	}
	sqlite := "online"
	if _, err := readTextRows("SELECT id FROM unified_events LIMIT 1", 1); err != nil {
		sqlite = "offline"
	}
	fritzState.Lock()
	fritz := "disabled"
	fritzDetail := fritzState.configError
	fritzCfg := fritzState.cfg
	running := fritzState.running
	fritzState.Unlock()
	switch {
	case fritzDetail != "":
		fritz = "degraded"
	case !fritzCfg.Enabled:
		fritzDetail = "FRITZ capture disabled in configuration"
	default:
		reachable, detail := fritzReachable(context.Background(), fritzCfg.URL)
		fritzDetail = detail
		if !reachable {
			fritz = "offline"
		} else if running {
			fritz = "capturing"
		} else {
			fritz = "online"
		}
	}
	prevention := "Observe only"
	if cfg.Prevention == "recommend" {
		prevention = "Recommend PF blocks for approval"
	}
	automatic := "Locked · requires explicit authorization"
	if repGuard != nil && repGuard.enforce {
		automatic = "Reputation PF enforcement enabled"
	}
	return map[string]interface{}{
		"webintel": currentDev5Health(), "suricata": suricata, "pf": pf, "pf_detail": pfDetail, "sqlite": sqlite, "fritz": fritz, "fritz_detail": fritzDetail,
		"ok":     suricata.Status == "online" && pf == "online" && sqlite == "online" && (fritz == "online" || fritz == "capturing" || fritz == "disabled"),
		"policy": prevention, "automatic": automatic,
		"dropped": nativeEventsDropped.Load(),
	}
}

func sensorsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := dashboardRequest(w, r); ok {
		writeJSON(w, sensorStatus())
	}
}

func captureArchiveAPI(w http.ResponseWriter, r *http.Request) {
	window, ok := dashboardRequest(w, r)
	if !ok {
		return
	}
	writeJSON(w, captureArchive(window))
}

func captureArchive(window dashboardWindow) []SpikeEvent {
	entries := make([]SpikeEvent, 0)
	for _, entry := range fritzCaptureCatalog(spikeEventsWithCaptures(nil)) {
		if entry.Start.After(window.end) || captureEnd(entry).Before(window.start) {
			continue
		}
		for i, capture := range entry.FritzCaptures {
			if capture.PCAP != "" {
				if info, err := os.Stat(capture.PCAP); err == nil {
					entry.FritzCaptures[i].Bytes = info.Size()
				} else {
					entry.FritzCaptures[i].Error = "PCAP expired or unavailable"
					entry.FritzCaptures[i].PCAP = ""
				}
			}
		}
		entries = append(entries, entry)
	}
	return entries
}
