package webintel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

const (
	SeverityInfo   = "info"
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

const (
	RuleSensitivePath  = "WEB-001"
	RuleSensitiveScan  = "WEB-002"
	RuleConnectAnomaly = "WEB-003"
	RuleUnknownMethod  = "WEB-004"
	RuleNotFoundScan   = "WEB-005"
	RuleAuthFailure    = "WEB-006"
	RuleRepeatedAuth   = "WEB-007"
	RuleBruteForce     = "WEB-008"
	RuleUnexpectedNull = "APP-001"
)

const (
	detectionWindowSeconds = 60
	sensitiveScanThreshold = 5
	notFoundPathThreshold  = 10
	notFoundRatioThreshold = 0.70
	repeatedAuthThreshold  = 5
	bruteForceThreshold    = 10
)

type Detector struct {
	Storage *Storage
}

type DetectionEvent struct {
	ID          int64  `json:"id"`
	Timestamp   int64  `json:"timestamp"`
	Source      string `json:"source"`
	ClientIP    string `json:"client_ip"`
	VHost       string `json:"vhost"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	AuthFailure int    `json:"auth_failure"`
}

type Finding struct {
	RuleID               string   `json:"rule_id"`
	Severity             string   `json:"severity"`
	Category             string   `json:"category"`
	Description          string   `json:"description"`
	ClientIP             string   `json:"client_ip"`
	FirstSeen            int64    `json:"first_seen"`
	LastSeen             int64    `json:"last_seen"`
	Occurrences          int64    `json:"occurrences"`
	Sources              []string `json:"sources"`
	VHosts               []string `json:"vhosts"`
	EventIDs             []int64  `json:"event_ids"`
	Paths                []string `json:"paths"`
	WindowRequests       int      `json:"window_requests,omitempty"`
	WindowUniquePaths    int      `json:"window_unique_paths,omitempty"`
	WindowSensitivePaths int      `json:"window_sensitive_paths,omitempty"`
	WindowNotFound       int      `json:"window_not_found,omitempty"`
	WindowNotFoundRatio  float64  `json:"window_not_found_ratio,omitempty"`
	WindowAuthFailures   int      `json:"window_auth_failures,omitempty"`
	EvidenceTruncated    bool     `json:"evidence_truncated"`
}

type DetectionReport struct {
	Window         AggregationWindow `json:"window"`
	Source         string            `json:"source"`
	EventsAnalyzed int64             `json:"events_analyzed"`
	TotalFindings  int64             `json:"total_findings"`
	Truncated      bool              `json:"truncated"`
	Findings       []Finding         `json:"findings"`
}

func NewDetector(storage *Storage) *Detector {
	return &Detector{
		Storage: storage,
	}
}

func normalizeDetectionPath(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		value = decoded
	}

	return strings.ToLower(value)
}

func isSensitivePath(value string) bool {
	value = normalizeDetectionPath(value)

	for _, segment := range strings.Split(value, "/") {
		switch segment {
		case ".git",
			".svn",
			".hg",
			".env",
			".htpasswd",
			".htaccess",
			".aws",
			".ssh",
			"wp-config.php",
			"phpinfo.php",
			"config.php.bak",
			"web.config",
			"id_rsa",
			"id_ed25519":
			return true
		}

		if strings.HasPrefix(segment, ".env.") {
			return true
		}
	}

	return false
}

func isUnexpectedNullPath(value string) bool {
	value = normalizeDetectionPath(value)
	return strings.HasSuffix(value, "/null")
}

const maxDetectionEvents = 100000

func (d *Detector) loadEvents(
	ctx context.Context,
	window AggregationWindow,
	source string,
) ([]DetectionEvent, error) {

	from := window.From.Unix()
	to := window.To.Unix()

	if from < 0 || from >= to ||
		window.From.Nanosecond() != 0 ||
		window.To.Nanosecond() != 0 {

		return nil, fmt.Errorf(
			"invalid detection window",
		)
	}

	switch source {
	case "all", "access", "netwatch":
	default:
		return nil, fmt.Errorf(
			"invalid detection source: %s",
			source,
		)
	}

	filter := fmt.Sprintf(
		"timestamp >= %d AND timestamp < %d",
		from, to,
	)

	if source != "all" {
		filter += " AND source = " + sqlText(source)
	}

	query := fmt.Sprintf(`
SELECT
    id,
    timestamp,
    source,
    client_ip,
    vhost,
    method,
    path,
    status,
    auth_failure
FROM http_events
WHERE %s
ORDER BY client_ip, timestamp, id
LIMIT %d;
`, filter, maxDetectionEvents+1)

	output, err := d.Storage.queryReadOnly(
		ctx, query,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"load detection events: %w", err,
		)
	}

	events := make([]DetectionEvent, 0)

	if len(bytes.TrimSpace(output)) == 0 {
		return events, nil
	}

	if err := json.Unmarshal(
		output, &events,
	); err != nil {
		return nil, fmt.Errorf(
			"decode detection events: %w", err,
		)
	}

	if len(events) > maxDetectionEvents {
		return nil, fmt.Errorf(
			"detection event limit exceeded (%d): reduce time window",
			maxDetectionEvents,
		)
	}

	if events == nil {
		events = make([]DetectionEvent, 0)
	}

	return events, nil
}
func newEventFinding(
	event DetectionEvent,
	ruleID string,
	severity string,
	category string,
	description string,
) Finding {

	paths := make([]string, 0, 1)

	if event.Path != "" {
		paths = append(paths, event.Path)
	}

	return Finding{
		RuleID:      ruleID,
		Severity:    severity,
		Category:    category,
		Description: description,
		ClientIP:    event.ClientIP,
		FirstSeen:   event.Timestamp,
		LastSeen:    event.Timestamp,
		Occurrences: 1,
		Sources:     []string{event.Source},
		VHosts:      []string{event.VHost},
		EventIDs:    []int64{event.ID},
		Paths:       paths,
	}
}

func detectSingleEvent(event DetectionEvent) []Finding {

	findings := make([]Finding, 0)

	if isSensitivePath(event.Path) {
		findings = append(findings,
			newEventFinding(
				event,
				RuleSensitivePath,
				SeverityMedium,
				"reconnaissance",
				"Request targeting a sensitive path",
			),
		)
	}

	if event.Method == "CONNECT" {
		findings = append(findings,
			newEventFinding(
				event,
				RuleConnectAnomaly,
				SeverityMedium,
				"protocol_anomaly",
				"Unexpected HTTP CONNECT request",
			),
		)
	}

	if event.Method == "UNKNOWN" {
		findings = append(findings,
			newEventFinding(
				event,
				RuleUnknownMethod,
				SeverityLow,
				"protocol_anomaly",
				"Unknown HTTP request method",
			),
		)
	}

	if event.AuthFailure == 1 {
		findings = append(findings,
			newEventFinding(
				event,
				RuleAuthFailure,
				SeverityInfo,
				"authentication",
				"Authentication failure",
			),
		)
	}

	if isUnexpectedNullPath(event.Path) {
		findings = append(findings,
			newEventFinding(
				event,
				RuleUnexpectedNull,
				SeverityInfo,
				"application_anomaly",
				"Unexpected null path suffix",
			),
		)
	}

	return findings
}

type rollingWindow struct {
	events         []DetectionEvent
	left           int
	right          int
	paths          map[string]int
	sensitivePaths map[string]int
	notFound       int
	authFailures   int
}

func newRollingWindow(
	events []DetectionEvent,
) *rollingWindow {

	return &rollingWindow{
		events:         events,
		paths:          make(map[string]int),
		sensitivePaths: make(map[string]int),
	}
}

func incrementPath(
	counter map[string]int,
	path string,
) {
	if path != "" {
		counter[path]++
	}
}

func decrementPath(
	counter map[string]int,
	path string,
) {
	if path == "" {
		return
	}

	if counter[path] <= 1 {
		delete(counter, path)
	} else {
		counter[path]--
	}
}

func (w *rollingWindow) add(
	event DetectionEvent,
) {
	path := normalizeDetectionPath(event.Path)

	incrementPath(w.paths, path)

	if isSensitivePath(event.Path) {
		incrementPath(w.sensitivePaths, path)
	}

	if event.Status == 404 {
		w.notFound++
	}

	if event.AuthFailure == 1 {
		w.authFailures++
	}
}

func (w *rollingWindow) remove(
	event DetectionEvent,
) {
	path := normalizeDetectionPath(event.Path)

	decrementPath(w.paths, path)

	if isSensitivePath(event.Path) {
		decrementPath(w.sensitivePaths, path)
	}

	if event.Status == 404 {
		w.notFound--
	}

	if event.AuthFailure == 1 {
		w.authFailures--
	}
}
func (w *rollingWindow) expire(
	timestamp int64,
) {

	for w.left < w.right &&
		timestamp-w.events[w.left].Timestamp >=
			detectionWindowSeconds {

		w.remove(w.events[w.left])
		w.left++
	}
}

func (w *rollingWindow) appendNext() bool {

	if w.right >= len(w.events) {
		return false
	}

	w.add(w.events[w.right])
	w.right++

	return true
}

func (w *rollingWindow) advance() bool {

	if w.right >= len(w.events) {
		return false
	}

	w.expire(w.events[w.right].Timestamp)

	return w.appendNext()
}

func (w *rollingWindow) requests() int {
	return w.right - w.left
}

func (w *rollingWindow) notFoundRatio() float64 {

	if w.requests() == 0 {
		return 0
	}

	return float64(w.notFound) /
		float64(w.requests())
}

func (w *rollingWindow) activeEvents() []DetectionEvent {
	return w.events[w.left:w.right]
}

type behavioralRule struct {
	ID          string
	Severity    string
	Category    string
	Description string
	Matched     bool
}

func evaluateBehavioralRules(
	w *rollingWindow,
) []behavioralRule {

	return []behavioralRule{
		{
			ID:          RuleSensitiveScan,
			Severity:    SeverityHigh,
			Category:    "reconnaissance",
			Description: "Multiple distinct sensitive paths within 60 seconds",
			Matched: len(w.sensitivePaths) >=
				sensitiveScanThreshold,
		},
		{
			ID:          RuleNotFoundScan,
			Severity:    SeverityMedium,
			Category:    "reconnaissance",
			Description: "High path diversity and HTTP 404 ratio within 60 seconds",
			Matched: len(w.paths) >=
				notFoundPathThreshold &&
				w.notFoundRatio() >=
					notFoundRatioThreshold,
		},
		{
			ID:          RuleRepeatedAuth,
			Severity:    SeverityMedium,
			Category:    "authentication",
			Description: "Repeated authentication failures within 60 seconds",
			Matched: w.authFailures >=
				repeatedAuthThreshold,
		},
		{
			ID:          RuleBruteForce,
			Severity:    SeverityHigh,
			Category:    "authentication",
			Description: "Potential authentication brute force within 60 seconds",
			Matched: w.authFailures >=
				bruteForceThreshold,
		},
	}
}

type behavioralState struct {
	active map[string]bool
}

func newBehavioralState() *behavioralState {
	return &behavioralState{
		active: make(map[string]bool),
	}
}

func (s *behavioralState) evaluate(
	w *rollingWindow,
) []behavioralRule {

	triggered := make([]behavioralRule, 0)

	for _, rule := range evaluateBehavioralRules(w) {

		previous := s.active[rule.ID]

		if rule.Matched && !previous {
			triggered = append(triggered, rule)
		}

		s.active[rule.ID] = rule.Matched
	}

	return triggered
}
func sortedDetectionKeys(
	values map[string]struct{},
) []string {

	result := make([]string, 0, len(values))

	for value := range values {
		result = append(result, value)
	}

	sort.Strings(result)

	return result
}

func behavioralEvidenceMatches(
	ruleID string,
	event DetectionEvent,
) bool {

	switch ruleID {

	case RuleSensitiveScan:
		return isSensitivePath(event.Path)

	case RuleNotFoundScan:
		return true

	case RuleRepeatedAuth, RuleBruteForce:
		return event.AuthFailure == 1

	default:
		return false
	}
}

func newBehavioralFinding(
	rule behavioralRule,
	w *rollingWindow,
) (Finding, error) {

	finding := Finding{
		RuleID:               rule.ID,
		Severity:             rule.Severity,
		Category:             rule.Category,
		Description:          rule.Description,
		WindowRequests:       w.requests(),
		WindowUniquePaths:    len(w.paths),
		WindowSensitivePaths: len(w.sensitivePaths),
		WindowNotFound:       w.notFound,
		WindowNotFoundRatio:  w.notFoundRatio(),
		WindowAuthFailures:   w.authFailures,
		EventIDs:             make([]int64, 0),
	}

	sources := make(map[string]struct{})
	vhosts := make(map[string]struct{})
	paths := make(map[string]struct{})

	if !rule.Matched {
		return Finding{}, fmt.Errorf(
			"behavioral rule not matched: %s",
			rule.ID,
		)
	}

	for _, event := range w.activeEvents() {

		if !behavioralEvidenceMatches(
			rule.ID, event,
		) {
			continue
		}

		if finding.Occurrences == 0 {

			finding.ClientIP = event.ClientIP
			finding.FirstSeen = event.Timestamp

		} else if finding.ClientIP != event.ClientIP {

			return Finding{}, fmt.Errorf(
				"mixed client IPs in behavioral finding",
			)
		}

		finding.LastSeen = event.Timestamp
		finding.Occurrences++
		if len(finding.EventIDs) < maxFindingEventIDs {
			finding.EventIDs = append(
				finding.EventIDs, event.ID,
			)
		} else {
			finding.EvidenceTruncated = true
		}

		sources[event.Source] = struct{}{}

		if _, exists := vhosts[event.VHost]; !exists {
			if len(vhosts) < maxFindingVHosts {
				vhosts[event.VHost] = struct{}{}
			} else {
				finding.EvidenceTruncated = true
			}
		}

		if event.Path != "" {
			if _, exists := paths[event.Path]; !exists {
				if len(paths) < maxFindingPaths {
					paths[event.Path] = struct{}{}
				} else {
					finding.EvidenceTruncated = true
				}
			}
		}
	}
	if finding.Occurrences == 0 {
		return Finding{}, fmt.Errorf(
			"no evidence for behavioral rule: %s",
			rule.ID,
		)
	}

	finding.Sources = sortedDetectionKeys(sources)
	finding.VHosts = sortedDetectionKeys(vhosts)
	finding.Paths = sortedDetectionKeys(paths)

	return finding, nil
}
func (s *behavioralState) resetInactive(
	w *rollingWindow,
) {

	for _, rule := range evaluateBehavioralRules(w) {

		if !rule.Matched {
			s.active[rule.ID] = false
		}
	}
}

func (s *behavioralState) advance(
	w *rollingWindow,
) ([]behavioralRule, bool) {

	if w.right >= len(w.events) {
		return nil, false
	}

	timestamp := w.events[w.right].Timestamp

	w.expire(timestamp)

	s.resetInactive(w)

	w.appendNext()

	return s.evaluate(w), true
}

const (
	maxFindingEventIDs = 100
	maxFindingPaths    = 50
	maxFindingVHosts   = 50
	maxReportFindings  = 1000
)

type findingKey struct {
	ClientIP string
	RuleID   string
}

type findingAccumulator struct {
	findings map[findingKey]*Finding
}

func newFindingAccumulator() *findingAccumulator {
	return &findingAccumulator{
		findings: make(map[findingKey]*Finding),
	}
}

func appendUniqueEvidence(
	values []string,
	value string,
	limit int,
) ([]string, bool) {

	for _, existing := range values {
		if existing == value {
			return values, false
		}
	}

	if len(values) >= limit {
		return values, true
	}

	return append(values, value), false
}

func (a *findingAccumulator) add(
	f Finding,
) {

	key := findingKey{
		ClientIP: f.ClientIP,
		RuleID:   f.RuleID,
	}

	current, exists := a.findings[key]

	if !exists {
		copyFinding := f
		a.findings[key] = &copyFinding
		return
	}

	current.Occurrences += f.Occurrences

	if f.FirstSeen < current.FirstSeen {
		current.FirstSeen = f.FirstSeen
	}

	if f.LastSeen > current.LastSeen {
		current.LastSeen = f.LastSeen
	}

	if f.EvidenceTruncated {
		current.EvidenceTruncated = true
	}

	for _, id := range f.EventIDs {

		if len(current.EventIDs) >= maxFindingEventIDs {
			current.EvidenceTruncated = true
			break
		}

		current.EventIDs = append(
			current.EventIDs, id,
		)
	}

	for _, source := range f.Sources {

		current.Sources, _ = appendUniqueEvidence(
			current.Sources, source, 2,
		)
	}

	for _, vhost := range f.VHosts {

		var truncated bool

		current.VHosts, truncated = appendUniqueEvidence(
			current.VHosts, vhost, maxFindingVHosts,
		)

		if truncated {
			current.EvidenceTruncated = true
		}
	}

	for _, path := range f.Paths {

		var truncated bool

		current.Paths, truncated = appendUniqueEvidence(
			current.Paths, path, maxFindingPaths,
		)

		if truncated {
			current.EvidenceTruncated = true
		}
	}
}

func (a *findingAccumulator) results() []Finding {

	result := make([]Finding, 0, len(a.findings))

	for _, f := range a.findings {

		sort.Strings(f.Sources)
		sort.Strings(f.VHosts)
		sort.Strings(f.Paths)

		result = append(result, *f)
	}

	sort.Slice(result, func(i, j int) bool {

		if result[i].ClientIP != result[j].ClientIP {
			return result[i].ClientIP < result[j].ClientIP
		}

		return result[i].RuleID < result[j].RuleID
	})

	return result
}
func severityRank(severity string) int {

	switch severity {
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

func sortDetectionFindings(findings []Finding) {

	sort.SliceStable(findings, func(i, j int) bool {

		a := findings[i]
		b := findings[j]

		ar := severityRank(a.Severity)
		br := severityRank(b.Severity)

		if ar != br {
			return ar > br
		}

		if a.LastSeen != b.LastSeen {
			return a.LastSeen > b.LastSeen
		}

		if a.ClientIP != b.ClientIP {
			return a.ClientIP < b.ClientIP
		}

		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}

		return a.FirstSeen < b.FirstSeen
	})
}
func (d *Detector) Detect(
	ctx context.Context,
	window AggregationWindow,
	source string,
	limit int,
) (DetectionReport, error) {

	report := DetectionReport{
		Window:   window,
		Source:   source,
		Findings: make([]Finding, 0),
	}

	if limit < 1 || limit > maxReportFindings {
		return report, fmt.Errorf(
			"invalid detection limit: expected 1-%d",
			maxReportFindings,
		)
	}

	events, err := d.loadEvents(
		ctx, window, source,
	)

	if err != nil {
		return report, err
	}

	report.EventsAnalyzed = int64(len(events))

	accumulator := newFindingAccumulator()
	behavioral := make([]Finding, 0)
	var evidenceWork int64

	for start := 0; start < len(events); {

		if err := ctx.Err(); err != nil {
			return report, err
		}

		end := start + 1

		for end < len(events) &&
			events[end].ClientIP == events[start].ClientIP {

			end++
		}

		clientEvents := events[start:end]

		w := newRollingWindow(clientEvents)
		state := newBehavioralState()

		for _, event := range clientEvents {

			if err := ctx.Err(); err != nil {
				return report, err
			}

			for _, finding := range detectSingleEvent(event) {
				accumulator.add(finding)
			}

			rules, ok := state.advance(w)

			if !ok {
				return report, fmt.Errorf(
					"unexpected rolling window exhaustion",
				)
			}

			for _, rule := range rules {
				evidenceWork += int64(w.requests())
				if evidenceWork > 2000000 {
					return report, fmt.Errorf("detection work limit exceeded: reduce time window")
				}
				finding, err := newBehavioralFinding(
					rule, w,
				)

				if err != nil {
					return report, err
				}

				behavioral = append(
					behavioral, finding,
				)
			}
		}

		start = end
	}

	findings := accumulator.results()

	findings = append(findings, behavioral...)

	sortDetectionFindings(findings)

	report.TotalFindings = int64(len(findings))

	if len(findings) > limit {

		report.Truncated = true
		findings = findings[:limit]
	}

	report.Findings = findings

	return report, nil
}
