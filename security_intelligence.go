package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	securityRecordsPerType = 250
	securityGroupLimit     = 100
	securityWindow         = time.Minute
)

type securitySignal struct {
	Source   string  `json:"source"`
	Type     string  `json:"type"`
	Label    string  `json:"label"`
	Count    int     `json:"count"`
	EventID  int64   `json:"event_id"`
	EventIDs []int64 `json:"event_ids"`
}

type securityObservation struct {
	event     Event
	label     string
	signature string
}

type securityGroup struct {
	First       time.Time        `json:"first_seen"`
	Last        time.Time        `json:"last_seen"`
	EndpointA   string           `json:"endpoint_a"`
	EndpointB   string           `json:"endpoint_b"`
	Protocol    string           `json:"protocol"`
	Count       int              `json:"observations"`
	Correlated  bool             `json:"correlated"`
	Signals     []securitySignal `json:"signals"`
	hasAlert    bool
	hasPFBlock  bool
	signalIndex map[string]int
}

func securityIntelligenceAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	view := r.URL.Query().Get("view")
	switch view {
	case "", "all", "alert", "block", "correlated", "telemetry":
	default:
		http.Error(w, "invalid security view", http.StatusBadRequest)
		return
	}
	var queries []string
	for _, kind := range []string{"alert", "block", "dns", "tls", "quic", "flow"} {
		source := "suricata"
		if kind == "block" {
			source = "pf"
		}
		queries = append(queries, fmt.Sprintf("SELECT id,event_json FROM (SELECT id,event_json FROM unified_events WHERE source=%s AND kind=%s ORDER BY id DESC LIMIT %d)",
			sqlString(source), sqlString(kind), securityRecordsPerType))
	}
	var observations []securityObservation
	seen := make(map[[sha256.Size]byte]bool)
	// Keep the most recently ingested ID when equivalent records are collapsed.
	err := walkTextRows(strings.Join(queries, " UNION ALL ")+" ORDER BY id DESC", 2, func(row []string) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		var event Event
		id, err := strconv.ParseInt(row[0], 10, 64)
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(row[1]), &event); err != nil {
			return err
		}
		if event.Source == "suricata" {
			hash := sha256.Sum256([]byte(row[1]))
			if seen[hash] {
				return nil
			}
			seen[hash] = true
		}
		event.ID = id
		observations = append(observations, compactSecurityObservation(event))
		return nil
	})
	if err != nil {
		http.Error(w, "security history unavailable", http.StatusServiceUnavailable)
		return
	}

	groups := groupSecurityObservations(observations)
	filtered := groups[:0]
	for _, group := range groups {
		switch view {
		case "alert":
			if !group.hasAlert {
				continue
			}
		case "block":
			if !group.hasPFBlock {
				continue
			}
		case "correlated":
			if !group.Correlated {
				continue
			}
		case "telemetry":
			if group.hasAlert || group.hasPFBlock {
				continue
			}
		case "":
			if !group.hasAlert && !group.hasPFBlock {
				continue
			}
		}
		filtered = append(filtered, group)
	}
	groups = filtered
	writeJSON(w, struct {
		Groups         []securityGroup `json:"groups"`
		TotalGroups    int             `json:"total_groups"`
		RecordsPerType int             `json:"records_per_type"`
		WindowSeconds  int             `json:"window_seconds"`
	}{groups[:min(len(groups), securityGroupLimit)], len(groups), securityRecordsPerType, int(securityWindow.Seconds())})
}

func compactSecurityObservation(event Event) securityObservation {
	result := securityObservation{event: event}
	result.event.Data = nil
	result.event.Summary = ""
	if len(result.event.Protocol) > 16 {
		result.event.Protocol = ""
	}
	if len(result.event.SrcIP) > 64 || len(result.event.DestIP) > 64 {
		result.event.SrcIP, result.event.DestIP = "", ""
	}
	if len(result.event.FlowID) > 20 {
		result.event.FlowID = ""
	}
	switch event.Type {
	case "alert":
		var alert struct {
			GID       uint64 `json:"gid"`
			SID       uint64 `json:"signature_id"`
			Revision  uint64 `json:"rev"`
			Signature string `json:"signature"`
			Severity  uint8  `json:"severity"`
			Action    string `json:"action"`
		}
		_ = json.Unmarshal(event.Data, &alert)
		result.label = strings.TrimSpace(alert.Signature)
		if alert.Action != "" {
			result.label = strings.TrimSpace(result.label + " [" + alert.Action + "]")
		}
		if alert.Severity != 0 {
			result.label = strings.TrimSpace(fmt.Sprintf("%s · severity %d", result.label, alert.Severity))
		}
		result.signature = fmt.Sprintf("%d:%d:%d:%d:%s", alert.GID, alert.SID, alert.Revision, alert.Severity, alert.Action)
		if alert.SID == 0 {
			result.signature += ":" + result.label
		}
	case "block":
		var data SecurityEvent
		_ = json.Unmarshal(event.Data, &data)
		result.label = strings.TrimSpace("PF block " + data.Direction)
		result.signature = data.Direction
		// Some 0.6 rows stored the ports and protocol only in the log detail.
		if event.Protocol == "" {
			parsed, _ := parsePFEndpoints(data.Detail)
			result.event.SrcPort, result.event.DestPort = parsed.SrcPort, parsed.DestPort
			result.event.Protocol = parsed.Protocol
		}
	}
	if result.label == "" {
		result.label = event.Type
	}
	// The UI links to the original record for full payloads.
	if len(result.label) > 240 {
		result.label = strings.ToValidUTF8(result.label[:240], "")
	}
	if len(result.signature) > 240 {
		result.signature = fmt.Sprintf("%x", sha256.Sum256([]byte(result.signature)))
	}
	return result
}

func groupSecurityObservations(observations []securityObservation) []securityGroup {
	sort.Slice(observations, func(i, j int) bool {
		a, b := observations[i].event, observations[j].event
		if a.Timestamp.Equal(b.Timestamp) {
			return a.ID < b.ID
		}
		return a.Timestamp.Before(b.Timestamp)
	})
	type flowKey struct{ a, b, protocol, fallback string }
	recent := make(map[flowKey]int)
	groups := make([]securityGroup, 0)
	for _, observation := range observations {
		event := observation.event
		source, sourceErr := netip.ParseAddr(event.SrcIP)
		destination, destinationErr := netip.ParseAddr(event.DestIP)
		protocol := strings.ToUpper(event.Protocol)
		key := flowKey{protocol: protocol}
		fullTuple := sourceErr == nil && destinationErr == nil &&
			(protocol == "TCP" || protocol == "UDP" || protocol == "SCTP") &&
			event.SrcPort != 0 && event.DestPort != 0
		if sourceErr == nil && destinationErr == nil {
			key.a = netip.AddrPortFrom(source.Unmap(), event.SrcPort).String()
			key.b = netip.AddrPortFrom(destination.Unmap(), event.DestPort).String()
			if key.a > key.b {
				key.a, key.b = key.b, key.a
			}
		}
		if !fullTuple {
			key.fallback = event.Source + ":" + event.FlowID
			if event.FlowID == "" {
				key.fallback += ":" + strconv.FormatInt(event.ID, 10)
			}
		}
		index, exists := recent[key]
		if !exists || event.Timestamp.Sub(groups[index].First) > securityWindow {
			index = len(groups)
			recent[key] = index
			groups = append(groups, securityGroup{
				First: event.Timestamp, EndpointA: key.a, EndpointB: key.b, Protocol: protocol,
				signalIndex: make(map[string]int),
			})
		}
		group := &groups[index]
		group.Last = event.Timestamp
		group.Count++
		group.hasAlert = group.hasAlert || event.Source == "suricata" && event.Type == "alert"
		group.hasPFBlock = group.hasPFBlock || event.Source == "pf" && event.Type == "block"
		group.Correlated = fullTuple && group.hasAlert && group.hasPFBlock
		signalKey := event.Source + "/" + event.Type + "/" + observation.signature
		signalIndex, exists := group.signalIndex[signalKey]
		if !exists {
			signalIndex = len(group.Signals)
			group.signalIndex[signalKey] = signalIndex
			group.Signals = append(group.Signals, securitySignal{
				Source: event.Source, Type: event.Type, Label: observation.label,
			})
		}
		signal := &group.Signals[signalIndex]
		signal.Count++
		signal.EventID = event.ID
		signal.EventIDs = append(signal.EventIDs, event.ID)
	}
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].Last.After(groups[j].Last) })
	return groups
}
