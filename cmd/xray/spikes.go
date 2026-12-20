package main

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

// All packet observations originate from the configured physical interface, not the bridge.
// The WAN collector supplies byte counts. Diagnostic PCAPs come from FRITZ.
type SpikeConfig struct {
	DownloadMbps    float64 `json:"download_mbps"`
	UploadMbps      float64 `json:"upload_mbps"`
	DurationSeconds int     `json:"duration_seconds"`
	PreSeconds      int     `json:"pre_seconds"`
	PostSeconds     int     `json:"post_seconds"`
	Directory       string  `json:"directory"`
}

type SpikeFlow struct {
	Source          string  `json:"source"`
	Destination     string  `json:"destination"`
	SourcePort      uint16  `json:"source_port"`
	DestinationPort uint16  `json:"destination_port"`
	Protocol        string  `json:"protocol"`
	Direction       string  `json:"direction"`
	Bytes           uint64  `json:"bytes"`
	Packets         uint64  `json:"packets"`
	Mbps            float64 `json:"mbps"`
}

type SpikeEvent struct {
	Target           string               `json:"target,omitempty"`
	Trigger          string               `json:"trigger,omitempty"`
	ID               string               `json:"id"`
	Start            time.Time            `json:"start"`
	End              time.Time            `json:"end"`
	Direction        string               `json:"direction"`
	PeakMbps         float64              `json:"peak_mbps"`
	DurationSeconds  float64              `json:"duration_seconds"`
	Flows            []SpikeFlow          `json:"flows"`
	PCAP             string               `json:"pcap,omitempty"`
	Error            string               `json:"error,omitempty"`
	Status           string               `json:"status"`
	TransferredBytes uint64               `json:"transferred_bytes"`
	RemoteIP         string               `json:"remote_ip,omitempty"`
	FritzCaptures    []FritzCaptureResult `json:"fritz_captures,omitempty"`
	CaptureLimitHit  bool                 `json:"capture_limit_hit,omitempty"`
}

const spikeProgressLimit = 3

type spikeCapture struct {
	event            SpikeEvent
	remoteBytes      map[string]uint64
	lastAbove        time.Time
	progressEvery    time.Duration
	nextProgress     time.Time
	progressCount    int
	captureStarted   bool
}

type spikeMonitor struct {
	sync.Mutex
	config          SpikeConfig
	second          time.Time
	rx, tx          uint64
	rxRun, txRun    int
	lastRX, lastTX  float64
	active          *spikeCapture
	events          []SpikeEvent
	lastEventRemote string
	lastEventEnd    time.Time
}

var spikes = spikeMonitor{
	config: SpikeConfig{
		DownloadMbps:    180,
		UploadMbps:      180,
		DurationSeconds: 5,
		PreSeconds:      10,
		PostSeconds:     30,
		Directory:       "/var/db/xray/spikes",
	},
}

// Finish the spike lifecycle.
// No NetWatch notification is sent here.
func (m *spikeMonitor) finish(now time.Time) {
	c := m.active
	if c == nil {
		return
	}

	c.event.Status = "COMPLETED"
	c.event.End = now
	c.event.DurationSeconds = now.Sub(c.event.Start).Seconds()

	m.events = append([]SpikeEvent{c.event}, m.events...)
	if len(m.events) > 100 {
		m.events = m.events[:100]
	}

	if err := persistSpikeEvent(c.event); err != nil {
		fmt.Printf("X-RAY: persist spike: %v\n", err)
	}

	queueXrayEvent("spike", now, c.event.RemoteIP, c.event)

	m.lastEventRemote = c.event.RemoteIP
	m.lastEventEnd = now
	m.active = nil
}

// Start a new spike and immediately queue its notification.
// FRITZ capture is independent of NetWatch delivery.
func (m *spikeMonitor) start(now time.Time, direction string, peak float64) {
	id := now.UTC().Format("20060102T150405.000000000Z")

	m.active = &spikeCapture{
		event: SpikeEvent{
			ID:        id,
			Start:     now,
			Direction: direction,
			PeakMbps:  peak,
			Status:    "IN PROGRESS",
		},
		remoteBytes: make(map[string]uint64),
		lastAbove: now,
	}

	// Send the initial notification immediately.
	// Do not wait for FRITZ capture or spike completion.
	queueNetWatch(netwatchEvent{
		ID:       "spike-" + id,
		Source:   "xray",
		Type:     "traffic_spike",
		Severity: "warning",
		Status:   "start",
		Target:   direction,
		Observed: peak,
	})

	switch startFritz(id, now, false) {
	case http.StatusAccepted:
		// Divide the existing post-trigger budget over three notices, without
		// extending the recorder's independent duration or size limits.
		post := time.Duration(m.config.PostSeconds) * time.Second
		m.active.progressEvery = max(time.Second, post/spikeProgressLimit)
		m.active.nextProgress = now.Add(m.active.progressEvery)
		m.active.captureStarted = true

	case http.StatusConflict:
		m.active.event.Error = "FRITZ capture already running or in cooldown"

	case http.StatusServiceUnavailable:
		m.active.event.Error = "FRITZ capture unavailable"
	}
}

// Spike detection consumes the same header-only byte accounting as Overview.
func observeSpike(remote string, size uint64, inbound bool) {
	now := time.Now()

	spikes.Lock()
	defer spikes.Unlock()

	m := &spikes
	sec := now.Truncate(time.Second)

	if m.second.IsZero() {
		m.second = sec
	}

	if sec.After(m.second) {
		elapsed := int(sec.Sub(m.second) / time.Second)

		if elapsed > 1 {
			m.rxRun = 0
			m.txRun = 0
		}

		m.lastRX = float64(m.rx) * 8 / 1e6 / float64(elapsed)
		m.lastTX = float64(m.tx) * 8 / 1e6 / float64(elapsed)

		if m.lastRX >= m.config.DownloadMbps {
			m.rxRun++
		} else {
			m.rxRun = 0
		}

		if m.lastTX >= m.config.UploadMbps {
			m.txRun++
		} else {
			m.txRun = 0
		}

		m.rx = 0
		m.tx = 0
		m.second = sec

		if c := m.active; c != nil {
			speed, threshold := m.lastRX, m.config.DownloadMbps
			if c.event.Direction == "upload" {
				speed, threshold = m.lastTX, m.config.UploadMbps
			}
			if speed >= threshold {
				c.lastAbove = now
				c.event.PeakMbps = max(c.event.PeakMbps, speed)
			}
		}

		if m.active == nil &&
			(m.rxRun >= m.config.DurationSeconds ||
				m.txRun >= m.config.DurationSeconds) {

			direction := "download"
			peak := m.lastRX

			if m.txRun >= m.config.DurationSeconds &&
				(m.rxRun < m.config.DurationSeconds || m.lastTX > peak) {
				direction = "upload"
				peak = m.lastTX
			}

			if remote != m.lastEventRemote ||
				now.Sub(m.lastEventEnd) > 30*time.Second {
				m.start(now, direction, peak)
			}
		}
	}

	if inbound {
		m.rx += size
	} else {
		m.tx += size
	}

	if c := m.active; c != nil {
		if _, tracked := c.remoteBytes[remote]; tracked ||
			len(c.remoteBytes) < 1024 {
			c.remoteBytes[remote] += size
		}

		c.event.TransferredBytes += size

		if c.event.RemoteIP == "" ||
			c.remoteBytes[remote] > c.remoteBytes[c.event.RemoteIP] {
			c.event.RemoteIP = remote
		}
	}
}

// Keep the traffic episode alive after the PCAP budget expires. Otherwise
// continuous high throughput would create another START and another capture.
func (m *spikeMonitor) advance(now time.Time, notify func(netwatchEvent) bool, stop func(string) bool) {
	c := m.active
	if c == nil {
		return
	}
	quiet := time.Duration(max(5, m.config.DurationSeconds)) * time.Second
	if now.Sub(c.lastAbove) >= quiet {
		m.finish(now)
		// Require fresh above-threshold samples for the next episode.
		m.rxRun, m.txRun = 0, 0
		return
	}
	if !c.captureStarted || c.progressCount >= spikeProgressLimit ||
		now.Before(c.nextProgress) || now.Sub(c.lastAbove) > 2*time.Second {
		return
	}

	c.progressCount++
	c.nextProgress = now.Add(c.progressEvery)
	status := fmt.Sprintf("ancora in progress (%d/%d)", c.progressCount, spikeProgressLimit)
	if c.progressCount == spikeProgressLimit {
		c.event.CaptureLimitHit = true
		stop(c.event.ID)
		status += "; limite cattura PCAP raggiunto"
	}
	// NetWatch renders Target verbatim and permits only start/update/recovery.
	// Its update cooldown would hide these notices. Distinct, stable IDs allow
	// each notice once while keeping retries of a single notice deduplicated.
	notify(netwatchEvent{
		ID:       fmt.Sprintf("spike-%s-progress-%d", c.event.ID, c.progressCount),
		Source:   "xray",
		Type:     "traffic_spike",
		Severity: "warning",
		Status:   "start",
		Target:   c.event.Direction + " · " + status,
		Observed: c.event.PeakMbps,
	})
}

func spikeTicker(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	retention := time.NewTicker(time.Hour)
	defer retention.Stop()

	for {
		select {
		case <-ctx.Done():
			spikes.Lock()
			spikes.finish(time.Now())
			spikes.Unlock()
			return

		case <-retention.C:
			maintainFritzArchive()

		case now := <-tick.C:
			spikes.Lock()

			spikes.advance(now, queueNetWatch, stopAutomaticFritz)

			if !spikes.second.IsZero() &&
				now.Sub(spikes.second) > 2*time.Second {
				spikes.lastRX = 0
				spikes.lastTX = 0
				spikes.rxRun = 0
				spikes.txRun = 0
			}

			spikes.Unlock()
		}
	}
}

func spikeAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		http.Error(w, "method not allowed", 405)
		return
	}

	spikes.Lock()
	defer spikes.Unlock()

	var active *SpikeEvent

	if spikes.active != nil {
		v := spikes.active.event
		v.DurationSeconds = time.Since(v.Start).Seconds()
		active = &v
	}

	events := spikeEventsWithCaptures(spikes.events)
	catalogEvents := events

	if active != nil {
		activeEvents := []SpikeEvent{*active}
		attachFritzCaptures(activeEvents)
		*active = activeEvents[0]
		catalogEvents = append(activeEvents, events...)
	}

	catalog := fritzCaptureCatalog(catalogEvents)

	writeJSON(w, map[string]interface{}{
		"config":            spikes.config,
		"download_mbps":     spikes.lastRX,
		"upload_mbps":       spikes.lastTX,
		"active":            active,
		"events":            events,
		"captures":          catalog,
		"capture_interface": cfg.CaptureInterface,
		"note":              "Spike thresholds use WAN byte counters. FRITZ LAN and Guest captures contain original client IPs.",
	})
}

func spikeEventsWithCaptures(current []SpikeEvent) []SpikeEvent {
	events := append([]SpikeEvent{}, current...)
	seen := make(map[string]bool, len(events))

	for _, e := range events {
		seen[e.ID] = true
	}

	for _, e := range storedSpikeEvents() {
		if !seen[e.ID] {
			events = append(events, e)
		}
	}

	sort.Slice(events, func(i, j int) bool {
		return events[i].Start.After(events[j].Start)
	})

	if len(events) > 100 {
		events = events[:100]
	}

	for i := range events {
		// Keep legacy data in SQLite. The current view uses FRITZ captures.
		events[i].PCAP = ""
		events[i].Flows = nil
	}

	attachFritzCaptures(events)
	return events
}

func fritzCaptureCatalog(spikeEvents []SpikeEvent) []SpikeEvent {
	catalog := storedManualCaptures()
	attachFritzCaptures(catalog)

	for _, event := range spikeEvents {
		if len(event.FritzCaptures) > 0 {
			catalog = append(catalog, event)
		}
	}

	sort.Slice(catalog, func(i, j int) bool {
		return catalog[i].Start.After(catalog[j].Start)
	})

	return catalog
}

func attachFritzCaptures(events []SpikeEvent) {
	ids := make([]string, 0, len(events))

	for _, e := range events {
		ids = append(ids, e.ID)
	}

	captures := storedFritzCaptures(ids)

	for i := range events {
		events[i].FritzCaptures = captures[events[i].ID]
	}
}
