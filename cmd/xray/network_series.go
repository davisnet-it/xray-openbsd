package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"time"
        "context"
        "sync"
)


type liveWANState struct {
	sync.RWMutex
	Current networkPoint
}

var liveWAN liveWANState

func liveWANSampler(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	var previous wanCounters
	var previousTime time.Time
	var previousValid bool

	sample := func() {
		state.RLock()
		online := state.CaptureOnline
		current := wanCounters{
			Session: state.CaptureStarted,
			RX:      state.RX.Bytes,
			TX:      state.TX.Bytes,
		}
		state.RUnlock()

		now := time.Now()
		point := networkPoint{Time: now}

		if online {
			elapsed := now.Sub(previousTime).Seconds()

			if previousValid &&
				current.Session.Equal(previous.Session) &&
				elapsed > 0 &&
				elapsed <= 120 &&
				current.RX >= previous.RX &&
				current.TX >= previous.TX {

				rx := float64(current.RX-previous.RX) * 8 / 1e6 / elapsed
				tx := float64(current.TX-previous.TX) * 8 / 1e6 / elapsed

				point.RX = &rx
				point.TX = &tx
			}

			previous = current
			previousTime = now
			previousValid = true
		} else {
			previousValid = false
		}

		liveWAN.Lock()
		liveWAN.Current = point
		liveWAN.Unlock()
	}

	sample()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sample()
		}
	}
}

type wanCounters struct {
	Session time.Time `json:"session"`
	RX      uint64    `json:"rx"`
	TX      uint64    `json:"tx"`
}

type networkPoint struct {
	Time time.Time `json:"time"`
	RX   *float64  `json:"rx"`
	TX   *float64  `json:"tx"`
	PF   *uint64   `json:"pf_states"`
}

type flowEndpoint struct {
	Context string `json:"context,omitempty"`
	IP      string `json:"ip"`
	Bytes   uint64 `json:"bytes"`
	Flows   int    `json:"flows"`
}

func networkLiveAPI(w http.ResponseWriter, r *http.Request) {
	liveWAN.RLock()
	current := liveWAN.Current
	liveWAN.RUnlock()

	sampleStore.RLock()
	var latest Sample
	if n := len(sampleStore.Samples); n > 0 {
		latest = sampleStore.Samples[n-1]
	}
	sampleStore.RUnlock()

	if current.Time.IsZero() ||
		time.Since(current.Time) > 15*time.Second {
		current = networkPoint{}
	}

	current.PF = latest.PFStates

	writeJSON(w, map[string]interface{}{
		"current":         current,
		"interfaces":      latest.Interfaces,
		"pf_counters":     latest.PF,
		"interface_error": latest.Error,
	})
}
func networkSeriesAPI(w http.ResponseWriter, r *http.Request) {
	window, ok := dashboardRequest(w, r)
	if !ok {
		return
	}
	sampleStore.RLock()
	start := sort.Search(len(sampleStore.Samples), func(i int) bool {
		return !sampleStore.Samples[i].Time.Before(window.start)
	})
	samples := append([]Sample(nil), sampleStore.Samples[max(0, start-1):]...)
	sampleStore.RUnlock()

	// Downsample long windows with an average of the available minute rates.
	step := window.step / 6
	type aggregate struct {
		networkPoint
		rx, tx float64
		count  int
	}
	points := make([]aggregate, int(window.end.Sub(window.start)/step))
	for i := range points {
		points[i].Time = window.start.Add(time.Duration(i) * step)
	}
	var previous, latest Sample
	var current networkPoint
	for _, sample := range samples {
		if sample.Time.Before(window.start) || sample.Time.After(window.end) {
			previous = sample
			continue
		}
		i := min(len(points)-1, int(sample.Time.Sub(window.start)/step))
		p := &points[i]
		p.PF = sample.PFStates
		current = networkPoint{Time: sample.Time, PF: sample.PFStates}
		elapsed := sample.Time.Sub(previous.Time).Seconds()
		a, b := sample.WAN, previous.WAN
		if a != nil && b != nil && a.Session.Equal(b.Session) && elapsed > 0 && elapsed <= 120 && a.RX >= b.RX && a.TX >= b.TX {
			rx, tx := float64(a.RX-b.RX)*8/1e6/elapsed, float64(a.TX-b.TX)*8/1e6/elapsed
			current.RX, current.TX = &rx, &tx
			p.rx += rx
			p.tx += tx
			p.count++
		}
		previous, latest = sample, sample
	}
	series := make([]networkPoint, 0, len(points))
	for _, p := range points {
		if p.count > 0 {
			rx, tx := p.rx/float64(p.count), p.tx/float64(p.count)
			p.RX, p.TX = &rx, &tx
		}
		series = append(series, p.networkPoint)
	}
	if time.Since(current.Time) > 2*time.Minute {
		current = networkPoint{}
		latest = Sample{}
	}

	events, err := dashboardEvents(r.Context(), window, "source='suricata' AND kind='flow'")
	if err != nil {
		http.Error(w, "SQLite flow history unavailable", http.StatusServiceUnavailable)
		return
	}
	endpoints := make(map[string]flowEndpoint)
	seen := make(map[string]bool)
	recent := make([]Event, 0, 30)
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		var flow struct {
			Start    string `json:"start"`
			ToServer uint64 `json:"bytes_toserver"`
			ToClient uint64 `json:"bytes_toclient"`
		}
		if json.Unmarshal(event.Data, &flow) != nil {
			continue
		}
		if event.FlowID != "" {
			key := event.FlowID + "/" + flow.Start
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		if len(recent) < cap(recent) {
			event.EVE = nil
			recent = append(recent, event)
		}
		for _, ip := range []string{event.SrcIP, event.DestIP} {
			if ip == "" {
				continue
			}
			e := endpoints[ip]
			if ip == cfg.MonitoredIPv4 {
				e.Context = "FRITZ WAN / NAT"
			}
			e.IP, e.Bytes, e.Flows = ip, e.Bytes+flow.ToServer+flow.ToClient, e.Flows+1
			endpoints[ip] = e
			if event.SrcIP == event.DestIP {
				break
			}
		}
	}
	top := make([]flowEndpoint, 0, len(endpoints))
	for _, e := range endpoints {
		top = append(top, e)
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Bytes == top[j].Bytes {
			return top[i].IP < top[j].IP
		}
		return top[i].Bytes > top[j].Bytes
	})
	writeJSON(w, map[string]interface{}{
		"current": current, "interfaces": latest.Interfaces, "pf_counters": latest.PF, "interface_error": latest.Error,
		"series": series, "endpoints": top[:min(len(top), 10)], "flows": recent,
	})
}
