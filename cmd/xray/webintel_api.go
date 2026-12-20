package main

import (
	"context"
	"net/http"
	"time"
	"github.com/davisnet-it/xray-openbsd/internal/webintel"
)

var webIntelSlot = make(chan struct{}, 1)

func webIntelAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" {
		w.Header().Set("Allow", "GET")
		http.Error(w, "GET required", 405)
		return
	}
	window, ok := readDashboardWindow(r)
	if !ok {
		http.Error(w, "Invalid range", 400)
		return
	}
	source := r.URL.Query().Get("source")
	if source == "" {
		source = "all"
	}
	switch source {
	case "all", "access", "netwatch":
	default:
		http.Error(w, "Invalid source", 400)
		return
	}
	select {
	case webIntelSlot <- struct{}{}:
		defer func() { <-webIntelSlot }()
	default:
		http.Error(w, "Web Intelligence busy", 503)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	end := window.end.Truncate(time.Second).Add(time.Second)
	span := window.end.Sub(window.start)
	win := webintel.AggregationWindow{From: end.Add(-span), To: end}
	storage := webintel.NewStorage("/var/db/xray-webintel/webintel.db")
	a := webintel.NewAggregator(storage)
	agg, err := a.Aggregate(ctx, win, source)
	if err != nil {
		http.Error(w, "Web Intelligence unavailable", 503)
		return
	}
	gran := "hour"
	if span == time.Hour {
		gran = "minute"
	}
	tem, err := a.AggregateTemporal(ctx, win, source, gran)
	if err != nil {
		http.Error(w, "Timeline unavailable", 503)
		return
	}
	clients, err := a.ProfileClients(ctx, win, source, 50)
	if err != nil {
		http.Error(w, "Clients unavailable", 503)
		return
	}
	out := map[string]any{"aggregate": agg, "temporal": tem, "clients": clients}
	d, err := webintel.NewDetector(storage).Detect(ctx, win, source, 100)
	if err != nil {
		out["detection_error"] = err.Error()
	} else {
		out["detection"] = d
	}
	writeJSON(w, out)
}
