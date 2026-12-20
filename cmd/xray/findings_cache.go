package main

import (
	"bytes"
	"net/http"
	"sync"
	"time"
)

const findingsCacheTTL = 15 * time.Second

type findingsCacheEntry struct {
	body    []byte
	expires time.Time
}

var findingsResponseCache = struct {
	sync.Mutex
	entries map[string]findingsCacheEntry
}{
	entries: make(map[string]findingsCacheEntry),
}

// Capture a successful JSON response before publishing it to the cache.
type findingsCapture struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (c *findingsCapture) Header() http.Header {
	return c.header
}

func (c *findingsCapture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *findingsCapture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

func findingsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		findingsAPIUncached(w, r)
		return
	}

	// Validate before using a cached response.
	if _, ok := readDashboardWindow(r); !ok {
		http.Error(w, "invalid time range", http.StatusBadRequest)
		return
	}

	view := r.URL.Query().Get("view")
	switch view {
	case "", "All", "Review", "Diagnostics":
	default:
		http.Error(w, "invalid view", http.StatusBadRequest)
		return
	}

	key := r.URL.Query().Get("range") + "|" + view

	findingsResponseCache.Lock()
	defer findingsResponseCache.Unlock()

	now := time.Now()
	if entry, ok := findingsResponseCache.entries[key]; ok &&
		now.Before(entry.expires) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-XRay-Cache", "HIT")
		_, _ = w.Write(entry.body)
		return
	}

	capture := &findingsCapture{
		header: make(http.Header),
	}

	findingsAPIUncached(capture, r)

	status := capture.status
	if status == 0 {
		status = http.StatusOK
	}

	for name, values := range capture.header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}

	if status == http.StatusOK && r.Context().Err() == nil {
		findingsResponseCache.entries[key] = findingsCacheEntry{
			body:    bytes.Clone(capture.body.Bytes()),
			expires: time.Now().Add(findingsCacheTTL),
		}
	}

	w.Header().Set("X-XRay-Cache", "MISS")
	w.WriteHeader(status)
	_, _ = w.Write(capture.body.Bytes())
}
