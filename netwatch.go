package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	netwatchQueueSize  = 128
	netwatchTimeout    = 15 * time.Second
	netwatchMaxRetries = 3
	suricataCooldown   = 60 * time.Second
)

type netwatchEvent struct {
	ID       string  `json:"id"`
	Source   string  `json:"source"`
	Type     string  `json:"type"`
	Severity string  `json:"severity"`
	Status   string  `json:"status"`
	Target   string  `json:"target,omitempty"`
	Observed float64 `json:"observed,omitempty"`
	Baseline float64 `json:"baseline,omitempty"`
}

type netwatchDispatcher struct {
	endpoint string
	token    string
	client   *http.Client
	queue    chan netwatchEvent
}

var netwatch *netwatchDispatcher

// Deduplication of Suricata SEV1 notifications.
// The first occurrence is queued immediately.
// Repeated alerts with the same signature and endpoints
// are suppressed for 60 seconds.
var suricataNotify = struct {
	sync.Mutex
	last map[string]time.Time
}{
	last: make(map[string]time.Time),
}

func readNetWatchToken() (string, error) {
	data, err := os.ReadFile("/etc/xray/netwatch.env")
	if err != nil {
		return "", err
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)

		if !strings.HasPrefix(line, "XRAY_EVENTS_TOKEN=") {
			continue
		}

		token := strings.TrimSpace(
			strings.TrimPrefix(line, "XRAY_EVENTS_TOKEN="),
		)

		token = strings.Trim(token, `"'`)

		if token == "" {
			return "", fmt.Errorf("empty NetWatch token")
		}

		return token, nil
	}

	return "", fmt.Errorf("XRAY_EVENTS_TOKEN not found")
}

// Only Suricata alert.severity == 1 is eligible.
func isSuricataSEV1(event Event) bool {
	if event.Source != "suricata" || event.Type != "alert" {
		return false
	}

	var alert struct {
		Severity int `json:"severity"`
	}

	if err := json.Unmarshal(event.Data, &alert); err != nil {
		return false
	}

	return alert.Severity == 1
}

// Queue one immediate notification for a new SEV1 episode.
// No HTTP requests are performed in the EVE importer.
func queueSuricataSEV1(event Event) {
	if !isSuricataSEV1(event) {
		return
	}

	var alert struct {
		SignatureID uint64 `json:"signature_id"`
		Signature   string `json:"signature"`
	}

	if err := json.Unmarshal(event.Data, &alert); err != nil {
		return
	}

	key := fmt.Sprintf("%d|%s|%s",
		alert.SignatureID,
		event.SrcIP,
		event.DestIP,
	)

	now := time.Now()

	suricataNotify.Lock()
	defer suricataNotify.Unlock()

	if last, exists := suricataNotify.last[key]; exists {
		if now.Sub(last) < suricataCooldown {
			return
		}
	}

	// Each new episode receives a distinct ID.
	// Retries of the same episode retain that ID.
	id := fmt.Sprintf(
		"suricata-%d-%s-%s-%d",
		alert.SignatureID,
		event.SrcIP,
		event.DestIP,
		now.UnixNano(),
	)

	queued := queueNetWatch(netwatchEvent{
		ID:       id,
		Source:   "xray",
		Type:     "suricata_sev1",
		Severity: "critical",
		Status:   "start",
		Target: fmt.Sprintf(
			"%s -> %s:%d",
			event.SrcIP,
			event.DestIP,
			event.DestPort,
		),
	})

	if queued {
		suricataNotify.last[key] = now
	}

	// Prevent unbounded growth of the deduplication map.
	if len(suricataNotify.last) > 4096 {
		for k, last := range suricataNotify.last {
			if now.Sub(last) >= suricataCooldown {
				delete(suricataNotify.last, k)
			}
		}
	}
}

// Initialize the asynchronous dispatcher.
// Configuration comes from /etc/xray.json.
// Authentication comes from XRAY_EVENTS_TOKEN.
func initNetWatch(ctx context.Context, wg *sync.WaitGroup) {
	endpoint := strings.TrimSpace(cfg.NetWatch.Endpoint)
	token, err := readNetWatchToken()
	if err != nil {
		log.Printf("NetWatch: token unavailable: %v", err)
		return
	}

	if endpoint == "" || token == "" {
		log.Printf("NetWatch: disabled (endpoint or token missing)")
		return
	}

	u, err := url.Parse(endpoint)
	if err != nil ||
		(u.Scheme != "http" && u.Scheme != "https") ||
		u.Host == "" ||
		u.User != nil ||
		u.RawQuery != "" ||
		u.Fragment != "" {
		log.Printf("NetWatch: disabled (invalid endpoint)")
		return
	}

	netwatch = &netwatchDispatcher{
		endpoint: endpoint,
		token:    token,
		client: &http.Client{
			Timeout: netwatchTimeout,
			CheckRedirect: func(
				req *http.Request,
				via []*http.Request,
			) error {
				return http.ErrUseLastResponse
			},
		},
		queue: make(chan netwatchEvent, netwatchQueueSize),
	}

	wg.Add(1)

	go func() {
		defer wg.Done()
		netwatch.run(ctx)
	}()

	log.Printf("NetWatch: dispatcher enabled")
}

// Process queued events independently from packet capture
// and the Suricata EVE importer.
func (d *netwatchDispatcher) run(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}

		select {
		case <-ctx.Done():
			return

		case event := <-d.queue:
			if err := d.deliver(ctx, event); err != nil {
				if ctx.Err() == nil {
					log.Printf(
						"NetWatch: delivery failed type=%s id=%s: %v",
						event.Type,
						event.ID,
						err,
					)
				}
			}
		}
	}
}

// Retry temporary delivery failures.
// Permanent HTTP errors are not retried.
func (d *netwatchDispatcher) deliver(
	ctx context.Context,
	event netwatchEvent,
) error {
	var lastErr error

	for attempt := 1; attempt <= netwatchMaxRetries; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		retry, err := d.send(ctx, event)
		if err == nil {
			return nil
		}

		lastErr = err

		if !retry {
			return err
		}

		if attempt == netwatchMaxRetries {
			break
		}

		delay := time.Duration(1<<(attempt-1)) * time.Second

		timer := time.NewTimer(delay)

		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()

		case <-timer.C:
		}
	}

	return fmt.Errorf(
		"delivery failed after %d attempts: %w",
		netwatchMaxRetries,
		lastErr,
	)
}

// Send a single event to NetWatch.
// Return retry=true only for temporary failures.
func (d *netwatchDispatcher) send(
	ctx context.Context,
	event netwatchEvent,
) (bool, error) {
	body, err := json.Marshal(event)
	if err != nil {
		return false, err
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		d.endpoint,
		bytes.NewReader(body),
	)
	if err != nil {
		return false, fmt.Errorf("request creation failed")
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+d.token)

	resp, err := d.client.Do(req)
	if err != nil {
		// Do not log the HTTP client's raw error:
		// it may contain endpoint information.
		return true, fmt.Errorf("transport error: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusAccepted {
		return false, nil
	}

	if resp.StatusCode == http.StatusTooManyRequests ||
		resp.StatusCode >= http.StatusInternalServerError {
		return true, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	return false, fmt.Errorf("HTTP %d", resp.StatusCode)
}

// Non-blocking enqueue.
// Returns true only if the event enters the queue.
func queueNetWatch(event netwatchEvent) bool {
	d := netwatch
	if d == nil {
		return false
	}

	select {
	case d.queue <- event:
		return true

	default:
		log.Printf(
			"NetWatch: queue full, event dropped type=%s id=%s",
			event.Type,
			event.ID,
		)
		return false
	}
}
