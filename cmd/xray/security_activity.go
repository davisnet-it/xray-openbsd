package main

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
)

type securityActivityBucket struct {
	Start          time.Time `json:"start"`
	SuricataAlerts int       `json:"suricata_alerts"`
	PFBlocks       int       `json:"pf_blocks"`
}

func securityActivityAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now().UTC()
	const hours = 24
	end := now.Truncate(time.Hour).Add(time.Hour)
	start := end.Add(-hours * time.Hour)
	buckets := make([]securityActivityBucket, hours)
	for i := range buckets {
		buckets[i].Start = start.Add(time.Duration(i) * time.Hour)
	}
	// Count PF log records and distinct Suricata alerts, as in the findings view.
	// The stored timestamp is RFC3339. SQLite normalizes offsets to UTC.
	query := fmt.Sprintf(`
		WITH observations AS (
			SELECT source, event_json, julianday(json_extract(event_json, '$.timestamp')) AS observed
			FROM unified_events
			WHERE (kind='alert' AND source='suricata') OR (kind='block' AND source='pf')
		)
		SELECT strftime('%%Y-%%m-%%dT%%H:00:00Z', observed),
			COUNT(DISTINCT CASE WHEN source='suricata' THEN event_json END),
			COUNT(CASE WHEN source='pf' THEN 1 END)
		FROM observations
		WHERE observed >= julianday(%s) AND observed < julianday(%s) AND observed <= julianday(%s)
		GROUP BY 1`, sqlString(start.Format(time.RFC3339)), sqlString(end.Format(time.RFC3339)), sqlString(now.Format(time.RFC3339Nano)))
	totals := securityActivityBucket{Start: start}
	err := walkTextRows(query, 3, func(row []string) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		bucketStart, err := time.Parse(time.RFC3339, row[0])
		if err != nil {
			return err
		}
		alerts, err := strconv.Atoi(row[1])
		if err != nil {
			return err
		}
		blocks, err := strconv.Atoi(row[2])
		if err != nil {
			return err
		}
		i := int(bucketStart.Sub(start) / time.Hour)
		if i < 0 || i >= len(buckets) {
			return fmt.Errorf("security activity bucket out of range")
		}
		buckets[i].SuricataAlerts, buckets[i].PFBlocks = alerts, blocks
		totals.SuricataAlerts += alerts
		totals.PFBlocks += blocks
		return nil
	})
	if err != nil {
		http.Error(w, "security history unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, struct {
		Buckets []securityActivityBucket `json:"buckets"`
		Totals  securityActivityBucket   `json:"totals"`
		Through time.Time                `json:"through"`
	}{buckets, totals, now})
}
