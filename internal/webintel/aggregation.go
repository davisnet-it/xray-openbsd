package webintel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

type Aggregator struct {
	Storage *Storage
}

type AggregationWindow struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

type TrafficSummary struct {
	Requests      int64 `json:"requests"`
	UniqueIPs     int64 `json:"unique_ips"`
	ResponseBytes int64 `json:"response_bytes"`
	UnknownBytes  int64 `json:"unknown_bytes"`
	Errors4xx     int64 `json:"errors_4xx"`
	Errors5xx     int64 `json:"errors_5xx"`
	AuthFailures  int64 `json:"auth_failures"`
}

type VHostSummary struct {
	Source    string `json:"source"`
	VHost     string `json:"vhost"`
	Requests  int64  `json:"requests"`
	UniqueIPs int64  `json:"unique_ips"`
}

type StatusSummary struct {
	Source   string `json:"source"`
	Status   int    `json:"status"`
	Requests int64  `json:"requests"`
}

type MethodSummary struct {
	Source   string `json:"source"`
	Method   string `json:"method"`
	Requests int64  `json:"requests"`
}

type AggregationReport struct {
	Window  AggregationWindow `json:"window"`
	Source  string            `json:"source"`
	Traffic TrafficSummary    `json:"traffic"`
	VHosts  []VHostSummary    `json:"vhosts"`
	Status  []StatusSummary   `json:"status"`
	Methods []MethodSummary   `json:"methods"`
}

func NewAggregator(storage *Storage) *Aggregator {
	return &Aggregator{
		Storage: storage,
	}
}

func (a *Aggregator) Aggregate(
	ctx context.Context,
	window AggregationWindow,
	source string,
) (AggregationReport, error) {

	var report AggregationReport

	window.From = window.From.UTC()
	window.To = window.To.UTC()

	if window.From.Unix() >= window.To.Unix() {
		return report, fmt.Errorf(
			"invalid aggregation window",
		)
	}

	if source != "all" &&
		source != "access" &&
		source != "netwatch" {

		return report, fmt.Errorf(
			"invalid aggregation source: %s",
			source,
		)
	}

	report.Window = window
	report.Source = source

	filter := fmt.Sprintf(
		"timestamp >= %d AND timestamp < %d",
		window.From.Unix(),
		window.To.Unix(),
	)

	if source != "all" {
		filter += " AND source = " + sqlText(source)
	}

	query := fmt.Sprintf(`
WITH filtered AS (
    SELECT *
    FROM http_events
    WHERE %s
),
traffic AS (
    SELECT
        COUNT(*) AS requests,
        COUNT(DISTINCT client_ip) AS unique_ips,
        COALESCE(SUM(
            CASE WHEN response_bytes >= 0
            THEN response_bytes ELSE 0 END
        ), 0) AS response_bytes,
        COALESCE(SUM(response_bytes < 0), 0)
            AS unknown_bytes,
        COALESCE(SUM(status BETWEEN 400 AND 499), 0)
            AS errors_4xx,
        COALESCE(SUM(status BETWEEN 500 AND 599), 0)
            AS errors_5xx,
        COALESCE(SUM(auth_failure), 0)
            AS auth_failures
    FROM filtered
),
vhosts AS (
    SELECT
        source,
        vhost,
        COUNT(*) AS requests,
        COUNT(DISTINCT client_ip) AS unique_ips
    FROM filtered
    GROUP BY source, vhost
    ORDER BY requests DESC, source, vhost
),
statuses AS (
    SELECT
        source,
        status,
        COUNT(*) AS requests
    FROM filtered
    GROUP BY source, status
    ORDER BY source, requests DESC, status
),
methods AS (
    SELECT
        source,
        method,
        COUNT(*) AS requests
    FROM filtered
    GROUP BY source, method
    ORDER BY source, requests DESC, method
)
SELECT json_object(
    'traffic', (
        SELECT json_object(
            'requests', requests,
            'unique_ips', unique_ips,
            'response_bytes', response_bytes,
            'unknown_bytes', unknown_bytes,
            'errors_4xx', errors_4xx,
            'errors_5xx', errors_5xx,
            'auth_failures', auth_failures
        )
        FROM traffic
    ),
    'vhosts', (
        SELECT json_group_array(json_object(
            'source', source,
            'vhost', vhost,
            'requests', requests,
            'unique_ips', unique_ips
        ))
        FROM vhosts
    ),
    'status', (
        SELECT json_group_array(json_object(
            'source', source,
            'status', status,
            'requests', requests
        ))
        FROM statuses
    ),
    'methods', (
        SELECT json_group_array(json_object(
            'source', source,
            'method', method,
            'requests', requests
        ))
        FROM methods
    )
) AS report;
`, filter)

	output, err := a.Storage.queryReadOnly(ctx, query)
	if err != nil {
		return report, fmt.Errorf(
			"aggregate HTTP events: %w", err,
		)
	}

	if len(bytes.TrimSpace(output)) == 0 {
		return report, fmt.Errorf(
			"empty aggregation response",
		)
	}

	var rows []struct {
		Report string `json:"report"`
	}

	if err := json.Unmarshal(output, &rows); err != nil {
		return report, fmt.Errorf(
			"decode aggregation rows: %w", err,
		)
	}

	if len(rows) != 1 {
		return report, fmt.Errorf(
			"unexpected aggregation row count: %d",
			len(rows),
		)
	}

	if err := json.Unmarshal(
		[]byte(rows[0].Report), &report,
	); err != nil {
		return report, fmt.Errorf(
			"decode aggregation report: %w", err,
		)
	}

	return report, nil
}
