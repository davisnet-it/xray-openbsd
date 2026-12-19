package webintel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

type ClientProfile struct {
	ClientIP         string  `json:"client_ip"`
	Requests         int64   `json:"requests"`
	UniquePaths      int64   `json:"unique_paths"`
	UniqueVHosts     int64   `json:"unique_vhosts"`
	UniqueUserAgents int64   `json:"unique_user_agents"`
	FirstSeen        int64   `json:"first_seen"`
	LastSeen         int64   `json:"last_seen"`
	ResponseBytes    int64   `json:"response_bytes"`
	Errors4xx        int64   `json:"errors_4xx"`
	Errors5xx        int64   `json:"errors_5xx"`
	Errors404        int64   `json:"errors_404"`
	Redirects        int64   `json:"redirects"`
	AuthFailures     int64   `json:"auth_failures"`
	PathDiversity    float64 `json:"path_diversity"`
	NotFoundRatio    float64 `json:"not_found_ratio"`
}

type ClientReport struct {
	Window  AggregationWindow `json:"window"`
	Source  string            `json:"source"`
	Limit   int               `json:"limit"`
	Clients []ClientProfile   `json:"clients"`
}

func (a *Aggregator) ProfileClients(
	ctx context.Context,
	window AggregationWindow,
	source string,
	limit int,
) (ClientReport, error) {

	var report ClientReport

	window.From = window.From.UTC()
	window.To = window.To.UTC()

	if window.From.Unix() >= window.To.Unix() {
		return report, fmt.Errorf(
			"invalid profiling window",
		)
	}

	if source != "all" &&
		source != "access" &&
		source != "netwatch" {

		return report, fmt.Errorf(
			"invalid profiling source: %s",
			source,
		)
	}

	if limit < 1 || limit > 10000 {
		return report, fmt.Errorf(
			"invalid client limit: %d", limit,
		)
	}

	report.Window = window
	report.Source = source
	report.Limit = limit
	report.Clients = make([]ClientProfile, 0)

	filter := fmt.Sprintf(
		"timestamp >= %d AND timestamp < %d",
		window.From.Unix(),
		window.To.Unix(),
	)

	if source != "all" {
		filter += " AND source = " + sqlText(source)
	}

	query := fmt.Sprintf(`
SELECT
    client_ip,
    COUNT(*) AS requests,

    COUNT(DISTINCT NULLIF(path, ''))
        AS unique_paths,

    COUNT(DISTINCT vhost)
        AS unique_vhosts,

    COUNT(DISTINCT NULLIF(user_agent, ''))
        AS unique_user_agents,

    MIN(timestamp) AS first_seen,
    MAX(timestamp) AS last_seen,

    SUM(
        CASE WHEN response_bytes >= 0
        THEN response_bytes ELSE 0 END
    ) AS response_bytes,

    SUM(status BETWEEN 400 AND 499)
        AS errors_4xx,

    SUM(status BETWEEN 500 AND 599)
        AS errors_5xx,

    SUM(status = 404)
        AS errors_404,

    SUM(status BETWEEN 300 AND 399
        AND status != 304)
        AS redirects,

    SUM(auth_failure)
        AS auth_failures

FROM http_events

WHERE %s

GROUP BY client_ip

ORDER BY requests DESC, client_ip

LIMIT %d;
`, filter, limit)

	output, err := a.Storage.queryReadOnly(ctx, query)

	if err != nil {
		return report, fmt.Errorf(
			"profile HTTP clients: %w", err,
		)
	}

	if len(bytes.TrimSpace(output)) == 0 {
		return report, nil
	}

	if err := json.Unmarshal(
		output, &report.Clients,
	); err != nil {
		return report, fmt.Errorf(
			"decode client profiles: %w", err,
		)
	}

	if report.Clients == nil {
		report.Clients = make([]ClientProfile, 0)
	}

	for n := range report.Clients {

		client := &report.Clients[n]

		if client.Requests <= 0 {
			return report, fmt.Errorf(
				"invalid request count: %s",
				client.ClientIP,
			)
		}

		client.PathDiversity =
			float64(client.UniquePaths) /
				float64(client.Requests)

		client.NotFoundRatio =
			float64(client.Errors404) /
				float64(client.Requests)
	}

	return report, nil
}
