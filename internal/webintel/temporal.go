package webintel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

type TemporalBucket struct {
	Timestamp     int64 `json:"timestamp"`
	Requests      int64 `json:"requests"`
	UniqueIPs     int64 `json:"unique_ips"`
	ResponseBytes int64 `json:"response_bytes"`
	UnknownBytes  int64 `json:"unknown_bytes"`
	Errors4xx     int64 `json:"errors_4xx"`
	Errors5xx     int64 `json:"errors_5xx"`
	Errors404     int64 `json:"errors_404"`
	AuthFailures  int64 `json:"auth_failures"`
}

type TemporalReport struct {
	Window      AggregationWindow `json:"window"`
	Source      string            `json:"source"`
	Granularity string            `json:"granularity"`
	BucketSize  int64             `json:"bucket_size"`
	Buckets     []TemporalBucket  `json:"buckets"`
}

func (a *Aggregator) AggregateTemporal(
	ctx context.Context,
	window AggregationWindow,
	source string,
	granularity string,
) (TemporalReport, error) {

	var report TemporalReport

	window.From = window.From.UTC()
	window.To = window.To.UTC()

	from := window.From.Unix()
	to := window.To.Unix()

	if from < 0 || from >= to {
		return report, fmt.Errorf(
			"invalid temporal window",
		)
	}

	if source != "all" &&
		source != "access" &&
		source != "netwatch" {

		return report, fmt.Errorf(
			"invalid temporal source: %s", source,
		)
	}

	var bucketSize int64

	switch granularity {
	case "minute":
		bucketSize = 60
	case "hour":
		bucketSize = 3600
	case "day":
		bucketSize = 86400
	default:
		return report, fmt.Errorf(
			"invalid granularity: %s", granularity,
		)
	}

	firstBucket := (from / bucketSize) * bucketSize
	lastBucket := ((to - 1) / bucketSize) * bucketSize

	bucketCount :=
		(lastBucket-firstBucket)/bucketSize + 1

	if bucketCount > 10000 {
		return report, fmt.Errorf(
			"too many temporal buckets: %d",
			bucketCount,
		)
	}

	report.Window = window
	report.Source = source
	report.Granularity = granularity
	report.BucketSize = bucketSize
	report.Buckets = make([]TemporalBucket, 0)

	filter := fmt.Sprintf(
		"timestamp >= %d AND timestamp < %d",
		from, to,
	)

	if source != "all" {
		filter += " AND source = " + sqlText(source)
	}

	query := fmt.Sprintf(`
SELECT
    (timestamp / %d) * %d AS timestamp,

    COUNT(*) AS requests,

    COUNT(DISTINCT client_ip) AS unique_ips,

    SUM(
        CASE WHEN response_bytes >= 0
        THEN response_bytes ELSE 0 END
    ) AS response_bytes,

    SUM(response_bytes < 0)
        AS unknown_bytes,

    SUM(status BETWEEN 400 AND 499)
        AS errors_4xx,

    SUM(status BETWEEN 500 AND 599)
        AS errors_5xx,

    SUM(status = 404)
        AS errors_404,

    SUM(auth_failure)
        AS auth_failures

FROM http_events

WHERE %s

GROUP BY 1

ORDER BY 1;
`, bucketSize, bucketSize, filter)

	output, err := a.Storage.queryReadOnly(ctx, query)

	if err != nil {
		return report, fmt.Errorf(
			"aggregate temporal events: %w", err,
		)
	}

	var observed []TemporalBucket

	if len(bytes.TrimSpace(output)) != 0 {
		if err := json.Unmarshal(
			output, &observed,
		); err != nil {
			return report, fmt.Errorf(
				"decode temporal buckets: %w", err,
			)
		}
	}

	// Index observed buckets by their UTC start time.
	index := make(map[int64]TemporalBucket)

	for _, bucket := range observed {

		if bucket.Timestamp < firstBucket ||
			bucket.Timestamp > lastBucket ||
			bucket.Timestamp%bucketSize != 0 ||
			bucket.Requests <= 0 {

			return report, fmt.Errorf(
				"invalid temporal bucket: %d",
				bucket.Timestamp,
			)
		}

		if _, exists := index[bucket.Timestamp]; exists {
			return report, fmt.Errorf(
				"duplicate temporal bucket: %d",
				bucket.Timestamp,
			)
		}

		index[bucket.Timestamp] = bucket
	}

	// Generate a continuous time series.
	// Missing intervals are represented by zero counters.
	report.Buckets = make(
		[]TemporalBucket, 0, int(bucketCount),
	)

	for n := int64(0); n < bucketCount; n++ {

		ts := firstBucket + n*bucketSize

		bucket, exists := index[ts]

		if !exists {
			bucket = TemporalBucket{
				Timestamp: ts,
			}
		}

		report.Buckets = append(
			report.Buckets, bucket,
		)
	}

	return report, nil
}
