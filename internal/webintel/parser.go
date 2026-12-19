package webintel

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	httpTimeLayout = "02/Jan/2006:15:04:05 -0700"
	maxLineBytes   = 64 * 1024
)

var (
	ErrMalformed = errors.New("malformed log line")
	ErrRotation  = errors.New("log rotation marker")
	ErrEmptyLine = errors.New("empty log line")
)

var combinedPattern = regexp.MustCompile(
	`^(\S+) (\S+) (\S+) (\S+) \[([^\]]+)\] "((?:\\.|[^"\\])*)" ([0-9]{3}) ([0-9]+|-)(?: "((?:\\.|[^"\\])*)" "((?:\\.|[^"\\])*)")?$`,
)

var rotationPattern = regexp.MustCompile(
	`^\S+ \S+ newsyslog\[[0-9]+\]: logfile turned over$`,
)

type HTTPEvent struct {
	Source     string    `json:"source"`
	Timestamp  time.Time `json:"timestamp"`
	VHost      string    `json:"vhost"`
	ClientIP   string    `json:"client_ip"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	Protocol   string    `json:"protocol"`
	Status     int       `json:"status"`
	Bytes      int64     `json:"bytes"`
	Referer    string    `json:"referer"`
	UserAgent  string    `json:"user_agent"`
	HasQuery   bool      `json:"has_query"`
	Inode      uint64    `json:"inode"`
	LineOffset int64     `json:"line_offset"`
}

func stripQuery(value string) string {
	if i := strings.IndexAny(value, "?#"); i >= 0 {
		return value[:i]
	}
	return value
}

func parseHTTPLine(source, line string) (HTTPEvent, error) {
	var event HTTPEvent

	if source != "access" && source != "netwatch" {
		return event, fmt.Errorf(
			"unsupported HTTP source: %s", source,
		)
	}

	if len(line) > maxLineBytes {
		return event, ErrMalformed
	}

	line = strings.TrimRight(line, "\r\n")

	if strings.TrimSpace(line) == "" {
		return event, ErrEmptyLine
	}

	if rotationPattern.MatchString(line) {
		return event, ErrRotation
	}

	m := combinedPattern.FindStringSubmatch(line)
	if m == nil {
		return event, ErrMalformed
	}

	ip, err := netip.ParseAddr(m[2])
	if err != nil {
		return event, fmt.Errorf(
			"%w: invalid client IP", ErrMalformed,
		)
	}

	ts, err := time.Parse(httpTimeLayout, m[5])
	if err != nil {
		return event, fmt.Errorf(
			"%w: invalid timestamp", ErrMalformed,
		)
	}

	status, err := strconv.Atoi(m[7])
	if err != nil || status < 100 || status > 599 {
		return event, fmt.Errorf(
			"%w: invalid HTTP status", ErrMalformed,
		)
	}

	var responseBytes int64 = -1

	if m[8] != "-" {
		responseBytes, err = strconv.ParseInt(
			m[8], 10, 64,
		)
		if err != nil || responseBytes < 0 {
			return event, fmt.Errorf(
				"%w: invalid response size", ErrMalformed,
			)
		}
	}

	request := strings.Fields(m[6])

	var method, target, protocol string

	switch len(request) {
	case 3:
		method = request[0]
		target = request[1]
		protocol = request[2]

	case 2:
		method = request[0]
		target = request[1]

	case 1:
		switch request[0] {
		case "-":
			// Request unavailable.
		case "<UNKNOWN>":
			method = "UNKNOWN"
		default:
			return event, ErrMalformed
		}

	default:
		return event, ErrMalformed
	}

	event = HTTPEvent{
		Source:    source,
		Timestamp: ts.UTC(),
		VHost:     strings.ToLower(m[1]),
		ClientIP:  ip.Unmap().String(),
		Method:    method,
		Path:      stripQuery(target),
		Protocol:  protocol,
		Status:    status,
		Bytes:     responseBytes,
		Referer:   stripQuery(m[9]),
		UserAgent: m[10],
		HasQuery:  strings.Contains(target, "?"),
	}

	return event, nil
}

func (e HTTPEvent) StatusClass() int {
	return e.Status / 100
}

func (e HTTPEvent) IsAuthFailure() bool {
	return e.Source == "netwatch" &&
		e.Method == "POST" &&
		e.Path == "/netwatch/login" &&
		e.Status == 401
}
