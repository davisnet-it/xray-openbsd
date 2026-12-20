package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxEveLine = 256 << 10

type eveCheckpoint struct {
	Identity string `json:"identity"`
	Offset   int64  `json:"offset"`
	Anchor   string `json:"anchor"`
	Skipping bool   `json:"skipping,omitempty"`
}

type eveHealth struct {
	Status    string     `json:"status"`
	Reason    string     `json:"reason,omitempty"`
	Process   string     `json:"process"`
	EVE       string     `json:"eve"`
	Importer  string     `json:"importer"`
	LastWrite *time.Time `json:"last_write,omitempty"`
	LastPoll  *time.Time `json:"last_poll,omitempty"`
	Offset    int64      `json:"offset"`
	Malformed uint64     `json:"malformed_lines"`
	Imported  uint64     `json:"imported_events"`
}

var eveStatus = struct {
	sync.Mutex
	eveHealth
}{eveHealth: eveHealth{Status: "disabled", Process: "unknown", EVE: "unknown", Importer: "disabled"}}

type suricataConfig struct {
	Enabled    *bool  `json:"enabled"`
	EVEPath    string `json:"eve_path"`
	StaleAfter string `json:"stale_after"`
}

func readSuricataConfig(path string) (suricataConfig, error) {
	var config struct {
		Suricata suricataConfig `json:"suricata"`
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &config); err != nil {
			return suricataConfig{}, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return suricataConfig{}, err
	}
	if config.Suricata.EVEPath == "" {
		config.Suricata.EVEPath = os.Getenv("XRAY_EVE_PATH")
	}
	if config.Suricata.StaleAfter == "" {
		config.Suricata.StaleAfter = os.Getenv("XRAY_EVE_STALE_AFTER")
	}
	return config.Suricata, nil
}

func currentEveHealth() eveHealth {
	eveStatus.Lock()
	defer eveStatus.Unlock()
	health := eveStatus.eveHealth
	if health.LastPoll != nil && time.Since(*health.LastPoll) > 15*time.Second {
		health.Process, health.EVE, health.Importer = "unknown", "unknown", "stalled"
		health.Status, health.Reason = "degraded", "EVE importer heartbeat expired"
	}
	return health
}

func publishEveHealth(health eveHealth) {
	eveStatus.Lock()
	eveStatus.eveHealth = health
	eveStatus.Unlock()
}

func checkSuricataProcess(ctx context.Context) (string, string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err := exec.CommandContext(ctx, "/usr/bin/pgrep", "-x", "suricata").Run()
	if err == nil {
		return "running", ""
	}
	var exit *exec.ExitError
	if ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() == 1 {
		return "stopped", "Suricata process not found"
	}
	return "unknown", "Suricata process check failed"
}

func runEve(ctx context.Context) {
	config, err := readSuricataConfig("/etc/xray.json")
	if err != nil {
		publishEveHealth(eveHealth{Status: "degraded", Reason: "Unable to read Suricata configuration", Process: "unknown", EVE: "unknown", Importer: "error"})
		return
	}
	runEveImporter(ctx, config, checkSuricataProcess)
}

func runEveImporter(ctx context.Context, config suricataConfig, checkProcess func(context.Context) (string, string)) {
	if (config.Enabled != nil && !*config.Enabled) || (config.Enabled == nil && config.EVEPath == "") {
		return
	}
	staleAfter := 90 * time.Second
	var err error
	if config.StaleAfter != "" {
		staleAfter, err = time.ParseDuration(config.StaleAfter)
	}
	if err != nil || staleAfter <= 0 || !filepath.IsAbs(config.EVEPath) || strings.ContainsRune(config.EVEPath, 0) {
		publishEveHealth(eveHealth{Status: "degraded", Reason: "Invalid EVE path or freshness interval", Process: "unknown", EVE: "unknown", Importer: "error"})
		return
	}
	reader := eveReader{path: filepath.Clean(config.EVEPath)}
	defer func() {
		if reader.file != nil {
			reader.file.Close()
		}
		reader.health.Status, reader.health.Reason = "degraded", "EVE importer stopped"
		reader.health.Importer = "stopped"
		publishEveHealth(reader.health)
	}()
	var lastProcessCheck time.Time
	var process, processReason string
	for ctx.Err() == nil {
		checkDue := time.Since(lastProcessCheck) >= 5*time.Second
		if checkDue {
			process, processReason = checkProcess(ctx)
			lastProcessCheck = time.Now()
		}
		more, err := reader.poll()
		if err == nil && !more {
			// A quiet EVE file must not hide an unavailable SQLite writer.
			err = persistEvents(nil, "", nil)
		}
		now := time.Now().UTC()
		health := &reader.health
		health.LastPoll = &now
		health.Process, health.EVE, health.Importer = process, "fresh", "operational"
		var reasons []string
		if processReason != "" {
			reasons = append(reasons, processReason)
		}
		switch {
		case !reader.eveAvailable:
			health.EVE = "unavailable"
			reasons = append(reasons, "EVE log unavailable")
		case now.Sub(*health.LastWrite) > staleAfter:
			health.EVE = "stale"
			reasons = append(reasons, "EVE log is stale")
		}
		if err != nil {
			health.Importer = "error"
			reasons = append(reasons, err.Error())
		} else if more {
			health.Importer = "catching_up"
		}
		switch {
		case process == "stopped":
			health.Status = "offline"
		case len(reasons) != 0:
			health.Status = "degraded"
		default:
			health.Status = "online"
		}
		health.Reason = strings.Join(reasons, "; ")
		publishEveHealth(*health)
		interval := time.Second
		if more && err == nil {
			interval = 25 * time.Millisecond
		}
		if !pause(ctx, interval) {
			return
		}
	}
}

type eveReader struct {
	path         string
	file         *os.File
	checkpoint   eveCheckpoint
	loaded       bool
	health       eveHealth
	eveAvailable bool
}

func fileIdentity(info os.FileInfo) string {
	stat := info.Sys().(*syscall.Stat_t)
	return fmt.Sprintf("%d:%d", stat.Dev, stat.Ino)
}

func openEve(path string) (*os.File, os.FileInfo, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("EVE path must be a regular file")
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

// On restart, resume a renamed file if it is still available beside eve.json.
func (r *eveReader) openRotated() *os.File {
	dir, base := filepath.Dir(r.path), filepath.Base(r.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, base+".") && !strings.HasPrefix(name, base+"-") {
			continue
		}
		file, info, err := openEve(filepath.Join(dir, name))
		if err == nil {
			if fileIdentity(info) == r.checkpoint.Identity {
				return file
			}
			file.Close()
		}
	}
	return nil
}

func (r *eveReader) poll() (bool, error) {
	r.eveAvailable = false
	current, err := os.Stat(r.path)
	if err != nil {
		// A rename may temporarily leave the configured path absent.
		if r.file != nil {
			if _, drainErr := r.readBatch(); drainErr != nil {
				return false, drainErr
			}
		}
		return false, err
	}
	if !current.Mode().IsRegular() {
		return false, errors.New("EVE path must be a regular file")
	}
	modified := current.ModTime().UTC()
	r.health.LastWrite = &modified
	r.eveAvailable = true
	if !r.loaded {
		checkpoint, err := loadEveCheckpoint(r.path)
		if err != nil {
			return false, err
		}
		r.checkpoint, r.loaded = checkpoint, true
		r.health.Offset = checkpoint.Offset
	}
	if r.file == nil {
		if r.checkpoint.Identity != "" && r.checkpoint.Identity != fileIdentity(current) {
			r.file = r.openRotated()
		}
		if r.file == nil {
			r.file, _, err = openEve(r.path)
			if err != nil {
				r.eveAvailable = false
				return false, err
			}
		}
	}
	more, err := r.readBatch()
	if more || err != nil {
		return more, err
	}
	info, err := r.file.Stat()
	if err != nil {
		return false, err
	}
	if !os.SameFile(info, current) {
		next, _, err := openEve(r.path)
		if err != nil {
			r.eveAvailable = false
			return false, err
		}
		r.file.Close()
		r.file = next
		return true, nil
	}
	return false, nil
}

func eveAnchor(file *os.File, offset int64) (string, error) {
	n := min(offset, 128)
	if n <= 0 {
		return "", nil
	}
	tail := make([]byte, n)
	if _, err := file.ReadAt(tail, offset-n); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(tail)), nil
}

func (r *eveReader) readBatch() (bool, error) {
	info, err := r.file.Stat()
	if err != nil {
		return false, err
	}
	next := r.checkpoint
	identity := fileIdentity(info)
	if next.Identity != identity || next.Offset > info.Size() {
		next = eveCheckpoint{Identity: identity}
	}
	anchor, err := eveAnchor(r.file, next.Offset)
	if err != nil {
		return false, err
	}
	if anchor != next.Anchor {
		// Detect copytruncate even if the replacement has already grown past the offset.
		next = eveCheckpoint{Identity: identity}
	}
	start := next.Offset
	reader := bufio.NewReaderSize(io.NewSectionReader(r.file, start, info.Size()-start), 64<<10)
	var events []Event
	var line []byte
	var malformed uint64
	eof := false
	for i := 0; i < 256 && next.Offset-start < 2<<20; i++ {
		part, err := reader.ReadSlice('\n')
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return false, err
		}
		if !next.Skipping {
			if len(line)+len(part) > maxEveLine {
				next.Offset += int64(len(line))
				next.Skipping = true
				malformed++
			} else {
				line = append(line, part...)
			}
		}
		if next.Skipping {
			next.Offset += int64(len(part))
			line = line[:0]
			next.Skipping = err != nil
		} else if err == nil {
			next.Offset += int64(len(line))
			event, invalid := parseEve(line)
			if invalid {
				malformed++
			} else if event.Type != "" {
				events = append(events, event)
			}
			line = line[:0]
		}
		if err == io.EOF {
			eof = true
			break
		}
	}
	if next == r.checkpoint {
		return false, nil
	}
	next.Anchor, err = eveAnchor(r.file, next.Offset)
	if err != nil {
		return false, err
	}
	if err := persistEvents(events, r.path, &next); err != nil {
		return false, err
	}
	r.checkpoint = next
	for _, event := range events {
		if isSuricataSEV1(event) {
			queueSuricataSEV1(event)
		}
	}
	r.health.Offset = next.Offset
	r.health.Imported += uint64(len(events))
	r.health.Malformed += malformed
	return !eof && next.Offset < info.Size(), nil
}

func parseEve(line []byte) (Event, bool) {
	var raw struct {
		Timestamp string          `json:"timestamp"`
		Type      string          `json:"event_type"`
		SrcIP     string          `json:"src_ip"`
		DestIP    string          `json:"dest_ip"`
		SrcPort   uint16          `json:"src_port"`
		DestPort  uint16          `json:"dest_port"`
		Protocol  string          `json:"proto"`
		FlowID    json.Number     `json:"flow_id"`
		DNS       json.RawMessage `json:"dns"`
		TLS       json.RawMessage `json:"tls"`
		QUIC      json.RawMessage `json:"quic"`
		Flow      json.RawMessage `json:"flow"`
		Alert     json.RawMessage `json:"alert"`
		Anomaly   json.RawMessage `json:"anomaly"`
	}
	if len(bytes.TrimSpace(line)) == 0 {
		return Event{}, false
	}
	if err := json.Unmarshal(line, &raw); err != nil || raw.Type == "" {
		return Event{}, true
	}
	var data json.RawMessage
	switch raw.Type {
	case "dns":
		data = raw.DNS
	case "tls":
		data = raw.TLS
	case "quic":
		data = raw.QUIC
	case "flow":
		data = raw.Flow
	case "alert":
		data = raw.Alert
	case "anomaly":
		data = raw.Anomaly
	case "stats":
		// Counters remain in the full original EVE record.
	default:
		return Event{}, false
	}
	when, err := parseEveTime(raw.Timestamp)
	if err != nil {
		return Event{}, true
	}
	event := Event{
		Timestamp: when.UTC(), Source: "suricata", Type: raw.Type, SrcIP: raw.SrcIP, DestIP: raw.DestIP,
		SrcPort: raw.SrcPort, DestPort: raw.DestPort, Protocol: raw.Protocol, FlowID: string(raw.FlowID), Data: data, EVE: bytes.Clone(line),
	}
	return event, false
}

func parseEveTime(value string) (time.Time, error) {
	when, err := time.Parse(time.RFC3339Nano, value)
	if err == nil {
		return when, nil
	}
	return time.Parse("2006-01-02T15:04:05.999999999-0700", value)
}
