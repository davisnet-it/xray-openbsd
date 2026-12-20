package main

/*
#cgo openbsd CFLAGS: -I/usr/local/include
#cgo openbsd LDFLAGS: -L/usr/local/lib
#cgo LDFLAGS: -lsqlite3
#include <sqlite3.h>
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"
)

type ScanObservation struct {
	Source        string    `json:"source"`
	Destination   string    `json:"destination"`
	DistinctPorts int       `json:"distinct_ports"`
	LastSeen      time.Time `json:"last_seen"`
}

// scanHistory owns the shared SQLite history, including legacy port scans.
var scanHistory struct {
	sync.Mutex
	db          *C.sqlite3
	path        string
	lastCleanup time.Time
}

func sqliteExec(db *C.sqlite3, statement string) error {
	s := C.CString(statement)
	defer C.free(unsafe.Pointer(s))
	if C.sqlite3_exec(db, s, nil, nil, nil) != C.SQLITE_OK {
		return errors.New(C.GoString(C.sqlite3_errmsg(db)))
	}
	return nil
}
func initScanHistory(path string) error {
	scanHistory.Lock()
	defer scanHistory.Unlock()
	if scanHistory.db != nil {
		if C.sqlite3_close(scanHistory.db) != C.SQLITE_OK {
			return errors.New("sqlite3_close failed: active statements")
		}
		scanHistory.db = nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	var db *C.sqlite3
	if C.sqlite3_open(p, &db) != C.SQLITE_OK {
		if db != nil {
			C.sqlite3_close(db)
		}
		return errors.New("sqlite3_open failed")
	}
	if err := sqliteExec(db, `PRAGMA busy_timeout=3000; PRAGMA journal_mode=DELETE; CREATE TABLE IF NOT EXISTS port_scans (source TEXT NOT NULL, destination TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, distinct_ports INTEGER NOT NULL, PRIMARY KEY(source,destination,first_seen)); CREATE INDEX IF NOT EXISTS port_scans_recent ON port_scans(last_seen DESC); CREATE TABLE IF NOT EXISTS spike_events (id TEXT PRIMARY KEY, start_unix INTEGER NOT NULL, event_json TEXT NOT NULL); CREATE TABLE IF NOT EXISTS fritz_captures (spike_id TEXT NOT NULL, interface TEXT NOT NULL, pcap TEXT NOT NULL, packets INTEGER NOT NULL, error TEXT NOT NULL, PRIMARY KEY(spike_id,interface)); CREATE INDEX IF NOT EXISTS spike_events_recent ON spike_events(start_unix DESC);`+unifiedSchema); err != nil {
		C.sqlite3_close(db)
		return err
	}
	if err := sqliteExec(db, `
    CREATE TABLE IF NOT EXISTS reputation_cache (
        ip TEXT PRIMARY KEY,
        score INTEGER NOT NULL,
        checked_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        would_block INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS reputation_cache_expiry
        ON reputation_cache(expires_at);
`); err != nil {
		C.sqlite3_close(db)
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		C.sqlite3_close(db)
		return err
	}
	scanHistory.db = db
	scanHistory.path = path
	return nil
}
func persistScan(o ScanObservation) error {
	scanHistory.Lock()
	defer scanHistory.Unlock()
	if scanHistory.db == nil {
		return errors.New("scan database not initialized")
	}
	// Group detections into ten-minute buckets, avoiding a row per SYN.
	bucket := o.LastSeen.Unix() / 600 * 600
	q := `INSERT INTO port_scans(source,destination,first_seen,last_seen,distinct_ports) VALUES(?,?,?,?,?) ON CONFLICT(source,destination,first_seen) DO UPDATE SET last_seen=max(last_seen,excluded.last_seen),distinct_ports=max(distinct_ports,excluded.distinct_ports)`
	s := C.CString(q)
	defer C.free(unsafe.Pointer(s))
	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(scanHistory.db, s, -1, &stmt, nil) != C.SQLITE_OK {
		return errors.New(C.GoString(C.sqlite3_errmsg(scanHistory.db)))
	}
	defer C.sqlite3_finalize(stmt)
	a, b := C.CString(o.Source), C.CString(o.Destination)
	defer C.free(unsafe.Pointer(a))
	defer C.free(unsafe.Pointer(b))
	C.sqlite3_bind_text(stmt, 1, a, -1, (*[0]byte)(C.SQLITE_TRANSIENT))
	C.sqlite3_bind_text(stmt, 2, b, -1, (*[0]byte)(C.SQLITE_TRANSIENT))
	C.sqlite3_bind_int64(stmt, 3, C.sqlite3_int64(bucket))
	C.sqlite3_bind_int64(stmt, 4, C.sqlite3_int64(o.LastSeen.Unix()))
	C.sqlite3_bind_int(stmt, 5, C.int(o.DistinctPorts))
	if C.sqlite3_step(stmt) != C.SQLITE_DONE {
		return errors.New(C.GoString(C.sqlite3_errmsg(scanHistory.db)))
	}
	if time.Since(scanHistory.lastCleanup) > time.Hour {
		scanHistory.lastCleanup = time.Now()
		// Retain thirty days, cap rows to 10000 to bound disk use.
		_ = sqliteExec(scanHistory.db, `DELETE FROM port_scans WHERE last_seen < strftime('%s','now') - 2592000; DELETE FROM port_scans WHERE rowid NOT IN (SELECT rowid FROM port_scans ORDER BY last_seen DESC LIMIT 10000);`)
	}
	return nil
}
func storedScans() []ScanObservation {
	scanHistory.Lock()
	defer scanHistory.Unlock()
	out := make([]ScanObservation, 0)
	if scanHistory.db == nil {
		return out
	}
	s := C.CString(`SELECT source,destination,distinct_ports,last_seen FROM port_scans ORDER BY last_seen DESC LIMIT 100`)
	defer C.free(unsafe.Pointer(s))
	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(scanHistory.db, s, -1, &stmt, nil) != C.SQLITE_OK {
		return out
	}
	defer C.sqlite3_finalize(stmt)
	for C.sqlite3_step(stmt) == C.SQLITE_ROW {
		out = append(out, ScanObservation{Source: C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, 0)))), Destination: C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, 1)))), DistinctPorts: int(C.sqlite3_column_int(stmt, 2)), LastSeen: time.Unix(int64(C.sqlite3_column_int64(stmt, 3)), 0)})
	}
	return out
}

// SQLite access is serialized through the existing scanHistory mutex.
func sqlString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func persistSpikeEvent(e SpikeEvent) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	scanHistory.Lock()
	defer scanHistory.Unlock()
	if scanHistory.db == nil {
		return errors.New("spike database unavailable")
	}
	q := fmt.Sprintf("INSERT OR REPLACE INTO spike_events(id,start_unix,event_json) VALUES(%s,%d,%s);", sqlString(e.ID), e.Start.Unix(), sqlString(string(b)))
	return sqliteExec(scanHistory.db, q)
}
func persistFritzResults(id string, results []FritzCaptureResult) error {
	return persistCaptureResults(id, results, nil)
}

func persistCaptureResults(id string, results []FritzCaptureResult, manual *SpikeEvent) error {
	var entry []byte
	if manual != nil {
		var err error
		entry, err = json.Marshal(manual)
		if err != nil {
			return err
		}
	}
	scanHistory.Lock()
	defer scanHistory.Unlock()
	if scanHistory.db == nil {
		return errors.New("spike database unavailable")
	}
	if err := sqliteExec(scanHistory.db, "BEGIN IMMEDIATE;"); err != nil {
		return err
	}
	defer sqliteExec(scanHistory.db, "ROLLBACK;")
	if manual != nil {
		q := fmt.Sprintf("INSERT INTO manual_captures(id,start_unix,event_json) VALUES(%s,%d,%s);", sqlString(id), manual.Start.Unix(), sqlString(string(entry)))
		if err := sqliteExec(scanHistory.db, q); err != nil {
			return err
		}
	}
	for _, r := range results {
		q := fmt.Sprintf("INSERT OR REPLACE INTO fritz_captures(spike_id,interface,pcap,packets,error) VALUES(%s,%s,%s,%d,%s);", sqlString(id), sqlString(r.Interface), sqlString(r.PCAP), r.Packets, sqlString(r.Error))
		if err := sqliteExec(scanHistory.db, q); err != nil {
			return err
		}
	}
	return sqliteExec(scanHistory.db, "COMMIT;")
}
func queryTextRows(q string, columns int) [][]string {
	rows, _ := readTextRows(q, columns)
	return rows
}

func readTextRows(q string, columns int) ([][]string, error) {
	var rows [][]string
	err := walkTextRows(q, columns, func(row []string) error {
		rows = append(rows, row)
		return nil
	})
	return rows, err
}

func walkTextRows(q string, columns int, visit func([]string) error) error {
	scanHistory.Lock()
	defer scanHistory.Unlock()
	if scanHistory.db == nil {
		return errors.New("event history unavailable")
	}
	db := scanHistory.db
	s := C.CString(q)
	defer C.free(unsafe.Pointer(s))
	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(db, s, -1, &stmt, nil) != C.SQLITE_OK {
		return errors.New(C.GoString(C.sqlite3_errmsg(db)))
	}
	defer C.sqlite3_finalize(stmt)
	for {
		switch C.sqlite3_step(stmt) {
		case C.SQLITE_DONE:
			return nil
		case C.SQLITE_ROW:
			row := make([]string, columns)
			for i := 0; i < columns; i++ {
				row[i] = C.GoString((*C.char)(unsafe.Pointer(C.sqlite3_column_text(stmt, C.int(i)))))
			}
			if err := visit(row); err != nil {
				return err
			}
		default:
			return errors.New(C.GoString(C.sqlite3_errmsg(db)))
		}
	}
}
func storedSpikeEvents() []SpikeEvent {
	return decodeCaptureHistory("SELECT event_json FROM spike_events ORDER BY start_unix DESC LIMIT 100")
}

func storedManualCaptures() []SpikeEvent {
	return decodeCaptureHistory("SELECT event_json FROM manual_captures ORDER BY start_unix DESC LIMIT 100")
}

func decodeCaptureHistory(query string) []SpikeEvent {
	rows := queryTextRows(query, 1)
	out := make([]SpikeEvent, 0, len(rows))
	for _, row := range rows {
		var e SpikeEvent
		if json.Unmarshal([]byte(row[0]), &e) == nil {
			out = append(out, e)
		}
	}
	return out
}
func storedFritzCaptures(ids []string) map[string][]FritzCaptureResult {
	out := make(map[string][]FritzCaptureResult)
	if len(ids) == 0 {
		return out
	}
	values := make([]string, 0, len(ids))
	for _, id := range ids {
		values = append(values, sqlString(id))
	}
	rows := queryTextRows("SELECT spike_id,interface,pcap,packets,error FROM fritz_captures WHERE spike_id IN ("+strings.Join(values, ",")+")", 5)
	for _, row := range rows {
		var packets int
		_, _ = fmt.Sscan(row[3], &packets)
		out[row[0]] = append(out[row[0]], FritzCaptureResult{Interface: row[1], PCAP: row[2], Packets: packets, Error: row[4]})
	}
	return out
}

const unifiedSchema = `
CREATE TABLE IF NOT EXISTS unified_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 source TEXT NOT NULL,
 kind TEXT NOT NULL,
 event_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS unified_events_source
ON unified_events(source, id);

CREATE INDEX IF NOT EXISTS unified_events_kind
ON unified_events(kind, id);

CREATE INDEX IF NOT EXISTS unified_events_pf_retention
ON unified_events(julianday(json_extract(event_json, '$.timestamp')))
WHERE source = 'pf' AND kind = 'block';

CREATE INDEX IF NOT EXISTS unified_events_soc_time
ON unified_events(julianday(json_extract(event_json, '$.timestamp')))
WHERE (source='suricata' AND kind IN ('alert','dns','tls')) OR (source='pf' AND kind='block');

CREATE INDEX IF NOT EXISTS unified_events_other_retention
ON unified_events(id)
WHERE NOT (source = 'pf' AND kind = 'block');

CREATE TABLE IF NOT EXISTS eve_checkpoints (
 path TEXT PRIMARY KEY,
 checkpoint_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS manual_captures (
 id TEXT PRIMARY KEY,
 start_unix INTEGER NOT NULL,
 event_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS manual_captures_recent
ON manual_captures(start_unix DESC);
`

// EVE events and their checkpoint commit together. A failed write can be retried
// from the same offset without duplicating a committed batch.
func runEventRetention(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case <-ticker.C:
			if err := pruneEvents(); err != nil {
				log.Printf("event retention: %v", err)
			}
		}
	}
}

func pruneEvents() error {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return errors.New("event history unavailable")
	}

	sql := fmt.Sprintf(`
		DELETE FROM unified_events
		WHERE source = 'pf'
		  AND kind = 'block'
		  AND julianday(json_extract(event_json, '$.timestamp'))
		      < julianday('now', '-30 days');

		DELETE FROM unified_events
		WHERE NOT (source = 'pf' AND kind = 'block')
		  AND id < (
		      SELECT id
		      FROM unified_events
		      WHERE NOT (source = 'pf' AND kind = 'block')
		      ORDER BY id DESC
		      LIMIT 1 OFFSET %d
		  );
	`, eventRetention-1)

	if err := sqliteExec(scanHistory.db, "BEGIN IMMEDIATE;"); err != nil {
		return err
	}

	defer sqliteExec(scanHistory.db, "ROLLBACK;")

	return sqliteExec(scanHistory.db, sql+"COMMIT;")
}

func persistEvents(events []Event, path string, checkpoint *eveCheckpoint) error {
	var statements strings.Builder
	for _, event := range events {
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		fmt.Fprintf(&statements, "INSERT INTO unified_events(source,kind,event_json) VALUES(%s,%s,%s);",
			sqlString(event.Source), sqlString(event.Type), sqlString(string(data)))
	}
	if checkpoint != nil {
		data, err := json.Marshal(checkpoint)
		if err != nil {
			return err
		}
		fmt.Fprintf(&statements, "INSERT OR REPLACE INTO eve_checkpoints(path,checkpoint_json) VALUES(%s,%s);",
			sqlString(path), sqlString(string(data)))
	}

	scanHistory.Lock()
	defer scanHistory.Unlock()
	if scanHistory.db == nil {
		return errors.New("event history unavailable")
	}
	if err := sqliteExec(scanHistory.db, "BEGIN IMMEDIATE;"); err != nil {
		return err
	}
	defer sqliteExec(scanHistory.db, "ROLLBACK;")
	return sqliteExec(scanHistory.db, statements.String()+"COMMIT;")
}

func loadEveCheckpoint(path string) (eveCheckpoint, error) {
	var checkpoint eveCheckpoint
	rows, err := readTextRows("SELECT checkpoint_json FROM eve_checkpoints WHERE path="+sqlString(path), 1)
	if err == nil && len(rows) != 0 {
		err = json.Unmarshal([]byte(rows[0][0]), &checkpoint)
	}
	return checkpoint, err
}
