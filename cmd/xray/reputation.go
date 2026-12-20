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
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// Reputation Guard supports DRY-RUN and PF ENFORCE modes.
// ENFORCE requires an explicit reputation_mode of "enforce".
const (
	reputationKeyFile    = "/etc/xray/abuseipdb.key"
	reputationEndpoint   = "https://api.abuseipdb.com/api/v2/check"
	reputationWorkers    = 4
	reputationQueueSize  = 256
)

type reputationJob struct {
	ip string
}

type reputationGuard struct {
	mu      sync.Mutex
	pending map[string]struct{}
	jobs    chan reputationJob
	key     string
	client  *http.Client
	usedDay string
	used    int
	limit   int
	enforce bool
	wg      sync.WaitGroup
}

var repGuard *reputationGuard

type reputationResponse struct {
	Data struct {
		IP          string `json:"ipAddress"`
		Public      bool   `json:"isPublic"`
		Whitelisted bool   `json:"isWhitelisted"`
		Score       int    `json:"abuseConfidenceScore"`
	} `json:"data"`
}

func startReputationGuard(ctx context.Context) error {
	if cfg.ReputationMode == "off" {
		return errors.New("reputation checks disabled by configuration")
	}
	if err := trustedReportDir(filepath.Dir(reputationKeyFile)); err != nil {
		return fmt.Errorf("reputation key directory: %w", err)
	}
	if _, err := trustedReportFile(reputationKeyFile); err != nil {
		return fmt.Errorf("reputation key: %w", err)
	}
	key, err := os.ReadFile(reputationKeyFile)
	if err != nil {
		return fmt.Errorf("reputation key: %w", err)
	}

	token := strings.TrimSpace(string(key))
	if token == "" {
		return errors.New("reputation key is empty")
	}

	if err := reputationInitSchema(); err != nil {
		return err
	}

	enforce := cfg.ReputationMode == "enforce"

	// Initialize PF persistence before starting workers.
	// PF is never modified during DRY-RUN startup.
	if enforce {
		if _, err := reputationPFReadTable(); err != nil {
			return fmt.Errorf("reputation PF table unavailable: %w", err)
		}
		if err := reputationPFInitSchema(); err != nil {
			return fmt.Errorf("reputation PF schema: %w", err)
		}

		if err := reputationPFRestore(); err != nil {
			return fmt.Errorf("reputation PF restore: %w", err)
		}
	}

	g := &reputationGuard{
		pending: make(map[string]struct{}),
		jobs:    make(chan reputationJob, reputationQueueSize),
		key:     token,
		client:  &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		limit:   cfg.ReputationDailyLimit,
		enforce: enforce,
	}

	// Reserve quota before making API requests.
	// Quota is persisted in SQLite across restarts.
	repGuard = g

	for i := 0; i < reputationWorkers; i++ {
		g.wg.Add(1)
		go g.worker(ctx)
	}

	// PF maintenance handles expired bans and reconciliation.
	// It runs only in ENFORCE mode.
	if enforce {
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			reputationPFMaintenance(ctx)
		}()
	}

	mode := "DRY RUN"
	if enforce {
		mode = "ENFORCE"
	}

	log.Printf(
		"reputation guard started: %s, threshold=%d, daily cap=%d",
		mode,
		cfg.ReputationThreshold,
		g.limit,
	)

	return nil
}

func stopReputationGuard() {
	if repGuard != nil {
		repGuard.wg.Wait()
	}
}

// reputationGuardObserve is called only after a completed inbound
// TCP handshake from a public IPv4 address to the published HTTPS endpoint.
//
// It never performs network or SQLite I/O in the packet capture goroutine.
func reputationGuardObserve(ip string, _ time.Time) {
	g := repGuard
	if g == nil {
		return
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil ||
		!addr.Is4() ||
		!addr.IsGlobalUnicast() ||
		!isPublicIPv4(net.IP(addr.AsSlice())) {
		return
	}

	ip = addr.String()

	g.mu.Lock()

	if _, exists := g.pending[ip]; exists {
		g.mu.Unlock()
		return
	}

	g.pending[ip] = struct{}{}

	select {
	case g.jobs <- reputationJob{ip: ip}:
	default:
		delete(g.pending, ip)
	}

	g.mu.Unlock()
}

func (g *reputationGuard) worker(ctx context.Context) {
	defer g.wg.Done()

	for {
		select {
		case <-ctx.Done():
			return

		case job := <-g.jobs:
			g.process(ctx, job.ip)

			g.mu.Lock()
			delete(g.pending, job.ip)
			g.mu.Unlock()
		}
	}
}

func (g *reputationGuard) process(ctx context.Context, ip string) {
	score, white, expires, ok, err := reputationReadCache(ip)
	if err != nil {
		log.Printf("reputation cache read %s: %v", ip, err)
		return
	}

	cacheValid := ok && time.Now().Unix() < expires

	// A valid cache entry avoids an additional AbuseIPDB request,
	// but must not bypass PF enforcement.
	if !cacheValid {
		allowed, err := reputationReserveQuota(g.limit)
		if err != nil {
			log.Printf("reputation quota: %v", err)
			return
		}

		if !allowed {
			return
		}

		score, white, err = g.check(ctx, ip)
		if err != nil {
			log.Printf("reputation API %s: %v", ip, err)
			return
		}

		wouldBlock := !white && score >= cfg.ReputationThreshold

		ttl := 24 * time.Hour
		if wouldBlock {
			ttl = 30 * 24 * time.Hour
		}

		if err := reputationWriteCache(
			ip,
			score,
			white,
			time.Now().Add(ttl),
			wouldBlock,
		); err != nil {
			log.Printf("reputation cache write %s: %v", ip, err)
		}
	}

	// AbuseIPDB whitelist always takes precedence.
	if white || score < cfg.ReputationThreshold {
		if !cacheValid {
			log.Printf(
				"reputation allow ip=%s score=%d whitelisted=%t",
				ip,
				score,
				white,
			)
		}
		return
	}

	// Preserve the original DRY-RUN behavior.
	if !g.enforce {
		if !cacheValid {
			log.Printf(
				"REPUTATION DRY-RUN WOULD-BAN ip=%s score=%d",
				ip,
				score,
			)
		}
		return
	}

	// ENFORCE: use the existing PF table.
	// The PF component handles TTL, persistence and deduplication.
	if err := reputationPFEnsureBan(ip, score); err != nil {
		log.Printf(
			"REPUTATION PF BAN ERROR ip=%s score=%d err=%v",
			ip,
			score,
			err,
		)
	}
}

func (g *reputationGuard) check(
	ctx context.Context,
	ip string,
) (int, bool, error) {
	u, _ := url.Parse(reputationEndpoint)

	q := u.Query()
	q.Set("ipAddress", ip)
	q.Set("maxAgeInDays", "30")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		u.String(),
		nil,
	)
	if err != nil {
		return 0, false, err
	}

	req.Header.Set("Key", g.key)
	req.Header.Set("Accept", "application/json")

	res, err := g.client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("HTTP %d", res.StatusCode)
	}

	body := io.LimitReader(res.Body, 64*1024)

	var result reputationResponse
	if err := json.NewDecoder(body).Decode(&result); err != nil {
		return 0, false, err
	}

	if result.Data.IP != ip ||
		!result.Data.Public ||
		result.Data.Score < 0 ||
		result.Data.Score > 100 {
		return 0, false, errors.New("invalid API response")
	}

	return result.Data.Score, result.Data.Whitelisted, nil
}

// All SQLite operations share the existing scanHistory mutex and connection.
func reputationInitSchema() error {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return errors.New("scanHistory database not initialized")
	}

	return sqliteExec(scanHistory.db, `
        CREATE TABLE IF NOT EXISTS reputation_cache (
            ip TEXT PRIMARY KEY,
            score INTEGER NOT NULL,
            checked_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            would_block INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS reputation_cache_expiry
            ON reputation_cache(expires_at);

        CREATE TABLE IF NOT EXISTS reputation_quota (
            day_utc TEXT PRIMARY KEY,
            requests INTEGER NOT NULL
        );
    `)
}

func reputationReadCache(
	ip string,
) (
	score int,
	white bool,
	expires int64,
	found bool,
	err error,
) {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		err = errors.New("database not initialized")
		return
	}

	// The cache schema has no separate whitelist column.
	// Whitelisted IPs are stored with score=0.
	q := C.CString(
		"SELECT score, expires_at FROM reputation_cache WHERE ip=?1",
	)
	defer C.free(unsafe.Pointer(q))

	var stmt *C.sqlite3_stmt

	if C.sqlite3_prepare_v2(
		scanHistory.db,
		q,
		-1,
		&stmt,
		nil,
	) != C.SQLITE_OK {
		err = errors.New(C.GoString(C.sqlite3_errmsg(scanHistory.db)))
		return
	}
	defer C.sqlite3_finalize(stmt)

	s := C.CString(ip)
	defer C.free(unsafe.Pointer(s))

	C.sqlite3_bind_text(
		stmt,
		1,
		s,
		-1,
		(*[0]byte)(C.SQLITE_TRANSIENT),
	)

	switch C.sqlite3_step(stmt) {
	case C.SQLITE_ROW:
		score = int(C.sqlite3_column_int(stmt, 0))
		expires = int64(C.sqlite3_column_int64(stmt, 1))
		found = true

	case C.SQLITE_DONE:

	default:
		err = errors.New(C.GoString(C.sqlite3_errmsg(scanHistory.db)))
	}

	return
}

func reputationWriteCache(
	ip string,
	score int,
	white bool,
	expiry time.Time,
	wouldBlock bool,
) error {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return errors.New("database not initialized")
	}

	if white {
		score = 0
	}

	q := C.CString(`
        INSERT OR REPLACE INTO reputation_cache
            (ip, score, checked_at, expires_at, would_block)
        VALUES (?1, ?2, ?3, ?4, ?5)
    `)
	defer C.free(unsafe.Pointer(q))

	var stmt *C.sqlite3_stmt

	if C.sqlite3_prepare_v2(
		scanHistory.db,
		q,
		-1,
		&stmt,
		nil,
	) != C.SQLITE_OK {
		return errors.New(C.GoString(C.sqlite3_errmsg(scanHistory.db)))
	}
	defer C.sqlite3_finalize(stmt)

	s := C.CString(ip)
	defer C.free(unsafe.Pointer(s))

	C.sqlite3_bind_text(
		stmt,
		1,
		s,
		-1,
		(*[0]byte)(C.SQLITE_TRANSIENT),
	)

	C.sqlite3_bind_int(stmt, 2, C.int(score))

	C.sqlite3_bind_int64(
		stmt,
		3,
		C.sqlite3_int64(time.Now().Unix()),
	)

	C.sqlite3_bind_int64(
		stmt,
		4,
		C.sqlite3_int64(expiry.Unix()),
	)

	if wouldBlock {
		C.sqlite3_bind_int(stmt, 5, 1)
	}

	if C.sqlite3_step(stmt) != C.SQLITE_DONE {
		return errors.New(C.GoString(C.sqlite3_errmsg(scanHistory.db)))
	}

	return nil
}

func reputationReserveQuota(limit int) (bool, error) {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return false, errors.New("database not initialized")
	}

	day := time.Now().UTC().Format("2006-01-02")

	// Transactional reservation is serialized by scanHistory mutex.
	if err := sqliteExec(
		scanHistory.db,
		"BEGIN IMMEDIATE;",
	); err != nil {
		return false, err
	}

	committed := false

	defer func() {
		if !committed {
			_ = sqliteExec(scanHistory.db, "ROLLBACK;")
		}
	}()

	q := C.CString(
		"SELECT requests FROM reputation_quota WHERE day_utc=?1",
	)

	var stmt *C.sqlite3_stmt

	if C.sqlite3_prepare_v2(
		scanHistory.db,
		q,
		-1,
		&stmt,
		nil,
	) != C.SQLITE_OK {
		C.free(unsafe.Pointer(q))
		return false, errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)
	}

	d := C.CString(day)

	C.sqlite3_bind_text(
		stmt,
		1,
		d,
		-1,
		(*[0]byte)(C.SQLITE_TRANSIENT),
	)

	count := 0

	switch C.sqlite3_step(stmt) {
	case C.SQLITE_ROW:
		count = int(C.sqlite3_column_int(stmt, 0))

	case C.SQLITE_DONE:

	default:
		err := errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)

		C.sqlite3_finalize(stmt)
		C.free(unsafe.Pointer(d))
		C.free(unsafe.Pointer(q))

		return false, err
	}

	C.sqlite3_finalize(stmt)
	C.free(unsafe.Pointer(d))
	C.free(unsafe.Pointer(q))

	if count >= limit {
		if err := sqliteExec(
			scanHistory.db,
			"COMMIT;",
		); err != nil {
			return false, err
		}

		committed = true
		return false, nil
	}

	dayLiteral := strings.ReplaceAll(day, "'", "''")

	query := fmt.Sprintf(
		"INSERT INTO reputation_quota(day_utc,requests) "+
			"VALUES('%s',1) "+
			"ON CONFLICT(day_utc) "+
			"DO UPDATE SET requests=requests+1;",
		dayLiteral,
	)

	if err := sqliteExec(scanHistory.db, query); err != nil {
		return false, err
	}

	if err := sqliteExec(
		scanHistory.db,
		"COMMIT;",
	); err != nil {
		return false, err
	}

	committed = true
	return true, nil
}
