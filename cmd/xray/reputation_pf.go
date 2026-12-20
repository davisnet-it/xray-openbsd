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
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	reputationPFTable = "xray_reputation"
	reputationPFPath  = "/sbin/pfctl"
	reputationBanTTL  = 24 * time.Hour
)

var reputationPFMu sync.Mutex

type reputationBan struct {
	IP        string
	Score     int
	BannedAt  int64
	ExpiresAt int64
}

// Validate public IPv4 addresses before using them in PF or SQLite.
func reputationPFValidIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() || addr.String() != ip {
		return false
	}
	return isPublicIPv4(net.IP(addr.AsSlice()))
}

// Execute pfctl without a shell.
func reputationPFRun(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(
		context.Background(), 5*time.Second,
	)
	defer cancel()

	out, err := exec.CommandContext(
		ctx, reputationPFPath, args...,
	).CombinedOutput()

	output := strings.TrimSpace(string(out))
	if err != nil {
		return output, fmt.Errorf(
			"pfctl %v: %w: %s", args, err, output,
		)
	}
	return output, nil
}

// Read the complete PF table.
// This is used to distinguish existing manual entries from
// addresses newly inserted by X-RAY.
func reputationPFReadTable() (map[string]struct{}, error) {
	out, err := reputationPFRun(
		"-t", reputationPFTable, "-T", "show",
	)
	if err != nil {
		return nil, err
	}

	entries := make(map[string]struct{})
	for _, field := range strings.Fields(out) {
		entries[field] = struct{}{}
	}
	return entries, nil
}

// Add an IP only if it is not already present.
// Returns true only when X-RAY actually inserted the address.
func reputationPFAdd(ip string) (bool, error) {
	if !reputationPFValidIP(ip) {
		return false, fmt.Errorf("invalid PF IP: %q", ip)
	}

	entries, err := reputationPFReadTable()
	if err != nil {
		return false, err
	}

	if _, exists := entries[ip]; exists {
		return false, nil
	}

	_, err = reputationPFRun(
		"-t", reputationPFTable,
		"-T", "add", ip,
	)
	if err != nil {
		return false, err
	}

	return true, nil
}

func reputationPFDelete(ip string) error {
	if !reputationPFValidIP(ip) {
		return fmt.Errorf("invalid PF IP: %q", ip)
	}

	_, err := reputationPFRun(
		"-t", reputationPFTable,
		"-T", "delete", ip,
	)
	return err
}

// SQLite schema for bans managed by X-RAY.
// Existing reputation_cache and reputation_quota are unchanged.
func reputationPFInitSchema() error {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return errors.New("reputation PF: database unavailable")
	}

	return sqliteExec(scanHistory.db, `
		CREATE TABLE IF NOT EXISTS reputation_bans (
			ip TEXT PRIMARY KEY,
			score INTEGER NOT NULL,
			banned_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		);

		CREATE INDEX IF NOT EXISTS reputation_bans_expiry
			ON reputation_bans(expires_at);
	`)
}

// Store a BAN after successful PF insertion.
func reputationPFSaveBan(
	ip string,
	score int,
	bannedAt int64,
	expiresAt int64,
) error {
	if !reputationPFValidIP(ip) {
		return fmt.Errorf("invalid database IP: %q", ip)
	}

	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return errors.New("database unavailable")
	}

	query := C.CString(`
		INSERT INTO reputation_bans
			(ip, score, banned_at, expires_at)
		VALUES (?1, ?2, ?3, ?4)
		ON CONFLICT(ip) DO UPDATE SET
			score=excluded.score,
			banned_at=excluded.banned_at,
			expires_at=excluded.expires_at
	`)
	defer C.free(unsafe.Pointer(query))

	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(
		scanHistory.db, query, -1, &stmt, nil,
	) != C.SQLITE_OK {
		return errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)
	}
	defer C.sqlite3_finalize(stmt)

	value := C.CString(ip)
	defer C.free(unsafe.Pointer(value))

	C.sqlite3_bind_text(
		stmt, 1, value, -1,
		(*[0]byte)(C.SQLITE_TRANSIENT),
	)
	C.sqlite3_bind_int(stmt, 2, C.int(score))
	C.sqlite3_bind_int64(stmt, 3, C.sqlite3_int64(bannedAt))
	C.sqlite3_bind_int64(stmt, 4, C.sqlite3_int64(expiresAt))

	if C.sqlite3_step(stmt) != C.SQLITE_DONE {
		return errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)
	}
	return nil
}

func reputationPFDeleteBan(ip string) error {
	if !reputationPFValidIP(ip) {
		return fmt.Errorf("invalid database IP: %q", ip)
	}

	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return errors.New("database unavailable")
	}

	query := C.CString(
		"DELETE FROM reputation_bans WHERE ip=?1",
	)
	defer C.free(unsafe.Pointer(query))

	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(
		scanHistory.db, query, -1, &stmt, nil,
	) != C.SQLITE_OK {
		return errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)
	}
	defer C.sqlite3_finalize(stmt)

	value := C.CString(ip)
	defer C.free(unsafe.Pointer(value))

	C.sqlite3_bind_text(
		stmt, 1, value, -1,
		(*[0]byte)(C.SQLITE_TRANSIENT),
	)

	if C.sqlite3_step(stmt) != C.SQLITE_DONE {
		return errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)
	}
	return nil
}

func reputationPFLoadBans() ([]reputationBan, error) {
	scanHistory.Lock()
	defer scanHistory.Unlock()

	if scanHistory.db == nil {
		return nil, errors.New("database unavailable")
	}

	query := C.CString(`
		SELECT ip, score, banned_at, expires_at
		FROM reputation_bans
	`)
	defer C.free(unsafe.Pointer(query))

	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(
		scanHistory.db, query, -1, &stmt, nil,
	) != C.SQLITE_OK {
		return nil, errors.New(
			C.GoString(C.sqlite3_errmsg(scanHistory.db)),
		)
	}
	defer C.sqlite3_finalize(stmt)

	var bans []reputationBan

	for {
		rc := C.sqlite3_step(stmt)
		if rc == C.SQLITE_DONE {
			break
		}
		if rc != C.SQLITE_ROW {
			return nil, errors.New(
				C.GoString(C.sqlite3_errmsg(scanHistory.db)),
			)
		}

		ipText := C.sqlite3_column_text(stmt, 0)
		if ipText == nil {
			return nil, errors.New("NULL IP in reputation_bans")
		}

		bans = append(bans, reputationBan{
			IP: C.GoString(
				(*C.char)(unsafe.Pointer(ipText)),
			),
			Score: int(C.sqlite3_column_int(stmt, 1)),
			BannedAt: int64(
				C.sqlite3_column_int64(stmt, 2),
			),
			ExpiresAt: int64(
				C.sqlite3_column_int64(stmt, 3),
			),
		})
	}

	return bans, nil
}

// Ensure that a qualifying IP is blocked.
// Existing bans keep their original expiry: repeated connections
// do not extend the 24-hour TTL.
func reputationPFEnsureBan(ip string, score int) error {
	if cfg.ReputationMode != "enforce" {
		return errors.New("PF enforcement is disabled")
	}
	if !reputationPFValidIP(ip) {
		return fmt.Errorf("invalid reputation IP: %q", ip)
	}
	if score < cfg.ReputationThreshold || score > 100 {
		return fmt.Errorf("invalid reputation score: %d", score)
	}

	reputationPFMu.Lock()
	defer reputationPFMu.Unlock()

	bans, err := reputationPFLoadBans()
	if err != nil {
		return err
	}

	now := time.Now().Unix()

	for _, ban := range bans {
		if ban.IP == ip && ban.ExpiresAt > now {
			// Already managed by X-RAY.
			// Restore the PF entry if it was removed externally.
			_, err := reputationPFRun(
				"-t", reputationPFTable,
				"-T", "add", ip,
			)
			return err
		}
	}

	// Clean up an expired record for this IP before creating
	// a new ban.
	for _, ban := range bans {
		if ban.IP == ip && ban.ExpiresAt <= now {
			if err := reputationPFDelete(ip); err != nil {
				return err
			}
			if err := reputationPFDeleteBan(ip); err != nil {
				return err
			}
			break
		}
	}

	inserted, err := reputationPFAdd(ip)
	if err != nil {
		return err
	}

	if !inserted {
		// The address was already present in PF, but it is not
		// owned by X-RAY. Do not register or expire it.
		log.Printf(
			"REPUTATION PF EXISTING ip=%s score=%d unmanaged=true",
			ip, score,
		)
		return nil
	}

	bannedAt := time.Now().Unix()
	expiresAt := time.Now().Add(reputationBanTTL).Unix()

	out, killErr := reputationPFRun(
		"-k", ip,
		"-k", cfg.MonitoredIPv4,
	)

	if killErr != nil {
		log.Printf(
			"REPUTATION PF STATE KILL ERROR ip=%s err=%v",
			ip, killErr,
		)
	} else {
		log.Printf(
			"REPUTATION PF STATE KILL ip=%s result=%s",
			ip, out,
		)
	}

	if err := reputationPFSaveBan(
		ip, score, bannedAt, expiresAt,
	); err != nil {
		// The address may have been added to PF but not persisted.
		// Report the inconsistency instead of claiming success.
		log.Printf(
			"REPUTATION PF UNSYNCED ip=%s err=%v",
			ip, err,
		)
		return err
	}

	log.Printf(
		"REPUTATION PF BAN ip=%s score=%d ttl=24h expires=%d",
		ip, score, expiresAt,
	)
	return nil
}

// Reconcile only bans recorded as X-RAY-owned in SQLite.
// Never flush the PF table or remove unrelated entries.
func reputationPFReconcile() error {
	if cfg.ReputationMode != "enforce" {
		return errors.New("PF enforcement is disabled")
	}
	reputationPFMu.Lock()
	defer reputationPFMu.Unlock()

	bans, err := reputationPFLoadBans()
	if err != nil {
		return err
	}

	now := time.Now().Unix()

	for _, ban := range bans {
		if !reputationPFValidIP(ban.IP) {
			log.Printf(
				"REPUTATION PF INVALID DB IP=%q",
				ban.IP,
			)
			continue
		}

		if ban.ExpiresAt <= now {
			if err := reputationPFDelete(ban.IP); err != nil {
				log.Printf(
					"REPUTATION PF UNBAN ERROR ip=%s err=%v",
					ban.IP, err,
				)
				continue
			}

			if err := reputationPFDeleteBan(ban.IP); err != nil {
				log.Printf(
					"REPUTATION PF DB DELETE ERROR ip=%s err=%v",
					ban.IP, err,
				)
				continue
			}

			log.Printf(
				"REPUTATION PF UNBAN ip=%s reason=expired",
				ban.IP,
			)
			continue
		}

		// Reinstall a still-valid ban after PF reload/reboot.
		if _, err := reputationPFRun(
			"-t", reputationPFTable,
			"-T", "add", ban.IP,
		); err != nil {
			log.Printf(
				"REPUTATION PF RESTORE ERROR ip=%s err=%v",
				ban.IP, err,
			)
			return err
		}
	}

	return nil
}

func reputationPFRestore() error {
	return reputationPFReconcile()
}

// Runs until the application context is cancelled.
func reputationPFMaintenance(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case <-ticker.C:
			if err := reputationPFReconcile(); err != nil {
				log.Printf(
					"REPUTATION PF MAINTENANCE ERROR: %v",
					err,
				)
			}
		}
	}
}
