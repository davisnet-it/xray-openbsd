package webintel

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	databasePath   = "/var/db/xray-webintel/webintel.db"
	sqliteTimeout  = 30 * time.Second
	sqliteBusyTime = 5000
)

type Storage struct {
	Path string
}

type ImportStats struct {
	Blocks     int64
	Bytes      int64
	Lines      int64
	HTTPEvents int64
	Malformed  int64
	Rotation   int64
	EmptyLines int64
}

func NewStorage(path string) *Storage {
	return &Storage{Path: path}
}

// Encode untrusted text as hexadecimal SQL data.
// Never interpolate raw HTTP fields into SQL.
func sqlText(value string) string {
	return "CAST(X'" +
		hex.EncodeToString([]byte(value)) +
		"' AS TEXT)"
}

func sqlBlob(value []byte) string {
	return "X'" + hex.EncodeToString(value) + "'"
}

func sqlBool(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Storage) execute(
	ctx context.Context,
	query string,
) ([]byte, error) {

	ctx, cancel := context.WithTimeout(
		ctx, sqliteTimeout,
	)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"/usr/local/bin/sqlite3",
		"-batch",
		"-bail",
		"-json",
		"-init", "/dev/null",
		s.Path,
	)

	var input strings.Builder

	fmt.Fprintf(
		&input,
		".timeout %d\n",
		sqliteBusyTime,
	)

	input.WriteString(
		"PRAGMA synchronous=FULL;\n",
	)
	input.WriteString(
		"PRAGMA foreign_keys=ON;\n",
	)

	input.WriteString(query)
	input.WriteByte('\n')

	cmd.Stdin = strings.NewReader(input.String())

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	output, err := cmd.Output()

	if err != nil {
		return nil, fmt.Errorf(
			"sqlite execution failed: %w: %s",
			err,
			strings.TrimSpace(stderr.String()),
		)
	}

	return output, nil
}

func (s *Storage) queryReadOnly(
	ctx context.Context,
	query string,
) ([]byte, error) {

	ctx, cancel := context.WithTimeout(
		ctx, sqliteTimeout,
	)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"/usr/local/bin/sqlite3",
		"-batch",
		"-bail",
		"-readonly",
		"-json",
		"-init", "/dev/null",
		s.Path,
	)

	var input strings.Builder

	fmt.Fprintf(
		&input,
		".timeout %d\n",
		sqliteBusyTime,
	)

	input.WriteString("PRAGMA query_only=ON;\n")
	input.WriteString(query)
	input.WriteByte('\n')

	cmd.Stdin = strings.NewReader(input.String())

	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	output, err := cmd.Output()

	if err != nil {
		return nil, fmt.Errorf(
			"sqlite read-only query failed: %w: %s",
			err,
			strings.TrimSpace(stderr.String()),
		)
	}

	return output, nil
}

func (s *Storage) LoadCursor(
	ctx context.Context,
	source string,
	inode uint64,
) (StreamCursor, error) {

	cursor := StreamCursor{
		Source: source,
		Inode:  inode,
	}

	query := fmt.Sprintf(`
SELECT
    next_offset,
    tail_offset,
    hex(tail) AS tail_hex
FROM stream_checkpoints
WHERE source = %s
  AND inode = %d;
`, sqlText(source), inode)

	output, err := s.execute(ctx, query)
	if err != nil {
		return cursor, err
	}

	if len(bytes.TrimSpace(output)) == 0 {
		return cursor, nil
	}

	var rows []struct {
		NextOffset int64  `json:"next_offset"`
		TailOffset int64  `json:"tail_offset"`
		TailHex    string `json:"tail_hex"`
	}

	if err := json.Unmarshal(output, &rows); err != nil {
		return cursor, err
	}

	if len(rows) == 0 {
		return cursor, nil
	}

	if len(rows) != 1 {
		return cursor, fmt.Errorf(
			"unexpected checkpoint row count",
		)
	}

	tail, err := hex.DecodeString(rows[0].TailHex)
	if err != nil {
		return cursor, err
	}

	cursor.NextOffset = rows[0].NextOffset
	cursor.TailOffset = rows[0].TailOffset
	cursor.Tail = tail

	if cursor.NextOffset < 0 ||
		cursor.TailOffset < 0 ||
		cursor.TailOffset > cursor.NextOffset ||
		cursor.NextOffset-cursor.TailOffset !=
			int64(len(cursor.Tail)) ||
		len(cursor.Tail) > maxLineBytes {

		return cursor, fmt.Errorf(
			"invalid persisted cursor",
		)
	}

	return cursor, nil
}

func (s *Storage) CheckBlock(
	ctx context.Context,
	block RawBlock,
	hash string,
) (bool, error) {

	query := fmt.Sprintf(`
SELECT block_size, sha256
FROM imported_blocks
WHERE source = %s
  AND inode = %d
  AND block_offset = %d;
`, sqlText(block.Source),
		block.Inode,
		block.Offset)

	output, err := s.execute(ctx, query)
	if err != nil {
		return false, err
	}

	if len(bytes.TrimSpace(output)) == 0 {
		return false, nil
	}

	var rows []struct {
		Size int64  `json:"block_size"`
		Hash string `json:"sha256"`
	}

	if err := json.Unmarshal(output, &rows); err != nil {
		return false, err
	}

	if len(rows) == 0 {
		return false, nil
	}

	if len(rows) != 1 {
		return false, fmt.Errorf(
			"unexpected imported block row count",
		)
	}

	if rows[0].Size != block.Size ||
		rows[0].Hash != hash {

		return false, fmt.Errorf(
			"imported block integrity conflict: %s",
			block.Path,
		)
	}

	return true, nil
}
func (s *Storage) CommitBlock(
	ctx context.Context,
	block RawBlock,
	hash string,
	cursor StreamCursor,
	events []HTTPEvent,
	stats ImportStats,
) error {

	if cursor.Source != block.Source ||
		cursor.Inode != block.Inode ||
		cursor.NextOffset != block.Offset+block.Size {
		return fmt.Errorf("invalid commit cursor")
	}

	if cursor.TailOffset < 0 ||
		cursor.TailOffset > cursor.NextOffset ||
		cursor.NextOffset-cursor.TailOffset !=
			int64(len(cursor.Tail)) ||
		len(cursor.Tail) > maxLineBytes {
		return fmt.Errorf("invalid commit tail")
	}

	decodedHash, err := hex.DecodeString(hash)
	if err != nil || len(decodedHash) != 32 {
		return fmt.Errorf("invalid block SHA256")
	}

	if stats.Blocks != 1 ||
		stats.Bytes != block.Size ||
		stats.HTTPEvents != int64(len(events)) ||
		stats.Lines != stats.HTTPEvents+
			stats.Malformed+
			stats.Rotation+
			stats.EmptyLines {
		return fmt.Errorf("invalid import statistics")
	}

	now := time.Now().UTC().Unix()

	var query strings.Builder

	query.WriteString("BEGIN IMMEDIATE;\n")

	// Reject duplicate block commits.
	fmt.Fprintf(&query, `
INSERT INTO imported_blocks (
    source,
    inode,
    block_offset,
    block_size,
    sha256,
    imported_at
) VALUES (%s, %d, %d, %d, %s, %d);
`,
		sqlText(block.Source),
		block.Inode,
		block.Offset,
		block.Size,
		sqlText(hash),
		now,
	)

	// Validate the previous checkpoint inside the transaction.
	query.WriteString(`
CREATE TEMP TABLE commit_guard (
    valid INTEGER NOT NULL CHECK (valid = 1)
);
`)

	fmt.Fprintf(&query, `
INSERT INTO commit_guard(valid)
SELECT CASE WHEN COALESCE(
    (
        SELECT next_offset
        FROM stream_checkpoints
        WHERE source = %s AND inode = %d
    ), 0
) = %d THEN 1 ELSE 0 END;
`,
		sqlText(block.Source),
		block.Inode,
		block.Offset,
	)

	for _, event := range events {

		if event.Source != block.Source ||
			event.Inode != block.Inode ||
			event.LineOffset < 0 ||
			event.LineOffset >= cursor.TailOffset {
			return fmt.Errorf("invalid event identity")
		}

		fmt.Fprintf(&query, `
INSERT INTO http_events (
    source,
    inode,
    line_offset,
    timestamp,
    vhost,
    client_ip,
    method,
    path,
    protocol,
    status,
    response_bytes,
    referer,
    user_agent,
    has_query,
    auth_failure,
    imported_at
) VALUES (
    %s, %d, %d, %d,
    %s, %s, %s, %s,
    %s, %d, %d, %s,
    %s, %d, %d, %d
);
`,
			sqlText(event.Source),
			event.Inode,
			event.LineOffset,
			event.Timestamp.Unix(),
			sqlText(event.VHost),
			sqlText(event.ClientIP),
			sqlText(event.Method),
			sqlText(event.Path),
			sqlText(event.Protocol),
			event.Status,
			event.Bytes,
			sqlText(event.Referer),
			sqlText(event.UserAgent),
			sqlBool(event.HasQuery),
			sqlBool(event.IsAuthFailure()),
			now,
		)
	}

	fmt.Fprintf(&query, `
INSERT INTO stream_checkpoints (
    source,
    inode,
    next_offset,
    tail_offset,
    tail,
    updated_at
) VALUES (%s, %d, %d, %d, %s, %d)
ON CONFLICT(source, inode) DO UPDATE SET
    next_offset = excluded.next_offset,
    tail_offset = excluded.tail_offset,
    tail = excluded.tail,
    updated_at = excluded.updated_at;
`,
		sqlText(cursor.Source),
		cursor.Inode,
		cursor.NextOffset,
		cursor.TailOffset,
		sqlBlob(cursor.Tail),
		now,
	)

	fmt.Fprintf(&query, `
INSERT INTO import_statistics (
    source,
    blocks,
    bytes,
    lines,
    http_events,
    malformed,
    rotation,
    empty_lines,
    updated_at
) VALUES (
    %s, %d, %d, %d, %d, %d, %d, %d, %d
)
ON CONFLICT(source) DO UPDATE SET
    blocks = blocks + excluded.blocks,
    bytes = bytes + excluded.bytes,
    lines = lines + excluded.lines,
    http_events = http_events + excluded.http_events,
    malformed = malformed + excluded.malformed,
    rotation = rotation + excluded.rotation,
    empty_lines = empty_lines + excluded.empty_lines,
    updated_at = excluded.updated_at;
`,
		sqlText(block.Source),
		stats.Blocks,
		stats.Bytes,
		stats.Lines,
		stats.HTTPEvents,
		stats.Malformed,
		stats.Rotation,
		stats.EmptyLines,
		now,
	)

	query.WriteString("COMMIT;\n")

	_, err = s.execute(ctx, query.String())

	return err
}

type BlockKey struct {
	Source string
	Inode  uint64
	Offset int64
}

type BlockRecord struct {
	Size int64
	Hash string
}

type BlockManifest map[BlockKey]BlockRecord

func (s *Storage) LoadManifest(
	ctx context.Context,
) (BlockManifest, error) {

	manifest := make(BlockManifest)

	output, err := s.execute(ctx, `
SELECT source, inode, block_offset,
       block_size, sha256
FROM imported_blocks;
`)
	if err != nil {
		return nil, err
	}

	if len(bytes.TrimSpace(output)) == 0 {
		return manifest, nil
	}

	var rows []struct {
		Source string `json:"source"`
		Inode  uint64 `json:"inode"`
		Offset int64  `json:"block_offset"`
		Size   int64  `json:"block_size"`
		Hash   string `json:"sha256"`
	}

	if err := json.Unmarshal(output, &rows); err != nil {
		return nil, err
	}

	for _, row := range rows {

		decoded, err := hex.DecodeString(row.Hash)

		if err != nil ||
			len(decoded) != 32 ||
			row.Hash != strings.ToLower(row.Hash) ||
			row.Inode == 0 ||
			row.Offset < 0 ||
			row.Size <= 0 ||
			row.Size > maxBlockBytes ||
			(row.Source != "access" &&
				row.Source != "netwatch" &&
				row.Source != "error") {

			return nil, fmt.Errorf(
				"invalid persisted block record: %s/%d/%d",
				row.Source,
				row.Inode,
				row.Offset,
			)
		}

		key := BlockKey{
			Source: row.Source,
			Inode:  row.Inode,
			Offset: row.Offset,
		}

		if _, exists := manifest[key]; exists {
			return nil, fmt.Errorf(
				"duplicate manifest record: %+v", key,
			)
		}

		manifest[key] = BlockRecord{
			Size: row.Size,
			Hash: row.Hash,
		}
	}

	return manifest, nil
}

func (m BlockManifest) CheckBlock(
	block RawBlock,
	hash string,
) (bool, error) {

	key := BlockKey{
		Source: block.Source,
		Inode:  block.Inode,
		Offset: block.Offset,
	}

	record, exists := m[key]

	if !exists {
		return false, nil
	}

	if record.Size != block.Size ||
		record.Hash != hash {

		return false, fmt.Errorf(
			"imported block integrity conflict: %s",
			block.Path,
		)
	}

	return true, nil
}
