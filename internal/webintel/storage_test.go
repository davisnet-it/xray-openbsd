package webintel

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newTestStorage(t *testing.T) *Storage {
	t.Helper()

	path := filepath.Join(t.TempDir(), "test.db")

	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(
		"/usr/local/bin/sqlite3",
		"-batch",
		"-bail",
		"-init", "/dev/null",
		path,
	)

	cmd.Stdin = strings.NewReader(string(schema))

	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("schema initialization: %v: %s",
			err, output)
	}

	return NewStorage(path)
}

func testBlockHash(data string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
}

func testImportData(
	t *testing.T,
) (RawBlock, string, StreamCursor, []HTTPEvent, ImportStats) {

	t.Helper()

	data := `www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 200 6156 "" "TestAgent"` + "\n"

	block := newTestBlock(0, data)

	lines, cursor, err := appendBlock(
		newTestCursor(), block, []byte(data),
	)

	if err != nil {
		t.Fatal(err)
	}

	var events []HTTPEvent

	for _, line := range lines {
		event, err := parseHTTPLine(
			line.Source, line.Data,
		)

		if err != nil {
			t.Fatal(err)
		}

		event.Inode = line.Inode
		event.LineOffset = line.Offset

		events = append(events, event)
	}

	stats := ImportStats{
		Blocks:     1,
		Bytes:      block.Size,
		Lines:      int64(len(lines)),
		HTTPEvents: int64(len(events)),
	}

	return block, testBlockHash(data),
		cursor, events, stats
}

func assertStorageCount(
	t *testing.T,
	s *Storage,
	table string,
	expected int,
) {
	t.Helper()

	output, err := s.execute(
		context.Background(),
		fmt.Sprintf(
			"SELECT count(*) AS n FROM %s;", table,
		),
	)

	if err != nil {
		t.Fatal(err)
	}

	want := fmt.Sprintf(`[{"n":%d}]`, expected)

	if strings.TrimSpace(string(output)) != want {
		t.Fatalf(
			"%s: expected %s, got %s",
			table, want, output,
		)
	}
}

func TestStorageEmptyCursor(t *testing.T) {
	s := newTestStorage(t)

	cursor, err := s.LoadCursor(
		context.Background(), "access", 12345,
	)

	if err != nil {
		t.Fatal(err)
	}

	if cursor.NextOffset != 0 ||
		cursor.TailOffset != 0 ||
		len(cursor.Tail) != 0 {
		t.Fatalf("invalid initial cursor: %+v", cursor)
	}
}

func TestStorageCommit(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	block, hash, cursor, events, stats :=
		testImportData(t)

	err := s.CommitBlock(
		ctx, block, hash, cursor, events, stats,
	)

	if err != nil {
		t.Fatal(err)
	}

	assertStorageCount(t, s, "http_events", 1)
	assertStorageCount(t, s, "imported_blocks", 1)
	assertStorageCount(t, s, "stream_checkpoints", 1)
	assertStorageCount(t, s, "import_statistics", 1)

	saved, err := s.LoadCursor(
		ctx, block.Source, block.Inode,
	)

	if err != nil {
		t.Fatal(err)
	}

	if saved.NextOffset != cursor.NextOffset ||
		saved.TailOffset != cursor.TailOffset ||
		string(saved.Tail) != string(cursor.Tail) {
		t.Fatalf("incorrect saved cursor: %+v", saved)
	}

	exists, err := s.CheckBlock(ctx, block, hash)

	if err != nil || !exists {
		t.Fatalf("block verification failed: %v", err)
	}
}

func TestStorageDuplicateCommit(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	block, hash, cursor, events, stats :=
		testImportData(t)

	if err := s.CommitBlock(
		ctx, block, hash, cursor, events, stats,
	); err != nil {
		t.Fatal(err)
	}

	if err := s.CommitBlock(
		ctx, block, hash, cursor, events, stats,
	); err == nil {
		t.Fatal("duplicate commit accepted")
	}

	assertStorageCount(t, s, "http_events", 1)
	assertStorageCount(t, s, "imported_blocks", 1)

	output, err := s.execute(ctx, `
SELECT blocks, http_events
FROM import_statistics
WHERE source = 'access';
`)

	if err != nil {
		t.Fatal(err)
	}

	if strings.TrimSpace(string(output)) !=
		`[{"blocks":1,"http_events":1}]` {
		t.Fatalf("statistics duplicated: %s", output)
	}
}

func TestStorageHashConflict(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	block, hash, cursor, events, stats :=
		testImportData(t)

	if err := s.CommitBlock(
		ctx, block, hash, cursor, events, stats,
	); err != nil {
		t.Fatal(err)
	}

	wrongHash := testBlockHash("different data")

	if _, err := s.CheckBlock(
		ctx, block, wrongHash,
	); err == nil {
		t.Fatal("hash conflict accepted")
	}
}

func TestStorageRollback(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	block, hash, cursor, events, stats :=
		testImportData(t)

	// Force a database constraint violation.
	events[0].Status = 999

	err := s.CommitBlock(
		ctx, block, hash, cursor, events, stats,
	)

	if err == nil {
		t.Fatal("invalid HTTP status accepted")
	}

	assertStorageCount(t, s, "http_events", 0)
	assertStorageCount(t, s, "imported_blocks", 0)
	assertStorageCount(t, s, "stream_checkpoints", 0)
	assertStorageCount(t, s, "import_statistics", 0)
}

func TestStorageCheckpointGuard(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	data := "partial"

	block := newTestBlock(100, data)

	cursor := StreamCursor{
		Source:     block.Source,
		Inode:      block.Inode,
		NextOffset: 107,
		TailOffset: 100,
		Tail:       []byte(data),
	}

	stats := ImportStats{
		Blocks: 1,
		Bytes:  block.Size,
	}

	err := s.CommitBlock(
		ctx,
		block,
		testBlockHash(data),
		cursor,
		nil,
		stats,
	)

	if err == nil {
		t.Fatal("checkpoint gap accepted")
	}

	assertStorageCount(t, s, "imported_blocks", 0)
	assertStorageCount(t, s, "stream_checkpoints", 0)
}

func TestStoragePersistentTail(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	first := `www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET /`

	second := ` HTTP/1.1" 200 6156 "" "TestAgent"` + "\n"

	block := newTestBlock(0, first)

	lines, cursor, err := appendBlock(
		newTestCursor(), block, []byte(first),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(lines) != 0 {
		t.Fatal("incomplete line emitted")
	}

	stats := ImportStats{
		Blocks: 1,
		Bytes:  block.Size,
	}

	if err := s.CommitBlock(
		ctx,
		block,
		testBlockHash(first),
		cursor,
		nil,
		stats,
	); err != nil {
		t.Fatal(err)
	}

	// Simulate importer restart.
	s = NewStorage(s.Path)

	cursor, err = s.LoadCursor(
		ctx, block.Source, block.Inode,
	)

	if err != nil {
		t.Fatal(err)
	}

	if string(cursor.Tail) != first {
		t.Fatal("persisted tail lost")
	}

	block = newTestBlock(cursor.NextOffset, second)

	lines, cursor, err = appendBlock(
		cursor, block, []byte(second),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(lines) != 1 || lines[0].Offset != 0 {
		t.Fatal("persistent line reconstruction failed")
	}

	event, err := parseHTTPLine(
		lines[0].Source, lines[0].Data,
	)

	if err != nil {
		t.Fatal(err)
	}

	event.Inode = lines[0].Inode
	event.LineOffset = lines[0].Offset

	stats = ImportStats{
		Blocks:     1,
		Bytes:      block.Size,
		Lines:      1,
		HTTPEvents: 1,
	}

	if err := s.CommitBlock(
		ctx,
		block,
		testBlockHash(second),
		cursor,
		[]HTTPEvent{event},
		stats,
	); err != nil {
		t.Fatal(err)
	}

	assertStorageCount(t, s, "http_events", 1)
	assertStorageCount(t, s, "imported_blocks", 2)
	assertStorageCount(t, s, "stream_checkpoints", 1)

	saved, err := s.LoadCursor(
		ctx, block.Source, block.Inode,
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(saved.Tail) != 0 ||
		saved.NextOffset != int64(len(first)+len(second)) {
		t.Fatalf("invalid final checkpoint: %+v", saved)
	}
}

func TestStorageSQLInjection(t *testing.T) {
	s := newTestStorage(t)
	ctx := context.Background()

	block, hash, cursor, events, stats :=
		testImportData(t)

	payload := `'; DROP TABLE http_events; --`

	events[0].UserAgent = payload

	if err := s.CommitBlock(
		ctx, block, hash, cursor, events, stats,
	); err != nil {
		t.Fatal(err)
	}

	assertStorageCount(t, s, "http_events", 1)

	output, err := s.execute(ctx, `
SELECT hex(user_agent) AS value
FROM http_events;
`)

	if err != nil {
		t.Fatal(err)
	}

	expected := fmt.Sprintf(
		`[{"value":"%s"}]`,
		strings.ToUpper(fmt.Sprintf("%x", payload)),
	)

	if strings.TrimSpace(string(output)) != expected {
		t.Fatalf("payload incorrectly stored: %s", output)
	}
}
