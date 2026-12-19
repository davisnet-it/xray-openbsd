package webintel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func writeTestBlock(
	t *testing.T,
	dir, source string,
	inode uint64,
	offset int64,
	data string,
) string {

	t.Helper()

	name := fmt.Sprintf(
		"%s-%d-%020d.raw",
		source, inode, offset,
	)

	path := filepath.Join(dir, name)

	if err := os.WriteFile(
		path, []byte(data), 0600,
	); err != nil {
		t.Fatal(err)
	}

	return path
}

func testHTTPLine() string {
	return `www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 200 6156 "" "TestAgent"` + "\n"
}

func TestImporterEndToEnd(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	line := testHTTPLine()
	split := len(line) / 2

	writeTestBlock(
		t, dir, "access", 12345, 0,
		line[:split],
	)

	writeTestBlock(
		t, dir, "access", 12345, int64(split),
		line[split:],
	)

	importer := NewImporter(dir, s)

	result, err := importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Scanned != 2 ||
		result.Imported != 2 ||
		result.HTTPEvents != 1 ||
		result.Bytes != int64(len(line)) ||
		result.Malformed != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 1)
	assertStorageCount(t, s, "imported_blocks", 2)
}

func TestImporterIdempotence(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	writeTestBlock(
		t, dir, "access", 12345, 0,
		testHTTPLine(),
	)

	importer := NewImporter(dir, s)

	if _, err := importer.Run(ctx); err != nil {
		t.Fatal(err)
	}

	result, err := importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Imported != 0 ||
		result.Skipped != 1 ||
		result.HTTPEvents != 0 {
		t.Fatalf("duplicate import: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 1)
	assertStorageCount(t, s, "imported_blocks", 1)
}

func TestImporterIncremental(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	line := testHTTPLine()

	writeTestBlock(
		t, dir, "access", 12345, 0, line,
	)

	importer := NewImporter(dir, s)

	if _, err := importer.Run(ctx); err != nil {
		t.Fatal(err)
	}

	writeTestBlock(
		t, dir, "access", 12345,
		int64(len(line)), line,
	)

	// Simulate importer restart.
	importer = NewImporter(
		dir, NewStorage(s.Path),
	)

	result, err := importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Imported != 1 ||
		result.Skipped != 1 ||
		result.HTTPEvents != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 2)
	assertStorageCount(t, s, "imported_blocks", 2)
}

func TestImporterRestartWithTail(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	line := testHTTPLine()
	split := len(line) / 2

	writeTestBlock(
		t, dir, "access", 12345, 0,
		line[:split],
	)

	importer := NewImporter(dir, s)

	result, err := importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Imported != 1 ||
		result.HTTPEvents != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 0)

	writeTestBlock(
		t, dir, "access", 12345,
		int64(split), line[split:],
	)

	importer = NewImporter(
		dir, NewStorage(s.Path),
	)

	result, err = importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Imported != 1 ||
		result.Skipped != 1 ||
		result.HTTPEvents != 1 {
		t.Fatalf("tail recovery failed: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 1)
}

func TestImporterModifiedBlock(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	line := testHTTPLine()

	path := writeTestBlock(
		t, dir, "access", 12345, 0, line,
	)

	importer := NewImporter(dir, s)

	if _, err := importer.Run(ctx); err != nil {
		t.Fatal(err)
	}

	// Modify content without changing its size.
	data := []byte(line)
	data[0] = 'X'

	if err := os.WriteFile(
		path, data, 0600,
	); err != nil {
		t.Fatal(err)
	}

	if _, err := importer.Run(ctx); err == nil {
		t.Fatal("modified block accepted")
	}

	assertStorageCount(t, s, "http_events", 1)
	assertStorageCount(t, s, "imported_blocks", 1)
}

func TestImporterGap(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	writeTestBlock(
		t, dir, "access", 12345, 100,
		testHTTPLine(),
	)

	importer := NewImporter(dir, s)

	if _, err := importer.Run(ctx); err == nil {
		t.Fatal("stream gap accepted")
	}

	assertStorageCount(t, s, "http_events", 0)
	assertStorageCount(t, s, "imported_blocks", 0)
	assertStorageCount(t, s, "stream_checkpoints", 0)
}

func TestImporterMixedLines(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	data := testHTTPLine() +
		"invalid HTTP line\n" +
		"\n" +
		"2026-12-05T23:00:01.219Z web-example newsyslog[40155]: logfile turned over\n"

	writeTestBlock(
		t, dir, "access", 12345, 0, data,
	)

	importer := NewImporter(dir, s)

	result, err := importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Lines != 4 ||
		result.HTTPEvents != 1 ||
		result.Malformed != 1 ||
		result.EmptyLines != 1 ||
		result.Rotation != 1 {
		t.Fatalf("incorrect classification: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 1)
}

func TestImporterMultipleSources(t *testing.T) {
	s := newTestStorage(t)
	dir := t.TempDir()
	ctx := context.Background()

	writeTestBlock(
		t, dir, "access", 12345, 0,
		testHTTPLine(),
	)

	writeTestBlock(
		t, dir, "netwatch", 12345, 0,
		testHTTPLine(),
	)

	writeTestBlock(
		t, dir, "error", 12345, 0,
		"synthetic error log\n",
	)

	importer := NewImporter(dir, s)

	result, err := importer.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if result.Scanned != 3 ||
		result.Imported != 2 ||
		result.Deferred != 1 ||
		result.HTTPEvents != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}

	assertStorageCount(t, s, "http_events", 2)
	assertStorageCount(t, s, "stream_checkpoints", 2)
	assertStorageCount(t, s, "imported_blocks", 2)
}
