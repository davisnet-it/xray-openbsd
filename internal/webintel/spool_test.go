package webintel

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func newTestCursor() StreamCursor {
	return StreamCursor{
		Source: "access",
		Inode:  12345,
	}
}

func newTestBlock(offset int64, data string) RawBlock {
	return RawBlock{
		Source: "access",
		Inode:  12345,
		Offset: offset,
		Size:   int64(len(data)),
	}
}

func TestCompleteLines(t *testing.T) {
	data := "first\nsecond\nthird\n"

	lines, next, err := appendBlock(
		newTestCursor(),
		newTestBlock(0, data),
		[]byte(data),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}

	expected := []int64{0, 6, 13}

	for i, line := range lines {
		if line.Offset != expected[i] {
			t.Fatalf("invalid offset: %+v", line)
		}
	}

	if next.NextOffset != int64(len(data)) ||
		len(next.Tail) != 0 ||
		next.TailOffset != next.NextOffset {
		t.Fatalf("invalid cursor: %+v", next)
	}
}

func TestFragmentedLine(t *testing.T) {
	first := "hello\npart"
	second := "ial\nworld\n"

	lines, cursor, err := appendBlock(
		newTestCursor(),
		newTestBlock(0, first),
		[]byte(first),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(lines) != 1 ||
		lines[0].Data != "hello" ||
		string(cursor.Tail) != "part" ||
		cursor.TailOffset != 6 {
		t.Fatalf("invalid first block: %+v", cursor)
	}

	lines, cursor, err = appendBlock(
		cursor,
		newTestBlock(int64(len(first)), second),
		[]byte(second),
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(lines) != 2 ||
		lines[0].Data != "partial" ||
		lines[0].Offset != 6 ||
		lines[1].Data != "world" ||
		lines[1].Offset != 14 {
		t.Fatalf("invalid reconstructed lines: %+v", lines)
	}

	if len(cursor.Tail) != 0 {
		t.Fatal("unexpected remaining tail")
	}
}

func TestEverySplitPosition(t *testing.T) {
	data := `www.example.com 192.0.2.1 - - [06/Dec/2026:00:19:27 +0100] "GET / HTTP/1.1" 200 6156 "" "TestAgent"` + "\n"

	for split := 1; split < len(data); split++ {
		t.Run(fmt.Sprintf("split_%d", split), func(t *testing.T) {
			first := data[:split]
			second := data[split:]

			lines, cursor, err := appendBlock(
				newTestCursor(),
				newTestBlock(0, first),
				[]byte(first),
			)

			if err != nil {
				t.Fatal(err)
			}

			if len(lines) != 0 {
				t.Fatal("premature line emission")
			}

			lines, cursor, err = appendBlock(
				cursor,
				newTestBlock(int64(split), second),
				[]byte(second),
			)

			if err != nil {
				t.Fatal(err)
			}

			if len(lines) != 1 ||
				lines[0].Data != strings.TrimSuffix(data, "\n") ||
				lines[0].Offset != 0 ||
				len(cursor.Tail) != 0 {
				t.Fatal("line reconstruction failed")
			}

			event, err := parseHTTPLine(
				lines[0].Source, lines[0].Data,
			)

			if err != nil || event.Status != 200 {
				t.Fatalf("parser failed: %v", err)
			}
		})
	}
}

func TestMultipleFragments(t *testing.T) {
	fragments := []string{"abc", "def", "ghi", "\n"}

	cursor := newTestCursor()
	var result []RawLine

	for _, data := range fragments {
		lines, next, err := appendBlock(
			cursor,
			newTestBlock(cursor.NextOffset, data),
			[]byte(data),
		)

		if err != nil {
			t.Fatal(err)
		}

		result = append(result, lines...)
		cursor = next
	}

	if len(result) != 1 ||
		result[0].Data != "abcdefghi" ||
		result[0].Offset != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestStreamGap(t *testing.T) {
	cursor := newTestCursor()

	_, _, err := appendBlock(
		cursor,
		newTestBlock(100, "test\n"),
		[]byte("test\n"),
	)

	if err == nil {
		t.Fatal("stream gap accepted")
	}
}

func TestStreamOverlap(t *testing.T) {
	data := "test\n"

	_, cursor, err := appendBlock(
		newTestCursor(),
		newTestBlock(0, data),
		[]byte(data),
	)

	if err != nil {
		t.Fatal(err)
	}

	_, _, err = appendBlock(
		cursor,
		newTestBlock(0, data),
		[]byte(data),
	)

	if err == nil {
		t.Fatal("overlapping block accepted")
	}
}

func TestStreamIdentityMismatch(t *testing.T) {
	block := newTestBlock(0, "test\n")
	block.Inode = 99999

	_, _, err := appendBlock(
		newTestCursor(),
		block,
		[]byte("test\n"),
	)

	if err == nil {
		t.Fatal("incorrect inode accepted")
	}
}

func TestBlockSizeMismatch(t *testing.T) {
	block := newTestBlock(0, "test\n")
	block.Size++

	_, _, err := appendBlock(
		newTestCursor(),
		block,
		[]byte("test\n"),
	)

	if err == nil {
		t.Fatal("incorrect block size accepted")
	}
}

func TestOversizedLine(t *testing.T) {
	first := strings.Repeat("x", maxLineBytes)

	_, cursor, err := appendBlock(
		newTestCursor(),
		newTestBlock(0, first),
		[]byte(first),
	)

	if err != nil {
		t.Fatal(err)
	}

	_, _, err = appendBlock(
		cursor,
		newTestBlock(cursor.NextOffset, "x\n"),
		[]byte("x\n"),
	)

	if err == nil {
		t.Fatal("oversized line accepted")
	}
}

func TestScanBlocks(t *testing.T) {
	dir := t.TempDir()

	names := []string{
		"netwatch-200-00000000000000000000.raw",
		"access-100-00000000000000000005.raw",
		"access-100-00000000000000000000.raw",
		".tmp.receiver",
	}

	for _, name := range names {
		err := os.WriteFile(
			filepath.Join(dir, name),
			[]byte("test\n"),
			0600,
		)

		if err != nil {
			t.Fatal(err)
		}
	}

	blocks, err := scanBlocks(dir)
	if err != nil {
		t.Fatal(err)
	}

	var actual []string

	for _, block := range blocks {
		actual = append(actual, filepath.Base(block.Path))
	}

	expected := []string{
		names[2],
		names[1],
		names[0],
	}

	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("incorrect ordering: %v", actual)
	}
}

func TestUnexpectedSpoolFile(t *testing.T) {
	dir := t.TempDir()

	err := os.WriteFile(
		filepath.Join(dir, "invalid.raw"),
		[]byte("test\n"),
		0600,
	)

	if err != nil {
		t.Fatal(err)
	}

	if _, err := scanBlocks(dir); err == nil {
		t.Fatal("unexpected file accepted")
	}
}

func TestReadBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.raw")

	data := "test\n"

	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}

	block := newTestBlock(0, data)
	block.Path = path

	result, err := readBlock(block)

	if err != nil || string(result) != data {
		t.Fatalf("read failed: %v", err)
	}

	block.Size++

	if _, err := readBlock(block); err == nil {
		t.Fatal("incorrect file size accepted")
	}
}

func TestReadBlockRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	data := "synthetic log\n"
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	block := newTestBlock(0, data)
	block.Path = link
	if _, err := readBlock(block); err == nil {
		t.Fatal("readBlock followed a symbolic link")
	}
}
