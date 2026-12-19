package webintel

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"syscall"
)

const (
	incomingDir   = "/var/db/xray-ingest/incoming"
	maxBlockBytes = 65536
)

var blockPattern = regexp.MustCompile(
	`^(access|netwatch|error)-([0-9]+)-([0-9]{20})\.raw$`,
)

type RawBlock struct {
	Path   string
	Source string
	Inode  uint64
	Offset int64
	Size   int64
}

type RawLine struct {
	Source string
	Inode  uint64
	Offset int64
	Data   string
}

type StreamCursor struct {
	Source     string
	Inode      uint64
	NextOffset int64
	TailOffset int64
	Tail       []byte
}

func scanBlocks(dir string) ([]RawBlock, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var blocks []RawBlock

	for _, entry := range entries {
		name := entry.Name()

		// Receiver temporary files are not committed.
		if len(name) >= 5 && name[:5] == ".tmp." {
			continue
		}

		m := blockPattern.FindStringSubmatch(name)
		if m == nil {
			return nil, fmt.Errorf(
				"unexpected incoming file: %s", name,
			)
		}

		inode, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil || inode == 0 {
			return nil, fmt.Errorf(
				"invalid inode: %s", name,
			)
		}

		offset, err := strconv.ParseInt(m[3], 10, 64)
		if err != nil || offset < 0 {
			return nil, fmt.Errorf(
				"invalid offset: %s", name,
			)
		}

		info, err := entry.Info()
		if err != nil {
			return nil, err
		}

		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf(
				"not a regular file: %s", name,
			)
		}

		if info.Size() <= 0 ||
			info.Size() > maxBlockBytes {
			return nil, fmt.Errorf(
				"invalid block size: %s", name,
			)
		}

		blocks = append(blocks, RawBlock{
			Path:   filepath.Join(dir, name),
			Source: m[1],
			Inode:  inode,
			Offset: offset,
			Size:   info.Size(),
		})
	}

	sort.Slice(blocks, func(i, j int) bool {
		a, b := blocks[i], blocks[j]

		if a.Source != b.Source {
			return a.Source < b.Source
		}

		if a.Inode != b.Inode {
			return a.Inode < b.Inode
		}

		return a.Offset < b.Offset
	})

	return blocks, nil
}

func readBlock(block RawBlock) ([]byte, error) {
	f, err := os.OpenFile(block.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() != block.Size || block.Size <= 0 || block.Size > maxBlockBytes {
		return nil, fmt.Errorf("invalid incoming block: %s", block.Path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBlockBytes+1))
	if err != nil {
		return nil, err
	}

	if int64(len(data)) != block.Size ||
		len(data) == 0 ||
		len(data) > maxBlockBytes {
		return nil, fmt.Errorf(
			"block size mismatch: %s", block.Path,
		)
	}

	return data, nil
}

func appendBlock(
	cursor StreamCursor,
	block RawBlock,
	data []byte,
) ([]RawLine, StreamCursor, error) {

	if cursor.Source != block.Source ||
		cursor.Inode != block.Inode {
		return nil, cursor, fmt.Errorf(
			"stream identity mismatch",
		)
	}

	if cursor.NextOffset < 0 ||
		cursor.TailOffset < 0 ||
		cursor.TailOffset > cursor.NextOffset ||
		cursor.NextOffset-cursor.TailOffset !=
			int64(len(cursor.Tail)) ||
		len(cursor.Tail) > maxLineBytes {
		return nil, cursor, fmt.Errorf(
			"invalid stream cursor",
		)
	}

	if block.Offset != cursor.NextOffset {
		return nil, cursor, fmt.Errorf(
			"stream discontinuity: expected=%d found=%d",
			cursor.NextOffset, block.Offset,
		)
	}

	if int64(len(data)) != block.Size ||
		len(data) == 0 ||
		len(data) > maxBlockBytes {
		return nil, cursor, fmt.Errorf(
			"invalid block data",
		)
	}

	if block.Offset > (1<<63-1)-block.Size {
		return nil, cursor, fmt.Errorf(
			"stream offset overflow",
		)
	}

	buffer := make(
		[]byte, 0, len(cursor.Tail)+len(data),
	)

	buffer = append(buffer, cursor.Tail...)
	buffer = append(buffer, data...)

	baseOffset := cursor.TailOffset
	position := 0

	var lines []RawLine

	for position < len(buffer) {
		index := bytes.IndexByte(
			buffer[position:], '\n',
		)

		if index < 0 {
			break
		}

		end := position + index

		if end-position > maxLineBytes {
			return nil, cursor, fmt.Errorf(
				"log line exceeds maximum size",
			)
		}

		lines = append(lines, RawLine{
			Source: block.Source,
			Inode:  block.Inode,
			Offset: baseOffset + int64(position),
			Data:   string(buffer[position:end]),
		})

		position = end + 1
	}

	tail := buffer[position:]

	if len(tail) > maxLineBytes {
		return nil, cursor, fmt.Errorf(
			"incomplete line exceeds maximum size",
		)
	}

	next := StreamCursor{
		Source:     cursor.Source,
		Inode:      cursor.Inode,
		NextOffset: block.Offset + block.Size,
		TailOffset: baseOffset + int64(position),
		Tail:       append([]byte(nil), tail...),
	}

	return lines, next, nil
}
