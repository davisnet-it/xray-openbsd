package webintel

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
)

type Importer struct {
	Incoming string
	Storage  *Storage
}

type ImportResult struct {
	Scanned    int64
	Imported   int64
	Skipped    int64
	Deferred   int64
	Bytes      int64
	Lines      int64
	HTTPEvents int64
	Malformed  int64
	Rotation   int64
	EmptyLines int64
}

type StreamKey struct {
	Source string
	Inode  uint64
}

func NewImporter(
	incoming string,
	storage *Storage,
) *Importer {

	return &Importer{
		Incoming: incoming,
		Storage:  storage,
	}
}

func (i *Importer) Run(
	ctx context.Context,
) (ImportResult, error) {

	var result ImportResult

	blocks, err := scanBlocks(i.Incoming)
	if err != nil {
		return result, fmt.Errorf(
			"scan incoming: %w", err,
		)
	}

	result.Scanned = int64(len(blocks))

	manifest, err := i.Storage.LoadManifest(ctx)
	if err != nil {
		return result, fmt.Errorf(
			"load block manifest: %w", err,
		)
	}

	cursors := make(map[StreamKey]StreamCursor)

	for _, block := range blocks {

		if err := ctx.Err(); err != nil {
			return result, err
		}

		// Error log parsing is not implemented yet.
		// Preserve raw blocks without advancing checkpoints.
		if block.Source == "error" {
			result.Deferred++
			continue
		}

		key := StreamKey{
			Source: block.Source,
			Inode:  block.Inode,
		}

		cursor, exists := cursors[key]

		if !exists {
			cursor, err = i.Storage.LoadCursor(
				ctx,
				block.Source,
				block.Inode,
			)

			if err != nil {
				return result, fmt.Errorf(
					"load cursor %s/%d: %w",
					block.Source,
					block.Inode,
					err,
				)
			}

			cursors[key] = cursor
		}

		data, err := readBlock(block)
		if err != nil {
			return result, err
		}

		hash := fmt.Sprintf(
			"%x", sha256.Sum256(data),
		)

		// Previously committed blocks must match
		// their persisted size and SHA256.
		if block.Offset < cursor.NextOffset {

			if block.Size >
				cursor.NextOffset-block.Offset {
				return result, fmt.Errorf(
					"block overlaps checkpoint: %s",
					block.Path,
				)
			}
			committed, err := manifest.CheckBlock(
				block, hash,
			)

			if err != nil {
				return result, err
			}

			if !committed {
				return result, fmt.Errorf(
					"checkpoint without block record: %s",
					block.Path,
				)
			}

			result.Skipped++
			continue
		}

		// Never silently advance over missing data.
		if block.Offset > cursor.NextOffset {
			return result, fmt.Errorf(
				"stream gap: source=%s inode=%d expected=%d found=%d",
				block.Source,
				block.Inode,
				cursor.NextOffset,
				block.Offset,
			)
		}

		lines, next, err := appendBlock(
			cursor, block, data,
		)

		if err != nil {
			return result, fmt.Errorf(
				"reassemble %s: %w",
				block.Path, err,
			)
		}

		stats := ImportStats{
			Blocks: 1,
			Bytes:  block.Size,
			Lines:  int64(len(lines)),
		}

		events := make(
			[]HTTPEvent, 0, len(lines),
		)

		for _, line := range lines {

			event, err := parseHTTPLine(
				line.Source, line.Data,
			)

			switch {

			case err == nil:

				event.Inode = line.Inode
				event.LineOffset = line.Offset

				events = append(events, event)
				stats.HTTPEvents++

			case errors.Is(err, ErrRotation):

				stats.Rotation++

			case errors.Is(err, ErrEmptyLine):

				stats.EmptyLines++

			case errors.Is(err, ErrMalformed):

				stats.Malformed++

				log.Printf(
					"malformed HTTP line: source=%s inode=%d offset=%d",
					line.Source,
					line.Inode,
					line.Offset,
				)

			default:

				return result, fmt.Errorf(
					"unexpected parser error: %w",
					err,
				)
			}
		}

		err = i.Storage.CommitBlock(
			ctx,
			block,
			hash,
			next,
			events,
			stats,
		)

		if err != nil {
			return result, fmt.Errorf(
				"commit %s: %w",
				block.Path, err,
			)
		}

		// Advance in-memory state only after commit.
		cursors[key] = next
		manifest[BlockKey{
			Source: block.Source,
			Inode:  block.Inode,
			Offset: block.Offset,
		}] = BlockRecord{
			Size: block.Size,
			Hash: hash,
		}

		result.Imported++
		result.Bytes += stats.Bytes
		result.Lines += stats.Lines
		result.HTTPEvents += stats.HTTPEvents
		result.Malformed += stats.Malformed
		result.Rotation += stats.Rotation
		result.EmptyLines += stats.EmptyLines
	}

	return result, nil
}
