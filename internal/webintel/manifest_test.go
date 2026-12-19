package webintel

import (
	"strings"
	"testing"
)

func TestManifestCheckBlock(t *testing.T) {
	hash := strings.Repeat("a", 64)

	block := RawBlock{
		Source: "access",
		Inode:  12345,
		Offset: 0,
		Size:   256,
		Path:   "test.raw",
	}

	manifest := BlockManifest{
		BlockKey{
			Source: block.Source,
			Inode:  block.Inode,
			Offset: block.Offset,
		}: BlockRecord{
			Size: block.Size,
			Hash: hash,
		},
	}

	t.Run("valid block", func(t *testing.T) {
		ok, err := manifest.CheckBlock(block, hash)
		if err != nil || !ok {
			t.Fatalf("expected valid block: %v", err)
		}
	})

	t.Run("modified hash", func(t *testing.T) {
		ok, err := manifest.CheckBlock(
			block, strings.Repeat("b", 64),
		)
		if err == nil || ok {
			t.Fatal("expected integrity conflict")
		}
	})

	t.Run("modified size", func(t *testing.T) {
		modified := block
		modified.Size++

		ok, err := manifest.CheckBlock(modified, hash)
		if err == nil || ok {
			t.Fatal("expected size conflict")
		}
	})

	t.Run("missing block", func(t *testing.T) {
		missing := block
		missing.Offset = 256

		ok, err := manifest.CheckBlock(missing, hash)
		if err != nil || ok {
			t.Fatal("expected missing block")
		}
	})

	t.Run("different inode", func(t *testing.T) {
		modified := block
		modified.Inode++

		ok, err := manifest.CheckBlock(modified, hash)
		if err != nil || ok {
			t.Fatal("expected different stream")
		}
	})

	t.Run("different source", func(t *testing.T) {
		modified := block
		modified.Source = "netwatch"

		ok, err := manifest.CheckBlock(modified, hash)
		if err != nil || ok {
			t.Fatal("expected different source")
		}
	})
}
