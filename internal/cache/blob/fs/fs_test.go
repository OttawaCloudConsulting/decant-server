// SPDX-License-Identifier: AGPL-3.0-or-later

package fs_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
)

func TestBlobIsReadableOnlyAfterCommit(t *testing.T) {
	ctx := context.Background()
	s, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	content := []byte("tarball bytes")
	want := blob.Digest(sha256.Sum256(content))
	w, err := s.Stage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(content)
	if _, err := s.Open(ctx, want); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open before Commit: %v, want ErrNotExist", err)
	}
	d, err := w.Commit(ctx)
	if err != nil || d != want {
		t.Fatalf("Commit: digest %v, err %v; want %v", d, err, want)
	}
	r, err := s.Open(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got, _ := io.ReadAll(r); string(got) != string(content) {
		t.Errorf("Open read %q, want %q", got, content)
	}
	if err := w.Abort(); err != nil {
		t.Errorf("Abort after Commit: %v", err)
	}
}

func TestNewClearsAbandonedStaging(t *testing.T) {
	root := t.TempDir()
	s, err := blobfs.New(root)
	if err != nil {
		t.Fatal(err)
	}
	// A crash closes the staged file. Windows cannot delete one this process still holds open.
	if err := os.WriteFile(filepath.Join(root, "staging", "blob-abandoned"), []byte("half a tarball"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = blobfs.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	left, err := os.ReadDir(filepath.Join(root, "staging"))
	if err != nil || len(left) != 0 {
		t.Errorf("staging after New: %v, err %v; want empty", left, err)
	}
}
