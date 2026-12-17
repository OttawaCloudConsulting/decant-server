// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package fs_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
)

func TestWalkBlobsUnknownPaths(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "target")
	if err := os.WriteFile(target, []byte("external"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sha256/aa"), 0700); err != nil {
		t.Fatal(err)
	}
	first := "sha256/aa/" + strings.Repeat("a", 64)
	second := first[:len(first)-1] + "b"
	if err := os.Symlink(target, filepath.Join(root, first)); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, filepath.Join(root, second)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sha256/bb")); err != nil {
		t.Fatal(err)
	}
	wrongShard := "sha256/aa/" + strings.Repeat("b", 64)
	upper := "sha256/aa/AA" + strings.Repeat("C", 62)
	for _, name := range []string{wrongShard, upper, "stray"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	unexpected := func(d blob.Digest, size int64) { t.Errorf("unexpected blob %s, %d bytes", d, size) }
	got, err := blobfs.WalkBlobs(root, unexpected)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{upper, first, second, wrongShard, "sha256/bb", "stray"}
	if !slices.Equal(got.Unknown, want) || got.UnknownBytes != 15 {
		t.Errorf("other files = %+v, want %v with 15 bytes", got, want)
	}
	if _, err := blobfs.WalkBlobs(filepath.Join(root, "sha256/bb")+"/", unexpected); err == nil {
		t.Error("accepted symlink root")
	}
}

func TestUsage(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	root := filepath.Join(t.TempDir(), "cache")
	s, err := blobfs.New(root)
	check(err)
	defer s.Close()
	wantUsage := func(want int64) {
		t.Helper()
		if got, err := s.Usage(t.Context()); err != nil || got != want {
			t.Fatalf("Usage = %d, %v, want %d", got, err, want)
		}
	}
	wantUsage(0)
	w, err := s.Stage(t.Context())
	check(err)
	defer w.Abort()
	_, err = w.Write([]byte("package"))
	check(err)
	wantUsage(0)
	d, err := w.Commit(t.Context())
	check(err)

	index := filepath.Join(root, "sha256")
	outside := t.TempDir()
	target := filepath.Join(outside, strings.Repeat("b", 64))
	check(os.WriteFile(target, []byte("outside"), 0600))
	check(os.Remove(filepath.Join(index, "bb")))
	check(os.Symlink(outside, filepath.Join(index, "bb")))
	check(os.Symlink(target, filepath.Join(index, "aa", strings.Repeat("a", 64))))
	other := filepath.Join(outside, "other")
	check(os.WriteFile(other, []byte("linked"), 0600))
	check(os.Link(other, filepath.Join(index, "cc", strings.Repeat("c", 64))))
	check(os.WriteFile(filepath.Join(index, "aa", strings.Repeat("d", 64)), []byte("wrong shard"), 0600))
	wantUsage(7)

	// A purge can unlink a blob between listing the shard and reading its size.
	path := filepath.Join(index, d.String()[:2], d.String())
	staged := filepath.Join(root, "staging", "blob-temp")
	done := make(chan error, 1)
	go func() {
		for range 100 {
			if err := os.Rename(path, staged); err != nil {
				done <- err
				return
			}
			path, staged = staged, path
		}
		done <- nil
	}()
	for range 3 {
		if got, err := s.Usage(t.Context()); err != nil || got != 0 && got != 7 {
			t.Errorf("Usage during writes = %d, %v", got, err)
		}
	}
	check(<-done)
	wantUsage(7)

	check(os.RemoveAll(index))
	wantUsage(0)
	check(os.RemoveAll(root))
	wantUsage(0)
}
