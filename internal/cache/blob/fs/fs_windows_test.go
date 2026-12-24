// SPDX-License-Identifier: AGPL-3.0-or-later

package fs_test

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T, s *blobfs.Store, body string) blob.Digest {
	t.Helper()
	w, err := s.Stage(t.Context())
	must(t, err)
	_, err = w.Write([]byte(body))
	must(t, err)
	d, err := w.Commit(t.Context())
	must(t, err)
	return d
}

func TestSecondOpenLeavesStagingIntact(t *testing.T) {
	root := t.TempDir()
	s, err := blobfs.New(root)
	must(t, err)
	defer s.Close()
	w, err := s.Stage(t.Context())
	must(t, err)
	if _, err := blobfs.New(root); err == nil {
		t.Fatal("second store opened a live directory")
	}
	if err := w.Abort(); err != nil {
		t.Fatalf("second open disturbed staging: %v", err)
	}
}

func TestCommitWhileTheSameBlobIsRead(t *testing.T) {
	root := t.TempDir()
	s, err := blobfs.New(root)
	must(t, err)
	defer s.Close()
	d := commit(t, s, "package")
	r, err := s.Open(t.Context(), d)
	must(t, err)
	defer r.Close()
	if again := commit(t, s, "package"); again != d {
		t.Errorf("second commit = %s, want %s", again, d)
	}
	if body, err := io.ReadAll(r); err != nil || string(body) != "package" {
		t.Errorf("open reader got %q, %v", body, err)
	}
	if left, _ := os.ReadDir(filepath.Join(root, "staging")); len(left) != 0 {
		t.Errorf("staging holds %v", left)
	}
}

func TestPurge(t *testing.T) {
	root, database := filepath.Join(t.TempDir(), "blobs"), filepath.Join(t.TempDir(), "desktop.db")
	must(t, os.WriteFile(database, []byte("db"), 0o600))
	s, err := blobfs.New(root)
	must(t, err)
	defer s.Close()
	must(t, s.Bind(database, "catalog"))
	must(t, s.Bind(database, "catalog"))
	if err := s.Bind(database, "other"); err == nil {
		t.Error("bound the directory to a second catalog")
	}
	d := commit(t, s, "package")
	index := filepath.Join(root, "sha256")

	// A junction, a hard link, a damaged blob and a stray file must all survive.
	outside := t.TempDir()
	target := filepath.Join(outside, "bb"+strings.Repeat("b", 62))
	must(t, os.WriteFile(target, []byte("outside"), 0o600))
	must(t, os.Remove(filepath.Join(index, "bb")))
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(index, "bb"), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	linked := filepath.Join(index, "cc", strings.Repeat("c", 64))
	must(t, os.Link(target, linked))
	damaged := filepath.Join(index, "dd", strings.Repeat("d", 64))
	must(t, os.WriteFile(damaged, []byte("damaged"), 0o600))
	stray := filepath.Join(index, "aa", "stray")
	must(t, os.WriteFile(stray, []byte("stray"), 0o600))

	// The hard link counts here, unlike on Unix, where the directory scan can see the link count.
	if got, err := s.Usage(t.Context()); err != nil || got != 21 {
		t.Errorf("Usage = %d, %v, want 21", got, err)
	}
	never := func() error { t.Error("reset ran"); return nil }
	copied := filepath.Join(t.TempDir(), "copy.db")
	must(t, os.WriteFile(copied, []byte("db"), 0o600))
	if _, err := s.Purge(t.Context(), copied, "catalog", never); err == nil {
		t.Error("purged with a copied database")
	}
	failed := errors.New("reset failed")
	if _, err := s.Purge(t.Context(), database, "catalog", func() error { return failed }); !errors.Is(err, failed) {
		t.Errorf("Purge = %v, want the reset's error", err)
	}
	r, err := s.Open(t.Context(), d)
	if err != nil {
		t.Fatalf("a failed reset lost a blob: %v", err)
	}
	r.Close()

	got, err := s.Purge(t.Context(), database, "catalog", func() error { return nil })
	if err != nil || got.RemovedBytes != 7 || got.Skipped != 3 {
		t.Errorf("Purge = %+v, %v, want 7 bytes removed and 3 skipped", got, err)
	}
	if _, err := s.Open(t.Context(), d); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("purged blob: %v", err)
	}
	for _, path := range []string{target, linked, damaged, stray} {
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
	commit(t, s, "package")
}
