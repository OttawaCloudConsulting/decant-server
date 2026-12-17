// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package fs_test

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
)

func TestRecheckBeforeUnlink(t *testing.T) {
	for _, change := range []string{"root", "shard", "symlink", "hardlink", "file", "content"} {
		t.Run(change, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			root, err := filepath.EvalSymlinks(t.TempDir())
			check(err)
			body := []byte("orphan")
			d := blob.Digest(sha256.Sum256(body))
			shard := filepath.Join(root, "sha256", d.String()[:2])
			path := filepath.Join(shard, d.String())
			check(os.MkdirAll(shard, 0700))
			check(os.WriteFile(path, body, 0600))
			o, err := blobfs.LockOffline(root)
			check(err)
			defer o.Close()
			_, err = o.Walk(root, func(blob.Digest, int64) {})
			check(err)
			c, err := o.Check(d, int64(len(body)))
			check(err)
			old := filepath.Join(t.TempDir(), "old")
			switch change {
			case "root":
				check(os.Rename(root, old))
				check(os.Symlink(old, root))
			case "shard":
				check(os.Rename(shard, old))
				check(os.Symlink(old, shard))
			case "symlink":
				check(os.Rename(path, old))
				check(os.Symlink(old, path))
			case "hardlink":
				check(os.Link(path, old))
			case "file":
				check(os.Rename(path, old))
				check(os.WriteFile(path, body, 0600))
			case "content":
				check(os.WriteFile(path, []byte("change"), 0600))
			}
			if err := o.Remove(c); err == nil {
				t.Fatal("accepted a changed candidate")
			}
			_, err = os.Stat(path)
			check(err)
		})
	}
}

func TestSecondOpenLeavesStagingIntact(t *testing.T) {
	root := t.TempDir()
	s, err := blobfs.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	w, err := s.Stage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blobfs.New(root); err == nil {
		t.Fatal("second store opened a live directory")
	}
	if err := w.Abort(); err != nil {
		t.Fatalf("second open disturbed staging: %v", err)
	}
}
