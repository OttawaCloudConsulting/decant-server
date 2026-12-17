// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package cache_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type stopped struct {
	db, root string
}

func (s stopped) path(body string) string {
	d := strings.TrimPrefix(imageSum(body), "sha256:")
	return filepath.Join(s.root, "sha256", d[:2], d)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func stoppedCache(t *testing.T, orphans ...string) stopped {
	t.Helper()
	ctx := t.Context()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	must(t, err)
	s := stopped{filepath.Join(dir, "db ?#"), filepath.Join(dir, "blobs")}
	db, err := store.Open(ctx, store.Config{Path: s.db})
	must(t, err)
	f := &fixture{fakeServer: newFakeServer(t), blobs: s.root, db: db}
	f.c = f.open(t, f.srv.URL, 0)
	id, err := f.c.CatalogID(ctx)
	must(t, err)
	must(t, f.files.Bind(s.db, id))
	for _, name := range []string{"one", "two"} {
		digest := imageSum("shared")
		f.put(t, "v2/"+name+"/blobs/"+digest, "", []byte("shared"))
		_, err := f.c.ImageBlob(ctx, repo, name, digest, 6)
		must(t, err)
	}
	f.put(t, "metadata", "", []byte("shared"))
	_, err = f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "metadata"})
	must(t, err)
	must(t, db.Close())
	must(t, f.files.Close())
	for _, body := range orphans {
		must(t, os.WriteFile(s.path(body), []byte(body), 0600))
	}
	return s
}

func (s stopped) preview(t *testing.T) cache.ReclaimReport {
	t.Helper()
	r, err := cache.Reclaim(t.Context(), s.db, s.root, "")
	must(t, err)
	if r.Preview == "" || r.Removed != 0 || r.ReclaimedBytes != 0 {
		t.Fatalf("expected preview, got %+v", r)
	}
	return r
}

func (s stopped) refuse(t *testing.T, token string) {
	t.Helper()
	if r, err := cache.Reclaim(t.Context(), s.db, s.root, token); err == nil || r.Removed != 0 {
		t.Fatalf("expected refusal, got %+v, %v", r, err)
	}
}

func TestReclaim(t *testing.T) {
	s := stoppedCache(t, "first", "second")
	stage := filepath.Join(s.root, "staging", "blob-partial")
	other := filepath.Join(s.root, "other")
	for _, p := range []string{stage, other} {
		must(t, os.WriteFile(p, []byte("keep"), 0600))
	}
	preview := s.preview(t)
	if preview.ReferencedFiles != 1 || preview.ReferencedBytes != 6 || preview.ReclaimableBytes != 11 || len(preview.Orphans) != 2 {
		t.Fatal(preview)
	}
	for _, body := range []string{"first", "second"} {
		data, err := os.ReadFile(s.path(body))
		if err != nil || string(data) != body {
			t.Fatalf("preview changed %s", body)
		}
	}
	got, err := cache.Reclaim(t.Context(), s.db, s.root, preview.Preview)
	must(t, err)
	if got.Removed != 2 || got.ReclaimedBytes != 11 {
		t.Fatal(got)
	}
	s.refuse(t, preview.Preview)
	got, err = cache.Reclaim(t.Context(), s.db, s.root, s.preview(t).Preview)
	must(t, err)
	if got.Removed != 0 || got.ReclaimedBytes != 0 {
		t.Fatal(got)
	}
	for path, want := range map[string]string{stage: "keep", other: "keep", s.path("shared"): "shared"} {
		b, err := os.ReadFile(path)
		if err != nil || string(b) != want {
			t.Fatalf("%s changed: %v", path, err)
		}
	}
}

func TestReclaimInterrupted(t *testing.T) {
	s := stoppedCache(t, "first", "second")
	preview := s.preview(t)
	must(t, os.Remove(s.path("first")))
	s.refuse(t, preview.Preview)
	next := s.preview(t)
	if next.ReclaimableBytes != 6 {
		t.Fatal(next)
	}
	got, err := cache.Reclaim(t.Context(), s.db, s.root, next.Preview)
	must(t, err)
	if got.Removed != 1 || got.ReclaimedBytes != 6 {
		t.Fatal(got)
	}
}

func TestReclaimRequiresExclusivePair(t *testing.T) {
	s := stoppedCache(t, "first")
	token := s.preview(t).Preview
	wrong := stoppedCache(t)
	wrong.root = s.root
	wrong.refuse(t, "")
	wrong.refuse(t, token)
	data, err := os.ReadFile(s.db)
	must(t, err)
	must(t, os.WriteFile(wrong.db, data, 0600))
	wrong.refuse(t, "")
	alias := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(filepath.Dir(s.root), alias))
	stopped{s.db, filepath.Join(alias, "blobs")}.refuse(t, token)
	stopped{filepath.Join(alias, filepath.Base(s.db)), s.root}.refuse(t, token)
	live, err := blobfs.New(s.root)
	must(t, err)
	s.refuse(t, token)
	must(t, live.Close())
	offline, err := blobfs.LockOffline(s.root)
	must(t, err)
	defer offline.Close()
	if _, err := blobfs.New(s.root); err == nil {
		t.Fatal("store opened during cleanup")
	}
	s.refuse(t, token)
}

func TestReclaimUnsafeOrStale(t *testing.T) {
	for name, change := range map[string]func(*testing.T, stopped){
		"added": func(t *testing.T, s stopped) { must(t, os.WriteFile(s.path("new"), []byte("new"), 0600)) },
		"replaced": func(t *testing.T, s stopped) {
			must(t, os.Rename(s.path("second"), s.db+".old"))
			must(t, os.WriteFile(s.path("second"), []byte("second"), 0600))
		},
		"corrupt": func(t *testing.T, s stopped) { must(t, os.WriteFile(s.path("second"), []byte("broken"), 0600)) },
		"link":    func(t *testing.T, s stopped) { must(t, os.Link(s.path("second"), s.db+".link")) },
		"symlink": func(t *testing.T, s stopped) { must(t, os.Symlink(s.db, filepath.Join(s.root, "link"))) },
		"missing": func(t *testing.T, s stopped) { must(t, os.Remove(s.path("shared"))) },
		"journal": func(t *testing.T, s stopped) { must(t, os.WriteFile(s.db+"-wal", nil, 0600)) },
		"marker":  func(t *testing.T, s stopped) { must(t, os.Remove(filepath.Join(s.root, ".decant-catalog"))) },
	} {
		t.Run(name, func(t *testing.T) {
			s := stoppedCache(t, "first", "second")
			token := s.preview(t).Preview
			change(t, s)
			s.refuse(t, token)
			for _, body := range []string{"first", "second"} {
				_, err := os.Stat(s.path(body))
				must(t, err)
			}
		})
	}
}

func TestReclaimRechecksReferences(t *testing.T) {
	for _, query := range []string{
		"UPDATE cache_metadata SET blob = ?, size = 5",
		"INSERT INTO cache_image_parent(repo,image,kind,consumer,credential_or_source,blob,manifest,size,expires_at) VALUES ('r','image',1,'user','c','sha256:'||?,'" + imageSum("shared") + "',5,1)",
		"UPDATE cache_artifact SET blob = 'invalid'",
		"CREATE TABLE cache_future(blob TEXT)",
		"DROP TABLE cache_artifact; CREATE VIEW cache_artifact AS SELECT blob, size FROM cache_metadata",
		"UPDATE schema_version SET version = 999 WHERE owner = 'cache'",
	} {
		t.Run(query, func(t *testing.T) {
			s := stoppedCache(t, "first")
			token := s.preview(t).Preview
			db, err := store.Open(t.Context(), store.Config{Path: s.db})
			must(t, err)
			must(t, db.Write(t.Context(), func(tx store.Tx) error {
				var args []any
				if strings.Contains(query, "?") {
					args = append(args, filepath.Base(s.path("first")))
				}
				_, err := tx.Exec(query, args...)
				return err
			}))
			must(t, db.Close())
			s.refuse(t, token)
			if strings.HasPrefix(query, "UPDATE cache_metadata") {
				if s.preview(t).ReclaimableBytes != 0 {
					t.Fatal("new reference ignored")
				}
			} else {
				s.refuse(t, "")
			}
		})
	}
}
