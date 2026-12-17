// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scan runs Trivy against immutable images in a background worker.
package scan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Image holds one verified image manifest, never an index. Repo and Name locate
// its blobs. Only the manifest digest identifies the findings.
type Image struct {
	Repo         core.RepoID
	Name, Digest string
	Manifest     []byte
}

// Source persists scan jobs and findings for all OCI repositories.
type Source struct {
	db             *store.DB
	cacheDir       string
	fetch          func(context.Context, Image, string, int64) (io.ReadCloser, error)
	wake           chan struct{}
	failedAttempts expvar.Int
	worker         sync.Mutex
}

// Keep only the latest job (digest, revision) and last successful result per
// digest. A newer DB supersedes even a running job. Within one revision ready_at
// is the claim expiry or retry time, NULL after success. All times are Unix ns.
var schema = store.Schema{Owner: "scan", Migrations: []string{`
CREATE TABLE scan_image (
	digest TEXT PRIMARY KEY,
	repo TEXT NOT NULL,
	name TEXT NOT NULL,
	manifest BLOB NOT NULL,
	revision INTEGER NOT NULL DEFAULT 0,
	claim INTEGER NOT NULL DEFAULT 0,
	ready_at INTEGER DEFAULT 0,
	result_revision INTEGER NOT NULL DEFAULT 0,
	findings BLOB
) STRICT;
CREATE INDEX scan_ready ON scan_image(revision, ready_at);
CREATE TABLE scan_state (gen INTEGER NOT NULL) STRICT;
INSERT INTO scan_state VALUES (0);
`, `
ALTER TABLE scan_image ADD COLUMN queued_at INTEGER;
UPDATE scan_image SET queued_at=unixepoch()*1000000000 WHERE ready_at IS NOT NULL;
CREATE INDEX scan_queued ON scan_image(queued_at) WHERE queued_at IS NOT NULL;
`}}

// New uses an operator-maintained Trivy cache. Run waits for a usable DB
// if it has not been provisioned yet. Only Run calls fetch.
func New(ctx context.Context, db *store.DB, cacheDir string, fetch func(context.Context, Image, string, int64) (io.ReadCloser, error)) (*Source, error) {
	if cacheDir == "" || fetch == nil {
		return nil, errors.New("scan: need Trivy cache directory and blob fetcher")
	}
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	return &Source{db: db, cacheDir: cacheDir, fetch: fetch, wake: make(chan struct{}, 1)}, nil
}

// Enqueue durably schedules img, including rescans when the database changes.
// A repeated pull cannot reset a claim or bypass retry backoff.
func (s *Source) Enqueue(ctx context.Context, img Image) error {
	if _, err := parseManifest(img); err != nil {
		return err
	}
	err := s.db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO scan_image(digest,repo,name,manifest,queued_at) VALUES (?,?,?,?,?)
			ON CONFLICT(digest) DO UPDATE SET repo=excluded.repo, name=excluded.name,
			manifest=excluded.manifest
			WHERE repo != excluded.repo OR name != excluded.name OR length(manifest)=0`, img.Digest, img.Repo, img.Name, img.Manifest, time.Now().UnixNano())
		return err
	})
	if err == nil {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
	return err
}

// Lookup reads only local database metadata and published results. AsOf is
// the oldest Trivy DB revision represented in the answer.
func (s *Source) Lookup(ctx context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	meta, metaErr := s.metadata()
	fresh := metaErr == nil && time.Now().Before(meta.NextUpdate)
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	err := s.db.Read(ctx, func(tx store.Tx) error {
		if err := tx.QueryRow(`SELECT gen FROM scan_state`).Scan(&fs.Gen); err != nil {
			return err
		}
		for i, v := range vs {
			digest := v.Digest
			if digest == "" {
				digest = v.Version
			}
			f := &fs.ByVersion[i]
			var revision int64
			var data []byte
			err := tx.QueryRow(`SELECT result_revision,findings FROM scan_image WHERE digest=? AND findings IS NOT NULL`, digest).Scan(&revision, &data)
			if errors.Is(err, sql.ErrNoRows) {
				f.State = core.Pending
				continue
			}
			if err != nil {
				return err
			}
			if err := json.Unmarshal(data, &f.Findings); err != nil {
				return err
			}
			at := time.Unix(0, revision).UTC()
			if fs.AsOf.IsZero() || at.Before(fs.AsOf) {
				fs.AsOf = at
			}
			f.State = core.Complete
			if !fresh || !meta.UpdatedAt.Equal(at) {
				f.State = core.Stale
			}
		}
		return nil
	})
	return fs, err
}

const (
	lease = 6 * time.Minute
	retry = time.Minute
)

var errShutdown = errors.New("scan: worker stopped")

type job struct {
	Image
	revision, claim int64
	refresh         bool
}

// An expired DB may provide initial findings but cannot replace known ones.
func (s *Source) take(ctx context.Context, meta metadata) (job, error) {
	j := job{revision: meta.UpdatedAt.UnixNano()}
	err := s.db.Write(ctx, func(tx store.Tx) error {
		now := time.Now()
		err := tx.QueryRow(`UPDATE scan_image SET revision=?1, claim=claim+1, ready_at=?3, queued_at=coalesce(queued_at,?5)
			WHERE digest=coalesce(
				(SELECT digest FROM scan_image WHERE length(manifest)>0 AND revision < ?1 AND (?4 OR result_revision=0)
					ORDER BY revision LIMIT 1),
				(SELECT digest FROM scan_image WHERE length(manifest)>0 AND revision=?1 AND ready_at <= ?2 AND (?4 OR result_revision=0)
					ORDER BY ready_at LIMIT 1))
			RETURNING digest,repo,name,manifest,claim,result_revision!=0`,
			j.revision, now.UnixNano(), now.Add(lease).UnixNano(), now.Before(meta.NextUpdate), meta.refreshQueuedAt().UnixNano()).
			Scan(&j.Digest, &j.Repo, &j.Name, &j.Manifest, &j.claim, &j.refresh)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	return j, err
}

// finish fences both successes and failures. A delayed response cannot
// overwrite another worker's findings or postpone its retry.
func (s *Source) finish(ctx context.Context, j job, results []core.Finding, scanErr error) error {
	data, err := json.Marshal(results)
	if err != nil {
		return err
	}
	return s.db.Write(ctx, func(tx store.Tx) error {
		const owned = ` WHERE digest=?1 AND revision=?2 AND claim=?3 AND ready_at > ?4`
		now := time.Now()
		if scanErr != nil {
			next := now.Add(retry)
			if errors.Is(scanErr, errShutdown) {
				next = now
			}
			_, err := tx.Exec(`UPDATE scan_image SET ready_at=?5, claim=claim+1`+owned, j.Digest, j.revision, j.claim, now.UnixNano(), next.UnixNano())
			return err
		}
		r, err := tx.Exec(`UPDATE scan_image SET findings=?5, result_revision=revision, ready_at=NULL, queued_at=NULL`+owned, j.Digest, j.revision, j.claim, now.UnixNano(), data)
		if err != nil {
			return err
		}
		n, err := r.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		_, err = tx.Exec(`UPDATE scan_state SET gen=gen+1`)
		return err
	})
}

// Run drains the persistent queue until canceled. An interrupted process
// leaves its job claimable again at lease expiry.
func (s *Source) Run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		more, err := s.work(ctx)
		if err != nil && ctx.Err() == nil {
			slog.Warn("image scan", "error", err)
		}
		if more {
			continue
		}
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-tick.C:
		}
	}
}

// PauseForPurge excludes background downloads until the caller resumes the
// worker. A busy scanner returns nil so the user can retry later.
func (s *Source) PauseForPurge() func() {
	if !s.worker.TryLock() {
		return nil
	}
	return s.worker.Unlock
}

// ClearManifests prevents rescans from repopulating a purged cache. Keep
// published findings for policy and history. A new pull restores the manifest.
func ClearManifests(tx store.Tx) error {
	if _, err := tx.Exec("DELETE FROM scan_image WHERE findings IS NULL"); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE scan_image SET manifest=x'', queued_at=NULL")
	return err
}

func (s *Source) work(ctx context.Context) (bool, error) {
	s.worker.Lock()
	defer s.worker.Unlock()
	meta, err := s.metadata()
	if err != nil {
		return false, err
	}
	j, err := s.take(ctx, meta)
	if err != nil || j.Digest == "" {
		return false, err
	}
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	results, scanErr := s.scan(runCtx, j.Image)
	if scanErr == nil {
		current, err := s.metadata()
		if err != nil || !current.UpdatedAt.Equal(meta.UpdatedAt) {
			scanErr = errors.New("Trivy DB changed during scan")
		} else if j.refresh && !time.Now().Before(current.NextUpdate) {
			scanErr = errors.New("Trivy DB expired during refresh")
		}
	}
	if ctx.Err() != nil {
		scanErr = errShutdown
	} else if scanErr != nil {
		s.failedAttempts.Add(1)
	}
	finishCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	if err := s.finish(finishCtx, j, results, scanErr); err != nil {
		return false, err
	}
	if scanErr != nil {
		return true, fmt.Errorf("%s: %w", j.Digest, scanErr)
	}
	return true, nil
}
