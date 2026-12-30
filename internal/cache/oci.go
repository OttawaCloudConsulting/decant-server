// SPDX-License-Identifier: AGPL-3.0-or-later

package cache

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

var imageName = regexp.MustCompile(`^[a-z0-9]+(([./]|__?|-+)[a-z0-9]+)*$`)

func imageDigest(s string) (blob.Digest, error) {
	hex, ok := strings.CutPrefix(s, "sha256:")
	d, err := blob.ParseDigest(hex)
	if !ok || err != nil || d.String() != hex {
		return blob.Digest{}, fmt.Errorf("%w: invalid image digest %q", ErrIntegrity, s)
	}
	return d, nil
}

// PinManifest gives a cached tag response an immutable key. The tag may have
// moved since the read, so use the verified blob rather than copying its row.
func (c *Cache) PinManifest(ctx context.Context, repo core.RepoID, ref core.UpstreamRef, digest string, size int64) error {
	d, err := imageDigest(digest)
	if err != nil {
		return err
	}
	key := refKey(ref)
	err = c.db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO cache_metadata (repo, ref, gen, blob, size, etag, modified, header, checked_at)
			VALUES (?, ?, 1, ?, ?, '', '', '{}', ?)
			ON CONFLICT (repo, ref) DO NOTHING`, repo, key, d.String(), size, time.Now().UnixNano())
		return err
	})
	if err == nil {
		c.metaRows.invalidateKey(c.db, repo, key)
	}
	return err
}

// ImageBlob fills by digest so images in one repository share the verified bytes.
// A scan can call it without admitting a manifest for any consumer.
func (c *Cache) ImageBlob(ctx context.Context, repo core.RepoID, image, digest string, size int64) (Entry, error) {
	if !imageName.MatchString(image) || size < 0 {
		return Entry{}, fmt.Errorf("%w: invalid image name or blob size", ErrIntegrity)
	}
	d, err := imageDigest(digest)
	if err != nil {
		return Entry{}, err
	}
	at := adapter.Located{
		Source:    core.UpstreamRef{Path: "v2/" + image + "/blobs/" + digest},
		Integrity: core.Integrity{Algorithm: core.SHA256, Digest: d[:]},
	}
	e, err := c.fillVerified(ctx, repo, core.ArtifactKey("oci:"+digest), at, fillOptions{size: size})
	if err != nil {
		return Entry{}, err
	}
	// A catalog hit or a concurrent fill may have used another descriptor.
	if e.Blob != d || e.Size != size {
		return Entry{}, fmt.Errorf("%w: cached blob does not match %s (%d bytes)", ErrIntegrity, digest, size)
	}
	return e, nil
}

func credentialOrSource(consumer core.Consumer) (string, error) {
	switch consumer.Kind {
	case core.ConsumerAnonymous:
		if consumer.ID == core.AnonymousID && consumer.Credential == "" && consumer.Source.IsValid() {
			return consumer.Source.String(), nil
		}
	case core.ConsumerService, core.ConsumerUser:
		if consumer.ID != "" && consumer.ID != core.AnonymousID && consumer.Credential != "" {
			return string(consumer.Credential), nil
		}
	}
	return "", errors.New("cache: incomplete image consumer identity")
}

// ImageReference describes one edge from an admitted manifest. Indexes grant
// access to companion manifests only. Those manifests grant access to blobs.
// Both carry the platform digest whose policy governs the request.
type ImageReference struct {
	Size       int64
	Subject    string
	IsManifest bool
}

// AdmitImage replaces the references for a manifest the gateway admitted.
// The manifest can be served before any of the blobs have been fetched.
func (c *Cache) AdmitImage(ctx context.Context, repo core.RepoID, consumer core.Consumer, image, manifest string, refs map[string]ImageReference, until time.Time) error {
	scope, err := credentialOrSource(consumer)
	if err != nil {
		return err
	}
	if !imageName.MatchString(image) {
		return fmt.Errorf("%w: invalid image name", ErrIntegrity)
	}
	if _, err := imageDigest(manifest); err != nil {
		return err
	}
	for digest, ref := range refs {
		if _, err := imageDigest(digest); err != nil {
			return err
		}
		if ref.IsManifest || ref.Subject != "" {
			if _, err := imageDigest(ref.Subject); err != nil {
				return err
			}
		}
		if ref.Size < 0 {
			return fmt.Errorf("%w: negative blob size", ErrIntegrity)
		}
	}
	return c.db.Write(ctx, func(tx store.Tx) error {
		// Drain expired rows across all consumers without an unbounded cleanup on one pull.
		now := time.Now()
		if _, err := tx.Exec(`DELETE FROM cache_image_parent WHERE rowid IN (
			SELECT rowid FROM cache_image_parent WHERE expires_at <= ? ORDER BY expires_at LIMIT ?
		)`, now.UnixNano(), max(128, 2*len(refs))); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM cache_image_parent WHERE repo = ? AND image = ? AND kind = ?
			AND consumer = ? AND credential_or_source = ? AND manifest = ?`,
			repo, image, consumer.Kind, consumer.ID, scope, manifest); err != nil {
			return err
		}
		if !until.After(now) || len(refs) == 0 {
			return nil
		}
		insert, err := tx.Prepare(`INSERT INTO cache_image_parent
			(repo, image, kind, consumer, credential_or_source, blob, manifest, size, expires_at, subject, is_manifest)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		for digest, ref := range refs {
			if _, err := insert.ExecContext(ctx, repo, image, consumer.Kind, consumer.ID, scope, digest, manifest, ref.Size, until.UnixNano(), ref.Subject, ref.IsManifest); err != nil {
				return err
			}
		}
		return nil
	})
}

// ImageParent identifies an admitted manifest and the size it declared for the requested blob.
type ImageParent struct {
	Subject  string
	Cached   bool
	Manifest string
	Size     int64
}

// ImageParents returns unexpired candidates. The gateway must recheck a parent's
// current policy decision for this consumer before serving the blob.
func (c *Cache) ImageParents(ctx context.Context, repo core.RepoID, consumer core.Consumer, image, digest string, now time.Time) ([]ImageParent, error) {
	return c.imageParents(ctx, repo, consumer, image, digest, now, false)
}

// AttestationParents returns only index admissions, never ordinary blob grants.
func (c *Cache) AttestationParents(ctx context.Context, repo core.RepoID, consumer core.Consumer, image, digest string, now time.Time) ([]ImageParent, error) {
	return c.imageParents(ctx, repo, consumer, image, digest, now, true)
}

func (c *Cache) imageParents(ctx context.Context, repo core.RepoID, consumer core.Consumer, image, digest string, now time.Time, manifest bool) ([]ImageParent, error) {
	scope, err := credentialOrSource(consumer)
	if err != nil {
		return nil, err
	}
	var parents []ImageParent
	err = c.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT manifest, size, subject,
			EXISTS (SELECT 1 FROM cache_artifact WHERE repo = ? AND key = ?)
			FROM cache_image_parent
			WHERE repo = ? AND image = ? AND kind = ? AND consumer = ? AND credential_or_source = ?
			AND blob = ? AND is_manifest = ? AND expires_at > ? ORDER BY manifest`,
			repo, "oci:"+digest, repo, image, consumer.Kind, consumer.ID, scope, digest, manifest, now.UnixNano())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p ImageParent
			if err := rows.Scan(&p.Manifest, &p.Size, &p.Subject, &p.Cached); err != nil {
				return err
			}
			parents = append(parents, p)
		}
		return rows.Err()
	})
	return parents, err
}
