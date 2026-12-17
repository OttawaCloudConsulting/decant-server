// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package cache

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type ReclaimReport struct {
	InventoryReport
	Preview        string `json:"preview,omitempty"`
	ReclaimedBytes int64  `json:"reclaimed_bytes"`
	Removed        int    `json:"removed"`
}

// Reclaim previews unless apply names a matching preview. The caller supplies
// no paths to remove. A partial result counts only successful unlinks.
func Reclaim(ctx context.Context, database, root, apply string) (ReclaimReport, error) {
	var report ReclaimReport
	root, err := blobfs.CleanPath(root)
	if err != nil {
		return report, err
	}
	database, err = blobfs.CleanPath(database)
	if err != nil {
		return report, err
	}
	if strings.HasPrefix(database, root+"/") {
		return report, errors.New("cache: database inside blob directory")
	}
	offline, err := blobfs.LockOffline(root)
	if err != nil {
		return report, err
	}
	defer offline.Close()
	db, err := store.LockOffline(database, apply != "")
	if err != nil {
		return report, err
	}
	defer db.Close()
	info, err := db.Stat()
	if err != nil {
		return report, err
	}
	err = store.ReadOffline(ctx, database, func(tx store.Tx) error {
		id, err := checkCatalog(tx)
		if err != nil {
			return err
		}
		if err := offline.Verify(database, info, id); err != nil {
			return err
		}
		report.InventoryReport, err = inventory(tx, root, offline.Walk)
		if err != nil {
			return err
		}
		if len(report.Missing)+len(report.SizeMismatches) > 0 {
			return errors.New("cache: missing or inconsistent referenced blobs")
		}
		if err := checkImageReferences(tx, report.Orphans); err != nil {
			return err
		}
		return report.reclaim(ctx, offline, info, database, apply)
	})
	return report, err
}

func (report *ReclaimReport) reclaim(ctx context.Context, offline *blobfs.Offline, info os.FileInfo, database, apply string) error {
	candidates := make([]blobfs.Candidate, len(report.Orphans))
	for i, orphan := range report.Orphans {
		if err := ctx.Err(); err != nil {
			return err
		}
		d, err := blob.ParseDigest(orphan.Digest)
		if err != nil {
			return err
		}
		candidates[i], err = offline.Check(d, orphan.Bytes)
		if err != nil {
			return err
		}
	}
	sum := sha256.New()
	sum.Write(offline.Fingerprint())
	if err := json.NewEncoder(sum).Encode(report.InventoryReport); err != nil {
		return err
	}
	token := fmt.Sprintf("%x", sum.Sum(nil))
	if apply == "" {
		report.Preview = token
		return nil
	}
	if apply != token {
		return errors.New("cache: stale preview, run a new preview")
	}
	for i, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := blobfs.CleanPath(database); err != nil {
			return err
		}
		current, err := store.CheckOffline(database)
		if err != nil || !os.SameFile(info, current) || current.Size() != info.Size() || current.ModTime() != info.ModTime() {
			return errors.New("cache: database changed")
		}
		if err := offline.Remove(candidate); err != nil {
			return err
		}
		report.Removed++
		report.ReclaimedBytes += report.Orphans[i].Bytes
	}
	return nil
}

func checkCatalog(tx store.Tx) (string, error) {
	var id string
	if err := tx.QueryRow(`SELECT id FROM cache_catalog WHERE
		(SELECT version FROM schema_version WHERE owner = 'cache') = ?
		AND (SELECT count(*) FROM cache_catalog) = 1
		AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE type IN ('table','view')
			AND lower(name) GLOB 'cache_*' AND (type != 'table' OR
				name NOT IN ('cache_metadata','cache_artifact','cache_catalog','cache_image_parent')))`,
		len(schema.Migrations)).Scan(&id); err != nil {
		return "", fmt.Errorf("cache: cannot verify catalog schema or identity: %w", err)
	}
	if d, err := blob.ParseDigest(id); err != nil || d.String() != id {
		return "", errors.New("cache: invalid catalog identity")
	}
	var result string
	if err := tx.QueryRow("PRAGMA quick_check").Scan(&result); err != nil {
		return "", err
	}
	if result != "ok" {
		return "", errors.New("cache: database failed quick_check")
	}
	return id, nil
}

// A manifest can authorize a layer before the first fill puts it in
// cache_artifact. Do not reclaim a file with an outstanding image reference.
func checkImageReferences(tx store.Tx, orphans []BlobSize) error {
	candidates := make(map[string]bool, len(orphans))
	for _, orphan := range orphans {
		candidates["sha256:"+orphan.Digest] = true
	}
	rows, err := tx.Query("SELECT blob, manifest, size FROM cache_image_parent")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var layer, manifest string
		var size int64
		if err := rows.Scan(&layer, &manifest, &size); err != nil {
			return err
		}
		for _, digest := range []string{layer, manifest} {
			if _, err := imageDigest(digest); err != nil || size < 0 || candidates[digest] {
				return fmt.Errorf("cache: unresolved image reference %q", digest)
			}
		}
	}
	return rows.Err()
}
