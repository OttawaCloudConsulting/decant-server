// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package cache

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type BlobSize struct {
	Digest string `json:"digest"`
	Bytes  int64  `json:"bytes"`
}

type SizeMismatch struct {
	BlobSize
	CatalogBytes int64 `json:"catalog_bytes"`
}

type InventoryReport struct {
	CatalogBytes     int64          `json:"catalog_bytes"`
	ReferencedFiles  int            `json:"referenced_files"`
	ReferencedBytes  int64          `json:"referenced_bytes"`
	Missing          []BlobSize     `json:"missing"`
	SizeMismatches   []SizeMismatch `json:"size_mismatches"`
	Orphans          []BlobSize     `json:"orphans"`
	ReclaimableBytes int64          `json:"reclaimable_bytes"`
	blobfs.OtherFiles
}

// Inventory reconciles both catalogs with a stopped file store. It measures file
// lengths without reading blob contents. Missing entries carry their catalog sizes.
func Inventory(ctx context.Context, database, root string) (InventoryReport, error) {
	var report InventoryReport
	err := store.ReadOffline(ctx, database, func(tx store.Tx) (err error) {
		report, err = inventory(tx, root, blobfs.WalkBlobs)
		return err
	})
	return report, err
}

func inventory(tx store.Tx, root string, walk func(string, func(blob.Digest, int64)) (blobfs.OtherFiles, error)) (InventoryReport, error) {
	refs := make(map[blob.Digest]int64)
	report := InventoryReport{Missing: []BlobSize{}, Orphans: []BlobSize{}, SizeMismatches: []SizeMismatch{}}
	err := func() error {
		rows, err := tx.Query(`SELECT blob, size FROM cache_artifact
			UNION ALL SELECT blob, size FROM cache_metadata`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var digest string
			var size int64
			if err := rows.Scan(&digest, &size); err != nil {
				return err
			}
			d, err := blob.ParseDigest(digest)
			if err != nil || d.String() != digest || size < 0 {
				return fmt.Errorf("cache: invalid catalog entry for %q", digest)
			}
			if prev, ok := refs[d]; ok {
				if prev != size {
					return fmt.Errorf("cache: conflicting sizes for %s", digest)
				}
				continue
			}
			if size > math.MaxInt64-report.CatalogBytes {
				return fmt.Errorf("cache: catalog byte count overflows int64")
			}
			refs[d] = size
			report.CatalogBytes += size
		}
		return rows.Err()
	}()
	if err != nil {
		return InventoryReport{}, err
	}
	report.OtherFiles, err = walk(root, func(d blob.Digest, size int64) {
		expected, ok := refs[d]
		if !ok {
			report.Orphans = append(report.Orphans, BlobSize{d.String(), size})
			report.ReclaimableBytes += size
			return
		}
		delete(refs, d)
		report.ReferencedFiles++
		report.ReferencedBytes += size
		if size != expected {
			report.SizeMismatches = append(report.SizeMismatches, SizeMismatch{BlobSize{d.String(), size}, expected})
		}
	})
	if err != nil {
		return InventoryReport{}, err
	}
	for d, size := range refs {
		report.Missing = append(report.Missing, BlobSize{d.String(), size})
	}
	slices.SortFunc(report.Missing, func(a, b BlobSize) int { return cmp.Compare(a.Digest, b.Digest) })
	return report, nil
}
