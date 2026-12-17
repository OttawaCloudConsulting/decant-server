// SPDX-License-Identifier: AGPL-3.0-or-later

package findings

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Coverage stores the constituent image digests, so the next lookup sees new
// scan results even for an index or chart that has not been pulled again.
type Coverage struct {
	db      *store.DB
	scanner Source
}

func NewCoverage(ctx context.Context, db *store.DB, scanner Source) (*Coverage, error) {
	err := db.Migrate(ctx, store.Schema{Owner: "findings", Migrations: []string{`
CREATE TABLE findings_coverage (
	digest TEXT PRIMARY KEY,
	children TEXT NOT NULL,
	incomplete INTEGER NOT NULL
) STRICT, WITHOUT ROWID`}})
	if err != nil {
		return nil, err
	}
	return &Coverage{db, scanner}, nil
}

const readCoverage = `SELECT children, incomplete FROM findings_coverage WHERE digest = ?`

// Track records a flattened set of leaf manifests. For charts, the caller
// keys the set by both chart content and resolved references, since tags move.
func (c *Coverage) Track(ctx context.Context, digest string, children []string, incomplete bool) error {
	if !core.ValidOCIDigest(digest) {
		return fmt.Errorf("findings: invalid coverage digest %q", digest)
	}
	for _, d := range children {
		if d == digest || !core.ValidOCIDigest(d) {
			return fmt.Errorf("findings: invalid child digest %q for %s", d, digest)
		}
	}
	ds := append([]string{}, children...)
	slices.Sort(ds)
	b, err := json.Marshal(slices.Compact(ds))
	if err != nil {
		return err
	}
	match := func(tx store.Tx) error {
		var got string
		var missing bool
		if err := tx.QueryRow(readCoverage, digest).Scan(&got, &missing); err != nil {
			return err
		}
		if got != string(b) || missing != incomplete {
			return fmt.Errorf("findings: inconsistent coverage for %s", digest)
		}
		return nil
	}
	if err := c.db.Read(ctx, match); !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return c.db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO findings_coverage (digest, children, incomplete)
			VALUES (?, ?, ?) ON CONFLICT (digest) DO NOTHING`, digest, string(b), incomplete)
		if err != nil {
			return err
		}
		return match(tx)
	})
}

// Children reads the recorded leaf manifests without resolving the image.
// An untracked digest has no recorded children.
func (c *Coverage) Children(ctx context.Context, digest string) ([]string, error) {
	var children []string
	err := c.db.Read(ctx, func(tx store.Tx) error {
		_, err := coverageRow(tx, digest, &children)
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return children, err
}

func coverageRow(tx store.Tx, digest string, children *[]string) (bool, error) {
	var raw string
	var incomplete bool
	if err := tx.QueryRow(readCoverage, digest).Scan(&raw, &incomplete); err != nil {
		return false, err
	}
	return incomplete, json.Unmarshal([]byte(raw), children)
}

func (c *Coverage) Lookup(ctx context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	out := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	children := make([][]string, len(vs))
	err := c.db.Read(ctx, func(tx store.Tx) error {
		for i, v := range vs {
			d := cmp.Or(v.Digest, v.Version)
			if p.Ecosystem == core.Helm && v.Digest == "" {
				out.ByVersion[i].State = core.Unavailable
				continue
			}
			incomplete, err := coverageRow(tx, d, &children[i])
			switch {
			case errors.Is(err, sql.ErrNoRows):
				if p.Ecosystem == core.Helm {
					incomplete = true
				} else {
					children[i] = []string{d}
				}
			case err != nil:
				return err
			}
			out.ByVersion[i].State = core.Complete
			if incomplete {
				out.ByVersion[i].State = core.Unavailable
			}
		}
		return nil
	})
	if err != nil {
		return core.FindingSet{}, err
	}

	var leaves []core.VersionRef
	at := make(map[string]int)
	for _, ds := range children {
		for _, d := range ds {
			if _, ok := at[d]; !ok {
				at[d] = len(leaves)
				leaves = append(leaves, core.VersionRef{Version: d, Digest: d})
			}
		}
	}
	if len(leaves) == 0 {
		return out, nil
	}
	fs, err := c.scanner.Lookup(ctx, core.PackageRef{Ecosystem: core.OCI, Name: p.Name}, leaves)
	if err != nil {
		return core.FindingSet{}, err
	}
	if len(fs.ByVersion) != len(leaves) {
		return core.FindingSet{}, fmt.Errorf("findings: scanner returned %d results for %d manifests", len(fs.ByVersion), len(leaves))
	}
	for i, child := range fs.ByVersion {
		if child.State == 0 {
			return core.FindingSet{}, fmt.Errorf("findings: missing scan state for %s", leaves[i].Digest)
		}
	}
	out.Gen, out.AsOf = fs.Gen, fs.AsOf
	for i, ds := range children {
		v := &out.ByVersion[i]
		if len(ds) == 1 && v.State == core.Complete {
			*v = fs.ByVersion[at[ds[0]]]
			continue
		}
		type key struct {
			id    string
			class core.FindingClass
		}
		seen := make(map[key]int)
		for _, d := range ds {
			child := fs.ByVersion[at[d]]
			v.State = max(v.State, child.State)
			for _, f := range child.Findings {
				k := key{f.ID, f.Class}
				if j, ok := seen[k]; !ok {
					seen[k] = len(v.Findings)
					v.Findings = append(v.Findings, f)
				} else if f.Severity > v.Findings[j].Severity {
					v.Findings[j] = f
				}
			}
		}
	}
	return out, nil
}
