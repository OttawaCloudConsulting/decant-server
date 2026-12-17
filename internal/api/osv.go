// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
)

type osvWatchlist struct {
	Entries     []osv.CriticalAdvisory `json:"entries"`
	Unavailable []core.Ecosystem       `json:"unavailable,omitempty"`
	Stale       []core.Ecosystem       `json:"stale,omitempty"`
}

// The global top ten must be among the first ten of each configured export.
// Repositories can share an export, and multiple exports can carry the same OSV ID.
func packageWatchlist(ctx context.Context, repos map[core.RepoID]core.Ecosystem) (osvWatchlist, error) {
	const limit = 10
	out := osvWatchlist{Entries: []osv.CriticalAdvisory{}}
	for _, eco := range slices.Compact(slices.Sorted(maps.Values(repos))) {
		if eco == core.OCI || eco == core.Helm {
			continue
		}
		src, ok := findings.For(eco).(*osv.Source)
		if !ok {
			out.Unavailable = append(out.Unavailable, eco)
			continue
		}
		entries, state, err := src.Critical(ctx, limit)
		if err != nil {
			return osvWatchlist{}, err
		}
		switch state {
		case core.Unavailable:
			out.Unavailable = append(out.Unavailable, eco)
		case core.Stale:
			out.Stale = append(out.Stale, eco)
		}
		out.Entries = append(out.Entries, entries...)
	}
	slices.SortStableFunc(out.Entries, func(a, b osv.CriticalAdvisory) int {
		return cmp.Or(b.Modified.Compare(a.Modified), cmp.Compare(a.ID, b.ID))
	})
	seen := map[string]int{}
	top := out.Entries[:0]
	for _, a := range out.Entries {
		if i, ok := seen[a.ID]; ok {
			top[i].Packages += a.Packages
		} else if len(top) < limit {
			seen[a.ID] = len(top)
			top = append(top, a)
		}
	}
	out.Entries = top
	return out, nil
}
