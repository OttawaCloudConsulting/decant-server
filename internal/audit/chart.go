// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"encoding/json"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// ChartPull pairs the original manifest decision with the key for looking up
// current findings for the images resolved by that request.
type ChartPull struct {
	Event   Event
	Version core.VersionRef
}

// LookupChartPull requires the exact authorized account, including its kind.
// A missing or ambiguous manifest never falls back to a later pull.
func LookupChartPull(ctx context.Context, db *store.DB, id string, owner Account, repo core.RepoID, name, version string) (ChartPull, error) {
	if id == "" || owner.ID == "" || owner.Kind == 0 {
		return ChartPull{}, ErrNotFound
	}
	events, err := Request(ctx, db, id, owner)
	if err != nil {
		return ChartPull{}, err
	}
	if len(events) != 1 {
		return ChartPull{}, ErrNotFound
	}
	ev := events[0]
	if ev.Kind != ArtifactServed && ev.Kind != ArtifactRefused || ev.Repo != repo ||
		ev.Package.Ecosystem != core.Helm || ev.Package.Name != name || ev.Version != version {
		return ChartPull{}, ErrNotFound
	}
	var detail struct {
		Blob           string `json:"blob"`
		CoverageDigest string `json:"coverage_digest"`
	}
	if json.Unmarshal(ev.Detail, &detail) != nil || detail.Blob != "" || !core.ValidOCIDigest(detail.CoverageDigest) {
		return ChartPull{}, ErrNotFound
	}
	return ChartPull{Event: ev, Version: core.VersionRef{Version: version, Digest: detail.CoverageDigest}}, nil
}
