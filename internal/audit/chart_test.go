// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"errors"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func TestLookupChartPullRequiresExactOwnerAndManifest(t *testing.T) {
	db := storetest.Open(t, testBudget)
	w := newStarted(t, db, Config{})
	ev := servedEvent("manifest")
	ev.Package = core.PackageRef{Ecosystem: core.Helm, Name: "team/demo"}
	ev.Repo = "charts"
	key := "sha256:" + strings.Repeat("a", 64)
	ev.Detail = []byte(`{"coverage_digest":"` + key + `"}`)
	record(t, db, w, ev)
	lookup := func(owner Account) (ChartPull, error) {
		return LookupChartPull(t.Context(), db, ev.RequestID, owner, ev.Repo, ev.Package.Name, ev.Version)
	}
	owner := Account{ID: ev.Consumer.ID, Kind: ev.Consumer.Kind}
	pull, err := lookup(owner)
	if err != nil || pull.Version != (core.VersionRef{Version: ev.Version, Digest: key}) || pull.Event.Kind != ArtifactServed {
		t.Fatalf("manifest: %+v, %v", pull, err)
	}
	for _, other := range []Account{{}, {ID: owner.ID}, {Kind: owner.Kind}, {ID: owner.ID, Kind: core.ConsumerUser}} {
		if _, err := lookup(other); !errors.Is(err, ErrNotFound) {
			t.Errorf("owner %+v: %v, want ErrNotFound", other, err)
		}
	}
	record(t, db, w, ev)
	if _, err := lookup(owner); !errors.Is(err, ErrNotFound) {
		t.Errorf("ambiguous pull: %v, want ErrNotFound", err)
	}
}
