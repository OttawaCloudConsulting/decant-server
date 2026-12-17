// SPDX-License-Identifier: AGPL-3.0-or-later

package findings

import (
	"context"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type fixed core.FindingSet

func (f fixed) Lookup(context.Context, core.PackageRef, []core.VersionRef) (core.FindingSet, error) {
	return core.FindingSet(f), nil
}

func TestFor(t *testing.T) {
	vs := []core.VersionRef{{Version: "1.0.0"}, {Version: "not-a-version"}}
	fs, err := For("pypi").Lookup(context.Background(), core.PackageRef{Ecosystem: "pypi", Name: "x"}, vs)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.ByVersion) != len(vs) {
		t.Fatalf("an ecosystem with no source answered %d versions, want %d", len(fs.ByVersion), len(vs))
	}
	for i, vf := range fs.ByVersion {
		if vf.State != core.Complete || len(vf.Findings) != 0 {
			t.Errorf("version %d: %+v, want Complete and no findings", i, vf)
		}
	}

	Register("helm", fixed{Gen: 7})
	t.Cleanup(func() { Register("helm", none{}) })
	if fs, _ := For("helm").Lookup(context.Background(), core.PackageRef{}, nil); fs.Gen != 7 {
		t.Errorf("For returned a source answering generation %d, want the registered one", fs.Gen)
	}
}
