// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile

import (
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestCycloneDXGolang(t *testing.T) {
	bom := []byte(`{
		"bomFormat": "CycloneDX",
		"components": [
			{"type": "library", "purl": "pkg:golang/github.com/Masterminds/goutils@v1.1.0"},
			{"type": "library", "purl": "pkg:golang/github.com/masterminds/goutils@v1.1.0"},
			{"type": "library", "purl": "pkg:golang/github.com/containers/podman/v3@v3.3.1#pkg/api"},
			{"type": "library", "purl": "pkg:golang/rsc.io/quote@1.5.2"}
		]
	}`)
	f, err := Parse(CycloneDX, bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Skipped) != 0 || len(f.Entries) != 4 {
		t.Fatalf("got %d entries, %d skipped: %+v", len(f.Entries), len(f.Skipped), f)
	}
	want := []struct{ name, norm, ver string }{
		{"github.com/Masterminds/goutils", "github.com/masterminds/goutils", "v1.1.0"},
		{"github.com/masterminds/goutils", "github.com/masterminds/goutils", "v1.1.0"},
		{"github.com/containers/podman/v3", "github.com/containers/podman/v3", "v3.3.1"},
		{"rsc.io/quote", "rsc.io/quote", "1.5.2"},
	}
	for i, w := range want {
		e := f.Entries[i]
		if e.Ecosystem != core.Go || e.Name != w.name || e.Ecosystem.NormalizeName(e.Name) != w.norm || e.Version != w.ver {
			t.Errorf("entry[%d] = %+v, want eco=go name=%q norm=%q ver=%q", i, e, w.name, w.norm, w.ver)
		}
	}
}
