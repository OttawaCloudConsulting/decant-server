// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile

import (
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestCycloneDXComposerPURL(t *testing.T) {
	sbom := []byte(`{
		"bomFormat": "CycloneDX",
		"specVersion": "1.5",
		"components": [
			{"type": "library", "name": "log", "version": "3.0.1", "purl": "pkg:composer/psr/log@3.0.1"},
			{"type": "library", "name": "medoo", "version": "v1.7.4", "purl": "pkg:composer/catfan/medoo@v1.7.4"},
			{"type": "library", "name": "orphan", "version": "1.0.0", "purl": "pkg:composer/orphan@1.0.0"},
			{"type": "library", "name": "noversion", "purl": "pkg:composer/psr/log"}
		]
	}`)
	f, err := Parse(CycloneDX, sbom)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Entries) != 2 {
		t.Fatalf("Entries = %+v, want 2", f.Entries)
	}
	if f.Entries[0].Ecosystem != core.Composer || f.Entries[0].Name != "psr/log" || f.Entries[0].Version != "3.0.1" {
		t.Errorf("entry[0] = %+v", f.Entries[0])
	}
	if f.Entries[1].Ecosystem != core.Composer || f.Entries[1].Name != "catfan/medoo" || f.Entries[1].Version != "v1.7.4" {
		t.Errorf("entry[1] = %+v", f.Entries[1])
	}
	if len(f.Skipped) != 2 {
		t.Fatalf("Skipped = %+v, want 2", f.Skipped)
	}
	if f.Skipped[0].Where != "pkg:composer/orphan@1.0.0" || !strings.Contains(f.Skipped[0].Reason, "vendor") {
		t.Errorf("skipped[0] = %+v, want vendor error", f.Skipped[0])
	}
	if f.Skipped[1].Where != "pkg:composer/psr/log" || !strings.Contains(f.Skipped[1].Reason, "no version") {
		t.Errorf("skipped[1] = %+v, want no version error", f.Skipped[1])
	}
}
