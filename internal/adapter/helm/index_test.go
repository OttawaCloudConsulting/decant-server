// SPDX-License-Identifier: AGPL-3.0-or-later

package helm

import (
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestIndexRejectsAmbiguousYAML(t *testing.T) {
	for _, raw := range []string{
		"apiVersion: v1\nentries: {}\n---\nentries: {}",
		"apiVersion: v1\nentries: {}\nEntries: {}",
		"apiVersion: v1\nentries: {x: [{urls: [], URLs: []}]}",
		"apiVersion: v1\nentries: {x: [{urls: [], urlſ: []}]}",
		"apiVersion: v1\nentries: {x: [{<<: {urls: []}}]}",
		"apiVersion: v1\nentries: {x: &a [], y: *a}",
		"apiVersion: v2\nentries: {}",
	} {
		if _, err := ParseIndex([]byte(raw), nil); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestIndexSkipsUnusableVersionsAndFiltersByChart(t *testing.T) {
	const raw = `apiVersion: v1
entries:
  broken:
    - name: broken
      version: 1.1.0
      urls: [https://example.org/unsigned.tgz]
  widget:
    - name: widget
      version: v1.0.1
      digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      urls: [https://example.org/hidden.tgz]
  demo:
    - name: demo
      version: 1.0.0
      digest: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      urls: [https://example.org/demo.tgz]
`
	idx, err := ParseIndex([]byte(raw), func(path string) (string, bool) { return path, true })
	if err != nil {
		t.Fatal(err)
	}
	if len(idx.Packages) != 2 || idx.Packages[0].Versions[0].Version != "v1.0.1" {
		t.Fatalf("packages: %+v", idx.Packages)
	}
	body, err := idx.Render([]core.PackageDecisions{
		{Decisions: []core.Decision{{Effect: core.EffectBlock, Enforced: true}}},
		{Decisions: []core.Decision{{Effect: core.EffectBlock, Enforced: false}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if strings.Contains(text, "widget") || strings.Contains(text, "broken") || strings.Contains(text, "https://") || !strings.Contains(text, "/demo-1.0.0.tgz") {
		t.Fatalf("index: %s", body)
	}
}
