// SPDX-License-Identifier: AGPL-3.0-or-later

package helm

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestVersionTag(t *testing.T) {
	for version, tag := range map[string]string{
		"1.2.3":               "1.2.3",
		"0.1.2-rc.1+build.02": "0.1.2-rc.1_build.02",
	} {
		if got, err := Tag(version); err != nil || got != tag {
			t.Errorf("Tag(%q) = %q, %v", version, got, err)
		}
		if got, err := Version(tag); err != nil || got != version {
			t.Errorf("Version(%q) = %q, %v", tag, got, err)
		}
	}
	for _, invalid := range []string{"", "latest", "1.2", "1.*.*", "1.2.3_build_more", "1.2.3-" + strings.Repeat("x", 123)} {
		if _, err := Version(invalid); err == nil {
			t.Errorf("accepted tag %q", invalid)
		}
	}
	if _, err := Version("1.2.3+build"); err == nil {
		t.Error("accepted '+' in OCI tag")
	}
	if _, err := Tag("1.2.3_build"); err == nil {
		t.Error("accepted '_' in version")
	}
}

func TestManifestChart(t *testing.T) {
	var m Manifest
	err := json.Unmarshal([]byte(`{
		"schemaVersion": 2, "mediaType":"application/vnd.oci.image.manifest.v1+json",
		"config":{"mediaType":"application/vnd.cncf.helm.config.v1+json","size":117,
			"digest":"sha256:8ec7c0f2f6860037c19b54c3cfbab48d9b4b21b485a93d87b64690fdb68c2111"},
		"layers":[{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip","size":2487,
			"digest":"sha256:1b251d38cfe948dfc0a5745b7af5ca574ecb61e52aed10b19039db39af6e1617"}]
	}`), &m)
	if err != nil {
		t.Fatal(err)
	}
	chart := m.Layers[0]
	if got, err := m.Chart(); err != nil || got != chart {
		t.Fatalf("Chart() = %+v, %v", got, err)
	}
	prov := Descriptor{provenanceMediaType, "sha256:" + strings.Repeat("1", 64), 44}
	m.MediaType = ""
	m.Layers = []Descriptor{prov, chart}
	if got, err := m.Chart(); err != nil || got != chart {
		t.Fatalf("with provenance: Chart() = %+v, %v", got, err)
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.SchemaVersion = 1 },
		func(m *Manifest) { m.MediaType = "application/vnd.oci.image.index.v1+json" },
		func(m *Manifest) { m.Config.MediaType = ChartMediaType },
		func(m *Manifest) { m.Config.Digest = "sha256:bad" },
		func(m *Manifest) { m.Layers = []Descriptor{prov} },
		func(m *Manifest) { m.Layers = []Descriptor{chart, chart} },
		func(m *Manifest) { m.Layers = []Descriptor{prov, chart, prov} },
		func(m *Manifest) { m.Layers = []Descriptor{m.Config, chart} },
		func(m *Manifest) { m.Layers = []Descriptor{{ChartMediaType, chart.Digest, -1}} },
		func(m *Manifest) { m.Layers = []Descriptor{{ChartMediaType, "", 123}} },
	} {
		bad := m
		change(&bad)
		if _, err := bad.Chart(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
