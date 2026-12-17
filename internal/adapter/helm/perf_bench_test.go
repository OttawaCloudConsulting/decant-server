// SPDX-License-Identifier: AGPL-3.0-or-later

package helm_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/helm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func BenchmarkPerfHelm(b *testing.B) {
	var buf bytes.Buffer
	buf.WriteString("apiVersion: v1\nentries:\n")
	for c := range 50 {
		fmt.Fprintf(&buf, "  chart-%02d:\n", c)
		for v := range 10 {
			fmt.Fprintf(&buf, "    - name: chart-%02d\n      version: 1.%d.0\n      digest: %064x\n      urls:\n        - https://charts.example/chart-%02d-1.%d.0.tgz\n", c, v, c*10+v+1, c, v)
		}
	}
	raw := buf.Bytes()
	allow := func(raw string) (string, bool) { return raw, true }

	idx, err := helm.ParseIndex(raw, allow)
	if err != nil {
		b.Fatal(err)
	}
	results := make([]core.PackageDecisions, len(idx.Packages))
	for i, pq := range idx.Packages {
		ds := make([]core.Decision, len(pq.Versions))
		for j, v := range pq.Versions {
			eff := core.EffectAllow
			if j%5 == 0 {
				eff = core.EffectBlock
			}
			ds[j] = core.Decision{Version: v, Effect: eff, Enforced: true}
		}
		results[i] = core.PackageDecisions{Package: pq.Package, Decisions: ds}
	}

	b.Run("ParseIndex", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			if _, err := helm.ParseIndex(raw, allow); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("ParseRender", func(b *testing.B) {
		b.SetBytes(int64(len(raw)))
		for b.Loop() {
			idx, err := helm.ParseIndex(raw, allow)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := idx.Render(results); err != nil {
				b.Fatal(err)
			}
		}
	})
}
