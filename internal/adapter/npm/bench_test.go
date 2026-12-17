// SPDX-License-Identifier: AGPL-3.0-or-later

package npm_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// BenchmarkIndexRender measures Index plus Render with every tenth version withheld, on
// packuments that scripts/record-npm-fixtures records into the ignored data directory.
// Baseline streams the same raw bytes to io.Discard. Index and Render split the total.
func BenchmarkIndexRender(b *testing.B) {
	dir := os.Getenv("DECANT_NPM_DATA")
	if dir == "" {
		dir = "../../../data/npm"
	}
	for _, d := range []struct{ variant, name string }{
		{"full", "renovate"},
		{"abbreviated", "renovate"},
		{"full", "next"},
		{"abbreviated", "react"},
	} {
		b.Run(d.variant+"/"+d.name, func(b *testing.B) {
			if _, err := os.Stat(filepath.Join(dir, d.variant, d.name+".json")); err != nil {
				b.Skipf("%v. Run: go run ./scripts/record-npm-fixtures [-abbreviated] -out data/npm/%s %s", err, d.variant, d.name)
			}
			fx := load(b, filepath.Join(dir, d.variant), d.name)
			a := npm.Adapter{}
			req, err := a.Parse(fx.Request)
			if err != nil {
				b.Fatal(err)
			}
			src := adaptertest.Source{req.Upstream.Path: fx.Doc}
			ctx := context.Background()
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				b.Fatal(err)
			}
			withheld := map[core.VersionRef]bool{}
			for i, v := range idx.Versions() {
				if i%10 == 0 {
					withheld[v] = true
				}
			}
			view := adapter.View{Base: base, Withheld: func(v core.VersionRef) bool { return withheld[v] }}
			b.Logf("%d bytes, %d versions, %d withheld", len(fx.Doc.Body), len(idx.Versions()), len(withheld))

			b.Run("Baseline", func(b *testing.B) {
				b.SetBytes(int64(len(fx.Doc.Body)))
				for b.Loop() {
					if _, err := io.Copy(io.Discard, bytes.NewReader(fx.Doc.Body)); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("IndexRender", func(b *testing.B) {
				b.SetBytes(int64(len(fx.Doc.Body)))
				for b.Loop() {
					idx, err := a.Index(ctx, req, src)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := idx.Render(view); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Index", func(b *testing.B) {
				for b.Loop() {
					if _, err := a.Index(ctx, req, src); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Render", func(b *testing.B) {
				for b.Loop() {
					if _, err := idx.Render(view); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
