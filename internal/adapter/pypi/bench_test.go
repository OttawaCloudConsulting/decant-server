// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// BenchmarkIndexRender measures Index plus Render with every tenth version withheld, on the
// two documents that scripts/record-pypi-fixtures records into the ignored data directory.
// Baseline streams the same raw bytes to io.Discard. Bytes count both documents. Index and
// Render split the total.
func BenchmarkIndexRender(b *testing.B) {
	dir := os.Getenv("DECANT_PYPI_DATA")
	if dir == "" {
		dir = "../../../data/pypi"
	}
	for _, project := range []string{"botocore", "numpy", "torch", "six"} {
		b.Run(project, func(b *testing.B) {
			if _, err := os.Stat(filepath.Join(dir, "pypi", project+".json")); err != nil {
				b.Skipf("%v. Run: go run ./scripts/record-pypi-fixtures -out data/pypi %s", err, project)
			}
			f := load(b, dir, project, acceptPip)
			a := pypi.Adapter{}
			req, err := a.Parse(f.Request)
			if err != nil {
				b.Fatal(err)
			}
			api := f.Others["pypi/"+project+"/json"]
			src := adaptertest.Source{req.Upstream.Path: f.Doc, "pypi/" + project + "/json": api}
			size := int64(len(f.Doc.Body) + len(api.Body))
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
			b.Logf("%d + %d bytes, %d versions, %d withheld", len(f.Doc.Body), len(api.Body), len(idx.Versions()), len(withheld))

			b.Run("Baseline", func(b *testing.B) {
				b.SetBytes(size)
				for b.Loop() {
					for _, d := range src {
						if _, err := io.Copy(io.Discard, bytes.NewReader(d.Body)); err != nil {
							b.Fatal(err)
						}
					}
				}
			})
			b.Run("IndexRender", func(b *testing.B) {
				b.SetBytes(size)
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
