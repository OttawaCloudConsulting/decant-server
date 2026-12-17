// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi_test

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func BenchmarkPerfPyPI(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/pypi/")
	a := pypi.Adapter{}
	ctx := context.Background()

	for _, project := range []string{"docutils", "numpy"} {
		b.Run(project, func(b *testing.B) {
			simpleBody, err := os.ReadFile(filepath.Join("testdata", "simple", project+".json"))
			if err != nil {
				b.Fatal(err)
			}
			apiBody, err := os.ReadFile(filepath.Join("testdata", "pypi", project+".json"))
			if err != nil {
				b.Fatal(err)
			}
			req, err := a.Parse(core.Inbound{
				Method: "GET",
				Path:   "/simple/" + project + "/",
				Header: map[string][]string{"Accept": {"application/vnd.pypi.simple.v1+json"}},
			})
			if err != nil {
				b.Fatal(err)
			}
			src := adaptertest.Source{
				req.Upstream.Path:           {Header: map[string][]string{"Content-Type": {"application/vnd.pypi.simple.v1+json"}}, Body: simpleBody},
				"pypi/" + project + "/json": {Header: map[string][]string{"Content-Type": {"application/json"}}, Body: apiBody},
			}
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
			view := adapter.View{Base: baseURL, Withheld: func(v core.VersionRef) bool { return withheld[v] }}
			totalBytes := int64(len(simpleBody) + len(apiBody))

			b.Run("Index", func(b *testing.B) {
				b.SetBytes(totalBytes)
				for b.Loop() {
					if _, err := a.Index(ctx, req, src); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("Render", func(b *testing.B) {
				b.SetBytes(totalBytes)
				for b.Loop() {
					if _, err := idx.Render(view); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("IndexRender", func(b *testing.B) {
				b.SetBytes(totalBytes)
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
		})
	}
}
