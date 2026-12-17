// SPDX-License-Identifier: AGPL-3.0-or-later

package nuget_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// BenchmarkIndexRender measures Index plus Render of a version list with every tenth version
// withheld, on lists that scripts/record-nuget-fixtures records into the ignored data directory.
// AWSSDK.Core lists 1,527 versions. Its npm twin is astro's packument, 1,402 versions, recorded by
// scripts/record-npm-fixtures into DECANT_NPM_DATA, so one run measures both. Baseline streams the
// raw bytes to io.Discard. Index and Render split the total.
func BenchmarkIndexRender(b *testing.B) {
	dir := os.Getenv("DECANT_NUGET_DATA")
	if dir == "" {
		dir = "../../../data/nuget"
	}
	for _, id := range []string{"awssdk.core", "serilog"} {
		b.Run("nuget/"+id, func(b *testing.B) {
			list := filepath.Join(dir, "v3-flatcontainer", id, "index.json")
			if _, err := os.Stat(list); err != nil {
				b.Skipf("%v. Run: go run ./scripts/record-nuget-fixtures -out data/nuget %s", err, id)
			}
			f := adaptertest.Fixture{Request: core.Inbound{Method: "GET", Path: "/v3-flatcontainer/" + id + "/index.json"}, Doc: read(b, dir, "v3-flatcontainer/"+id+"/index.json")}
			benchmark(b, nuget.Adapter{}, f)
		})
	}

	npmDir := os.Getenv("DECANT_NPM_DATA")
	if npmDir == "" {
		npmDir = "../../../data/npm"
	}
	for _, variant := range []string{"abbreviated", "full"} {
		b.Run("npm/"+variant+"/astro", func(b *testing.B) {
			file := filepath.Join(npmDir, variant, "astro")
			body, err := os.ReadFile(file + ".json")
			if err != nil {
				b.Skipf("%v. Run: go run ./scripts/record-npm-fixtures [-abbreviated] -out data/npm/%s astro", err, variant)
			}
			var header map[string][]string
			if h, err := os.ReadFile(file + ".headers"); err == nil {
				if err := json.Unmarshal(h, &header); err != nil {
					b.Fatal(err)
				}
			}
			accept := "application/json"
			if variant == "abbreviated" {
				accept = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"
			}
			f := adaptertest.Fixture{
				Request: core.Inbound{Method: "GET", Path: "/astro", Header: map[string][]string{"Accept": {accept}}},
				Doc:     adapter.RawDocument{Header: header, Body: body},
			}
			benchmark(b, npm.Adapter{}, f)
		})
	}
}

func benchmark(b *testing.B, a adapter.Adapter, f adaptertest.Fixture) {
	req, err := a.Parse(f.Request)
	if err != nil {
		b.Fatal(err)
	}
	src := adaptertest.Source{req.Upstream.Path: f.Doc}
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
	b.Logf("%d bytes, %d versions, %d withheld", len(f.Doc.Body), len(idx.Versions()), len(withheld))

	b.Run("Baseline", func(b *testing.B) {
		b.SetBytes(int64(len(f.Doc.Body)))
		for b.Loop() {
			if _, err := io.Copy(io.Discard, bytes.NewReader(f.Doc.Body)); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("IndexRender", func(b *testing.B) {
		b.SetBytes(int64(len(f.Doc.Body)))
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
}
