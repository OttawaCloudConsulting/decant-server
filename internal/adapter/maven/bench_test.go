// SPDX-License-Identifier: AGPL-3.0-or-later

package maven_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// BenchmarkIndexRender measures Index plus Render with every tenth version withheld. Its Maven
// documents are gson from the committed fixtures and the largest maven-metadata.xml in the live
// set, hibernate-core's, with 578 versions. Its npm twin, measured in the same run, is vue's
// packument, with 607 versions, full and abbreviated. The live set and the packuments are
// recorded into the ignored data directory:
//
//	go run ./scripts/record-maven-fixtures -out data/maven < internal/adapter/maven/testdata/live-artifacts.txt
//	go run ./scripts/record-npm-fixtures -out data/npm/full vue
//	go run ./scripts/record-npm-fixtures -abbreviated -out data/npm/abbreviated vue
//
// Baseline streams the same raw bytes to io.Discard. Index and Render split the total.
func BenchmarkIndexRender(b *testing.B) {
	data := "../../../data"
	if d := os.Getenv("DECANT_DATA"); d != "" {
		data = d
	}
	const hibernate = "org/hibernate/hibernate-core/maven-metadata.xml"
	cases := []struct {
		name, file string
		a          adapter.Adapter
		in         core.Inbound
	}{
		{"maven/gson", filepath.Join(fixtureDir, filepath.FromSlash(gson)), maven.Adapter{}, core.Inbound{Method: "GET", Path: gson}},
		{"maven/hibernate-core", filepath.Join(data, "maven", filepath.FromSlash(hibernate)), maven.Adapter{}, core.Inbound{Method: "GET", Path: hibernate}},
		{"npm/abbreviated/vue", filepath.Join(data, "npm/abbreviated/vue.json"), npm.Adapter{},
			core.Inbound{Method: "GET", Path: "/vue", Header: map[string][]string{"Accept": {"application/vnd.npm.install-v1+json"}}}},
		{"npm/full/vue", filepath.Join(data, "npm/full/vue.json"), npm.Adapter{},
			core.Inbound{Method: "GET", Path: "/vue", Header: map[string][]string{"Accept": {"application/json"}}}},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			body, err := os.ReadFile(c.file)
			if err != nil {
				b.Skipf("%v. Record it with the commands in this benchmark's comment", err)
			}
			req, err := c.a.Parse(c.in)
			if err != nil {
				b.Fatal(err)
			}
			src := adaptertest.Source{req.Upstream.Path: {Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}}
			ctx := context.Background()
			idx, err := c.a.Index(ctx, req, src)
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
			b.Logf("%d bytes, %d versions, %d withheld", len(body), len(idx.Versions()), len(withheld))

			b.Run("Baseline", func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				for b.Loop() {
					if _, err := io.Copy(io.Discard, bytes.NewReader(body)); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("IndexRender", func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				for b.Loop() {
					idx, err := c.a.Index(ctx, req, src)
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
					if _, err := c.a.Index(ctx, req, src); err != nil {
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
