// SPDX-License-Identifier: AGPL-3.0-or-later

package npm_test

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func BenchmarkPerfNPM(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/npm/")
	a := npm.Adapter{}
	ctx := context.Background()

	runDoc := func(b *testing.B, name string, body []byte, accept string) {
		req, err := a.Parse(core.Inbound{
			Method: "GET",
			Path:   "/" + name,
			Header: map[string][]string{"Accept": {accept}},
		})
		if err != nil {
			b.Fatal(err)
		}
		src := adaptertest.Source{req.Upstream.Path: {
			Header: map[string][]string{"Content-Type": {accept}},
			Body:   body,
		}}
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

		b.Run("Index", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if _, err := a.Index(ctx, req, src); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("Render", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				if _, err := idx.Render(view); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("IndexRender", func(b *testing.B) {
			b.SetBytes(int64(len(body)))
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
	}

	b.Run("simple-plist", func(b *testing.B) {
		body, err := os.ReadFile(filepath.Join("testdata", "full", "simple-plist.json"))
		if err != nil {
			b.Fatal(err)
		}
		runDoc(b, "simple-plist", body, "application/json")
	})

	b.Run("synthetic1000", func(b *testing.B) {
		var buf bytes.Buffer
		buf.WriteString(`{"name":"bench-pkg","dist-tags":{"latest":"39.4.4"},"versions":{`)
		var times bytes.Buffer
		times.WriteString(`"time":{"created":"2020-01-01T00:00:00.000Z"`)
		first := true
		for maj := 0; maj < 40; maj++ {
			for min := 0; min < 5; min++ {
				for pat := 0; pat < 5; pat++ {
					v := fmt.Sprintf("%d.%d.%d", maj, min, pat)
					if !first {
						buf.WriteByte(',')
					}
					first = false
					fmt.Fprintf(&buf, `"%s":{"name":"bench-pkg","version":"%s","description":"Benchmark package description for testing","dependencies":{"semver":"^7.0.0","lodash":"^4.17.21"},"devDependencies":{"typescript":"^5.0.0"},"dist":{"shasum":"0123456789abcdef0123456789abcdef01234567","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==","tarball":"https://registry.npmjs.org/bench-pkg/-/bench-pkg-%s.tgz"}}`, v, v, v)
					fmt.Fprintf(&times, `,"%s":"2025-01-01T00:00:00.000Z"`, v)
				}
			}
		}
		buf.WriteString(`},`)
		buf.Write(times.Bytes())
		buf.WriteString(`}}`)
		runDoc(b, "bench-pkg", buf.Bytes(), "application/json")
	})
}
