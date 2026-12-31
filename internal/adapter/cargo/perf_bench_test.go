// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo_test

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/cargo"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

func synthetic1000CrateIndex() []byte {
	var buf bytes.Buffer
	ck := strings.Repeat("a", 64)
	for maj := range 10 {
		for min := range 10 {
			for pat := range 10 {
				fmt.Fprintf(&buf, `{"name":"synthetic","vers":"%d.%d.%d","deps":[{"name":"serde","req":"^1.0","features":[],"optional":false,"default_features":true,"target":null,"kind":"normal"}],"cksum":"%s","features":{"default":[]},"yanked":false}`+"\n",
					maj, min, pat, ck)
			}
		}
	}
	return buf.Bytes()
}

// build50RangeWithheld builds a 50-range MatcherSet over versions and returns the set of
// versions matched by those 50 ranges (for the ranges50 condition).
func build50RangeWithheld(b *testing.B, versions []core.VersionRef) map[core.VersionRef]bool {
	b.Helper()
	c, _ := vercmp.For(core.Cargo)
	matchers := make([]*vercmp.Matcher, 50)
	step := len(versions) / 50
	for i := range 50 {
		var loIdx, hiIdx int
		if step < 2 {
			// When a small crate has fewer than 100 versions, target even indices across
			// the version list so ~half the versions are withheld instead of all of them.
			loIdx = (i * 2) % len(versions)
			hiIdx = loIdx
		} else {
			loIdx = min(i*step, len(versions)-1)
			hiIdx = min(loIdx+max(1, step/2), len(versions)-1)
		}
		set := core.VersionSet{Ranges: []core.VersionRange{{
			Introduced:   versions[loIdx].Version,
			LastAffected: versions[hiIdx].Version,
		}}}
		matchers[i] = vercmp.NewMatcher(c, set)
	}
	ms := vercmp.NewMatcherSet(c, matchers)
	out := make([]uint8, len(matchers))
	withheld := make(map[core.VersionRef]bool, len(versions)/2)
	for _, v := range versions {
		if !ms.MatchString(v.Version, out) {
			continue
		}
		for _, r := range out {
			if r == vercmp.SetIn {
				withheld[v] = true
				break
			}
		}
	}
	return withheld
}

// BenchmarkPerfCargoIndex benchmarks sparse index files (Index, Render, IndexRender) for a
// small crate (itoa), aws-sdk-ec2 (~1.5 MB), and a synthetic 1,000-version crate, with
// 0 findings (none) and with 50 matching ranges (ranges50).
func BenchmarkPerfCargoIndex(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/cargo/")
	a := cargo.Adapter{}
	ctx := context.Background()

	smallBody, err := os.ReadFile(filepath.Join("testdata", "it", "oa", "itoa"))
	if err != nil {
		b.Fatal(err)
	}
	awsBody, err := os.ReadFile(filepath.Join("testdata", "aw", "s-", "aws-sdk-ec2"))
	if err != nil {
		b.Fatal(err)
	}
	synthBody := synthetic1000CrateIndex()

	inputs := []struct {
		name string
		path string
		body []byte
	}{
		{"small", "it/oa/itoa", smallBody},
		{"aws-sdk-ec2", "aw/s-/aws-sdk-ec2", awsBody},
		{"synthetic-1000", "sy/nt/synthetic", synthBody},
	}

	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			req, err := a.Parse(core.Inbound{Method: "GET", Path: in.path})
			if err != nil {
				b.Fatal(err)
			}
			src := adaptertest.Source{req.Upstream.Path: {Body: in.body}}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				b.Fatal(err)
			}
			versions := idx.Versions()
			w50 := build50RangeWithheld(b, versions)

			conds := []struct {
				name     string
				withheld func(core.VersionRef) bool
			}{
				{"none", func(core.VersionRef) bool { return false }},
				{"ranges50", func(v core.VersionRef) bool { return w50[v] }},
			}

			for _, cond := range conds {
				b.Run(cond.name, func(b *testing.B) {
					view := adapter.View{Base: baseURL, Withheld: cond.withheld}
					b.Run("Index", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							if _, err := a.Index(ctx, req, src); err != nil {
								b.Fatal(err)
							}
						}
					})
					b.Run("Render", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							if _, err := idx.Render(view); err != nil {
								b.Fatal(err)
							}
						}
					})
					b.Run("IndexRender", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							i, err := a.Index(ctx, req, src)
							if err != nil {
								b.Fatal(err)
							}
							if _, err := i.Render(view); err != nil {
								b.Fatal(err)
							}
						}
					})
				})
			}
		})
	}
}
