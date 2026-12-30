// SPDX-License-Identifier: AGPL-3.0-or-later

package gomod_test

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
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/gomod"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

func synthetic1000List() []byte {
	var buf bytes.Buffer
	for maj := range 10 {
		for min := range 10 {
			for pat := range 10 {
				fmt.Fprintf(&buf, "v%d.%d.%d\n", maj, min, pat)
			}
		}
	}
	return buf.Bytes()
}

// build50RangeWithheld builds a 50-range MatcherSet over versions and returns the set of
// versions matched by those 50 ranges (for the ranges50 condition).
func build50RangeWithheld(b *testing.B, versions []core.VersionRef) map[core.VersionRef]bool {
	b.Helper()
	c, _ := vercmp.For(core.Go)
	matchers := make([]*vercmp.Matcher, 50)
	step := max(1, len(versions)/50)
	for i := range 50 {
		loIdx := min(i*step, len(versions)-1)
		hiIdx := min(loIdx+max(1, step/2), len(versions)-1)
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

// BenchmarkPerfGoModList benchmarks /@v/list (Index, Render, IndexRender) for a small module,
// github.com/aws/aws-sdk-go, and a synthetic 1,000-version module, with 0 findings and with
// 50 matching ranges.
func BenchmarkPerfGoModList(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/go/")
	a := gomod.Adapter{}
	ctx := context.Background()

	smallBody, err := os.ReadFile(filepath.Join("testdata", "rsc.io", "quote", "@v", "list"))
	if err != nil {
		b.Fatal(err)
	}
	awsBody, err := os.ReadFile(filepath.Join("testdata", "github.com", "aws", "aws-sdk-go", "@v", "list"))
	if err != nil {
		b.Fatal(err)
	}
	synthBody := synthetic1000List()

	inputs := []struct {
		name string
		mod  string
		body []byte
	}{
		{"small", "rsc.io/quote", smallBody},
		{"aws-sdk-go", "github.com/aws/aws-sdk-go", awsBody},
		{"synthetic-1000", "example.com/synthetic", synthBody},
	}

	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			req, err := a.Parse(core.Inbound{Method: "GET", Path: in.mod + "/@v/list"})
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

// BenchmarkPerfGoModLatest benchmarks /@latest with the 10 newest versions withheld (and with
// 50 matching ranges) for small, aws-sdk-go, and synthetic 1,000-version modules.
func BenchmarkPerfGoModLatest(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/go/")
	a := gomod.Adapter{}
	ctx := context.Background()

	smallBody, err := os.ReadFile(filepath.Join("testdata", "rsc.io", "quote", "@v", "list"))
	if err != nil {
		b.Fatal(err)
	}
	awsBody, err := os.ReadFile(filepath.Join("testdata", "github.com", "aws", "aws-sdk-go", "@v", "list"))
	if err != nil {
		b.Fatal(err)
	}
	synthBody := synthetic1000List()

	inputs := []struct {
		name string
		mod  string
		body []byte
	}{
		{"small", "rsc.io/quote", smallBody},
		{"aws-sdk-go", "github.com/aws/aws-sdk-go", awsBody},
		{"synthetic-1000", "example.com/synthetic", synthBody},
	}

	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			req, err := a.Parse(core.Inbound{Method: "GET", Path: in.mod + "/@latest"})
			if err != nil {
				b.Fatal(err)
			}
			src := adaptertest.Source{in.mod + "/@v/list": {Body: in.body}}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				b.Fatal(err)
			}
			versions := idx.Versions()
			top10 := map[core.VersionRef]bool{}
			for i := 0; i < min(10, len(versions)-1); i++ {
				top10[versions[i]] = true
			}
			w50 := build50RangeWithheld(b, versions)
			// Ensure at least one version stays allowed so Render produces a 200 JSON response.
			delete(w50, versions[len(versions)-1])

			conds := []struct {
				name     string
				withheld func(core.VersionRef) bool
			}{
				{"none", func(core.VersionRef) bool { return false }},
				{"top10-withheld", func(v core.VersionRef) bool { return top10[v] }},
				{"ranges50", func(v core.VersionRef) bool { return top10[v] || w50[v] }},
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
