// SPDX-License-Identifier: AGPL-3.0-or-later

package rubygems_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/rubygems"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

func synthetic1000Info() []byte {
	var buf bytes.Buffer
	buf.WriteString("---\n")
	for maj := range 10 {
		for min := range 10 {
			for pat := range 10 {
				v := fmt.Sprintf("%d.%d.%d", maj, min, pat)
				sum := sha256.Sum256([]byte("synthetic-" + v))
				fmt.Fprintf(&buf, "%s dep1:>= 1.0,dep2:~> 2.0|checksum:%x,ruby:>= 3.0,created_at:2026-01-01T00:00:00Z\n", v, sum)
			}
		}
	}
	return buf.Bytes()
}

func build50RangeWithheldRuby(b *testing.B, versions []core.VersionRef) map[core.VersionRef]bool {
	b.Helper()
	c, _ := vercmp.For(core.RubyGems)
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

func computeETag(body []byte) string {
	sum := sha256.Sum256(body)
	var buf [1 + 43 + 1]byte
	buf[0] = '"'
	base64.RawURLEncoding.Encode(buf[1:44], sum[:])
	buf[44] = '"'
	return string(buf[:])
}

var benchETagSink string

// BenchmarkPerfRubyGemsInfo benchmarks /info/<gem> (Index, Render + ETag, and Index+Render + ETag)
// for a small gem (rexml), recorded aws-sdk-ec2, and a synthetic 1,000-version gem, each with
// 0 findings and with 50 matching ranges.
func BenchmarkPerfRubyGemsInfo(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/rubygems/")
	a := rubygems.Adapter{}
	ctx := context.Background()

	smallBody, err := os.ReadFile(filepath.Join("testdata", "info", "rexml"))
	if err != nil {
		b.Fatal(err)
	}
	awsBody, err := os.ReadFile(filepath.Join("testdata", "info", "aws-sdk-ec2"))
	if err != nil {
		b.Fatal(err)
	}
	synthBody := synthetic1000Info()

	inputs := []struct {
		name string
		gem  string
		body []byte
	}{
		{"small", "rexml", smallBody},
		{"aws-sdk-ec2", "aws-sdk-ec2", awsBody},
		{"synthetic-1000", "synthetic-gem", synthBody},
	}

	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			req, err := a.Parse(core.Inbound{Method: "GET", Path: "/info/" + in.gem})
			if err != nil {
				b.Fatal(err)
			}
			src := adaptertest.Source{req.Upstream.Path: {Body: in.body}}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				b.Fatal(err)
			}
			versions := idx.Versions()
			w50 := build50RangeWithheldRuby(b, versions)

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
							resp, err := idx.Render(view)
							if err != nil {
								b.Fatal(err)
							}
							benchETagSink = computeETag(resp.Body)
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
							resp, err := i.Render(view)
							if err != nil {
								b.Fatal(err)
							}
							benchETagSink = computeETag(resp.Body)
						}
					})
				})
			}
		})
	}
}
