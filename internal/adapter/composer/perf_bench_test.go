// SPDX-License-Identifier: AGPL-3.0-or-later

package composer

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
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

type benchSource map[string]adapter.RawDocument

func (s benchSource) Read(_ context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	return s[ref.Path], nil
}

func synthetic1000P2() []byte {
	var buf bytes.Buffer
	buf.WriteString(`{"minified":"composer/2.0","security-advisories":[],"packages":{"example/synthetic":[`)
	for i := range 1000 {
		maj, min, pat := i/100, (i/10)%10, i%10
		ver := fmt.Sprintf("v%d.%d.%d", maj, min, pat)
		ref := fmt.Sprintf("%040x", i+1)
		if i == 0 {
			fmt.Fprintf(&buf, `{"name":"example/synthetic","description":"Synthetic Composer package for performance benchmarks","type":"library","license":["MIT"],"version":%q,"version_normalized":"%d.%d.%d.0","require":{"php":">=8.1"},"source":{"type":"git","url":"https://github.com/example/synthetic.git","reference":%q},"dist":{"type":"zip","url":"https://api.github.com/repos/example/synthetic/zipball/%s","reference":%q,"shasum":""}}`,
				ver, maj, min, pat, ref, ref, ref)
		} else {
			fmt.Fprintf(&buf, `,{"version":%q,"version_normalized":"%d.%d.%d.0","source":{"type":"git","url":"https://github.com/example/synthetic.git","reference":%q},"dist":{"type":"zip","url":"https://api.github.com/repos/example/synthetic/zipball/%s","reference":%q,"shasum":""}}`,
				ver, maj, min, pat, ref, ref, ref)
		}
	}
	buf.WriteString(`]}}`)
	return buf.Bytes()
}

func build50RangeWithheld(b *testing.B, versions []core.VersionRef) map[core.VersionRef]bool {
	b.Helper()
	c, _ := vercmp.For(core.Composer)
	matchers := make([]*vercmp.Matcher, 50)
	if len(versions) < 100 {
		// On small packages, target even-indexed versions so roughly half are withheld
		// and half survive Rewrite/Minify across all 50 ranges.
		for i := range 50 {
			idx := (i * 2) % len(versions)
			if idx%2 == 1 {
				idx = (idx + 1) % len(versions)
			}
			v := versions[idx].Version
			set := core.VersionSet{Ranges: []core.VersionRange{{
				Introduced:   v,
				LastAffected: v,
			}}}
			matchers[i] = vercmp.NewMatcher(c, set)
		}
	} else {
		step := len(versions) / 50
		for i := range 50 {
			loIdx := min(i*step, len(versions)-1)
			hiIdx := min(loIdx+max(1, step/2), len(versions)-1)
			// Packagist p2 lists newest versions first; ensure lo <= hi for the range.
			vA, errA := c.Parse(versions[loIdx].Version)
			vB, errB := c.Parse(versions[hiIdx].Version)
			loVer, hiVer := versions[loIdx].Version, versions[hiIdx].Version
			if errA == nil && errB == nil {
				if cmpRes, err := vA.Compare(vB); err == nil && cmpRes > 0 {
					loVer, hiVer = hiVer, loVer
				}
			}
			set := core.VersionSet{Ranges: []core.VersionRange{{
				Introduced:   loVer,
				LastAffected: hiVer,
			}}}
			matchers[i] = vercmp.NewMatcher(c, set)
		}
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

// BenchmarkPerfComposerP2 benchmarks Composer 2 p2 metadata processing:
// Index, Render, IndexRender, plus each individual step (Expand, Filter, Rewrite, Minify)
// across a small package (psr/log), recorded aws/aws-sdk-php (~1.6 MB), and a synthetic
// 1,000-version package, each with 0 findings (none) and 50 matching ranges (ranges50).
func BenchmarkPerfComposerP2(b *testing.B) {
	baseURL, _ := url.Parse("https://decant.example/composer/")
	basePrefix := strings.TrimSuffix(baseURL.String(), "/") + "/"
	a := Adapter{}
	ctx := context.Background()

	smallBody, err := os.ReadFile(filepath.Join("testdata", "p2", "psr", "log.json"))
	if err != nil {
		b.Fatal(err)
	}
	awsBody, err := os.ReadFile(filepath.Join("testdata", "p2", "aws", "aws-sdk-php.json"))
	if err != nil {
		b.Fatal(err)
	}
	synthBody := synthetic1000P2()

	inputs := []struct {
		name string
		pkg  string
		body []byte
	}{
		{"small", "psr/log", smallBody},
		{"aws-sdk-php", "aws/aws-sdk-php", awsBody},
		{"synthetic-1000", "example/synthetic", synthBody},
	}

	for _, in := range inputs {
		b.Run(in.name, func(b *testing.B) {
			req, err := a.Parse(core.Inbound{Method: "GET", Path: "p2/" + in.pkg + ".json"})
			if err != nil {
				b.Fatal(err)
			}
			src := benchSource{req.Upstream.Path: {Body: in.body}}
			idxIface, err := a.Index(ctx, req, src)
			if err != nil {
				b.Fatal(err)
			}
			idx := idxIface.(*p2Index)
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
					kept := filterVersions(idx.versions, view)
					rewritten := rewriteVersions(kept, basePrefix)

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
					b.Run("Expand", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							if _, err := expandP2(in.body, in.pkg); err != nil {
								b.Fatal(err)
							}
						}
					})
					b.Run("Filter", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							_ = filterVersions(idx.versions, view)
						}
					})
					b.Run("Rewrite", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							_ = rewriteVersions(kept, basePrefix)
						}
					})
					b.Run("Minify", func(b *testing.B) {
						b.ReportAllocs()
						b.SetBytes(int64(len(in.body)))
						for b.Loop() {
							_ = minifyAndEncodeP2(idx.topMembers, idx.pkgKey, idx.isMinified, rewritten)
						}
					})
				})
			}
		})
	}
}

// Benchmark-only decomposed stage pipeline (Filter, Rewrite, Minify) kept out of production
// index.go, where Render uses renderP2Fused.

type keptEntry struct {
	idx      uint32
	keepDist bool
}

type filteredVersions struct {
	src     *p2Versions
	indices []keptEntry
}

type rewrittenVersions struct {
	kept      filteredVersions
	distBuf   []byte
	distSpans []rawSpan
}

func filterVersions(vs *p2Versions, view adapter.View) filteredVersions {
	if vs == nil || len(vs.items) == 0 {
		return filteredVersions{src: vs}
	}
	kept := make([]keptEntry, 0, len(vs.items))
	var basePrefix string
	if view.ArtifactSource != nil && view.Base != nil {
		basePrefix = strings.TrimSuffix(view.Base.String(), "/") + "/"
	}
	for i := range vs.items {
		v := &vs.items[i]
		if view.Withheld != nil && view.Withheld(core.VersionRef{Version: v.version}) {
			continue
		}
		keepDist := v.keepDist
		if view.ArtifactSource != nil && keepDist {
			mappedURL := vs.dists[v.distIdx].mappedURL
			allowed := isUnderBase(mappedURL, basePrefix)
			if !allowed {
				_, allowed = view.ArtifactSource(mappedURL)
			}
			if !allowed {
				if !v.isMetapackage {
					continue
				}
				keepDist = false
			}
		}
		kept = append(kept, keptEntry{idx: uint32(i), keepDist: keepDist})
	}
	return filteredVersions{src: vs, indices: kept}
}

func rewriteVersions(kept filteredVersions, basePrefix string) rewrittenVersions {
	n := len(kept.indices)
	if n == 0 || kept.src == nil {
		return rewrittenVersions{kept: kept}
	}
	vs := kept.src
	simplePrefix := isSimpleJSONString(basePrefix) && isSimpleJSONString(vs.distPrefix)

	perDist := len(basePrefix) + len(vs.distPrefix) + 152
	distBuf := make([]byte, 0, n*perDist)
	distSpans := make([]rawSpan, n)
	for i, ke := range kept.indices {
		if !ke.keepDist {
			continue
		}
		v := &vs.items[ke.idx]
		start := uint32(len(distBuf))
		distBuf = appendRewrittenDist(distBuf, basePrefix, vs.distPrefix, simplePrefix, v.version, &vs.dists[v.distIdx])
		distSpans[i] = rawSpan{start: start, end: uint32(len(distBuf))}
	}
	return rewrittenVersions{
		kept:      kept,
		distBuf:   distBuf,
		distSpans: distSpans,
	}
}

func minifyAndEncodeP2(topMembers []topMember, pkgKey string, isMinified bool, versions rewrittenVersions) []byte {
	vs := versions.kept.src
	indices := versions.kept.indices
	keptCount := len(indices)

	out := makeP2OutputBuf(topMembers, pkgKey, vs, keptCount)
	out = appendP2Header(out, topMembers, pkgKey)
	if keptCount == 0 || vs == nil {
		return append(out, `]}}`...)
	}

	body := vs.body
	keys := vs.keys
	arena := vs.fieldArena
	sourceKeyID := vs.sourceKeyID
	distKeyID := vs.distKeyID
	distBuf := versions.distBuf
	distSpans := versions.distSpans
	numKeys := len(keys)

	if isMinified && keptCount > 1 && numKeys <= 64 {
		var prevVal [64]rawSpan
		var orderBuf [2][64]uint16
		var prevOrderLen int
		var prevMask uint64
		curOrderIdx := 0

		for i, ke := range indices {
			v := &vs.items[ke.idx]
			fs := arena[v.fieldOff : v.fieldOff+v.fieldLen]
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, '{')

			if i == 0 {
				firstField := true
				for _, f := range fs {
					kid := int(f.keyID)
					if kid == sourceKeyID {
						continue
					}
					if kid == distKeyID {
						if !ke.keepDist {
							continue
						}
						ds := distSpans[i]
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						out = append(out, distBuf[ds.start:ds.end]...)
						prevVal[f.keyID] = ds
						prevMask |= uint64(1) << f.keyID
						orderBuf[0][prevOrderLen] = f.keyID
						prevOrderLen++
						continue
					}
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					out = append(out, body[f.start:f.end]...)
					prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
					prevMask |= uint64(1) << f.keyID
					orderBuf[0][prevOrderLen] = f.keyID
					prevOrderLen++
				}
				out = append(out, '}')
				continue
			}

			firstField := true
			var curMask uint64
			curOrderIdx ^= 1
			curOrder := &orderBuf[curOrderIdx]
			curOrderLen := 0

			for _, f := range fs {
				kid := int(f.keyID)
				if kid == sourceKeyID {
					continue
				}
				if kid == distKeyID {
					if !ke.keepDist {
						continue
					}
					curMask |= uint64(1) << f.keyID
					curOrder[curOrderLen] = f.keyID
					curOrderLen++
					ds := distSpans[i]
					old := prevVal[f.keyID]
					if old.end == 0 || !bytes.Equal(distBuf[old.start:old.end], distBuf[ds.start:ds.end]) {
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						out = append(out, distBuf[ds.start:ds.end]...)
						prevVal[f.keyID] = ds
					}
					continue
				}
				curMask |= uint64(1) << f.keyID
				curOrder[curOrderLen] = f.keyID
				curOrderLen++
				old := prevVal[f.keyID]
				changed := old.end == 0 ||
					((old.start != f.start || old.end != f.end) &&
						(old.end-old.start != f.end-f.start || !bytes.Equal(body[old.start:old.end], body[f.start:f.end])))
				if changed {
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					out = append(out, body[f.start:f.end]...)
					prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
				}
			}

			if prevMask&^curMask != 0 {
				prevOrder := &orderBuf[curOrderIdx^1]
				for j := range prevOrderLen {
					kid := prevOrder[j]
					if curMask&(uint64(1)<<kid) == 0 {
						if !firstField {
							out = append(out, ',')
						}
						firstField = false
						out = append(out, keys[kid].quotedProp...)
						out = append(out, `"__unset"`...)
						prevVal[kid] = rawSpan{}
					}
				}
			}
			out = append(out, '}')
			prevMask = curMask
			prevOrderLen = curOrderLen
		}
		return append(out, `]}}`...)
	}

	var prevVal []rawSpan
	var prevOrder, curOrder []uint16
	var curGen []uint32
	var gen uint32
	if isMinified && keptCount > 1 {
		prevVal = make([]rawSpan, numKeys)
		prevOrder = make([]uint16, 0, numKeys)
		curOrder = make([]uint16, 0, numKeys)
		curGen = make([]uint32, numKeys)
	}

	for i, ke := range indices {
		v := &vs.items[ke.idx]
		fs := arena[v.fieldOff : v.fieldOff+v.fieldLen]
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, '{')
		if !isMinified || i == 0 {
			firstField := true
			for _, f := range fs {
				kid := int(f.keyID)
				if kid == sourceKeyID {
					continue
				}
				if kid == distKeyID {
					if !ke.keepDist {
						continue
					}
					ds := distSpans[i]
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					out = append(out, distBuf[ds.start:ds.end]...)
					if prevVal != nil {
						prevVal[f.keyID] = ds
						prevOrder = append(prevOrder, f.keyID)
					}
					continue
				}
				if !firstField {
					out = append(out, ',')
				}
				firstField = false
				out = append(out, keys[kid].quotedProp...)
				out = append(out, body[f.start:f.end]...)
				if prevVal != nil {
					prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
					prevOrder = append(prevOrder, f.keyID)
				}
			}
			out = append(out, '}')
			continue
		}

		gen++
		firstField := true
		curOrder = curOrder[:0]
		for _, f := range fs {
			kid := int(f.keyID)
			if kid == sourceKeyID {
				continue
			}
			if kid == distKeyID {
				if !ke.keepDist {
					continue
				}
				curGen[f.keyID] = gen
				curOrder = append(curOrder, f.keyID)
				ds := distSpans[i]
				old := prevVal[f.keyID]
				if old.end == 0 || !bytes.Equal(distBuf[old.start:old.end], distBuf[ds.start:ds.end]) {
					if !firstField {
						out = append(out, ',')
					}
					firstField = false
					out = append(out, keys[kid].quotedProp...)
					out = append(out, distBuf[ds.start:ds.end]...)
					prevVal[f.keyID] = ds
				}
				continue
			}
			curGen[f.keyID] = gen
			curOrder = append(curOrder, f.keyID)
			old := prevVal[f.keyID]
			changed := old.end == 0 ||
				((old.start != f.start || old.end != f.end) &&
					(old.end-old.start != f.end-f.start || !bytes.Equal(body[old.start:old.end], body[f.start:f.end])))
			if changed {
				if !firstField {
					out = append(out, ',')
				}
				firstField = false
				out = append(out, keys[kid].quotedProp...)
				out = append(out, body[f.start:f.end]...)
				prevVal[f.keyID] = rawSpan{start: f.start, end: f.end}
			}
		}
		for _, kid := range prevOrder {
			if curGen[kid] != gen {
				if !firstField {
					out = append(out, ',')
				}
				firstField = false
				out = append(out, keys[kid].quotedProp...)
				out = append(out, `"__unset"`...)
				prevVal[kid] = rawSpan{}
			}
		}
		out = append(out, '}')
		prevOrder, curOrder = curOrder, prevOrder
	}
	return append(out, `]}}`...)
}
