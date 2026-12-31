// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func cargoFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.Cargo)
	if !ok {
		t.Fatal("For(cargo) returned no comparer")
	}
	return c
}

func TestCargoOrderFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/cargo-order.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		RustSemver string     `json:"rust_semver"`
		Invalid    []string   `json:"invalid"`
		Order      [][]string `json:"order"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	c := cargoFor(t)
	if !isTransitive(c) {
		t.Fatal("cargoComparer must be transitive")
	}
	for _, s := range f.Invalid {
		if v, err := c.Parse(s); err == nil {
			t.Errorf("Parse(%q) = %v, want invalid", s, v)
		}
	}
	type item struct {
		rank int
		v    Version
	}
	var items []item
	for rank, group := range f.Order {
		for _, s := range group {
			v, err := c.Parse(s)
			if err != nil {
				t.Errorf("Parse(%q): %v", s, err)
				continue
			}
			if v.String() != s {
				t.Errorf("String() = %q, want %q", v.String(), s)
			}
			items = append(items, item{rank, v})
		}
	}
	for _, a := range items {
		for _, b := range items {
			got, err := a.v.Compare(b.v)
			if err != nil {
				t.Fatalf("Compare(%q, %q): %v", a.v, b.v, err)
			}
			want := 0
			if a.rank < b.rank {
				want = -1
			} else if a.rank > b.rank {
				want = 1
			}
			if (got < 0 && want >= 0) || (got > 0 && want <= 0) || (got == 0 && want != 0) {
				t.Errorf("Compare(%q, %q) = %d, want sign %d", a.v, b.v, got, want)
			}
		}
	}
}

func TestCargoRangeMatching(t *testing.T) {
	c := cargoFor(t)
	// RUSTSEC lower bound 0.0.0-0 up to fixed 0.8.0 (e.g. remove_dir_all).
	set := core.VersionSet{Ranges: []core.VersionRange{{Introduced: "0.0.0-0", Fixed: "0.8.0"}}}
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"0.0.0-0", true},
		{"0.0.0-alpha.1", true},
		{"0.0.0", true},
		{"0.7.0", true},
		{"0.8.0-rc.1", true},
		{"0.8.0", false},
		{"0.8.0+build.1", false},
	} {
		got, err := Contains(c, set, tc.v)
		if err != nil || got != tc.want {
			t.Errorf("Contains(%q) = %v, %v; want %v, nil", tc.v, got, err, tc.want)
		}
	}
	// Partial versions, wildcards, and non-versions must error against a ranged advisory
	// (reported as unparseable, never clean).
	for _, bad := range []string{"0.9", "1", "1.*", "1.2.x", "*", "^1.0.0", "v0.7.0", "not-a-version"} {
		if in, err := Contains(c, set, bad); err == nil || in {
			t.Errorf("Contains(%q) = %v, %v; want false, error", bad, in, err)
		}
	}
	// Build metadata ignored for exact match.
	exact := core.VersionSet{Exact: []string{"1.0.0"}}
	if in, err := Contains(c, exact, "1.0.0+meta"); err != nil || !in {
		t.Errorf("Contains(exact 1.0.0, 1.0.0+meta) = %v, %v; want true, nil", in, err)
	}
}

func TestCargoMatcherSetEquivalence(t *testing.T) {
	c := cargoFor(t)
	matchers := []*Matcher{
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "0.0.0-0", Fixed: "0.8.0"}}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "0.8.0", Fixed: "0.9.1"}}}),
		NewMatcher(c, core.VersionSet{Exact: []string{"1.6.0", "2.0.0-beta.5"}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "2.0.0-beta.5", LastAffected: "2.0.0-rc.1"}}}),
	}
	ms := NewMatcherSet(c, matchers)
	out := make([]uint8, len(matchers))
	inW := make([]uint64, ms.WordCount())
	openW := make([]uint64, ms.WordCount())
	for _, q := range []string{"0.0.0-0", "0.7.0", "0.8.0", "0.8.3", "0.9.1", "1.6.0", "2.0.0-beta.5", "2.0.0-rc.1", "2.0.0", "0.9", "1.*"} {
		okStr := ms.MatchString(q, out)
		okWords := ms.MatchStringWords(q, inW, openW)
		inMask, openMask, okMask := ms.MatchStringMask(q)
		pv, err := c.Parse(q)
		if okStr != (err == nil) || okWords != okStr || okMask != okStr {
			t.Fatalf("%q: parse mismatch str=%v words=%v mask=%v err=%v", q, okStr, okWords, okMask, err)
		}
		if !okStr {
			continue
		}
		if inW[0] != inMask || openW[0] != openMask {
			t.Errorf("%q: words=(%x,%x) != mask=(%x,%x)", q, inW[0], openW[0], inMask, openMask)
		}
		for i, m := range matchers {
			wantIn, wantErr := m.Contains(pv)
			var want uint8
			switch {
			case wantIn:
				want = SetIn
			case wantErr != nil:
				want = SetOpen
			default:
				want = SetOut
			}
			if out[i] != want {
				t.Errorf("%q matcher %d: got %d, want %d", q, i, out[i], want)
			}
		}
	}
}

func TestCargoUint64Boundaries(t *testing.T) {
	c := cargoFor(t)
	valid := []string{
		"0.0.0",
		"18446744073709551615.0.0",
		"0.18446744073709551615.0",
		"0.0.18446744073709551615",
		"9999999999999999999.0.0",
	}
	for _, s := range valid {
		if _, err := c.Parse(s); err != nil {
			t.Errorf("Parse(%q) failed: %v", s, err)
		}
	}
	invalid := []string{
		"18446744073709551616.0.0",
		"99999999999999999999.0.0",
		"184467440737095516150.0.0",
		"01.0.0",
		"0.01.0",
		"0.0.01",
	}
	for _, s := range invalid {
		if v, err := c.Parse(s); err == nil {
			t.Errorf("Parse(%q) = %v, want invalid", s, v)
		}
	}
}

func TestCargoMatcherSetMultiWordAndZeroAlloc(t *testing.T) {
	c := cargoFor(t)
	// Build 130 sets (>2 uint64 words) exercising unbounded, exact, left-open, right-open,
	// bounded closed/open spans, overlapping spans in one set, empty/inverted spans, and exact-error sets.
	matchers := make([]*Matcher, 0, 132)
	matchers = append(matchers, NewMatcher(c, core.VersionSet{All: true}))
	matchers = append(matchers, NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Fixed: "0.5.0"}}}))
	matchers = append(matchers, NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{LastAffected: "0.6.0"}}}))
	matchers = append(matchers, NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "9.0.0"}}}))
	matchers = append(matchers, NewMatcher(c, core.VersionSet{Exact: []string{"1.2.3", "bad-exact"}}))
	// Multiple overlapping ranges and exact in a single set (tests active-count sweep).
	matchers = append(matchers, NewMatcher(c, core.VersionSet{
		Exact: []string{"1.2.3"},
		Ranges: []core.VersionRange{
			{Introduced: "0.0.0-0", Fixed: "1.5.0"},
			{Introduced: "1.0.0", LastAffected: "1.10.0"},
			{Introduced: "1.2.0", Fixed: "1.2.0"}, // empty half-open span
			{Introduced: "2.0.0", Fixed: "1.0.0"}, // inverted empty span
		},
	}))
	for i := range 125 {
		lo := fmt.Sprintf("1.%d.0", i)
		hi := fmt.Sprintf("1.%d.5", i)
		if i%3 == 0 {
			matchers = append(matchers, NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: lo, LastAffected: hi}}}))
		} else {
			matchers = append(matchers, NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: lo, Fixed: hi}}}))
		}
	}

	ms := NewMatcherSet(c, matchers)
	if !ms.SupportsWords() || ms.WordCount() != 3 {
		t.Fatalf("SupportsWords=%v WordCount=%d, want true, 3", ms.SupportsWords(), ms.WordCount())
	}
	out := make([]uint8, len(matchers))
	inW := make([]uint64, ms.WordCount())
	openW := make([]uint64, ms.WordCount())

	queries := []string{
		"0.0.0-0", "0.4.9", "0.5.0", "0.6.0", "0.6.1",
		"1.0.0", "1.0.5", "1.1.5", "1.2.3", "1.2.3+build.9",
		"1.63.0", "1.64.5", "1.124.5", "2.0.0", "9.0.0-rc.1", "9.0.0", "10.0.0",
		"not-valid",
	}
	for _, q := range queries {
		okStr := ms.MatchString(q, out)
		okWords := ms.MatchStringWords(q, inW, openW)
		pv, err := c.Parse(q)
		if okStr != (err == nil) || okWords != okStr {
			t.Fatalf("%q: parse mismatch str=%v words=%v err=%v", q, okStr, okWords, err)
		}
		if !okStr {
			continue
		}
		outFromMatch := make([]uint8, len(matchers))
		ms.Match(pv, outFromMatch)
		for i, m := range matchers {
			wantIn, wantErr := m.Contains(pv)
			var want uint8
			switch {
			case wantIn:
				want = SetIn
			case wantErr != nil:
				want = SetOpen
			default:
				want = SetOut
			}
			if out[i] != want || outFromMatch[i] != want {
				t.Errorf("%q set %d: out=%d match=%d want=%d", q, i, out[i], outFromMatch[i], want)
			}
			gotIn := (inW[i>>6] & (uint64(1) << (uint(i) & 63))) != 0
			gotOpen := (openW[i>>6] & (uint64(1) << (uint(i) & 63))) != 0
			if gotIn != (want == SetIn) || gotOpen != (want == SetOpen) {
				t.Errorf("%q set %d: words=(in:%v,open:%v) want=%d", q, i, gotIn, gotOpen, want)
			}
		}
	}

	// Verify 0 allocs/op on MatchStringWords, MatchString, and MatchStringMask.
	if allocs := testing.AllocsPerRun(100, func() {
		ms.MatchStringWords("1.64.3", inW, openW)
	}); allocs != 0 {
		t.Errorf("MatchStringWords allocs = %v, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		ms.MatchString("1.64.3", out)
	}); allocs != 0 {
		t.Errorf("MatchString allocs = %v, want 0", allocs)
	}
	msSmall := NewMatcherSet(c, matchers[:20])
	if allocs := testing.AllocsPerRun(100, func() {
		msSmall.MatchStringMask("1.5.3")
	}); allocs != 0 {
		t.Errorf("MatchStringMask allocs = %v, want 0", allocs)
	}
}

func TestCargoMatcherSetBrokenAndLargeFallback(t *testing.T) {
	c := cargoFor(t)
	// Broken range bound triggers non-cargoFast fallback.
	brokenMatchers := []*Matcher{
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "2.0.0"}}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "bad", Fixed: "2.0.0"}}}),
		NewMatcher(c, core.VersionSet{Exact: []string{"1.5.0"}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "0.0.0-0", LastAffected: "1.2.0"}}}),
	}
	msBroken := NewMatcherSet(c, brokenMatchers)
	if msBroken.cargoFast {
		t.Fatal("expected cargoFast=false when broken ranges exist")
	}
	out := make([]uint8, len(brokenMatchers))
	inW := make([]uint64, msBroken.WordCount())
	openW := make([]uint64, msBroken.WordCount())
	for _, q := range []string{"1.0.0", "1.5.0", "2.0.0", "3.0.0"} {
		if !msBroken.MatchString(q, out) || !msBroken.MatchStringWords(q, inW, openW) {
			t.Fatalf("failed to parse %q", q)
		}
		inM, openM, okM := msBroken.MatchStringMask(q)
		if !okM || inM != inW[0] || openM != openW[0] {
			t.Fatalf("%q: mask=(%x,%x) != words=(%x,%x)", q, inM, openM, inW[0], openW[0])
		}
		pv, _ := c.Parse(q)
		for i, m := range brokenMatchers {
			wantIn, wantErr := m.Contains(pv)
			want := SetOut
			if wantIn {
				want = SetIn
			} else if wantErr != nil {
				want = SetOpen
			}
			if out[i] != want {
				t.Errorf("%q broken[%d]: got %d, want %d", q, i, out[i], want)
			}
		}
	}

	// Large set exceeding maxWordMaskTable exercises the non-table cargoSpans fallback.
	const bigN = 450
	bigMatchers := make([]*Matcher, bigN)
	for i := range bigN {
		bigMatchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{
			Introduced: fmt.Sprintf("%d.0.0", i),
			Fixed:      fmt.Sprintf("%d.5.0", i),
		}}})
	}
	msBig := NewMatcherSet(c, bigMatchers)
	if !msBig.cargoFast || msBig.cargoSlotWords != nil {
		t.Fatalf("expected cargoFast=true and cargoSlotWords=nil for %d sets", bigN)
	}
	bigOut := make([]uint8, bigN)
	bigIn := make([]uint64, msBig.WordCount())
	bigOpen := make([]uint64, msBig.WordCount())
	for _, q := range []string{"0.0.0", "0.5.0", "200.2.0", "449.4.9", "450.0.0"} {
		if !msBig.MatchString(q, bigOut) || !msBig.MatchStringWords(q, bigIn, bigOpen) {
			t.Fatalf("big parse failed for %q", q)
		}
		pv, _ := c.Parse(q)
		for i, m := range bigMatchers {
			wantIn, _ := m.Contains(pv)
			gotIn := (bigIn[i>>6] & (uint64(1) << (uint(i) & 63))) != 0
			if gotIn != wantIn || (bigOut[i] == SetIn) != wantIn {
				t.Errorf("big %q[%d]: words=%v out=%d want=%v", q, i, gotIn, bigOut[i], wantIn)
			}
		}
	}
}
