// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func composerFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.Composer)
	if !ok {
		t.Fatal("For(composer) returned no comparer")
	}
	return c
}

func TestComposerOrderFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/composer-order.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		ComposerSemver string     `json:"composer_semver"`
		PHP            string     `json:"php"`
		Invalid        []string   `json:"invalid"`
		Order          [][]string `json:"order"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	c := composerFor(t)
	if !isTransitive(c) {
		t.Fatal("composerComparer must be transitive")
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

func TestComposerStabilityAndRangeMatching(t *testing.T) {
	c := composerFor(t)
	// Stability order: dev < alpha < beta < RC < stable < patch.
	ordered := []string{
		"1.0.0-dev",
		"1.0.0alpha1",
		"1.0.0alpha2",
		"1.0.0-beta.1",
		"1.0.0RC1",
		"1.0.0",
		"1.0.0p1",
		"1.0.0-patch2",
	}
	for i := range len(ordered) - 1 {
		a, err := c.Parse(ordered[i])
		if err != nil {
			t.Fatalf("Parse(%q): %v", ordered[i], err)
		}
		b, err := c.Parse(ordered[i+1])
		if err != nil {
			t.Fatalf("Parse(%q): %v", ordered[i+1], err)
		}
		got, err := a.Compare(b)
		if err != nil || got >= 0 {
			t.Errorf("Compare(%q, %q) = %d, %v; want < 0", ordered[i], ordered[i+1], got, err)
		}
	}

	// Leading v equivalence (e.g. catfan/medoo v1.7.4 vs OSV fixed 1.7.5).
	set := core.VersionSet{Ranges: []core.VersionRange{{Fixed: "1.7.5"}}}
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"v1.7.4", true},
		{"1.7.4", true},
		{"v1.7.5-RC1", true},
		{"v1.7.5", false},
		{"1.7.5", false},
		{"1.7.5p1", false},
	} {
		got, err := Contains(c, set, tc.v)
		if err != nil || got != tc.want {
			t.Errorf("Contains(%q) = %v, %v; want %v, nil", tc.v, got, err, tc.want)
		}
	}

	// Unparseable version against a range advisory must report an error (never clean).
	for _, bad := range []string{"not-a-version", "dev-main", "1.5.7c", "6.0.0-GM"} {
		if in, err := Contains(c, set, bad); err == nil || in {
			t.Errorf("Contains(%q) = %v, %v; want false, error", bad, in, err)
		}
	}

	// Exact version matches across v-prefix and alias spellings.
	exact := core.VersionSet{Exact: []string{"1.7.4", "1.0.0-pl1"}}
	for _, v := range []string{"v1.7.4", "1.7.4.0", "1.0.0p1", "1.0.0-patch.1"} {
		if in, err := Contains(c, exact, v); err != nil || !in {
			t.Errorf("Contains(exact, %q) = %v, %v; want true, nil", v, in, err)
		}
	}
}

func TestComposerMatcherSetParity(t *testing.T) {
	c := composerFor(t)
	const n = 70
	matchers := make([]*Matcher, n)
	for i := range n {
		switch {
		case i == 0:
			matchers[i] = nil
		case i == 1:
			matchers[i] = NewMatcher(c, core.VersionSet{Exact: []string{"v1.7.4", "bad-exact"}})
		case i < 20:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Fixed: "1." + string(rune('0'+i%10)) + ".0"}}})
		case i < 40:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "2." + string(rune('0'+i%10)) + ".0-RC1"}}})
		case i == 68:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.5.7c", Fixed: "3.0.0"}}})
		default:
			maj := i / 10
			min := i % 10
			lo := string(rune('0'+maj%10)) + "." + string(rune('0'+min)) + ".0"
			hi := string(rune('0'+maj%10)) + "." + string(rune('0'+min)) + ".5"
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: lo, Fixed: hi}}})
		}
	}
	ms := NewMatcherSet(c, matchers)
	if !ms.SupportsWords() || ms.WordCount() != 2 {
		t.Fatalf("SupportsWords=%v WordCount=%d, want true, 2", ms.SupportsWords(), ms.WordCount())
	}
	queries := []string{
		"0.9.0", "1.0.0-alpha1", "1.0.0RC1", "1.0.0", "1.0.0p1", "1.7.4", "v1.7.4",
		"2.3.0-alpha1", "2.3.0-RC1", "2.3.0", "4.5.2", "6.8.5", "not-valid", "dev-main",
	}
	inW := make([]uint64, ms.WordCount())
	openW := make([]uint64, ms.WordCount())
	wantOut := make([]uint8, n)
	gotOut := make([]uint8, n)
	for _, q := range queries {
		okWords := ms.MatchStringWords(q, inW, openW)
		okStr := ms.MatchString(q, gotOut)
		pv, err := c.Parse(q)
		if okWords != (err == nil) || okStr != (err == nil) {
			t.Fatalf("%q: parsed mismatch words=%v str=%v err=%v", q, okWords, okStr, err)
		}
		if !okWords {
			continue
		}
		ms.Match(pv, wantOut)
		for g := range n {
			var got uint8
			bit := uint64(1) << (uint(g) & 63)
			switch {
			case inW[g>>6]&bit != 0:
				got = SetIn
			case openW[g>>6]&bit != 0:
				got = SetOpen
			default:
				got = SetOut
			}
			if got != wantOut[g] {
				t.Errorf("%q set %d: MatchStringWords=%d, Match=%d", q, g, got, wantOut[g])
			}
			if gotOut[g] != wantOut[g] {
				t.Errorf("%q set %d: MatchString=%d, Match=%d", q, g, gotOut[g], wantOut[g])
			}
		}
	}
}

func TestComposerSweepTableParity(t *testing.T) {
	c := composerFor(t)
	// Exercise every interval shape: unbounded, exact (with duplicates and v-aliases),
	// left-open closed/open, right-open, overlapping and adjacent ranges within one set,
	// empty/inverted ranges, single-point closed ranges, broken bounds, calver, numeric
	// branches, >8 tokens, and >19-digit big integers.
	baseMatchers := []*Matcher{
		nil,
		NewMatcher(c, core.VersionSet{Exact: []string{"1.0.0", "v1.0.0", "1.0.0.0", "2024.03.15", "1.0.0.0.1.2.3.4.5", "1.999999999999999999999999.0"}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{
			{Introduced: "1.0.0", Fixed: "2.0.0"},
			{Introduced: "2.0.0", Fixed: "3.0.0"},        // adjacent to previous range in same set
			{Introduced: "1.5.0", LastAffected: "2.5.0"}, // overlaps both
		}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{
			{Introduced: "3.0.0", Fixed: "2.0.0"},        // inverted (empty)
			{Introduced: "2.0.0", Fixed: "2.0.0"},        // half-open equal (empty)
			{Introduced: "2.2.0", LastAffected: "2.2.0"}, // single-point closed
		}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Fixed: "1.5.0"}}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{LastAffected: "1.5.0"}}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "4.0.0-RC1"}}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "bad-ver", Fixed: "2.0.0"}}}),
		NewMatcher(c, core.VersionSet{Exact: []string{"1.5.0", "not-valid"}}),
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "8.x-dev", Fixed: "9.0.0"}}}),
	}
	queries := []string{
		"0.1.0", "1.0.0-alpha1", "1.0.0", "v1.0.0", "1.0.0p1", "1.5.0-RC1", "1.5.0", "1.5.0p1",
		"2.0.0-dev", "2.0.0", "2.2.0", "2.5.0", "2.5.1", "3.0.0-RC1", "3.0.0",
		"4.0.0-beta1", "4.0.0-RC1", "4.0.0", "8.x-dev", "8.9999999.9999999.9999999-dev",
		"2024.03.15", "1.0.0.0.1.2.3.4.5", "1.999999999999999999999999.0", "1.999999999999999999999998.0",
		"dev-main", "not-a-version",
	}

	// Verify both mask mode (<= 64 sets) and multi-word mode (> 64 sets).
	for _, total := range []int{len(baseMatchers), 130} {
		matchers := make([]*Matcher, total)
		for i := range total {
			matchers[i] = baseMatchers[i%len(baseMatchers)]
		}
		ms := NewMatcherSet(c, matchers)
		if ms.composerTable == nil {
			t.Fatalf("total=%d: expected composerTable to be built", total)
		}
		inW := make([]uint64, ms.WordCount())
		openW := make([]uint64, ms.WordCount())
		gotStr := make([]uint8, total)
		gotMatch := make([]uint8, total)
		for _, q := range queries {
			pv, perr := c.Parse(q)
			okW := ms.MatchStringWords(q, inW, openW)
			okS := ms.MatchString(q, gotStr)
			if okW != (perr == nil) || okS != (perr == nil) {
				t.Fatalf("total=%d %q: parse mismatch okW=%v okS=%v err=%v", total, q, okW, okS, perr)
			}
			if !okW {
				continue
			}
			ms.Match(pv, gotMatch)
			var maskIn, maskOpen uint64
			if ms.SupportsMask() {
				var okM bool
				maskIn, maskOpen, okM = ms.MatchStringMask(q)
				if !okM {
					t.Fatalf("total=%d %q: MatchStringMask failed", total, q)
				}
			}
			for g, m := range matchers {
				want := SetOut
				if m == nil {
					want = SetIn
				} else if in, err := m.Contains(pv); in {
					want = SetIn
				} else if err != nil {
					want = SetOpen
				}
				bit := uint64(1) << (uint(g) & 63)
				gotW := SetOut
				if inW[g>>6]&bit != 0 {
					gotW = SetIn
				} else if openW[g>>6]&bit != 0 {
					gotW = SetOpen
				}
				if gotW != want || gotStr[g] != want || gotMatch[g] != want {
					t.Errorf("total=%d %q set %d: gotW=%d gotS=%d gotM=%d want=%d", total, q, g, gotW, gotStr[g], gotMatch[g], want)
				}
				if ms.SupportsMask() {
					gotMask := SetOut
					if maskIn&bit != 0 {
						gotMask = SetIn
					} else if maskOpen&bit != 0 {
						gotMask = SetOpen
					}
					if gotMask != want {
						t.Errorf("total=%d %q set %d: mask=%d want=%d", total, q, g, gotMask, want)
					}
				}
			}
		}
	}
}
