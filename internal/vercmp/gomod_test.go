// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func goFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.Go)
	if !ok {
		t.Fatal("For(go) returned no comparer")
	}
	return c
}

func TestGoOrderFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/go-order.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		XMod    string     `json:"x_mod"`
		Invalid []string   `json:"invalid"`
		Order   [][]string `json:"order"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	c := goFor(t)
	if !isTransitive(c) {
		t.Fatal("goComparer must be transitive")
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

func TestGoRangeMatching(t *testing.T) {
	c := goFor(t)
	// Pseudo-version inside GHSA-hp87-p4gw-j4gq (introduced 0, fixed 3.0.1)
	set := core.VersionSet{Ranges: []core.VersionRange{{Fixed: "3.0.1"}}}
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"v3.0.0-20210107192922-496545a6307b", true},
		{"v3.0.0", true},
		{"3.0.0", true},
		{"v3.0.1", false},
		{"v3.0.1+incompatible", false},
	} {
		got, err := Contains(c, set, tc.v)
		if err != nil || got != tc.want {
			t.Errorf("Contains(%q) = %v, %v; want %v, nil", tc.v, got, err, tc.want)
		}
	}
	// Unparseable version against bounded range must error (reported as unparseable, never clean)
	if in, err := Contains(c, set, "not-a-version"); err == nil || in {
		t.Errorf("Contains(not-a-version) = %v, %v; want false, error", in, err)
	}
	// OSV spelling equivalence for exact version
	exact := core.VersionSet{Exact: []string{"1.5.2"}}
	if in, err := Contains(c, exact, "v1.5.2"); err != nil || !in {
		t.Errorf("Contains(exact 1.5.2, v1.5.2) = %v, %v; want true, nil", in, err)
	}
}

func TestGoBigNumbersAndValueAPI(t *testing.T) {
	c := goFor(t)
	ordered := []string{
		"v0.0.0",
		"v1.2.3",
		"v9999999999999999999.0.0",
		"v10000000000000000000.0.0-alpha.1",
		"v10000000000000000000.0.0",
		"v18446744073709551615.0.0",
		"v18446744073709551616.0.0",
		"v18446744073709551616.1.0",
		"v18446744073709551616.1.1",
		"v999999999999999999999999999999.0.0",
	}
	parsed := make([]GoVersion, len(ordered))
	iface := make([]Version, len(ordered))
	for i, s := range ordered {
		gv, ok := ParseGo(s)
		if !ok {
			t.Fatalf("ParseGo(%q) failed", s)
		}
		pv, err := c.Parse(s)
		if err != nil {
			t.Fatalf("Parse(%q): %v", s, err)
		}
		parsed[i] = gv
		iface[i] = pv
	}
	for i := range ordered {
		for j := range ordered {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := CompareGo(parsed[i], parsed[j]); got != want {
				t.Errorf("CompareGo(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
			if got, err := iface[i].Compare(iface[j]); err != nil || got != want {
				t.Errorf("Compare(%q, %q) = %d, %v; want %d", ordered[i], ordered[j], got, err, want)
			}
		}
	}
}

func TestMatcherSetWordsMatchesMatch(t *testing.T) {
	c := goFor(t)
	// Build 130 sets (> 64 and > 128, so 3 words) exercising exact, leftOpen, rightOpen,
	// bounded spans, unbounded, and broken bounds.
	const n = 130
	matchers := make([]*Matcher, n)
	for i := range n {
		switch {
		case i == 0:
			matchers[i] = nil // unbounded
		case i == 1:
			matchers[i] = NewMatcher(c, core.VersionSet{Exact: []string{"1.5.0", "bad-exact"}})
		case i < 20:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Fixed: "v1." + string(rune('0'+i%10)) + ".0"}}})
		case i < 40:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "v2." + string(rune('0'+i%10)) + ".0"}}})
		case i == 128:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "bad", Fixed: "v3.0.0"}}})
		default:
			maj := i / 10
			min := i % 10
			lo := "v" + string(rune('0'+maj%10)) + "." + string(rune('0'+min)) + ".0"
			hi := "v" + string(rune('0'+maj%10)) + "." + string(rune('0'+min)) + ".5"
			if i%2 == 0 {
				matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: lo, Fixed: hi}}})
			} else {
				matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: lo, LastAffected: hi}}})
			}
		}
	}
	ms := NewMatcherSet(c, matchers)
	if !ms.SupportsWords() || ms.WordCount() != 3 {
		t.Fatalf("SupportsWords=%v WordCount=%d, want true, 3", ms.SupportsWords(), ms.WordCount())
	}
	queries := []string{
		"v0.0.0", "v1.0.0", "v1.5.0", "v1.5.5", "v2.0.0", "v2.9.0",
		"v4.3.0", "v4.3.5", "v9.9.5", "v10.0.0", "not-valid",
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
