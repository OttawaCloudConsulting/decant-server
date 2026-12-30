// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func rubyGemsFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.RubyGems)
	if !ok {
		t.Fatal("For(rubygems) returned no comparer")
	}
	return c
}

func TestRubyGemsOrderFixture(t *testing.T) {
	b, err := os.ReadFile("testdata/rubygems-order.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		RubyGems string     `json:"rubygems"`
		Invalid  []string   `json:"invalid"`
		Order    [][]string `json:"order"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	c := rubyGemsFor(t)
	if !isTransitive(c) {
		t.Fatal("rubyGemsComparer must be transitive")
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

func TestRubyGemsCriticalEdgeCases(t *testing.T) {
	c := rubyGemsFor(t)
	// Explicit regressions for the two bugs in deps.dev/util/semver's RubyGems comparer:
	// 1. 1.0.0.a.0.1 > 1.0.0.a (deps.dev treats them equal)
	// 2. 1.0.0.RC1 < 1.0.0.a (deps.dev orders RC1 after a)
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0.0.a.0.1", "1.0.0.a", 1},
		{"1.0.0.a", "1.0.0.a.0.1", -1},
		{"1.0.0.RC1", "1.0.0.a", -1},
		{"1.0.0.a", "1.0.0.RC1", 1},
		{"1.0.0.a.0.0", "1.0.0.a", 0},
		{"1.0.0.a0", "1.0.0.a", 0},
		{"1.0.0.0", "1.0", 0},
		{"1.0.0.1", "1.0.0", 1},
		{"1.0.0.a", "1.0.0", -1},
		{"0.0.0.a", "0", -1},
		{"1.a.0.b", "1.0.a.0.b", -1},
		{"1.0.0-alpha.1", "1.0.0.pre.alpha.1", 0},
		{"1.6.1.a", "1.6.1", -1},
		{"1.8.0.rc1", "1.8.0", -1},
	} {
		va, okA := ParseRubyGems(tc.a)
		vb, okB := ParseRubyGems(tc.b)
		if !okA || !okB {
			t.Fatalf("ParseRubyGems(%q)=%v (%q)=%v", tc.a, okA, tc.b, okB)
		}
		if got := CompareRubyGems(va, vb); got != tc.want {
			t.Errorf("CompareRubyGems(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		pa, err := c.Parse(tc.a)
		if err != nil {
			t.Fatal(err)
		}
		pb, err := c.Parse(tc.b)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := pa.Compare(pb); err != nil || got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
}

func TestRubyGemsRangeMatchingAndMatcherSet(t *testing.T) {
	c := rubyGemsFor(t)
	// GHSA-3fhf-6939-qg8p on rest-client: [1.6.1.a, 1.8.0)
	set := core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.6.1.a", Fixed: "1.8.0"}}}
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"1.6.0", false},
		{"1.6.1.a", true},
		{"1.6.1", true},
		{"1.7.3", true},
		{"1.8.0.rc1", true},
		{"1.8.0", false},
	} {
		got, err := Contains(c, set, tc.v)
		if err != nil || got != tc.want {
			t.Errorf("Contains(%q) = %v, %v; want %v, nil", tc.v, got, err, tc.want)
		}
	}
	// Unparseable version against a range advisory must error (never clean).
	if in, err := Contains(c, set, "not-a-version"); err == nil || in {
		t.Errorf("Contains(not-a-version) = %v, %v; want false, error", in, err)
	}

	// Verify MatcherSet (both single-word mask and multi-word words) agrees with Match.
	const n = 70
	matchers := make([]*Matcher, n)
	for i := range n {
		switch {
		case i == 0:
			matchers[i] = nil
		case i == 1:
			matchers[i] = NewMatcher(c, core.VersionSet{Exact: []string{"1.0.0.a", "bad-exact"}})
		case i < 20:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Fixed: "1." + string(rune('0'+i%10)) + ".0"}}})
		case i < 40:
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "2." + string(rune('0'+i%10)) + ".0"}}})
		default:
			lo := "3." + string(rune('0'+i%10)) + ".0.a"
			hi := "3." + string(rune('0'+i%10)) + ".5"
			matchers[i] = NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: lo, Fixed: hi}}})
		}
	}
	ms := NewMatcherSet(c, matchers)
	if !ms.SupportsWords() || ms.WordCount() != 2 {
		t.Fatalf("SupportsWords=%v WordCount=%d, want true, 2", ms.SupportsWords(), ms.WordCount())
	}
	inW := make([]uint64, ms.WordCount())
	openW := make([]uint64, ms.WordCount())
	wantOut := make([]uint8, n)
	gotOut := make([]uint8, n)
	for _, q := range []string{"0.0.1", "1.0.0.a", "1.0.0.a.0.1", "1.0.0.RC1", "2.5.0", "3.4.0.a", "3.4.5", "not-valid"} {
		okW := ms.MatchStringWords(q, inW, openW)
		okS := ms.MatchString(q, gotOut)
		pv, err := c.Parse(q)
		if okW != (err == nil) || okS != (err == nil) {
			t.Fatalf("%q: parsed mismatch okW=%v okS=%v err=%v", q, okW, okS, err)
		}
		if !okW {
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
			if got != wantOut[g] || gotOut[g] != wantOut[g] {
				t.Errorf("%q set %d: words=%d str=%d match=%d", q, g, got, gotOut[g], wantOut[g])
			}
		}
	}
}
