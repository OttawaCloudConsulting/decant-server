// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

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

func TestRubyGemsPrereleaseZeroRuns(t *testing.T) {
	c := rubyGemsFor(t)

	for _, tc := range []struct {
		a, b string
		want int
	}{
		// Unsuccessful zero run ending in a nonzero digit, followed by a matching zero run.
		{"0.0.0.1.0.0.a", "0.0.0.1.a", 0},
		{"0.0.0.1.0.0.a", "0.0.0.1", -1},
		{"1.0.0.2.0.0.a", "1.0.0.2.a", 0},
		{"1.0.0.10.0.a", "1.0.0.10.a", 0},
		// Nonzero digit immediately before a letter: zero run does not match.
		{"0.0.0.1a", "0.0.0.1.a", 0},
		{"0.0.0.1a", "0.0.1.a", -1},
		{"1.0.0.10a", "1.0.0.10.a", 0},
		{"1.0.0.10a", "1.0.0.1.a", 1},
		// Leading zeros in a nonzero segment vs dot-separated zero segments.
		{"1.00.a", "1.a", 0},
		{"1.01a", "1.1.a", 0},
		{"1.0.01.0.a", "1.0.1.a", 0},
		// Only the first matching zero run is stripped (Ruby sub!, not gsub!):
		// "1.0.a.0.b" -> [1,"a",0,"b"], while "1.a.0.b" -> [1,"a","b"].
		{"1.0.a.0.b", "1.a.0.b", 1},
		{"1.0.a.0.b", "1.a.b", 1},
		{"1.a.0.b", "1.a.b", 0},
		{"0.0.1.0.a.0.b", "0.0.1.a.0.b", 1},
		{"0.0.1.0.a.0.b", "0.0.1.a.b", 1},
		{"0.0.1.a.0.b", "0.0.1.a.b", 0},
		// Zero runs at start of string (\A).
		{"0.0.0.a", "0.a", 0},
		// Dash expansion (- -> .pre.) after unsuccessful zero runs, plus trailing zero strip.
		{"0.0.0.1.0.0-alpha", "0.0.0.1-alpha", 0},
		{"0.0.0.1--a", "0.0.0.1.pre.pre.a", 0},
		{"0.0.0.1.0.0.a.0.0", "0.0.0.1.a", 0},
	} {
		pa, err := c.Parse(tc.a)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.a, err)
		}
		pb, err := c.Parse(tc.b)
		if err != nil {
			t.Fatalf("Parse(%q): %v", tc.b, err)
		}
		if got, err := pa.Compare(pb); err != nil || got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tc.a, tc.b, got, err, tc.want)
		}
	}

	// Regression for quadratic scanning of long zero runs ending in a nonzero digit.
	prefix := strings.Repeat("0.", 50000) + "1"
	longWithZeroRun := prefix + ".0.0.a"
	longCanonical := prefix + ".a"

	start := time.Now()
	pa, err := c.Parse(longWithZeroRun)
	if err != nil {
		t.Fatalf("Parse(longWithZeroRun): %v", err)
	}
	pb, err := c.Parse(longCanonical)
	if err != nil {
		t.Fatalf("Parse(longCanonical): %v", err)
	}
	pr, err := c.Parse(prefix)
	if err != nil {
		t.Fatalf("Parse(prefix): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("parsing 50k-segment zero-run versions took %v, expected linear time", elapsed)
	}
	if got, err := pa.Compare(pb); err != nil || got != 0 {
		t.Errorf("Compare(longWithZeroRun, longCanonical) = %d, %v; want 0", got, err)
	}
	if got, err := pa.Compare(pr); err != nil || got != -1 {
		t.Errorf("Compare(longWithZeroRun, prefix) = %d, %v; want -1", got, err)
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

func TestRubyGemsMaskTableSweepLineEdgeCases(t *testing.T) {
	c := rubyGemsFor(t)
	// <= 64 sets with no broken ranges triggers rubyMaskTable.
	matchers := []*Matcher{
		nil, // 0: unbounded
		NewMatcher(c, core.VersionSet{All: true}), // 1: All
		NewMatcher(c, core.VersionSet{Exact: []string{"1.0", "1.0.0.0", "1.2.3.rc1", "70000.0.0", "1.2.3.4.5", "1.99999999999999999999", "not-a-ver"}}),            // 2: exact + equivalent + non-packed + exactErr
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Fixed: "1.0.0"}}}),                                                                              // 3: leftOpen open
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{LastAffected: "1.0.0"}}}),                                                                       // 4: leftOpen closed
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "2.0.0"}}}),                                                                         // 5: rightOpen
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "2.0.0"}, {Introduced: "2.0.0", Fixed: "3.0.0"}}}),                  // 6: adjacent spans in same set
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "3.0.0"}, {Introduced: "2.0.0", LastAffected: "4.0.0"}}}),           // 7: overlapping spans in same set
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "2.0.0", Fixed: "2.0.0"}}}),                                                         // 8: empty point span (open)
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "2.0.0", LastAffected: "2.0.0"}}}),                                                  // 9: closed point span
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "3.0.0", Fixed: "2.0.0"}}}),                                                         // 10: inverted empty span
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "0", Fixed: "8.0.5.2"}}}),                                                           // 11: long-lived introduced=0 span
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.2.0.a", Fixed: "1.2.0"}, {Introduced: "70000.0.0", LastAffected: "70000.1.0"}}}), // 12: prerelease & >65535 spans
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.2.3.4.5", Fixed: "1.2.3.5"}}, Exact: []string{"1.0.0"}}),                         // 13: 5-seg span + shared exact
		NewMatcher(c, core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.99999999999999999999", Fixed: "2.0.0"}}}),                                        // 14: bigint span
	}
	ms := NewMatcherSet(c, matchers)
	if !ms.SupportsMask() || ms.rubyTable == nil {
		t.Fatalf("expected SupportsMask=true and rubyTable!=nil, got SupportsMask=%v rubyTable=%v", ms.SupportsMask(), ms.rubyTable)
	}

	queries := []string{
		"0", "0.0.0.a", "0.0.1", "0.9.9", "1.0.0.a", "1.0", "1.0.0", "1.0.0.0", "1.0.1",
		"1.2.0.a", "1.2.0.b", "1.2.0", "1.2.3.rc1", "1.2.3.4", "1.2.3.4.5", "1.2.3.4.6", "1.2.3.5",
		"1.99999999999999999998", "1.99999999999999999999", "1.99999999999999999999.1",
		"2.0.0.a", "2.0", "2.0.0", "2.5.0", "3.0.0.a", "3.0.0", "3.5.0", "4.0.0", "4.0.0.1",
		"8.0.5.1", "8.0.5.2", "9.0.0", "65535.65535.65535.65535",
		"69999.9.9", "70000.0.0.a", "70000.0.0", "70000.0.5", "70000.1.0", "70000.1.1",
	}

	gotOut := make([]uint8, len(matchers))
	wantOut := make([]uint8, len(matchers))
	for _, q := range queries {
		inMask, openMask, ok := ms.MatchStringMask(q)
		if !ok {
			t.Fatalf("MatchStringMask(%q) failed to parse", q)
		}
		if !ms.MatchString(q, gotOut) {
			t.Fatalf("MatchString(%q) failed to parse", q)
		}
		pv, err := c.Parse(q)
		if err != nil {
			t.Fatalf("Parse(%q): %v", q, err)
		}
		ms.Match(pv, wantOut)
		for g, m := range matchers {
			var want uint8
			if m == nil {
				want = SetIn
			} else {
				in, err := m.Contains(pv)
				switch {
				case in:
					want = SetIn
				case err != nil:
					want = SetOpen
				default:
					want = SetOut
				}
			}
			var gotMask uint8
			bit := uint64(1) << g
			switch {
			case inMask&bit != 0:
				gotMask = SetIn
			case openMask&bit != 0:
				gotMask = SetOpen
			default:
				gotMask = SetOut
			}
			if gotMask != want || gotOut[g] != want || wantOut[g] != want {
				t.Errorf("%q set %d: mask=%d str=%d match=%d want=%d", q, g, gotMask, gotOut[g], wantOut[g], want)
			}
		}
	}
}
