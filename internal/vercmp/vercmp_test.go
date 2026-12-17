// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func npmFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.NPM)
	if !ok {
		t.Fatal("For(npm) returned no comparer")
	}
	return c
}

func TestFor(t *testing.T) {
	npmFor(t)
	pypiFor(t)
	for _, e := range []core.Ecosystem{"oci", "PyPI", ""} {
		if _, ok := For(e); ok {
			t.Errorf("For(%q) returned a comparer", e)
		}
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	c := npmFor(t)
	for _, s := range []string{"not-a-version", "1.2.3.4", "", "latest"} {
		if v, err := c.Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) = %v, %v; want ErrInvalid", s, v, err)
		}
	}
}

func TestStringIsTheInput(t *testing.T) {
	c := npmFor(t)
	for _, s := range []string{"1.2.3", " v1.2.3+build "} {
		v, err := c.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if v.String() != s {
			t.Errorf("String() = %q, want %q", v.String(), s)
		}
	}
}

type foreignVersion struct{}

func (foreignVersion) Compare(Version) (int, error) { return 0, nil }
func (foreignVersion) String() string               { return "1.0.0" }

func TestCompareAcrossComparers(t *testing.T) {
	v, err := npmFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Compare(foreignVersion{}); !errors.Is(err, ErrIncomparable) {
		t.Errorf("Compare(foreign) error = %v, want ErrIncomparable", err)
	}
}

func TestContains(t *testing.T) {
	halfOpen := core.VersionRange{Introduced: "1.0.0", Fixed: "2.0.0"}
	closed := core.VersionRange{Introduced: "1.0.0", LastAffected: "2.0.0"}
	ranges := func(rs ...core.VersionRange) core.VersionSet { return core.VersionSet{Ranges: rs} }
	tests := []struct {
		name string
		set  core.VersionSet
		v    string
		want string // T, F or E
	}{
		{"half-open holds its lower bound", ranges(halfOpen), "1.0.0", "T"},
		{"half-open holds the middle", ranges(halfOpen), "1.5.0", "T"},
		{"half-open holds a prerelease of its fixed version", ranges(halfOpen), "2.0.0-rc.1", "T"},
		{"half-open excludes its fixed version", ranges(halfOpen), "2.0.0", "F"},
		{"half-open excludes below", ranges(halfOpen), "0.9.9", "F"},
		{"half-open excludes a prerelease of its lower bound", ranges(halfOpen), "1.0.0-beta", "F"},
		{"closed holds its last affected version", ranges(closed), "2.0.0", "T"},
		{"closed excludes the next patch", ranges(closed), "2.0.1", "F"},
		{"closed ignores build metadata", ranges(closed), "2.0.0+build.7", "T"},
		{"empty introduced starts at the lowest version", ranges(core.VersionRange{Fixed: "1.0.0"}), "0.0.0-0", "T"},
		{"no upper bound holds everything above", ranges(core.VersionRange{Introduced: "1.0.0"}), "999.0.0", "T"},
		{"a range with no bounds holds every version, as OSV writes introduced 0 with nothing fixed", ranges(core.VersionRange{}), "0.0.0-0", "T"},
		{"All holds a version", core.VersionSet{All: true}, "1.0.0", "T"},
		{"All holds a string that does not parse", core.VersionSet{All: true}, "latest", "T"},
		{"Exact holds its version", core.VersionSet{Exact: []string{"1.0.0", "1.2.3"}}, "1.2.3", "T"},
		{"Exact compares like npm, not like strings", core.VersionSet{Exact: []string{"1.2.3"}}, "v1.2.3", "T"},
		{"Exact excludes other versions", core.VersionSet{Exact: []string{"1.2.3"}}, "1.2.4", "F"},
		{"an empty set holds nothing", core.VersionSet{}, "1.0.0", "F"},
		{"a version that does not parse is an error", ranges(halfOpen), "1.0", "E"},
		{"a lower bound that does not parse is an error", ranges(core.VersionRange{Introduced: "13.0", Fixed: "14.2.30"}), "13.5.0", "E"},
		{"an upper bound that does not parse is an error", ranges(core.VersionRange{Fixed: "2026.05.1"}), "2026.4.0", "E"},
		{"a broken lower bound does not hide a version past fixed", ranges(core.VersionRange{Introduced: "13.0", Fixed: "14.2.30"}), "15.0.0", "F"},
		{"a broken upper bound does not hide a version below introduced", ranges(core.VersionRange{Introduced: "2.0.0", Fixed: "x"}), "1.0.0", "F"},
		{"a broken exact version is an error", core.VersionSet{Exact: []string{"1.2"}}, "1.2.0", "E"},
		{"a broken range is an error when nothing else holds the version", ranges(core.VersionRange{Fixed: "bad"}, halfOpen), "3.0.0", "E"},
		{"a match elsewhere in the set wins over a broken range", ranges(core.VersionRange{Fixed: "bad"}, halfOpen), "1.5.0", "T"},
		{"a range with both fixed and last_affected is an error", ranges(core.VersionRange{Fixed: "2.0.0", LastAffected: "2.0.0"}), "1.0.0", "E"},
	}
	c := npmFor(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, err := Contains(c, tt.set, tt.v)
			if got := answerOf(in, err); got != tt.want {
				t.Errorf("Contains(%+v, %q) = %v, %v; want %s", tt.set, tt.v, in, err, tt.want)
			}
			if tt.want == "E" && !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrInvalidRange) {
				t.Errorf("error %v wraps neither ErrInvalid nor ErrInvalidRange", err)
			}
		})
	}
}

func answerOf(in bool, err error) string {
	switch {
	case err != nil:
		return "E"
	case in:
		return "T"
	}
	return "F"
}

type orderFile struct {
	Semver  string     `json:"semver"`
	Invalid []string   `json:"invalid"`
	Order   [][]string `json:"order"`
}

// TestSemverOrder checks node-semver's own fixture versions, and this package's extra cases,
// against the validity and order that scripts/vercmp-crosscheck recorded from Node semver.
func TestSemverOrder(t *testing.T) {
	var f orderFile
	readJSON(t, "testdata/semver-order.json", &f)
	c := npmFor(t)
	for _, s := range f.Invalid {
		if _, err := c.Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error = %v; semver %s rejects it", s, err, f.Semver)
		}
	}
	type ranked struct {
		v    Version
		rank int
	}
	var all []ranked
	for rank, group := range f.Order {
		for _, s := range group {
			v, err := c.Parse(s)
			if err != nil {
				t.Errorf("Parse(%q) = %v; semver %s accepts it", s, err, f.Semver)
				continue
			}
			all = append(all, ranked{v, rank})
		}
	}
	for _, a := range all {
		for _, b := range all {
			got, err := a.v.Compare(b.v)
			want := cmpInt(a.rank, b.rank)
			if err != nil || cmpInt(got, 0) != want {
				t.Errorf("Compare(%q, %q) = %d, %v; want %d (semver %s ranks %d, %d)", a.v, b.v, got, err, want, f.Semver, a.rank, b.rank)
			}
		}
	}
}

type sampleFile struct {
	Semver    string `json:"semver"`
	Packaging string `json:"packaging"`
	Source    string `json:"source"`
	Records   []struct {
		ID      string          `json:"id"`
		Package string          `json:"package"`
		Set     core.VersionSet `json:"set"`
		Cases   [][2]string     `json:"cases"`
	} `json:"records"`
}

// TestOSVSample checks Contains on real npm OSV records against Node semver's answers.
func TestOSVSample(t *testing.T) {
	var f sampleFile
	readJSON(t, "testdata/osv-sample.json", &f)
	if len(f.Records) != 200 {
		t.Fatalf("sample holds %d records, want 200", len(f.Records))
	}
	c := npmFor(t)
	for _, r := range f.Records {
		for _, tc := range r.Cases {
			in, err := Contains(c, r.Set, tc[0])
			if got := answerOf(in, err); got != tc[1] {
				t.Errorf("%s %s: Contains(%q) = %v, %v; semver %s says %s", r.ID, r.Package, tc[0], in, err, f.Semver, tc[1])
			}
		}
	}
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func TestNPMMatcherLargeNumericPrerelease(t *testing.T) {
	c := npmFor(t)
	// In node-semver, 9007199254740992 and 9007199254740993 round to the same float64 and
	// comparison stops at the first different spelling, so 1.0.0-9007199254740992.b compares
	// equal to 1.0.0-9007199254740993.x even though it orders strictly between .a and .c.
	set := core.VersionSet{Exact: []string{
		"1.0.0-9007199254740993.x",
		"1.0.0-9007199254740992.a",
		"1.0.0-9007199254740992.c",
		"1.0.0-9007199254740992.d",
	}}
	in, err := Contains(c, set, "1.0.0-9007199254740992.b")
	if err != nil || !in {
		t.Errorf("Contains = %v, %v; want true, nil", in, err)
	}
	ms := NewMatcherSet(c, []*Matcher{NewMatcher(c, set), NewMatcher(c, set), NewMatcher(c, set), NewMatcher(c, set)})
	out := make([]uint8, 4)
	if !ms.MatchString("1.0.0-9007199254740992.b", out) || out[0] != SetIn {
		t.Errorf("MatcherSet.MatchString = %v, want SetIn", out)
	}
}
