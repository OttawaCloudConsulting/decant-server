// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"errors"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func nugetFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.NuGet)
	if !ok {
		t.Fatal("For(nuget) returned no comparer")
	}
	return c
}

func TestNuGetStringIsTheInput(t *testing.T) {
	c := nugetFor(t)
	for _, s := range []string{"1.0.0.0", " 1 . 0-Beta+Build "} {
		v, err := c.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if v.String() != s {
			t.Errorf("String() = %q, want %q", v.String(), s)
		}
	}
}

func TestNuGetAndNPMAreIncomparable(t *testing.T) {
	g, err := nugetFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	n, err := npmFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Compare(n); !errors.Is(err, ErrIncomparable) {
		t.Errorf("Compare(npm) error = %v, want ErrIncomparable", err)
	}
	if _, err := n.Compare(g); !errors.Is(err, ErrIncomparable) {
		t.Errorf("npm Compare(nuget) error = %v, want ErrIncomparable", err)
	}
}

func TestNuGetContains(t *testing.T) {
	halfOpen := core.VersionRange{Introduced: "1.0.0", Fixed: "2.0.0"}
	closed := core.VersionRange{Introduced: "1.0", LastAffected: "2.0"}
	ranges := func(rs ...core.VersionRange) core.VersionSet { return core.VersionSet{Ranges: rs} }
	exact := func(vs ...string) core.VersionSet { return core.VersionSet{Exact: vs} }
	tests := []struct {
		name string
		set  core.VersionSet
		v    string
		want string
	}{
		{"1.0.0 equals 1.0.0.0", exact("1.0.0"), "1.0.0.0", "T"},
		{"a MAL record's 1.2.0 holds the four-part 1.2.0.0", exact("1.2.0"), "1.2.0.0", "T"},
		{"1.0 equals 1.0.0", exact("1.0"), "1.0.0", "T"},
		{"a fourth number other than 0 is a different version", exact("1.0.0"), "1.0.0.1", "F"},
		{"-Beta equals -beta", exact("1.0.0-Beta"), "1.0.0-beta", "T"},
		{"build metadata is ignored", exact("1.0.0"), "1.0.0+build.5", "T"},
		{"leading zeros in version numbers are ignored", exact("1.0.0"), "01.00.0", "T"},
		{"whitespace around the version and its numbers is ignored", exact("1.0.0"), "\t1 . 0.0 ", "T"},
		{"half-open holds a prerelease of its fixed version", ranges(halfOpen), "2.0.0-rc.1", "T"},
		{"half-open excludes its fixed version in four parts", ranges(halfOpen), "2.0.0.0", "F"},
		{"half-open holds a fourth number below its fixed version", ranges(halfOpen), "1.9.9.9", "T"},
		{"closed holds its last affected version with build metadata", ranges(closed), "2.0.0.0+meta", "T"},
		{"a numeric prerelease label sorts before a word", ranges(core.VersionRange{Introduced: "1.0.0-2", Fixed: "1.0.0-a"}), "1.0.0-10", "T"},
		{"a prerelease number above 2^31-1 sorts as a word", ranges(core.VersionRange{Introduced: "1.0.0-10a", Fixed: "1.0.0-a"}), "1.0.0-2147483648", "T"},
		{"a wildcard is not a version", ranges(halfOpen), "1.*", "E"},
		{"a version number above 2^31-1 is not a version", ranges(halfOpen), "2147483648.0.0", "E"},
		{"a numeric prerelease label with a leading zero is not a version", ranges(halfOpen), "1.0.0-beta.01", "E"},
		{"a listed version that does not parse is an error for any other version", exact("1.0.0-01", "1.0.0"), "3.0.0", "E"},
		{"a listed version that parses still matches next to one that does not", exact("1.0.0-01", "1.0.0"), "1.0.0.0", "T"},
	}
	c := nugetFor(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, err := Contains(c, tt.set, tt.v)
			if got := answerOf(in, err); got != tt.want {
				t.Errorf("Contains(%+v, %q) = %v, %v; want %s", tt.set, tt.v, in, err, tt.want)
			}
			if tt.want == "E" && !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
		})
	}
}

type nugetOrderFile struct {
	NuGetVersioning string           `json:"nuget_versioning"`
	Invalid         []string         `json:"invalid"`
	Order           [][]string       `json:"order"`
	Probe           map[string][]int `json:"probe"`
}

// nugetSynthetic are the strings on which the slice 3 prototype found semver.NuGet and
// NuGet.Versioning 8.0.0 differ: semver.NuGet alone accepts the first eight, NuGet.Versioning
// alone the last two. testdata/nuget-order.json records NuGet.Versioning's answer for each.
var nugetSynthetic = []string{
	"1.*", "1.0.*", "1.0.0-*", "2147483648.0.0", "1.2147483648", "1.0.0-01", "1.0.0-00", "1.0.0-beta.01",
	" 1.0.0", "1.0.0 ",
}

// TestNuGetOrder checks the validity and order that scripts/vercmp-crosscheck recorded from
// NuGet.Versioning for the prototype's synthetic strings, further edge cases and crossed spellings.
func TestNuGetOrder(t *testing.T) {
	var f nugetOrderFile
	readJSON(t, "testdata/nuget-order.json", &f)
	c := nugetFor(t)
	recorded := map[string]bool{}
	for _, s := range f.Invalid {
		recorded[s] = true
		if _, err := c.Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error = %v; %s rejects it", s, err, f.NuGetVersioning)
		}
	}
	type ranked struct {
		v    Version
		rank int
	}
	var all []ranked
	for rank, group := range f.Order {
		for _, s := range group {
			recorded[s] = true
			v, err := c.Parse(s)
			if err != nil {
				t.Errorf("Parse(%q) = %v; %s accepts it", s, err, f.NuGetVersioning)
				continue
			}
			all = append(all, ranked{v, rank})
		}
	}
	for _, s := range nugetSynthetic {
		if !recorded[s] {
			t.Errorf("%q: no answer from %s in the fixture", s, f.NuGetVersioning)
		}
	}
	for _, a := range all {
		for _, b := range all {
			got, err := a.v.Compare(b.v)
			if want := cmpInt(a.rank, b.rank); err != nil || cmpInt(got, 0) != want {
				t.Errorf("Compare(%q, %q) = %d, %v; want %d (%s ranks %d, %d)", a.v, b.v, got, err, want, f.NuGetVersioning, a.rank, b.rank)
			}
		}
	}
	if len(all) < 700 {
		t.Errorf("only %d versions ordered", len(all))
	}
}

// TestNuGetProbe checks Parse against NuGet.Versioning for every code point of the Basic
// Multilingual Plane at each recorded place in a version.
func TestNuGetProbe(t *testing.T) {
	var f nugetOrderFile
	readJSON(t, "testdata/nuget-order.json", &f)
	if len(f.Probe) == 0 {
		t.Fatal("no probes recorded")
	}
	c := nugetFor(t)
	for tmpl, accepted := range f.Probe {
		ok := map[rune]bool{}
		for _, r := range accepted {
			if r > 0xffff {
				t.Errorf("%s accepts %U in %q", f.NuGetVersioning, r, tmpl)
			}
			ok[rune(r)] = true
		}
		before, after, _ := strings.Cut(tmpl, "{}")
		for r := rune(0); r <= 0xffff; r++ {
			if 0xd800 <= r && r <= 0xdfff {
				continue
			}
			_, err := c.Parse(before + string(r) + after)
			if (err == nil) != ok[r] {
				t.Errorf("Parse(%q) error = %v; %s says valid = %v", before+string(r)+after, err, f.NuGetVersioning, ok[r])
			}
		}
	}
}
