// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"errors"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func pypiFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.PyPI)
	if !ok {
		t.Fatal("For(pypi) returned no comparer")
	}
	return c
}

func TestPyPIParseRejectsGarbage(t *testing.T) {
	c := pypiFor(t)
	for _, s := range []string{"not-a-version", "latest", "", "1..0", "1.0+"} {
		if v, err := c.Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) = %v, %v; want ErrInvalid", s, v, err)
		}
	}
}

func TestPyPIStringIsTheInput(t *testing.T) {
	c := pypiFor(t)
	for _, s := range []string{"1.0", " V1.0-1+ABC\n"} {
		v, err := c.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		if v.String() != s {
			t.Errorf("String() = %q, want %q", v.String(), s)
		}
	}
}

func TestPyPIAndNPMAreIncomparable(t *testing.T) {
	p, err := pypiFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	n, err := npmFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Compare(n); !errors.Is(err, ErrIncomparable) {
		t.Errorf("Compare(npm) error = %v, want ErrIncomparable", err)
	}
	if _, err := n.Compare(p); !errors.Is(err, ErrIncomparable) {
		t.Errorf("npm Compare(pypi) error = %v, want ErrIncomparable", err)
	}
}

func TestPyPIContains(t *testing.T) {
	halfOpen := core.VersionRange{Introduced: "1.0", Fixed: "2.0"}
	closed := core.VersionRange{Introduced: "1.0", LastAffected: "2.0"}
	ranges := func(rs ...core.VersionRange) core.VersionSet { return core.VersionSet{Ranges: rs} }
	exact := func(vs ...string) core.VersionSet { return core.VersionSet{Exact: vs} }
	tests := []struct {
		name string
		set  core.VersionSet
		v    string
		want string
	}{
		{"an exact version holds the version PEP 440 calls equal", exact("1.0"), "1.0.0", "T"},
		{"a rule's 1.16 holds 1.16.0", exact("1.16"), "1.16.0", "T"},
		{"exact matching ignores case, separators and leading zeros", exact("1.0RC1"), "1.0.0-rc.01", "T"},
		{"exact matching keeps the epoch", exact("1.0"), "1!1.0", "F"},
		{"a local version lies inside the range of its public version", ranges(halfOpen), "1.0+local", "T"},
		{"a local version of the fixed version is past the half-open range", ranges(halfOpen), "2.0+local", "F"},
		{"a local version of the last affected version is past the closed range", ranges(closed), "2.0+local", "F"},
		{"half-open holds a pre-release of its fixed version", ranges(halfOpen), "2.0rc1", "T"},
		{"half-open holds a dev release of its fixed version", ranges(halfOpen), "2.0.dev0", "T"},
		{"half-open excludes a dev release of its lower bound", ranges(halfOpen), "1.0.dev0", "F"},
		{"half-open holds a post release of its lower bound", ranges(halfOpen), "1.0.post1", "T"},
		{"closed excludes a post release of its last affected version", ranges(closed), "2.0.post1", "F"},
		{"closed holds its last affected version with trailing zeros", ranges(closed), "2.0.0", "T"},
		{"a later epoch is past every range without one", ranges(halfOpen), "1!0.1", "F"},
		{"a pre-release's post 0 sorts after the bare pre-release", exact("2.14.0rc1.post0"), "2.14.0rc1", "F"},
		{"a pre-release's post 0 is listed exactly", exact("2.14.0rc1.post0"), "2.14.0rc1.post0", "T"},
		{"a pre-release's post 0 sorts before its post 1", ranges(core.VersionRange{Introduced: "2.14.0rc1", Fixed: "2.14.0rc1.post0"}), "2.14.0rc1.post1", "F"},
		{"a local version of a post release is past that post release", ranges(core.VersionRange{Introduced: "1.0", LastAffected: "1.0.post1"}), "1.0.post1+local", "F"},
		{"a local version of a dev release is inside the range up to the next dev release", ranges(core.VersionRange{Introduced: "1.0.dev1", Fixed: "1.0.dev2"}), "1.0.dev1+local", "T"},
		{"a pre-release's post release sorts after its local versions", ranges(core.VersionRange{Introduced: "1.0a1+zzz", Fixed: "1.0a1.post1"}), "1.0a1+local", "F"},
		{"a version that does not parse is an error", ranges(halfOpen), "latest", "E"},
		{"a bound that does not parse is an error", ranges(core.VersionRange{Introduced: "0.7.11p3", Fixed: "2.0"}), "1.0", "E"},
		{"a bound that does not parse does not hide a version past the other", ranges(core.VersionRange{Introduced: "0.7.11p3", Fixed: "2.0"}), "3.0", "F"},
		{"a listed version that does not parse is an error for any other version", exact("7.2.0-12.1", "1.0"), "3.0", "E"},
		{"a listed version that parses still matches next to one that does not", exact("7.2.0-12.1", "1.0"), "1.0.0", "T"},
	}
	c := pypiFor(t)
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

// packaging refuses a number longer than CPython's default limit of 4300 digits, which a caller
// can raise. vercmp sets no limit, so a range still holds such a version.
func TestPyPINumbersHaveNoDigitLimit(t *testing.T) {
	long := "1." + strings.Repeat("9", 5000)
	in, err := Contains(pypiFor(t), core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0", Fixed: "2.0"}}}, long)
	if !in || err != nil {
		t.Errorf("Contains([1.0, 2.0), 1.<5000 nines>) = %v, error %v; want true", in, err != nil)
	}
}

type pep440File struct {
	Packaging string           `json:"packaging"`
	Invalid   []string         `json:"invalid"`
	Order     [][]string       `json:"order"`
	Probe     map[string][]int `json:"probe"`
}

func TestPEP440Order(t *testing.T) {
	var f pep440File
	readJSON(t, "testdata/pep440-order.json", &f)
	c := pypiFor(t)
	for _, s := range f.Invalid {
		if _, err := c.Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error = %v; %s rejects it", s, err, f.Packaging)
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
				t.Errorf("Parse(%q) = %v; %s accepts it", s, err, f.Packaging)
				continue
			}
			all = append(all, ranked{v, rank})
		}
	}
	for _, a := range all {
		for _, b := range all {
			got, err := a.v.Compare(b.v)
			if want := cmpInt(a.rank, b.rank); err != nil || cmpInt(got, 0) != want {
				t.Errorf("Compare(%q, %q) = %d, %v; want %d (%s ranks %d, %d)", a.v, b.v, got, err, want, f.Packaging, a.rank, b.rank)
			}
		}
	}
	if len(all) < 3000 {
		t.Errorf("only %d versions ordered", len(all))
	}
}

func TestPEP440Probe(t *testing.T) {
	var f pep440File
	readJSON(t, "testdata/pep440-order.json", &f)
	if len(f.Probe) == 0 {
		t.Fatal("no probes recorded")
	}
	c := pypiFor(t)
	for tmpl, accepted := range f.Probe {
		ok := map[rune]bool{}
		for _, r := range accepted {
			if r > 0xffff {
				t.Errorf("%s accepts %U in %q", f.Packaging, r, tmpl)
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
				t.Errorf("Parse(%q) error = %v; %s says valid = %v", before+string(r)+after, err, f.Packaging, ok[r])
			}
		}
	}
}

func TestPyPIOSVSample(t *testing.T) {
	var f sampleFile
	readJSON(t, "testdata/pypi-osv-sample.json", &f)
	if len(f.Records) != 200 {
		t.Fatalf("sample holds %d records, want 200", len(f.Records))
	}
	c := pypiFor(t)
	for _, r := range f.Records {
		for _, tc := range r.Cases {
			in, err := Contains(c, r.Set, tc[0])
			if got := answerOf(in, err); got != tc[1] {
				t.Errorf("%s %s: Contains(%q) = %v, %v; %s says %s", r.ID, r.Package, tc[0], in, err, f.Packaging, tc[1])
			}
		}
	}
}
