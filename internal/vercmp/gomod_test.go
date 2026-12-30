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
