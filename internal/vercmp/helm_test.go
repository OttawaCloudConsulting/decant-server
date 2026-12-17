// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"errors"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestHelm(t *testing.T) {
	c, ok := For(core.Helm)
	if !ok {
		t.Fatal("missing Helm comparer")
	}
	var prev Version
	for _, s := range []string{"1.2.3-0", "1.2.3-alpha", "1.2.3-alpha.2", "1.2.3-alpha.11", "v1.2.3-rc.1", "1.2.3+build.03", "1.2.10", "9007199254740992.0.0"} {
		v, err := c.Parse(s)
		if err != nil || v.String() != s {
			t.Fatalf("Parse(%q) = %v, %v", s, v, err)
		}
		if prev != nil {
			if got, err := prev.Compare(v); err != nil || got >= 0 {
				t.Errorf("Compare(%v, %v) = %d, %v", prev, v, got, err)
			}
		}
		prev = v
	}
	npm, _ := npmFor(t).Parse("1.0.0")
	if _, err := prev.Compare(npm); !errors.Is(err, ErrIncomparable) {
		t.Errorf("Compare(npm) = %v", err)
	}
	for _, s := range []string{"", "1", "1.2", "vv1.2.3", "01.2.3", "1.02.3", "1.2.03", "1.2.3-01", "1.2.3-", "1.2.3+build.", "1.2.3_build", "1.2.3 ", "1.x.x", "latest", "1.2.3--1"} {
		if _, err := c.Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error = %v", s, err)
		}
	}
	set := core.VersionSet{
		Exact:  []string{"1.2.3+build"},
		Ranges: []core.VersionRange{{Introduced: "2.0.0", Fixed: "2.1.0"}},
	}
	for v, want := range map[string]bool{"1.2.3+other": true, "v1.2.3": true, "2.0.0-rc.1": false, "2.0.0": true, "v2.0.1": true, "2.1.0-rc.1": true, "2.1.0": false} {
		if got, err := Contains(c, set, v); err != nil || got != want {
			t.Errorf("Contains(%q) = %v, %v, want %v", v, got, err, want)
		}
	}
}
