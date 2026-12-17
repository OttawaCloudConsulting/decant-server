// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func BenchmarkPerfVercmp(b *testing.B) {
	b.Run("npm", func(b *testing.B) {
		c, _ := For(core.NPM)
		vs := make([]string, 0, 1000)
		for maj := 0; maj < 40; maj++ {
			for min := 0; min < 5; min++ {
				for pat := 0; pat < 5; pat++ {
					if pat == 4 {
						vs = append(vs, fmt.Sprintf("%d.%d.%d-beta.%d", maj, min, pat, min+1))
					} else {
						vs = append(vs, fmt.Sprintf("%d.%d.%d", maj, min, pat))
					}
				}
			}
		}
		var sets []core.VersionSet
		raw, err := os.ReadFile("testdata/renovate-ranges.json")
		if err != nil {
			b.Fatal(err)
		}
		if err := json.Unmarshal(raw, &sets); err != nil {
			b.Fatal(err)
		}
		exact50 := make([]string, 50)
		for i := range 50 {
			exact50[i] = vs[i*len(vs)/50]
		}
		exactSet := core.VersionSet{Exact: exact50}

		b.Run("Parse", func(b *testing.B) {
			for b.Loop() {
				for _, s := range vs {
					if _, err := c.Parse(s); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		parsed := make([]Version, len(vs))
		for i, s := range vs {
			parsed[i], _ = c.Parse(s)
		}
		b.Run("Compare", func(b *testing.B) {
			for b.Loop() {
				for i := 1; i < len(parsed); i++ {
					if _, err := parsed[i].Compare(parsed[i-1]); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		b.Run("MatcherRanges50", func(b *testing.B) {
			ms := make([]*Matcher, len(sets))
			for i, s := range sets {
				ms[i] = NewMatcher(c, s)
			}
			b.ResetTimer()
			for b.Loop() {
				for _, pv := range parsed {
					for _, m := range ms {
						if _, err := m.Contains(pv); err != nil {
							b.Fatal(err)
						}
					}
				}
			}
		})
		b.Run("MatcherExact50", func(b *testing.B) {
			m := NewMatcher(c, exactSet)
			b.ResetTimer()
			for b.Loop() {
				for _, pv := range parsed {
					if _, err := m.Contains(pv); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	})

	b.Run("pypi", func(b *testing.B) {
		c, _ := For(core.PyPI)
		var doc struct {
			Order [][]string `json:"order"`
		}
		raw, err := os.ReadFile("testdata/pep440-order.json")
		if err != nil {
			b.Fatal(err)
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			b.Fatal(err)
		}
		var vs []string
		for _, grp := range doc.Order {
			for _, s := range grp {
				if _, err := c.Parse(s); err == nil {
					vs = append(vs, s)
				}
			}
		}
		if len(vs) == 0 {
			b.Fatal("no pypi versions loaded")
		}
		b.Run("Parse", func(b *testing.B) {
			for b.Loop() {
				for _, s := range vs {
					if _, err := c.Parse(s); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		parsed := make([]Version, len(vs))
		for i, s := range vs {
			parsed[i], _ = c.Parse(s)
		}
		b.Run("Compare", func(b *testing.B) {
			for b.Loop() {
				for i := 1; i < len(parsed); i++ {
					if _, err := parsed[i].Compare(parsed[i-1]); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	})

	b.Run("nuget", func(b *testing.B) {
		c, _ := For(core.NuGet)
		var doc struct {
			Order [][]string `json:"order"`
		}
		raw, err := os.ReadFile("testdata/nuget-order.json")
		if err != nil {
			b.Fatal(err)
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			b.Fatal(err)
		}
		var vs []string
		for _, grp := range doc.Order {
			for _, s := range grp {
				if _, err := c.Parse(s); err == nil {
					vs = append(vs, s)
				}
			}
		}
		if len(vs) == 0 {
			b.Fatal("no nuget versions loaded")
		}
		b.Run("Parse", func(b *testing.B) {
			for b.Loop() {
				for _, s := range vs {
					if _, err := c.Parse(s); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		parsed := make([]Version, len(vs))
		for i, s := range vs {
			parsed[i], _ = c.Parse(s)
		}
		b.Run("Compare", func(b *testing.B) {
			for b.Loop() {
				for i := 1; i < len(parsed); i++ {
					if _, err := parsed[i].Compare(parsed[i-1]); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	})

	b.Run("maven", func(b *testing.B) {
		c, _ := For(core.Maven)
		var doc struct {
			Ordered [][]string `json:"ordered"`
		}
		raw, err := os.ReadFile("testdata/maven-order.json")
		if err != nil {
			b.Fatal(err)
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			b.Fatal(err)
		}
		var vs []string
		for _, grp := range doc.Ordered {
			vs = append(vs, grp...)
		}
		b.Run("Parse", func(b *testing.B) {
			for b.Loop() {
				for _, s := range vs {
					if _, err := c.Parse(s); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
		parsed := make([]Version, len(vs))
		for i, s := range vs {
			parsed[i], _ = c.Parse(s)
		}
		b.Run("Compare", func(b *testing.B) {
			for b.Loop() {
				for i := 1; i < len(parsed); i++ {
					if _, err := parsed[i].Compare(parsed[i-1]); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	})
}
