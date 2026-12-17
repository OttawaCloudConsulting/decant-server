// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"archive/zip"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// renovateVersions reads the version keys of the full renovate packument that
// scripts/record-npm-fixtures records into the ignored data directory.
func renovateVersions(b *testing.B) []string {
	path := os.Getenv("DECANT_RENOVATE_PACKUMENT")
	if path == "" {
		path = "../../data/npm/full/renovate.json"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		b.Skipf("renovate packument not recorded: %v. Run: go run ./scripts/record-npm-fixtures renovate", err)
	}
	var doc struct {
		Versions map[string]json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		b.Fatal(err)
	}
	vs := make([]string, 0, len(doc.Versions))
	for v := range doc.Versions {
		vs = append(vs, v)
	}
	return vs
}

// BenchmarkRenovate matches every renovate version against the 50 ranges in
// testdata/renovate-ranges.json, each its own VersionSet like one advisory row.
// Parse is the baseline. Matcher is how findings and policy match many versions.
// ContainsString calls Contains once per pair, which parses both bounds every time.
func BenchmarkRenovate(b *testing.B) {
	benchmarkRanges(b, core.NPM, renovateVersions(b), "testdata/renovate-ranges.json")
}

const pypiBenchProject = "authentik-client"

func pypiVersions(b *testing.B) []string {
	path := os.Getenv("DECANT_PYPI_SIMPLE")
	if path == "" {
		path = "../../data/pypi/simple/" + pypiBenchProject + ".json"
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		b.Skipf("%s Simple page not recorded: %v. Run: go run ./scripts/vercmp-crosscheck live -ecosystem pypi", pypiBenchProject, err)
	}
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		b.Fatal(err)
	}
	return doc.Versions
}

func BenchmarkPyPI(b *testing.B) {
	benchmarkRanges(b, core.PyPI, pypiVersions(b), "testdata/pypi-ranges.json")
}

func benchmarkRanges(b *testing.B, eco core.Ecosystem, vs []string, ranges string) {
	var sets []core.VersionSet
	raw, err := os.ReadFile(ranges)
	if err != nil {
		b.Fatal(err)
	}
	if err := json.Unmarshal(raw, &sets); err != nil {
		b.Fatal(err)
	}
	c, _ := For(eco)
	b.Logf("%d versions, %d ranges, %d pairs", len(vs), len(sets), len(vs)*len(sets))

	b.Run("Parse", func(b *testing.B) {
		for b.Loop() {
			for _, v := range vs {
				if _, err := c.Parse(v); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("Matcher", func(b *testing.B) {
		for b.Loop() {
			ms := make([]*Matcher, len(sets))
			for i, s := range sets {
				ms[i] = NewMatcher(c, s)
			}
			for _, v := range vs {
				pv, err := c.Parse(v)
				if err != nil {
					b.Fatal(err)
				}
				for _, m := range ms {
					if _, err := m.Contains(pv); err != nil {
						b.Fatal(err)
					}
				}
			}
		}
	})
	b.Run("ContainsString", func(b *testing.B) {
		for b.Loop() {
			for _, v := range vs {
				for _, s := range sets {
					if _, err := Contains(c, s, v); err != nil {
						b.Fatal(err)
					}
				}
			}
		}
	})
}

// osvStrings reads every distinct version string of one ecosystem in its OSV export, recorded
// into the ignored data directory: each range event and each listed version, in string order.
// It keeps the strings that Parse accepts.
func osvStrings(b *testing.B, eco core.Ecosystem, osvEcosystem string) []string {
	path := "../../data/osv/" + string(eco) + "-all.zip"
	z, err := zip.OpenReader(path)
	if err != nil {
		b.Skipf("%s OSV export not recorded: %v. Run: go run ./scripts/vercmp-crosscheck live -ecosystem %s", eco, err, eco)
	}
	defer z.Close()
	c, _ := For(eco)
	seen := map[string]bool{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			b.Fatal(err)
		}
		var rec struct {
			Affected []struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
				} `json:"package"`
				Ranges []struct {
					Events []map[string]string `json:"events"`
				} `json:"ranges"`
				Versions []string `json:"versions"`
			} `json:"affected"`
		}
		err = json.NewDecoder(r).Decode(&rec)
		r.Close()
		if err != nil {
			b.Fatalf("%s: %v", f.Name, err)
		}
		for _, a := range rec.Affected {
			if a.Package.Ecosystem != osvEcosystem {
				continue
			}
			for _, rg := range a.Ranges {
				for _, ev := range rg.Events {
					for _, s := range ev {
						seen[s] = true
					}
				}
			}
			for _, s := range a.Versions {
				seen[s] = true
			}
		}
	}
	var vs []string
	for s := range seen {
		if _, err := c.Parse(s); err == nil {
			vs = append(vs, s)
		}
	}
	slices.Sort(vs)
	return vs
}

// BenchmarkOSVStrings parses every OSV version string of an ecosystem, then compares each with
// the one before it in string order. Each reports ns/string, so that ecosystems with different
// numbers of strings can be paired.
func BenchmarkOSVStrings(b *testing.B) {
	for _, e := range []struct {
		eco          core.Ecosystem
		osvEcosystem string
	}{{core.NPM, "npm"}, {core.Maven, "Maven"}} {
		b.Run(string(e.eco), func(b *testing.B) {
			vs := osvStrings(b, e.eco, e.osvEcosystem)
			c, _ := For(e.eco)
			b.Logf("%d strings", len(vs))
			b.Run("Parse", func(b *testing.B) {
				for b.Loop() {
					for _, s := range vs {
						if _, err := c.Parse(s); err != nil {
							b.Fatal(err)
						}
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(vs)), "ns/string")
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
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*(len(vs)-1)), "ns/string")
			})
		})
	}
}
