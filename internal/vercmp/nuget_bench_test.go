// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"archive/zip"
	"encoding/json"
	"slices"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// nugetBenchStrings reads every version string in an OSV export that the scripts download to
// data/osv: listed versions and range events, distinct and sorted. It keeps the strings that c
// parses, so each side of the benchmark times only work it can do.
func nugetBenchStrings(b *testing.B, path, osvEcosystem string, c Comparer) []string {
	z, err := zip.OpenReader(path)
	if err != nil {
		b.Skipf("OSV export not downloaded: %v. Run: go run ./scripts/vercmp-crosscheck live -ecosystem nuget, or fetch %s/all.zip", err, osvEcosystem)
	}
	defer z.Close()
	var all []string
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
					Type   string              `json:"type"`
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
			all = append(all, a.Versions...)
			for _, rg := range a.Ranges {
				if rg.Type == "GIT" {
					continue
				}
				for _, ev := range rg.Events {
					for _, v := range ev {
						all = append(all, v)
					}
				}
			}
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	parsed := slices.DeleteFunc(slices.Clone(all), func(s string) bool {
		_, err := c.Parse(s)
		return err != nil
	})
	b.Logf("%s: %d distinct version strings, %d parse", osvEcosystem, len(all), len(parsed))
	return parsed
}

// BenchmarkNuGetOSV is P25's perf metric: Parse plus Compare over the OSV NuGet version strings,
// paired with the npm comparer over the OSV npm strings. Each iteration parses every string in
// sorted order and compares it with the one before. ns/string divides by the string count, which
// differs between the two exports.
func BenchmarkNuGetOSV(b *testing.B) {
	for _, side := range []struct {
		eco       core.Ecosystem
		zip, name string
	}{
		{core.NPM, "../../data/osv/npm-all.zip", "npm"},
		{core.NuGet, "../../data/osv/nuget-all.zip", "NuGet"},
	} {
		b.Run(string(side.eco), func(b *testing.B) {
			c, _ := For(side.eco)
			vs := nugetBenchStrings(b, side.zip, side.name, c)
			differ := 0
			for b.Loop() {
				differ = 0
				var prev Version
				for _, s := range vs {
					v, err := c.Parse(s)
					if err != nil {
						b.Fatal(err)
					}
					if prev != nil {
						n, err := v.Compare(prev)
						if err != nil {
							b.Fatal(err)
						}
						if n != 0 {
							differ++
						}
					}
					prev = v
				}
			}
			if differ == 0 {
				b.Fatal("no comparison found two versions different")
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(len(vs)), "ns/string")
		})
	}
}
