// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// nugetVersioningTag is the NuGet.Versioning release that the NuGet client in dotnet SDK
// 11.0.100 reports.
const nugetVersioningTag = "8.0.0"

const (
	nugetOracleProject = "scripts/vercmp-crosscheck/oracle-nuget"
	nugetDotnetDir     = "data/vercmp-crosscheck/dotnet"
	nugetZip           = "data/osv/nuget-all.zip"
	nugetNamesOut      = "internal/core/testdata/nuget-names.json"
)

// newNuGetOracle builds the oracle project under data/ before each call and runs the built
// assembly, so no build output reaches the JSON on stdout. Packages and NuGet's HTTP cache stay
// under data/ too.
func newNuGetOracle(project string) oracle {
	project = cmp.Or(project, nugetOracleProject)
	out := filepath.Join(nugetDotnetDir, "oracle")
	dir, _ := filepath.Abs(nugetDotnetDir)
	return oracle{
		argv:  []string{"dotnet", filepath.Join(out, "oracle-nuget.dll")},
		build: []string{"dotnet", "build", project, "-c", "Release", "-o", out, "--disable-build-servers", "-nologo", "-v", "q"},
		env: []string{
			"DOTNET_CLI_TELEMETRY_OPTOUT=1",
			"DOTNET_NOLOGO=1",
			"NUGET_PACKAGES=" + filepath.Join(dir, "packages"),
			"NUGET_HTTP_CACHE_PATH=" + filepath.Join(dir, "http-cache"),
		},
	}
}

func (o oracle) lower(names []string) ([]string, string, error) {
	res, err := o.call(map[string]any{"op": "lower", "names": names})
	return res.Names, res.Dotnet, err
}

// nugetSynthetic are the strings on which the slice 3 prototype found semver.NuGet and
// NuGet.Versioning 8.0.0 differ, then whitespace in the other places the probes show
// NuGet.Versioning ignores it.
var nugetSynthetic = []string{
	"1.*", "1.0.*", "1.0.0-*", "2147483648.0.0", "1.2147483648", "1.0.0-01", "1.0.0-00", "1.0.0-beta.01",
	" 1.0.0", "1.0.0 ",
	"1. 0.0", "1 .0.0", "1.0.0 -beta", "1.0.0-beta ", "\u00a01.0.0", "1.0.0\u3000", "\u00851.0.0", "\t1 . 0 . 0 . 0\n",
}

// nugetExtra are further edge cases: the rest of the prototype's list, then version numbers at
// the int32 limit, prerelease labels that look numeric, and strings that neither side accepts.
var nugetExtra = []string{
	"1", "1.0", "1.0.0", "1.0.0.0", "1.0.0.1", "1.0.0.0.0", "01.0.0", "1.01.0",
	"1.0.0-beta", "1.0.0-Beta", "1.0.0-BETA", "1.0.0-beta.1", "1.0.0-beta.2", "1.0.0-beta.10",
	"1.0.0-beta1", "1.0.0-beta10", "1.0.0-beta2", "1.0.0-beta-1", "1.0.0-beta_1", "1.0.0-1",
	"1.0.0-a.1", "1.0.0-a.b", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-rc.1+build.5",
	"1.0.0+build", "1.0.0+Build.5", "1.0.0+", "1.0.0-", "v1.0.0", "V1.0.0", "1.0.0.0-beta", "1.0.0.1-beta",
	"2147483647.0.0", "99999999999999999999.0.0", "1.0.0-beta..1", "1.0.0-beta.", "1.0.0-\u00df",
	"1.0.0-beta+meta+more", "1.2.3.4.5", "1.2-beta", "1-beta", "1.0.0-0", "1.0.0-0.0", "1.0.0-alpha.0a",
	"1.0.0-alpha.-1", "1.0.0-ALPHA.1", "1.0.0-Alpha.1",
	"2147483647.2147483647.2147483647.2147483647", "1.0.0.2147483648", "0002147483647.0", "00000000002147483648.0",
	"1.0.0-2147483647", "1.0.0-2147483648", "1.0.0-3", "1.0.0--1", "1.0.0-beta.-01", "1.0.0-0a", "1.0.0+01",
	"1. .0", "1.\u200b0.0", "\ufeff1.0.0", "\x1c1.0.0", "1.0.0- beta", "1.0.0+ meta", "1.0.0-be ta", "1.0\x00.0",
	"", " ", "latest", "not-a-version", "1..0", ".1", "1.", "+1.0.0", "-1.0.0",
}

func nugetProduct() []string {
	var out []string
	for _, release := range []string{"1", "1.0", "1.0.0", "1.0.0.0", "1.0.0.1", "1.0.1", "1.1", "01.0.0", "1.00.0.0"} {
		for _, pre := range []string{"", "-0", "-1", "-2", "-10", "-a", "-A", "-alpha", "-Alpha.1", "-alpha.2", "-alpha.10",
			"-alpha.beta", "-beta", "-BETA.2", "-beta.11", "-rc.1", "-a-b", "-a.1.1", "-0a", "-z"} {
			for _, build := range []string{"", "+b", "+B.1", "+0"} {
				out = append(out, release+pre+build)
			}
		}
	}
	return out
}

// nugetProbes are the places around a version where NuGet.Versioning ignores whitespace, the
// inside of a version number, a prerelease label, a build label and a separator.
var nugetProbes = []string{"{}1.0.0", "1.0.0{}", "1.{}0.0", "1{}.0.0", "1{}0.0.0", "1.0.0{}-a", "1.0.0-a{}", "1.0.0-a.{}1", "1.0.0+a{}"}

type nugetOrderFile struct {
	NuGetVersioning string            `json:"nuget_versioning"`
	Invalid         []string          `json:"invalid"`
	Order           [][]string        `json:"order"`
	Probe           map[string][]rune `json:"probe"`
}

type nugetNamesFile struct {
	Dotnet string      `json:"dotnet"`
	Source string      `json:"source"`
	Names  [][2]string `json:"names"`
}

// runNuGetFixtures writes the version fixture, then the name fixture: every package name in the
// OSV NuGet export with the lower-case form that .NET's string.ToLowerInvariant gives it.
func runNuGetFixtures(o oracle, out string) error {
	all := dedupe(slices.Concat(nugetSynthetic, nugetExtra, nugetProduct()))
	fmt.Printf("%d synthetic strings, %d extra cases, %d crossed spellings\n", len(nugetSynthetic), len(nugetExtra), len(nugetProduct()))
	valid, library, err := o.valid(all)
	if err == nil {
		err = checkOracle(core.NuGet, library)
	}
	if err != nil {
		return err
	}
	var good, bad []string
	for i, s := range all {
		if valid[i] {
			good = append(good, s)
		} else {
			bad = append(bad, s)
		}
	}
	ranks, err := o.ranks(good)
	if err != nil {
		return err
	}
	probes, err := o.probe(nugetProbes)
	if err != nil {
		return err
	}
	f := nugetOrderFile{NuGetVersioning: library, Invalid: bad, Order: make([][]string, slices.Max(ranks)+1), Probe: map[string][]rune{}}
	for i, s := range good {
		f.Order[ranks[i]] = append(f.Order[ranks[i]], s)
	}
	for i, t := range nugetProbes {
		f.Probe[t] = probes[i]
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("%s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", library, len(all), len(good), len(f.Order), len(bad), out)
	for i, t := range nugetProbes {
		fmt.Printf("probe %q: %d code points: %s\n", t, len(probes[i]), runeList(probes[i]))
	}
	for _, s := range nugetSynthetic {
		fmt.Printf("  synthetic %q: NuGet.Versioning valid = %v\n", s, slices.Contains(good, s))
	}
	reportFixtures(core.NuGet, bad, good, ranks)

	if err := fetchNuGetExport(nugetZip); err != nil {
		return err
	}
	ex, err := readNuGetExport(nugetZip)
	if err != nil {
		return err
	}
	lowered, dotnet, err := o.lower(ex.names)
	if err != nil {
		return err
	}
	nf := nugetNamesFile{Dotnet: dotnet, Source: osvZipURL("NuGet") + " sha256 " + ex.sha}
	differ, notLower := 0, 0
	for i, n := range ex.names {
		nf.Names = append(nf.Names, [2]string{n, lowered[i]})
		if strings.ToLower(n) != lowered[i] {
			differ++
		}
		if n != lowered[i] {
			notLower++
		}
	}
	if err := writeJSON(nugetNamesOut, nf); err != nil {
		return err
	}
	fmt.Printf("names: %d in the export, %d not lower case; strings.ToLower differs from %s's ToLowerInvariant on %d -> %s\n",
		len(ex.names), notLower, dotnet, differ, nugetNamesOut)
	return nil
}

type nugetExport struct {
	versions, names []string // distinct, sorted
	sha             string
	bytes           int
}

func fetchNuGetExport(path string) error {
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("downloading", osvZipURL("NuGet"))
	return fetchFile(osvZipURL("NuGet"), path)
}

// readNuGetExport collects every version string and package name that any record in the export
// gives a NuGet package, withdrawn records included: listed versions and every range event.
func readNuGetExport(path string) (nugetExport, error) {
	var ex nugetExport
	b, err := os.ReadFile(path)
	if err != nil {
		return ex, err
	}
	sum := sha256.Sum256(b)
	ex.sha, ex.bytes = hex.EncodeToString(sum[:]), len(b)
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return ex, err
	}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return ex, err
		}
		var rec struct {
			Affected []struct {
				Package struct {
					Ecosystem string `json:"ecosystem"`
					Name      string `json:"name"`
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
			return ex, fmt.Errorf("%s: %w", f.Name, err)
		}
		for _, a := range rec.Affected {
			if a.Package.Ecosystem != "NuGet" {
				continue
			}
			ex.names = append(ex.names, a.Package.Name)
			ex.versions = append(ex.versions, a.Versions...)
			for _, rg := range a.Ranges {
				for _, ev := range rg.Events {
					for _, v := range ev {
						ex.versions = append(ex.versions, v)
					}
				}
			}
		}
	}
	slices.Sort(ex.names)
	slices.Sort(ex.versions)
	ex.names, ex.versions = slices.Compact(ex.names), slices.Compact(ex.versions)
	return ex, nil
}

// nugetPopular are 20 of the most downloaded packages on nuget.org, whose version lists the live
// check reads from the flat container.
var nugetPopular = []string{
	"Newtonsoft.Json", "System.Text.Json", "Microsoft.Extensions.DependencyInjection",
	"Microsoft.Extensions.Logging.Abstractions", "Microsoft.EntityFrameworkCore", "Microsoft.NETCore.Platforms",
	"Serilog", "NLog", "AutoMapper", "Polly", "AWSSDK.Core", "Azure.Core", "Microsoft.Identity.Client",
	"xunit", "NUnit", "Moq", "Castle.Core", "FluentAssertions", "Swashbuckle.AspNetCore", "Microsoft.CodeAnalysis.Common",
}

// recordFlatContainer reads each package's version list, recorded under dir or fetched from
// nuget.org's flat container, as the NuGet client reads it.
func recordFlatContainer(dir string, ids []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, id := range ids {
		lower := core.NuGet.NormalizeName(id)
		path := filepath.Join(dir, lower+".json")
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			if err := fetchFile("https://api.nuget.org/v3-flatcontainer/"+lower+"/index.json", path); err != nil {
				return nil, err
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Versions []string `json:"versions"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[id] = doc.Versions
	}
	return out, nil
}

// nugetLiveSummary holds what TestLiveNuGet reads.
type nugetLiveSummary struct {
	ExportStrings, PopularVersions, Strings, Invalid int
	Popular                                          map[string]int // versions per package
	Validity                                         []string       // strings that Parse and the oracle judge differently
	Pairs, OrderDisagreements                        int
}

// liveNuGet asks the oracle whether each string is valid and how the valid ones order, then
// compares Parse on every string and Compare on every pair of valid strings.
func liveNuGet(opt liveOptions) (nugetLiveSummary, error) {
	sum := nugetLiveSummary{Popular: map[string]int{}}
	o := opt.oracle()
	start := time.Now()
	_, library, err := o.valid([]string{})
	if err == nil {
		err = checkOracle(core.NuGet, library)
	}
	if err != nil {
		return sum, err
	}
	fmt.Println("oracle:", library)

	zipPath := cmp.Or(opt.zip, nugetZip)
	if err := fetchNuGetExport(zipPath); err != nil {
		return sum, err
	}
	ex, err := readNuGetExport(zipPath)
	if err != nil {
		return sum, err
	}
	sum.ExportStrings = len(ex.versions)
	fmt.Printf("all.zip: %d bytes, sha256 %s: %d distinct version strings, %d package names\n", ex.bytes, ex.sha, len(ex.versions), len(ex.names))
	popular, err := recordFlatContainer(cmp.Or(opt.registry, "data/nuget/flatcontainer"), nugetPopular)
	if err != nil {
		return sum, err
	}
	all := slices.Clone(ex.versions)
	for _, id := range nugetPopular {
		sum.Popular[id] = len(popular[id])
		sum.PopularVersions += len(popular[id])
		all = append(all, popular[id]...)
		fmt.Printf("  %-45s %5d versions\n", id, len(popular[id]))
	}
	slices.Sort(all)
	all = slices.Compact(all)
	sum.Strings = len(all)

	valid, _, err := o.valid(all)
	if err != nil {
		return sum, err
	}
	c := candidates(core.NuGet)[0]
	var good []string
	var parsed []vercmp.Version
	var invalid []string
	for i, s := range all {
		v, perr := c.c.Parse(s)
		if (perr == nil) != valid[i] {
			sum.Validity = append(sum.Validity, s)
		}
		if !valid[i] {
			invalid = append(invalid, s)
			continue
		}
		if perr == nil {
			good = append(good, s)
			parsed = append(parsed, v)
		}
	}
	sum.Invalid = len(invalid)
	fmt.Printf("validity: %d distinct strings, %d invalid by the oracle: %q\n", len(all), len(invalid), invalid)
	fmt.Printf("  %s: %d disagreements with the oracle: %q\n", c.name, len(sum.Validity), sum.Validity)

	ranks, err := o.ranks(good)
	if err != nil {
		return sum, err
	}
	var examples []string
	for i := range parsed {
		for j := i + 1; j < len(parsed); j++ {
			sum.Pairs++
			got, err := parsed[i].Compare(parsed[j])
			if want := sign(ranks[i] - ranks[j]); err != nil || sign(got) != want {
				sum.OrderDisagreements++
				if len(examples) < 40 {
					examples = append(examples, fmt.Sprintf("compare(%q, %q) = %d, oracle %d", good[i], good[j], sign(got), want))
				}
			}
		}
	}
	fmt.Printf("order: %d pairs of %d valid strings, %d disagreements\n", sum.Pairs, len(good), sum.OrderDisagreements)
	for _, e := range examples {
		fmt.Println("  ", e)
	}
	fmt.Printf("\nelapsed %s\n", time.Since(start).Round(time.Second))
	return sum, writeJSON(cmp.Or(opt.report, "data/vercmp-crosscheck/nuget-report.json"), map[string]any{
		"oracle":                library,
		"zip_sha256":            ex.sha,
		"popular":               sum.Popular,
		"strings":               sum.Strings,
		"invalid":               invalid,
		"validity_disagreement": sum.Validity,
		"pairs":                 sum.Pairs,
		"order_disagreements":   examples,
	})
}
