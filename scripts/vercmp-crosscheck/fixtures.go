// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const semverTag = "v7.8.6"

var fixtureFiles = []string{"comparisons.js", "equality.js", "valid-versions.js", "invalid-versions.js"}

// extraCases are inputs this PR adds to node-semver's fixtures: the plan's garbage inputs,
// the npm OSV bounds that strict semver rejects, and the places where Node, deps.dev and
// osv-scalibr represent prerelease numbers differently (JavaScript doubles, int64, big.Int).
var extraCases = []string{
	"not-a-version", "1.2.3.4", "", "latest",
	"13.0", "1.90", "2026.05.1", "2026.04.1", "12.0",
	"vv1.2.3", "V1.2.3", "=1.2.3", "01.2.3", "1.02.3", "1.2.03", "1.2.3-01", "1.2.3-00", "1.2.3-0a", "1.2.3+01",
	"1.2", "1", "1.x", "1.2.x", "*", "^1.2.3", ">=1.2.3",
	"1.2.3-", "1.2.3+", "1.2.3-a..b", "1.2.3+a..b", "1.2.3-a+b+c", "1.2.3-\u00e9", "1.2.3_4", "1.2.3 4",
	" 1.2.3 ", "\t1.2.3\n", "\u00a01.2.3\u3000", "\ufeff1.2.3", "\u20281.2.3", "\u00851.2.3", "\u200b1.2.3",
	"1.0.0-alpha", "1.0.0-alpha.0", "1.0.0-alpha.-1", "1.0.0-alpha.-0", "1.0.0-alpha.-01", "1.0.0--1", "1.0.0-0", "1.0.0--",
	"1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
	"1.0.0-9007199254740990", "1.0.0-9007199254740991", "1.0.0-9007199254740992", "1.0.0-9007199254740993",
	"1.0.0-9223372036854775807", "1.0.0-9223372036854775808", "1.0.0-18446744073709551616",
	"1.0.0-99999999999999999999", "1.0.0-100000000000000000000", "1.0.0-a.9007199254740993.b", "1.0.0-a.9007199254740992.c",
	"9007199254740991.0.0", "9007199254740992.0.0", "0.9007199254740991.0", "0.0.9007199254740991",
	"1.0.0+build", "1.0.0+other", "1.0.0-x+b.1", "1.0.0-x+b.2",
	"1.0.0-" + strings.Repeat("a", 250), "1.0.0-" + strings.Repeat("a", 251), " 1.0.0-" + strings.Repeat("a", 250),
	"\u3000" + "1.0.0-" + strings.Repeat("a", 249), "\u3000" + "1.0.0-" + strings.Repeat("a", 250),
}

// computedInvalid are the invalid-versions.js entries built from node-semver's constants,
// which the string scan below cannot read.
var computedInvalid = []string{
	strings.Repeat("1", 255) + ".0.0",
	"90071992547409910.0.0",
	"0.90071992547409910.0",
	"0.0.90071992547409910",
}

type orderFile struct {
	Semver   string     `json:"semver"`
	Fixtures string     `json:"fixtures"`
	Invalid  []string   `json:"invalid"`
	Order    [][]string `json:"order"`
}

func runFixtures(args []string) error {
	fs := flag.NewFlagSet("fixtures", flag.ExitOnError)
	var of oracleFlags
	of.register(fs)
	dir := fs.String("dir", "", "where the oracle library's test files are downloaded; default data/semver-fixtures or data/packaging-fixtures")
	out := fs.String("out", "", "file to write; default internal/vercmp/testdata/semver-order.json or pep440-order.json")
	_ = fs.Parse(args)
	eco, err := of.eco()
	if err != nil {
		return err
	}
	if eco == core.NuGet {
		return runNuGetFixtures(of.oracle(), cmp.Or(*out, "internal/vercmp/testdata/nuget-order.json"))
	}
	if eco == core.Maven {
		_, err := runMavenFixtures(of.oracle(), cmp.Or(*out, "internal/vercmp/testdata/maven-order.json"))
		return err
	}
	if eco == core.Go {
		return runGoFixtures(of.oracle(), cmp.Or(*out, "internal/vercmp/testdata/go-order.json"))
	}
	if eco == core.RubyGems {
		return runRubyGemsFixtures(of.oracle(), cmp.Or(*out, "internal/vercmp/testdata/rubygems-order.json"))
	}
	if eco == core.Cargo {
		return runCargoFixtures(of.oracle(), cmp.Or(*out, "internal/vercmp/testdata/cargo-order.json"))
	}
	if eco == core.Composer {
		return runComposerFixtures(of.oracle(), cmp.Or(*out, "internal/vercmp/testdata/composer-order.json"))
	}
	if eco == core.PyPI {
		return runPEP440Fixtures(of.oracle(), cmp.Or(*dir, "data/packaging-fixtures"), cmp.Or(*out, "internal/vercmp/testdata/pep440-order.json"))
	}
	return runSemverFixtures(of.oracle(), cmp.Or(*dir, "data/semver-fixtures"), cmp.Or(*out, "internal/vercmp/testdata/semver-order.json"))
}

func runSemverFixtures(o oracle, dir, out string) error {
	var all []string
	for _, f := range fixtureFiles {
		strs, err := fixtureStrings(dir, f)
		if err != nil {
			return err
		}
		fmt.Printf("%s: %d strings\n", f, len(strs))
		all = append(all, strs...)
	}
	all = append(all, computedInvalid...)
	all = append(all, extraCases...)
	all = dedupe(all)

	valid, semver, err := o.valid(all)
	if err == nil {
		err = checkOracle(core.NPM, semver)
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
	order := make([][]string, slices.Max(ranks)+1)
	for i, s := range good {
		order[ranks[i]] = append(order[ranks[i]], s)
	}
	f := orderFile{
		Semver:   semver,
		Fixtures: "https://github.com/npm/node-semver/tree/" + semverTag + "/test/fixtures",
		Invalid:  bad,
		Order:    order,
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("semver %s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", semver, len(all), len(good), len(order), len(bad), out)
	reportFixtures(core.NPM, bad, good, ranks)
	return nil
}

func reportFixtures(eco core.Ecosystem, bad, good []string, ranks []int) {
	for _, c := range candidates(eco) {
		var parseWrong, orderWrong []string
		for _, s := range bad {
			if _, err := c.c.Parse(s); err == nil {
				parseWrong = append(parseWrong, fmt.Sprintf("%q accepted", s))
			}
		}
		parsed := make([]vercmp.Version, len(good))
		for i, s := range good {
			v, err := c.c.Parse(s)
			if err != nil {
				parseWrong = append(parseWrong, fmt.Sprintf("%q rejected: %v", s, err))
			}
			parsed[i] = v
		}
		compared := 0
		for i, a := range parsed {
			for j, b := range parsed {
				if a == nil || b == nil {
					continue
				}
				compared++
				got, err := a.Compare(b)
				if want := sign(ranks[i] - ranks[j]); err != nil || sign(got) != want {
					orderWrong = append(orderWrong, fmt.Sprintf("compare(%q, %q) = %d, oracle %d", a, b, sign(got), want))
				}
			}
		}
		fmt.Printf("%s: %d parse disagreements, %d of %d ordered pairs disagree\n", c.name, len(parseWrong), len(orderWrong), compared)
		for _, d := range append(parseWrong, orderWrong...) {
			fmt.Println("  ", d)
		}
	}
}

var quoted = regexp.MustCompile(`'([^'\\]*)'`)

// fixtureStrings reads the version strings of one fixture file as data, never running it:
// the first single-quoted literal on each array line, and the second too for the pair files.
func fixtureStrings(dir, name string) ([]string, error) {
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		b, err = download("https://raw.githubusercontent.com/npm/node-semver/"+semverTag+"/test/fixtures/"+name, path)
	}
	if err != nil {
		return nil, err
	}
	perLine := 1
	if name == "comparisons.js" || name == "equality.js" {
		perLine = 2
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "['") {
			continue
		}
		if strings.Contains(line, `\`) {
			return nil, fmt.Errorf("%s: escape sequence in %q", name, line)
		}
		m := quoted.FindAllStringSubmatch(line, perLine)
		if len(m) < perLine {
			return nil, fmt.Errorf("%s: fewer than %d strings in %q", name, perLine, line)
		}
		for _, s := range m {
			out = append(out, s[1])
		}
	}
	return out, sc.Err()
}

func download(url, path string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return b, os.WriteFile(path, b, 0o644)
}

func dedupe(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "\t")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
