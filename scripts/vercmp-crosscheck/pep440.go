// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// packagingTag is the packaging release that pip 26.2.1 vendors.
const packagingTag = "26.2"

// pep440Extra adds to the strings of test_version.py: edge cases of the PEP 440 grammar and of
// packaging's parser, and numbers at the 64-bit, 128-bit and 4300-digit limits. The original list
// came in with cb39228 (PR #16), which does not record where its strings came from; the limit
// numbers came in with 3ab576d (PR #180). Three strings also appear in the recorded OSV PyPI
// advisories in internal/vercmp/testdata/pypi-osv-sample.json: 0.1-bulbasaur (paramiko),
// 0.7.11p3 (buildbot) and 4.6.0.stable11 (assemblyline-service-client).
var pep440Extra = []string{
	"0.1-bulbasaur", "v1.0", "1!2.0", "1.0+local.1", "1.0.post1", "1.0-1", "1.0a1", "1.0.dev1",
	"1.0.0.0.0", "0.7.11p3", "4.6.0.stable11", "7.2.0-12.1", "1.0_rc1", " 1.0 ", "1.0-", "latest",
	"1..0", "1.0+", "1.0+a_b", "01.02", "1.0RC1", "1.0.0-beta.1", "2.0.0-alpha", "1.0.0.post1.dev2+x",
	"not-a-version", "",
	"1.0.*", "1.*", "*", "1!v2.0", "v1!2.0", "V1.0", "vv1.0", "v.1.0", "1.0v", "1.0.\u221e", "\u221e",
	"1RC1", "1A1", "1POST1", "1DEV", "1Rev2", "1.0.-1", "1.0+a..b", "1.0+ABC", "1.0+abc", "1.0+Abc.007", "1.0+abc.7",
	"!1.0", "1!", "1!!1", "0!1.0", "00!1.0", "255!1.0", "256!1.0", "0000000001!1.0",
	"1.0a.", "1.0a-", "1.0a_", "1.0a-1", "1.0a.post1", "1.0a.-1", "1.0a-.1", "1.0-dev", "1.0post.", "1.0post.dev",
	"1.0-r1", "1.0-1.dev", "1.0-1post1", "1.0.post-1", "1.0rev", "1.0r", "1.0preview1", "1.0pre1", "1.0prerelease",
	"1.0alpha", "1.0alp", "1.0.a.1", "1.0_1", "1_0", "1.0-a1-1", "1.0a1-1", "1.0a1_post1", "1.0dev-1", "1.0.dev.1",
	"1.0dev.", "1.0+a-b_c.d", "1.0+-a", "1.0+a-", "1.0++a", "1.0+a+b", "1.0 a1", "1.0\ta1",
	"2.14.0rc1.post0", "2.14.0rc1", "2.14.0rc1.post1", "2.14.0rc1.dev1", "2.14.0rc1.post0.dev1", "0.4.0a0.post0.dev14",
	"9223372036854775807", "9223372036854775808", "18446744073709551615", "18446744073709551616",
	"18446744073709551615!1.0", "18446744073709551616!1.0", "1.0a18446744073709551615", "1.0a18446744073709551616",
	"1.0a1.post18446744073709551615", "1.0.post18446744073709551616", "1.0.dev18446744073709551615",
	"1.0.dev18446744073709551616", "1.0+0", "1.0+1", "1.0+a", "1.0+18446744073709551615",
	"1.0+18446744073709551616", "1.0+a.18446744073709551616", "1.0+00000000000000000000001",
	"1.000000000000000000000000000001",
	"1.9223372036854775807", "1.9223372036854775808", "1.18446744073709551615", "1.18446744073709551616",
	"1.18446744073709551617", "1.99999999999999999998", "1.99999999999999999999", "1.100000000000000000000",
	"1.000018446744073709551616", "2.0", "18446744073709551616.0", "18446744073709551616.0.0.0", "018446744073709551616",
	"18446744073709551616.1", "18446744073709551617", "340282366920938463463374607431768211456",
	"340282366920938463463374607431768211457", "1.340282366920938463463374607431768211456",
	"340282366920938463463374607431768211456!1.0", "1.0a99999999999999999999", "1.0a100000000000000000000",
	"1.0a340282366920938463463374607431768211456", "1.0.post340282366920938463463374607431768211456",
	"1.0.dev340282366920938463463374607431768211456", "1.0+340282366920938463463374607431768211456",
	"1.0+a.340282366920938463463374607431768211456", "1.0+00018446744073709551616",
	"1." + strings.Repeat("9", 100), "1.1" + strings.Repeat("0", 100),
	// CPython's default limit for converting a string to an int is 4300 digits.
	"1." + strings.Repeat("9", 4300), "1.1" + strings.Repeat("0", 4299),
	"\x1c1.0\x1f", "\u30001.0\u2028", "\u200b1.0", "\ufeff1.0", "\u00a01.0\u0085", "1.0\n", "\n",
}

func pep440Product() []string {
	var out []string
	for _, epoch := range []string{"", "1!"} {
		for _, release := range []string{"1", "1.0", "1.0.0", "1.1", "1.0.10"} {
			for _, pre := range []string{"", "a0", "a1", "a10", "b2", "rc1", "c1"} {
				for _, post := range []string{"", ".post0", ".post1", ".post10", "-2"} {
					for _, dev := range []string{"", ".dev0", ".dev3"} {
						for _, local := range []string{"", "+local", "+1"} {
							out = append(out, epoch+release+pre+post+dev+local)
						}
					}
				}
			}
		}
	}
	return out
}

var pep440Probes = []string{"{}1", "1{}", "1.0{}1", "1.0+a{}"}

type pep440File struct {
	Packaging string            `json:"packaging"`
	Fixtures  string            `json:"fixtures"`
	Invalid   []string          `json:"invalid"`
	Order     [][]string        `json:"order"`
	Probe     map[string][]rune `json:"probe"`
}

func runPEP440Fixtures(o oracle, dir, out string) error {
	path := filepath.Join(dir, "test_version.py")
	src, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		src, err = download("https://raw.githubusercontent.com/pypa/packaging/"+packagingTag+"/tests/test_version.py", path)
	}
	if err != nil {
		return err
	}
	lit, err := o.literals(string(src))
	if err != nil {
		return err
	}
	product := pep440Product()
	fmt.Printf("test_version.py: %d VERSIONS, %d parametrized versions; %d extra cases, %d crossed spellings\n",
		len(lit.Versions), len(lit.Cases), len(pep440Extra), len(product))
	all := dedupe(slices.Concat(lit.Versions, lit.Cases, pep440Extra, product))

	valid, library, err := o.valid(all)
	if err == nil {
		err = checkOracle(core.PyPI, library)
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
	probes, err := o.probe(pep440Probes)
	if err != nil {
		return err
	}
	f := pep440File{
		Packaging: library,
		Fixtures:  "https://github.com/pypa/packaging/blob/" + packagingTag + "/tests/test_version.py",
		Invalid:   bad,
		Order:     make([][]string, slices.Max(ranks)+1),
		Probe:     map[string][]rune{},
	}
	for i, s := range good {
		f.Order[ranks[i]] = append(f.Order[ranks[i]], s)
	}
	for i, t := range pep440Probes {
		f.Probe[t] = probes[i]
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("%s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", library, len(all), len(good), len(f.Order), len(bad), out)
	for i, t := range pep440Probes {
		fmt.Printf("probe %q: %d code points: %s\n", t, len(probes[i]), runeList(probes[i]))
	}
	reportFixtures(core.PyPI, bad, good, ranks)
	return nil
}

func runeList(rs []rune) string {
	var b strings.Builder
	for i, r := range rs {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%U", r)
	}
	return b.String()
}
