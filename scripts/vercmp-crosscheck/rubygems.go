// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const rubyOracleScript = "scripts/vercmp-crosscheck/oracle.rb"

func newRubyGemsOracle(script string) oracle {
	script = cmp.Or(script, rubyOracleScript)
	return oracle{argv: []string{"ruby", script}}
}

var rubyGemsCases = []string{
	// Zero and trailing-zero equivalence
	"0", "0.0", "0.0.0", "0.0.0.0",
	"0.a", "0.0.a", "0.0.0.a", "0.0.0.a.0", "0.0.0.a.0.1", "0.0.1",
	"1", "1.0", "1.0.0", "1.0.0.0", "1.00.0",
	"1.0.1", "1.0.1.0", "1.0.1.1", "1.0.2", "1.0.10",
	"1.1", "1.1.0", "1.2", "1.2.0", "1.2.3", "1.2.3.4", "1.2.3.4.5",
	"2.0", "2.0.0", "3.4.1", "3.4.2", "10.20.30.40",

	// Known deps.dev/util/semver bugs (must match Ruby Gem::Version!)
	// 1) deps.dev wrongly treats 1.0.0.a.0.1 == 1.0.0.a
	// 2) deps.dev wrongly orders 1.0.0.RC1 after 1.0.0.a
	"1.0.0.a", "1.0.0.a0", "1.0.0.a.0", "1.0.0.a.0.0", "1.0.0.a.0.1", "1.0.0.a0.1",
	"1.0.0.a1", "1.0.0.a.1", "1.0.0.a2", "1.0.0.a10", "1.0.0.a.10",
	"1.0.0.0a", "1.0.0.10a", "1.0.0a0", "1.0.0a00.0",
	"1.0.0.RC1", "1.0.0.rc1", "1.0.0.A", "1.0.0.B", "1.0.0.Z",
	"1.0.0.alpha", "1.0.0.alpha.1", "1.0.0.alpha.2", "1.0.0.alpha.10",
	"1.0.0.beta", "1.0.0.beta1", "1.0.0.beta.1", "1.0.0.beta2", "1.0.0.beta.10",
	"1.0.0.pre", "1.0.0.pre.0", "1.0.0.pre.1", "1.0.0.pre.alpha",
	"1.0.0.rc", "1.0.0.rc.1", "1.0.0.rc.2",

	// Hyphen prerelease normalization ('-' -> '.pre.')
	"1.0.0-0", "1.0.0-1", "1.0.0-a", "1.0.0-alpha", "1.0.0-alpha.1",
	"1.0.0-alpha-1", "1.0.0-beta", "1.0.0-rc1", "1.0.0-RC1", "1.0.0--",

	// Tricky internal/later zeros in prereleases (Ruby's single sub!)
	"1.a", "1.0.a", "1.a.0", "1.a.0.0", "1.a.0.1",
	"1.a.b", "1.a.0.b", "1.a.0.0.b", "1.a0b", "1.a00b", "1.a.0b",
	"1.0.a.0.b", "1.a.0.b.0.c", "1.a.0.1.b", "1.a.1.0.b",
	"1.0.0.a.0.0.b.0.0", "1.0.0.a.0.b", "1.0.0.a.b", "0.0.a.0.b",
	"1.0.0.00.1", "1.0.0.01", "1.0.0.00",

	// Four-part and real-world RubyGems versions from OSV & rubygems.org
	"0.5.0beta1", "0.5.0beta2", "0.6.0beta1", "0.7.0.beta1", "0.8.0.beta1",
	"1.6.1.a", "1.6.1", "1.6.2.a", "1.6.8.rc1", "1.7.0.rc1", "1.7.3", "1.8.0.rc1", "1.8.0",
	"3.1.7.3", "3.1.9.1", "3.3.3", "3.4.1", "3.4.2",
	"7.1.3.4", "7.1.4.alpha", "7.1.4", "8.0.0.beta1", "8.0.0.rc1", "8.0.0",
	"1.0.0.1.2.3.4.5.6.7",

	// Very large integers (> int64 / uint64)
	"1.0.9007199254740991", "1.0.9007199254740992", "1.0.9007199254740993",
	"1.0.9223372036854775807", "1.0.9223372036854775808",
	"1.0.18446744073709551615", "1.0.18446744073709551616",
	"1.0.99999999999999999998", "1.0.99999999999999999999",
	"99999999999999999998.0.0", "99999999999999999999.0.0",
	"000000000000000000001.0.0", "1.0.000000000000000000000",

	// Invalid inputs
	"", " ", "\t", "v1.0.0", "V1.0.0", "latest", "not-a-version", "alpha",
	".1", "1.", "1..0", "1.0.", "1.0..a",
	"1.0.0-", "1.0.0-.", "1.0.0-a.", "1.0.0-a..b",
	"1.0.0+build", "1.0.0_1", "1.0.0 1", " 1.0.0", "1.0.0 ", "1.0.0\n",
	"1.0.0.é", "1.0.0-é", ">=1.0.0", "~> 1.0", "*", "1.x",
}

type rubyGemsOrderFile struct {
	RubyGems string     `json:"rubygems"`
	Invalid  []string   `json:"invalid"`
	Order    [][]string `json:"order"`
}

func runRubyGemsFixtures(o oracle, out string) error {
	all := dedupe(rubyGemsCases)
	valid, library, err := o.valid(all)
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
	f := rubyGemsOrderFile{
		RubyGems: library,
		Invalid:  bad,
		Order:    order,
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("%s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", library, len(all), len(good), len(order), len(bad), out)
	reportFixtures(core.RubyGems, bad, good, ranks)
	return nil
}
