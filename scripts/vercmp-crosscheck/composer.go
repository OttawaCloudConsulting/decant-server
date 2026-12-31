// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const composerOracleScript = "scripts/vercmp-crosscheck/oracle-composer.php"

func newComposerOracle(script string) oracle {
	script = cmp.Or(script, composerOracleScript)
	return oracle{argv: []string{"php", script}}
}

var composerCases = []string{
	// Canonical releases, leading v/V, 1..4 parts, leading zeros
	"0", "0.0", "0.0.0", "0.0.0.0", "v0", "v0.0.0",
	"1", "1.0", "1.0.0", "1.0.0.0", "v1", "v1.0", "v1.0.0", "v1.0.0.0", "V1.0.0",
	"01.0.0", "1.02.0", "1.2.03", "1.2.3.4", "v1.2.3.4",
	"1.4.2", "1.4.3", "1.7.1", "v1.7.2", "1.7.2", "1.7.4", "v1.7.4", "1.7.5", "v1.7.5",
	"2.12.2", "2.12.3", "2.13.4", "3.0.1", "3.0.2", "12.0.0", "12.0.1",
	"10.20.30.40", "99999.0.0.0",

	// Missing hyphens and case-insensitivity (places where deps.dev/util/semver fails)
	"1.0.0dev", "1.0.0-dev", "1.0.0.dev", "1.0.0_dev", "1.0.0-DEV", "1.0.0--dev",
	"1.0.0a", "1.0.0-a", "1.0.0alpha", "1.0.0-alpha", "1.0.0-ALPHA",
	"1.0.0a0", "1.0.0alpha0", "1.0.0-alpha0", "1.0.0-alpha.0", "1.0.0-alpha-0",
	"1.0.0a1", "1.0.0alpha1", "1.0.0-alpha1", "1.0.0-alpha.1", "1.0.0-alpha-1", "1.0.0-alpha01", "1.0.0-ALPHA.1",
	"1.0.0alpha2", "1.0.0-alpha2", "1.0.0-alpha.10",
	"1.0.0-alpha-dev", "1.0.0-alpha1-dev", "1.0.0-alpha.1-dev", "1.0.0-alpha1.0-dev",
	"1.0.0b", "1.0.0-b", "1.0.0beta", "1.0.0-beta", "1.0.0-BETA",
	"1.0.0b1", "1.0.0beta1", "1.0.0-beta1", "1.0.0-beta.1", "1.0.0-beta-1", "1.0.0-beta.2",
	"1.0.0-beta1-dev", "1.0.0-beta1.0", "1.0.0-beta1.0-dev", "1.0.0-beta.8.1", "1.0.0-beta.8.2", "1.0.0-beta.8.10",
	"1.0.0-beta2-20220810", "1.0.0-beta2-20220824",
	"1.0.0rc", "1.0.0-rc", "1.0.0RC", "1.0.0-RC",
	"1.0.0RC1", "1.0.0rc1", "1.0.0-RC1", "1.0.0-rc1", "1.0.0-RC.1", "1.0.0-rc-1", "1.0.0_rc1", "1.0.0_RC1",
	"1.0.0-RC1.1", "1.0.0-RC2", "1.0.0-RC10", "1.0.0-RC1-dev",
	"1.0.0-stable", "1.0.0.stable", "1.0.0_stable", "1.0.0stable", "v1.0.0-stable", "1.0.0-stable-dev",
	"1.0.0-STABLE",
	"1.0.0p", "1.0.0-p", "1.0.0pl", "1.0.0-pl", "1.0.0patch", "1.0.0-patch", "1.0.0-PATCH",
	"1.0.0p0", "1.0.0p1", "1.0.0pl1", "1.0.0patch1", "1.0.0-p1", "1.0.0-pl1", "1.0.0-patch1", "1.0.0-patch.1",
	"1.0.0-patch1-dev", "1.0.0-patch-dev", "1.0.0-patch2", "1.0.0-patch10",
	"1.0.0-", "1.0.0.", "1.0.0_",

	// Build metadata (stripped during normalization)
	"1.0.0+build.1", "1.0.0+build.2", "1.0.0-alpha1+ea2", "2.65.2+170606", "v6.0.0+ea2", "1.0.0+a+b",

	// Date / calver versions
	"2020-09-14", "v2020-09-14", "2020:09:14", "2020.09.14", "2020.09.14.0",
	"2020-09-14-dev", "2020-09-14-patch1", "20200914", "2020.01.02.03.04",
	"100000", "100000.0.0",

	// Numeric branches (real OSV Packagist bounds include 8.x-dev and 2024.92.x-dev)
	"0.x-dev", "1.x-dev", "1.0.x-dev", "1.0.0.x-dev", "v1.x-dev", "1.*-dev", "1.X-dev",
	"8.x-dev", "8.x.dev", "8.xdev", "2024.92.x-dev",

	// Large numbers within 64-bit signed range (PHP strtol saturates at INT64_MAX)
	"1.0.0-beta.9007199254740991", "1.0.0-beta.9007199254740992", "1.0.0-beta.9223372036854775806",

	// Invalid inputs (including the 6 real unparseable OSV Packagist bounds and non-numeric dev branches)
	"", " ", "v", "vv1.0.0", "latest", "not-a-version",
	"1.5.7c", "6.0.0-GM", "1.3.0r1", "1.3.0r4", "2.1.0-dev1", "3.20-test2",
	"1.2.3.4.5", "1.2.3.4.x-dev", "1.0.0-0", "1.0.0-1", "1.0.0-beta-", "1.0.0-beta.",
	"1.0.0_rc_1", "1.0.0-beta.1..2", "1.0.0-beta--1", "1.0.0-alpha--dev", "1.0.0-dev-dev",
	"1.0.0+", "+1.0.0", "1.0.0+a b", " 1.0.0", "1.0.0 ", "1.0.0 as 2.0.0", "1.0.0@beta",
	"dev-master", "dev-main", "DEV-main", "master", "trunk", "default",
	"1.0.0-foo", "v1.2.3-\u00e9",
}

type composerOrderFile struct {
	ComposerSemver string     `json:"composer_semver"`
	PHP            string     `json:"php"`
	Invalid        []string   `json:"invalid"`
	Order          [][]string `json:"order"`
}

func runComposerFixtures(o oracle, out string) error {
	all := dedupe(composerCases)
	res, err := o.call(map[string]any{"op": "valid", "versions": all})
	if err != nil {
		return err
	}
	var good, bad []string
	for i, s := range all {
		if res.Valid[i] {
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
	f := composerOrderFile{
		ComposerSemver: res.ComposerSemver,
		PHP:            res.PHP,
		Invalid:        bad,
		Order:          order,
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("%s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", res.library(), len(all), len(good), len(order), len(bad), out)
	reportFixtures(core.Composer, bad, good, ranks)
	return nil
}
