// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const goOracleProject = "scripts/vercmp-crosscheck/oracle-go"
const goOracleBinDir = "data/vercmp-crosscheck/go"

func newGoOracle(project string) oracle {
	project = cmp.Or(project, goOracleProject)
	out, _ := filepath.Abs(filepath.Join(goOracleBinDir, "oracle-go"))
	absProj, _ := filepath.Abs(project)
	return oracle{
		argv:  []string{out},
		build: []string{"go", "build", "-C", absProj, "-o", out, "."},
	}
}

var goCases = []string{
	// Canonical releases & short forms (with and without leading v for OSV compatibility)
	"v0", "v0.0", "v0.0.0", "0", "0.0", "0.0.0",
	"v1", "v1.0", "v1.0.0", "1", "1.0", "1.0.0",
	"v1.2", "v1.2.0", "1.2", "1.2.0",
	"v1.2.3", "1.2.3", "v1.5.2", "1.5.2",
	"v2.0.0", "v2.0.0+incompatible", "2.0.0+incompatible",
	"v3.4.0", "3.4.0", "v10.20.30", "v136.0.0",

	// Prereleases, ordering, numeric vs alphanumeric, hyphens
	"v0.0.0-0", "v0.0.0-1", "v0.0.0-2", "v0.0.0-10", "v0.0.0-alpha",
	"v1.0.0-alpha", "v1.0.0-alpha.0", "v1.0.0-alpha.1", "v1.0.0-alpha.2", "v1.0.0-alpha.10",
	"v1.0.0-alpha.beta", "v1.0.0-alpha-1", "v1.0.0-alpha.-1", "v1.0.0-alpha.0a",
	"v1.0.0-beta", "v1.0.0-beta.2", "v1.0.0-beta.11", "v1.0.0-rc.1", "v1.0.0-rc.1+build.1",
	"v1.0.0-RC1", "v1.0.0-rc1", "v1.0.0-0a", "v1.0.0--1", "v1.0.0--",
	"v2.10.0-rc2", "2.10.0-rc2",

	// Pseudo-versions (base v0, pre-release base, release base, +incompatible)
	"v0.0.0-20191109021931-daa7c04131f5",
	"v0.0.0-20210107192922-496545a6307b",
	"v1.2.3-0.20210107192922-496545a6307b",
	"v1.2.3-pre.0.20210107192922-496545a6307b",
	"v2.0.0-20210107192922-496545a6307b+incompatible",
	"v3.0.0-20210107192922-496545a6307b",
	"v3.0.0", "v3.0.1", "3.0.1",

	// Build metadata (ignored in comparisons)
	"v1.0.0+build", "v1.0.0+build.1", "v1.0.0+01", "v1.0.0+a-b.c",
	"v1.0.0-alpha+001", "v1.0.0-alpha+002",

	// Large numbers (> int64 / float64 safe integer)
	"v1.0.0-9007199254740991", "v1.0.0-9007199254740992", "v1.0.0-9007199254740993",
	"v1.0.0-9223372036854775807", "v1.0.0-9223372036854775808",
	"v1.0.0-18446744073709551616", "v1.0.0-99999999999999999999",
	"v99999999999999999999.0.0", "v99999999999999999998.0.0",

	// Invalid inputs (including real unparseable OSV Go bounds)
	"", " ", "v", "V1.0.0", "vv1.0.0", "latest", "not-a-version",
	"v01.0.0", "v1.02.0", "v1.2.03", "01.2.3", "4.072", "1.07", "19.03.9", "18.09.8",
	"v1-alpha", "v1.2-alpha", "2.10-rc2", "v1+build", "v1.2+build",
	"v1.2.3.4", "0.4.4.3", "1.0.25.1", "9.6.0b1", "17.06.0-ce",
	"v1.2.3-01", "v1.2.3-00", "v1.2.3-alpha.01", "v1.2.3-", "v1.2.3+",
	"v1.2.3-a..b", "v1.2.3+a..b", "v1.2.3-a+b+c", "v1.2.3-a_b", "v1.2.3+a_b",
	"v1.2.", "v1..2", " v1.2.3", "v1.2.3 ", "v1.2.3-\u00e9",
	"3.6.40.0.0-20260407035653-2f416e5253f1",
}

type goOrderFile struct {
	XMod    string     `json:"x_mod"`
	Invalid []string   `json:"invalid"`
	Order   [][]string `json:"order"`
}

func runGoFixtures(o oracle, out string) error {
	all := dedupe(goCases)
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
	f := goOrderFile{
		XMod:    library,
		Invalid: bad,
		Order:   order,
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("%s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", library, len(all), len(good), len(order), len(bad), out)
	reportFixtures(core.Go, bad, good, ranks)
	return nil
}
