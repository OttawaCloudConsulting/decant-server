// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const cargoOracleProject = "scripts/vercmp-crosscheck/oracle-cargo"
const cargoOracleTargetDir = "data/vercmp-crosscheck/cargo"

func newCargoOracle(project string) oracle {
	project = cmp.Or(project, cargoOracleProject)
	absProj, _ := filepath.Abs(project)
	absTarget, _ := filepath.Abs(cargoOracleTargetDir)
	bin := filepath.Join(absTarget, "release", "oracle-cargo")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cargoExe := "cargo"
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".cargo", "bin", "cargo")
		if runtime.GOOS == "windows" {
			cand += ".exe"
		}
		if _, err := os.Stat(cand); err == nil {
			cargoExe = cand
		}
	}
	return oracle{
		argv:  []string{bin},
		build: []string{cargoExe, "build", "--release", "--manifest-path", filepath.Join(absProj, "Cargo.toml"), "--target-dir", absTarget},
	}
}

var cargoCases = []string{
	// OSV lower bound and canonical three-part releases
	"0.0.0-0", "0.0.0-1", "0.0.0-2", "0.0.0-10", "0.0.0-alpha", "0.0.0",
	"0.0.1", "0.1.0", "0.4.15", "0.4.16", "0.7.0", "0.8.0", "0.8.1", "0.8.3", "0.9.0",
	"1.0.0", "1.6.0", "1.6.1", "1.72.0", "2.0.0", "10.20.30",

	// Prereleases: numeric vs alphanumeric, dot count, hyphens, ASCII case order
	"1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-10",
	"1.0.0-0a", "1.0.0-1a", "1.0.0--", "1.0.0--1",
	"1.0.0-RC1", "1.0.0-rc1",
	"1.0.0-alpha", "1.0.0-alpha.0", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10",
	"1.0.0-alpha.beta", "1.0.0-alpha-1", "1.0.0-alpha.-1", "1.0.0-alpha.0a",
	"1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11",
	"1.0.0-rc.1", "1.0.0-rc.1+build.1", "1.0.0-rc.1+build.2",
	"2.0.0-beta.5", "2.0.0-rc.1",

	// Build metadata (validated and ignored by Version::cmp_precedence)
	"1.0.0+build", "1.0.0+build.1", "1.0.0+001", "1.0.0+a-b.c",
	"1.0.0-alpha+001", "1.0.0-alpha+002",

	// Large numbers: u64::MAX valid in core, >u64::MAX invalid in core; arbitrary digits valid in prerelease
	"1.0.0-9007199254740991", "1.0.0-9007199254740992", "1.0.0-9007199254740993",
	"1.0.0-9223372036854775807", "1.0.0-9223372036854775808",
	"1.0.0-18446744073709551615", "1.0.0-18446744073709551616",
	"1.0.0-99999999999999999999",
	"18446744073709551615.0.0", "0.18446744073709551615.0", "0.0.18446744073709551615",

	// Invalid inputs: partial versions, wildcards, leading v, leading zeros, overflow > u64::MAX, whitespace, bad chars
	"", " ", "0", "1", "1.2", "0.9", "0.9-rc.1", "1+build", "1.2+build",
	"v1.0.0", "V1.0.0", "1.0.0 ", " 1.0.0", "latest", "not-a-version",
	"*", "1.*", "1.2.*", "1.x", "1.2.x", "1.X", "^1.0.0", "~1.0.0", ">=1.0.0", "=1.0.0",
	"01.0.0", "1.02.0", "1.2.03", "00.0.0",
	"1.2.3.4", "1.2.", "1..2",
	"1.2.3-01", "1.2.3-00", "1.2.3-alpha.01", "1.2.3-", "1.2.3+",
	"1.2.3-a..b", "1.2.3+a..b", "1.2.3-a+b+c", "1.2.3-a_b", "1.2.3+a_b",
	"1.2.3-\u00e9",
	"18446744073709551616.0.0", "0.18446744073709551616.0", "0.0.18446744073709551616",
}

type cargoOrderFile struct {
	RustSemver string     `json:"rust_semver"`
	Invalid    []string   `json:"invalid"`
	Order      [][]string `json:"order"`
}

func runCargoFixtures(o oracle, out string) error {
	all := dedupe(cargoCases)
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
	f := cargoOrderFile{
		RustSemver: library,
		Invalid:    bad,
		Order:      order,
	}
	if err := writeJSON(out, f); err != nil {
		return err
	}
	fmt.Printf("%s: %d strings, %d valid in %d ranks, %d invalid -> %s\n", library, len(all), len(good), len(order), len(bad), out)
	reportFixtures(core.Cargo, bad, good, ranks)
	return nil
}
