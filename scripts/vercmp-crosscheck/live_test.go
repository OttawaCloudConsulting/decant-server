// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package main

import "testing"

// TestLive runs the live crosscheck against the real npm OSV export and registry:
// go test -tags live -timeout 30m -run 'TestLive$' ./scripts/vercmp-crosscheck/
func TestLive(t *testing.T) {
	sum := runLiveTest(t, "npm")
	if sum.Pairs["GHSA"] < 100_000 {
		t.Errorf("compared %d GHSA pairs, want at least 100,000", sum.Pairs["GHSA"])
	}
}

func TestLivePyPI(t *testing.T) {
	sum := runLiveTest(t, "pypi")
	total := 0
	for _, n := range sum.Pairs {
		total += n
	}
	if total < 100_000 {
		t.Errorf("compared %d pairs, want at least 100,000", total)
	}
}

// TestLiveNuGet compares Parse and Compare with NuGet.Versioning on every version string in the
// OSV NuGet export and on the version lists of nugetPopular.
func TestLiveNuGet(t *testing.T) {
	t.Chdir("../..")
	var opt liveOptions
	_ = liveFlags(&opt).Parse([]string{"-ecosystem", "nuget"})
	sum, err := liveNuGet(opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Validity) > 0 {
		t.Errorf("Parse and NuGet.Versioning judge %d strings differently: %q", len(sum.Validity), sum.Validity)
	}
	if sum.OrderDisagreements > 0 {
		t.Errorf("Compare disagrees with NuGet.Versioning on %d of %d pairs", sum.OrderDisagreements, sum.Pairs)
	}
	if sum.ExportStrings < 10_000 {
		t.Errorf("the export gave %d version strings, want at least 10,000", sum.ExportStrings)
	}
	for _, id := range nugetPopular {
		if sum.Popular[id] == 0 {
			t.Errorf("%s: no versions read", id)
		}
	}
}

func runLiveTest(t *testing.T, ecosystem string) liveSummary {
	t.Chdir("../..")
	var opt liveOptions
	_ = liveFlags(&opt).Parse([]string{"-ecosystem", ecosystem})
	sum, err := live(opt)
	if err != nil {
		t.Fatal(err)
	}
	for name, byKind := range sum.Contains {
		for kind, n := range byKind {
			if n > 0 {
				t.Errorf("%s: %d %s pairs disagree with the oracle", name, n, kind)
			}
		}
	}
	for name, n := range sum.Validity {
		if n > 0 {
			t.Errorf("%s: Parse disagrees with the oracle's validity on %d strings", name, n)
		}
	}
	for name, n := range sum.Sort {
		t.Errorf("%s: orders %d version lists differently from the oracle", name, n)
	}
	return sum
}
