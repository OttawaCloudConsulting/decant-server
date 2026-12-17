// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// TestLiveMaven runs the Maven crosscheck against the real OSV export and Maven Central, with
// Maven 3.10.2's mvn on the PATH:
// go test -tags live -timeout 30m -run 'TestLiveMaven$' ./scripts/vercmp-crosscheck/
func TestLiveMaven(t *testing.T) {
	t.Chdir("../..")
	var opt liveOptions
	_ = liveFlags(&opt).Parse([]string{"-ecosystem", "maven"})
	sum, err := liveMaven(opt)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Distinct < 17_000_000 {
		t.Errorf("compared %d distinct pairs, want at least 17,000,000", sum.Distinct)
	}
	if sum.Decisions < 1_000_000 {
		t.Errorf("checked %d advisory decisions, want at least 1,000,000", sum.Decisions)
	}
	for _, check := range []struct {
		what string
		by   map[string]int
	}{{"pairs order differently from", sum.Order}, {"advisory decisions differ from", sum.Contains}, {"strings differ in validity from", sum.Validity}} {
		if n := check.by[mavenPort]; n > 0 {
			t.Errorf("%s: %d %s the oracle", mavenPort, n, check.what)
		}
	}
}

// TestMavenFixtures checks the transcribed ComparableVersionTest against the class itself, that
// internal/vercmp/testdata/maven-order.json is what the oracle gives today, and that the port
// departs from the class only where a capital sigma ends a word.
func TestMavenFixtures(t *testing.T) {
	t.Chdir("../..")
	out := filepath.Join(t.TempDir(), "maven-order.json")
	dis, err := runMavenFixtures(newOracle(core.Maven, "", ""), out)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dis {
		if !strings.Contains(d, "\u03a3") && !strings.Contains(d, "Σ") {
			t.Errorf("the port disagrees with the class: %s", d)
		}
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("internal/vercmp/testdata/maven-order.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("internal/vercmp/testdata/maven-order.json is stale. Run: go run ./scripts/vercmp-crosscheck fixtures -ecosystem maven")
	}
}
