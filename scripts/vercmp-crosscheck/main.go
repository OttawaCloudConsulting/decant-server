// SPDX-License-Identifier: AGPL-3.0-or-later

// Command vercmp-crosscheck checks internal/vercmp against the ordering each client uses: Node
// semver for npm, for PyPI the packaging library that pip vendors, for NuGet the
// NuGet.Versioning library of the dotnet SDK's NuGet client, and for Maven the ComparableVersion
// class that OSV's ranges are written against. Run it from the repository root after
// `npm ci --prefix scripts/vercmp-crosscheck` for npm, for PyPI with a venv that holds
// scripts/vercmp-crosscheck/requirements.txt, named by -python or $DECANT_PYTHON, for NuGet
// with the dotnet SDK, which builds scripts/vercmp-crosscheck/oracle-nuget under data/, and for
// Maven with Maven 3.10.2's mvn on the PATH.
//
//	go run ./scripts/vercmp-crosscheck fixtures [-ecosystem npm|pypi|nuget|maven]
//	    Takes the version strings of the oracle library's own tests, plus this package's edge
//	    cases, asks the oracle which are valid and how the valid ones order, and writes
//	    internal/vercmp/testdata/semver-order.json, pep440-order.json, nuget-order.json or
//	    maven-order.json. For Maven, see runMavenFixtures.
//	go run ./scripts/vercmp-crosscheck live [-ecosystem npm|pypi|nuget|maven] [-seed n] [-sample-out file]
//	    Samples packages from the ecosystem's real OSV export, reads their versions from the
//	    registry (packuments recorded by scripts/record-npm-fixtures, or PyPI Simple pages),
//	    and compares vercmp.Contains with the oracle for every version of every package.
//	    -sample-out writes the unit-test sample of OSV records. For Maven, see liveMaven.
//	go run ./scripts/vercmp-crosscheck ranges [-ecosystem npm|pypi]
//	    Writes the benchmark's 50 ranges over one package's versions.
//
// For NuGet, fixtures also writes internal/core/testdata/nuget-names.json, and live compares
// validity and order on every version string in the OSV export and on the versions of
// nugetPopular; see nuget.go.
//
// fixtures and live compare vercmp with the oracle and print each disagreement.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "fixtures":
		err = runFixtures(os.Args[2:])
	case "live":
		err = runLive(os.Args[2:])
	case "ranges":
		err = runRanges(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vercmp-crosscheck:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: vercmp-crosscheck fixtures|live|ranges [flags]")
	os.Exit(2)
}

type oracleFlags struct {
	ecosystem, script, python string
}

func (f *oracleFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.ecosystem, "ecosystem", "npm", "npm, pypi, nuget, maven, go, rubygems, cargo or composer")
	fs.StringVar(&f.script, "oracle", "", "the oracle script; default oracle.js for npm, oracle.py for pypi, the oracle-nuget project for nuget, oracle.java for maven, oracle-go for go, oracle.rb for rubygems, oracle-cargo for cargo, oracle-composer.php for composer")
	fs.StringVar(&f.python, "python", "", "the Python that runs oracle.py; default $DECANT_PYTHON, then python3")
}

func (f oracleFlags) eco() (core.Ecosystem, error) {
	switch e := core.Ecosystem(f.ecosystem); e {
	case core.NPM, core.PyPI, core.NuGet, core.Maven, core.Go, core.RubyGems, core.Cargo, core.Composer:
		return e, nil
	}
	return "", fmt.Errorf("-ecosystem %q: want npm, pypi, nuget, maven, go, rubygems, cargo or composer", f.ecosystem)
}

func (f oracleFlags) oracle() oracle {
	return newOracle(core.Ecosystem(f.ecosystem), f.script, f.python)
}

type candidate struct {
	name string
	c    vercmp.Comparer
}

func candidates(eco core.Ecosystem) []candidate {
	c, _ := vercmp.For(eco)
	switch eco {
	case core.PyPI:
		return []candidate{{"vercmp (PEP 440 in Go)", c}}
	case core.NuGet:
		return []candidate{{"vercmp (deps.dev/util/semver NuGet)", c}}
	case core.Maven:
		return mavenCandidates(c)
	case core.Go:
		return []candidate{{"vercmp (Go semver)", c}}
	case core.RubyGems:
		return []candidate{{"vercmp (RubyGems Gem::Version)", c}}
	case core.Cargo:
		return []candidate{{"vercmp (Cargo semver)", c}}
	case core.Composer:
		return []candidate{{"vercmp (Composer semver)", c}}
	}
	return []candidate{{"vercmp (deps.dev/util/semver)", c}}
}

// answer encodes a Contains result as the oracle does: T, F or E.
func answer(in bool, err error) byte {
	switch {
	case err != nil:
		return 'E'
	case in:
		return 'T'
	}
	return 'F'
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
