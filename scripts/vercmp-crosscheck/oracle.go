// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// oracle runs argv, or fails every call with err when argv could not be found.
type oracle struct {
	argv []string
	// build runs before each call, with its output on stderr. env is added to both.
	build, env []string
	err        error
}

func newOracle(eco core.Ecosystem, script, python string) oracle {
	if eco == core.NuGet {
		return newNuGetOracle(script)
	}
	if eco == core.Maven {
		return mavenOracle(script)
	}
	if eco == core.Go {
		return newGoOracle(script)
	}
	if eco == core.RubyGems {
		return newRubyGemsOracle(script)
	}
	if eco == core.Cargo {
		return newCargoOracle(script)
	}
	if eco == core.Composer {
		return newComposerOracle(script)
	}
	if eco != core.PyPI {
		if script == "" {
			script = "scripts/vercmp-crosscheck/oracle.js"
		}
		return oracle{argv: []string{"node", script}}
	}
	if script == "" {
		script = "scripts/vercmp-crosscheck/oracle.py"
	}
	if python == "" {
		python = os.Getenv("DECANT_PYTHON")
	}
	if python == "" {
		python = "python3"
	}
	// -I keeps PYTHON* variables, the user site directory and the script's own directory from
	// changing what oracle.py imports.
	return oracle{argv: []string{python, "-I", script}}
}

type oracleJob struct {
	Set      core.VersionSet `json:"set"`
	Versions []string        `json:"versions"`
}

type oracleResponse struct {
	Semver    string     `json:"semver"`
	Packaging string     `json:"packaging"`
	Python    string     `json:"python"`
	Valid     []bool     `json:"valid"`
	Ranks     []int      `json:"ranks"`
	Lists     [][]string `json:"lists"`
	Answers   []string   `json:"answers"`
	Probe     [][]rune   `json:"probe"`
	Literals  literals   `json:"literals"`

	NuGetVersioning string   `json:"nuget_versioning"`
	Dotnet          string   `json:"dotnet"`
	Names           []string `json:"names"`

	MavenArtifact string   `json:"maven_artifact"`
	Java          string   `json:"java"`
	Signs         []string `json:"signs"`

	XMod           string `json:"x_mod"`
	RubyGems       string `json:"rubygems"`
	Ruby           string `json:"ruby"`
	RustSemver     string `json:"rust_semver"`
	ComposerSemver string `json:"composer_semver"`
	PHP            string `json:"php"`
}

func (r oracleResponse) library() string {
	if r.RubyGems != "" {
		return "RubyGems " + r.RubyGems + " on Ruby " + r.Ruby
	}
	if r.RustSemver != "" {
		return "Rust semver " + r.RustSemver
	}
	if r.ComposerSemver != "" {
		return "composer/semver " + r.ComposerSemver + " on PHP " + r.PHP
	}
	if r.XMod != "" {
		return "golang.org/x/mod " + r.XMod
	}
	if r.NuGetVersioning != "" {
		return "NuGet.Versioning " + r.NuGetVersioning + " on " + r.Dotnet
	}
	if r.MavenArtifact != "" {
		return "maven-artifact " + r.MavenArtifact + " on Java " + r.Java
	}
	if r.Packaging != "" {
		return "packaging " + r.Packaging + " on Python " + r.Python
	}
	return r.Semver
}

// checkOracle fails unless the oracle runs the pinned library: semver 7.8.6, packaging 26.2,
// which a python3 outside the venv may not import, NuGet.Versioning 8.0.0 or maven-artifact
// 3.10.2.
func checkOracle(eco core.Ecosystem, library string) error {
	want := strings.TrimPrefix(semverTag, "v")
	switch eco {
	case core.PyPI:
		want = "packaging " + packagingTag + " "
	case core.NuGet:
		want = "NuGet.Versioning " + nugetVersioningTag + "+"
	case core.Maven:
		want = "maven-artifact " + mavenArtifactVersion + " "
	}
	if !strings.HasPrefix(library, want) {
		return fmt.Errorf("oracle runs %q, want %q", library, want)
	}
	return nil
}

type literals struct {
	Versions []string `json:"versions"`
	Cases    []string `json:"cases"`
}

func (o oracle) call(req map[string]any) (oracleResponse, error) {
	if o.err != nil {
		return oracleResponse{}, o.err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return oracleResponse{}, err
	}
	if o.build != nil {
		b := exec.Command(o.build[0], o.build[1:]...)
		b.Stdout, b.Stderr = os.Stderr, os.Stderr
		b.Env = append(os.Environ(), o.env...)
		if err := b.Run(); err != nil {
			return oracleResponse{}, fmt.Errorf("build oracle: %w", err)
		}
	}
	cmd := exec.Command(o.argv[0], o.argv[1:]...)
	cmd.Stdin = bytes.NewReader(body)
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), o.env...)
	out, err := cmd.Output()
	if err != nil {
		return oracleResponse{}, fmt.Errorf("oracle %v: %w", req["op"], err)
	}
	var res oracleResponse
	if err := json.Unmarshal(out, &res); err != nil {
		return oracleResponse{}, fmt.Errorf("oracle %v: %w", req["op"], err)
	}
	return res, nil
}

func (o oracle) valid(vs []string) ([]bool, string, error) {
	res, err := o.call(map[string]any{"op": "valid", "versions": vs})
	return res.Valid, res.library(), err
}

func (o oracle) ranks(vs []string) ([]int, error) {
	res, err := o.call(map[string]any{"op": "order", "versions": vs})
	return res.Ranks, err
}

func (o oracle) sort(lists [][]string) ([][]string, error) {
	res, err := o.call(map[string]any{"op": "sort", "lists": lists})
	return res.Lists, err
}

func (o oracle) contains(jobs []oracleJob) ([]string, error) {
	res, err := o.call(map[string]any{"op": "contains", "jobs": jobs})
	return res.Answers, err
}

func (o oracle) probe(templates []string) ([][]rune, error) {
	res, err := o.call(map[string]any{"op": "probe", "templates": templates})
	return res.Probe, err
}

func (o oracle) literals(source string) (literals, error) {
	res, err := o.call(map[string]any{"op": "literals", "source": source})
	return res.Literals, err
}
