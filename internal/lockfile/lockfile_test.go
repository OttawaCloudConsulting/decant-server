// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
)

const lockfiles = "../../scripts/slice-e2e/lockfiles/"

func parse(t *testing.T, f lockfile.Format, path string) lockfile.File {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := lockfile.Parse(f, b)
	if err != nil {
		t.Fatalf("Parse(%s, %s): %v", f, path, err)
	}
	return got
}

type nameVersion struct {
	eco           core.Ecosystem
	name, version string
}

func unique(es []lockfile.Entry) map[nameVersion]bool {
	out := map[nameVersion]bool{}
	for _, e := range es {
		out[nameVersion{e.Ecosystem, e.Name, e.Version}] = true
	}
	return out
}

func entryAt(t *testing.T, f lockfile.File, where string) lockfile.Entry {
	t.Helper()
	i := slices.IndexFunc(f.Entries, func(e lockfile.Entry) bool { return e.Where == where })
	if i < 0 {
		t.Fatalf("no entry at %s", where)
	}
	return f.Entries[i]
}

// TestPackageLock reads ci-load's real version 3 lockfile and the version 2 lockfile that npm
// 11.7.0 wrote from it: every package below node_modules, aliases under their real names.
func TestPackageLock(t *testing.T) {
	v3 := parse(t, lockfile.PackageLock, lockfiles+"ci-load/package-lock.json")
	if len(v3.Entries) != 2494 || len(unique(v3.Entries)) != 2055 || len(v3.Skipped) != 0 {
		t.Fatalf("ci-load v3: %d entries, %d unique, %d skipped; want 2494, 2055, 0", len(v3.Entries), len(unique(v3.Entries)), len(v3.Skipped))
	}
	for where, want := range map[string]lockfile.Entry{
		"node_modules/@jest/react-is-18":   {Ecosystem: core.NPM, Name: "react-is", Version: "18.3.1"},
		"node_modules/@jest/react-is-19":   {Ecosystem: core.NPM, Name: "react-is", Version: "19.3.1"},
		"node_modules/@swc/legacy-helpers": {Ecosystem: core.NPM, Name: "@swc/helpers", Version: "0.4.14"},
		"node_modules/string-width-cjs":    {Ecosystem: core.NPM, Name: "string-width", Version: "4.2.3"},
		"node_modules/@algolia/abtesting":  {Ecosystem: core.NPM, Name: "@algolia/abtesting", Version: "1.14.1"},
	} {
		got := entryAt(t, v3, where)
		want.Where = where
		if got != want {
			t.Errorf("%s: %+v, want %+v", where, got, want)
		}
	}
	for where, name := range map[string]string{
		"node_modules/@angular-devkit/build-angular/node_modules/@babel/core":                     "@babel/core",
		"node_modules/@angular-devkit/build-angular/node_modules/@babel/core/node_modules/semver": "semver",
	} {
		if got := entryAt(t, v3, where); got.Name != name {
			t.Errorf("%s: name %q, want %q", where, got.Name, name)
		}
	}
	v2 := parse(t, lockfile.PackageLock, "testdata/ci-load.lock-v2.json")
	if !slices.Equal(v2.Entries, v3.Entries) || len(v2.Skipped) != 0 {
		t.Errorf("the version 2 lockfile gives %d entries and %d skipped, not version 3's %d", len(v2.Entries), len(v2.Skipped), len(v3.Entries))
	}
}

func TestPackageLockSkips(t *testing.T) {
	f, err := lockfile.Parse(lockfile.PackageLock, []byte(`{"lockfileVersion": 3, "packages": {
		"": {"name": "app", "version": "1.0.0"},
		"packages/lib": {"name": "lib", "version": "0.1.0"},
		"node_modules/lib": {"resolved": "packages/lib", "link": true},
		"node_modules/from-git": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/o/from-git.git#0123abc"},
		"node_modules/from-file": {"version": "1.0.0", "resolved": "file:../from-file-1.0.0.tgz"},
		"node_modules/no-version": {"resolved": "https://registry.npmjs.org/no-version/-/no-version.tgz"},
		"node_modules/ok": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/ok/-/ok-2.0.0.tgz"}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []lockfile.Entry{{Where: "node_modules/ok", Ecosystem: core.NPM, Name: "ok", Version: "2.0.0"}}
	if !slices.Equal(f.Entries, want) {
		t.Errorf("entries %+v, want %+v", f.Entries, want)
	}
	var where []string
	for _, s := range f.Skipped {
		where = append(where, s.Where)
		if s.Reason == "" {
			t.Errorf("%s skipped with no reason", s.Where)
		}
	}
	if w := []string{"node_modules/from-file", "node_modules/from-git", "node_modules/lib", "node_modules/no-version", "packages/lib"}; !slices.Equal(where, w) {
		t.Errorf("skipped %v, want %v", where, w)
	}
	for _, bad := range []string{`{"lockfileVersion": 1, "dependencies": {}}`, `{"lockfileVersion": 3}`, `not json`, ``} {
		if _, err := lockfile.Parse(lockfile.PackageLock, []byte(bad)); err == nil {
			t.Errorf("Parse(%q) succeeded", bad)
		}
	}
}

// TestRequirements reads pip-load's 203 pins from pip freeze, 27 of whose names are not in PEP
// 503 form as written, and the other real requirements files.
func TestRequirements(t *testing.T) {
	f := parse(t, lockfile.Requirements, lockfiles+"pip-load/requirements.txt")
	if len(f.Entries) != 203 || len(unique(f.Entries)) != 203 || len(f.Skipped) != 0 {
		t.Fatalf("pip-load: %d entries, %d unique, %d skipped; want 203, 203, 0", len(f.Entries), len(unique(f.Entries)), len(f.Skipped))
	}
	notNormal := 0
	for _, e := range f.Entries {
		if e.Ecosystem != core.PyPI || e.Version == "" {
			t.Errorf("%+v", e)
		}
		if core.PyPI.NormalizeName(e.Name) != e.Name {
			notNormal++
		}
	}
	if notNormal != 27 {
		t.Errorf("%d names not in normalized form, want 27", notNormal)
	}
	if e := entryAt(t, f, "line 3"); e.Name != "a2wsgi" || e.Version != "1.10.11" {
		t.Errorf("line 3: %+v", e)
	}
	if got := parse(t, lockfile.Requirements, lockfiles+"pip-requests/requirements.txt"); len(got.Entries) != 5 || len(got.Skipped) != 0 {
		t.Errorf("pip-requests: %d entries and %d skipped, want 5 and 0", len(got.Entries), len(got.Skipped))
	}
	got := parse(t, lockfile.Requirements, lockfiles+"pip-pyjokes/requirements.txt")
	if len(got.Entries) != 0 || len(got.Skipped) != 1 || got.Skipped[0].Where != "line 2" || !strings.Contains(got.Skipped[0].Reason, "direct reference") {
		t.Errorf("pip-pyjokes: %+v", got)
	}
}

func TestRequirementsLines(t *testing.T) {
	f := parse(t, lockfile.Requirements, "testdata/requirements-shapes.txt")
	want := []lockfile.Entry{
		{Where: "line 2", Ecosystem: core.PyPI, Name: "Typing_Extensions", Version: "4.12.2"},
		{Where: "line 3", Ecosystem: core.PyPI, Name: "requests", Version: "2.32.3"},
		{Where: "line 4", Ecosystem: core.PyPI, Name: "six", Version: "1.16.0"},
		{Where: "line 5", Ecosystem: core.PyPI, Name: "idna", Version: "3.10"},
		{Where: "line 8", Ecosystem: core.PyPI, Name: "certifi", Version: "2026.11.20"},
	}
	if !slices.Equal(f.Entries, want) {
		t.Errorf("entries\n got %+v\nwant %+v", f.Entries, want)
	}
	var where []string
	for _, s := range f.Skipped {
		where = append(where, s.Where)
	}
	if w := []string{"line 12", "line 13", "line 14", "line 15", "line 16", "line 17", "line 18", "line 19", "line 20", "line 21"}; !slices.Equal(where, w) {
		t.Errorf("skipped %v, want %v: %+v", where, w, f.Skipped)
	}
	crlf, err := lockfile.Parse(lockfile.Requirements, []byte("a==1.0\r\nb==2.0 \\\r\n  --hash=sha256:00\r\n"))
	if err != nil || len(crlf.Entries) != 2 || crlf.Entries[1] != (lockfile.Entry{Where: "line 2", Ecosystem: core.PyPI, Name: "b", Version: "2.0"}) {
		t.Errorf("CRLF lines: %+v, %v", crlf, err)
	}
	// As pip's join_lines: a comment line ending in a backslash does not swallow the next line,
	// and a comment line ends a continuation.
	comments, err := lockfile.Parse(lockfile.Requirements, []byte("# a note \\\nrequests==2.32.3\nsix==1.16.0 \\\n# a note \\\nidna==3.10\n"))
	want = []lockfile.Entry{
		{Where: "line 2", Ecosystem: core.PyPI, Name: "requests", Version: "2.32.3"},
		{Where: "line 3", Ecosystem: core.PyPI, Name: "six", Version: "1.16.0"},
		{Where: "line 5", Ecosystem: core.PyPI, Name: "idna", Version: "3.10"},
	}
	if err != nil || !slices.Equal(comments.Entries, want) || len(comments.Skipped) != 0 {
		t.Errorf("comments ending in a backslash: %+v, %v; want %+v", comments, err, want)
	}
}

// TestCycloneDX reads the committed SBOMs that syft 1.57.2 and the CycloneDX Maven plugin 2.9.3
// wrote (testdata/README.md has each command). syft names ci-load's root project and every
// package of its lockfile, an alias under its real name, and lists the lockfile as a component
// with no package URL.
func TestCycloneDX(t *testing.T) {
	f := parse(t, lockfile.CycloneDX, "testdata/ci-load.syft.cdx.json")
	lock := parse(t, lockfile.PackageLock, lockfiles+"ci-load/package-lock.json")
	want := unique(lock.Entries)
	want[nameVersion{core.NPM, "decant-ci-load", "1.0.0"}] = true
	if len(f.Entries) != 2056 || !mapsEqual(unique(f.Entries), want) {
		t.Errorf("syft: %d entries, want the lockfile's 2,055 versions and the root, 2,056", len(f.Entries))
	}
	if len(f.Skipped) != 1 || f.Skipped[0].Where != "file /package-lock.json" {
		t.Errorf("syft skipped %+v, want the lockfile's own component", f.Skipped)
	}
	if e := entryAt(t, f, "pkg:npm/%40swc/helpers@0.4.37"); e.Name != "@swc/helpers" || e.Version != "0.4.37" {
		t.Errorf("scoped package: %+v", e)
	}

	m := parse(t, lockfile.CycloneDX, "testdata/maven-package.cdx.json")
	if len(m.Entries) != 39 || len(m.Skipped) != 0 {
		t.Fatalf("maven plugin: %d entries and %d skipped, want 39 and 0", len(m.Entries), len(m.Skipped))
	}
	if e := entryAt(t, m, "pkg:maven/com.google.guava/guava@33.3.1-jre?type=jar"); e.Ecosystem != core.Maven || e.Name != "com.google.guava:guava" || e.Version != "33.3.1-jre" {
		t.Errorf("guava: %+v", e)
	}
}

func mapsEqual(a, b map[nameVersion]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func TestCycloneDXShapes(t *testing.T) {
	f, err := lockfile.Parse(lockfile.CycloneDX, []byte(`{"bomFormat": "CycloneDX", "specVersion": "1.6",
		"metadata": {"component": {"type": "application", "name": "app", "purl": "pkg:npm/app@1.0.0"}},
		"components": [
			{"type": "library", "name": "Newtonsoft.Json", "version": "13.0.1", "purl": "pkg:nuget/Newtonsoft.Json@13.0.1",
				"components": [{"type": "library", "name": "typing_extensions", "purl": "pkg:pypi/typing-extensions@4.12.2"}]},
			{"type": "library", "name": "x", "purl": "pkg:golang/github.com/o/x@v1.0.0"},
			{"type": "library", "name": "g", "purl": "pkg:gem/rexml@3.4.1"},
			{"type": "library", "name": "u", "purl": "pkg:generic/x@1.0.0"},
			{"type": "library", "name": "y", "purl": "pkg:npm/y"},
			{"type": "library", "name": "z", "purl": "npm/z@1.0.0"},
			{"type": "library", "name": "j", "purl": "pkg:maven/j@1.0"},
			{"type": "library", "name": "w", "version": "2.0"},
			{"type": "library", "name": "core", "purl": "pkg:npm/%40babel/core@7.26.0?vcs_url=x#lib"},
			{"type": "library", "name": "slash", "purl": "pkg://npm/slash@3.0.0"}
		]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []lockfile.Entry{
		{Where: "pkg:nuget/Newtonsoft.Json@13.0.1", Ecosystem: core.NuGet, Name: "Newtonsoft.Json", Version: "13.0.1"},
		{Where: "pkg:pypi/typing-extensions@4.12.2", Ecosystem: core.PyPI, Name: "typing-extensions", Version: "4.12.2"},
		{Where: "pkg:golang/github.com/o/x@v1.0.0", Ecosystem: core.Go, Name: "github.com/o/x", Version: "v1.0.0"},
		{Where: "pkg:gem/rexml@3.4.1", Ecosystem: core.RubyGems, Name: "rexml", Version: "3.4.1"},
		{Where: "pkg:npm/%40babel/core@7.26.0?vcs_url=x#lib", Ecosystem: core.NPM, Name: "@babel/core", Version: "7.26.0"},
		{Where: "pkg://npm/slash@3.0.0", Ecosystem: core.NPM, Name: "slash", Version: "3.0.0"},
	}
	if !slices.Equal(f.Entries, want) {
		t.Errorf("entries\n got %+v\nwant %+v", f.Entries, want)
	}
	var where []string
	for _, s := range f.Skipped {
		where = append(where, s.Where)
	}
	if w := []string{"pkg:generic/x@1.0.0", "pkg:npm/y", "npm/z@1.0.0", "pkg:maven/j@1.0", "library w 2.0"}; !slices.Equal(where, w) {
		t.Errorf("skipped %v, want %v", where, w)
	}
	for _, bad := range []string{`{"bomFormat": "SPDX"}`, `[]`, `<bom/>`} {
		if _, err := lockfile.Parse(lockfile.CycloneDX, []byte(bad)); err == nil {
			t.Errorf("Parse(%q) succeeded", bad)
		}
	}
}

func TestUnknownFormat(t *testing.T) {
	for _, f := range []lockfile.Format{"", "spdx", "pylock"} {
		if lockfile.Known(f) {
			t.Errorf("Known(%q)", f)
		}
		if _, err := lockfile.Parse(f, nil); err == nil || !strings.Contains(err.Error(), "cyclonedx, package-lock, requirements") {
			t.Errorf("Parse(%q): %v, want an error naming the three formats", f, err)
		}
	}
}
