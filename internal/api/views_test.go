// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// view is a decoded answer of GET /api/v1/pulled or POST /api/v1/check.
type view struct {
	Account    string         `json:"account"`
	Since      time.Time      `json:"since"`
	Severities map[string]int `json:"severities"`
	Versions   []struct {
		Repo    string `json:"repository"`
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Version      string          `json:"version"`
		Severity     string          `json:"severity"`
		Credential   string          `json:"credential"`
		FirstAt      time.Time       `json:"first_at"`
		LastServedAt time.Time       `json:"last_served_at"`
		Served       int64           `json:"served"`
		Entries      []string        `json:"entries"`
		Decision     json.RawMessage `json:"decision"`
	} `json:"versions"`
	Skipped []struct {
		Entry  string `json:"entry"`
		Reason string `json:"reason"`
	} `json:"skipped"`
}

// viewOK sends a request for a view and decodes its 200 answer.
func (f *fixture) viewOK(method, path string, body []byte, header http.Header) view {
	f.t.Helper()
	resp, raw := f.sendRaw(method, path, body, header)
	if resp.StatusCode != http.StatusOK {
		f.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	var v view
	if err := json.Unmarshal(raw, &v); err != nil {
		f.t.Fatalf("%s %s: %v", method, path, err)
	}
	return v
}

// sendRaw sends body with header and returns the answer's bytes.
func (f *fixture) sendRaw(method, path string, body []byte, header http.Header) (*http.Response, []byte) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	return resp, raw
}

// record writes one artifact event of c for name@version in repo at at.
func (f *fixture) record(kind audit.Kind, c core.Consumer, repo core.RepoID, eco core.Ecosystem, name, version string, at time.Time) {
	f.t.Helper()
	ev := audit.Event{ID: audit.NewEventID(), RequestID: strings.ReplaceAll(string(audit.NewEventID()), "-", ""), At: at, Kind: kind,
		Consumer: c, Repo: repo, Package: core.PackageRef{Ecosystem: eco, Name: name}, Version: version,
		Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"}}
	if kind == audit.ArtifactRefused {
		ev.Decision.Effect = core.EffectBlock
	}
	if _, err := f.rec.Record(context.Background(), ev); err != nil {
		f.t.Fatal(err)
	}
}

// explainAll calls explain once for account, repository and package, with every version, and
// returns each version's decision.
func (f *fixture) explainAll(account string, repo core.RepoID, name string, versions []string) map[string]any {
	f.t.Helper()
	q := url.Values{"account": {account}, "repository": {string(repo)}, "package": {name}, "version": versions}
	status, _, body := f.call("GET", "/api/v1/explain?"+q.Encode(), "", "")
	if status != http.StatusOK {
		f.t.Fatalf("explain %v: %d %v", q, status, body)
	}
	ds := body["decisions"].([]any)
	out := map[string]any{}
	for i, v := range versions {
		out[v] = ds[i]
	}
	return out
}

func decoded(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func finding(id string, class core.FindingClass, sev core.Severity) core.Finding {
	return core.Finding{ID: id, Class: class, Severity: sev, URL: "https://osv.dev/vulnerability/" + id, FixedIn: []string{"99.0.0"}, Source: "osv.dev"}
}

// TestPulledView: a Developer's pulled view is every version that their own credentials were
// served in 30 days, decided now for each credential, highest severity first, whatever account
// says. An analyst reads the account that they name.
func TestPulledView(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)
	f.person("erin", "developer")
	f.accounts("ci-a")
	analyst := f.signIn("an", f.person("an", "security_analyst"), nil)
	f.findings.byPackage = map[string][]core.Finding{
		"lodash@4.17.20":  {finding("GHSA-high", core.Vulnerability, core.SeverityHigh)},
		"minimist@1.2.0":  {finding("GHSA-crit", core.Vulnerability, core.SeverityCritical), finding("GHSA-low", core.Vulnerability, core.SeverityLow)},
		"left-pad@1.3.0":  {finding("MAL-2026-1", core.Malware, core.SeverityUnrated)},
		"debug@2.6.8":     {finding("GHSA-med", core.Vulnerability, core.SeverityMedium)},
		"six@1.16.0":      {finding("PYSEC-low", core.Vulnerability, core.SeverityLow)},
		"lodash@4.17.21":  nil,
		"semver@5.7.1":    nil,
		"old-pkg@1.0.0":   {finding("GHSA-old", core.Vulnerability, core.SeverityCritical)},
		"refused@1.0.0":   {finding("GHSA-ref", core.Vulnerability, core.SeverityCritical)},
		"stale-pkg@1.0.0": {finding("GHSA-stale", core.Vulnerability, core.SeverityCritical)},
	}
	now := time.Now()
	recent, old := now.Add(-time.Hour), now.Add(-40*24*time.Hour)
	dave1 := core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-1"}
	dave2 := core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-2"}
	served := audit.ArtifactServed
	for _, e := range []struct {
		kind    audit.Kind
		c       core.Consumer
		repo    core.RepoID
		eco     core.Ecosystem
		name, v string
		at      time.Time
	}{
		{served, dave1, "npm-a", core.NPM, "lodash", "4.17.20", recent},
		{served, dave1, "npm-a", core.NPM, "lodash", "4.17.20", recent.Add(time.Minute)},
		{served, dave2, "npm-a", core.NPM, "lodash", "4.17.20", recent},
		{served, dave1, "npm-a", core.NPM, "lodash", "4.17.21", recent},
		{served, dave1, "npm-a", core.NPM, "minimist", "1.2.0", recent},
		{served, dave1, "npm-b", core.NPM, "left-pad", "1.3.0", recent},
		{served, dave1, "npm-a", core.NPM, "debug", "2.6.8", recent},
		{served, dave1, "npm-a", core.NPM, "semver", "5.7.1", recent},
		{served, dave1, "pypi-a", core.PyPI, "six", "1.16.0", recent},
		// Not in the view: served 40 days ago, only refused, served long ago and refused lately.
		{served, dave1, "npm-a", core.NPM, "old-pkg", "1.0.0", old},
		{audit.ArtifactRefused, dave1, "npm-a", core.NPM, "refused", "1.0.0", recent},
		{served, dave1, "npm-a", core.NPM, "stale-pkg", "1.0.0", old},
		{audit.ArtifactRefused, dave1, "npm-a", core.NPM, "stale-pkg", "1.0.0", recent},
		// A repository that is no longer configured is skipped.
		{served, dave1, "npm-gone", core.NPM, "lodash", "4.17.20", recent},
		// Another person's, and a service account's under dave's name.
		{served, core.Consumer{ID: "erin", Kind: core.ConsumerUser, Credential: "tok-e"}, "npm-a", core.NPM, "minimist", "1.2.0", recent},
		{served, core.Consumer{ID: "dave", Kind: core.ConsumerService, Credential: "tok-x"}, "npm-a", core.NPM, "debug", "2.6.8", recent},
		{served, core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-ci"}, "npm-a", core.NPM, "semver", "5.7.1", recent},
	} {
		f.record(e.kind, e.c, e.repo, e.eco, e.name, e.v, e.at)
	}
	// A block rule for dave's second token only.
	f.created("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},"versions":{"all":true}},`+
		`"scope":{"kind":"credential","id":"tok-2"},"action":"block"}`)

	type row struct{ repo, name, version, severity, credential string }
	rows := func(v view) []row {
		var out []row
		for _, x := range v.Versions {
			out = append(out, row{x.Repo, x.Package.Name, x.Version, x.Severity, x.Credential})
		}
		return out
	}
	daves := []row{
		{"npm-a", "minimist", "1.2.0", "critical", "tok-1"},
		{"npm-a", "lodash", "4.17.20", "high", "tok-1"},
		{"npm-a", "lodash", "4.17.20", "high", "tok-2"},
		{"npm-a", "debug", "2.6.8", "medium", "tok-1"},
		{"pypi-a", "six", "1.16.0", "low", "tok-1"},
		{"npm-b", "left-pad", "1.3.0", "unrated", "tok-1"},
		{"npm-a", "lodash", "4.17.21", "none", "tok-1"},
		{"npm-a", "semver", "5.7.1", "none", "tok-1"},
	}
	before := f.count(`SELECT count(*) FROM audit_event`)
	for _, path := range []string{"/api/v1/pulled", "/api/v1/pulled?account=erin", "/api/v1/pulled?account=ci-a"} {
		v := f.viewOK("GET", path, nil, dev)
		if v.Account != "dave" || !slices.Equal(rows(v), daves) {
			t.Errorf("GET %s as dave: %s %v\nwant dave %v", path, v.Account, rows(v), daves)
		}
		want := map[string]int{"critical": 1, "high": 2, "medium": 1, "low": 1, "unrated": 1, "none": 2}
		if !reflect.DeepEqual(v.Severities, want) {
			t.Errorf("severities %v, want %v", v.Severities, want)
		}
		if len(v.Skipped) != 1 || v.Skipped[0].Entry != "npm-gone lodash 4.17.20" || v.Skipped[0].Reason != "repository npm-gone is no longer configured" {
			t.Errorf("skipped %+v", v.Skipped)
		}
		if d := v.Since.Sub(now.Add(-30 * 24 * time.Hour)); d < 0 || d > time.Minute {
			t.Errorf("since %v, want 30 days before %v", v.Since, now)
		}
		lodash := v.Versions[1]
		if lodash.Served != 2 || !lodash.FirstAt.Equal(recent) || !lodash.LastServedAt.Equal(recent.Add(time.Minute)) {
			t.Errorf("lodash's history: %+v", lodash)
		}
	}

	// Each version decides as explain decides for dave, except where tok-2's rule applies.
	v := f.viewOK("GET", "/api/v1/pulled", nil, dev)
	for _, x := range v.Versions {
		d := decoded(t, x.Decision)
		reason := d.(map[string]any)["reason"]
		if x.Credential == "tok-2" {
			if reason != "rule_block" {
				t.Errorf("lodash through tok-2: %v, want rule_block", reason)
			}
			continue
		}
		if want := f.explainAll("dave", core.RepoID(x.Repo), x.Package.Name, []string{x.Version})[x.Version]; !reflect.DeepEqual(d, want) {
			t.Errorf("%s %s: %v\nexplain: %v", x.Package.Name, x.Version, d, want)
		}
	}
	if reason := decoded(t, v.Versions[5].Decision).(map[string]any)["reason"]; reason != "malware" {
		t.Errorf("left-pad: %v, want malware", reason)
	}

	// An analyst reads the account they name, and their own without one.
	if v := f.viewOK("GET", "/api/v1/pulled?account=erin", nil, analyst); v.Account != "erin" ||
		!slices.Equal(rows(v), []row{{"npm-a", "minimist", "1.2.0", "critical", "tok-e"}}) {
		t.Errorf("an's view of erin: %s %v", v.Account, rows(v))
	}
	if v := f.viewOK("GET", "/api/v1/pulled?account=ci-a", nil, analyst); v.Account != "ci-a" ||
		!slices.Equal(rows(v), []row{{"npm-a", "semver", "5.7.1", "none", "tok-ci"}}) {
		t.Errorf("an's view of ci-a: %s %v", v.Account, rows(v))
	}
	if v := f.viewOK("GET", "/api/v1/pulled?account=dave", nil, analyst); !slices.Equal(rows(v), daves) {
		t.Errorf("an's view of dave: %v, want %v", rows(v), daves)
	}
	if v := f.viewOK("GET", "/api/v1/pulled", nil, analyst); v.Account != "an" || len(v.Versions) != 0 || len(v.Skipped) != 0 {
		t.Errorf("an's own view: %+v, want none", v)
	}
	if resp, body := f.send("GET", "/api/v1/pulled?account=nobody", "", analyst); resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown account: %d %v, want 404", resp.StatusCode, body)
	}
	if n := f.count(`SELECT count(*) FROM audit_event`); n != before {
		t.Errorf("the views wrote %d events", n-before)
	}
}

// TestCheckAgreesWithExplain checks each real fixture for ci-a, and compares every entry's
// version with explain's decision for that version, under rules and findings that give the
// versions different decisions. It also counts one findings lookup, so one Decide, per package.
func TestCheckAgreesWithExplain(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a")
	analyst := f.signIn("an", f.person("an", "security_analyst"), nil)
	const lockfiles = "../../scripts/slice-e2e/lockfiles/"
	fixtures := []struct {
		path   string
		format lockfile.Format
	}{
		{lockfiles + "ci-load/package-lock.json", lockfile.PackageLock},
		{"../lockfile/testdata/ci-load.lock-v2.json", lockfile.PackageLock},
		{"../lockfile/testdata/ci-load.syft.cdx.json", lockfile.CycloneDX},
		{"../lockfile/testdata/maven-package.cdx.json", lockfile.CycloneDX},
		{lockfiles + "pip-load/requirements.txt", lockfile.Requirements},
		{lockfiles + "pip-requests/requirements.txt", lockfile.Requirements},
		{lockfiles + "pip-pyjokes/requirements.txt", lockfile.Requirements},
		{lockfiles + "is-number/package-lock.json", lockfile.PackageLock},
	}
	repoOf := map[core.Ecosystem]core.RepoID{core.NPM: "npm-a", core.PyPI: "pypi-a", core.Maven: "maven-a"}
	// Findings and rules for a spread of the fixtures' own versions.
	f.findings.byPackage = map[string][]core.Finding{}
	severities := []core.Severity{core.SeverityCritical, core.SeverityHigh, core.SeverityMedium, core.SeverityLow, core.SeverityUnrated}
	parsed := map[string]lockfile.File{}
	for _, fx := range fixtures {
		b, err := os.ReadFile(fx.path)
		if err != nil {
			t.Fatal(err)
		}
		lf, err := lockfile.Parse(fx.format, b)
		if err != nil {
			t.Fatal(err)
		}
		parsed[fx.path] = lf
		for i, e := range lf.Entries {
			name := e.Ecosystem.NormalizeName(e.Name)
			switch {
			case i%97 == 0:
				f.findings.byPackage[name+"@"+e.Version] = []core.Finding{finding(fmt.Sprintf("GHSA-%d", i), core.Vulnerability, severities[i%len(severities)])}
			case i%211 == 5:
				f.findings.byPackage[name+"@"+e.Version] = []core.Finding{finding(fmt.Sprintf("MAL-%d", i), core.Malware, core.SeverityUnrated)}
			}
		}
	}
	lock := parsed[lockfiles+"ci-load/package-lock.json"].Entries
	for _, rule := range []string{
		fmt.Sprintf(`{"target":{"ecosystem":"npm","name":{"kind":"exact","value":%q},"versions":{"all":true}},"scope":{"kind":"everyone"},"action":"block"}`, lock[10].Name),
		fmt.Sprintf(`{"target":{"ecosystem":"npm","name":{"kind":"exact","value":%q},"versions":{"all":true}},"scope":{"kind":"consumer","id":"ci-a"},"action":"allow"}`, lock[97].Name),
		fmt.Sprintf(`{"target":{"ecosystem":"npm","name":{"kind":"exact","value":%q},"versions":{"all":true}},"scope":{"kind":"credential","id":"tok-ci-a"},"action":"block"}`, lock[20].Name),
		`{"target":{"ecosystem":"pypi","name":{"kind":"prefix","value":"jupyter"},"versions":{"all":true}},"scope":{"kind":"consumer","id":"ci-a"},"action":"block"}`,
		`{"target":{"ecosystem":"maven","name":{"kind":"exact","value":"com.google.guava:guava"},"versions":{"all":true}},"scope":{"kind":"everyone"},"action":"block"}`,
	} {
		f.created("POST", "/api/v1/rules", rule)
	}

	explained := map[string]any{}
	reasons := map[string]int{}
	before := f.count(`SELECT count(*) FROM audit_event`)
	for _, fx := range fixtures {
		body, err := os.ReadFile(fx.path)
		if err != nil {
			t.Fatal(err)
		}
		lookups := f.findings.lookups.Load()
		v := f.viewOK("POST", "/api/v1/check?account=ci-a&repository=npm-a&repository=pypi-a&repository=maven-a&format="+string(fx.format), body, analyst)
		if v.Account != "ci-a" {
			t.Errorf("%s: account %s, want ci-a", fx.path, v.Account)
		}
		rows := map[string]json.RawMessage{}
		packages := map[string]bool{}
		for _, x := range v.Versions {
			rows[x.Repo+" "+x.Package.Name+" "+x.Version] = x.Decision
			packages[x.Repo+" "+x.Package.Name] = true
		}
		if n := f.findings.lookups.Load() - lookups; n != int64(len(packages)) {
			t.Errorf("%s: %d lookups for %d packages, want one Decide per package", fx.path, n, len(packages))
		}
		lf := parsed[fx.path]
		if len(v.Skipped) != len(lf.Skipped) {
			t.Errorf("%s: %d skipped, want the parser's %d: %+v", fx.path, len(v.Skipped), len(lf.Skipped), v.Skipped)
		}
		// Ask explain once per package for the versions that it has not answered yet.
		todo := map[string][]string{}
		for _, e := range lf.Entries {
			name := e.Ecosystem.NormalizeName(e.Name)
			key := string(repoOf[e.Ecosystem]) + " " + name
			if _, done := explained[key+" "+e.Version]; !done && !slices.Contains(todo[key], e.Version) {
				todo[key] = append(todo[key], e.Version)
			}
		}
		for key, versions := range todo {
			repo, name, _ := strings.Cut(key, " ")
			for version, d := range f.explainAll("ci-a", core.RepoID(repo), name, versions) {
				explained[key+" "+version] = d
			}
		}
		mismatches := 0
		for _, e := range lf.Entries {
			key := string(repoOf[e.Ecosystem]) + " " + e.Ecosystem.NormalizeName(e.Name) + " " + e.Version
			raw, ok := rows[key]
			if !ok {
				t.Errorf("%s: %s (%s) has no row", fx.path, key, e.Where)
				continue
			}
			got := decoded(t, raw)
			reasons[got.(map[string]any)["reason"].(string)]++
			if !reflect.DeepEqual(got, explained[key]) {
				if mismatches++; mismatches <= 3 {
					t.Errorf("%s: %s: check %v\nexplain %v", fx.path, key, got, explained[key])
				}
			}
		}
		if mismatches > 0 {
			t.Errorf("%s: %d of %d entries differ from explain", fx.path, mismatches, len(lf.Entries))
		}
		t.Logf("%s: %d entries, %d versions, %d packages, %d skipped, all equal to explain", fx.path, len(lf.Entries), len(v.Versions), len(packages), len(v.Skipped))
	}
	if n := f.count(`SELECT count(*) FROM audit_event`); n != before {
		t.Errorf("the checks wrote %d events", n-before)
	}
	// The comparison covered every kind of decision, not only versions with nothing against them.
	for _, r := range []string{"no_findings", "malware", "rule_block", "rule_allow", "severity_critical", "severity_high", "severity_medium"} {
		if reasons[r] == 0 {
			t.Errorf("no entry decided %s: %v", r, reasons)
		}
	}
	t.Logf("entries by reason: %v", reasons)
}

// TestCheckOwnAndRepositories: a Developer's check decides for themselves whatever account says.
// An entry whose ecosystem has no named repository, or two, is skipped with the reason, and a
// name is decided in its normalized form.
func TestCheckOwnAndRepositories(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)
	f.accounts("ci-a")
	f.created("POST", "/api/v1/rules", `{"target":{"ecosystem":"pypi","name":{"kind":"exact","value":"typing-extensions"},"versions":{"all":true}},"scope":{"kind":"consumer","id":"dave"},"action":"block"}`)
	f.findings.byPackage = map[string][]core.Finding{"lodash@4.17.20": {finding("GHSA-high", core.Vulnerability, core.SeverityHigh)}}
	sbom := []byte(`{"bomFormat":"CycloneDX","components":[
		{"purl":"pkg:npm/lodash@4.17.20"},{"purl":"pkg:pypi/Typing_Extensions@4.12.2"},{"purl":"pkg:nuget/Newtonsoft.Json@13.0.1"},
		{"purl":"pkg:golang/github.com/o/x@v1.0.0"},{"purl":"pkg:generic/x@1.0.0"},{"purl":"pkg:pypi/caf%C3%A9@1.0"}]}`)

	v := f.viewOK("POST", "/api/v1/check?format=cyclonedx&account=ci-a&repository=pypi-a", sbom, dev)
	if v.Account != "dave" {
		t.Errorf("a Developer's check is for %s, want dave", v.Account)
	}
	if len(v.Versions) != 1 || v.Versions[0].Package.Name != "typing-extensions" ||
		decoded(t, v.Versions[0].Decision).(map[string]any)["reason"] != "rule_block" || !slices.Equal(v.Versions[0].Entries, []string{"pkg:pypi/Typing_Extensions@4.12.2"}) {
		t.Errorf("versions %+v, want typing-extensions blocked by dave's rule", v.Versions)
	}
	reasons := map[string]string{}
	for _, s := range v.Skipped {
		reasons[s.Entry] = s.Reason
	}
	for entry, want := range map[string]string{
		"pkg:npm/lodash@4.17.20":           "no repository= names a npm repository",
		"pkg:nuget/Newtonsoft.Json@13.0.1": "no repository= names a nuget repository",
		"pkg:golang/github.com/o/x@v1.0.0": "no repository= names a go repository",
		"pkg:generic/x@1.0.0":              "pkg:generic is not an ecosystem that decant checks",
		"pkg:pypi/caf%C3%A9@1.0":           `pypi name "café" is not ASCII`,
	} {
		if !strings.Contains(reasons[entry], want) {
			t.Errorf("%s skipped with %q, want %q", entry, reasons[entry], want)
		}
	}

	v = f.viewOK("POST", "/api/v1/check?format=cyclonedx&repository=npm-a&repository=npm-b&repository=pypi-a&repository=pypi-a", sbom, dev)
	for _, s := range v.Skipped {
		if s.Entry == "pkg:npm/lodash@4.17.20" && s.Reason != "repository= names 2 npm repositories, [npm-a npm-b]; name one" {
			t.Errorf("lodash with two npm repositories: %q", s.Reason)
		}
	}
	if len(v.Versions) != 1 {
		t.Errorf("a repeated pypi-a still decides typing-extensions once: %+v", v.Versions)
	}

	// The same name written two ways is one version with both entries.
	v = f.viewOK("POST", "/api/v1/check?format=requirements&repository=pypi-a", []byte("Typing_Extensions==4.12.2\ntyping.extensions==4.12.2\n"), dev)
	if len(v.Versions) != 1 || !slices.Equal(v.Versions[0].Entries, []string{"line 1", "line 2"}) {
		t.Errorf("one version from two spellings: %+v", v.Versions)
	}
}

// TestCheckRefusals: an unknown format gets 415 naming the three, a body over 8 MiB 413 whether
// or not it states its length, an unknown repository or a malformed file 400, and every other
// route still refuses a 65 KiB body.
func TestCheckRefusals(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)
	for _, q := range []string{"", "?format=spdx", "?format=CycloneDX", "?format=pylock"} {
		resp, body := f.send("POST", "/api/v1/check"+q, "six==1.16.0", dev)
		if resp.StatusCode != http.StatusUnsupportedMediaType || errorOf(body) != "format must be one of cyclonedx, package-lock, requirements" {
			t.Errorf("POST /api/v1/check%s: %d %v, want 415", q, resp.StatusCode, body)
		}
	}
	const path = "/api/v1/check?format=requirements&repository=pypi-a"
	limit := append([]byte("#"), bytes.Repeat([]byte("x"), 8<<20-1)...)
	if resp, raw := f.sendRaw("POST", path, limit, dev); resp.StatusCode != http.StatusOK {
		t.Errorf("a body of exactly 8 MiB: %d %s, want 200", resp.StatusCode, raw)
	}
	over := append(slices.Clone(limit), '#')
	if resp, raw := f.sendRaw("POST", path, over, dev); resp.StatusCode != http.StatusRequestEntityTooLarge ||
		!strings.Contains(string(raw), "the body is over 8 MiB") {
		t.Errorf("8 MiB and a byte: %d %s, want 413", resp.StatusCode, raw)
	}
	req, err := http.NewRequest("POST", f.srv.URL+path, io.MultiReader(bytes.NewReader(over)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = dev.Clone()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if req.ContentLength != 0 || resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("8 MiB and a byte with no length (%d): %d, want 413", req.ContentLength, resp.StatusCode)
	}
	for q, want := range map[string]string{
		"?format=requirements&repository=nope":  `repository "nope" is not configured`,
		"?format=package-lock&repository=npm-a": "lockfile: not a package-lock.json",
		"?format=cyclonedx&repository=npm-a":    "lockfile: not a CycloneDX JSON document",
	} {
		resp, body := f.send("POST", "/api/v1/check"+q, "six==1.16.0", dev)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(errorOf(body), want) {
			t.Errorf("POST /api/v1/check%s: %d %v, want 400 %q", q, resp.StatusCode, body, want)
		}
	}
	big := `{"repository":"npm-a","package":"lodash","versions":["4.17.21"],"reason":"` + strings.Repeat("x", 65<<10) + `"}`
	if resp, body := f.send("POST", "/api/v1/exceptions", big, dev); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(errorOf(body), "request body too large") {
		t.Errorf("a 65 KiB exception request: %d %v, want 400 too large", resp.StatusCode, body)
	}
}

// TestViewsDeadline: a view whose findings reads outlast the deadline answers 503.
func TestViewsDeadline(t *testing.T) {
	f := newFixture(t)
	dev := f.signIn("dave", f.person("dave", "developer"), nil)
	f.record(audit.ArtifactServed, core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-1"}, "npm-a", core.NPM, "lodash", "4.17.21", time.Now())
	mux, _ := newMux(f.db, f.ids, f.pol, f.cache, f.repos, "", nil, 50*time.Millisecond, dryRunDeadline, &kevFeed{})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f.srv = srv
	f.findings.slow.Store(true)
	for _, r := range []struct{ method, path, body string }{
		{"GET", "/api/v1/pulled", ""},
		{"POST", "/api/v1/check?format=requirements&repository=pypi-a", "six==1.16.0"},
	} {
		resp, body := f.send(r.method, r.path, r.body, dev)
		if resp.StatusCode != http.StatusServiceUnavailable || errorOf(body) != "the read did not finish within its 50ms deadline" {
			t.Errorf("%s %s with slow findings: %d %v, want 503", r.method, r.path, resp.StatusCode, body)
		}
	}
}

// TestSeverityNames: a view names each severity as explain's findings do.
func TestSeverityNames(t *testing.T) {
	for sev := core.SeverityUnrated; sev <= core.SeverityCritical; sev++ {
		b, err := json.Marshal(policy.DecisionsJSON{Decisions: []core.Decision{{Findings: []core.Finding{{ID: "x", Class: core.Vulnerability, Severity: sev}}}}})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Decisions []struct {
				Findings []struct {
					Severity string `json:"severity"`
				} `json:"findings"`
			} `json:"decisions"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if got := doc.Decisions[0].Findings[0].Severity; got != severityNames[sev] {
			t.Errorf("severity %d: a view says %q, explain %q", sev, severityNames[sev], got)
		}
	}
}
