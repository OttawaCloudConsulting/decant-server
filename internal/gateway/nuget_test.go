// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const nugetRepo core.RepoID = "nuget-public"

// nugetFixtures holds the NuGet adapter's documents recorded from api.nuget.org: version lists of
// newtonsoft.json, polly and awssdk.core, and a registration and catalog leaf for every version of
// the first two.
const nugetFixtures = "../adapter/nuget/testdata"

// nupkgs are the packages the NuGet fixture's upstream serves, by "<id>/<version>": one
// synthetic file for each recorded catalog leaf, whose packageHash the fixture sets to the
// file's SHA-512.
var nupkgs = map[string][]byte{}

func nupkgPath(id, v string) string {
	return "v3-flatcontainer/" + id + "/" + v + "/" + id + "." + v + ".nupkg"
}

type nugetFixture struct{ *fixture }

// newNuGetFixture serves the recorded documents unchanged, except that each catalog leaf's
// packageHash is that of its synthetic package. Registration leaves name api.nuget.org, as
// recorded, and the adapter reads the catalog leaf they link to by its path below that base.
func newNuGetFixture(t *testing.T, corrupt ...string) *nugetFixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, log: &syncBuffer{}, tokens: map[string]string{}, findings: fakeFindings{state: core.Complete}}
	f.dir = t.TempDir()
	err := filepath.WalkDir(nugetFixtures, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		body, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(filepath.ToSlash(p), nugetFixtures+"/")
		if strings.HasPrefix(rel, "v3/catalog0/") {
			var leaf map[string]any
			if err := json.Unmarshal(body, &leaf); err != nil {
				return err
			}
			id, v := strings.ToLower(leaf["id"].(string)), strings.ToLower(leaf["version"].(string))
			if nupkgs[id+"/"+v] == nil {
				nupkgs[id+"/"+v] = []byte("PK\x03\x04" + strings.Repeat(rand.Text(), 64))
			}
			sum := sha512.Sum512(nupkgs[id+"/"+v])
			leaf["packageHash"] = base64.StdEncoding.EncodeToString(sum[:])
			if body, err = json.Marshal(leaf); err != nil {
				return err
			}
			put(t, f.dir, "/"+nupkgPath(id, v), nupkgs[id+"/"+v])
		}
		put(t, f.dir, "/"+rel, body)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := upstream.New(upstream.Config{Dir: f.dir, Log: f.log, Corrupt: corrupt})
	if err != nil {
		t.Fatal(err)
	}
	f.upstream = httptest.NewServer(h)
	t.Cleanup(f.upstream.Close)

	f.db = storetest.Open(t, 5*time.Second)
	if f.rec, err = audit.New(ctx, f.db, audit.Config{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.rec.Close)
	ids, err := identity.New(ctx, f.db, f.rec, identity.Config{Repos: []core.RepoID{nugetRepo}})
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"ci-a", "ci-b"} {
		if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, core.ConsumerID(account)); err != nil {
			t.Fatal(err)
		}
		_, secret, err := ids.CreateToken(ctx, admin, core.ConsumerID(account), []core.RepoID{nugetRepo})
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[account] = secret
	}
	f.pol, err = policy.New(ctx, f.db, f.rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{nugetRepo: core.NuGet},
		Findings: func(core.Ecosystem) findings.Source { return f.findings },
	})
	if err != nil {
		t.Fatal(err)
	}
	f.blobs = t.TempDir()
	blobs, err := blobfs.New(f.blobs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })
	up, _ := url.Parse(f.upstream.URL + "/")
	f.cache, err = cache.New(ctx, f.db, cache.Config{
		Repos: []cache.Repo{{ID: nugetRepo, Upstream: up}},
		Blobs: blobs,
		TTL:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewServer(gateway.New([]gateway.Repo{{ID: nugetRepo, Adapter: nuget.Adapter{}}}, ids, f.pol, f.cache, f.rec, nil, testPublicURL, nil))
	t.Cleanup(f.srv.Close)
	return &nugetFixture{f}
}

func (n *nugetFixture) nugetRule(action core.Action, scope core.Scope, name string, versions ...string) {
	n.t.Helper()
	_, err := n.pol.PutRule(context.Background(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.NuGet, Name: core.NameMatch{Kind: core.NameExact, Value: name},
			Versions: core.VersionSet{Exact: versions}},
		Scope:  scope,
		Action: action,
		Reason: "test",
	})
	if err != nil {
		n.t.Fatal(err)
	}
}

// dotnet sends a GET for path below nuget-public as dotnet does after a challenge: Basic
// credentials whose password is the account's token.
func (n *nugetFixture) dotnet(path, account string) response {
	n.t.Helper()
	req, err := http.NewRequest("GET", n.srv.URL+"/nuget-public/"+path, nil)
	if err != nil {
		n.t.Fatal(err)
	}
	if account != "" {
		req.SetBasicAuth(account, n.tokens[account])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		n.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		n.t.Fatal(err)
	}
	return response{resp.StatusCode, resp.Header, body}
}

// versions returns the version list that account is served for package id.
func (n *nugetFixture) versions(id, account string) []string {
	n.t.Helper()
	r := n.dotnet("v3-flatcontainer/"+id+"/index.json", account)
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(r.body, &doc); r.status != http.StatusOK || err != nil {
		n.t.Fatalf("version list of %s for %s: status %d, %v: %s", id, account, r.status, err, r.body)
	}
	return doc.Versions
}

// recorded returns the versions that upstream lists for package id.
func recorded(t testing.TB, id string) []string {
	t.Helper()
	body, err := os.ReadFile(nugetFixtures + "/v3-flatcontainer/" + id + "/index.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Versions
}

func (n *nugetFixture) countEvents() int {
	n.t.Helper()
	var c int
	err := n.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit_event`).Scan(&c)
	})
	if err != nil {
		n.t.Fatal(err)
	}
	return c
}

// withoutNupkg fails the test unless r is a short JSON error that quotes its request ID and
// holds no package bytes.
func withoutNupkg(t *testing.T, r response, status int) {
	t.Helper()
	id := r.header.Get(gateway.RequestIDHeader)
	if r.status != status || id == "" || !bytes.Contains(r.body, []byte(id)) {
		t.Errorf("status %d, body %s; want %d quoting request ID %q", r.status, r.body, status, id)
	}
	if len(r.body) >= 1024 || bytes.Contains(r.body, []byte("PK\x03\x04")) {
		t.Errorf("body of %d bytes holds package data: %q", len(r.body), r.body)
	}
}

func TestNuGetServiceIndexAndAPackageAfterABasicChallenge(t *testing.T) {
	n := newNuGetFixture(t)
	r := n.dotnet("v3/index.json", "")
	if r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") != `Basic realm="decant"` {
		t.Errorf("without credentials: status %d, WWW-Authenticate %q; want 401 and a Basic challenge", r.status, r.header.Get("WWW-Authenticate"))
	}
	events, before := n.countEvents(), counters(t)
	r = n.dotnet("v3/index.json", "ci-a")
	var doc struct {
		Resources []struct {
			ID   string `json:"@id"`
			Type string `json:"@type"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(r.body, &doc); r.status != http.StatusOK || err != nil {
		t.Fatalf("service index: status %d, %v: %s", r.status, err, r.body)
	}
	var got []string
	for _, res := range doc.Resources {
		got = append(got, res.Type+" "+res.ID)
	}
	root := n.srv.URL + "/nuget-public/"
	if want := []string{"PackageBaseAddress/3.0.0 " + root + "v3-flatcontainer/", "VulnerabilityInfo/6.7.0 " + root + "v3/vulnerabilities/index.json"}; !slices.Equal(got, want) {
		t.Errorf("resources %q, want %q", got, want)
	}
	if d := counters(t).decide - before.decide; d != 0 || n.countEvents() != events || n.fetches("") != 0 {
		t.Errorf("the service index made %d Decide calls, %d audit events and %d upstream requests, want none", d, n.countEvents()-events, n.fetches(""))
	}

	p := nupkgPath("newtonsoft.json", "13.0.3")
	before = counters(t)
	r = n.dotnet(p, "ci-a")
	if r.status != http.StatusOK || !bytes.Equal(r.body, nupkgs["newtonsoft.json/13.0.3"]) {
		t.Fatalf("package: status %d, %d bytes; want 200 and the upstream file", r.status, len(r.body))
	}
	if d := counters(t).decide - before.decide; d != 1 {
		t.Errorf("the package made %d Decide calls, want 1", d)
	}
	if ev := n.one(audit.ArtifactServed, r); ev.Package.Name != "newtonsoft.json" || ev.Version != "13.0.3" || ev.Consumer.ID != "ci-a" {
		t.Errorf("served event for %s %s by %s, want newtonsoft.json 13.0.3 by ci-a", ev.Package.Name, ev.Version, ev.Consumer.ID)
	}
	for _, doc := range []string{"/v3-flatcontainer/newtonsoft.json/index.json", "/newtonsoft.json/13.0.3.json", "/newtonsoft.json.13.0.3.json", "/" + p} {
		if c := n.fetches(doc); c != 1 {
			t.Errorf("upstream got %d requests for %s, want 1: the version list, the two leaves and the package", c, doc)
		}
	}
}

// Scenario A: a version that only the findings know is malware is refused before upstream sends
// a byte of it, and leaves the version list.
func TestNuGetNeverSeenVersionIsRefused(t *testing.T) {
	n := newNuGetFixture(t)
	n.findings.byPackage = map[string]map[string][]core.Finding{
		"polly": {"8.8.0": {{ID: "MAL-DECANT-TEST-0004", Class: core.Malware}}},
	}
	if vs := n.versions("polly", "ci-a"); slices.Contains(vs, "8.8.0") || !slices.Contains(vs, "8.9.1") {
		t.Errorf("version list %q, want 8.9.1 and not 8.8.0", vs)
	}
	r := n.dotnet(nupkgPath("polly", "8.8.0"), "ci-a")
	checkExplainLink(t, r)
	withoutNupkg(t, r, http.StatusForbidden)
	if !bytes.Contains(r.body, []byte("polly 8.8.0 (malware: MAL-DECANT-TEST-0004)")) {
		t.Errorf("body %s does not name the version, the reason and the finding", r.body)
	}
	if ev := n.one(audit.ArtifactRefused, r); ev.Version != "8.8.0" || ev.Decision.Reason != "malware" || !slices.Equal(ev.Decision.FindingIDs, []string{"MAL-DECANT-TEST-0004"}) {
		t.Errorf("refused event: version %q, reason %q, findings %v; want 8.8.0, malware, [MAL-DECANT-TEST-0004]", ev.Version, ev.Decision.Reason, ev.Decision.FindingIDs)
	}
	if c := n.fetches("/polly.8.8.0.nupkg"); c != 0 {
		t.Errorf("upstream got %d requests for the refused package, want 0", c)
	}
	if c := n.fetches("/polly/8.8.0.json") + n.fetches("/polly.8.8.0.json"); c != 2 {
		t.Errorf("upstream got %d requests for the two leaves, want 2: Index reads them before Decide", c)
	}
	if n.catalogRows() != 0 {
		t.Errorf("%d cache_artifact rows, want 0", n.catalogRows())
	}
}

// Scenario B.
func TestNuGetCorruptPackageIsNeverServed(t *testing.T) {
	n := newNuGetFixture(t, "newtonsoft.json.13.0.3.nupkg")
	before := counters(t)
	r := n.dotnet(nupkgPath("newtonsoft.json", "13.0.3"), "ci-a")
	withoutNupkg(t, r, http.StatusBadGateway)
	if n.catalogRows() != 0 {
		t.Errorf("%d cache_artifact rows, want 0", n.catalogRows())
	}
	if ev := n.one(audit.ArtifactRefused, r); ev.Version != "13.0.3" || ev.Decision.Reason != "integrity_mismatch" {
		t.Errorf("refused event: version %q, reason %q; want 13.0.3 and integrity_mismatch", ev.Version, ev.Decision.Reason)
	}
	if d := counters(t).mismatches - before.mismatches; d != 1 {
		t.Errorf("integrity_mismatches rose by %d, want 1", d)
	}
}

// Scenario C: a version list that withholds a version writes an event, so it waits for the audit
// log, as newtonsoft.json's does under its real advisories.
func TestNuGetAuditFailureWithholdsTheVersionList(t *testing.T) {
	n := newNuGetFixture(t)
	n.findings.byPackage = map[string]map[string][]core.Finding{
		"newtonsoft.json": {"12.0.3": {{ID: "GHSA-5crp-9r3c-p9vr", Class: core.Vulnerability, Severity: core.SeverityHigh}}},
	}
	exec := func(sql string) {
		if err := n.db.Write(context.Background(), func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	events := n.countEvents()
	r := n.dotnet("v3-flatcontainer/newtonsoft.json/index.json", "ci-a")
	withoutNupkg(t, r, http.StatusServiceUnavailable)
	if bytes.Contains(r.body, []byte("versions")) {
		t.Errorf("the 503 holds a version list: %s", r.body)
	}
	exec(`DROP TRIGGER audit_fail`)
	if c := n.countEvents() - events; c != 0 {
		t.Errorf("the 503 left %d audit events, want 0", c)
	}
	want := slices.DeleteFunc(recorded(t, "newtonsoft.json"), func(v string) bool { return v == "12.0.3" })
	if vs := n.versions("newtonsoft.json", "ci-a"); !slices.Equal(vs, want) {
		t.Errorf("after DROP TRIGGER: versions %q, want %q", vs, want)
	}
}

// Scenario D: one raw copy of the version list and of the package serves both consumers.
func TestNuGetTwoConsumersShareOneCopy(t *testing.T) {
	n := newNuGetFixture(t)
	n.nugetRule(core.Block, everyone, "newtonsoft.json", "13.0.3")
	n.nugetRule(core.Allow, core.Scope{Kind: core.ScopeConsumer, ID: "ci-b"}, "newtonsoft.json", "13.0.3")
	if vs := n.versions("newtonsoft.json", "ci-b"); !slices.Contains(vs, "13.0.3") {
		t.Errorf("ci-b's version list %q lacks 13.0.3", vs)
	}
	if vs := n.versions("newtonsoft.json", "ci-a"); slices.Contains(vs, "13.0.3") {
		t.Errorf("ci-a's version list %q lists 13.0.3", vs)
	}
	p := nupkgPath("newtonsoft.json", "13.0.3")
	b := n.dotnet(p, "ci-b")
	if b.status != http.StatusOK || !bytes.Equal(b.body, nupkgs["newtonsoft.json/13.0.3"]) {
		t.Fatalf("ci-b: status %d, %d bytes; want 200 and the package", b.status, len(b.body))
	}
	if ev := n.one(audit.ArtifactServed, b); ev.Consumer.ID != "ci-b" || ev.Decision.Reason != "rule_allow" {
		t.Errorf("ci-b's event: consumer %q, reason %q; want ci-b and rule_allow", ev.Consumer.ID, ev.Decision.Reason)
	}
	a := n.dotnet(p, "ci-a")
	withoutNupkg(t, a, http.StatusForbidden)
	if ev := n.one(audit.ArtifactRefused, a); ev.Consumer.ID != "ci-a" || ev.Decision.Reason != "rule_block" {
		t.Errorf("ci-a's event: consumer %q, reason %q; want ci-a and rule_block", ev.Consumer.ID, ev.Decision.Reason)
	}
	if c := n.fetches("/" + p); c != 1 || n.catalogRows() != 1 {
		t.Errorf("upstream sent the package %d times, %d cache_artifact rows; want 1 and 1", c, n.catalogRows())
	}
	if c := n.fetches("/v3-flatcontainer/newtonsoft.json/index.json"); c != 1 {
		t.Errorf("upstream sent the version list %d times, want 1", c)
	}
}

// nugetSeverity is NuGet's severity scale, which the feed writes.
var nugetSeverity = map[core.Severity]int{core.SeverityLow: 0, core.SeverityMedium: 1, core.SeverityHigh: 2, core.SeverityCritical: 3}

// warnedNuGet asks Decide directly, for account, about every version upstream lists of each
// package, and returns the versions it warns about as the feed writes them: "<id> [<version>]
// <severity> <osv.dev page of the most severe finding>".
func (n *nugetFixture) warnedNuGet(account string, ids []string) []string {
	n.t.Helper()
	var out []string
	for _, id := range ids {
		var versions []core.VersionRef
		for _, v := range recorded(n.t, id) {
			versions = append(versions, core.VersionRef{Version: v})
		}
		pd, err := n.pol.Decide(context.Background(), policy.Query{
			Consumer: core.Consumer{ID: core.ConsumerID(account), Kind: core.ConsumerService},
			Repo:     nugetRepo, Package: core.PackageRef{Ecosystem: core.NuGet, Name: id}, Versions: versions,
		})
		if err != nil {
			n.t.Fatal(err)
		}
		for _, d := range pd.Decisions {
			if d.Effect != core.EffectWarn {
				continue
			}
			top := d.Findings[0]
			for _, x := range d.Findings[1:] {
				if x.Severity > top.Severity {
					top = x
				}
			}
			out = append(out, fmt.Sprintf("%s [%s] %d https://osv.dev/vulnerability/%s", id, d.Version.Version, nugetSeverity[top.Severity], top.ID))
		}
	}
	slices.Sort(out)
	return out
}

// Scenario E: the feed lists exactly the versions Decide warns each consumer about, across every
// stored version list, and each feed request writes one event.
func TestNuGetFeedListsExactlyWhatDecideWarns(t *testing.T) {
	n := newNuGetFixture(t)
	medium := func(id string) []core.Finding {
		return []core.Finding{{ID: id, Class: core.Vulnerability, Severity: core.SeverityMedium}}
	}
	n.findings.byPackage = map[string]map[string][]core.Finding{
		"newtonsoft.json": {
			"13.0.1": medium("GHSA-0001"),
			"12.0.3": {{ID: "GHSA-0002", Class: core.Vulnerability, Severity: core.SeverityHigh}},
			"3.5.8":  append(medium("GHSA-0003"), core.Finding{ID: "GHSA-0004", Class: core.Vulnerability, Severity: core.SeverityLow}),
		},
		"polly":       {"7.2.4": medium("GHSA-0005"), "1.0.0": {{ID: "GHSA-0006", Class: core.Vulnerability, Severity: core.SeverityLow}}},
		"awssdk.core": {"3.3.0": medium("GHSA-0007")},
	}
	n.nugetRule(core.Allow, core.Scope{Kind: core.ScopeConsumer, ID: "ci-b"}, "newtonsoft.json", "13.0.1")
	ids := []string{"newtonsoft.json", "polly", "awssdk.core"}
	for _, id := range ids {
		n.versions(id, "ci-a")
	}
	// A package stores its registration and catalog leaves too, which the feed leaves out.
	if r := n.dotnet(nupkgPath("polly", "8.9.1"), "ci-a"); r.status != http.StatusOK {
		t.Fatalf("polly 8.9.1: status %d: %s", r.status, r.body)
	}

	for _, account := range []string{"ci-a", "ci-b"} {
		idx := n.dotnet("v3/vulnerabilities/index.json", account)
		var pages []struct {
			Name string `json:"@name"`
			ID   string `json:"@id"`
		}
		if err := json.Unmarshal(idx.body, &pages); idx.status != http.StatusOK || err != nil || len(pages) != 1 ||
			pages[0].ID != n.srv.URL+"/nuget-public/v3/vulnerabilities/decant.json" {
			t.Fatalf("%s: feed index: status %d, %v: %s", account, idx.status, err, idx.body)
		}
		page := n.dotnet(strings.TrimPrefix(pages[0].ID, n.srv.URL+"/nuget-public/"), account)
		var doc map[string][]struct {
			URL      string `json:"url"`
			Severity int    `json:"severity"`
			Versions string `json:"versions"`
		}
		if err := json.Unmarshal(page.body, &doc); page.status != http.StatusOK || err != nil {
			t.Fatalf("%s: feed page: status %d, %v: %s", account, page.status, err, page.body)
		}
		var got []string
		for id, entries := range doc {
			for _, e := range entries {
				got = append(got, fmt.Sprintf("%s %s %d %s", id, e.Versions, e.Severity, e.URL))
			}
		}
		slices.Sort(got)
		want := n.warnedNuGet(account, ids)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: feed lists %q, Decide warns %q", account, got, want)
		}
		hasAllowed := slices.Contains(got, "newtonsoft.json [13.0.1] 1 https://osv.dev/vulnerability/GHSA-0001")
		if hasAllowed != (account == "ci-a") {
			t.Errorf("%s: feed %q; only ci-b's allow rule drops newtonsoft.json 13.0.1", account, got)
		}
		for _, r := range []response{idx, page} {
			if ev := n.one(audit.AdvisoryFeedServed, r); ev.Consumer.ID != core.ConsumerID(account) {
				t.Errorf("%s: feed event names %q", account, ev.Consumer.ID)
			}
		}
	}
	if c := n.fetches("/vulnerabilities/index.json") + n.fetches("/decant.json"); c != 0 {
		t.Errorf("the feed made %d upstream requests, want 0", c)
	}
}

// Scenario F: a withheld version leaves the version list, which keeps upstream's order and
// NuGet's normalized form, so a floating version or range resolves to another version.
func TestNuGetWithheldVersionLeavesTheVersionList(t *testing.T) {
	n := newNuGetFixture(t)
	n.nugetRule(core.Block, everyone, "newtonsoft.json", "13.0.3")
	want := slices.DeleteFunc(recorded(t, "newtonsoft.json"), func(v string) bool { return v == "13.0.3" })
	r := n.dotnet("v3-flatcontainer/newtonsoft.json/index.json", "ci-a")
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(r.body, &doc); r.status != http.StatusOK || err != nil || !slices.Equal(doc.Versions, want) {
		t.Errorf("status %d, versions %q; want %q", r.status, doc.Versions, want)
	}
	if d := detail(t, n.one(audit.MetadataFiltered, r)); d.Withheld != 1 || len(d.Groups) != 1 || !slices.Equal(d.Groups[0].Versions, []string{"13.0.3"}) {
		t.Errorf("detail = %+v, want 13.0.3 withheld", d)
	}
}

// Scenario G: a package whose findings are stale follows NuGet's own failure mode. Whether data
// is stale, by NuGet's own age limit, is the findings source's answer, which this fixture fakes.
func TestNuGetStaleDataFollowsNuGetsFailureMode(t *testing.T) {
	n := newNuGetFixture(t)
	n.findings.state = core.Stale
	p := nupkgPath("newtonsoft.json", "13.0.3")
	if r := n.dotnet(p, "ci-a"); r.status != http.StatusOK {
		t.Fatalf("fail-open: status %d, want 200", r.status)
	} else if ev := n.one(audit.ArtifactServed, r); ev.Decision.Reason != "pass_through_stale" {
		t.Errorf("fail-open: reason %q, want pass_through_stale", ev.Decision.Reason)
	}
	s := policy.Defaults()
	s.FailureMode[core.NuGet] = core.FailClosed
	if err := n.pol.PutSettings(context.Background(), admin, n.pol.Current().Gen(), s); err != nil {
		t.Fatal(err)
	}
	r := n.dotnet(p, "ci-a")
	withoutNupkg(t, r, http.StatusForbidden)
	if ev := n.one(audit.ArtifactRefused, r); ev.Decision.Reason == "pass_through_stale" || ev.Version != "13.0.3" {
		t.Errorf("fail-closed: refused %s for %q, want a refusal that is not pass_through_stale", ev.Version, ev.Decision.Reason)
	}
}
