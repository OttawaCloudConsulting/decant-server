// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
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

const mavenRepo core.RepoID = "maven-central"

const gson = "com.google.code.gson:gson"

// mvnFiles are the files the Maven fixture's upstream serves, by path below the repository root.
// Each is synthetic, with a .sha1 sidecar of its own bytes. Their metadata documents are the ones
// recorded from Maven Central: gson's lists 2.10.1 to 2.15.0, and asm:asm's leaves out 2.2.3.
var mvnFiles = map[string][]byte{}

func init() {
	for _, p := range []string{
		"com/google/code/gson/gson/2.10.1/gson-2.10.1",
		"com/google/code/gson/gson/2.11.0/gson-2.11.0",
		"com/google/code/gson/gson/2.14.0/gson-2.14.0",
		"com/google/code/gson/gson/2.15.0/gson-2.15.0",
		"asm/asm/2.2.3/asm-2.2.3",
		"com/github/lalyos/jfiglet/0.0.9/jfiglet-0.0.9",
	} {
		mvnFiles[p+".pom"] = []byte("<project>" + rand.Text() + "</project>\n")
		mvnFiles[p+".jar"] = []byte("PK\x03\x04" + strings.Repeat(rand.Text(), 64))
	}
}

func sha1Hex(b []byte) string {
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

type mvnFixture struct {
	*fixture
	// fail maps an upstream path to the status upstream answers it with instead of the file.
	mu   sync.Mutex
	fail map[string]int
}

func newMavenFixture(t *testing.T, corrupt ...string) *mvnFixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, log: &syncBuffer{}, tokens: map[string]string{}, findings: fakeFindings{state: core.Complete}}
	m := &mvnFixture{fixture: f, fail: map[string]int{}}
	f.dir = t.TempDir()
	for _, meta := range []string{"com/google/code/gson/gson/maven-metadata.xml", "asm/asm/maven-metadata.xml"} {
		body, err := os.ReadFile("../adapter/maven/testdata/central/" + meta)
		if err != nil {
			t.Fatal(err)
		}
		put(t, f.dir, "/"+meta, body)
	}
	for p, body := range mvnFiles {
		put(t, f.dir, "/"+p, body)
		put(t, f.dir, "/"+p+".sha1", []byte(sha1Hex(body)+"\n"))
	}
	h, err := upstream.New(upstream.Config{Dir: f.dir, Log: f.log, Corrupt: corrupt})
	if err != nil {
		t.Fatal(err)
	}
	f.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		status, ok := m.fail[strings.TrimPrefix(r.URL.Path, "/")]
		m.mu.Unlock()
		if ok {
			http.Error(w, "injected", status)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(f.upstream.Close)

	f.db = storetest.Open(t, 5*time.Second)
	if f.rec, err = audit.New(ctx, f.db, audit.Config{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.rec.Close)
	ids, err := identity.New(ctx, f.db, f.rec, identity.Config{Repos: []core.RepoID{mavenRepo}})
	if err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"ci-a", "ci-b"} {
		if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, core.ConsumerID(account)); err != nil {
			t.Fatal(err)
		}
		_, secret, err := ids.CreateToken(ctx, admin, core.ConsumerID(account), []core.RepoID{mavenRepo})
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[account] = secret
	}
	f.pol, err = policy.New(ctx, f.db, f.rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{mavenRepo: core.Maven},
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
		Repos: []cache.Repo{{ID: mavenRepo, Upstream: up}},
		Blobs: blobs,
		TTL:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewServer(gateway.New([]gateway.Repo{{ID: mavenRepo, Adapter: maven.Adapter{}}}, ids, f.pol, f.cache, f.rec, nil, testPublicURL, nil))
	t.Cleanup(f.srv.Close)
	return m
}

func (m *mvnFixture) failUpstream(path string, status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if status == 0 {
		delete(m.fail, path)
	} else {
		m.fail[path] = status
	}
}

func (m *mvnFixture) mvnRule(action core.Action, scope core.Scope, name string, versions ...string) {
	m.t.Helper()
	_, err := m.pol.PutRule(context.Background(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.Maven, Name: core.NameMatch{Kind: core.NameExact, Value: name},
			Versions: core.VersionSet{Exact: versions}},
		Scope:  scope,
		Action: action,
		Reason: "test",
	})
	if err != nil {
		m.t.Fatal(err)
	}
}

// mvn sends a GET for path below maven-central as mvn does after a challenge: Basic credentials
// whose password is the account's token. It follows no redirect.
func (m *mvnFixture) mvn(path, account string) response {
	m.t.Helper()
	req, err := http.NewRequest("GET", m.srv.URL+"/maven-central/"+path, nil)
	if err != nil {
		m.t.Fatal(err)
	}
	if account != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(account+":"+m.tokens[account])))
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		m.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		m.t.Fatal(err)
	}
	return response{resp.StatusCode, resp.Header, body}
}

func (m *mvnFixture) allEvents() int {
	m.t.Helper()
	var n int
	err := m.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit_event`).Scan(&n)
	})
	if err != nil {
		m.t.Fatal(err)
	}
	return n
}

func withoutJar(t *testing.T, r response) {
	t.Helper()
	if len(r.body) >= 1024 || bytes.Contains(r.body, []byte("PK\x03\x04")) {
		t.Errorf("body of %d bytes holds file data: %q", len(r.body), r.body)
	}
}

func TestMavenServesAFileAfterABasicChallenge(t *testing.T) {
	m := newMavenFixture(t)
	p := "com/google/code/gson/gson/2.10.1/gson-2.10.1.jar"
	events := m.allEvents()
	r := m.mvn(p, "")
	if r.status != http.StatusUnauthorized || r.header.Get("WWW-Authenticate") != `Basic realm="decant"` {
		t.Errorf("without credentials: status %d, WWW-Authenticate %q; want 401 and a Basic challenge", r.status, r.header.Get("WWW-Authenticate"))
	}
	if n := m.allEvents() - events; n != 0 {
		t.Errorf("the challenge wrote %d audit events, want 0", n)
	}
	before := counters(t)
	r = m.mvn(p, "ci-a")
	if r.status != http.StatusOK || !bytes.Equal(r.body, mvnFiles[p]) {
		t.Fatalf("with Basic credentials: status %d, %d bytes; want 200 and the upstream file", r.status, len(r.body))
	}
	if d := counters(t).decide - before.decide; d != 1 {
		t.Errorf("the file made %d Decide calls, want 1", d)
	}
	if ev := m.one(audit.ArtifactServed, r); ev.Package.Name != gson || ev.Version != "2.10.1" || ev.Consumer.ID != "ci-a" {
		t.Errorf("served event for %s %s by %s, want %s 2.10.1 by ci-a", ev.Package.Name, ev.Version, ev.Consumer.ID, gson)
	}
	if n := m.fetches("/maven-metadata.xml"); n != 0 {
		t.Errorf("a pinned file read maven-metadata.xml %d times, want 0", n)
	}
	r = m.mvn(p+".sha1", "ci-a")
	if r.status != http.StatusOK || string(r.body) != sha1Hex(mvnFiles[p]) {
		t.Errorf("the file's .sha1: status %d, body %q; want 200 and its SHA-1", r.status, r.body)
	}
}

// Scenario A: a version that only the findings know is malware is refused before upstream sends
// a byte of it.
func TestMavenNeverSeenVersionIsRefused(t *testing.T) {
	m := newMavenFixture(t)
	m.findings.byPackage = map[string]map[string][]core.Finding{
		"com.github.lalyos:jfiglet": {"0.0.9": {{ID: "MAL-DECANT-TEST-0003", Class: core.Malware, Severity: core.SeverityCritical}}},
	}
	r := m.mvn("com/github/lalyos/jfiglet/0.0.9/jfiglet-0.0.9.pom", "ci-a")
	id := r.header.Get(gateway.RequestIDHeader)
	checkExplainLink(t, r)
	if want := "com.github.lalyos:jfiglet 0.0.9 (malware), request ID " + id; r.status != http.StatusForbidden || !bytes.Contains(r.body, []byte(want)) {
		t.Errorf("status %d, body %s; want 403 naming %q", r.status, r.body, want)
	}
	withoutJar(t, r)
	if ev := m.one(audit.ArtifactRefused, r); ev.Version != "0.0.9" || ev.Decision.Reason != "malware" || !slices.Equal(ev.Decision.FindingIDs, []string{"MAL-DECANT-TEST-0003"}) {
		t.Errorf("refused event: version %q, reason %q, findings %v; want 0.0.9, malware, [MAL-DECANT-TEST-0003]", ev.Version, ev.Decision.Reason, ev.Decision.FindingIDs)
	}
	if n := m.fetches("/jfiglet-0.0.9.pom") + m.fetches("/jfiglet-0.0.9.jar"); n != 0 {
		t.Errorf("upstream got %d requests for the refused files, want 0", n)
	}
	if n := m.fetches("/jfiglet-0.0.9.pom.sha1"); n != 1 {
		t.Errorf("upstream got %d requests for the .pom's sidecar, want 1: Index reads it before Decide", n)
	}
	if m.catalogRows() != 0 {
		t.Errorf("%d cache_artifact rows, want 0", m.catalogRows())
	}
}

// Scenario B.
func TestMavenCorruptFileIsNeverServed(t *testing.T) {
	m := newMavenFixture(t, "gson-2.10.1.jar")
	blobs := m.blobFiles()
	before := counters(t)
	r := m.mvn("com/google/code/gson/gson/2.10.1/gson-2.10.1.jar", "ci-a")
	withoutJar(t, r)
	if id := r.header.Get(gateway.RequestIDHeader); r.status != http.StatusBadGateway || !bytes.Contains(r.body, []byte(id)) {
		t.Errorf("status %d, body %s; want 502 quoting request ID %s", r.status, r.body, id)
	}
	if got := m.blobFiles(); len(got) != len(blobs)+1 || m.catalogRows() != 0 {
		t.Errorf("blob files %v became %v, %d cache_artifact rows; want only the sidecar's blob and no row", blobs, got, m.catalogRows())
	}
	if ev := m.one(audit.ArtifactRefused, r); ev.Version != "2.10.1" || ev.Decision.Reason != "integrity_mismatch" {
		t.Errorf("refused event: version %q, reason %q; want 2.10.1 and integrity_mismatch", ev.Version, ev.Decision.Reason)
	}
	if d := counters(t).mismatches - before.mismatches; d != 1 {
		t.Errorf("integrity_mismatches rose by %d, want 1", d)
	}
}

// Scenario C.
func TestMavenAuditFailureWithholdsTheFile(t *testing.T) {
	m := newMavenFixture(t)
	m.findings.state = core.Stale
	exec := func(sql string) {
		if err := m.db.Write(context.Background(), func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	p := "com/google/code/gson/gson/2.10.1/gson-2.10.1.jar"
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	events := m.allEvents()
	r := m.mvn(p, "ci-a")
	if r.status != http.StatusServiceUnavailable {
		t.Errorf("status %d, want 503", r.status)
	}
	withoutJar(t, r)
	exec(`DROP TRIGGER audit_fail`)
	if n := m.allEvents() - events; n != 0 {
		t.Errorf("the 503 left %d audit events, want 0", n)
	}
	r = m.mvn(p, "ci-a")
	if r.status != http.StatusOK || !bytes.Equal(r.body, mvnFiles[p]) {
		t.Fatalf("after DROP TRIGGER: status %d, %d bytes; want 200 and the jar", r.status, len(r.body))
	}
	if ev := m.one(audit.ArtifactServed, r); ev.Decision.Reason != "pass_through_stale" {
		t.Errorf("served under reason %q, want pass_through_stale", ev.Decision.Reason)
	}
}

// Scenario D.
func TestMavenTwoConsumersShareOneCopy(t *testing.T) {
	m := newMavenFixture(t)
	m.mvnRule(core.Block, everyone, gson, "2.11.0")
	m.mvnRule(core.Allow, core.Scope{Kind: core.ScopeConsumer, ID: "ci-b"}, gson, "2.11.0")
	p := "com/google/code/gson/gson/2.11.0/gson-2.11.0.jar"
	b := m.mvn(p, "ci-b")
	if b.status != http.StatusOK || !bytes.Equal(b.body, mvnFiles[p]) {
		t.Fatalf("ci-b: status %d, %d bytes; want 200 and the jar", b.status, len(b.body))
	}
	if ev := m.one(audit.ArtifactServed, b); ev.Consumer.ID != "ci-b" || ev.Decision.Effect != core.EffectAllow {
		t.Errorf("ci-b's event: consumer %q, effect %d; want ci-b and allow", ev.Consumer.ID, ev.Decision.Effect)
	}
	a := m.mvn(p, "ci-a")
	if a.status != http.StatusForbidden {
		t.Errorf("ci-a: status %d, want 403", a.status)
	}
	withoutJar(t, a)
	if ev := m.one(audit.ArtifactRefused, a); ev.Consumer.ID != "ci-a" || ev.Decision.Reason != "rule_block" {
		t.Errorf("ci-a's event: consumer %q, reason %q; want ci-a and rule_block", ev.Consumer.ID, ev.Decision.Reason)
	}
	if n := m.fetches("/gson-2.11.0.jar"); n != 1 || m.catalogRows() != 1 {
		t.Errorf("upstream sent the jar %d times, %d cache_artifact rows; want 1 and 1", n, m.catalogRows())
	}
}

type mavenMetadata struct {
	Versioning struct {
		Latest   string   `xml:"latest"`
		Release  string   `xml:"release"`
		Versions []string `xml:"versions>version"`
	} `xml:"versioning"`
}

// Scenario E: withheld versions leave maven-metadata.xml, its tags move to the newest visible
// version, and its .sha1 matches the document served. Each request writes one event.
func TestMavenMetadataHidesWithheldVersions(t *testing.T) {
	m := newMavenFixture(t)
	m.mvnRule(core.Block, everyone, gson, "2.11.0", "2.15.0")
	r := m.mvn("com/google/code/gson/gson/maven-metadata.xml", "ci-a")
	var doc mavenMetadata
	if err := xml.Unmarshal(r.body, &doc); r.status != http.StatusOK || err != nil {
		t.Fatalf("status %d, %v: %s", r.status, err, r.body)
	}
	v := doc.Versioning
	if slices.Contains(v.Versions, "2.11.0") || slices.Contains(v.Versions, "2.15.0") || !slices.Contains(v.Versions, "2.14.0") {
		t.Errorf("versions = %v, want 2.14.0 and neither 2.11.0 nor 2.15.0", v.Versions)
	}
	if v.Latest != "2.14.0" || v.Release != "2.14.0" {
		t.Errorf("latest %q, release %q; want 2.14.0", v.Latest, v.Release)
	}
	sum := m.mvn("com/google/code/gson/gson/maven-metadata.xml.sha1", "ci-a")
	if sum.status != http.StatusOK || string(sum.body) != sha1Hex(r.body) {
		t.Errorf(".sha1: status %d, %q; want the SHA-1 of the served document, %s", sum.status, sum.body, sha1Hex(r.body))
	}
	for _, x := range []response{r, sum} {
		d := detail(t, m.one(audit.MetadataFiltered, x))
		if d.Withheld != 2 || len(d.Groups) != 1 || !slices.Equal(d.Groups[0].Versions, []string{"2.11.0", "2.15.0"}) {
			t.Errorf("detail = %+v, want 2.11.0 and 2.15.0 withheld in one group", d)
		}
	}
	hidden := m.mvn("com/google/code/gson/gson/2.15.0/gson-2.15.0.jar.sha1", "ci-a")
	if hidden.status != http.StatusForbidden {
		t.Errorf("a withheld version's .sha1: status %d, want 403", hidden.status)
	}
	if d := detail(t, m.one(audit.MetadataFiltered, hidden)); d.Withheld != 1 {
		t.Errorf("detail = %+v, want 1 withheld", d)
	}
	if n := m.fetches("/gson-2.15.0.jar") + m.fetches("/gson-2.11.0.jar"); n != 0 {
		t.Errorf("upstream sent %d withheld files, want 0", n)
	}
}

// Scenario F: a file under a version directory that maven-metadata.xml does not list.
func TestMavenUnlistedVersionIsServed(t *testing.T) {
	m := newMavenFixture(t)
	p := "asm/asm/2.2.3/asm-2.2.3.jar"
	r := m.mvn(p, "ci-a")
	if r.status != http.StatusOK || !bytes.Equal(r.body, mvnFiles[p]) {
		t.Fatalf("status %d, %d bytes; want 200 and the jar", r.status, len(r.body))
	}
	if ev := m.one(audit.ArtifactServed, r); ev.Package.Name != "asm:asm" || ev.Version != "2.2.3" {
		t.Errorf("served event for %s %s, want asm:asm 2.2.3", ev.Package.Name, ev.Version)
	}
	if n := m.fetches("/maven-metadata.xml"); n != 0 {
		t.Errorf("upstream got %d maven-metadata.xml requests, want 0", n)
	}
}

// Scenario G: a sidecar that upstream fails to send is a 502 with no event, and the next request
// reads it again. A sidecar upstream does not have is a 404 with no event.
func TestMavenUpstreamFaults(t *testing.T) {
	m := newMavenFixture(t)
	p := "com/google/code/gson/gson/2.14.0/gson-2.14.0.pom"
	m.failUpstream(p+".sha1", http.StatusServiceUnavailable)
	events := m.allEvents()
	r := m.mvn(p, "ci-a")
	if r.status != http.StatusBadGateway {
		t.Errorf("sidecar 503: status %d, want 502", r.status)
	}
	if n := m.allEvents() - events; n != 0 {
		t.Errorf("a failed Index wrote %d audit events, want 0", n)
	}
	m.failUpstream(p+".sha1", 0)
	if r := m.mvn(p, "ci-a"); r.status != http.StatusOK || !bytes.Equal(r.body, mvnFiles[p]) {
		t.Errorf("after upstream recovered: status %d, want 200 and the POM", r.status)
	}
	before := m.allEvents()
	if r := m.mvn("com/google/code/gson/gson/9.9.9/gson-9.9.9.pom", "ci-a"); r.status != http.StatusNotFound {
		t.Errorf("a version upstream does not have: status %d, want 404", r.status)
	}
	if n := m.allEvents() - before; n != 0 {
		t.Errorf("the 404 wrote %d audit events, want 0", n)
	}
}

// browserSafe fails the test unless r carries the headers that stop a browser from sniffing a
// type or running a script in what decant served.
func browserSafe(t *testing.T, what string, r response) {
	t.Helper()
	if got := r.header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s (status %d): X-Content-Type-Options %q, want nosniff", what, r.status, got)
	}
	if got := r.header.Get("Content-Security-Policy"); got != "default-src 'none'; sandbox" {
		t.Errorf("%s (status %d): Content-Security-Policy %q, want default-src 'none'; sandbox", what, r.status, got)
	}
}

// TestResponsesCannotRunInABrowser checks that every kind of answer the gateway gives tells a
// browser not to sniff it and not to run anything in it. Upstream maven-metadata.xml is served as
// it came, as text/xml, and an XHTML script element in it would otherwise run on decant's origin.
func TestResponsesCannotRunInABrowser(t *testing.T) {
	m := newMavenFixture(t)
	m.mvnRule(core.Block, everyone, gson, "2.11.0")
	for _, c := range []struct {
		what, path, account string
		status              int
	}{
		{"metadata", "com/google/code/gson/gson/maven-metadata.xml", "ci-a", http.StatusOK},
		{"artifact", "com/google/code/gson/gson/2.10.1/gson-2.10.1.jar", "ci-a", http.StatusOK},
		{"refusal", "com/google/code/gson/gson/2.11.0/gson-2.11.0.jar", "ci-a", http.StatusForbidden},
		{"challenge", "com/google/code/gson/gson/maven-metadata.xml", "", http.StatusUnauthorized},
		{"unparsed path", "not-a-maven-path", "ci-a", http.StatusNotFound},
	} {
		r := m.mvn(c.path, c.account)
		if r.status != c.status {
			t.Errorf("%s: status %d, want %d", c.what, r.status, c.status)
		}
		browserSafe(t, c.what, r)
	}
	browserSafe(t, "unknown repository", m.get("/nowhere/x", ""))

	f := newImageFixture(t)
	browserSafe(t, "registry base", f.get("/v2/", ""))
	browserSafe(t, "registry manifest", f.get(imagePath+"manifests/"+f.child, f.token))
	browserSafe(t, "registry blob", f.get(imagePath+"blobs/"+f.layer, f.token))
	browserSafe(t, "registry unknown name", f.get("/v2/nowhere/x/manifests/latest", f.token))
}
