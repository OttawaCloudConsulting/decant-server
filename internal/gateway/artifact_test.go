// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// pad is a package that exists only in the fixture's upstream directory: a packument that lists
// two versions, and a gzipped tarball for each whose sha512 the packument publishes.
var padVersions = []string{"1.0.0", "1.1.0"}

var padTarballs = map[string][]byte{}

func init() {
	for _, v := range padVersions {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write([]byte("package/package.json " + v + " " + strings.Repeat(rand.Text(), 64)))
		zw.Close()
		padTarballs[v] = b.Bytes()
	}
}

func put(t testing.TB, dir, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(upstream.File(dir, httptest.NewRequest("GET", path, nil)), body, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writePad(t testing.TB, dir string) {
	t.Helper()
	versions := map[string]any{}
	times := map[string]string{}
	for i, v := range padVersions {
		sum := sha512.Sum512(padTarballs[v])
		versions[v] = map[string]any{"name": "pad", "version": v, "dist": map[string]string{
			"tarball":   "https://registry.npmjs.org/pad/-/pad-" + v + ".tgz",
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}}
		times[v] = time.Date(2024, 1, i+1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
		put(t, dir, "/pad/-/pad-"+v+".tgz", padTarballs[v])
	}
	doc, err := json.Marshal(map[string]any{
		"name": "pad", "dist-tags": map[string]string{"latest": "1.1.0"}, "versions": versions, "time": times,
	})
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, "/pad", doc)
}

func padPath(v string) string { return "/npm-public/pad/-/pad-" + v + ".tgz" }

func (f *fixture) checkTraffic(hits, misses int64) {
	f.t.Helper()
	w := httptest.NewRecorder()
	gateway.CacheMetrics(f.cache).ServeHTTP(w, httptest.NewRequest("GET", "/debug/cache", nil))
	var got cache.Stats
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		f.t.Fatal(err)
	}
	if got.Hits != hits || got.Misses != misses {
		f.t.Errorf("stats = %+v, want %d hits and %d misses", got, hits, misses)
	}
}

// fetches counts the requests fakeupstream logged whose path ends with suffix.
func (f *fixture) fetches(suffix string) int {
	n := 0
	for line := range strings.SplitSeq(strings.TrimSpace(f.log.String()), "\n") {
		var e upstream.LogEntry
		if line != "" && json.Unmarshal([]byte(line), &e) == nil && strings.HasSuffix(e.Path, suffix) {
			n++
		}
	}
	return n
}

func (f *fixture) blobFiles() []string {
	f.t.Helper()
	var files []string
	err := filepath.WalkDir(f.blobs, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return files
}

func (f *fixture) catalogRows() int {
	f.t.Helper()
	var n int
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM cache_artifact`).Scan(&n)
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

// one returns the single event of kind recorded for r, and fails the test if there is not one.
func (f *fixture) one(kind audit.Kind, r response) audit.Event {
	f.t.Helper()
	id := r.header.Get(gateway.RequestIDHeader)
	evs := f.eventsOf(kind, id)
	if id == "" || len(evs) != 1 {
		f.t.Fatalf("request %q recorded %d %s events, want 1", id, len(evs), kind)
	}
	return evs[0]
}

// withoutPackageBytes fails the test unless r is a short JSON error that quotes its request ID
// and holds no gzip data.
func withoutPackageBytes(t *testing.T, r response, status int) {
	t.Helper()
	id := r.header.Get(gateway.RequestIDHeader)
	if r.status != status || id == "" || !bytes.Contains(r.body, []byte(id)) {
		t.Errorf("status %d, body %s; want %d quoting request ID %q", r.status, r.body, status, id)
	}
	if len(r.body) >= 1024 || bytes.Contains(r.body, []byte{0x1f, 0x8b}) {
		t.Errorf("body of %d bytes holds package data: %q", len(r.body), r.body)
	}
}

func TestServedArtifactIsVerifiedAndAudited(t *testing.T) {
	f := newFixture(t)
	r := f.get(padPath("1.1.0"), f.tokens["ci-a"])
	if r.status != http.StatusOK || !bytes.Equal(r.body, padTarballs["1.1.0"]) {
		t.Fatalf("status %d, %d bytes; want 200 and the %d upstream bytes", r.status, len(r.body), len(padTarballs["1.1.0"]))
	}
	for k, want := range map[string]string{"Content-Type": "application/octet-stream", "Cache-Control": "private, no-cache", "Vary": "Authorization"} {
		if got := r.header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	ev := f.one(audit.ArtifactServed, r)
	if ev.Consumer.ID != "ci-a" || ev.Package.Name != "pad" || ev.Version != "1.1.0" || ev.Decision.Effect != core.EffectAllow || ev.Decision.FindingsGen != 7 {
		t.Errorf("event = consumer %q, package %q, version %q, effect %d, findings gen %d", ev.Consumer.ID, ev.Package.Name, ev.Version, ev.Decision.Effect, ev.Decision.FindingsGen)
	}
	if n := f.fetches("/pad-1.1.0.tgz"); n != 1 || f.catalogRows() != 1 {
		t.Errorf("%d upstream fetches of the tarball and %d catalog rows, want 1 and 1", n, f.catalogRows())
	}
}

func TestRefusedArtifactNeverReachesUpstream(t *testing.T) {
	f := newFixture(t)
	rule := f.block(everyone, "pad", "1.0.0")
	r := f.get(padPath("1.0.0"), f.tokens["ci-a"])
	id := r.header.Get(gateway.RequestIDHeader)
	var body struct{ Error string }
	if err := json.Unmarshal(r.body, &body); err != nil || r.status != http.StatusForbidden ||
		body.Error != "decant refused pad@1.0.0 (rule_block), request ID "+id {
		t.Errorf("status %d, body %s; want 403 naming the reason and request ID", r.status, r.body)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(id) {
		t.Errorf("request ID %q is not 32 hex digits; npm prints a hyphenated UUID as ***", id)
	}
	ev := f.one(audit.ArtifactRefused, r)
	if ev.Version != "1.0.0" || ev.Decision.Effect != core.EffectBlock || ev.Decision.Rule != rule || ev.Decision.Reason != "rule_block" {
		t.Errorf("event = version %q, facts %+v", ev.Version, ev.Decision)
	}
	f.upstream.Close()
	if n := f.fetches("/pad-1.0.0.tgz"); n != 0 || f.catalogRows() != 0 {
		t.Errorf("refused tarball: %d upstream fetches, %d catalog rows; want none\n%s", n, f.catalogRows(), f.log.String())
	}
}

func TestAuditFailureWithholdsTheArtifact(t *testing.T) {
	f := newFixture(t)
	// Stale data under the default fail-open mode: the decision passes the version through.
	f.findings.state = core.Stale
	exec := func(sql string) {
		if err := f.db.Write(context.Background(), func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	stale := func() int64 { return counters(t).decisions["enforced"]["allow.pass_through_stale"] }
	before := stale()
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	withoutPackageBytes(t, f.get(padPath("1.1.0"), f.tokens["ci-a"]), http.StatusServiceUnavailable)
	f.checkTraffic(0, 0)
	if stale() != before {
		t.Fatal("failed audit counted as fail-open traffic")
	}
	exec(`DROP TRIGGER audit_fail`)
	r := f.get(padPath("1.1.0"), f.tokens["ci-a"])
	if r.status != http.StatusOK || !bytes.Equal(r.body, padTarballs["1.1.0"]) {
		t.Errorf("after DROP TRIGGER: status %d, %d bytes; want 200 and the tarball", r.status, len(r.body))
	}
	if stale() != before+1 {
		t.Fatal("missing audited fail-open decision")
	}
	if ev := f.one(audit.ArtifactServed, r); ev.Decision.Reason != "pass_through_stale" {
		t.Errorf("served under reason %q, want pass_through_stale", ev.Decision.Reason)
	}
}

func TestFailedFillLeavesCachedReadsIntact(t *testing.T) {
	var interrupted atomic.Bool
	f := newFixtureWith(t, setup{ttl: time.Minute, tarball: func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "1.0.0.tgz") {
			w.Write(padTarballs["1.0.0"])
			return
		}
		if interrupted.Load() {
			w.Header().Set("Content-Length", "4294967296")
		} else {
			w.Header().Set("Content-Length", "4294967297")
		}
		w.Write([]byte("partial"))
	}})
	token := f.tokens["ci-a"]
	readCached := func() {
		t.Helper()
		if r := f.get(padPath("1.0.0"), token); r.status != 200 || !bytes.Equal(r.body, padTarballs["1.0.0"]) {
			t.Fatalf("normal download: status %d, %d bytes", r.status, len(r.body))
		}
	}
	readCached()
	before := f.blobFiles()
	r := f.get(padPath("1.1.0"), token)
	withoutPackageBytes(t, r, http.StatusBadGateway)
	if ev := f.one(audit.ArtifactRefused, r); ev.Decision.Reason != "artifact_too_large" || !bytes.Contains(r.body, []byte("4 GiB")) {
		t.Errorf("refusal reason %q, body %s", ev.Decision.Reason, r.body)
	}
	interrupted.Store(true)
	r = f.get(padPath("1.1.0"), token)
	withoutPackageBytes(t, r, http.StatusBadGateway)
	if ev := f.one(audit.ArtifactRefused, r); ev.Decision.Reason != "upstream_failed" {
		t.Errorf("interrupted download at the allowed length: reason %q", ev.Decision.Reason)
	}
	if f.catalogRows() != 1 || !slices.Equal(before, f.blobFiles()) {
		t.Fatal("refused fill changed the catalog or blob files")
	}
	readCached()
	f.checkTraffic(1, 1)
}

func TestCorruptTarballIsNeverServed(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, corrupt: []string{"pad-1.1.0.tgz"}})
	token := f.tokens["ci-a"]
	decode(t, f.get("/npm-public/pad", token))
	blobs := f.blobFiles()
	before := counters(t)
	r := f.get(padPath("1.1.0"), token)
	withoutPackageBytes(t, r, http.StatusBadGateway)
	f.checkTraffic(0, 0)
	if got := f.blobFiles(); !slices.Equal(got, blobs) || f.catalogRows() != 0 {
		t.Errorf("blob files %v became %v, %d catalog rows; want no change", blobs, got, f.catalogRows())
	}
	ev := f.one(audit.ArtifactRefused, r)
	if ev.Version != "1.1.0" || ev.Decision.Reason != "integrity_mismatch" || ev.Decision.Effect != core.EffectAllow {
		t.Errorf("event = version %q, facts %+v; want the allow decision with reason integrity_mismatch", ev.Version, ev.Decision)
	}
	if d := counters(t).mismatches - before.mismatches; d != 1 {
		t.Errorf("integrity_mismatches rose by %d, want 1", d)
	}
}

func TestCachedArtifactSkipsLocateButIsDecided(t *testing.T) {
	// With a zero TTL, every Locate would send upstream a conditional GET for the packument.
	f := newFixtureWith(t, setup{})
	token := f.tokens["ci-a"]
	if r := f.get(padPath("1.1.0"), token); r.status != http.StatusOK {
		t.Fatalf("first request: status %d", r.status)
	}
	f.checkTraffic(0, 1)
	logged := f.fetches("")
	before := counters(t)
	r := f.get(padPath("1.1.0"), token)
	if r.status != http.StatusOK || !bytes.Equal(r.body, padTarballs["1.1.0"]) {
		t.Errorf("cached request: status %d, %d bytes", r.status, len(r.body))
	}
	if n := f.fetches("") - logged; n != 0 {
		t.Errorf("cached request sent %d upstream requests, want none:\n%s", n, f.log.String())
	}
	if d := counters(t).decide - before.decide; d != 1 {
		t.Errorf("cached request made %d Decide calls, want 1", d)
	}
	f.block(everyone, "pad", "1.1.0")
	if r := f.get(padPath("1.1.0"), token); r.status != http.StatusForbidden {
		t.Errorf("cached artifact after a block rule: status %d, want 403", r.status)
	}
	if n := f.fetches("") - logged; n != 0 {
		t.Errorf("refusing a cached artifact sent %d upstream requests, want none", n)
	}
	f.checkTraffic(1, 1)
}

func TestArtifactTheMetadataDoesNotList(t *testing.T) {
	f := newFixture(t)
	r := f.get(padPath("9.9.9"), f.tokens["ci-a"])
	withoutPackageBytes(t, r, http.StatusNotFound)
	if evs := f.eventsOf(audit.ArtifactRefused, ""); len(evs) != 0 {
		t.Errorf("an undecided request wrote %d events", len(evs))
	}
	if n := f.fetches("/pad-9.9.9.tgz"); n != 0 {
		t.Errorf("%d upstream fetches for an unlisted file", n)
	}
}

func TestNewVersionIsFoundByRevalidating(t *testing.T) {
	f := newFixture(t)
	token := f.tokens["ci-a"]
	decode(t, f.get("/npm-public/pad", token))
	padVersions = append(padVersions, "1.2.0")
	defer func() { padVersions = padVersions[:2] }()
	padTarballs["1.2.0"] = padTarballs["1.1.0"]
	writePad(t, f.dir)
	packuments := f.fetches("/pad")
	if r := f.get(padPath("1.2.0"), token); r.status != http.StatusOK || !bytes.Equal(r.body, padTarballs["1.2.0"]) {
		t.Errorf("version published after the packument was cached: status %d, want 200 and the tarball", r.status)
	}
	for range 2 {
		withoutPackageBytes(t, f.get(padPath("9.9.9"), token), http.StatusNotFound)
	}
	if n := f.fetches("/pad") - packuments; n != 1 {
		t.Errorf("%d packument revalidations, want 1: the second miss within a minute must not revalidate\n%s", n, f.log.String())
	}
}

type observedIndex struct {
	npm.Adapter
	started chan struct{}
}

func (a observedIndex) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	a.started <- struct{}{}
	return a.Adapter.Index(ctx, req, src)
}

func TestConcurrentColdPullsCountEachMiss(t *testing.T) {
	a := observedIndex{started: make(chan struct{}, 2)}
	release := make(chan struct{})
	f := newFixtureWith(t, setup{adapter: a, ttl: time.Minute, hold: func(r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".tgz") {
			<-release
		}
	}})
	statuses := make(chan int, 2)
	for range 2 {
		go func() { statuses <- f.get(padPath("1.1.0"), f.tokens["ci-a"]).status }()
	}
	for range 2 {
		select {
		case <-a.started:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("both requests should miss before the tarball arrives")
		}
	}
	close(release)
	for range 2 {
		if status := <-statuses; status != http.StatusOK {
			t.Fatalf("cold request returned %d", status)
		}
	}
	f.checkTraffic(0, 2)
	if n := f.fetches(".tgz"); n != 1 {
		t.Errorf("%d upstream fetches, want 1", n)
	}
}

// A second miss for a new version that arrives while the first is revalidating the packument
// waits for that revalidation instead of answering 404.
func TestConcurrentMissWaitsForTheRevalidation(t *testing.T) {
	var armed atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	f := newFixtureWith(t, setup{ttl: time.Minute, hold: func(r *http.Request) {
		if r.URL.Path == "/pad" && armed.CompareAndSwap(true, false) {
			close(entered)
			<-release
		}
	}})
	token := f.tokens["ci-a"]
	decode(t, f.get("/npm-public/pad", token))
	padVersions = append(padVersions, "1.2.0")
	defer func() { padVersions = padVersions[:2] }()
	padTarballs["1.2.0"] = padTarballs["1.1.0"]
	writePad(t, f.dir)
	armed.Store(true)

	statuses := make(chan int, 2)
	go func() { statuses <- f.get(padPath("1.2.0"), token).status }()
	<-entered
	go func() { statuses <- f.get(padPath("1.2.0"), token).status }()
	time.Sleep(200 * time.Millisecond)
	close(release)
	for range 2 {
		if s := <-statuses; s != http.StatusOK {
			t.Errorf("request for a version published after caching: status %d, want 200", s)
		}
	}
}

func TestEveryRequestIsLogged(t *testing.T) {
	var buf syncBuffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	f := newFixture(t)
	want := map[string]int{}
	for _, r := range []response{
		f.get(padPath("1.1.0"), f.tokens["ci-a"]),
		f.get("/npm-public/pad", f.tokens["ci-a"]),
		f.get(padPath("1.0.0"), ""),
	} {
		want[r.header.Get(gateway.RequestIDHeader)] = r.status
	}
	got := map[string]int{}
	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		var e struct {
			Msg       string `json:"msg"`
			RequestID string `json:"request_id"`
			Status    int    `json:"status"`
		}
		if err := json.Unmarshal([]byte(line), &e); err == nil && e.Msg == "gateway request" {
			got[e.RequestID] = e.Status
		}
	}
	if len(got) != 3 || !maps.Equal(got, want) {
		t.Errorf("access log = %v, want %v", got, want)
	}
}

const testPublicURL = "https://ui.example/console/"

func checkExplainLink(t *testing.T, r response) {
	t.Helper()
	id := r.header.Get(gateway.RequestIDHeader)
	want := "details at " + testPublicURL + "requests/" + id
	if r.status != http.StatusForbidden || id == "" || !bytes.Contains(r.body, []byte(want)) {
		t.Errorf("status %d, body %s, want 403 with %q", r.status, r.body, want)
	}
}

func TestRefusedTarballLink(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, publicURL: testPublicURL})
	f.block(everyone, "pad", "1.0.0")
	checkExplainLink(t, f.get(padPath("1.0.0"), f.tokens["ci-a"]))
}

func TestHeadDoesNotCountAsDownload(t *testing.T) {
	f := newFixture(t)
	for range 2 {
		r := f.do(http.MethodHead, padPath("1.1.0"), f.tokens["ci-a"])
		if r.status != http.StatusOK || len(r.body) != 0 {
			t.Fatalf("HEAD status %d, %d bytes", r.status, len(r.body))
		}
		f.checkTraffic(0, 0)
	}
}
