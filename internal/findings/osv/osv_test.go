// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

var _ findings.Source = (*Source)(nil)

// writeBudget is the longest a sync transaction may hold the writer in these tests. It is loose
// because a commit's fsync on the development Mac sometimes stalls for 0.7 s by itself.
const writeBudget = 2 * time.Second

// fixture is the 10-record export the tests load. Two times differ only in the length of their
// fractions, so that ordering them as text would pick the wrong cursor.
var fixture = []struct{ id, json string }{
	{"MAL-2026-0001", `{"id":"MAL-2026-0001","modified":"2026-11-01T00:00:01Z","summary":"Malicious code in evil-pkg (npm)",
		"affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`},
	{"MAL-2026-0002", `{"id":"MAL-2026-0002","modified":"2026-11-01T00:00:02Z","summary":"Malicious code in typo-pkg (npm)",
		"affected":[{"package":{"ecosystem":"npm","name":"typo-pkg"},"versions":["1.0.0","1.0.1"]}]}`},
	{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-01T00:00:03Z","summary":"lib-a overflow","aliases":["CVE-2026-0001"],
		"database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"ecosystem":"npm","name":"lib-a"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.2.3"}]}]}]}`},
	{"GHSA-0002", `{"id":"GHSA-0002","modified":"2026-11-01T00:00:04Z","summary":"lib-a leak","database_specific":{"severity":"MODERATE"},
		"affected":[{"package":{"ecosystem":"npm","name":"lib-a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"last_affected":"2.1.0"}]}]},
		{"package":{"ecosystem":"PyPI","name":"lib-a"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`},
	{"GHSA-0003", `{"id":"GHSA-0003","modified":"2026-11-01T00:00:05.1Z","summary":"lib-b twice","database_specific":{"severity":"LOW"},
		"affected":[{"package":{"ecosystem":"npm","name":"lib-b"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]},
		{"package":{"ecosystem":"npm","name":"lib-b"},"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"2.0.5"}]}]}]}`},
	{"GHSA-0004", `{"id":"GHSA-0004","modified":"2026-11-01T00:00:05.15Z","summary":"a bound npm rejects","database_specific":{"severity":"CRITICAL"},
		"affected":[{"package":{"ecosystem":"npm","name":"nextish"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"13.0"},{"fixed":"14.2.30"}]}]}]}`},
	{"GHSA-0005", `{"id":"GHSA-0005","modified":"2026-11-01T00:00:01Z","withdrawn":"2026-10-01T00:00:00Z","summary":"withdrawn before the export",
		"affected":[{"package":{"ecosystem":"npm","name":"lib-c"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`},
	{"GHSA-0006", `{"id":"GHSA-0006","modified":"2026-11-01T00:00:02Z","summary":"lib-c, withdrawn by a later poll","database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"ecosystem":"npm","name":"lib-c"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.0.0"}]}]}]}`},
	{"MAL-2026-0003", `{"id":"MAL-2026-0003","modified":"2026-11-01T00:00:03Z","summary":"events out of order",
		"affected":[{"package":{"ecosystem":"npm","name":"broken-pkg"},"ranges":[{"type":"SEMVER","events":[{"fixed":"1.0.0"},{"introduced":"0"}]}]}]}`},
	{"GHSA-0007", `{"id":"GHSA-0007","modified":`},
}

// poll1 is what the bucket serves after the load: a withdrawal, a new record, an update, a
// record the list names before it is served, a defective record fixed, and every fixture row.
var poll1 = []struct{ id, json string }{
	{"GHSA-0006", `{"id":"GHSA-0006","modified":"2026-11-02T00:00:01Z","withdrawn":"2026-11-02T00:00:01Z","summary":"withdrawn",
		"affected":[{"package":{"ecosystem":"npm","name":"lib-c"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.0.0"}]}]}]}`},
	{"MAL-2026-0004", `{"id":"MAL-2026-0004","modified":"2026-11-02T00:00:02Z","summary":"Malicious code in newmal (npm)",
		"affected":[{"package":{"ecosystem":"npm","name":"newmal"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`},
	{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-02T00:00:03Z","summary":"lib-a overflow","aliases":["CVE-2026-0001"],
		"database_specific":{"severity":"HIGH"},
		"affected":[{"package":{"ecosystem":"npm","name":"lib-a"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0"},{"fixed":"1.2.4"}]}]}]}`},
	{"MAL-2026-0005", ""},
	{"MAL-2026-0003", `{"id":"MAL-2026-0003","modified":"2026-11-02T00:00:00Z","summary":"Malicious code in broken-pkg (npm)",
		"affected":[{"package":{"ecosystem":"npm","name":"broken-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`},
}

// missingAt is when the list says MAL-2026-0005 changed, before the bucket serves it.
const missingAt = "2026-11-02T00:00:01.5Z"

// bucket serves an OSV export the way the real bucket lays it out under /<dir>/.
type bucket struct {
	mu sync.Mutex
	// dir is the ecosystem directory that the bucket serves. Default npm.
	dir     string
	zip     []byte
	rows    []csvRow
	records map[string]string
	hits    []string
}

type csvRow struct{ at, id string }

func (b *bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	name, ok := strings.CutPrefix(r.URL.Path, "/"+cmp.Or(b.dir, "npm")+"/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	b.hits = append(b.hits, name)
	switch name {
	case "all.zip":
		w.Write(b.zip)
	case "modified_id.csv":
		rows := slices.Clone(b.rows)
		slices.SortStableFunc(rows, func(x, y csvRow) int { return parseTime(y.at).Compare(parseTime(x.at)) })
		for _, row := range rows {
			fmt.Fprintf(w, "%s,%s\n", row.at, row.id)
		}
	default:
		j, ok := b.records[strings.TrimSuffix(name, ".json")]
		if !ok || j == "" {
			http.NotFound(w, r)
			return
		}
		if j == "500" {
			http.Error(w, "injected", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, j)
	}
}

func (b *bucket) takeHits() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := b.hits
	b.hits = nil
	return h
}

// publish puts records into the export: the zip, the list and the single-record files. The list
// gives each record its modified time. A record with empty JSON is listed at missingAt but
// answers 404.
func (b *bucket) publish(t testing.TB, inZip bool, recs ...struct{ id, json string }) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.records == nil {
		b.records = map[string]string{}
	}
	for _, r := range recs {
		b.records[r.id] = r.json
		at := modifiedOf(t, r.json)
		if r.json == "" {
			at = missingAt
		}
		b.rows = slices.DeleteFunc(b.rows, func(row csvRow) bool { return row.id == r.id })
		b.rows = append(b.rows, csvRow{at, r.id})
	}
	if inZip {
		b.zip = zipOf(t, recs)
	}
}

func modifiedOf(t testing.TB, j string) string {
	_, rest, ok := strings.Cut(j, `"modified":"`)
	if !ok {
		return "2026-11-01T00:00:00Z"
	}
	at, _, _ := strings.Cut(rest, `"`)
	return at
}

func zipOf(t testing.TB, recs []struct{ id, json string }) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, r := range recs {
		w, err := zw.Create(r.id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, r.json)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func parseTime(s string) time.Time {
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return at
}

type harness struct {
	t      *testing.T
	db     *store.DB
	src    *Source
	bucket *bucket
	now    time.Time
	// afterWrite, when set, runs after each write transaction.
	afterWrite func()
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, bucket: &bucket{}, now: parseTime("2026-11-03T00:00:00Z")}
	srv := httptest.NewServer(h.bucket)
	t.Cleanup(srv.Close)
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{
		Path: filepath.Join(t.TempDir(), "decant.db"),
		OnWrite: func(held time.Duration) {
			if held > writeBudget {
				t.Errorf("a write transaction held the writer for %v, over its %v budget", held, writeBudget)
			}
			if h.afterWrite != nil {
				h.afterWrite()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	h.db = db
	h.src, err = New(ctx, db, Config{
		Ecosystem: core.NPM,
		BaseURL:   srv.URL + "/",
		Client:    srv.Client(),
		Now:       func() time.Time { return h.now },
		TempDir:   t.TempDir(),
		Log:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) sync() SyncResult {
	h.t.Helper()
	res, err := h.src.Sync(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return res
}

func (h *harness) lookup(pkg string, versions ...string) core.FindingSet {
	h.t.Helper()
	vs := make([]core.VersionRef, len(versions))
	for i, v := range versions {
		vs[i] = core.VersionRef{Version: v}
	}
	fs, err := h.src.Lookup(context.Background(), core.PackageRef{Ecosystem: h.src.eco, Name: pkg}, vs)
	if err != nil {
		h.t.Fatal(err)
	}
	if len(fs.ByVersion) != len(vs) {
		h.t.Fatalf("Lookup(%s) answered %d versions, want %d", pkg, len(fs.ByVersion), len(vs))
	}
	return fs
}

func (h *harness) count(table string) int {
	h.t.Helper()
	var n int
	err := h.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return n
}

// loaded returns a harness whose source has bulk-loaded the fixture.
func loaded(t *testing.T) *harness {
	h := newHarness(t)
	h.bucket.publish(t, true, fixture...)
	h.sync()
	return h
}

func ids(vf core.VersionFindings) []string {
	var out []string
	for _, f := range vf.Findings {
		out = append(out, f.ID)
	}
	return out
}

func wantVersion(t *testing.T, pkg, v string, got core.VersionFindings, state core.DataState, want ...string) {
	t.Helper()
	if got.State != state || !slices.Equal(ids(got), want) {
		t.Errorf("%s@%s: state %d, findings %v; want state %d, findings %v", pkg, v, got.State, ids(got), state, want)
	}
}

func TestLoadReconciles(t *testing.T) {
	h := loaded(t)
	advisories, defective := h.count("osv_advisory"), h.count("osv_defective")
	if advisories+defective != len(fixture) {
		t.Errorf("%d advisories + %d defective records, want the %d entries of all.zip", advisories, defective, len(fixture))
	}
	if defective != 2 {
		t.Errorf("%d defective records, want 2", defective)
	}
	st, err := h.src.state(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := parseTime("2026-11-01T00:00:05.15Z"); !st.cursor.Equal(want) {
		t.Errorf("cursor %v, want the newest modified time %v", st.cursor, want)
	}
}

func TestMalwareFromZeroCoversUnlistedVersions(t *testing.T) {
	h := loaded(t)
	fs := h.lookup("evil-pkg", "0.0.1-never.listed", "999.0.0", "not-a-version")
	for i, v := range []string{"0.0.1-never.listed", "999.0.0", "not-a-version"} {
		wantVersion(t, "evil-pkg", v, fs.ByVersion[i], core.Complete, "MAL-2026-0001")
		if f := fs.ByVersion[i].Findings[0]; f.Class != core.Malware || f.Affected.Ranges[0] != (core.VersionRange{}) {
			t.Errorf("evil-pkg@%s: finding %+v, want class Malware with an unbounded range", v, f)
		}
	}
	if &fs.ByVersion[0].Findings[0] != &fs.ByVersion[1].Findings[0] {
		t.Error("versions with the same findings do not share one slice")
	}
}

func TestFindingFields(t *testing.T) {
	h := loaded(t)
	fs := h.lookup("lib-a", "1.0.0", "1.2.3", "2.1.0", "2.1.1")
	wantVersion(t, "lib-a", "1.0.0", fs.ByVersion[0], core.Complete, "GHSA-0001")
	wantVersion(t, "lib-a", "1.2.3", fs.ByVersion[1], core.Complete)
	wantVersion(t, "lib-a", "2.1.0", fs.ByVersion[2], core.Complete, "GHSA-0002")
	wantVersion(t, "lib-a", "2.1.1", fs.ByVersion[3], core.Complete)
	f := fs.ByVersion[0].Findings[0]
	want := core.Finding{
		ID: "GHSA-0001", Summary: "lib-a overflow", URL: "https://osv.dev/vulnerability/GHSA-0001",
		Aliases: []string{"CVE-2026-0001"}, FixedIn: []string{"1.2.3"}, Class: core.Vulnerability, Severity: core.SeverityHigh,
		Source:   "GitHub Advisory Database (https://github.com/advisories) via OSV, CC-BY-4.0, shown as a modified excerpt",
		Affected: core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "1.2.3"}}},
	}
	if !reflect.DeepEqual(f, want) {
		t.Errorf("finding\n%#v\nwant\n%#v", f, want)
	}
	if sev := fs.ByVersion[2].Findings[0].Severity; sev != core.SeverityMedium {
		t.Errorf("MODERATE maps to severity %d, want Medium", sev)
	}
}

// Each record is credited to the database its ID prefix names, not to OSV.
func TestFindingCredit(t *testing.T) {
	want := map[string]string{
		"GHSA-0001":      "GitHub Advisory Database (https://github.com/advisories) via OSV, CC-BY-4.0, shown as a modified excerpt",
		"MAL-2026-0001":  "OpenSSF Malicious Packages (https://github.com/ossf/malicious-packages) via OSV, Apache-2.0, shown as a modified excerpt",
		"PYSEC-2026-1":   "PyPA Advisory Database (https://github.com/pypa/advisory-database) via OSV, CC-BY-4.0, shown as a modified excerpt",
		"OSV-2026-1":     "OSS-Fuzz vulnerabilities (https://github.com/google/oss-fuzz-vulns) via OSV, CC-BY-4.0, shown as a modified excerpt",
		"GRADLE-2026-1":  "Gradle Advisory Database (https://github.com/gradle/advisory-database) via OSV, Apache-2.0, shown as a modified excerpt",
		"GSD-2026-1":     "Global Security Database (https://github.com/cloudsecurityalliance/gsd-database) via OSV, CC0-1.0, shown as a modified excerpt",
		"EEF-CVE-2026-1": "Erlang Ecosystem Foundation CNA (https://cna.erlef.org/) via OSV, CC-BY-4.0, shown as a modified excerpt",
		"NEWDB-2026-1":   "Unrecorded source (https://osv.dev/) via OSV, licence unknown, shown as a modified excerpt",
	}
	h := newHarness(t)
	var recs []struct{ id, json string }
	for id := range want {
		recs = append(recs, struct{ id, json string }{id, `{"id":"` + id + `","modified":"2026-11-01T00:00:01Z","summary":"s",
			"affected":[{"package":{"ecosystem":"npm","name":"credited"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`})
	}
	h.bucket.publish(t, true, recs...)
	h.sync()
	got := map[string]string{}
	for _, f := range h.lookup("credited", "1.0.0").ByVersion[0].Findings {
		got[f.ID] = f.Source
	}
	if !maps.Equal(got, want) {
		t.Errorf("credits\n%v\nwant\n%v", got, want)
	}
}

func TestOnePackageInTwoAffectedEntries(t *testing.T) {
	h := loaded(t)
	fs := h.lookup("lib-b", "0.5.0", "1.5.0", "2.0.1")
	wantVersion(t, "lib-b", "0.5.0", fs.ByVersion[0], core.Complete, "GHSA-0003")
	wantVersion(t, "lib-b", "1.5.0", fs.ByVersion[1], core.Complete)
	wantVersion(t, "lib-b", "2.0.1", fs.ByVersion[2], core.Complete, "GHSA-0003")
}

func TestListedVersions(t *testing.T) {
	h := loaded(t)
	fs := h.lookup("typo-pkg", "1.0.1", "v1.0.0", "2.0.0", "not-a-version")
	wantVersion(t, "typo-pkg", "1.0.1", fs.ByVersion[0], core.Complete, "MAL-2026-0002")
	wantVersion(t, "typo-pkg", "v1.0.0", fs.ByVersion[1], core.Complete, "MAL-2026-0002")
	wantVersion(t, "typo-pkg", "2.0.0", fs.ByVersion[2], core.Complete)
	wantVersion(t, "typo-pkg", "not-a-version", fs.ByVersion[3], core.Unparseable)
}

// An unparseable bound gives Unparseable only for versions it decides, and a defective record
// makes its package Unparseable. Neither ever answers "no findings" with Complete.
func TestUnparseable(t *testing.T) {
	h := loaded(t)
	fs := h.lookup("nextish", "15.0.0", "14.2.30", "14.0.0", "12.0.0", "not-a-version")
	wantVersion(t, "nextish", "15.0.0", fs.ByVersion[0], core.Complete)
	wantVersion(t, "nextish", "14.2.30", fs.ByVersion[1], core.Complete)
	wantVersion(t, "nextish", "14.0.0", fs.ByVersion[2], core.Unparseable)
	wantVersion(t, "nextish", "12.0.0", fs.ByVersion[3], core.Unparseable)
	wantVersion(t, "nextish", "not-a-version", fs.ByVersion[4], core.Unparseable)

	fs = h.lookup("broken-pkg", "1.0.0")
	wantVersion(t, "broken-pkg", "1.0.0", fs.ByVersion[0], core.Unparseable)
}

func TestNoAdvisoriesParsesNothing(t *testing.T) {
	h := loaded(t)
	fs := h.lookup("left-alone", "1.0.0", "not-a-version")
	for i, v := range []string{"1.0.0", "not-a-version"} {
		wantVersion(t, "left-alone", v, fs.ByVersion[i], core.Complete)
	}
}

func TestWithdrawnRecordsNeverMatch(t *testing.T) {
	h := loaded(t)
	wantVersion(t, "lib-c", "1.0.0", h.lookup("lib-c", "1.0.0").ByVersion[0], core.Complete, "GHSA-0006")

	h.bucket.publish(t, false, poll1...)
	h.sync()
	wantVersion(t, "lib-c", "1.0.0", h.lookup("lib-c", "1.0.0").ByVersion[0], core.Complete)
	if n := h.count("osv_affected WHERE advisory_id IN ('GHSA-0005', 'GHSA-0006')"); n != 0 {
		t.Errorf("%d affected rows for withdrawn records, want 0", n)
	}
}

func TestPoll(t *testing.T) {
	h := loaded(t)
	h.bucket.takeHits()
	h.bucket.publish(t, false, poll1...)
	res := h.sync()
	if res.Bulk || res.Fetched != 5 || res.Missing != 1 {
		t.Errorf("poll: %+v, want 5 fetched and 1 missing", res)
	}
	if got := h.bucket.takeHits(); slices.Contains(got, "all.zip") || len(got) != 6 {
		t.Errorf("poll requested %v, want the list and the 5 changed records", got)
	}
	wantVersion(t, "newmal", "1.0.0", h.lookup("newmal", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0004")
	wantVersion(t, "lib-a", "1.2.3", h.lookup("lib-a", "1.2.3").ByVersion[0], core.Complete, "GHSA-0001")
	wantVersion(t, "broken-pkg", "1.0.0", h.lookup("broken-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0003")

	// The cursor stayed at the record that answered 404, older than the newest change, so the
	// next poll asks for it again and skips every record already held at its listed time.
	h.bucket.publish(t, false, struct{ id, json string }{"MAL-2026-0005", `{"id":"MAL-2026-0005","modified":"2026-11-02T00:00:01.5Z",
		"summary":"late","affected":[{"package":{"ecosystem":"npm","name":"late-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`})
	res = h.sync()
	if got := h.bucket.takeHits(); !slices.Equal(got, []string{"modified_id.csv", "MAL-2026-0005.json"}) {
		t.Errorf("second poll requested %v, want only the list and MAL-2026-0005", got)
	}
	wantVersion(t, "late-pkg", "1.0.0", h.lookup("late-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0005")
	st, err := h.src.state(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := parseTime("2026-11-02T00:00:03Z"); !st.cursor.Equal(want) {
		t.Errorf("cursor %v, want the newest listed time %v, which a record already held set", st.cursor, want)
	}

	h.sync()
	if got := h.bucket.takeHits(); !slices.Equal(got, []string{"modified_id.csv"}) {
		t.Errorf("third poll requested %v, want only the list", got)
	}
}

func TestStale(t *testing.T) {
	h := loaded(t)
	h.now = h.now.Add(DefaultMaxDataAge + time.Second)
	fs := h.lookup("evil-pkg", "1.0.0")
	wantVersion(t, "evil-pkg", "1.0.0", fs.ByVersion[0], core.Stale, "MAL-2026-0001")
	fs = h.lookup("nextish", "14.0.0")
	wantVersion(t, "nextish", "14.0.0", fs.ByVersion[0], core.Stale)

	h.sync()
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")
}

// The source judges its data against its own ecosystem's limit: npm's 3 days, not the hour that
// any other ecosystem gets.
func TestStaleUnderItsOwnEcosystemsLimit(t *testing.T) {
	h := loaded(t)
	h.src.cfg.MaxDataAge = func(e core.Ecosystem) time.Duration {
		if e == core.NPM {
			return 72 * time.Hour
		}
		return time.Hour
	}
	h.now = h.now.Add(48 * time.Hour)
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")
	h.now = h.now.Add(25 * time.Hour)
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Stale, "MAL-2026-0001")
}

// Until the first load completes every version is Unavailable, and what a part-done load has
// already committed is still returned.
func TestUnavailableUntilLoaded(t *testing.T) {
	h := newHarness(t)
	fs := h.lookup("evil-pkg", "1.0.0")
	wantVersion(t, "evil-pkg", "1.0.0", fs.ByVersion[0], core.Unavailable)

	recs := slices.Clone(fixture)
	for i := range chunk {
		id := fmt.Sprintf("MAL-2026-1%04d", i)
		recs = append(recs, struct{ id, json string }{id, fmt.Sprintf(`{"id":%q,"modified":"2026-11-01T00:00:00Z",
			"affected":[{"package":{"ecosystem":"npm","name":"filler-%d"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`, id, i)})
	}
	h.bucket.publish(t, true, recs...)
	var during []core.VersionFindings
	h.afterWrite = func() {
		if during == nil {
			during = h.lookup("evil-pkg", "1.0.0").ByVersion
		}
	}
	res := h.sync()
	h.afterWrite = nil
	if res.Commits != 3 {
		t.Fatalf("load made %d commits, want 2 chunks and the finish", res.Commits)
	}
	wantVersion(t, "evil-pkg", "1.0.0", during[0], core.Unavailable, "MAL-2026-0001")
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")
}

func TestGenerationRisesWithEveryCommit(t *testing.T) {
	h := newHarness(t)
	var gens []uint64
	h.afterWrite = func() { gens = append(gens, h.lookup("evil-pkg").Gen) }
	h.bucket.publish(t, true, fixture...)
	commits := h.sync().Commits
	h.bucket.publish(t, false, poll1...)
	commits += h.sync().Commits
	commits += h.sync().Commits
	if len(gens) != commits {
		t.Fatalf("%d write transactions, want the %d that Sync reported", len(gens), commits)
	}
	for i, g := range gens {
		if g != uint64(i+1) {
			t.Errorf("generation after commit %d is %d, want %d", i+1, g, i+1)
		}
	}
}

func TestReloadSweepsRecordsTheExportDropped(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, true, fixture[1:]...)
	res, err := h.src.load(context.Background(), h.now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Written["swept"] != 1 {
		t.Errorf("reload swept %d records, want 1", res.Written["swept"])
	}
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete)
}

func TestLookupRefusesAnotherEcosystem(t *testing.T) {
	h := newHarness(t)
	_, err := h.src.Lookup(context.Background(), core.PackageRef{Ecosystem: "pypi", Name: "x"}, nil)
	if err == nil {
		t.Error("Lookup of a pypi package on the npm source succeeded")
	}
}

// TestLookupByNormalizedName registers an ecosystem whose names are lower case, as a new
// ecosystem registers its name rule, and syncs an export that writes names in mixed case. One
// record names the same package in two spellings.
func TestLookupByNormalizedName(t *testing.T) {
	const eco, dir = core.Ecosystem("lowercase-test"), "LowercaseTest"
	core.NameRules[eco] = core.NameRule{Normalize: strings.ToLower}
	dirs[eco] = dir
	t.Cleanup(func() { delete(core.NameRules, eco); delete(dirs, eco) })
	h := newHarness(t)
	h.src.eco, h.src.dir, h.bucket.dir = eco, dir, dir
	h.bucket.publish(t, true,
		struct{ id, json string }{"GHSA-0021", `{"id":"GHSA-0021","modified":"2026-11-01T00:00:00Z","summary":"two spellings",
			"affected":[{"package":{"ecosystem":"LowercaseTest","name":"Mixed.Case"},"versions":["1.0.0"]},
			{"package":{"ecosystem":"LowercaseTest","name":"mixed.case"},"versions":["2.0.0"]}]}`},
		struct{ id, json string }{"MAL-2026-0021", `{"id":"MAL-2026-0021","modified":"2026-11-01T00:00:00Z","summary":"events out of order",
			"affected":[{"package":{"ecosystem":"LowercaseTest","name":"Broken.Pkg"},"ranges":[{"type":"SEMVER","events":[{"fixed":"1.0.0"},{"introduced":"0"}]}]}]}`},
	)
	h.sync()
	fs := h.lookup("mixed.case", "1.0.0", "2.0.0", "3.0.0")
	wantVersion(t, "mixed.case", "1.0.0", fs.ByVersion[0], core.Complete, "GHSA-0021")
	wantVersion(t, "mixed.case", "2.0.0", fs.ByVersion[1], core.Complete, "GHSA-0021")
	wantVersion(t, "mixed.case", "3.0.0", fs.ByVersion[2], core.Complete)
	wantVersion(t, "broken.pkg", "1.0.0", h.lookup("broken.pkg", "1.0.0").ByVersion[0], core.Unparseable)
}

func TestParseRecordDefects(t *testing.T) {
	for _, tc := range []struct{ name, json, defect string }{
		{"bad json", `{"id":`, "json"},
		{"bad modified", `{"id":"X-1","modified":"yesterday"}`, "modified"},
		{"served under another id", `{"id":"X-2","modified":"2026-11-01T00:00:00Z"}`, "served as"},
		{"limit event", `{"id":"X-1","modified":"2026-11-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"p"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"limit":"2.0.0"}]}]}]}`, "limit"},
		{"two keys in one event", `{"id":"X-1","modified":"2026-11-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"p"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0","fixed":"1.0.0"}]}]}]}`, "exactly one"},
		{"unknown range type", `{"id":"X-1","modified":"2026-11-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"p"},
			"ranges":[{"type":"DATES","events":[{"introduced":"0"}]}]}]}`, "range type"},
	} {
		r := parseRecord([]byte(tc.json), "X-1", "npm")
		if !strings.Contains(r.defect, tc.defect) {
			t.Errorf("%s: defect %q, want one that mentions %q", tc.name, r.defect, tc.defect)
		}
	}
	r := parseRecord([]byte(`{"id":"X-1","modified":"2026-11-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"faker.js"}}]}`), "X-1", "npm")
	if r.defect != "" || len(r.affected) != 0 {
		t.Errorf("an entry with neither ranges nor versions gave %+v, want a record that holds no version", r)
	}
}

func TestAdvisoriesWithEqualRangesEachMatch(t *testing.T) {
	h := newHarness(t)
	rec := func(id string) struct{ id, json string } {
		return struct{ id, json string }{id, fmt.Sprintf(`{"id":%q,"modified":"2026-11-01T00:00:00Z","summary":%q,
			"affected":[{"package":{"ecosystem":"npm","name":"twin"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`, id, id)}
	}
	h.bucket.publish(t, true, rec("GHSA-0011"), rec("GHSA-0012"))
	h.sync()
	fs := h.lookup("twin", "1.0.0", "2.0.0")
	wantVersion(t, "twin", "1.0.0", fs.ByVersion[0], core.Complete, "GHSA-0011", "GHSA-0012")
	wantVersion(t, "twin", "2.0.0", fs.ByVersion[1], core.Complete)
	if f := fs.ByVersion[0].Findings; f[0].Summary != "GHSA-0011" || f[1].Summary != "GHSA-0012" {
		t.Errorf("findings %+v, want each advisory's own record", f)
	}
}

func TestRunCountsCompletedCycles(t *testing.T) {
	h := newHarness(t)
	h.bucket.publish(t, true, fixture...)
	h.src.cfg.PollInterval = time.Millisecond
	cycles := func() int64 {
		if v, ok := syncCycles.Get(string(core.NPM)).(*expvar.Int); ok {
			return v.Value()
		}
		return 0
	}
	before := cycles()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- h.src.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for cycles() < before+3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; err != context.Canceled {
		t.Errorf("Run returned %v, want context.Canceled", err)
	}
	if got := cycles() - before; got < 3 {
		t.Errorf("expvar counted %d sync cycles, want at least 3", got)
	}
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")
}

// A poll that finds a record turned defective keeps the record's known findings and makes its
// package Unparseable, until a later update converts again.
func TestUpdateTurnedDefectiveKeepsKnownFindings(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, false, struct{ id, json string }{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-02T00:00:00Z",
		"affected":[{"package":{"ecosystem":"npm","name":"lib-a"},"ranges":[{"type":"SEMVER","events":[{"fixed":"1.2.4"}]}]}]}`})
	res := h.sync()
	if res.Written["defective"] != 1 {
		t.Fatalf("poll wrote %v, want one defective record", res.Written)
	}
	wantVersion(t, "lib-a", "1.0.0", h.lookup("lib-a", "1.0.0").ByVersion[0], core.Unparseable, "GHSA-0001")

	h.bucket.publish(t, false, struct{ id, json string }{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-02T00:00:01Z",
		"affected":[{"package":{"ecosystem":"npm","name":"lib-a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.4"}]}]}]}`})
	h.sync()
	wantVersion(t, "lib-a", "1.0.0", h.lookup("lib-a", "1.0.0").ByVersion[0], core.Complete, "GHSA-0001")
	if n := h.count("osv_defective WHERE id = 'GHSA-0001'"); n != 0 {
		t.Errorf("GHSA-0001 is still listed as defective after it converted again")
	}
}

// A poll that leaves a listed change unfetched keeps the old as_of, so a missing record can never
// be certified current, and the next poll that fetches it moves as_of on.
func TestPollWithAMissingRecordKeepsAsOf(t *testing.T) {
	h := loaded(t)
	before, err := h.src.state(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(time.Hour)
	h.bucket.publish(t, false, poll1...)
	h.sync()
	st, err := h.src.state(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.asOf.Equal(before.asOf) {
		t.Errorf("as_of moved from %v to %v while MAL-2026-0005 was missing", before.asOf, st.asOf)
	}
	h.bucket.publish(t, false, struct{ id, json string }{"MAL-2026-0005", `{"id":"MAL-2026-0005","modified":"2026-11-02T00:00:01.5Z",
		"affected":[{"package":{"ecosystem":"npm","name":"late-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`})
	h.sync()
	if st, _ = h.src.state(context.Background()); !st.asOf.Equal(h.now) {
		t.Errorf("as_of %v after the missing record arrived, want %v", st.asOf, h.now)
	}
}

// A fetched body older than the stored revision, such as a stale cached copy, leaves the stored
// revision in place.
func TestOlderBodyDoesNotReplaceNewer(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, false, poll1[2])
	h.sync()
	wantVersion(t, "lib-a", "1.2.3", h.lookup("lib-a", "1.2.3").ByVersion[0], core.Complete, "GHSA-0001")

	h.bucket.mu.Lock()
	h.bucket.records["GHSA-0001"] = fixture[2].json
	h.bucket.rows = append(h.bucket.rows, csvRow{"2026-11-02T00:00:05Z", "GHSA-0001"})
	h.bucket.mu.Unlock()
	if res := h.sync(); res.Written["older"] != 1 {
		t.Errorf("poll wrote %v, want the older body skipped", res.Written)
	}
	wantVersion(t, "lib-a", "1.2.3", h.lookup("lib-a", "1.2.3").ByVersion[0], core.Complete, "GHSA-0001")
}

// An update so broken that no package name can be read still marks the packages that the
// record's stored ranges name.
func TestUnreadableUpdateMarksKnownPackages(t *testing.T) {
	h := loaded(t)
	wantVersion(t, "lib-a", "1.5.0", h.lookup("lib-a", "1.5.0").ByVersion[0], core.Complete)
	h.bucket.publish(t, false, struct{ id, json string }{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-02T00:00:00Z","affected":[{"pa`})
	h.sync()
	wantVersion(t, "lib-a", "1.5.0", h.lookup("lib-a", "1.5.0").ByVersion[0], core.Unparseable)
	wantVersion(t, "lib-a", "1.0.0", h.lookup("lib-a", "1.0.0").ByVersion[0], core.Unparseable, "GHSA-0001")
}

// While a poll's writes are part done, Lookup reports Stale with what it knows, and a fetch
// error stops the poll before it writes anything.
func TestPartPollIsStale(t *testing.T) {
	h := loaded(t)
	var recs []struct{ id, json string }
	for i := range chunk + 10 {
		id := fmt.Sprintf("GHSA-9%04d", i)
		recs = append(recs, struct{ id, json string }{id, fmt.Sprintf(`{"id":%q,"modified":"2026-11-02T00:00:00Z",
			"affected":[{"package":{"ecosystem":"npm","name":"filler-%d"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`, id, i)})
	}
	h.bucket.publish(t, false, recs...)
	var during []core.VersionFindings
	h.afterWrite = func() {
		if during == nil {
			during = h.lookup("evil-pkg", "1.0.0").ByVersion
		}
	}
	h.sync()
	h.afterWrite = nil
	wantVersion(t, "evil-pkg", "1.0.0", during[0], core.Stale, "MAL-2026-0001")
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")

	h.bucket.publish(t, false, poll1[0])
	h.bucket.mu.Lock()
	h.bucket.records["GHSA-0008"] = "500"
	h.bucket.rows = append(h.bucket.rows, csvRow{"2026-11-02T00:00:00.5Z", "GHSA-0008"})
	h.bucket.mu.Unlock()
	if _, err := h.src.Sync(context.Background()); err == nil {
		t.Fatal("Sync succeeded with a record answering 500")
	}
	wantVersion(t, "lib-c", "1.0.0", h.lookup("lib-c", "1.0.0").ByVersion[0], core.Complete, "GHSA-0006")
}

// An undated defective update keeps the record's newest revision, so a stale cached body fetched
// after it cannot clear the defect.
func TestUndatedDefectKeepsTheRevision(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, false, struct{ id, json string }{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-02T00:00:00Z",
		"affected":[{"package":{"ecosystem":"npm","name":"lib-a"},"ranges":[{"type":"SEMVER","events":[{"fixed":"1.2.4"}]}]}]}`})
	h.sync()
	h.bucket.publish(t, false, struct{ id, json string }{"GHSA-0001", `{"id":"GHSA-0001","modified":"2026-11-02T00:00:01Z","affected":[{"pa`})
	h.sync()
	h.bucket.mu.Lock()
	h.bucket.records["GHSA-0001"] = fixture[2].json
	h.bucket.rows = append(h.bucket.rows, csvRow{"2026-11-02T00:00:02Z", "GHSA-0001"})
	h.bucket.mu.Unlock()
	h.sync()
	wantVersion(t, "lib-a", "1.5.0", h.lookup("lib-a", "1.5.0").ByVersion[0], core.Unparseable)
}

// A poll whose list holds more than maxPollFetch changes loads the export instead, and that
// load sweeps a record the export no longer holds.
func TestPollWithTooManyChangesReloads(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, true, fixture[1:]...)
	h.bucket.mu.Lock()
	for i := range maxPollFetch + 1 {
		h.bucket.rows = append(h.bucket.rows, csvRow{"2026-11-02T00:00:00Z", fmt.Sprintf("MAL-2026-2%04d", i)})
	}
	h.bucket.mu.Unlock()
	h.bucket.takeHits()
	res := h.sync()
	if !res.Bulk || res.Written["swept"] != 1 || res.Fetched != 0 {
		t.Errorf("poll with %d changes: %+v, want a bulk load that sweeps MAL-2026-0001", maxPollFetch+1, res)
	}
	if got := h.bucket.takeHits(); !slices.Equal(got, []string{"modified_id.csv", "all.zip"}) {
		t.Errorf("requested %v, want the list and then all.zip", got)
	}
	wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete)
}

func TestLookupBatchMatchesLookup(t *testing.T) {
	query := func(name, version string) findings.BatchQuery {
		return findings.BatchQuery{Package: core.PackageRef{Ecosystem: core.NPM, Name: name}, Versions: []core.VersionRef{{Version: version}}}
	}
	qs := []findings.BatchQuery{query("typo-pkg", "1.0.0"), query("typo-pkg", "2.0.0"), query("broken-pkg", "1.0.0"), query("nextish", "14.0.0")}
	for i := 0; i < 200; i++ {
		qs = append(qs, query(fmt.Sprintf("absent-%d", i), "1.0.0"))
	}
	qs = append(qs, query("typo-pkg", "1.0.1"), query("lib-a", "1.0.0"))
	fresh, stale := loaded(t), loaded(t)
	stale.now = stale.now.Add(DefaultMaxDataAge + time.Second)
	for _, h := range []*harness{newHarness(t), fresh, stale} {
		got, err := h.src.LookupBatch(t.Context(), qs)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(qs) {
			t.Fatalf("got %d sets for %d queries", len(got), len(qs))
		}
		for i, q := range qs {
			want := h.lookup(q.Package.Name, q.Versions[0].Version)
			if !reflect.DeepEqual(got[i], want) {
				t.Fatalf("query %d %+v: got %+v, want %+v", i, q, got[i], want)
			}
		}
	}
}

// malRecord is a malware record that affects every version of pkg.
func malRecord(id, modified, pkg string) struct{ id, json string } {
	return struct{ id, json string }{id, fmt.Sprintf(`{"id":%q,"modified":%q,"summary":"Malicious code in %s (npm)",
		"affected":[{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`, id, modified, pkg, pkg)}
}

// future is a modified time far after the harness clock.
const future = "2099-01-01T00:00:00Z"

func (h *harness) state() state {
	h.t.Helper()
	st, err := h.src.state(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

func (h *harness) storedModified(id string) time.Time {
	h.t.Helper()
	var ns int64
	err := h.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(storedNewest, string(h.src.eco), id).Scan(&ns)
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return unixTime(ns)
}

// A record listed with a time after the clock is taken in, and neither the cursor nor the
// stored revision moves past the sync's start, so records published after it still arrive.
// Each later poll fetches the future-dated record again, and nothing else.
func TestFutureListedTimeDoesNotFreezePolls(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, false, malRecord("MAL-2026-0100", future, "future-pkg"))
	start := h.now
	h.sync()
	wantVersion(t, "future-pkg", "1.0.0", h.lookup("future-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0100")
	if st := h.state(); st.cursor.After(start) {
		t.Errorf("cursor %v is after the sync's start %v", st.cursor, start)
	}
	if at := h.storedModified("MAL-2026-0100"); at.After(start) {
		t.Errorf("stored modified %v is after the sync's start %v", at, start)
	}

	h.now = h.now.Add(time.Hour)
	h.bucket.takeHits()
	h.bucket.publish(t, false, malRecord("MAL-2026-0101", "2026-11-03T00:30:00Z", "later-pkg"))
	h.sync()
	wantVersion(t, "later-pkg", "1.0.0", h.lookup("later-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0101")
	if got := h.bucket.takeHits(); !slices.Equal(got, []string{"modified_id.csv", "MAL-2026-0100.json", "MAL-2026-0101.json"}) {
		t.Errorf("second poll requested %v, want the list, the future-dated record and the new one", got)
	}
	if st := h.state(); !st.cursor.Equal(parseTime("2026-11-03T00:30:00Z")) {
		t.Errorf("cursor %v, want the newest listed time not after the clock", st.cursor)
	}

	h.now = h.now.Add(time.Hour)
	h.sync()
	if got := h.bucket.takeHits(); !slices.Equal(got, []string{"modified_id.csv", "MAL-2026-0100.json"}) {
		t.Errorf("third poll requested %v, want only the list and the future-dated record", got)
	}
}

// An honest later revision of a record that was first dated in the future replaces it.
func TestLaterRevisionReplacesFutureDatedRecord(t *testing.T) {
	h := loaded(t)
	h.bucket.publish(t, false, malRecord("MAL-2026-0100", future, "future-pkg"))
	h.sync()
	h.now = h.now.Add(time.Hour)
	h.bucket.publish(t, false, malRecord("MAL-2026-0100", "2026-11-03T00:30:00Z", "fixed-pkg"))
	if res := h.sync(); res.Written["older"] != 0 {
		t.Errorf("poll wrote %v, want the revision taken in", res.Written)
	}
	wantVersion(t, "fixed-pkg", "1.0.0", h.lookup("fixed-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0100")
	wantVersion(t, "future-pkg", "1.0.0", h.lookup("future-pkg", "1.0.0").ByVersion[0], core.Complete)
}

// A bulk load takes in a future-dated record without moving the cursor past the export's newest
// honest time, so a record that the list names later, dated before the load, is still fetched.
func TestLoadWithFutureDatedRecord(t *testing.T) {
	h := newHarness(t)
	h.bucket.publish(t, true, append(slices.Clone(fixture), malRecord("MAL-2026-0100", future, "future-pkg"))...)
	if res := h.sync(); !res.Bulk {
		t.Fatalf("first sync %+v, want a bulk load", res)
	}
	wantVersion(t, "future-pkg", "1.0.0", h.lookup("future-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0100")
	if st := h.state(); !st.cursor.Equal(parseTime("2026-11-01T00:00:05.15Z")) {
		t.Errorf("cursor %v, want the newest modified time not after the clock", st.cursor)
	}
	if at := h.storedModified("MAL-2026-0100"); at.After(h.now) {
		t.Errorf("stored modified %v is after the sync's start %v", at, h.now)
	}

	h.now = h.now.Add(time.Hour)
	h.bucket.publish(t, false, malRecord("MAL-2026-0101", "2026-11-02T12:00:00Z", "later-pkg"),
		malRecord("MAL-2026-0100", "2026-11-03T00:30:00Z", "fixed-pkg"))
	h.sync()
	wantVersion(t, "later-pkg", "1.0.0", h.lookup("later-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0101")
	wantVersion(t, "fixed-pkg", "1.0.0", h.lookup("fixed-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0100")
}

// A database whose cursor and a record's revision an older version stored in the future heals
// on the next sync: a bulk load fetches what the frozen polls skipped and replaces the record.
func TestFutureCursorHealsWithALoad(t *testing.T) {
	h := loaded(t)
	ns := parseTime(future).UnixNano()
	err := h.db.Write(context.Background(), func(tx store.Tx) error {
		if _, err := tx.Exec(`UPDATE osv_state SET cursor = ?`, ns); err != nil {
			return err
		}
		_, err := tx.Exec(`UPDATE osv_advisory SET modified = ? WHERE id = 'MAL-2026-0001'`, ns)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	recs := slices.Clone(fixture)
	recs[0] = malRecord("MAL-2026-0001", "2026-11-02T00:00:00Z", "evil-renamed")
	recs = append(recs, malRecord("MAL-2026-0101", "2026-11-02T12:00:00Z", "later-pkg"))
	h.bucket.publish(t, true, recs...)
	if res := h.sync(); !res.Bulk {
		t.Errorf("sync after a future cursor %+v, want a bulk load", res)
	}
	wantVersion(t, "later-pkg", "1.0.0", h.lookup("later-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0101")
	wantVersion(t, "evil-renamed", "1.0.0", h.lookup("evil-renamed", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")
	if st := h.state(); st.cursor.After(h.now) {
		t.Errorf("cursor %v is still after the clock %v", st.cursor, h.now)
	}
	if res := h.sync(); res.Bulk {
		t.Errorf("sync after the healing load %+v, want a poll", res)
	}
}

// stallServer serves the harness bucket, except that name stalls: before its headers, or after
// the first bytes of its body, which are prefix.
func stallServer(t *testing.T, h *harness, name, prefix string, afterHeaders bool) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/"+name) {
			h.bucket.ServeHTTP(w, r)
			return
		}
		if afterHeaders {
			w.Header().Set("Content-Length", "1000000")
			io.WriteString(w, prefix)
			w.(http.Flusher).Flush()
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	h.src.cfg.BaseURL, h.src.cfg.Client = srv.URL, srv.Client()
}

// A response that stops sending ends the sync with an error that the failure count records,
// and the data stays as it was.
func TestStalledResponseFailsSync(t *testing.T) {
	for _, tc := range []struct {
		name, file, prefix string
		afterHeaders       bool
		loaded             bool
	}{
		{"all.zip body", "all.zip", "PK", true, false},
		{"all.zip headers", "all.zip", "", false, false},
		{"modified_id.csv body", "modified_id.csv", "2026-11-02T00:00:02Z,MAL-2026-0004\n", true, true},
		{"record body", "MAL-2026-0004.json", "{", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.bucket.publish(t, true, fixture...)
			if tc.loaded {
				h.sync()
				h.bucket.publish(t, false, poll1...)
			}
			stallServer(t, h, tc.file, tc.prefix, tc.afterHeaders)
			h.src.lim.stall = 200 * time.Millisecond
			before := h.src.failedAttempts.Value()
			done := make(chan error, 1)
			go func() {
				_, err := h.src.Sync(context.Background())
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "200ms") {
					t.Errorf("Sync returned %v, want an error that names the stall", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("Sync still running 10 s after its response stalled")
			}
			if got := h.src.failedAttempts.Value() - before; got != 1 {
				t.Errorf("failed attempts rose by %d, want 1", got)
			}
			want := core.Unavailable
			if tc.loaded {
				want = core.Complete
			}
			wantVersion(t, "newmal", "1.0.0", h.lookup("newmal", "1.0.0").ByVersion[0], want)
		})
	}
}

// An all.zip over the download limit fails the sync, whether or not it says its length.
func TestOverLimitDownloadFailsSync(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		h := newHarness(t)
		h.bucket.publish(t, true, fixture...)
		if chunked {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				h.bucket.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			h.src.cfg.BaseURL, h.src.cfg.Client = srv.URL, srv.Client()
		}
		h.src.lim.download = int64(len(h.bucket.zip)) - 1
		before := h.src.failedAttempts.Value()
		if _, err := h.src.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Errorf("chunked %v: Sync returned %v, want an error over the download limit", chunked, err)
		}
		if h.src.failedAttempts.Value() != before+1 {
			t.Errorf("chunked %v: failed attempts did not rise", chunked)
		}
		wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Unavailable)
		h.src.lim.download = maxDownload
		h.sync()
		wantVersion(t, "evil-pkg", "1.0.0", h.lookup("evil-pkg", "1.0.0").ByVersion[0], core.Complete, "MAL-2026-0001")
	}
}

// An export with more files than the limit, or a list with more rows, fails the sync rather
// than being cut short.
func TestOverLimitExportAndListFailSync(t *testing.T) {
	h := newHarness(t)
	h.bucket.publish(t, true, fixture...)
	h.src.lim.entries = len(fixture) - 1
	if _, err := h.src.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("load of %d files over a limit of %d returned %v", len(fixture), h.src.lim.entries, err)
	}
	if n := h.count("osv_advisory"); n != 0 {
		t.Errorf("a load over the file limit stored %d advisories", n)
	}
	h.src.lim.entries = maxEntries
	h.sync()

	h.bucket.publish(t, false, poll1...)
	h.src.lim.listRows = 3
	if _, err := h.src.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("poll of a list over a limit of 3 rows returned %v", err)
	}
	wantVersion(t, "newmal", "1.0.0", h.lookup("newmal", "1.0.0").ByVersion[0], core.Complete)
	h.now = h.now.Add(DefaultMaxDataAge + time.Second)
	wantVersion(t, "newmal", "1.0.0", h.lookup("newmal", "1.0.0").ByVersion[0], core.Stale)
}

// With no Client, New bounds each step before the body and sets no deadline on a whole request.
func TestDefaultClientTimeouts(t *testing.T) {
	db, err := store.Open(context.Background(), store.Config{Path: filepath.Join(t.TempDir(), "decant.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	src, err := New(context.Background(), db, Config{Ecosystem: core.NPM})
	if err != nil {
		t.Fatal(err)
	}
	c := src.cfg.Client
	tr, ok := c.Transport.(*http.Transport)
	if c == http.DefaultClient || !ok || c.Timeout != 0 || tr.ResponseHeaderTimeout <= 0 || tr.TLSHandshakeTimeout <= 0 || tr.DialContext == nil {
		t.Errorf("default client %+v with transport %+v, want header, handshake and dial timeouts and no overall timeout", c, c.Transport)
	}
}

// An affected package whose ecosystem carries a suffix, as the OSV schema allows, is kept, and so
// is the package name of such a defective record.
func TestSuffixedEcosystem(t *testing.T) {
	r := parseRecord([]byte(`{"id":"GHSA-0031","modified":"2026-11-01T00:00:00Z","affected":[
		{"package":{"ecosystem":"Maven:https://maven.google.com","name":"com.example:lib"},"versions":["1.0.0"]},
		{"package":{"ecosystem":"Mavenish","name":"com.example:other"},"versions":["1.0.0"]},
		{"package":{"ecosystem":"npm","name":"com.example:npm"},"versions":["1.0.0"]}]}`), "GHSA-0031", "Maven")
	if r.defect != "" || len(r.affected) != 1 || r.affected[0].pkg != "com.example:lib" {
		t.Errorf("parsed %+v, want only com.example:lib", r)
	}
	r = parseRecord([]byte(`{"id":"GHSA-0032","modified":"2026-11-01T00:00:00Z","affected":[
		{"package":{"ecosystem":"Maven:https://maven.google.com","name":"com.example:lib"},"ranges":[{"type":"DATES"}]}]}`), "GHSA-0032", "Maven")
	if r.defect == "" || len(r.affected) != 1 || r.affected[0].pkg != "com.example:lib" {
		t.Errorf("parsed %+v, want a defect that names com.example:lib", r)
	}
}

// TestLookupBatchPreservesPerPackageState verifies that cached packages and earlier SQL chunks
// keep the osv_state generation from when their advisories were read, even if a sync advances
// osv_state before a later chunk runs.
func TestLookupBatchPreservesPerPackageState(t *testing.T) {
	h := newHarness(t)
	h.bucket.publish(t, true, fixture...)
	h.sync()

	// Pre-populate cleanpkg in cache at g1, then advance osv_state in SQLite directly to g2
	// with a new advisory on cleanpkg (simulating a sync committing between cache read and SQL chunk).
	clean := h.lookup("cleanpkg", "1.0.0")
	if len(clean.ByVersion[0].Findings) != 0 {
		t.Fatalf("warm lookup: gen %d findings %v", clean.Gen, clean.ByVersion[0].Findings)
	}
	g1 := clean.Gen
	g2 := g1 + 1
	if err := h.db.Write(context.Background(), func(tx store.Tx) error {
		if _, err := tx.Exec(`UPDATE osv_state SET gen = ? WHERE ecosystem = 'npm'`, g2); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO osv_advisory (ecosystem, id, modified, summary, aliases, class, severity)
			VALUES ('npm', 'MAL-2026-9999', 1, 'mal', '[]', 'malware', 'critical')`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO osv_affected (ecosystem, advisory_id, package, versions)
			VALUES ('npm', 'MAL-2026-9999', 'cleanpkg', '{"versions":["1.0.0"]}')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	qs := []findings.BatchQuery{
		{Package: core.PackageRef{Ecosystem: core.NPM, Name: "cleanpkg"}, Versions: []core.VersionRef{{Version: "1.0.0"}}},
		{Package: core.PackageRef{Ecosystem: core.NPM, Name: "uncachedpkg"}, Versions: []core.VersionRef{{Version: "1.0.0"}}},
	}
	res, err := h.src.LookupBatch(context.Background(), qs)
	if err != nil {
		t.Fatal(err)
	}
	// Persisted osv_state validation detects g2 immediately and fetches fresh advisories.
	if res[0].Gen != g2 || len(res[0].ByVersion[0].Findings) != 1 || res[0].ByVersion[0].Findings[0].ID != "MAL-2026-9999" || res[1].Gen != g2 {
		t.Errorf("got [gen=%d findings=%+v, gen=%d], want [gen=%d MAL-2026-9999, gen=%d]",
			res[0].Gen, res[0].ByVersion[0].Findings, res[1].Gen, g2, g2)
	}
}

// TestCacheInvalidatesAcrossSecondDBHandle verifies that a sync committed through a second
// store.Open handle against the same SQLite file invalidates cached clean findings on the first.
func TestCacheInvalidatesAcrossSecondDBHandle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "shared.db")
	dbA, err := store.Open(ctx, store.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbA.Close() })
	dbB, err := store.Open(ctx, store.Config{Path: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbB.Close() })

	b := &bucket{}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	now := parseTime("2026-11-01T12:00:00Z")
	newSrc := func(db *store.DB) *Source {
		s, err := New(ctx, db, Config{
			Ecosystem: core.NPM,
			BaseURL:   srv.URL,
			Client:    srv.Client(),
			Now:       func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	srcA := newSrc(dbA)
	srcB := newSrc(dbB)

	b.publish(t, true, fixture...)
	if _, err := srcA.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	pkg := core.PackageRef{Ecosystem: core.NPM, Name: "newmal"}
	vs := []core.VersionRef{{Version: "1.0.0"}}
	// Warm srcA's cache with clean newmal@1.0.0.
	fs, err := srcA.Lookup(ctx, pkg, vs)
	if err != nil || len(fs.ByVersion[0].Findings) != 0 {
		t.Fatalf("warm Lookup on A: %+v, %v", fs, err)
	}

	// Sync poll1 (which adds MAL-2026-0004 for newmal) via the second handle B.
	b.publish(t, false, poll1...)
	if _, err := srcB.Sync(ctx); err != nil {
		t.Fatal(err)
	}

	// Both Lookup and LookupBatch on handle A must see MAL-2026-0004 immediately.
	fsA, err := srcA.Lookup(ctx, pkg, vs)
	if err != nil {
		t.Fatal(err)
	}
	wantVersion(t, "newmal", "1.0.0", fsA.ByVersion[0], core.Complete, "MAL-2026-0004")

	batchA, err := srcA.LookupBatch(ctx, []findings.BatchQuery{{Package: pkg, Versions: vs}})
	if err != nil {
		t.Fatal(err)
	}
	wantVersion(t, "newmal", "1.0.0", batchA[0].ByVersion[0], core.Complete, "MAL-2026-0004")
}

// TestLookupBatchMixedHitMatchesEachQueryOnce verifies that a cache miss late in a batch does
// not match the cached prefix twice.
func TestLookupBatchMixedHitMatchesEachQueryOnce(t *testing.T) {
	h := newHarness(t)
	h.bucket.publish(t, true, fixture...)
	h.sync()

	const n = 200
	warm := make([]findings.BatchQuery, n-1)
	for i := range warm {
		warm[i] = findings.BatchQuery{
			Package:  core.PackageRef{Ecosystem: core.NPM, Name: fmt.Sprintf("warm-%03d", i)},
			Versions: []core.VersionRef{{Version: "1.0.0"}},
		}
	}
	if _, err := h.src.LookupBatch(context.Background(), warm); err != nil {
		t.Fatal(err)
	}

	var nowCalls int
	origNow := h.src.cfg.Now
	h.src.cfg.Now = func() time.Time {
		nowCalls++
		return origNow()
	}

	mixed := append(slices.Clone(warm), findings.BatchQuery{
		Package:  core.PackageRef{Ecosystem: core.NPM, Name: "cold-last"},
		Versions: []core.VersionRef{{Version: "1.0.0"}},
	})
	res, err := h.src.LookupBatch(context.Background(), mixed)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != n || nowCalls != n {
		t.Errorf("got %d results with %d Now calls, want %d and %d", len(res), nowCalls, n, n)
	}
}
