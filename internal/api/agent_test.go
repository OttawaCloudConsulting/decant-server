// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/scan"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type agentFixture struct {
	db          *store.DB
	pol         *policy.Service
	coverage    *findings.Coverage
	site, check http.Handler
	writes      atomic.Int64
	feed        map[core.Ecosystem]core.DataState
	high        core.Finding
	dir         string
}

func (f *agentFixture) Identify(context.Context, core.PresentedCredential, netip.AddrPort, []string, core.RepoID) (core.Consumer, error) {
	return core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous}, nil
}

func (f *agentFixture) Lookup(ctx context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i].State = f.feed[p.Ecosystem]
		if v.Version == "1.0.0" || v.Version == "v1.0.0" {
			fs.ByVersion[i].Findings = []core.Finding{f.high}
		}
	}
	return fs, ctx.Err()
}

func newAgent(t *testing.T, options DesktopOptions) *agentFixture {
	t.Helper()
	ctx := t.Context()
	f := &agentFixture{dir: t.TempDir(), high: finding("GHSA-high", core.Vulnerability, core.SeverityHigh), feed: map[core.Ecosystem]core.DataState{
		core.NPM: core.Complete, core.PyPI: core.Stale, core.Maven: core.Unavailable, core.NuGet: core.Complete, core.Go: core.Complete, core.RubyGems: core.Complete, core.Cargo: core.Complete, core.Composer: core.Complete,
	}}
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(f.dir, "check.db"), OnWrite: func(time.Duration) { f.writes.Add(1) }})
	if err != nil {
		t.Fatal(err)
	}
	f.db = db
	t.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	ids, err := identity.New(ctx, db, rec, identity.Config{})
	if err != nil {
		t.Fatal(err)
	}
	repos := map[core.RepoID]core.Ecosystem{"npm": core.NPM, "pypi": core.PyPI, "maven": core.Maven, "nuget": core.NuGet, "go": core.Go, "rubygems": core.RubyGems, "cargo": core.Cargo, "composer": core.Composer, "images": core.OCI}
	f.pol, err = policy.New(ctx, db, rec, policy.Config{Repos: repos})
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := scan.New(ctx, db, f.dir, func(context.Context, scan.Image, string, int64) (io.ReadCloser, error) {
		t.Error("unexpected image fetch")
		return nil, io.ErrUnexpectedEOF
	})
	if err != nil {
		t.Fatal(err)
	}
	f.coverage, err = findings.NewCoverage(ctx, db, scanner)
	if err != nil {
		t.Fatal(err)
	}
	for _, eco := range repos {
		old := findings.For(eco)
		t.Cleanup(func() { findings.Register(eco, old) })
		if eco == core.OCI {
			findings.Register(eco, f.coverage)
		} else {
			findings.Register(eco, f)
		}
	}
	f.site = NewDesktop(db, ids, f.pol, nil, repos, "", options)
	f.check = NewAgentCheck(report.New(db, ids, f.pol, repos), f.coverage, f, options)
	return f
}

func (f *agentFixture) post(t *testing.T, body string, status int) AgentCheckResponse {
	t.Helper()
	before := f.writes.Load()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", AgentCheckPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	f.check.ServeHTTP(w, r)
	if w.Code != status || strings.Contains(w.Body.String(), "user:token") || strings.Contains(w.Body.String(), "private.example") {
		t.Fatalf("POST %.100s: %d %.500s", body, w.Code, w.Body)
	}
	if f.writes.Load() != before {
		t.Fatal("check wrote to the database")
	}
	var out AgentCheckResponse
	if status == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.SchemaVersion != 1 || out.GeneratedAt.IsZero() || out.Versions == nil || out.Skipped == nil || !strings.Contains(w.Body.String(), `"skipped_omitted":`) {
			t.Fatalf("response: %.500s, %v", w.Body, err)
		}
	}
	return out
}

func agentBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *agentFixture) reportOnly(t *testing.T, repo core.RepoID) {
	t.Helper()
	s := f.pol.Current()
	settings := s.Settings()
	settings.ReportOnly[repo] = true
	if err := f.pol.PutSettings(t.Context(), identity.Actor{ID: "desktop"}, s.Gen(), settings); err != nil {
		t.Fatal(err)
	}
}

func TestAgentPackageParity(t *testing.T) {
	f := newAgent(t, DesktopOptions{})
	const bom = `{"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/%40org/pad@1.0.0"},{"purl":"pkg:pypi/Six_Test@1.0.0"},{"purl":"pkg:maven/org/acme@1.0.0"},{"purl":"pkg:nuget/Test@1.0.0"},{"purl":"pkg:golang/github.com/Masterminds/goutils@v1.0.0"},{"purl":"pkg:gem/rexml@1.0.0"},{"purl":"pkg:cargo/remove_dir_all@1.0.0"},{"purl":"pkg:composer/psr/log@1.0.0"}]}`
	const versions = `{"versions":[{"ecosystem":"npm","name":"@org/pad","version":"1.0.0"},{"ecosystem":"pypi","name":"Six_Test","version":"1.0.0"},{"ecosystem":"maven","name":"org:acme","version":"1.0.0"},{"ecosystem":"nuget","name":"Test","version":"1.0.0"},{"ecosystem":"go","name":"github.com/Masterminds/goutils","version":"v1.0.0"},{"ecosystem":"rubygems","name":"rexml","version":"1.0.0"},{"ecosystem":"cargo","name":"remove_dir_all","version":"1.0.0"},{"ecosystem":"composer","name":"psr/log","version":"1.0.0"}]}`
	for _, tc := range []struct {
		format   lockfile.Format
		file     string
		explicit bool
		count    int
	}{
		{lockfile.PackageLock, `{"lockfileVersion":3,"packages":{"node_modules/pad":{"version":"1.0.0"}}}`, false, 1},
		{lockfile.Requirements, "six==1.0.0", false, 1},
		{lockfile.CycloneDX, bom, false, 8},
		{lockfile.CycloneDX, bom, true, 8},
	} {
		body := agentBody(t, AgentCheckRequest{Format: &tc.format, Content: &tc.file})
		if tc.explicit {
			body = versions
		}
		got := f.post(t, body, 200)
		w := httptest.NewRecorder()
		f.site.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/check?repository=npm&repository=pypi&repository=maven&repository=nuget&repository=go&repository=rubygems&repository=cargo&repository=composer&format="+string(tc.format), strings.NewReader(tc.file)))
		var want view
		if err := json.Unmarshal(w.Body.Bytes(), &want); err != nil || w.Code != 200 || len(want.Versions) != tc.count || len(got.Versions) != tc.count {
			t.Fatalf("%s: %+v, %d %s %v", tc.format, got, w.Code, w.Body, err)
		}
		for i, v := range got.Versions {
			other := want.Versions[i]
			if string(v.Repo) != other.Repo || v.Package.Name != other.Package.Name || v.Version != other.Version || !reflect.DeepEqual(decoded(t, v.Decision), decoded(t, other.Decision)) {
				t.Errorf("%s: %+v %s differs from %s", tc.format, v.Package, v.Decision, other.Decision)
			}
			if !strings.Contains(string(v.Decision), `"withhold":true`) || !strings.Contains(string(v.Decision), `"fixed_in":["99.0.0"]`) || !strings.Contains(string(v.Decision), `"id":"GHSA-high"`) {
				t.Errorf("missing high block: %s", v.Decision)
			}
		}
	}
	f.reportOnly(t, "npm")
	out := f.post(t, `{"versions":[{"ecosystem":"npm","name":"pad","version":"1.0.0"},{"ecosystem":"maven","name":"a:b","version":"2"}]}`, 200)
	if !reflect.DeepEqual(out.Feeds, map[core.Ecosystem]string{core.NPM: "complete", core.PyPI: "stale", core.Maven: "unavailable", core.NuGet: "complete", core.Go: "complete", core.RubyGems: "complete", core.Cargo: "complete", core.Composer: "complete"}) {
		t.Errorf("feeds: %v", out.Feeds)
	}
	for i, part := range []string{`"effect":"block","enforced":false,"withhold":false`, `"data":"unavailable"`} {
		d := string(out.Versions[i].Decision)
		if !strings.Contains(d, part) || !strings.Contains(d, `"withhold":false`) {
			t.Errorf("unexpected decision %s", d)
		}
	}
}

func TestAgentSanitization(t *testing.T) {
	f := newAgent(t, DesktopOptions{})
	const secret = "https://user:token@private.example/simple"
	f.high.Summary = "\x00\n\u0085" + strings.Repeat("é", 501)
	f.high.URL = "https://user:token@osv.dev/test"
	f.high.Aliases = []string{f.high.URL}
	f.high.Affected.Exact = []string{f.high.URL}
	file := "# ignored\n\nfoo==\\\n1.0.0\nbar>=1\nbaz @ " + secret + "\n--index-url " + secret + "\n"
	out := f.post(t, agentBody(t, map[string]string{"format": "requirements", "content": file}), 200)
	if len(out.Versions) != 1 || len(out.Skipped) != 3 || out.Skipped[0].Entry != "line 5" || !strings.Contains(out.Skipped[2].Reason, "pip option") {
		t.Fatalf("requirements: %+v", out)
	}
	var d struct {
		Findings []struct{ Summary, URL string }
	}
	if err := json.Unmarshal(out.Versions[0].Decision, &d); err != nil || len(d.Findings) != 1 || d.Findings[0].Summary != strings.Repeat("é", 500) || !utf8.ValidString(d.Findings[0].Summary) || d.Findings[0].URL != "https://osv.dev/test" {
		t.Fatalf("finding: %+v, %v", d, err)
	}
	if !strings.Contains(f.high.Aliases[0], "user:token") {
		t.Fatal("mutated shared findings")
	}
	f.post(t, `{"format":"https://user:token@private.example","content":"x"}`, 400)
	f.post(t, `{"format":"cyclonedx","content":"{\"bomFormat\":\"https://user:token@private.example\"}"}`, 400)
	f.post(t, `{"versions":[{"ecosystem":"npm","name":"pad","version":"https://user:token@private.example"}]}`, 200)
	f.post(t, agentBody(t, map[string]string{"format": "package-lock", "content": `{"lockfileVersion":3,"packages":{"private.example":{"link":true},"node_modules/pad":{"version":"1.0.0","resolved":"git+https://user:token@private.example"}}}`}), 200)
}

func TestAgentBounds(t *testing.T) {
	f := newAgent(t, DesktopOptions{})
	for _, body := range []string{`{}`, `[]`, `{"versions":`, `{"versions":[]}{}`, `{"versions":null}`, `{"format":"requirements"}`, `{"format":"requirements","content":"","versions":[]}`, `{"versions":[],"format":null}`, `{"versions":[],"versions":[]}`, `{"versions":[],"extra":1}`, `{"format":"bad","content":"x"}`, `{"format":"package-lock","content":"x"}`} {
		f.post(t, body, 400)
	}
	f.post(t, `{"versions":[]}`, 200)
	for _, length := range []int64{maxCheckBody + 1, -1} {
		r := httptest.NewRequest("POST", AgentCheckPath, strings.NewReader(strings.Repeat(" ", maxCheckBody+1)))
		r.ContentLength = length
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.check.ServeHTTP(w, r)
		if w.Code != 413 {
			t.Errorf("length %d: %d", length, w.Code)
		}
	}
	file := func(line string, n int) string {
		return agentBody(t, map[string]string{"format": "requirements", "content": strings.Repeat(line+"\n", n)})
	}
	list := func(item string, n int) string { return `{"versions":[` + strings.Repeat(item+",", n-1) + item + "]}" }
	f.post(t, file("a==1", lockfile.MaxEntries+1), 400)
	f.post(t, list(`{"ecosystem":"npm","name":"a","version":"1"}`, lockfile.MaxEntries+1), 400)
	for _, body := range []string{file("a>1", lockfile.MaxSkipped+7), list(`{"ecosystem":"oci","name":"a","digest":"bad"}`, lockfile.MaxSkipped+7)} {
		out := f.post(t, body, 200)
		if len(out.Skipped) != lockfile.MaxSkipped || out.SkippedOmitted != 7 {
			t.Errorf("skipped %d, omitted %d", len(out.Skipped), out.SkippedOmitted)
		}
	}
	src, err := osv.New(t.Context(), f.db, osv.Config{Ecosystem: core.NPM})
	if err != nil {
		t.Fatal(err)
	}
	findings.Register(core.NPM, src)
	vs := make([]AgentVersion, 1000)
	for i := range vs {
		vs[i] = AgentVersion{Ecosystem: core.NPM, Name: fmt.Sprintf("pkg-%d", i), Version: "1.0.0"}
	}
	body := agentBody(t, AgentCheckRequest{Versions: vs})
	start := time.Now()
	if out := f.post(t, body, 200); len(out.Versions) != 1000 || time.Since(start) >= readDeadline {
		t.Errorf("%d versions in %v", len(out.Versions), time.Since(start))
	}
}

func TestAgentSlowUpload(t *testing.T) {
	f := newAgent(t, DesktopOptions{})
	shorten(t, &checkReadTimeout, 100*time.Millisecond)
	shorten(t, &bodyReadTimeout, 100*time.Millisecond)
	s := httptest.NewServer(f.check)
	defer s.Close()
	c, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{", AgentCheckPath)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("slow body: %s", resp.Status)
	}
}

func imageDigest(ch string) string { return "sha256:" + strings.Repeat(ch, 64) }

func (f *agentFixture) images(t *testing.T, digests ...string) AgentCheckResponse {
	t.Helper()
	var vs []AgentVersion
	for _, d := range digests {
		vs = append(vs, AgentVersion{Ecosystem: core.OCI, Name: "alpine", Digest: d})
	}
	out := f.post(t, agentBody(t, AgentCheckRequest{Versions: vs}), 200)
	for _, v := range out.Versions {
		if v.Package.Name != "library/alpine" || v.Repo != "images" || !strings.Contains(string(v.Decision), `"digest":"`+v.Version+`"`) {
			t.Fatalf("wrong image: %+v %s", v, v.Decision)
		}
	}
	return out
}

func (f *agentFixture) storeScan(t *testing.T, digest string, revision time.Time, fs ...core.Finding) {
	t.Helper()
	b := []byte(agentBody(t, fs))
	if fs == nil {
		b = nil
	}
	err := f.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO scan_image (digest,repo,name,manifest,result_revision,findings) VALUES (?, 'images','library/alpine',x'',?,?)`, digest, revision.UnixNano(), b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAgentScannerStates(t *testing.T) {
	for _, state := range []string{"disabled", "active", "stale", "unavailable"} {
		t.Run(state, func(t *testing.T) {
			var options DesktopOptions
			if state != "disabled" {
				options.ScanStatus = func() string { return state }
			}
			f := newAgent(t, options)
			f.storeScan(t, imageDigest("a"), time.Now())
			// Missing scans must not consult pull history, even for an unknown index.
			if err := f.db.Write(t.Context(), func(tx store.Tx) error {
				_, err := tx.Exec("ALTER TABLE audit_pulled RENAME TO inaccessible_history")
				return err
			}); err != nil {
				t.Fatal(err)
			}
			out := f.images(t, imageDigest("a"), imageDigest("b"), "sha256:invalid")
			if out.Scanner != state || len(out.Versions) != 2 || len(out.Skipped) != 1 || !strings.Contains(out.Skipped[0].Reason, "digest") {
				t.Fatalf("%+v", out)
			}
			for _, v := range out.Versions {
				if !strings.Contains(string(v.Decision), `"data":"pending"`) {
					t.Errorf("missing scan %s: %s", v.Version, v.Decision)
				}
			}
		})
	}
}

func TestAgentScannedManifest(t *testing.T) {
	f := newAgent(t, DesktopOptions{})
	now := time.Now().UTC()
	if err := os.Mkdir(filepath.Join(f.dir, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	meta := agentBody(t, map[string]time.Time{"UpdatedAt": now, "NextUpdate": now.Add(time.Hour)})
	if err := os.WriteFile(filepath.Join(f.dir, "db", "metadata.json"), []byte(meta), 0600); err != nil {
		t.Fatal(err)
	}
	f.storeScan(t, imageDigest("a"), now, f.high)
	f.storeScan(t, imageDigest("b"), now.Add(-time.Hour), f.high)
	out := f.images(t, imageDigest("a"), imageDigest("b"))
	if len(out.Versions) != 2 {
		t.Fatalf("scanned: %+v", out)
	}
	for _, v := range out.Versions {
		want := map[string]string{imageDigest("a"): "complete", imageDigest("b"): "stale"}[v.Version]
		d := string(v.Decision)
		if !strings.Contains(d, `"data":"`+want+`"`) || !strings.Contains(d, `"id":"GHSA-high"`) || !strings.Contains(d, `"withhold":true`) {
			t.Errorf("%s: %s", v.Version, d)
		}
	}
}

func TestAgentIndexChildPolicy(t *testing.T) {
	for _, deny := range []string{imageDigest("a"), imageDigest("b")} {
		f := newAgent(t, DesktopOptions{})
		ctx := t.Context()
		a, b, index := imageDigest("a"), imageDigest("b"), imageDigest("c")
		if err := f.coverage.Track(ctx, index, []string{b, a, b}, true); err != nil {
			t.Fatal(err)
		}
		other := a
		if deny == a {
			other = b
		}
		f.storeScan(t, other, time.Now(), finding("CVE-sibling", core.Vulnerability, core.SeverityLow))
		assertIndex := func(blocked bool, rule core.RuleID) {
			t.Helper()
			out := f.images(t, index)
			if len(out.Versions) != 1 || out.Versions[0].Version != index {
				t.Fatalf("index: %+v", out)
			}
			raw := out.Versions[0].Decision
			var d struct {
				Effect, Reason, Basis, Data string
				Rule                        core.RuleID
				Withhold, Enforced          bool
				Matched                     []struct{ Rule core.RuleID }
			}
			if err := json.Unmarshal(raw, &d); err != nil {
				t.Fatal(err)
			}
			if d.Withhold != blocked || d.Data != "unavailable" || !strings.Contains(string(raw), "CVE-sibling") || d.Rule != rule {
				t.Fatalf("index lost aggregate or wrong policy: %s", raw)
			}
			if blocked && (d.Effect != "block" || !d.Enforced || d.Reason != "rule_block" || d.Basis != "rule" || len(d.Matched) != 1 || d.Matched[0].Rule != rule) {
				t.Errorf("child decision: %s", raw)
			}
			if !blocked && d.Effect == "block" {
				t.Errorf("unexpected child override: %s", raw)
			}
		}
		assertIndex(false, "")
		rule, err := f.pol.PutRule(ctx, identity.Actor{ID: "desktop"}, core.Rule{
			Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NameExact, Value: "library/alpine"}, Versions: core.VersionSet{Exact: []string{deny}}},
			Scope:  core.Scope{Kind: core.ScopeConsumer, ID: string(core.AnonymousID)}, Action: core.Block,
		})
		if err != nil {
			t.Fatal(err)
		}
		assertIndex(true, rule.ID)
		f.reportOnly(t, "images")
		assertIndex(false, "")
		out := f.images(t, index, deny)
		if len(out.Versions) != 2 {
			t.Fatalf("explicit child: %+v", out)
		}
		for _, v := range out.Versions {
			if v.Version == deny && !strings.Contains(string(v.Decision), `"effect":"block","enforced":false,"withhold":false`) {
				t.Errorf("report-only child: %s", v.Decision)
			}
		}
	}
}

func TestAgentReadDeadline(t *testing.T) {
	f := newAgent(t, DesktopOptions{})
	slow := &fakeFindings{}
	slow.slow.Store(true)
	findings.Register(core.NPM, slow)
	start := time.Now()
	f.post(t, `{"versions":[{"ecosystem":"npm","name":"pad","version":"1.0.0"}]}`, 503)
	if elapsed := time.Since(start); elapsed < readDeadline || elapsed > readDeadline+2*time.Second {
		t.Errorf("read timed out after %s", elapsed)
	}
}
