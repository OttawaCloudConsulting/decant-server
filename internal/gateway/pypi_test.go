// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const pypiRepo core.RepoID = "pypi-public"

const pipAccept = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"

const filesOrigin = "https://files.pythonhosted.org/packages/"

type pyFile struct {
	project, version, name string
	body, metadata         []byte
}

func (f pyFile) url() string { return filesOrigin + "4f/2a/" + f.name }

var pyProjects = map[string][]pyFile{}

func init() {
	for _, p := range []struct {
		name     string
		versions []string
	}{{"pad", []string{"1.0.0", "1.1.0"}}, {"other", []string{"2.0.0"}}} {
		for _, v := range p.versions {
			pyProjects[p.name] = append(pyProjects[p.name], pyFile{
				project:  p.name,
				version:  v,
				name:     p.name + "-" + v + "-py3-none-any.whl",
				body:     []byte("PK\x03\x04" + rand.Text()),
				metadata: []byte("Metadata-Version: 2.1\nName: " + p.name + "\nVersion: " + v + "\n"),
			})
		}
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func putPyPI(t *testing.T, dir string) {
	t.Helper()
	for project, files := range pyProjects {
		var versions []string
		var listed []map[string]any
		releases := map[string][]map[string]any{}
		for _, f := range files {
			versions = append(versions, f.version)
			listed = append(listed, map[string]any{
				"filename": f.name, "url": f.url(), "hashes": map[string]string{"sha256": sha256Hex(f.body)},
				"requires-python": ">=3.8", "core-metadata": map[string]string{"sha256": sha256Hex(f.metadata)},
				"size": len(f.body), "upload-time": "2024-01-01T00:00:00.000000Z", "yanked": false,
			})
			releases[f.version] = append(releases[f.version], map[string]any{
				"filename": f.name, "digests": map[string]string{"sha256": sha256Hex(f.body)},
			})
			path := strings.TrimPrefix(f.url(), "https://files.pythonhosted.org")
			put(t, dir, path, f.body)
			put(t, dir, path+".metadata", f.metadata)
		}
		page, err := json.Marshal(map[string]any{
			"meta": map[string]string{"api-version": "1.4"}, "name": project, "versions": versions, "files": listed,
		})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/simple/"+project+"/", nil)
		r.Header.Set("Accept", "application/vnd.pypi.simple.v1+json")
		if err := os.WriteFile(upstream.File(dir, r), page, 0o644); err != nil {
			t.Fatal(err)
		}
		api, err := json.Marshal(map[string]any{"info": map[string]string{"name": project}, "releases": releases})
		if err != nil {
			t.Fatal(err)
		}
		put(t, dir, "/pypi/"+project+"/json", api)
	}
}

type pyFixture struct {
	*fixture
	api   *httptest.Server
	admin string
}

func newPyPIFixture(t *testing.T) *pyFixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, log: &syncBuffer{}, tokens: map[string]string{}, findings: fakeFindings{state: core.Complete}}
	f.dir = t.TempDir()
	putPyPI(t, f.dir)
	h, err := upstream.New(upstream.Config{Dir: f.dir, Log: f.log})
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
	ids, err := identity.New(ctx, f.db, f.rec, identity.Config{BootstrapToken: bootstrapToken, Repos: []core.RepoID{pypiRepo}})
	if err != nil {
		t.Fatal(err)
	}
	adminToken := adminToken(t, ids)
	for _, account := range []string{"ci-a", "ci-b"} {
		if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, core.ConsumerID(account)); err != nil {
			t.Fatal(err)
		}
		_, secret, err := ids.CreateToken(ctx, admin, core.ConsumerID(account), []core.RepoID{pypiRepo})
		if err != nil {
			t.Fatal(err)
		}
		f.tokens[account] = secret
	}
	repos := map[core.RepoID]core.Ecosystem{pypiRepo: core.PyPI}
	f.pol, err = policy.New(ctx, f.db, f.rec, policy.Config{
		Repos:    repos,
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
	files, _ := url.Parse(f.upstream.URL + "/packages/")
	c, err := cache.New(ctx, f.db, cache.Config{
		Repos: []cache.Repo{{ID: pypiRepo, Upstream: up, ArtifactOrigins: map[string]*url.URL{filesOrigin: files}}},
		Blobs: blobs,
		TTL:   time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewServer(gateway.New([]gateway.Repo{{ID: pypiRepo, Adapter: pypi.Adapter{}}}, ids, f.pol, c, f.rec, nil, testPublicURL, nil))
	t.Cleanup(f.srv.Close)
	p := &pyFixture{fixture: f, api: httptest.NewServer(api.New(f.db, ids, f.pol, c, repos, "", nil, nil, api.BugReports{})), admin: adminToken}
	t.Cleanup(p.api.Close)
	return p
}

// bootstrapToken is the bootstrap token of the PyPI fixture.
var bootstrapToken = rand.Text() + rand.Text()

// adminToken bootstraps the local Admin root and returns an api token of theirs, in place of the
// admin token that the fifth slice removed.
func adminToken(t *testing.T, ids *identity.Service) string {
	t.Helper()
	ctx := context.Background()
	if _, err := ids.Bootstrap(ctx, netip.Addr{}, bootstrapToken, "root", rand.Text()); err != nil {
		t.Fatal(err)
	}
	_, secret, err := ids.CreatePersonalToken(ctx, identity.Actor{ID: "root"}, identity.PurposeAPI, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func (p *pyFixture) block(scope core.Scope, name string, versions ...string) {
	p.t.Helper()
	p.pyRule(core.Block, scope, name, versions...)
}

func (p *pyFixture) pyRule(action core.Action, scope core.Scope, name string, versions ...string) {
	p.t.Helper()
	_, err := p.pol.PutRule(context.Background(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.PyPI, Name: core.NameMatch{Kind: core.NameExact, Value: name},
			Versions: core.VersionSet{Exact: versions}},
		Scope:  scope,
		Action: action,
		Reason: "test",
	})
	if err != nil {
		p.t.Fatal(err)
	}
}

func (p *pyFixture) pip(path, account string, kv ...string) response {
	p.t.Helper()
	req, err := http.NewRequest("GET", p.srv.URL+path, nil)
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("__token__:"+p.tokens[account])))
	for i := 0; i+1 < len(kv); i += 2 {
		req.Header.Set(kv[i], kv[i+1])
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		p.t.Fatal(err)
	}
	return response{resp.StatusCode, resp.Header, body}
}

type simplePage struct {
	Versions []string `json:"versions"`
	Files    []struct {
		Filename string `json:"filename"`
		URL      string `json:"url"`
	} `json:"files"`
}

func (p *pyFixture) page(project, account string) (simplePage, response) {
	p.t.Helper()
	r := p.pip("/pypi-public/simple/"+project+"/", account, "Accept", pipAccept)
	if r.status != http.StatusOK {
		p.t.Fatalf("project page %s: status %d: %s", project, r.status, r.body)
	}
	var page simplePage
	if err := json.Unmarshal(r.body, &page); err != nil {
		p.t.Fatal(err)
	}
	return page, r
}

func filePath(f pyFile) string { return "/pypi-public/files/" + f.project + "/" + f.name }

func withoutFileBytes(t *testing.T, r response) {
	t.Helper()
	if len(r.body) >= 1024 || bytes.Contains(r.body, []byte("PK\x03\x04")) {
		t.Errorf("body of %d bytes holds file data: %q", len(r.body), r.body)
	}
}

func TestPyPIWithheldVersionIsAbsentAndAudited(t *testing.T) {
	p := newPyPIFixture(t)
	p.block(everyone, "pad", "1.1.0")
	page, r := p.page("pad", "ci-a")
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/vnd.pypi.simple.v1+json") {
		t.Errorf("Content-Type %q, want PEP 691 JSON", ct)
	}
	if !slices.Equal(page.Versions, []string{"1.0.0"}) {
		t.Errorf("versions = %v, want [1.0.0]", page.Versions)
	}
	if len(page.Files) != 1 || page.Files[0].Filename != "pad-1.0.0-py3-none-any.whl" ||
		page.Files[0].URL != p.srv.URL+"/pypi-public/files/pad/pad-1.0.0-py3-none-any.whl" {
		t.Errorf("files = %+v, want only pad 1.0.0's wheel under the gateway", page.Files)
	}
	d := detail(t, p.one(audit.MetadataFiltered, r))
	if d.Withheld != 1 || d.Listed != 1 || len(d.Groups) != 1 || !slices.Equal(d.Groups[0].Versions, []string{"1.1.0"}) {
		t.Errorf("detail = %+v, want 1.1.0 withheld in one group and 1 listed", d)
	}
}

func TestPyPIMetadataAndFileAreEachDecidedAndAuditedOnce(t *testing.T) {
	p := newPyPIFixture(t)
	f := pyProjects["pad"][0]
	for _, tc := range []struct {
		path string
		want []byte
	}{{filePath(f) + ".metadata", f.metadata}, {filePath(f), f.body}} {
		before := counters(t)
		r := p.pip(tc.path, "ci-a")
		if r.status != http.StatusOK || !bytes.Equal(r.body, tc.want) {
			t.Fatalf("%s: status %d, %d bytes; want 200 and the upstream file", tc.path, r.status, len(r.body))
		}
		if d := counters(t).decide - before.decide; d != 1 {
			t.Errorf("%s made %d Decide calls, want 1", tc.path, d)
		}
		if ev := p.one(audit.ArtifactServed, r); ev.Version != f.version || ev.Package.Name != "pad" {
			t.Errorf("%s: served event for %s %s, want pad %s", tc.path, ev.Package.Name, ev.Version, f.version)
		}
		if n := len(p.eventsOf(audit.ArtifactRefused, r.header.Get(gateway.RequestIDHeader))); n != 0 {
			t.Errorf("%s recorded %d refused events, want 0", tc.path, n)
		}
	}
}

func TestPyPIRefusedFileIsNeverFetched(t *testing.T) {
	p := newPyPIFixture(t)
	p.block(everyone, "pad", "1.1.0")
	f := pyProjects["pad"][1]
	for _, path := range []string{filePath(f) + ".metadata", filePath(f)} {
		r := p.pip(path, "ci-a")
		id := r.header.Get(gateway.RequestIDHeader)
		if want := "?decant-refused=rule_block-" + id; r.status != http.StatusFound || r.header.Get("Location") != want {
			t.Fatalf("%s: status %d, Location %q; want 302 to %q", path, r.status, r.header.Get("Location"), want)
		}
		withoutFileBytes(t, r)
		p.one(audit.ArtifactRefused, r)

		again := p.pip(path+r.header.Get("Location"), "ci-a")
		checkExplainLink(t, again)
		if again.status != http.StatusForbidden || again.header.Get("Location") != "" {
			t.Errorf("%s after the redirect: status %d, Location %q; want a plain 403", path, again.status, again.header.Get("Location"))
		}
		withoutFileBytes(t, again)
		p.one(audit.ArtifactRefused, again)
	}
	if n := p.fetches(f.name) + p.fetches(f.name+".metadata"); n != 0 {
		t.Errorf("upstream got %d requests for the refused file, want 0", n)
	}
	allowed := pyProjects["pad"][0]
	if r := p.pip(filePath(allowed), "ci-a"); r.status != http.StatusOK || p.fetches(allowed.name) != 1 {
		t.Errorf("allowed file: status %d, %d upstream requests; want 200 and 1", r.status, p.fetches(allowed.name))
	}
}

func TestPyPICrossProjectFileIsNotFound(t *testing.T) {
	p := newPyPIFixture(t)
	f := pyProjects["pad"][0]
	cross := "/pypi-public/files/other/" + f.name
	if r := p.pip(cross, "ci-a"); r.status != http.StatusNotFound {
		t.Errorf("cold: %s got %d, want 404", cross, r.status)
	} else {
		withoutFileBytes(t, r)
	}
	if r := p.pip(filePath(f), "ci-a"); r.status != http.StatusOK {
		t.Fatalf("%s: status %d", filePath(f), r.status)
	}
	if r := p.pip(cross, "ci-a"); r.status != http.StatusNotFound {
		t.Errorf("after pad cached the file: %s got %d, want 404", cross, r.status)
	} else {
		withoutFileBytes(t, r)
	}
}

func TestPyPIExplain(t *testing.T) {
	p := newPyPIFixture(t)
	p.block(everyone, "pad", "1.1.0")
	for version, want := range map[string]string{"1.1.0": "block", "1.1": "block", "1.0.0": "allow"} {
		req, _ := http.NewRequest("GET", p.api.URL+"/api/v1/explain?account=ci-a&repository=pypi-public&package=pad&version="+version, nil)
		req.Header.Set("Authorization", "Bearer "+p.admin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Decisions []struct {
				Effect string `json:"effect"`
			} `json:"decisions"`
		}
		err = json.NewDecoder(resp.Body).Decode(&got)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || len(got.Decisions) != 1 || got.Decisions[0].Effect != want {
			t.Errorf("explain pad %s: status %d, %+v, %v; want 200 and one decision to %s", version, resp.StatusCode, got, err, want)
		}
	}
}
