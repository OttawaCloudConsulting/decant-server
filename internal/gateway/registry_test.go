// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/helm"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/scan"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const (
	imageRepo core.RepoID = "images"
	imagePath             = "/v2/images/team/app/"
)

type imageFixture struct {
	*fixture
	token, child, layer string
	// chartToken may pull from the chart repositories, and chartImageToken from those and images.
	chartToken, chartImageToken string
	manifest, blob              []byte
	mux                         *http.ServeMux
}

// newImageFixture builds the registry fixture. Each wrap, in order, wraps its blob store.
func newImageFixture(t *testing.T, wrap ...func(blob.Store) blob.Store) *imageFixture {
	t.Helper()
	ctx := t.Context()
	f := &imageFixture{fixture: &fixture{t: t, db: storetest.Open(t, 5*time.Second)}, mux: http.NewServeMux()}
	mux := f.mux
	f.dir = t.TempDir()
	mux.Handle("GET /stable/", http.StripPrefix("/stable", http.FileServer(http.Dir(f.dir))))
	serve := func(file, kind, ref, media string) (string, []byte) {
		t.Helper()
		body, err := os.ReadFile("../adapter/oci/testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
		if ref == "" {
			ref = digest
		}
		mux.HandleFunc("GET /v2/team/app/"+kind+"/"+ref, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", media)
			w.Header().Set("Docker-Content-Digest", digest)
			w.Write(body)
		})
		return digest, body
	}
	const manifest = "application/vnd.oci.image.manifest.v1+json"
	serve("index.json", "manifests", "latest", "application/vnd.oci.image.index.v1+json")
	serve("manifest-amd64.json", "manifests", "", manifest)
	f.child, f.manifest = serve("manifest-arm64.json", "manifests", "", manifest)
	f.layer, f.blob = serve("layer.tar.gz", "blobs", "", "application/octet-stream")
	f.upstream = httptest.NewServer(mux)
	t.Cleanup(f.upstream.Close)
	up, _ := url.Parse(f.upstream.URL)
	blobs, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })
	var store blob.Store = blobs
	for _, w := range wrap {
		store = w(store)
	}
	f.cache, err = cache.New(ctx, f.db, cache.Config{Repos: []cache.Repo{
		{ID: imageRepo, Upstream: up},
		{ID: "charts", Upstream: up.JoinPath("stable"), ArtifactOrigins: map[string]*url.URL{"https://cdn.example/files/": up.JoinPath("stable")}},
		{ID: "ocicharts", Upstream: up},
	}, Blobs: store, TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	f.rec, err = audit.New(ctx, f.db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.rec.Close)
	f.ids, err = identity.New(ctx, f.db, f.rec, identity.Config{Repos: []core.RepoID{imageRepo, "charts", "ocicharts"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ids.CreateAccount(ctx, admin, "ci-a"); err != nil {
		t.Fatal(err)
	}
	_, secret, err := f.ids.CreateToken(ctx, admin, "ci-a", []core.RepoID{imageRepo})
	if err != nil {
		t.Fatal(err)
	}
	_, f.chartToken, err = f.ids.CreateToken(ctx, admin, "ci-a", []core.RepoID{"charts", "ocicharts"})
	if err != nil {
		t.Fatal(err)
	}
	_, f.chartImageToken, err = f.ids.CreateToken(ctx, admin, "ci-a", []core.RepoID{"charts", "ocicharts", imageRepo})
	if err != nil {
		t.Fatal(err)
	}
	scanner, err := scan.New(ctx, f.db, t.TempDir(), func(context.Context, scan.Image, string, int64) (io.ReadCloser, error) {
		panic("unexpected scan")
	})
	if err != nil {
		t.Fatal(err)
	}
	coverage, err := findings.NewCoverage(ctx, f.db, scanner)
	if err != nil {
		t.Fatal(err)
	}
	f.pol, err = policy.New(ctx, f.db, f.rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{imageRepo: core.OCI, "charts": core.Helm, "ocicharts": core.Helm},
		Findings: func(core.Ecosystem) findings.Source { return coverage },
	})
	if err != nil {
		t.Fatal(err)
	}
	g := gateway.New(nil, f.ids, f.pol, f.cache, f.rec, nil, registryURL, nil)
	g.EnableRegistry(registryURL, map[core.RepoID]gateway.RegistryRepo{imageRepo: {Ecosystem: core.OCI, Host: up.Host}, "ocicharts": {Ecosystem: core.Helm, Host: up.Host}},
		map[core.RepoID]bool{"charts": true}, scanner, coverage)
	f.srv = httptest.NewServer(g)
	t.Cleanup(f.srv.Close)
	f.token = f.bearer(secret, "images/team/app")
	return f
}

// bearer exchanges the pull token secret for a registry bearer that may read name, which
// starts with its repository.
func (f *imageFixture) bearer(secret, name string) string {
	f.t.Helper()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci-a:"+secret))
	r := f.get("/v2/token?scope=repository:"+name+":pull", "", "Authorization", auth)
	var grant struct{ Token string }
	if r.status != 200 || json.Unmarshal(r.body, &grant) != nil || grant.Token == "" {
		f.t.Fatalf("token exchange for %s failed, status %d", name, r.status)
	}
	return grant.Token
}

// withheld fails the test unless the response r to a chart pull and its audit event ev tell a
// caller who may not pull from the chart's image repository only the chart's effect: no image
// name, repository, digest, finding, rule or data state, and no hint to retry a pending scan.
func withheld(t *testing.T, r response, ev audit.Event, effect core.Effect) {
	t.Helper()
	want := audit.DecisionFacts{Effect: effect, Enforced: true, Reason: "image_details_withheld", PolicyGen: ev.Decision.PolicyGen}
	if !reflect.DeepEqual(ev.Decision, want) {
		t.Errorf("decision %+v, want only %+v", ev.Decision, want)
	}
	var detail map[string]any
	if err := json.Unmarshal(ev.Detail, &detail); err != nil {
		t.Fatal(err)
	}
	for k, v := range detail {
		if k != "digest" && k != "reference" && k != "blob" && (k != "data" || v != "") {
			t.Errorf("detail %s = %v, want only the chart's own digest and reference", k, v)
		}
	}
	id := r.header.Get(gateway.RequestIDHeader)
	refusal := `{"errors":[{"code":"DENIED","message":"image_details_withheld (request ID ` + id + `)"}]}` + "\n"
	if r.header.Get("Retry-After") != "" || r.status != http.StatusOK && string(r.body) != refusal {
		t.Errorf("response %d, Retry-After %q, body %s; want %s", r.status, r.header.Get("Retry-After"), r.body, refusal)
	}
}

func TestRegistryPendingPullRechecksChildRule(t *testing.T) {
	f := newImageFixture(t)
	r := f.get(imagePath+"manifests/"+f.child, f.token)
	if r.status != 200 || !bytes.Equal(r.body, f.manifest) || r.header.Get("Docker-Content-Digest") != f.child {
		t.Fatalf("pending manifest: status %d, body %s", r.status, r.body)
	}
	if ev := f.one(audit.ArtifactServed, r); ev.Decision.Reason != "pass_through_pending" {
		t.Fatalf("pending manifest decision = %+v", ev.Decision)
	}
	if r := f.get(imagePath+"blobs/"+f.layer, f.token); r.status != 200 || !bytes.Equal(r.body, f.blob) {
		t.Fatalf("pending layer: status %d, body %q", r.status, r.body)
	}

	if r := f.get(imagePath+"manifests/latest", f.token); r.status != 200 {
		t.Fatalf("initial index: status %d", r.status)
	}
	f.upstream.Close()
	if r := f.get(imagePath+"blobs/"+f.layer, f.token); r.status != 200 || !bytes.Equal(r.body, f.blob) {
		t.Fatalf("offline layer: status %d, body %q", r.status, r.body)
	}
	stats, err := f.cache.Stats(t.Context())
	if err != nil || stats.Hits != 1 || stats.Misses != 1 {
		t.Fatalf("registry traffic: %+v, %v", stats, err)
	}

	rule, err := f.pol.PutRule(t.Context(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NameExact, Value: "team/app"},
			Versions: core.VersionSet{Exact: []string{f.child}}},
		Scope: everyone, Action: core.Block, Reason: "blocked arm64 digest",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"manifests/latest", "manifests/" + f.child, "blobs/" + f.layer} {
		r := f.get(imagePath+path, f.token)
		withoutPackageBytes(t, r, 403)
		ev := f.one(audit.ArtifactRefused, r)
		if ev.Decision.Rule != rule.ID || !bytes.Contains(r.body, []byte("rule_block")) {
			t.Errorf("%s: decision %+v, body %s", path, ev.Decision, r.body)
		}
		if path == "manifests/latest" {
			var detail struct {
				BlockedBy string `json:"blocked_by"`
			}
			if json.Unmarshal(ev.Detail, &detail) != nil || detail.BlockedBy != f.child {
				t.Errorf("index refusal did not identify blocked child: %s", ev.Detail)
			}
		}
	}
}

func TestRegistryOversizedLayerIsRefusedAndAudited(t *testing.T) {
	f := newImageFixture(t)
	if r := f.get(imagePath+"manifests/"+f.child, f.token); r.status != 200 {
		t.Fatalf("manifest: %d", r.status)
	}
	if err := f.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec("UPDATE cache_image_parent SET size = ? WHERE blob = ?", int64(4<<30)+1, f.layer)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := f.get(imagePath+"blobs/"+f.layer, f.token)
	withoutPackageBytes(t, r, http.StatusBadGateway)
	ev := f.one(audit.ArtifactRefused, r)
	if ev.Decision.Reason != "artifact_too_large" || !bytes.Contains(r.body, []byte("4 GiB")) || !bytes.Contains(ev.Detail, []byte(f.layer)) {
		t.Errorf("refusal reason %q, detail %s, body %s", ev.Decision.Reason, ev.Detail, r.body)
	}
}

func TestRegistryAuditFailureDoesNotAdmitLayer(t *testing.T) {
	f := newImageFixture(t)
	exec := func(sql string) {
		t.Helper()
		if err := f.db.Write(t.Context(), func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	r := f.get(imagePath+"manifests/"+f.child, f.token)
	withoutPackageBytes(t, r, 503)
	if bytes.Contains(r.body, []byte("schemaVersion")) {
		t.Errorf("manifest bytes returned on audit failure: %s", r.body)
	}
	exec(`DROP TRIGGER audit_fail`)
	r = f.get(imagePath+"blobs/"+f.layer, f.token)
	if r.status != 403 || f.one(audit.BlobDenied, r).Decision.Reason != "no_admitted_manifest" {
		t.Fatalf("layer after audit failure: status %d, body %q", r.status, r.body)
	}
}

// TestRegistryChartImageDetailsNeedImageAccess pulls an OCI chart, whose image a rule blocks, with
// two registry bearers. The image blocks the chart for both, and only the bearer whose token may
// also pull from the image repository learns what blocked it.
func TestRegistryChartImageDetailsNeedImageAccess(t *testing.T) {
	f := newImageFixture(t)
	image := strings.TrimPrefix(f.upstream.URL, "http://") + "/team/app:latest"
	chart := chartBytes(t, image)
	layer := fmt.Sprintf("sha256:%x", sha256.Sum256(chart))
	manifest := fmt.Appendf(nil, `{"schemaVersion":2,"config":{"mediaType":%q,"digest":"sha256:%x","size":2},"layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`,
		helm.ConfigMediaType, sha256.Sum256([]byte("{}")), helm.ChartMediaType, layer, len(chart))
	f.mux.HandleFunc("GET /v2/team/demo/manifests/1.0.0_build.2", func(w http.ResponseWriter, _ *http.Request) { w.Write(manifest) })
	f.mux.HandleFunc("GET /v2/team/demo/blobs/"+layer, func(w http.ResponseWriter, _ *http.Request) { w.Write(chart) })
	rule, err := f.pol.PutRule(t.Context(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NameExact, Value: "team/app"}, Versions: core.VersionSet{Exact: []string{f.child}}},
		Scope:  everyone, Action: core.Block, Reason: "blocked arm64 digest",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{f.chartImageToken, f.chartToken} {
		r := f.get("/v2/ocicharts/team/demo/manifests/1.0.0_build.2", f.bearer(secret, "ocicharts/team/demo"))
		withoutPackageBytes(t, r, 403)
		ev := f.one(audit.ArtifactRefused, r)
		if secret == f.chartToken {
			withheld(t, r, ev, core.EffectBlock)
			continue
		}
		var detail struct {
			BlockedBy string `json:"blocked_by"`
		}
		if ev.Decision.Rule != rule.ID || json.Unmarshal(ev.Detail, &detail) != nil || detail.BlockedBy != image || !bytes.Contains(r.body, []byte("rule_block")) {
			t.Errorf("chart and image grants: decision %+v, detail %s, body %s", ev.Decision, ev.Detail, r.body)
		}
	}
}
