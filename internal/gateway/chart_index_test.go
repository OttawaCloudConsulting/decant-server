// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func chartBytes(t *testing.T, images ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tr := tar.NewWriter(gz)
	for path, body := range map[string]string{
		"demo/Chart.yaml":         "apiVersion: v2\nname: demo\nversion: 1.0.0+build.2\n",
		"demo/templates/pod.yaml": "- image: " + strings.Join(images, "\n- image: ") + "\n",
	} {
		if err := tr.WriteHeader(&tar.Header{Name: path, Size: int64(len(body)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (f *imageFixture) publish(name string, body []byte) {
	f.t.Helper()
	if err := os.WriteFile(f.dir+"/"+name, body, 0600); err != nil {
		f.t.Fatal(err)
	}
}

func TestChartIndexAndPull(t *testing.T) {
	f := newImageFixture(t)
	image := strings.TrimPrefix(f.upstream.URL, "http://") + "/team/app:latest"
	body := chartBytes(t, image)
	sum := fmt.Sprintf("%x", sha256.Sum256(body))
	f.publish("index.yaml", []byte(fmt.Sprintf(`apiVersion: v1
entries:
  demo:
    - name: demo
      version: 1.0.0+build.2
      appVersion: "001"
      digest: %s
      urls: [missing.tgz, https://cdn.example/files/download.tgz]
  other:
    - name: other
      version: 2.0.0
      digest: %s
      urls: [./download.tgz]
`, sum, sum)))
	f.publish("download.tgz", body)
	f.publish("download.tgz.prov", []byte("signature"))
	const index = "/charts/index.yaml"
	if r := f.get(index, ""); r.status != 401 || r.header.Get("WWW-Authenticate") != `Basic realm="decant"` {
		t.Fatalf("missing challenge: %d %v", r.status, r.header)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:"+f.chartImageToken))
	if r := f.get("/v2/token?scope=repository:charts/demo:pull", "", "Authorization", auth); r.status != 403 {
		t.Fatalf("registry grant status = %d", r.status)
	}
	settings := policy.Defaults()
	settings.FailureMode[core.Helm] = core.FailClosed
	if err := f.pol.PutSettings(t.Context(), admin, f.pol.Current().Gen(), settings); err != nil {
		t.Fatal(err)
	}
	r := f.get(index, "", "Authorization", auth)
	link := "charts/" + sum + "/demo-1.0.0+build.2.tgz"
	if r.status != 200 || !bytes.Contains(r.body, []byte(link)) || bytes.Contains(r.body, []byte("cdn.example")) || !bytes.Contains(r.body, []byte(`appVersion: "001"`)) {
		t.Fatalf("unexpected index: %d %s", r.status, r.body)
	}
	if r := f.get(index, f.chartToken, "If-None-Match", r.header.Get("ETag")); r.status != 304 {
		t.Fatalf("unchanged index status = %d", r.status)
	}
	path := "/charts/" + link
	if r := f.get(strings.Replace(path, "demo-", "renamed-", 1), f.chartToken); r.status != 404 {
		t.Fatalf("unlisted archive: %d", r.status)
	}
	r = f.get(path, f.chartImageToken)
	withoutPackageBytes(t, r, 403)
	if ev := f.one(audit.ArtifactRefused, r); ev.Decision.Reason != "unverified_pending" || r.header.Get("Retry-After") != "5" {
		t.Fatalf("pending image: %+v, Retry-After %q", ev, r.header.Get("Retry-After"))
	}
	r = f.get(path, f.chartToken)
	withoutPackageBytes(t, r, 403)
	withheld(t, r, f.one(audit.ArtifactRefused, r), core.EffectBlock)
	if err := f.pol.PutSettings(t.Context(), admin, f.pol.Current().Gen(), policy.Defaults()); err != nil {
		t.Fatal(err)
	}
	r = f.get(path, "", "Authorization", auth)
	if r.status != 200 || !bytes.Equal(r.body, body) {
		t.Fatalf("chart: %d %q", r.status, r.body)
	}
	if ev := f.one(audit.ArtifactServed, r); ev.Package.Name != "demo" || ev.Version != "1.0.0+build.2" || !bytes.Contains(ev.Detail, []byte(image)) {
		t.Fatalf("chart event: %+v", ev)
	}
	if r := f.do("HEAD", path, f.chartToken); r.status != 200 || r.header.Get("Content-Length") != fmt.Sprint(len(body)) || len(r.body) != 0 {
		t.Fatalf("chart HEAD: %d %v", r.status, r.header)
	}
	if r := f.get(path+".prov", f.chartToken); r.status != 200 || string(r.body) != "signature" {
		t.Fatalf("provenance: %d %q", r.status, r.body)
	}
	if r := f.get("/charts/charts/"+sum+"/other-2.0.0.tgz", f.chartToken); r.status != 502 {
		t.Fatalf("mismatched Chart.yaml: %d", r.status)
	}
	rule, err := f.pol.PutRule(t.Context(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NameExact, Value: "team/app"}, Versions: core.VersionSet{Exact: []string{f.child}}},
		Scope:  everyone, Action: core.Block, Reason: "blocked arm64 digest",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{path, path + ".prov"} {
		r = f.get(path, f.chartImageToken)
		withoutPackageBytes(t, r, 403)
		if ev := f.one(audit.ArtifactRefused, r); ev.Decision.Rule != rule.ID {
			t.Fatalf("cached chart escaped image rule: %+v", ev)
		}
	}

	f.publish("index.yaml", []byte("apiVersion: v1\nentries: {}\n"))
	changed := time.Now().Add(time.Minute)
	if err := os.Chtimes(f.dir+"/index.yaml", changed, changed); err != nil {
		t.Fatal(err)
	}
	if _, err := f.cache.Revalidate("charts", cache.DefaultBudget).Read(t.Context(), core.UpstreamRef{Path: "index.yaml"}); err != nil {
		t.Fatal(err)
	}
	if r := f.get(path, f.chartToken); r.status != 404 {
		t.Fatalf("removed chart still reachable: %d", r.status)
	}
}

// TestChartImageDetailsNeedImageAccess pulls a chart that names an image in the images repository
// and one that the repository lacks, as three callers: a token that may pull from both
// repositories, a token that may pull only charts, and an anonymous caller, whom only charts
// admits. The images decide the chart for all three, under fail-closed and fail-open, and only the
// first caller learns anything about them.
func TestChartImageDetailsNeedImageAccess(t *testing.T) {
	f := newImageFixture(t)
	host := strings.TrimPrefix(f.upstream.URL, "http://")
	app, gone := host+"/team/app:latest", host+"/team/gone:1.0"
	body := chartBytes(t, app, gone)
	sum := sha256.Sum256(body)
	f.publish("index.yaml", fmt.Appendf(nil, "apiVersion: v1\nentries:\n  demo:\n    - name: demo\n      version: 1.0.0+build.2\n      digest: %x\n      urls: [download.tgz]\n", sum))
	f.publish("download.tgz", body)
	path := fmt.Sprintf("/charts/charts/%x/demo-1.0.0+build.2.tgz", sum)
	loopback := identity.AnonymousAccess{Enabled: true, Ranges: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	if _, err := f.ids.SetAnonymousAccess(t.Context(), admin, "charts", loopback); err != nil {
		t.Fatal(err)
	}
	var detail struct {
		CoverageDigest  string `json:"coverage_digest"`
		Images, Missing []string
		BlockedBy       string `json:"blocked_by"`
	}
	// pull pulls the chart as each caller. Each gets status, and an audit event whose effect is
	// effect. full checks the event of the caller with both grants, after reading its detail.
	pull := func(status int, effect core.Effect, full func(audit.Event) bool) {
		t.Helper()
		for _, secret := range []string{f.chartImageToken, f.chartToken, ""} {
			r := f.get(path, secret)
			kind := audit.ArtifactServed
			if status == 200 && !bytes.Equal(r.body, body) {
				t.Fatalf("served chart: %d %q", r.status, r.body)
			} else if status != 200 {
				withoutPackageBytes(t, r, status)
				kind = audit.ArtifactRefused
			}
			ev := f.one(kind, r)
			if secret != f.chartImageToken {
				withheld(t, r, ev, effect)
				continue
			}
			detail.Missing = nil
			if json.Unmarshal(ev.Detail, &detail) != nil || ev.Decision.Effect != effect || !slices.Equal(detail.Images, []string{app, gone}) ||
				!slices.Equal(detail.Missing, []string{gone}) || !strings.HasPrefix(detail.CoverageDigest, "sha256:") || !full(ev) {
				t.Errorf("chart and image grants: decision %+v, detail %s, body %.200s", ev.Decision, ev.Detail, r.body)
			}
		}
	}
	setFailure := func(mode core.FailureMode) {
		t.Helper()
		settings := policy.Defaults()
		settings.FailureMode[core.Helm] = mode
		if err := f.pol.PutSettings(t.Context(), admin, f.pol.Current().Gen(), settings); err != nil {
			t.Fatal(err)
		}
	}

	setFailure(core.FailClosed)
	pull(403, core.EffectBlock, func(ev audit.Event) bool { return ev.Decision.Reason == "unverified_unavailable" })
	setFailure(core.FailOpen)
	pull(200, core.EffectAllow, func(ev audit.Event) bool { return ev.Decision.Reason == "pass_through_unavailable" })

	rule, err := f.pol.PutRule(t.Context(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NameExact, Value: "team/app"}, Versions: core.VersionSet{Exact: []string{f.child}}},
		Scope:  everyone, Action: core.Block, Reason: "blocked arm64 digest",
	})
	if err != nil {
		t.Fatal(err)
	}
	pull(403, core.EffectBlock, func(ev audit.Event) bool {
		return ev.Decision.Reason == "rule_block" && ev.Decision.Rule == rule.ID && detail.BlockedBy == app
	})
	if err := f.pol.DeleteRule(t.Context(), admin, rule.ID); err != nil {
		t.Fatal(err)
	}

	cve, _ := json.Marshal([]core.Finding{{ID: "CVE-2026-0001", Class: core.Vulnerability, Severity: core.SeverityCritical}})
	if err := f.db.Write(t.Context(), func(tx store.Tx) error {
		r, err := tx.Exec(`UPDATE scan_image SET findings = ? WHERE digest = ?`, cve, f.child)
		if n, _ := r.RowsAffected(); err == nil && n != 1 {
			return fmt.Errorf("updated %d scans of %s", n, f.child)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	pull(403, core.EffectBlock, func(ev audit.Event) bool {
		return slices.Equal(ev.Decision.FindingIDs, []string{"CVE-2026-0001"}) && detail.BlockedBy == app
	})
}

func TestChartIndexIntegrity(t *testing.T) {
	f := newImageFixture(t)
	sum := strings.Repeat("a", 64)
	f.publish("index.yaml", []byte("apiVersion: v1\nentries:\n  demo:\n    - name: demo\n      version: 1.0.0+build.2\n      digest: "+sum+"\n      urls: [download.tgz]\n"))
	f.publish("download.tgz", chartBytes(t, "busybox:stable"))
	r := f.get("/charts/charts/"+sum+"/demo-1.0.0+build.2.tgz", f.chartToken)
	if r.status != 502 || bytes.HasPrefix(r.body, []byte{0x1f, 0x8b}) {
		t.Fatalf("bad checksum: %d %q", r.status, r.body)
	}
}

func TestChartIndexWarnsOnceAboutSkippedVersions(t *testing.T) {
	var logs syncBuffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	f := newImageFixture(t)
	f.publish("index.yaml", []byte(`apiVersion: v1
entries:
  demo:
    - name: demo
      version: 3.0.0
      digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      urls: [oci://registry.example/demo:3.0.0]
    - name: demo
      version: 2.0.0
      digest: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      urls: [https://unknown.example/demo.tgz]
    - name: demo
      version: 1.0.0
      digest: cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
      urls: [demo.tgz]
`))
	for range 2 {
		r := f.get("/charts/index.yaml", f.chartToken)
		if r.status != 200 || !bytes.Contains(r.body, []byte("demo-1.0.0.tgz")) {
			t.Fatalf("index: %d %s", r.status, r.body)
		}
	}
	got := logs.String()
	if strings.Count(got, `"oci_url":1`) != 1 || strings.Count(got, `"no_allowed_url":1`) != 1 || strings.Contains(got, "unknown.example") {
		t.Errorf("expected one warning with counts and no upstream URLs: %s", got)
	}
}

// countingBlobs counts the opens of each blob.
type countingBlobs struct {
	blob.Store
	mu    sync.Mutex
	opens map[blob.Digest]int
}

func (c *countingBlobs) Open(ctx context.Context, d blob.Digest) (io.ReadCloser, error) {
	c.mu.Lock()
	c.opens[d]++
	c.mu.Unlock()
	return c.Store.Open(ctx, d)
}

func (c *countingBlobs) count(d blob.Digest) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opens[d]
}

// TestChartIsAnalysedOncePerDigest pulls one chart archive many times, some at once. Analysing a
// chart opens its blob, and so does serving it, so the opens count the analyses: the chart's
// bytes do not change, and it must be analysed once in all.
func TestChartIsAnalysedOncePerDigest(t *testing.T) {
	blobs := &countingBlobs{opens: map[blob.Digest]int{}}
	f := newImageFixture(t, func(s blob.Store) blob.Store { blobs.Store = s; return blobs })
	image := strings.TrimPrefix(f.upstream.URL, "http://") + "/team/app:latest"
	body := chartBytes(t, image)
	sum := sha256.Sum256(body)
	f.publish("index.yaml", []byte(fmt.Sprintf("apiVersion: v1\nentries:\n  demo:\n    - name: demo\n      version: 1.0.0+build.2\n      digest: %x\n      urls: [download.tgz]\n", sum)))
	f.publish("download.tgz", body)
	path := fmt.Sprintf("/charts/charts/%x/demo-1.0.0+build.2.tgz", sum)

	const together, after = 8, 2
	var wg sync.WaitGroup
	got := make([]response, together)
	for i := range together {
		wg.Go(func() { got[i] = f.get(path, f.chartToken) })
	}
	wg.Wait()
	for range after {
		got = append(got, f.get(path, f.chartToken))
	}
	for i, r := range got {
		if r.status != 200 || !bytes.Equal(r.body, body) {
			t.Fatalf("pull %d: status %d, %d bytes", i+1, r.status, len(r.body))
		}
	}
	if n := blobs.count(blob.Digest(sum)) - len(got); n != 1 {
		t.Errorf("%d pulls of one chart analysed it %d times, want 1", len(got), n)
	}
}
