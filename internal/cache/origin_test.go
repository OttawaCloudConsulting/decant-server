// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const sixWheel = "packages/d9/5a/e7c31adbe875f2abbb91bd84cf2dc52d792b5a01506781dbcf25c91daf11/six-1.16.0-py2.py3-none-any.whl"

const sixKey core.ArtifactKey = "six/six-1.16.0-py2.py3-none-any.whl"

func wheel(t *testing.T, s *fakeServer, path, listed string) ([]byte, adapter.Located) {
	t.Helper()
	body := append([]byte(rand.Text()), make([]byte, 100_000)...)
	s.put(t, path, "", body)
	sum := sha256.Sum256(body)
	return body, adapter.Located{
		Version:   core.VersionRef{Version: "1.16.0"},
		Source:    core.UpstreamRef{Path: listed},
		Integrity: core.Integrity{Algorithm: core.SHA256, Digest: sum[:]},
	}
}

type counter struct{ n atomic.Int64 }

func (c *counter) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return http.DefaultTransport.RoundTrip(r)
}

func (f *fixture) openOrigins(t *testing.T, origins map[string]string) (*cache.Cache, *counter) {
	t.Helper()
	parsed := map[string]*url.URL{}
	for prefix, base := range origins {
		parsed[prefix] = parseURL(t, base)
	}
	sent := &counter{}
	return f.openConfig(t, cache.Config{
		Repos:  []cache.Repo{{ID: repo, Upstream: parseURL(t, f.srv.URL), ArtifactOrigins: parsed}},
		Client: &http.Client{Transport: sent},
	}), sent
}

func paths(log []upstream.LogEntry) []string {
	var p []string
	for _, e := range log {
		p = append(p, e.Path)
	}
	return p
}

func TestFillFetchesFromAnArtifactOrigin(t *testing.T) {
	f := newFixture(t, 0)
	files := newFakeServer(t)
	body, at := wheel(t, files, sixWheel, files.srv.URL+"/"+sixWheel)
	c, _ := f.openOrigins(t, map[string]string{files.srv.URL + "/packages/": files.srv.URL + "/packages/"})
	ctx := context.Background()

	e, err := c.Fill(ctx, repo, sixKey, at)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Open(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	served, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(served, body) {
		t.Errorf("Open served %d bytes (err %v), want the %d bytes the origin holds", len(served), err, len(body))
	}
	if log := files.requests(t); len(log) != 1 || log[0].Path != "/"+sixWheel {
		t.Errorf("origin log %+v, want one GET of /%s", log, sixWheel)
	}
	if log := f.requests(t); len(log) != 0 {
		t.Errorf("the repository's upstream was asked for the file: %+v", log)
	}
}

func TestFillFetchesFromTheLongestOriginsBase(t *testing.T) {
	f := newFixture(t, 0)
	files := newFakeServer(t)
	_, at := wheel(t, files, "mirror/"+sixWheel, "https://files.pythonhosted.org/"+sixWheel)
	c, _ := f.openOrigins(t, map[string]string{
		"https://files.pythonhosted.org":          files.srv.URL + "/elsewhere",
		"https://files.pythonhosted.org/packages": files.srv.URL + "/mirror/packages",
	})
	if _, err := c.Fill(context.Background(), repo, sixKey, at); err != nil {
		t.Fatal(err)
	}
	if got := paths(files.requests(t)); !slices.Equal(got, []string{"/mirror/" + sixWheel}) {
		t.Errorf("origin log %q, want one GET of /mirror/%s", got, sixWheel)
	}
}

func TestFillRefusesURLsOutsideTheOrigins(t *testing.T) {
	f := newFixture(t, 0)
	files := newFakeServer(t)
	c, sent := f.openOrigins(t, map[string]string{
		"https://files.pythonhosted.org/packages": files.srv.URL + "/packages/",
		"https://cdn.example":                     files.srv.URL + "/cdn/",
	})
	ctx := context.Background()
	for _, good := range []struct{ path, listed string }{
		{"packages/ab/good.whl", "https://files.pythonhosted.org/packages/ab/good.whl"},
		{"cdn/ab/good.whl", "https://cdn.example/ab/good.whl"},
	} {
		_, at := wheel(t, files, good.path, good.listed)
		if _, err := c.Fill(ctx, repo, core.ArtifactKey(good.listed), at); err != nil {
			t.Fatalf("Fill of %s, under an origin: %v", good.listed, err)
		}
	}

	_, at := wheel(t, files, "packages/ab/a.whl", "")
	for _, listed := range []string{
		"https://evil.example/packages/a.whl",
		"http://files.pythonhosted.org/packages/a.whl",
		"//files.pythonhosted.org/packages/a.whl",
		"https://files.pythonhosted.org/packagesX/a.whl",
		"https://files.pythonhosted.org.evil/packages/a.whl",
		"https://cdn.example.evil/a.whl",
		"https://cdn.example:8443/a.whl",
		"https://cdn.example@evil.example/a.whl",
		"https://user:pw@files.pythonhosted.org/packages/a.whl",
		"https://files.pythonhosted.org/packages///user@evil.example/a.whl",
		"https://files.pythonhosted.org/packages///user@",
		"https://files.pythonhosted.org/packages///evil.example",
		"https://files.pythonhosted.org/packages//evil.example/a.whl",
		"https://files.pythonhosted.org/packages/https://evil.example/a.whl",
		"https://files.pythonhosted.org/packages/evil:a.whl",
		"https://files.pythonhosted.org/packages/ab/a.whl?x=1",
		"https://files.pythonhosted.org/packages/ab/a.whl?",
		"https://files.pythonhosted.org/packages/ab/a.whl#sha256=00",
		"https://files.pythonhosted.org/packages/ab/a.whl#",
		"https://files.pythonhosted.org/packages/",
		"https://files.pythonhosted.org/packages/./ab/a.whl",
		"https://files.pythonhosted.org/packages/../ab/a.whl",
		"https://files.pythonhosted.org/packages/ab/../../a.whl",
		"https://files.pythonhosted.org/packages/%2e%2e/a.whl",
		"https://files.pythonhosted.org/packages/ab/.%2E/.%2e/a.whl",
		"https://files.pythonhosted.org/packages/..%2fa.whl",
		"https://files.pythonhosted.org/packages/ab%2f..%2f..%2fa.whl",
		"https://cdn.example/%2e%2e/a.whl",
	} {
		at.Source.Path = listed
		if _, err := c.Fill(ctx, repo, core.ArtifactKey(listed), at); err == nil {
			t.Errorf("Fill of %s succeeded, want an error", listed)
		}
		if _, ok, _ := c.Lookup(ctx, repo, core.ArtifactKey(listed)); ok {
			t.Errorf("Fill of %s left a catalog entry", listed)
		}
	}
	if n := sent.n.Load(); n != 2 {
		t.Errorf("the cache sent %d requests, want only the 2 for the files under an origin", n)
	}
	if got := paths(files.requests(t)); !slices.Equal(got, []string{"/packages/ab/good.whl", "/cdn/ab/good.whl"}) {
		t.Errorf("origin log %q, want only the files under an origin", got)
	}
	if log := f.requests(t); len(log) != 0 {
		t.Errorf("the repository's upstream was asked: %+v", log)
	}
}

func TestReadRefusesArtifactOrigins(t *testing.T) {
	f := newFixture(t, 0)
	files := newFakeServer(t)
	files.put(t, "simple/six/", "", []byte(`{"name":"six"}`))
	c, sent := f.openOrigins(t, map[string]string{
		"https://files.pythonhosted.org/packages/": files.srv.URL + "/packages/",
		files.srv.URL + "/":                        files.srv.URL + "/",
	})
	for _, p := range []string{"https://files.pythonhosted.org/packages/simple/six/", files.srv.URL + "/simple/six/"} {
		if _, err := c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: p}); err == nil {
			t.Errorf("Read of %s, under an artifact origin, succeeded; want an error", p)
		}
	}
	if n := sent.n.Load(); n != 0 {
		t.Errorf("the cache sent %d requests, want 0", n)
	}
	if log := files.requests(t); len(log) != 0 {
		t.Errorf("an artifact origin was asked for metadata: %+v", log)
	}
}

func TestFillFromAnOriginMismatchKeepsNothing(t *testing.T) {
	f := newFixture(t, 0)
	files := newFakeServer(t, "six-1.16.0-py2.py3-none-any.whl")
	c, _ := f.openOrigins(t, map[string]string{"https://files.pythonhosted.org/packages/": files.srv.URL + "/packages/"})
	ctx := context.Background()
	idna := "packages/ab/idna-3.10-py3-none-any.whl"
	_, good := wheel(t, files, idna, "https://files.pythonhosted.org/"+idna)
	if _, err := c.Fill(ctx, repo, "idna/idna-3.10-py3-none-any.whl", good); err != nil {
		t.Fatal(err)
	}
	_, at := wheel(t, files, sixWheel, "https://files.pythonhosted.org/"+sixWheel)

	before := f.blobFiles(t)
	_, err := c.Fill(ctx, repo, sixKey, at)
	if !errors.Is(err, cache.ErrIntegrity) {
		t.Fatalf("Fill of a corrupted file from an origin: %v, want ErrIntegrity", err)
	}
	if after := f.blobFiles(t); !slices.Equal(before, after) {
		t.Errorf("blob directory changed from %v to %v", before, after)
	}
	if _, ok, err := c.Lookup(ctx, repo, sixKey); ok || err != nil {
		t.Errorf("Lookup after a failed Fill: ok %v, err %v", ok, err)
	}
	if log := files.requests(t); len(log) != 2 || !log[1].Corrupted {
		t.Errorf("origin log %+v, want the good file, then one corrupted answer", log)
	}
}

func TestFillRefusesOriginRedirects(t *testing.T) {
	f := newFixture(t, 0)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target was requested: %s", r.URL)
	}))
	defer elsewhere.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer redirector.Close()
	c, _ := f.openOrigins(t, map[string]string{"https://files.pythonhosted.org/packages/": redirector.URL + "/packages/"})
	_, at := wheel(t, f.fakeServer, sixWheel, "https://files.pythonhosted.org/"+sixWheel)
	if _, err := c.Fill(context.Background(), repo, sixKey, at); !errors.Is(err, cache.ErrUpstream) {
		t.Errorf("Fill through a redirect: %v, want ErrUpstream", err)
	}
	if n := f.count(t, "cache_artifact"); n != 0 {
		t.Errorf("a redirected file was stored: %d rows", n)
	}
}

func TestFillAcceptsFullURLUnderUpstream(t *testing.T) {
	f := newFixture(t, 0)
	// No artifact_origins configured: full URLs under the repository's upstream are accepted
	// for artifact Fill, while URLs outside upstream or with traversal are refused.
	body, at := wheel(t, f.fakeServer, "crates/h2/0.4.16/download", f.srv.URL+"/crates/h2/0.4.16/download")
	c := f.openConfig(t, cache.Config{
		Repos: []cache.Repo{{ID: repo, Upstream: parseURL(t, f.srv.URL)}},
	})
	ctx := context.Background()

	e, err := c.Fill(ctx, repo, "h2/0.4.16", at)
	if err != nil {
		t.Fatalf("Fill full URL under upstream: %v", err)
	}
	r, err := c.Open(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("Open served %d bytes (err %v), want %d", len(got), err, len(body))
	}

	// Metadata Read must still refuse full URLs under upstream.
	if _, err := c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: f.srv.URL + "/2/h2"}); err == nil {
		t.Error("Metadata Read accepted full URL under upstream, want error")
	}

	// Path traversal, query, fragment, and sibling host/path prefixes must still be refused.
	for _, bad := range []string{
		f.srv.URL + "/../secret",
		f.srv.URL + "/%2e%2e/secret",
		f.srv.URL + "/crates/h2/0.4.16/download?x=1",
		f.srv.URL + "/crates/h2/0.4.16/download#frag",
		f.srv.URL + "//evil.example/a.crate",
		"https://evil.example/crates/h2/0.4.16/download",
	} {
		at.Source.Path = bad
		if _, err := c.Fill(ctx, repo, core.ArtifactKey(bad), at); err == nil {
			t.Errorf("Fill(%q) succeeded, want error", bad)
		}
	}
}
