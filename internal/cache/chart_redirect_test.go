// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type releaseTransport struct {
	location  string
	downloads int
}

func (tr *releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == "github.com" {
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {tr.location}}, Body: http.NoBody}, nil
	}
	tr.downloads++
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("release"))}, nil
}

func TestChartReleaseRedirect(t *testing.T) {
	const origin = "https://github.com/helm/examples/releases/download/"
	const asset = "https://release-assets.githubusercontent.com/github-production-release-asset/123/file?sig=xyz"
	tr := &releaseTransport{location: asset}
	f := newFixture(t, 0)
	c := f.openConfig(t, cache.Config{
		Client: &http.Client{Transport: tr},
		Repos:  []cache.Repo{{ID: repo, Upstream: parseURL(t, f.srv.URL), ArtifactOrigins: map[string]*url.URL{origin: parseURL(t, origin)}}},
	})
	ctx := t.Context()
	sum := sha256.Sum256([]byte("release"))
	at := adapter.Located{Source: core.UpstreamRef{Path: origin + "v1/demo.tgz"}, Integrity: core.Integrity{Algorithm: core.SHA256, Digest: sum[:]}}
	if _, err := c.Fill(ctx, repo, "ordinary", at); err == nil || tr.downloads != 0 {
		t.Fatal("non-chart downloads followed a redirect")
	}
	if _, err := c.FillChart(ctx, repo, "demo", at); err != nil {
		t.Fatal(err)
	}
	if b, err := c.Provenance(ctx, repo, at.Source.Path); err != nil || string(b) != "release" {
		t.Fatalf("provenance = %q, %v", b, err)
	}
	for _, target := range []string{"https://other.example/file", "http://release-assets.githubusercontent.com/file", "https://user@release-assets.githubusercontent.com/file"} {
		tr.location = target
		if _, err := c.Provenance(ctx, repo, at.Source.Path); err == nil || tr.downloads != 2 {
			t.Errorf("followed redirect to %s", target)
		}
	}
}
