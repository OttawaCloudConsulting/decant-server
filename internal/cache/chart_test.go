// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"net/url"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
)

func TestChartSourcesStayUnderConfiguredRoots(t *testing.T) {
	const origin = "https://files.example/releases/"
	f := newFixture(t, 0)
	c := f.openConfig(t, cache.Config{Repos: []cache.Repo{{
		ID: repo, Upstream: parseURL(t, "https://charts.example/stable"),
		ArtifactOrigins: map[string]*url.URL{origin: parseURL(t, f.srv.URL)},
	}}})
	for raw, want := range map[string]string{
		"./demo.tgz":                             "demo.tgz",
		"sub/demo.tgz":                           "sub/demo.tgz",
		"/stable/demo.tgz":                       "demo.tgz",
		"https://charts.example/stable/demo.tgz": "demo.tgz",
		origin + "demo.tgz":                      origin + "demo.tgz",
	} {
		if path, ok := c.ChartSource(repo, raw); !ok || path != want {
			t.Errorf("ChartSource(%q) = %q, %t", raw, path, ok)
		}
	}
	for _, raw := range []string{
		"../private.tgz", "/%2e%2e/stable/demo.tgz", "/stable-v2/demo.tgz",
		"https://charts.example@files.example/releases/demo.tgz",
		"https://files.example/releases-old/demo.tgz", "//unconfigured.example/demo.tgz",
		"https://charts.example/stable/%252e%252e/private.tgz", "https://charts.example/stable/..%2fprivate.tgz",
		"http://charts.example/stable/demo.tgz", "file:///stable/demo.tgz",
		"demo.tgz?token=secret", "demo.tgz#fragment",
	} {
		if path, ok := c.ChartSource(repo, raw); ok {
			t.Errorf("accepted %q as %q", raw, path)
		}
	}
}
