// SPDX-License-Identifier: AGPL-3.0-or-later

package cache

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ChartSource accepts URLs below this index's directory and explicit artifact origins.
func (c *Cache) ChartSource(repo core.RepoID, raw string) (string, bool) {
	base := c.repos[repo]
	ref, err := url.Parse(raw)
	if err != nil || base == nil || ref.User != nil || ref.Opaque != "" || ref.Path == "" ||
		strings.ContainsAny(raw, "?#") || strings.ContainsAny(ref.Path, "\\%") {
		return "", false
	}
	for part := range strings.SplitSeq(ref.Path, "/") {
		if part == ".." {
			return "", false
		}
	}
	u := base.ResolveReference(ref)
	source := u.String()
	if _, ok, err := c.resolveOrigin(repo, source); ok && err == nil {
		return source, true
	}
	relative, ok := strings.CutPrefix(source, base.String())
	if !ok {
		return "", false
	}
	_, err = c.resolve(repo, relative)
	return relative, err == nil
}

func (c *Cache) FillChart(ctx context.Context, repo core.RepoID, key core.ArtifactKey, at adapter.Located) (Entry, error) {
	return c.fillVerified(ctx, repo, key, at, fillOptions{size: unknownSize, chart: true})
}

// Provenance is verified by Helm with the caller's keyring. It has no index
// checksum of its own and must not enter the verified artifact catalog.
func (c *Cache) Provenance(ctx context.Context, repo core.RepoID, source string) ([]byte, error) {
	u, err := c.resolveArtifact(repo, source+".prov")
	if err != nil {
		return nil, err
	}
	resp, err := c.getChart(ctx, u)
	if err != nil {
		return nil, ErrUpstream
	}
	defer resp.Body.Close()
	if err := statusErr(resp, u); err != nil {
		return nil, err
	}
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, ErrUpstream
	}
	if len(body) > limit {
		return nil, ErrBudget
	}
	return body, nil
}

// GitHub releases redirect once to a signed asset URL. Never forward headers
// to the asset host or include its temporary query string in errors.
func (c *Cache) getChart(ctx context.Context, u *url.URL) (*http.Response, error) {
	resp, err := c.get(ctx, u, nil, "", "")
	if err != nil || resp.StatusCode != http.StatusFound || u.Scheme != "https" || u.Host != "github.com" ||
		!strings.Contains(u.Path, "/releases/download/") {
		return resp, err
	}
	asset, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || asset.Scheme != "https" || asset.Host != "release-assets.githubusercontent.com" || asset.User != nil {
		return resp, nil
	}
	resp.Body.Close()
	resp, err = c.get(ctx, asset, nil, "", "")
	if err != nil {
		return nil, ErrUpstream
	}
	return resp, nil
}
