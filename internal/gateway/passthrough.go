// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"net/http"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// passThrough serves an upstream document after repository access checks and rate limiting,
// cached through the metadata cache, without version filtering or decision audit events.
// Adapters that need custom headers or rendering implement adapter.PassThroughRenderer.
func (g *gateway) passThrough(w http.ResponseWriter, r *http.Request, c *call) {
	doc, err := g.cache.Source(c.repo, cache.DefaultBudget).Read(r.Context(), c.req.Upstream)
	if err != nil {
		g.indexFailed(w, r, c, err, err)
		return
	}
	var resp core.Response
	if renderer, ok := c.a.(adapter.PassThroughRenderer); ok {
		resp, err = renderer.RenderPassThrough(c.req, g.base(r, c.repo), doc)
		if err != nil {
			g.fail(w, r, c.id, http.StatusBadGateway, "the upstream document could not be rendered", err)
			return
		}
	} else {
		ct := "application/octet-stream"
		if vs := doc.Header["Content-Type"]; len(vs) > 0 && vs[0] != "" {
			ct = vs[0]
		}
		resp = core.Response{
			Status: http.StatusOK,
			Header: map[string][]string{"Content-Type": {ct}},
			Body:   doc.Body,
		}
	}
	if doc.Digest != ([32]byte{}) && sameBodyBytes(resp.Body, doc.Body) {
		writeMetadataTag(w, r, resp, etagFromDigest(doc.Digest))
		return
	}
	writeMetadata(w, r, resp)
}

func sameBodyBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return len(a) == 0 || &a[0] == &b[0]
}
