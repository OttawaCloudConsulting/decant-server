// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/helm"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

func chartRequest(r *http.Request, path string) (adapter.Request, bool) {
	req := adapter.Request{Credential: core.PresentedCredential{Scheme: "none"}}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return req, false
	}
	if len(r.Header.Values("Authorization")) == 1 {
		if _, password, ok := r.BasicAuth(); ok && password != "" {
			req.Credential = core.PresentedCredential{Scheme: "basic", Secret: password}
		} else if scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " "); strings.EqualFold(scheme, "Bearer") && token != "" {
			req.Credential = core.PresentedCredential{Scheme: "bearer", Secret: token}
		}
	}
	if path == "index.yaml" {
		req.Kind = adapter.Metadata
		return req, true
	}
	path, err := url.PathUnescape(path)
	if err != nil || !strings.HasPrefix(path, "charts/") {
		return req, false
	}
	if strings.HasSuffix(path, ".prov") {
		path = strings.TrimSuffix(path, ".prov")
		req.Variant = ".prov"
	}
	req.Kind, req.Artifact = adapter.Artifact, core.ArtifactKey(path)
	return req, strings.HasSuffix(path, ".tgz")
}

type chartCatalog struct {
	mu       sync.Mutex
	gen      uint64
	archives map[core.ArtifactKey]helm.Archive
}

func (g *gateway) readChartIndex(c *call, catalog *chartCatalog, doc adapter.RawDocument) (*helm.Index, error) {
	catalog.mu.Lock()
	defer catalog.mu.Unlock()
	if c.req.Kind == adapter.Artifact && catalog.gen == doc.Gen && catalog.archives != nil {
		return &helm.Index{Archives: catalog.archives}, nil
	}
	idx, err := helm.ParseIndex(doc.Body, func(raw string) (string, bool) { return g.cache.ChartSource(c.repo, raw) })
	if err == nil && doc.Gen > catalog.gen {
		if len(idx.Skipped) > 0 {
			g.log.Warn("gateway: skipped Helm index entries", "repository", c.repo, "generation", doc.Gen, "skipped", idx.Skipped)
		}
		catalog.gen, catalog.archives = doc.Gen, idx.Archives
	}
	return idx, err
}

func (g *gateway) serveChart(w http.ResponseWriter, r *http.Request, c *call, catalog *chartCatalog) {
	ctx := r.Context()
	src := g.cache.Source(c.repo, cache.Budget{Docs: 1, DocBytes: 32 << 20})
	doc, err := src.Read(ctx, core.UpstreamRef{Path: "index.yaml"})
	if err != nil {
		g.indexFailed(w, r, c, err, err)
		return
	}
	idx, err := g.readChartIndex(c, catalog, doc)
	if err != nil {
		g.indexFailed(w, r, c, nil, err)
		return
	}
	if c.req.Kind == adapter.Metadata {
		g.chartIndex(w, r, c, idx)
		return
	}
	a, ok := idx.Archives[c.req.Artifact]
	if !ok {
		g.reply(w, c.id, http.StatusNotFound, "chart not listed")
		return
	}
	c.req.Package = core.PackageRef{Ecosystem: core.Helm, Name: a.Name}
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("Vary", "Authorization")
	entry, cached, err := g.chartArchive(ctx, c, a)
	if err != nil {
		if errors.Is(err, cache.ErrIntegrity) {
			integrityMismatches.Add(1)
		}
		g.chartFailure(w, r, c, err)
		return
	}
	coverage, err := g.inspectChart(ctx, entry)
	if err != nil || coverage.Name != a.Name || coverage.Version != a.Version {
		g.reply(w, c.id, 502, "chart does not match its index entry")
		return
	}
	m, err := g.decideChart(ctx, c, &manifestResult{
		version: a.Version,
		detail:  manifestDetail{Digest: a.Digest, Reference: a.Version, Images: coverage.Images, Missing: coverage.Missing},
	})
	if err != nil {
		g.chartFailure(w, r, c, err)
		return
	}
	if m.decision.Withhold() {
		g.recordManifest(w, r, c, m)
		return
	}
	var content io.Reader
	size := entry.Size
	if c.req.Variant == ".prov" {
		var proof []byte
		for _, source := range a.Sources {
			proof, err = g.cache.Provenance(ctx, c.repo, source)
			if err == nil {
				break
			}
		}
		if err != nil {
			g.chartFailure(w, r, c, err)
			return
		}
		content, size = bytes.NewReader(proof), int64(len(proof))
	} else {
		body, err := g.cache.Open(ctx, entry)
		if err != nil {
			g.fail(w, r, c.id, 503, "cannot open chart", err)
			return
		}
		defer body.Close()
		content = body
	}
	if !g.recordManifest(w, r, c, m) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(200)
	if r.Method == http.MethodGet {
		if n, err := send(w, content); err == nil && n == size && c.req.Variant == "" {
			g.cache.RecordServed(cached)
		}
	}
}

func (g *gateway) chartFailure(w http.ResponseWriter, r *http.Request, c *call, err error) {
	if errors.Is(err, cache.ErrNotFound) {
		g.reply(w, c.id, 404, "chart or provenance file not found")
		return
	}
	g.fail(w, r, c.id, 502, "unable to retrieve a verified chart", err)
}

func (g *gateway) chartArchive(ctx context.Context, c *call, a helm.Archive) (cache.Entry, bool, error) {
	key := core.ArtifactKey("helm:" + a.Digest)
	entry, cached, err := g.cache.Lookup(ctx, c.repo, key)
	if err != nil {
		return cache.Entry{}, false, err
	}
	if !cached {
		at := adapter.Located{Version: core.VersionRef{Version: a.Version}, Integrity: a.Integrity}
		for _, source := range a.Sources {
			at.Source.Path = source
			entry, err = g.cache.FillChart(ctx, c.repo, key, at)
			if err == nil {
				break
			}
		}
		if err != nil {
			return cache.Entry{}, false, err
		}
	}
	if !bytes.Equal(entry.Blob[:], a.Integrity.Digest) {
		return cache.Entry{}, false, cache.ErrIntegrity
	}
	return entry, cached, nil
}

func (g *gateway) chartIndex(w http.ResponseWriter, r *http.Request, c *call, idx *helm.Index) {
	qs := make([]policy.Query, len(idx.Packages))
	for i, p := range idx.Packages {
		qs[i] = policy.Query{Repo: c.repo, Consumer: c.consumer, Package: p.Package, Versions: p.Versions}
	}
	decideCalls.Add(int64(len(qs)))
	results, err := g.eng.DecideMany(r.Context(), qs)
	if err != nil {
		g.fail(w, r, c.id, 503, "findings unavailable", err)
		return
	}
	for _, pd := range results {
		deferImageChecksUntilPull(pd.Decisions)
		c.req.Package = pd.Package
		if ev, ok := filtered(c, pd); ok && !g.record(w, r, c, ev) {
			return
		}
	}
	body, err := idx.Render(results)
	if err != nil {
		g.fail(w, r, c.id, 502, "cannot render chart index", err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	writeMetadata(w, r, core.Response{Status: http.StatusOK, Body: body})
}

func deferImageChecksUntilPull(decisions []core.Decision) {
	for i, d := range decisions {
		if d.Basis == core.ByUnverified {
			decisions[i] = core.Decision{Version: d.Version, Effect: core.EffectAllow}
		}
	}
}
