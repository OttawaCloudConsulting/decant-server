// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// plumbing answers a repository document that the adapter builds from the base URL alone. It
// reads nothing upstream, decides nothing and records nothing.
func (g *gateway) plumbing(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := c.a.(adapter.Plumber)
	if !ok {
		g.reply(w, c.id, http.StatusNotFound, "not found")
		return
	}
	resp := p.RenderPlumbing(c.req, g.base(r, c.repo))
	if r.Method == http.MethodHead {
		resp.Body = nil
	}
	write(w, resp)
}

// FeedDetail is the Detail of an AdvisoryFeedServed event. It lists every version the feed
// warned about, by package and grouped by identical facts, and the path of each stored document
// the feed left out because it did not index.
type FeedDetail struct {
	Warned   int           `json:"warned"`
	Packages []FeedPackage `json:"packages"`
	Skipped  []string      `json:"skipped,omitzero"`
}

type FeedPackage struct {
	Name   string               `json:"name"`
	Groups []audit.OutcomeGroup `json:"groups"`
}

// feed answers the versions that decant warns this consumer about, across every package whose
// version list the repository has stored. It reads stored copies only, decides each package
// once, and records one event before it sends a byte.
func (g *gateway) feed(w http.ResponseWriter, r *http.Request, c *call) {
	a, ok := c.a.(adapter.AdvisoryFeeder)
	if !ok {
		g.reply(w, c.id, http.StatusNotFound, "not found")
		return
	}
	ctx := r.Context()
	refs, err := g.cache.StoredRefs(ctx, c.repo)
	if err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "the metadata cache is unavailable", err)
		return
	}
	feed := adapter.Feed{Base: g.base(r, c.repo), RequestID: c.id}
	detail := FeedDetail{Packages: []FeedPackage{}}
	ev := audit.Event{
		RequestID: c.id, Kind: audit.AdvisoryFeedServed, Consumer: c.consumer, Repo: c.repo,
		Package: core.PackageRef{Ecosystem: c.a.Ecosystem()},
	}
	for _, ref := range refs {
		req, ok := a.FeedRequest(ref)
		if !ok {
			continue
		}
		src := &source{MetadataSource: g.cache.Stored(c.repo, cache.DefaultBudget)}
		idx, err := c.a.Index(ctx, req, src)
		if err != nil {
			// A document that does not parse, or that needs one the cache does not hold, is
			// left out. Any other read failure is the cache's own.
			if src.err != nil && !errors.Is(src.err, cache.ErrNotFound) && !errors.Is(src.err, cache.ErrBudget) {
				g.fail(w, r, c.id, http.StatusServiceUnavailable, "the metadata cache is unavailable", err)
				return
			}
			g.log.Warn("gateway: the advisory feed leaves out a stored document", "request_id", c.id, "ref", ref.Path, "err", err)
			detail.Skipped = append(detail.Skipped, ref.Path)
			continue
		}
		versions := idx.Versions()
		decideCalls.Add(1)
		pd, err := g.eng.Decide(ctx, policy.Query{
			Consumer: c.consumer, Repo: c.repo, Package: req.Package, Versions: versions,
		})
		if err != nil {
			g.fail(w, r, c.id, http.StatusServiceUnavailable, "findings unavailable", err)
			return
		}
		ev.Decision.PolicyGen = max(ev.Decision.PolicyGen, pd.PolicyGen)
		ev.Decision.FindingsGen = max(ev.Decision.FindingsGen, pd.FindingsGen)
		var warned outcomes
		for i := range pd.Decisions {
			d := &pd.Decisions[i]
			if d.Effect != core.EffectWarn {
				continue
			}
			top := topFinding(d.Findings)
			feed.Entries = append(feed.Entries, adapter.FeedEntry{
				Package: req.Package, Version: versions[i], Severity: top.Severity, Explain: advisoryPage(top.ID),
			})
			warned.add(d, pd, versions[i].Version)
		}
		if len(warned.groups) > 0 {
			detail.Packages = append(detail.Packages, FeedPackage{Name: req.Package.Name, Groups: warned.groups})
		}
	}
	resp, err := a.RenderFeed(c.req, feed)
	if err != nil {
		g.fail(w, r, c.id, http.StatusInternalServerError, "the advisory feed could not be rendered", err)
		return
	}
	detail.Warned = len(feed.Entries)
	ev.Detail, _ = json.Marshal(detail)
	if !g.record(w, r, c, ev) {
		return
	}
	h := w.Header()
	for k, vs := range resp.Header {
		h[http.CanonicalHeaderKey(k)] = vs
	}
	h.Set("Cache-Control", "private, no-cache")
	h.Set("Vary", "Authorization")
	w.WriteHeader(resp.Status)
	sendBytes(w, resp.Body)
}

// topFinding is the most severe of a warned version's findings, the first of equals. Decide warns
// only on a finding, so fs holds at least one.
func topFinding(fs []core.Finding) core.Finding {
	var top core.Finding
	for _, f := range fs {
		if f.Severity > top.Severity {
			top = f
		}
	}
	return top
}

// advisoryPage is a finding's public page on osv.dev. decant serves no explain page of its own,
// and the feed's request ID is in its advisory_feed_served event.
func advisoryPage(id string) *url.URL {
	return &url.URL{Scheme: "https", Host: "osv.dev", Path: "/vulnerability/" + id, RawPath: "/vulnerability/" + url.PathEscape(id)}
}
