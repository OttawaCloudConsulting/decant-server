// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// artifact is request path 4b. A cached artifact takes its version from the catalog. Any other
// is located in its package's metadata. The version is decided on every request. A withheld
// artifact is refused without contacting upstream. Otherwise the file is filled and verified,
// and only then recorded as served and streamed. Every decided request records one event.
func (g *gateway) artifact(w http.ResponseWriter, r *http.Request, c *call) {
	ctx := r.Context()
	e, cached, err := g.cache.Lookup(ctx, c.repo, c.req.Artifact)
	if err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "the artifact cache is unavailable", err)
		return
	}
	var at adapter.Located
	version := e.Version
	if !cached {
		if g.refuseName(w, r, c) {
			return
		}
		var ok bool
		if at, ok = g.locate(w, r, c); !ok {
			return
		}
		version = at.Version
	}
	decideCalls.Add(1)
	pd, err := g.eng.Decide(ctx, policy.Query{
		Consumer: c.consumer, Repo: c.repo, Package: c.req.Package, Versions: []core.VersionRef{version},
	})
	if err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "findings unavailable", err)
		return
	}
	d := &pd.Decisions[0]
	ev := audit.Event{
		RequestID: c.id, Kind: audit.ArtifactRefused, Consumer: c.consumer, Repo: c.repo,
		Package: c.req.Package, Version: version.Version, Decision: facts(d, pd),
	}
	if d.Withhold() {
		if g.record(w, r, c, ev) {
			refusal := adapter.Refusal{Decision: *d, RequestID: c.id}
			if g.publicURL != "" {
				refusal.Explain, _ = url.Parse(g.publicURL + "/requests/" + c.id)
			}
			write(w, c.a.Refuse(c.req, refusal))
		}
		return
	}
	if !cached {
		e, err = g.cache.Fill(ctx, c.repo, c.req.Artifact, at)
	}
	var body io.ReadCloser
	if err == nil {
		body, err = g.cache.Open(ctx, e)
	}
	if err != nil {
		status, reason, msg := failure(err)
		if reason == reasonIntegrity {
			integrityMismatches.Add(1)
		}
		ev.Decision.Reason = reason
		if g.record(w, r, c, ev) {
			g.fail(w, r, c.id, status, msg, err)
		}
		return
	}
	defer body.Close()
	ev.Kind = audit.ArtifactServed
	if !g.record(w, r, c, ev) {
		return
	}
	h := w.Header()
	h["Content-Type"] = headerCTOctetStream
	h.Set("Content-Length", strconv.FormatInt(e.Size, 10))
	h["Cache-Control"] = headerCachePrivate
	h["Vary"] = headerVaryAuth
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if n, err := sendSized(w, body, e.Size); err == nil && n == e.Size {
		g.cache.RecordServed(cached)
	}
}

// refuseName answers a request for a package that policy blocks at every version, before
// anything reads upstream, so an internal package's name stays here. It reports whether it
// answered. A client may ask its other sources for such a name too, and uv and Composer give up
// on all of them after a 403, so metadata gets the 404 that upstream gives for a name it does
// not know. Go does not: on a 404 it fetches from the next proxy or the module's own host.
func (g *gateway) refuseName(w http.ResponseWriter, r *http.Request, c *call) bool {
	pd, ok := g.eng.DecideName(policy.Query{Consumer: c.consumer, Repo: c.repo, Package: c.req.Package})
	if !ok {
		return false
	}
	d := pd.Decisions[0]
	if !g.record(w, r, c, audit.Event{
		RequestID: c.id, Kind: audit.ArtifactRefused, Consumer: c.consumer, Repo: c.repo,
		Package: c.req.Package, Decision: facts(&d, pd),
	}) {
		return true
	}
	refusal := adapter.Refusal{Decision: d, RequestID: c.id}
	refusal.Decision.Version.Version = "*"
	if g.publicURL != "" {
		refusal.Explain, _ = url.Parse(g.publicURL + "/requests/" + c.id)
	}
	if c.req.Kind == adapter.Artifact || c.req.Package.Ecosystem == core.Go {
		write(w, c.a.Refuse(c.req, refusal))
		return true
	}
	msg := c.req.Package.Name + " is blocked at every version (" + string(d.Reason) + ")"
	if refusal.Explain != nil {
		msg += ", details at " + refusal.Explain.String()
	}
	g.reply(w, c.id, http.StatusNotFound, msg)
	return true
}

// locate finds the artifact in its package's metadata. When the stored copy does not list it,
// the copy may predate the version, so locate revalidates it upstream and looks again, at most
// once a minute per package. An artifact the metadata still does not list is a 404.
func (g *gateway) locate(w http.ResponseWriter, r *http.Request, c *call) (adapter.Located, bool) {
	at, ok, err := g.find(r, c, g.cache.Source(c.repo, cache.DefaultBudget), w)
	if err == nil && !ok {
		key := string(c.repo) + "\x00" + c.req.Package.Name
		run, wait := g.rechecks.begin(key, time.Now())
		if run {
			at, ok, err = g.find(r, c, g.cache.Revalidate(c.repo, cache.DefaultBudget), w)
			g.rechecks.end(key)
		} else {
			// Another request is revalidating this package, or did so since this one read the
			// cache. Its result lands in the cache, so wait for it to end and look again.
			if wait != nil {
				select {
				case <-wait:
				case <-r.Context().Done():
					return adapter.Located{}, false
				}
			}
			at, ok, err = g.find(r, c, g.cache.Source(c.repo, cache.DefaultBudget), w)
		}
	}
	if err == nil && !ok {
		g.reply(w, c.id, http.StatusNotFound, "upstream lists no file "+string(c.req.Artifact))
	}
	return at, ok
}

// find indexes the package's metadata read through ms and locates the artifact in it. A failed
// Index has been answered when err is set. When a cached metadata index for the same upstream
// document is still valid, Locate runs against it without re-parsing the raw metadata.
func (g *gateway) find(r *http.Request, c *call, ms adapter.MetadataSource, w http.ResponseWriter) (adapter.Located, bool, error) {
	src := &source{MetadataSource: ms}
	key := indexCacheKey{
		repo:     c.repo,
		variant:  c.req.Variant,
		pkg:      c.req.Package,
		upstream: upstreamRefKey(c.req.Upstream),
	}
	catalogEpoch := g.cache.CatalogEpoch()
	var singlePrefetch [1]recordedRead
	var prefetched []recordedRead
	if entry := g.indexes.get(key); entry != nil && entry.catalogEpoch == catalogEpoch {
		matched := true
		if len(entry.deps) <= len(singlePrefetch) {
			prefetched = singlePrefetch[:0]
		} else {
			prefetched = make([]recordedRead, 0, len(entry.deps))
		}
		for _, dep := range entry.deps {
			doc, err := src.Read(r.Context(), dep.ref)
			prefetched = append(prefetched, recordedRead{key: dep.key, doc: doc, err: err})
			if err != nil || doc.Gen != dep.gen || doc.Digest != dep.digest || !headersEqual(doc.Header, dep.header) {
				matched = false
				break
			}
		}
		if matched && g.cache.CatalogEpoch() == catalogEpoch {
			if at, ok := entry.idx.Locate(c.req.Artifact); ok {
				return at, true, nil
			}
		}
	}
	var idxSrc adapter.MetadataSource = src
	if len(prefetched) > 0 {
		idxSrc = &recordingSource{base: src, prefetched: prefetched}
	}
	idx, err := c.a.Index(r.Context(), c.req, idxSrc)
	if err != nil {
		g.indexFailed(w, r, c, src.err, err)
		return adapter.Located{}, false, err
	}
	at, ok := idx.Locate(c.req.Artifact)
	return at, ok, nil
}

// rechecks remembers when each package's metadata was last revalidated for a file it did not
// list, so a client asking for files that do not exist cannot make one upstream request each,
// and which revalidations are still running, so that other misses can wait for them.
type rechecks struct {
	mu      sync.Mutex
	last    map[string]time.Time
	running map[string]chan struct{}
}

const recheckEvery = time.Minute

// begin reports whether the caller should revalidate key now, and if so records that it does;
// the caller must then call end. When another caller's revalidation of key is running, begin
// returns a channel that closes when it ends. Entries older than recheckEvery are dropped once
// the map holds 4,096.
func (rc *rechecks) begin(key string, now time.Time) (run bool, wait <-chan struct{}) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if ch, ok := rc.running[key]; ok {
		return false, ch
	}
	if t, ok := rc.last[key]; ok && now.Sub(t) < recheckEvery {
		return false, nil
	}
	if len(rc.last) >= 4096 {
		for k, t := range rc.last {
			if now.Sub(t) >= recheckEvery {
				delete(rc.last, k)
			}
		}
	}
	rc.last[key] = now
	rc.running[key] = make(chan struct{})
	return true, nil
}

func (rc *rechecks) end(key string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	close(rc.running[key])
	delete(rc.running, key)
}

// record writes ev and waits for its receipt. Without one, the request gets a 503 and no
// package bytes, whatever the decision and the failure mode.
func (g *gateway) record(w http.ResponseWriter, r *http.Request, c *call, ev audit.Event) bool {
	if _, err := g.rec.Record(r.Context(), ev); err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "the audit log is unavailable", err)
		return false
	}
	countDecision(ev)
	return true
}

const reasonIntegrity core.ReasonCode = "integrity_mismatch"

// failure maps a fill or open that failed after the decision to the answer and to the reason
// that the refusal event records in place of the decision's own.
func failure(err error) (status int, reason core.ReasonCode, msg string) {
	switch {
	case errors.Is(err, cache.ErrArtifactTooLarge):
		return http.StatusBadGateway, "artifact_too_large", "the upstream file exceeds the 4 GiB cache fill limit"
	case errors.Is(err, cache.ErrIntegrity):
		return http.StatusBadGateway, reasonIntegrity, "the file from upstream failed verification and was not served"
	case errors.Is(err, cache.ErrUpstream), errors.Is(err, cache.ErrNotFound):
		return http.StatusBadGateway, "upstream_failed", "upstream did not deliver the file"
	}
	return http.StatusServiceUnavailable, "cache_failed", "the artifact cache is unavailable"
}
