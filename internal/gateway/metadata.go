// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// metadata is request path 4a: index the raw document, decide every version it lists, render
// what the caller may see, record what was withheld or passed through, then answer.
func (g *gateway) metadata(w http.ResponseWriter, r *http.Request, c *call) {
	entry, idx, versions, readErr, err := g.indexMetadata(r.Context(), c)
	if err != nil {
		g.indexFailed(w, r, c, readErr, err)
		return
	}
	decideCalls.Add(1)
	pd, err := g.eng.Decide(r.Context(), policy.Query{
		Consumer: c.consumer, Repo: c.repo, Package: c.req.Package, Versions: versions,
	})
	if err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "findings unavailable", err)
		return
	}
	baseURL, baseStr := g.baseWithString(r, c.repo)
	resp, tag, err := g.renderMetadata(c.repo, entry, idx, versions, baseURL, baseStr, pd)
	if errors.Is(err, adapter.ErrAllWithheld) {
		if ev, ok := filtered(c, pd); ok {
			if _, err := g.rec.Record(r.Context(), ev); err != nil {
				g.fail(w, r, c.id, http.StatusServiceUnavailable, "the audit log is unavailable", err)
				return
			}
		}
		var d core.Decision
		for i := range pd.Decisions {
			if pd.Decisions[i].Withhold() {
				d = pd.Decisions[i]
				break
			}
		}
		refusal := adapter.Refusal{Decision: d, RequestID: c.id}
		if g.publicURL != "" {
			refusal.Explain, _ = url.Parse(g.publicURL + "/requests/" + c.id)
		}
		refResp := c.a.Refuse(c.req, refusal)
		for k, vs := range refResp.Header {
			w.Header()[http.CanonicalHeaderKey(k)] = slices.Clone(vs)
		}
		w.WriteHeader(refResp.Status)
		if r.Method != http.MethodHead {
			sendBytes(w, refResp.Body)
		}
		return
	}
	if err != nil {
		g.fail(w, r, c.id, http.StatusBadGateway, "the upstream document could not be rendered", err)
		return
	}
	if ev, ok := filtered(c, pd); ok {
		if _, err := g.rec.Record(r.Context(), ev); err != nil {
			g.fail(w, r, c.id, http.StatusServiceUnavailable, "the audit log is unavailable", err)
			return
		}
	}

	writeMetadataTag(w, r, resp, tag)
}

type unchangedDigester interface {
	UnchangedDigest(body []byte) ([32]byte, bool)
}

func (g *gateway) renderMetadata(repo core.RepoID, entry *indexCacheEntry, idx adapter.Index, versions []core.VersionRef, baseURL *url.URL, baseStr string, pd core.PackageDecisions) (core.Response, string, error) {
	if entry != nil {
		if resp, tag, ok := entry.lookupRendered(baseStr, pd.Decisions); ok {
			return resp, tag, nil
		}
	}
	decisions := make(map[core.VersionRef]*core.Decision, len(versions))
	for i := range pd.Decisions {
		decisions[versions[i]] = &pd.Decisions[i]
	}
	var warnMemo warningMemo
	resp, err := idx.Render(adapter.View{
		Base: baseURL,
		Withheld: func(v core.VersionRef) bool {
			d, ok := decisions[v]
			return !ok || d.Withhold()
		},
		Warning: func(v core.VersionRef) (string, bool) {
			if d, ok := decisions[v]; ok && d.Effect == core.EffectWarn {
				return warnMemo.format(d), true
			}
			return "", false
		},
		ArtifactSource: func(raw string) (string, bool) {
			return g.cache.ArtifactSource(repo, raw)
		},
	})
	if err != nil {
		return core.Response{}, "", err
	}
	var tag string
	if ud, ok := idx.(unchangedDigester); ok {
		if sum, ok := ud.UnchangedDigest(resp.Body); ok {
			tag = etagFromDigest(sum)
		}
	}
	if tag == "" {
		tag = etag(resp.Body)
	}
	if entry != nil {
		g.indexes.storeRendered(entry, baseStr, pd.Decisions, resp, tag)
	}
	return resp, tag, nil
}

func (g *gateway) indexMetadata(ctx context.Context, c *call) (*indexCacheEntry, adapter.Index, []core.VersionRef, error, error) {
	key := indexCacheKey{
		repo:     c.repo,
		variant:  c.req.Variant,
		pkg:      c.req.Package,
		upstream: upstreamRefKey(c.req.Upstream),
	}
	catalogEpoch := g.cache.CatalogEpoch()
	entry := g.indexes.get(key)
	var prefetched []recordedRead
	var src *source
	if entry != nil && entry.catalogEpoch == catalogEpoch {
		if len(entry.deps) == 1 {
			dep := entry.deps[0]
			doc, err := g.cache.ReadMetadata(ctx, c.repo, cache.DefaultBudget, dep.ref)
			if err == nil && doc.Gen == dep.gen && doc.Digest == dep.digest && headersEqual(doc.Header, dep.header) && g.cache.CatalogEpoch() == catalogEpoch {
				return entry, entry.idx, entry.versions, nil, nil
			}
			remBudget := cache.DefaultBudget
			if remBudget.Docs > 0 {
				remBudget.Docs--
			}
			src = &source{MetadataSource: g.cache.Source(c.repo, remBudget), err: err}
			prefetched = []recordedRead{{key: dep.key, doc: doc, err: err}}
		} else {
			src = &source{MetadataSource: g.cache.Source(c.repo, cache.DefaultBudget)}
			matched := true
			prefetched = make([]recordedRead, 0, len(entry.deps))
			for _, dep := range entry.deps {
				doc, err := src.Read(ctx, dep.ref)
				prefetched = append(prefetched, recordedRead{key: dep.key, doc: doc, err: err})
				if err != nil || doc.Gen != dep.gen || doc.Digest != dep.digest || !headersEqual(doc.Header, dep.header) {
					matched = false
					break
				}
			}
			if matched && g.cache.CatalogEpoch() == catalogEpoch {
				return entry, entry.idx, entry.versions, nil, nil
			}
		}
	}
	if src == nil {
		src = &source{MetadataSource: g.cache.Source(c.repo, cache.DefaultBudget)}
	}

	rec := &recordingSource{base: src, prefetched: prefetched}
	idx, err := c.a.Index(ctx, c.req, rec)
	if err != nil {
		return nil, nil, nil, src.err, err
	}
	versions := idx.Versions()
	var outEntry *indexCacheEntry
	if len(rec.deps) > 0 && g.cache.CatalogEpoch() == catalogEpoch {
		outEntry = &indexCacheEntry{
			key:          key,
			catalogEpoch: catalogEpoch,
			idx:          idx,
			versions:     versions,
			deps:         rec.deps,
			size:         rec.totalBytes,
		}
		g.indexes.put(key, outEntry)
	}
	return outEntry, idx, versions, nil, nil
}

type indexCacheKey struct {
	repo     core.RepoID
	variant  string
	pkg      core.PackageRef
	upstream string
}

type indexDep struct {
	ref    core.UpstreamRef
	key    string
	gen    uint64
	digest [32]byte
	header map[string][]string
}

type recordedRead struct {
	key string
	doc adapter.RawDocument
	err error
}

type recordingSource struct {
	base       adapter.MetadataSource
	prefetched []recordedRead
	deps       []indexDep
	totalBytes int64
}

func (r *recordingSource) ArtifactSource(raw string) (string, bool) {
	if c, ok := r.base.(adapter.ArtifactSourceChecker); ok {
		return c.ArtifactSource(raw)
	}
	return "", false
}

func (r *recordingSource) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	k := upstreamRefKey(ref)
	for i := range r.prefetched {
		if r.prefetched[i].key == k {
			got := r.prefetched[i]
			r.prefetched[i].key = ""
			if got.err == nil {
				r.deps = append(r.deps, indexDep{ref: ref, key: k, gen: got.doc.Gen, digest: got.doc.Digest, header: got.doc.Header})
				r.totalBytes += int64(len(got.doc.Body))
			}
			return got.doc, got.err
		}
	}
	doc, err := r.base.Read(ctx, ref)
	if err == nil {
		r.deps = append(r.deps, indexDep{ref: ref, key: k, gen: doc.Gen, digest: doc.Digest, header: doc.Header})
		r.totalBytes += int64(len(doc.Body))
	}
	return doc, err
}

func upstreamRefKey(ref core.UpstreamRef) string {
	if len(ref.Header) == 0 {
		return ref.Path
	}
	if len(ref.Header) == 1 {
		for k, vs := range ref.Header {
			if len(vs) == 1 {
				return ref.Path + "\n" + http.CanonicalHeaderKey(k) + ": " + vs[0]
			}
			return ref.Path + "\n" + http.CanonicalHeaderKey(k) + ": " + strings.Join(vs, ", ")
		}
	}
	lines := make([]string, 1, 1+len(ref.Header))
	lines[0] = ref.Path
	for k, vs := range ref.Header {
		lines = append(lines, http.CanonicalHeaderKey(k)+": "+strings.Join(vs, ", "))
	}
	slices.Sort(lines[1:])
	return strings.Join(lines, "\n")
}

func headersEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || !slices.Equal(av, bv) {
			return false
		}
	}
	return true
}

const (
	indexCacheMaxEntries   = 256
	indexCacheMaxBytes     = 64 << 20
	indexCacheMaxEntry     = 16 << 20
	renderedViewsPerEntry  = 4
	renderedViewMaxBodyLen = 8 << 20

	// Estimated per-element size of warnSig on 64-bit platforms (int + string header + slice header).
	warnSigStructBytes = 48
)

const (
	flagAllow uint8 = iota
	flagWithhold
	flagWarn
)

type warnSig struct {
	idx    int
	reason core.ReasonCode
	ids    []string
}

type renderedView struct {
	base     string
	flags    []uint8
	warned   []warnSig
	resp     core.Response
	etag     string
	memBytes int64
}

type indexCacheEntry struct {
	key          indexCacheKey
	catalogEpoch uint64
	idx          adapter.Index
	versions     []core.VersionRef
	deps         []indexDep
	size         int64
	prev         *indexCacheEntry
	next         *indexCacheEntry

	renderMu sync.RWMutex
	rendered []renderedView
}

func (e *indexCacheEntry) lookupRendered(base string, ds []core.Decision) (core.Response, string, bool) {
	e.renderMu.RLock()
	defer e.renderMu.RUnlock()
	for i := range e.rendered {
		rv := &e.rendered[i]
		if rv.base == base && decisionViewEqual(rv, ds) {
			return rv.resp, rv.etag, true
		}
	}
	return core.Response{}, "", false
}

func buildRenderedView(base string, ds []core.Decision, resp core.Response, tag string) renderedView {
	flags := make([]uint8, len(ds))
	warnCount := 0
	for i := range ds {
		d := &ds[i]
		switch {
		case d.Withhold():
			flags[i] = flagWithhold
		case d.Effect == core.EffectWarn:
			flags[i] = flagWarn
			warnCount++
		}
	}
	var warned []warnSig
	var idBytes int64
	if warnCount > 0 {
		warned = make([]warnSig, 0, warnCount)
		type findingPtrKey struct {
			ptr *core.Finding
			n   int
		}
		var interned map[findingPtrKey][]string
		for i := range ds {
			if flags[i] != flagWarn {
				continue
			}
			d := &ds[i]
			var ids []string
			if len(d.Findings) > 0 {
				pk := findingPtrKey{ptr: &d.Findings[0], n: len(d.Findings)}
				var ok bool
				if interned != nil {
					ids, ok = interned[pk]
				}
				if !ok {
					ids = make([]string, len(d.Findings))
					for j := range d.Findings {
						ids[j] = d.Findings[j].ID
						idBytes += int64(len(ids[j]))
					}
					idBytes += int64(cap(ids)) * 16
					if interned == nil {
						interned = make(map[findingPtrKey][]string, 4)
					}
					interned[pk] = ids
				}
			}
			warned = append(warned, warnSig{idx: i, reason: d.Reason, ids: ids})
		}
	}
	mem := int64(cap(resp.Body)) + int64(cap(flags)) + int64(cap(warned))*warnSigStructBytes + idBytes
	return renderedView{base: base, flags: flags, warned: warned, resp: resp, etag: tag, memBytes: mem}
}

func (ic *indexCache) storeRendered(e *indexCacheEntry, base string, ds []core.Decision, resp core.Response, tag string) {
	if int64(len(resp.Body)) > renderedViewMaxBodyLen {
		return
	}
	// Right-size heavily filtered responses so caching a small body never pins a large
	// upstream-sized backing array.
	if cap(resp.Body) > len(resp.Body)+max(len(resp.Body)/4, 256) {
		body := make([]byte, len(resp.Body))
		copy(body, resp.Body)
		resp.Body = body
	}
	if int64(cap(resp.Body)) > renderedViewMaxBodyLen {
		return
	}
	rv := buildRenderedView(base, ds, resp, tag)
	if rv.memBytes > renderedViewMaxBodyLen {
		return
	}
	var delta int64
	e.renderMu.Lock()
	for i := range e.rendered {
		if e.rendered[i].base == base && decisionViewEqual(&e.rendered[i], ds) {
			e.renderMu.Unlock()
			return
		}
	}
	if len(e.rendered) >= renderedViewsPerEntry {
		delta = rv.memBytes - e.rendered[0].memBytes
		copy(e.rendered, e.rendered[1:])
		e.rendered[len(e.rendered)-1] = rv
	} else {
		delta = rv.memBytes
		e.rendered = append(e.rendered, rv)
	}
	e.renderMu.Unlock()

	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.items[e.key] != e {
		return
	}
	if e != ic.head {
		ic.unlink(e)
		ic.pushFront(e)
	}
	e.size += delta
	ic.bytes += delta
	for ic.bytes > indexCacheMaxBytes && ic.tail != nil {
		old := ic.tail
		ic.unlink(old)
		ic.bytes -= old.size
		delete(ic.items, old.key)
	}
}

func decisionViewEqual(rv *renderedView, ds []core.Decision) bool {
	if len(rv.flags) != len(ds) {
		return false
	}
	w := 0
	for i := range ds {
		d := &ds[i]
		f := flagAllow
		switch {
		case d.Withhold():
			f = flagWithhold
		case d.Effect == core.EffectWarn:
			f = flagWarn
		}
		if rv.flags[i] != f {
			return false
		}
		if f == flagWarn {
			if w >= len(rv.warned) || rv.warned[w].idx != i {
				return false
			}
			ws := &rv.warned[w]
			w++
			if ws.reason != d.Reason || len(ws.ids) != len(d.Findings) {
				return false
			}
			for j := range ws.ids {
				if ws.ids[j] != d.Findings[j].ID {
					return false
				}
			}
		}
	}
	return w == len(rv.warned)
}

type indexCache struct {
	hasItems atomic.Bool
	mu       sync.Mutex
	items    map[indexCacheKey]*indexCacheEntry
	head     *indexCacheEntry
	tail     *indexCacheEntry
	bytes    int64
}

func (ic *indexCache) get(k indexCacheKey) *indexCacheEntry {
	if !ic.hasItems.Load() {
		return nil
	}
	ic.mu.Lock()
	e := ic.items[k]
	if e != nil && e != ic.head {
		ic.unlink(e)
		ic.pushFront(e)
	}
	ic.mu.Unlock()
	return e
}

func (ic *indexCache) put(k indexCacheKey, e *indexCacheEntry) {
	if e.size > indexCacheMaxEntry {
		return
	}
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.items == nil {
		ic.items = make(map[indexCacheKey]*indexCacheEntry, 32)
	}
	if old, ok := ic.items[k]; ok {
		ic.unlink(old)
		ic.bytes -= old.size
		delete(ic.items, k)
	}
	for (len(ic.items) >= indexCacheMaxEntries || ic.bytes+e.size > indexCacheMaxBytes) && ic.tail != nil {
		old := ic.tail
		ic.unlink(old)
		ic.bytes -= old.size
		delete(ic.items, old.key)
	}
	ic.items[k] = e
	ic.pushFront(e)
	ic.bytes += e.size
	ic.hasItems.Store(true)
}

func (ic *indexCache) unlink(e *indexCacheEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		ic.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		ic.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

func (ic *indexCache) pushFront(e *indexCacheEntry) {
	e.prev = nil
	e.next = ic.head
	if ic.head != nil {
		ic.head.prev = e
	} else {
		ic.tail = e
	}
	ic.head = e
}

func writeMetadata(w http.ResponseWriter, r *http.Request, resp core.Response) {
	writeMetadataTag(w, r, resp, etag(resp.Body))
}

func writeMetadataTag(w http.ResponseWriter, r *http.Request, resp core.Response, tag string) {
	h := w.Header()
	if matches(r.Header["If-None-Match"], tag) {
		for k, vs := range resp.Header {
			if k == "Content-Type" {
				continue
			}
			ck := http.CanonicalHeaderKey(k)
			if ck == "Content-Type" {
				continue
			}
			h[ck] = slices.Clone(vs)
		}
		h["Etag"] = []string{tag}
		h["Cache-Control"] = headerCachePrivate
		h["Vary"] = headerVaryAuthAcc
		w.WriteHeader(http.StatusNotModified)
		return
	}
	for k, vs := range resp.Header {
		if k == "Content-Type" {
			h["Content-Type"] = vs[:len(vs):len(vs)]
		} else {
			h[http.CanonicalHeaderKey(k)] = slices.Clone(vs)
		}
	}
	h["Etag"] = []string{tag}
	h["Cache-Control"] = headerCachePrivate
	h["Vary"] = headerVaryAuthAcc
	h["Content-Length"] = []string{strconv.Itoa(len(resp.Body))}
	w.WriteHeader(resp.Status)
	if r.Method != http.MethodHead {
		sendBytes(w, resp.Body)
	}
}

// source keeps the first error a Read returned, so a failed Index can be told apart from a
// document that failed to parse.
type source struct {
	adapter.MetadataSource
	err error
}

func (s *source) ArtifactSource(raw string) (string, bool) {
	if c, ok := s.MetadataSource.(adapter.ArtifactSourceChecker); ok {
		return c.ArtifactSource(raw)
	}
	return "", false
}

func (s *source) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	doc, err := s.MetadataSource.Read(ctx, ref)
	if err != nil && s.err == nil {
		s.err = err
	}
	return doc, err
}

// indexFailed answers a failed Index. A read that failed is the cache's error; a read that
// succeeded means the upstream document itself was unusable.
func (g *gateway) indexFailed(w http.ResponseWriter, r *http.Request, c *call, read, err error) {
	switch {
	case read == nil:
		g.fail(w, r, c.id, http.StatusBadGateway, "the upstream document could not be read", err)
	case errors.Is(read, cache.ErrNotFound):
		g.reply(w, c.id, http.StatusNotFound, "upstream has no package "+c.req.Package.Name)
	case errors.Is(read, cache.ErrUpstream):
		g.fail(w, r, c.id, http.StatusBadGateway, "upstream failed and no copy is cached", err)
	case errors.Is(read, cache.ErrBudget):
		g.fail(w, r, c.id, http.StatusBadGateway, "the upstream document is too large", err)
	default:
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "the metadata cache is unavailable", err)
	}
}

func (g *gateway) base(r *http.Request, repo core.RepoID) *url.URL {
	if u := g.repoBaseURL[repo]; u != nil {
		return u
	}
	if g.gatewayURL != nil {
		return g.gatewayURL.JoinPath(string(repo) + "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return &url.URL{Scheme: scheme, Host: r.Host, Path: "/" + string(repo) + "/"}
}

func (g *gateway) baseWithString(r *http.Request, repo core.RepoID) (*url.URL, string) {
	if u := g.repoBaseURL[repo]; u != nil {
		return u, g.repoBaseStr[repo]
	}
	u := g.base(r, repo)
	return u, u.String()
}

type warnSingleKey struct {
	reason core.ReasonCode
	id     string
}

type warningMemo struct {
	single map[warnSingleKey]string
	multi  map[string]string
	buf    []byte
}

// format returns the text a warned version carries, memoizing repeated decisions within one
// response. It holds nothing that changes per request, so equal decisions render equal bytes
// and keep their ETag.
func (m *warningMemo) format(d *core.Decision) string {
	switch len(d.Findings) {
	case 0:
		k := warnSingleKey{reason: d.Reason}
		if s, ok := m.single[k]; ok {
			return s
		}
		s := "decant warns: " + string(d.Reason)
		if m.single == nil {
			m.single = make(map[warnSingleKey]string, 4)
		}
		m.single[k] = s
		return s
	case 1:
		k := warnSingleKey{reason: d.Reason, id: d.Findings[0].ID}
		if s, ok := m.single[k]; ok {
			return s
		}
		s := "decant warns: " + string(d.Reason) + " (" + k.id + ")"
		if m.single == nil {
			m.single = make(map[warnSingleKey]string, 4)
		}
		m.single[k] = s
		return s
	default:
		m.buf = m.buf[:0]
		m.buf = append(m.buf, "decant warns: "...)
		m.buf = append(m.buf, d.Reason...)
		m.buf = append(m.buf, " ("...)
		for i, f := range d.Findings {
			if i > 0 {
				m.buf = append(m.buf, ", "...)
			}
			m.buf = append(m.buf, f.ID...)
		}
		m.buf = append(m.buf, ')')
		if s, ok := m.multi[string(m.buf)]; ok {
			return s
		}
		s := string(m.buf)
		if m.multi == nil {
			m.multi = make(map[string]string, 4)
		}
		m.multi[s] = s
		return s
	}
}

// recorded reports a version the event must list: one withheld, or one served although its
// decision was not applied, through fail-open with incomplete data or report-only.
func recorded(d *core.Decision) (withheld, passed bool) {
	if d.Withhold() {
		return true, false
	}
	return false, d.Basis == core.ByUnverified || (d.Effect == core.EffectBlock && !d.Enforced)
}

// filtered builds the one MetadataFiltered event for a response, with every withheld or
// passed-through version in a group of identical facts. It reports false when there is none.
func filtered(c *call, pd core.PackageDecisions) (audit.Event, bool) {
	var detail audit.MetadataDetail
	var hidden outcomes
	for i := range pd.Decisions {
		d := &pd.Decisions[i]
		withheld, passed := recorded(d)
		switch {
		case withheld:
			detail.Withheld++
		case passed:
			detail.PassedThrough++
		default:
			detail.Listed++
			continue
		}
		hidden.add(d, pd, d.Version.Version)
	}
	if len(hidden.groups) == 0 {
		return audit.Event{}, false
	}
	detail.Groups = hidden.groups
	// Listed counts every version the document shows, passed-through ones included.
	detail.Listed += detail.PassedThrough
	b, _ := json.Marshal(detail)
	return audit.Event{
		RequestID: c.id,
		Kind:      audit.MetadataFiltered,
		Consumer:  c.consumer,
		Repo:      c.repo,
		Package:   c.req.Package,
		Decision:  audit.DecisionFacts{PolicyGen: pd.PolicyGen, FindingsGen: pd.FindingsGen},
		Detail:    b,
	}, true
}

// outcomes groups versions by identical decision facts, in the order each group first appears.
type outcomes struct {
	groups []audit.OutcomeGroup
	at     map[string]int
	keyBuf []byte
}

func (o *outcomes) add(d *core.Decision, pd core.PackageDecisions, version string) {
	o.keyBuf = appendDecisionKey(o.keyBuf[:0], d)
	i, ok := o.at[string(o.keyBuf)]
	if !ok {
		if o.at == nil {
			o.at = map[string]int{}
		}
		i = len(o.groups)
		o.at[string(o.keyBuf)] = i
		o.groups = append(o.groups, audit.OutcomeGroup{Facts: facts(d, pd)})
	}
	o.groups[i].Versions = append(o.groups[i].Versions, version)
}

func appendDecisionKey(b []byte, d *core.Decision) []byte {
	b = strconv.AppendInt(b, int64(d.Effect), 10)
	b = append(b, 0)
	if d.Enforced {
		b = append(b, '1', 0)
	} else {
		b = append(b, '0', 0)
	}
	b = strconv.AppendInt(b, int64(d.Basis), 10)
	b = append(b, 0)
	b = append(b, d.Reason...)
	b = append(b, 0)
	b = append(b, d.Rule...)
	for i := range d.Findings {
		b = append(b, 0)
		b = append(b, d.Findings[i].ID...)
	}
	return b
}

func facts(d *core.Decision, pd core.PackageDecisions) audit.DecisionFacts {
	f := audit.DecisionFacts{
		Effect: d.Effect, Enforced: d.Enforced, Basis: d.Basis, Reason: d.Reason, Rule: d.Rule,
		PolicyGen: pd.PolicyGen, FindingsGen: pd.FindingsGen,
	}
	if len(d.Findings) > 0 {
		f.FindingIDs = make([]string, len(d.Findings))
		for i, x := range d.Findings {
			f.FindingIDs[i] = x.ID
			f.TopSeverity = max(f.TopSeverity, x.Severity)
		}
	}
	return f
}

// etag is a strong tag over the rendered bytes, never the upstream document's tag: that one
// would keep a client on an old filtered copy after an advisory or rule changed.
func etag(body []byte) string {
	return etagFromDigest(sha256.Sum256(body))
}

func etagFromDigest(sum [32]byte) string {
	var buf [1 + 43 + 1]byte
	buf[0] = '"'
	base64.RawURLEncoding.Encode(buf[1:44], sum[:])
	buf[44] = '"'
	return string(buf[:])
}

// matches reports whether an If-None-Match field lists tag. Weak and strong forms compare
// equal, as RFC 9110 asks for If-None-Match. "*" is not a match: a 304 needs this hash.
func matches(fields []string, tag string) bool {
	if len(fields) == 1 {
		f := fields[0]
		if f == tag {
			return true
		}
		if strings.IndexByte(f, ',') < 0 {
			return strings.TrimPrefix(strings.TrimSpace(f), "W/") == tag
		}
	}
	for _, field := range fields {
		for t := range strings.SplitSeq(field, ",") {
			if strings.TrimPrefix(strings.TrimSpace(t), "W/") == tag {
				return true
			}
		}
	}
	return false
}
