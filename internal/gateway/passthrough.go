// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type streamDigestHeaders struct {
	digest  [32]byte
	etag    string
	etagHdr []string
	reprHdr []string
}

var lastStreamDigest atomic.Pointer[streamDigestHeaders]

func streamHeadersForDigest(sum [32]byte) *streamDigestHeaders {
	if cur := lastStreamDigest.Load(); cur != nil && cur.digest == sum {
		return cur
	}
	tag := etagFromDigest(sum)
	repr := reprDigestSHA256(sum)
	dh := &streamDigestHeaders{
		digest:  sum,
		etag:    tag,
		etagHdr: []string{tag},
		reprHdr: []string{repr},
	}
	lastStreamDigest.Store(dh)
	return dh
}

const (
	passThroughCacheMaxEntries = 64
	passThroughCacheMaxBytes   = 1 << 20
)

type passThroughKey struct {
	repo         core.RepoID
	variant      string
	upstreamPath string
	base         string
	upstream     string
	digest       [32]byte
}

type passThroughEntry struct {
	key    passThroughKey
	header map[string][]string
	resp   core.Response
	etag   string
	size   int64
	prev   *passThroughEntry
	next   *passThroughEntry
}

// passThroughCache is a bounded cache of rendered PassThroughRenderer responses whose bodies
// differ from the raw upstream document (such as Composer's rewritten packages.json). When it
// is full, the oldest insertion is evicted first: get takes only a read lock and does not
// reorder entries.
// Access control, rate limiting, and upstream TTL revalidation still run on every request.
type passThroughCache struct {
	nonEmpty atomic.Bool
	mu       sync.RWMutex
	items    map[passThroughKey]*passThroughEntry
	head     *passThroughEntry
	tail     *passThroughEntry
	bytes    int64
}

func (pc *passThroughCache) get(k passThroughKey, hdr map[string][]string) (core.Response, string, bool) {
	if !pc.nonEmpty.Load() {
		return core.Response{}, "", false
	}
	pc.mu.RLock()
	e := pc.items[k]
	if e != nil && headersEqual(e.header, hdr) {
		resp, tag := e.resp, e.etag
		pc.mu.RUnlock()
		return resp, tag, true
	}
	pc.mu.RUnlock()
	return core.Response{}, "", false
}

func (pc *passThroughCache) put(k passThroughKey, hdr map[string][]string, resp core.Response, tag string) {
	sz := int64(cap(resp.Body))
	if sz > passThroughCacheMaxBytes/2 {
		return
	}
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if pc.items == nil {
		pc.items = make(map[passThroughKey]*passThroughEntry, 8)
	}
	if old, ok := pc.items[k]; ok {
		pc.unlink(old)
		pc.bytes -= old.size
		delete(pc.items, k)
	}
	for (len(pc.items) >= passThroughCacheMaxEntries || pc.bytes+sz > passThroughCacheMaxBytes) && pc.tail != nil {
		old := pc.tail
		pc.unlink(old)
		pc.bytes -= old.size
		delete(pc.items, old.key)
	}
	e := &passThroughEntry{key: k, header: hdr, resp: resp, etag: tag, size: sz}
	pc.items[k] = e
	pc.pushFront(e)
	pc.bytes += sz
	pc.nonEmpty.Store(true)
}

func (pc *passThroughCache) unlink(e *passThroughEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		pc.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		pc.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

func (pc *passThroughCache) pushFront(e *passThroughEntry) {
	e.prev = nil
	e.next = pc.head
	if pc.head != nil {
		pc.head.prev = e
	} else {
		pc.tail = e
	}
	pc.head = e
}

// passThrough serves an upstream document after repository access checks and rate limiting,
// cached through the metadata cache, without version filtering or decision audit events.
// Adapters that do not transform the body (or opt in via PassThroughStreamPolicy) stream
// directly from storage with HEAD, If-None-Match (304), Range (206/416), If-Range, and
// Repr-Digest support, never loading large documents such as RubyGems' /versions into memory.
func (g *gateway) passThrough(w http.ResponseWriter, r *http.Request, c *call) {
	if sp, ok := c.a.(adapter.PassThroughStreamPolicy); ok {
		g.passThroughStream(w, r, c, sp)
		return
	}
	renderer, hasRenderer := c.a.(adapter.PassThroughRenderer)
	if !hasRenderer {
		g.passThroughStream(w, r, c, nil)
		return
	}
	g.passThroughBuffered(w, r, c, renderer)
}

func (g *gateway) passThroughBuffered(w http.ResponseWriter, r *http.Request, c *call, renderer adapter.PassThroughRenderer) {
	doc, err := g.cache.Source(c.repo, cache.DefaultBudget).Read(r.Context(), c.req.Upstream)
	if err != nil {
		g.indexFailed(w, r, c, err, err)
		return
	}
	baseURL, baseStr := g.baseWithString(r, c.repo)
	key := passThroughKey{
		repo:         c.repo,
		variant:      c.req.Variant,
		upstreamPath: c.req.Upstream.Path,
		base:         baseStr,
		upstream:     g.repoUpStr[c.repo],
		digest:       doc.Digest,
	}
	canCache := doc.Digest != ([32]byte{})
	if canCache {
		if resp, tag, hit := g.passThroughs.get(key, doc.Header); hit {
			writeMetadataTag(w, r, resp, tag)
			return
		}
	}
	resp, err := renderer.RenderPassThrough(c.req, baseURL, g.cache.Upstream(c.repo), doc)
	if err != nil {
		g.fail(w, r, c.id, http.StatusBadGateway, "the upstream document could not be rendered", err)
		return
	}
	switch {
	case canCache && sameBodyBytes(resp.Body, doc.Body):
		writeMetadataTag(w, r, resp, etagFromDigest(doc.Digest))
	case canCache:
		tag := etag(resp.Body)
		g.passThroughs.put(key, doc.Header, resp, tag)
		writeMetadataTag(w, r, resp, tag)
	default:
		writeMetadata(w, r, resp)
	}
}

func (g *gateway) passThroughStream(w http.ResponseWriter, r *http.Request, c *call, sp adapter.PassThroughStreamPolicy) {
	doc, err := g.cache.FetchMetadataStream(r.Context(), c.repo, c.req.Upstream, cache.DefaultBudget)
	if err != nil {
		g.indexFailed(w, r, c, err, err)
		return
	}
	var customHeaders map[string][]string
	if sp != nil {
		var stream bool
		customHeaders, stream = sp.PassThroughHeaders(c.req, doc.Header)
		if !stream {
			if renderer, ok := c.a.(adapter.PassThroughRenderer); ok {
				g.passThroughBuffered(w, r, c, renderer)
				return
			}
		}
	}

	dh := streamHeadersForDigest(doc.Digest)
	tag := dh.etag
	h := w.Header()
	h["Etag"] = dh.etagHdr
	h["Repr-Digest"] = dh.reprHdr
	h["Accept-Ranges"] = headerAcceptBytes
	h["Cache-Control"] = headerCachePrivate
	h["Vary"] = headerVaryAuthAcc

	// RFC 9110 §13.2.2: If-None-Match is evaluated before Range.
	if matches(r.Header.Values("If-None-Match"), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	setStreamHeaders(h, customHeaders, doc.Header)

	if r.Method == http.MethodHead {
		h.Set("Content-Length", strconv.FormatInt(doc.Size, 10))
		w.WriteHeader(http.StatusOK)
		return
	}

	rangeHdr := strings.TrimSpace(r.Header.Get("Range"))
	if rangeHdr != "" {
		if ifRange := strings.TrimSpace(r.Header.Get("If-Range")); ifRange != "" {
			// RFC 9110 §13.1.5: If-Range requires strong entity-tag comparison; a weak tag
			// or any mismatch causes Range to be ignored and the complete representation sent.
			if !strings.HasPrefix(ifRange, `"`) || ifRange != tag {
				rangeHdr = ""
			}
		}
	}

	if rangeHdr != "" {
		start, end, outcome := parseSingleByteRange(rangeHdr, doc.Size)
		switch outcome {
		case rangeUnsatisfiable:
			h.Del("Content-Type")
			h.Set("Content-Range", "bytes */"+strconv.FormatInt(doc.Size, 10))
			h.Set("Content-Length", "0")
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		case rangeOK:
			length := end - start + 1
			rc, err := g.cache.OpenMetadataRange(r.Context(), doc, start, length)
			if err != nil {
				g.fail(w, r, c.id, http.StatusServiceUnavailable, "the metadata cache is unavailable", err)
				return
			}
			defer rc.Close()
			var crBuf [64]byte
			cr := append(crBuf[:0], "bytes "...)
			cr = strconv.AppendInt(cr, start, 10)
			cr = append(cr, '-')
			cr = strconv.AppendInt(cr, end, 10)
			cr = append(cr, '/')
			cr = strconv.AppendInt(cr, doc.Size, 10)
			h.Set("Content-Range", string(cr))
			h.Set("Content-Length", strconv.FormatInt(length, 10))
			w.WriteHeader(http.StatusPartialContent)
			send(w, rc)
			return
		}
	}

	rc, err := g.cache.OpenMetadataRange(r.Context(), doc, 0, doc.Size)
	if err != nil {
		g.fail(w, r, c.id, http.StatusServiceUnavailable, "the metadata cache is unavailable", err)
		return
	}
	defer rc.Close()
	h.Set("Content-Length", strconv.FormatInt(doc.Size, 10))
	w.WriteHeader(http.StatusOK)
	send(w, rc)
}

func setStreamHeaders(dst http.Header, custom, upstream map[string][]string) {
	if len(custom) == 1 {
		if vs, ok := custom["Content-Type"]; ok && len(vs) == 1 && vs[0] != "" {
			switch vs[0] {
			case "text/plain; charset=utf-8":
				dst["Content-Type"] = headerCTTextPlain
			case "application/octet-stream":
				dst["Content-Type"] = headerCTOctetStream
			default:
				dst["Content-Type"] = slices.Clone(vs)
			}
			return
		}
	}
	hasCT := false
	for k, vs := range custom {
		ck := http.CanonicalHeaderKey(k)
		// Never let custom headers override gateway's computed validators.
		if ck == "Etag" || ck == "Repr-Digest" || ck == "Digest" || ck == "Content-Length" || ck == "Content-Range" || ck == "Accept-Ranges" {
			continue
		}
		if ck == "Content-Type" && len(vs) > 0 && vs[0] != "" {
			hasCT = true
		}
		dst[ck] = slices.Clone(vs)
	}
	if !hasCT {
		if vs := upstream["Content-Type"]; len(vs) > 0 && vs[0] != "" {
			switch vs[0] {
			case "text/plain; charset=utf-8":
				dst["Content-Type"] = headerCTTextPlain
			case "application/octet-stream":
				dst["Content-Type"] = headerCTOctetStream
			default:
				dst.Set("Content-Type", vs[0])
			}
			return
		}
		dst["Content-Type"] = headerCTOctetStream
	}
}

// reprDigestSHA256 formats sum as an RFC 9530 Repr-Digest header (structured field byte sequence).
func reprDigestSHA256(sum [32]byte) string {
	var buf [len("sha-256=:") + 44 + 1]byte
	copy(buf[:], "sha-256=:")
	base64.StdEncoding.Encode(buf[len("sha-256=:"):len("sha-256=:")+44], sum[:])
	buf[len(buf)-1] = ':'
	return string(buf[:])
}

type rangeOutcome uint8

const (
	rangeIgnore rangeOutcome = iota
	rangeOK
	rangeUnsatisfiable
)

// parseSingleByteRange parses a single RFC 9110 byte range ("bytes=start-end", "bytes=start-",
// or "bytes=-suffix"). Unknown range units, multi-range requests, and syntactically malformed
// ranges return rangeIgnore so the caller serves a complete 200. Valid ranges with no overlap
// with [0, size-1] return rangeUnsatisfiable (416).
func parseSingleByteRange(header string, size int64) (start, end int64, outcome rangeOutcome) {
	unit, spec, ok := strings.Cut(header, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(unit), "bytes") {
		return 0, 0, rangeIgnore
	}
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, rangeIgnore
	}
	loStr, hiStr, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, rangeIgnore
	}
	loStr = strings.TrimSpace(loStr)
	hiStr = strings.TrimSpace(hiStr)

	if loStr == "" {
		// Suffix byte range: "-N" (last N bytes).
		if hiStr == "" || !allASCIIDigits(hiStr) {
			return 0, 0, rangeIgnore
		}
		suffix, err := strconv.ParseInt(hiStr, 10, 64)
		if err != nil {
			// Huge suffix >= size returns entire file if size > 0.
			if size == 0 {
				return 0, 0, rangeUnsatisfiable
			}
			return 0, size - 1, rangeOK
		}
		if suffix <= 0 || size == 0 {
			return 0, 0, rangeUnsatisfiable
		}
		if suffix >= size {
			return 0, size - 1, rangeOK
		}
		return size - suffix, size - 1, rangeOK
	}

	if !allASCIIDigits(loStr) {
		return 0, 0, rangeIgnore
	}
	lo, err := strconv.ParseInt(loStr, 10, 64)
	if err != nil {
		// Overflowing start offset is strictly beyond any representable int64 file size.
		return 0, 0, rangeUnsatisfiable
	}
	if hiStr == "" {
		if lo >= size {
			return 0, 0, rangeUnsatisfiable
		}
		return lo, size - 1, rangeOK
	}
	if !allASCIIDigits(hiStr) {
		return 0, 0, rangeIgnore
	}
	hi, err := strconv.ParseInt(hiStr, 10, 64)
	if err != nil {
		// Overflowing end offset clamps to size-1 when lo < size.
		if lo >= size {
			return 0, 0, rangeUnsatisfiable
		}
		return lo, size - 1, rangeOK
	}
	if lo > hi {
		return 0, 0, rangeIgnore
	}
	if lo >= size {
		return 0, 0, rangeUnsatisfiable
	}
	if hi >= size {
		hi = size - 1
	}
	return lo, hi, rangeOK
}

func allASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sameBodyBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return len(a) == 0 || &a[0] == &b[0]
}
