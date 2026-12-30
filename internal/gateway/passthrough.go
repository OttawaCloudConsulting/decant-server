// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
)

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
	resp, err := renderer.RenderPassThrough(c.req, g.base(r, c.repo), doc)
	if err != nil {
		g.fail(w, r, c.id, http.StatusBadGateway, "the upstream document could not be rendered", err)
		return
	}
	if doc.Digest != ([32]byte{}) && sameBodyBytes(resp.Body, doc.Body) {
		writeMetadataTag(w, r, resp, etagFromDigest(doc.Digest))
		return
	}
	writeMetadata(w, r, resp)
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

	tag := etagFromDigest(doc.Digest)
	reprDigest := reprDigestSHA256(doc.Digest)
	h := w.Header()
	h.Set("ETag", tag)
	h.Set("Repr-Digest", reprDigest)
	h.Set("Accept-Ranges", "bytes")
	h.Set("Cache-Control", "private, no-cache")
	h.Set("Vary", "Authorization, Accept")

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
			h.Set("Content-Range", "bytes "+strconv.FormatInt(start, 10)+"-"+strconv.FormatInt(end, 10)+"/"+strconv.FormatInt(doc.Size, 10))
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
		ct := "application/octet-stream"
		if vs := upstream["Content-Type"]; len(vs) > 0 && vs[0] != "" {
			ct = vs[0]
		}
		dst.Set("Content-Type", ct)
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
