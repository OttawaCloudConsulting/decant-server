// SPDX-License-Identifier: AGPL-3.0-or-later

// Package gomod adapts the Go module proxy protocol (GOPROXY) for Decant:
// /@v/list, /@latest, /@v/<v>.info, /@v/<v>.mod, and /@v/<v>.zip.
package gomod

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for requests outside the five Go module proxy endpoints,
// including /sumdb/ (which gateway answers with 404 so go contacts sum.golang.org directly).
var ErrNotSupported = errors.New("gomod: request not supported")

const (
	variantList   = "list"
	variantLatest = "latest"
	variantInfo   = "info"
	variantMod    = "mod"
	variantZip    = "zip"
)

var (
	headerTextPlainUTF8 = map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}}
	headerJSON          = map[string][]string{"Content-Type": {"application/json"}}
)

type Adapter struct{}

var _ adapter.PassThroughRenderer = Adapter{}

func (Adapter) Ecosystem() core.Ecosystem { return core.Go }

// Parse classifies a Go module proxy request:
//   - <escaped-module>/@v/list        -> Metadata (list)
//   - <escaped-module>/@latest        -> Metadata (latest)
//   - <escaped-module>/@v/<v>.info    -> PassThrough (info)
//   - <escaped-module>/@v/<v>.mod     -> PassThrough (mod)
//   - <escaped-module>/@v/<v>.zip     -> Artifact (zip)
//
// Module paths and versions use Go's !x case escaping: unescaped upper-case ASCII letters are
// rejected, valid !x escapes are decoded for the real spelling, and re-encoded for upstream.
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	trimmed := strings.TrimPrefix(in.Path, "/")
	if trimmed == "" || strings.HasPrefix(trimmed, "sumdb/") || trimmed == "sumdb" {
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}

	var segBuf [8]string
	segs, hadPct, err := unescapeSegments(trimmed, segBuf[:0])
	if err != nil {
		return adapter.Request{}, err
	}

	var rawModSegs []string
	var kind adapter.Kind
	var variant string
	var rawVer string
	var modEnd int

	switch {
	case len(segs) >= 2 && segs[len(segs)-1] == "@latest":
		rawModSegs = segs[:len(segs)-1]
		kind = adapter.Metadata
		variant = variantLatest
		if !hadPct {
			modEnd = len(trimmed) - len("/@latest")
		}
	case len(segs) >= 3 && segs[len(segs)-2] == "@v":
		rawModSegs = segs[:len(segs)-2]
		leaf := segs[len(segs)-1]
		switch {
		case leaf == "list":
			kind = adapter.Metadata
			variant = variantList
			if !hadPct {
				modEnd = len(trimmed) - len("/@v/list")
			}
		case strings.HasSuffix(leaf, ".info"):
			rawVer = leaf[:len(leaf)-len(".info")]
			kind = adapter.PassThrough
			variant = variantInfo
			if !hadPct {
				modEnd = len(trimmed) - len("/@v/") - len(leaf)
			}
		case strings.HasSuffix(leaf, ".mod"):
			rawVer = leaf[:len(leaf)-len(".mod")]
			kind = adapter.PassThrough
			variant = variantMod
			if !hadPct {
				modEnd = len(trimmed) - len("/@v/") - len(leaf)
			}
		case strings.HasSuffix(leaf, ".zip"):
			rawVer = leaf[:len(leaf)-len(".zip")]
			kind = adapter.Artifact
			variant = variantZip
			if !hadPct {
				modEnd = len(trimmed) - len("/@v/") - len(leaf)
			}
		default:
			return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
		}
	default:
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}

	var origMod string
	if !hadPct && modEnd > 0 {
		origMod = trimmed[:modEnd]
	}
	realMod, escapedMod, err := parseModulePath(rawModSegs, origMod)
	if err != nil {
		return adapter.Request{}, err
	}
	normMod := core.Go.NormalizeName(realMod)
	req := adapter.Request{
		Kind:       kind,
		Credential: credential(in.Header),
		Package:    core.PackageRef{Ecosystem: core.Go, Name: normMod},
		Variant:    variant,
	}

	switch variant {
	case variantList:
		if !hadPct {
			req.Upstream = core.UpstreamRef{Path: trimmed}
		} else {
			req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/list"}
		}
	case variantLatest:
		if !hadPct {
			req.Upstream = core.UpstreamRef{Path: trimmed}
		} else {
			req.Upstream = core.UpstreamRef{Path: escapedMod + "/@latest"}
		}
	case variantInfo, variantMod, variantZip:
		realVer, escapedVer, err := parseVersionLeaf(rawVer)
		if err != nil {
			return adapter.Request{}, err
		}
		switch variant {
		case variantInfo:
			if !hadPct && escapedVer == rawVer {
				req.Upstream = core.UpstreamRef{Path: trimmed}
			} else {
				req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/" + escapedVer + ".info"}
			}
		case variantMod:
			if !hadPct && escapedVer == rawVer {
				req.Upstream = core.UpstreamRef{Path: trimmed}
			} else {
				req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/" + escapedVer + ".mod"}
			}
		case variantZip:
			if realMod == escapedMod && realVer == rawVer && !hadPct {
				req.Artifact = core.ArtifactKey(trimmed)
			} else {
				req.Artifact = core.ArtifactKey(realMod + "/@v/" + realVer + ".zip")
			}
			req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/" + escapedVer + ".info"}
		}
	}
	return req, nil
}

// RenderPassThrough serves .info and .mod documents with their expected Content-Type.
func (Adapter) RenderPassThrough(req adapter.Request, _, _ *url.URL, doc adapter.RawDocument) (core.Response, error) {
	ct := "text/plain; charset=utf-8"
	if req.Variant == variantInfo {
		ct = "application/json"
	}
	if vs := headerValues(doc.Header, "Content-Type"); len(vs) > 0 && vs[0] != "" {
		ct = vs[0]
	}
	var h map[string][]string
	switch ct {
	case "application/json":
		h = headerJSON
	case "text/plain; charset=utf-8":
		h = headerTextPlainUTF8
	default:
		h = map[string][]string{"Content-Type": {ct}}
	}
	return core.Response{
		Status: 200,
		Header: h,
		Body:   doc.Body,
	}, nil
}

// Refuse answers with HTTP 403 text/plain naming the module, version, reason and request ID.
// Never answers 404 or 410, because Go then falls back to the next GOPROXY entry.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	return text(403, msg, nil)
}

// Challenge answers 401 with Basic auth, which Go satisfies via ~/.netrc (_netrc on Windows)
// over HTTPS.
func (Adapter) Challenge(adapter.Request) core.Response {
	return text(401, "decant needs a token: configure machine <host> login __token__ password <token> in ~/.netrc",
		map[string][]string{"WWW-Authenticate": {`Basic realm="decant"`}})
}

func text(status int, msg string, header map[string][]string) core.Response {
	h := map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: []byte(msg + "\n")}
}

func unescapeSegments(p string, dst []string) (out []string, hadPct bool, err error) {
	out = dst
	rem := p
	for {
		var raw string
		i := strings.IndexByte(rem, '/')
		if i >= 0 {
			raw, rem = rem[:i], rem[i+1:]
		} else {
			raw, rem = rem, ""
		}
		s := raw
		if strings.IndexByte(raw, '%') >= 0 {
			hadPct = true
			s, err = url.PathUnescape(raw)
			if err != nil {
				return nil, hadPct, fmt.Errorf("%w: path %q", ErrNotSupported, p)
			}
			if strings.IndexByte(s, '/') >= 0 {
				return nil, hadPct, fmt.Errorf("%w: path %q", ErrNotSupported, p)
			}
		}
		if s == "" || s == "." || s == ".." {
			return nil, hadPct, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		out = append(out, s)
		if i < 0 {
			return out, hadPct, nil
		}
	}
}

func parseModulePath(segs []string, origMod string) (realPath, escapedPath string, err error) {
	if len(segs) == 0 {
		return "", "", fmt.Errorf("%w: empty module path", ErrNotSupported)
	}
	hasBang := false
	for _, seg := range segs {
		for i := range len(seg) {
			c := seg[i]
			if 'A' <= c && c <= 'Z' {
				return "", "", fmt.Errorf("%w: unescaped upper-case letter in %q", ErrNotSupported, seg)
			}
			if c == '!' {
				hasBang = true
			}
		}
	}
	if !hasBang {
		for _, seg := range segs {
			if !validModuleSegment(seg) {
				return "", "", fmt.Errorf("%w: invalid module segment %q", ErrNotSupported, seg)
			}
		}
		if origMod != "" {
			return origMod, origMod, nil
		}
		joined := strings.Join(segs, "/")
		return joined, joined, nil
	}
	var realB, escB strings.Builder
	for i, seg := range segs {
		dec, err := UnescapeBang(seg)
		if err != nil {
			return "", "", fmt.Errorf("%w: %v", ErrNotSupported, err)
		}
		if !validModuleSegment(dec) {
			return "", "", fmt.Errorf("%w: invalid module segment %q", ErrNotSupported, seg)
		}
		if i > 0 {
			realB.WriteByte('/')
			if origMod == "" {
				escB.WriteByte('/')
			}
		}
		realB.WriteString(dec)
		if origMod == "" {
			escB.WriteString(EscapeBang(dec))
		}
	}
	if origMod != "" {
		return realB.String(), origMod, nil
	}
	return realB.String(), escB.String(), nil
}

func validModuleSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, "@") {
		return false
	}
	for i := range len(seg) {
		c := seg[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

func parseVersionLeaf(raw string) (realVer, escapedVer string, err error) {
	if raw == "" {
		return "", "", fmt.Errorf("%w: empty version", ErrNotSupported)
	}
	dec, err := UnescapeBang(raw)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrNotSupported, err)
	}
	if !validVersionChars(dec) {
		return "", "", fmt.Errorf("%w: invalid version %q", ErrNotSupported, raw)
	}
	if dec == raw {
		return dec, dec, nil
	}
	return dec, EscapeBang(dec), nil
}

func validVersionChars(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' || c == '!' {
			return false
		}
	}
	return true
}

// UnescapeBang decodes Go proxy !x case-escaping. It rejects any unescaped upper-case ASCII
// letter and any malformed escape sequence (! not followed by a-z).
func UnescapeBang(s string) (string, error) {
	hasBang := false
	for i := range len(s) {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			return "", fmt.Errorf("unescaped upper-case letter in %q", s)
		}
		if c == '!' {
			hasBang = true
		}
	}
	if !hasBang {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '!' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) || s[i+1] < 'a' || s[i+1] > 'z' {
			return "", fmt.Errorf("invalid case escape in %q", s)
		}
		b.WriteByte(s[i+1] - 'a' + 'A')
		i++
	}
	return b.String(), nil
}

// EscapeBang encodes upper-case ASCII letters as ! followed by the lower-case letter.
func EscapeBang(s string) string {
	hasUpper := false
	for i := range len(s) {
		if 'A' <= s[i] && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := range len(s) {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c - 'A' + 'a')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func credential(h map[string][]string) core.PresentedCredential {
	none := core.PresentedCredential{Scheme: "none"}
	v := headerValues(h, "Authorization")
	if len(v) == 0 {
		return none
	}
	scheme, secret, _ := strings.Cut(strings.TrimSpace(v[0]), " ")
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return none
	}
	switch {
	case strings.EqualFold(scheme, "bearer"):
		return core.PresentedCredential{Scheme: "bearer", Secret: secret}
	case strings.EqualFold(scheme, "basic"):
		var stackBuf [256]byte
		var userPass []byte
		if base64.StdEncoding.DecodedLen(len(secret)) <= len(stackBuf) {
			n, err := base64.StdEncoding.Decode(stackBuf[:], []byte(secret))
			if err != nil {
				return none
			}
			userPass = stackBuf[:n]
		} else {
			var err error
			userPass, err = base64.StdEncoding.DecodeString(secret)
			if err != nil {
				return none
			}
		}
		if i := bytesIndexByte(userPass, ':'); i >= 0 && i+1 < len(userPass) {
			return core.PresentedCredential{Scheme: "basic", Secret: string(userPass[i+1:])}
		}
	}
	return none
}

func bytesIndexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

func headerValues(h map[string][]string, name string) []string {
	if v, ok := h[name]; ok {
		return v
	}
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}
