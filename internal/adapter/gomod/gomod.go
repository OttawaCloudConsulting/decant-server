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
	segs, err := unescapeSegments(trimmed)
	if err != nil {
		return adapter.Request{}, err
	}

	var rawModSegs []string
	var kind adapter.Kind
	var variant string
	var rawVer string

	switch {
	case len(segs) >= 2 && segs[len(segs)-1] == "@latest":
		rawModSegs = segs[:len(segs)-1]
		kind = adapter.Metadata
		variant = variantLatest
	case len(segs) >= 3 && segs[len(segs)-2] == "@v":
		rawModSegs = segs[:len(segs)-2]
		leaf := segs[len(segs)-1]
		switch {
		case leaf == "list":
			kind = adapter.Metadata
			variant = variantList
		case strings.HasSuffix(leaf, ".info"):
			rawVer = strings.TrimSuffix(leaf, ".info")
			kind = adapter.PassThrough
			variant = variantInfo
		case strings.HasSuffix(leaf, ".mod"):
			rawVer = strings.TrimSuffix(leaf, ".mod")
			kind = adapter.PassThrough
			variant = variantMod
		case strings.HasSuffix(leaf, ".zip"):
			rawVer = strings.TrimSuffix(leaf, ".zip")
			kind = adapter.Artifact
			variant = variantZip
		default:
			return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
		}
	default:
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}

	realMod, escapedMod, err := parseModulePath(rawModSegs)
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
		req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/list"}
	case variantLatest:
		req.Upstream = core.UpstreamRef{Path: escapedMod + "/@latest"}
	case variantInfo, variantMod, variantZip:
		realVer, escapedVer, err := parseVersionLeaf(rawVer)
		if err != nil {
			return adapter.Request{}, err
		}
		switch variant {
		case variantInfo:
			req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/" + escapedVer + ".info"}
		case variantMod:
			req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/" + escapedVer + ".mod"}
		case variantZip:
			req.Artifact = core.ArtifactKey(realMod + "/@v/" + realVer + ".zip")
			req.Upstream = core.UpstreamRef{Path: escapedMod + "/@v/" + escapedVer + ".info"}
		}
	}
	return req, nil
}

// RenderPassThrough serves .info and .mod documents with their expected Content-Type.
func (Adapter) RenderPassThrough(req adapter.Request, _ *url.URL, doc adapter.RawDocument) (core.Response, error) {
	ct := "text/plain; charset=utf-8"
	if req.Variant == variantInfo {
		ct = "application/json"
	}
	if vs := headerValues(doc.Header, "Content-Type"); len(vs) > 0 && vs[0] != "" {
		ct = vs[0]
	}
	return core.Response{
		Status: 200,
		Header: map[string][]string{"Content-Type": {ct}},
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

func unescapeSegments(p string) ([]string, error) {
	rawSegs := strings.Split(p, "/")
	out := make([]string, len(rawSegs))
	for i, raw := range rawSegs {
		s, err := url.PathUnescape(raw)
		if err != nil || s == "" || s == "." || s == ".." || strings.Contains(s, "/") {
			return nil, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		out[i] = s
	}
	return out, nil
}

func parseModulePath(segs []string) (realPath, escapedPath string, err error) {
	if len(segs) == 0 {
		return "", "", fmt.Errorf("%w: empty module path", ErrNotSupported)
	}
	realParts := make([]string, len(segs))
	escParts := make([]string, len(segs))
	for i, seg := range segs {
		dec, err := UnescapeBang(seg)
		if err != nil {
			return "", "", fmt.Errorf("%w: %v", ErrNotSupported, err)
		}
		if !validModuleSegment(dec) {
			return "", "", fmt.Errorf("%w: invalid module segment %q", ErrNotSupported, seg)
		}
		realParts[i] = dec
		escParts[i] = EscapeBang(dec)
	}
	return strings.Join(realParts, "/"), strings.Join(escParts, "/"), nil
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
	switch strings.ToLower(scheme) {
	case "bearer":
		return core.PresentedCredential{Scheme: "bearer", Secret: secret}
	case "basic":
		userPass, err := base64.StdEncoding.DecodeString(secret)
		if err != nil {
			return none
		}
		if _, password, _ := strings.Cut(string(userPass), ":"); password != "" {
			return core.PresentedCredential{Scheme: "basic", Secret: password}
		}
	}
	return none
}

func headerValues(h map[string][]string, name string) []string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}
