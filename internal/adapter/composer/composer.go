// SPDX-License-Identifier: AGPL-3.0-or-later

// Package composer adapts the Composer 2 repository protocol for Decant:
// packages.json, p2/<vendor>/<package>.json, and rewritten archive downloads under dist/.
package composer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for requests outside the Composer 2 endpoints
// (including Composer 1 provider paths and p2/<vendor>/<package>~dev.json).
var ErrNotSupported = errors.New("composer: request not supported")

const (
	variantRoot = "root"
	variantP2   = "p2"
)

var headerJSON = map[string][]string{"Content-Type": {"application/json"}}

type Adapter struct{}

var _ adapter.PassThroughRenderer = Adapter{}

func (Adapter) Ecosystem() core.Ecosystem { return core.Composer }

// Parse classifies a Composer 2 repository request:
//   - packages.json                                               -> PassThrough (root)
//   - p2/<vendor>/<package>.json (excluding *~dev.json)           -> Metadata (p2)
//   - dist/<vendor>/<package>/<version>/<reference>.<type>        -> Artifact (p2)
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	trimmed := strings.TrimPrefix(in.Path, "/")
	if trimmed == "" {
		return adapter.Request{}, fmt.Errorf("%w: empty path", ErrNotSupported)
	}
	if trimmed == "packages.json" {
		return adapter.Request{
			Kind:       adapter.PassThrough,
			Credential: credential(in.Header),
			Variant:    variantRoot,
			Upstream:   core.UpstreamRef{Path: "packages.json"},
		}, nil
	}

	var segBuf [5]string
	segs, escaped, err := unescapeSegments(trimmed, segBuf[:0])
	if err != nil {
		return adapter.Request{}, err
	}

	switch {
	case len(segs) == 3 && segs[0] == "p2":
		vendorRaw, file := segs[1], segs[2]
		if !strings.HasSuffix(file, ".json") || strings.HasSuffix(file, "~dev.json") {
			return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
		}
		pkgRaw := file[:len(file)-len(".json")]
		vendor, pkg, ok := normalizePackageParts(vendorRaw, pkgRaw)
		if !ok {
			return adapter.Request{}, fmt.Errorf("%w: invalid package %q/%q", ErrNotSupported, vendorRaw, pkgRaw)
		}
		var name, upPath string
		if !escaped && vendor == vendorRaw && pkg == pkgRaw {
			name = trimmed[3 : len(trimmed)-len(".json")]
			upPath = trimmed
		} else {
			name = vendor + "/" + pkg
			upPath = "p2/" + name + ".json"
		}
		return adapter.Request{
			Kind:       adapter.Metadata,
			Credential: credential(in.Header),
			Package:    core.PackageRef{Ecosystem: core.Composer, Name: name},
			Variant:    variantP2,
			Upstream:   core.UpstreamRef{Path: upPath},
		}, nil

	case len(segs) == 5 && segs[0] == "dist":
		vendor, pkg, ok := normalizePackageParts(segs[1], segs[2])
		if !ok {
			return adapter.Request{}, fmt.Errorf("%w: invalid package %q/%q", ErrNotSupported, segs[1], segs[2])
		}
		ver := segs[3]
		if !validVersionSegment(ver) {
			return adapter.Request{}, fmt.Errorf("%w: invalid version %q", ErrNotSupported, ver)
		}
		refSeg, distType, typeLower, ok := splitRefAndType(segs[4])
		if !ok {
			return adapter.Request{}, fmt.Errorf("%w: invalid archive segment %q", ErrNotSupported, segs[4])
		}
		var name string
		var key core.ArtifactKey
		if !escaped && vendor == segs[1] && pkg == segs[2] {
			name = trimmed[5 : 5+len(vendor)+1+len(pkg)]
			if typeLower {
				key = core.ArtifactKey(trimmed)
			} else {
				key = artifactKey(vendor, pkg, ver, refSeg, distType)
			}
		} else {
			name = vendor + "/" + pkg
			key = artifactKey(vendor, pkg, ver, refSeg, distType)
		}
		return adapter.Request{
			Kind:       adapter.Artifact,
			Credential: credential(in.Header),
			Package:    core.PackageRef{Ecosystem: core.Composer, Name: name},
			Artifact:   key,
			Variant:    variantP2,
			Upstream:   core.UpstreamRef{Path: "p2/" + name + ".json"},
		}, nil
	}

	return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
}

// isKeptRootKey reports whether a packages.json member other than packages and metadata-url,
// which Decant writes itself, is copied from upstream. Everything else is dropped: mirrors,
// includes and the provider members can send Composer to an address past Decant, notify-batch
// reports installs to upstream, and a member added in a later Composer must be reviewed before
// Decant passes it on.
func isKeptRootKey(k []byte) bool {
	switch string(k) {
	case "available-packages",
		"available-package-patterns",
		"security-advisories",
		"filter",
		"warning",
		"warning-versions",
		"warnings",
		"info",
		"info-versions",
		"infos":
		return true
	}
	return false
}

// RenderPassThrough rewrites packages.json so metadata-url points at Decant, packages is
// always empty, only the members isKeptRootKey names are copied, and any relative URLs in
// security-advisories and filter are made absolute against upstream.
func (Adapter) RenderPassThrough(req adapter.Request, base, upstream *url.URL, doc adapter.RawDocument) (core.Response, error) {
	if req.Variant != variantRoot {
		return core.Response{}, fmt.Errorf("composer: unexpected pass-through variant %q", req.Variant)
	}
	if base == nil {
		return core.Response{}, errors.New("composer: missing repository base URL")
	}
	out, err := renderPackagesJSON(doc.Body, base, upstream)
	if err != nil {
		return core.Response{}, err
	}
	return core.Response{
		Status: 200,
		Header: headerJSON,
		Body:   out,
	}, nil
}

func renderPackagesJSON(raw []byte, base, upstream *url.URL) ([]byte, error) {
	sc := jsonScanner{b: raw}
	if !sc.expectByte('{') {
		return nil, fmt.Errorf("composer: packages.json is not a JSON object")
	}

	baseStr := strings.TrimSuffix(base.String(), "/")
	const suffix = "/p2/%package%.json"

	out := make([]byte, 0, len(raw)+len(baseStr)+len(suffix)+64)
	out = append(out, `{"packages":[],"metadata-url":`...)
	if isSimpleJSONString(baseStr) {
		out = append(out, '"')
		out = append(out, baseStr...)
		out = append(out, suffix...)
		out = append(out, '"')
	} else {
		out = appendJSONString(out, baseStr+suffix)
	}

	var seenStack [32][]byte
	seen := seenStack[:0]
	var seenMap map[string]struct{}
	var unescBuf []byte

	if sc.peek() != '}' {
		for {
			ks, ke, kesc, err := sc.readString()
			if err != nil {
				return nil, fmt.Errorf("composer: invalid key in packages.json")
			}
			kBytes, err := unquoteStringBytes(raw, ks, ke, kesc, unescBuf)
			if err != nil {
				return nil, fmt.Errorf("composer: invalid key in packages.json")
			}
			if kesc {
				unescBuf = kBytes
			}
			// Reject duplicate keys just as jsontext.NewDecoder does by default.
			if seenMap != nil {
				if _, dup := seenMap[string(kBytes)]; dup {
					return nil, fmt.Errorf("composer: duplicate key %q in packages.json", string(kBytes))
				}
				seenMap[string(kBytes)] = struct{}{}
			} else {
				for _, prev := range seen {
					if bytes.Equal(prev, kBytes) {
						return nil, fmt.Errorf("composer: duplicate key %q in packages.json", string(kBytes))
					}
				}
				if len(seen) < len(seenStack) {
					if kesc {
						seen = append(seen, bytes.Clone(kBytes))
					} else {
						seen = append(seen, kBytes)
					}
				} else {
					seenMap = make(map[string]struct{}, len(seen)+8)
					for _, prev := range seen {
						seenMap[string(prev)] = struct{}{}
					}
					seenMap[string(kBytes)] = struct{}{}
				}
			}

			if !sc.expectByte(':') {
				return nil, fmt.Errorf("composer: malformed packages.json")
			}

			if !isKeptRootKey(kBytes) {
				if _, _, err := sc.skipValue(); err != nil {
					return nil, fmt.Errorf("composer: invalid value for %q in packages.json: %w", string(kBytes), err)
				}
			} else {
				isSection := string(kBytes) == "security-advisories" || string(kBytes) == "filter"
				vs, ve, err := sc.skipValue()
				if err != nil {
					return nil, fmt.Errorf("composer: invalid value for %q in packages.json: %w", string(kBytes), err)
				}
				out = append(out, ',')
				out = appendJSONStringBytes(out, kBytes)
				out = append(out, ':')
				if isSection && raw[vs] == '{' && upstream != nil {
					out, err = appendAbsolutizedSectionURLs(out, raw[vs:ve], upstream)
					if err != nil {
						return nil, fmt.Errorf("composer: packages.json %s: %w", string(kBytes), err)
					}
				} else {
					out = append(out, raw[vs:ve]...)
				}
			}

			p := sc.peek()
			if p == ',' {
				sc.pos++
				continue
			}
			if p == '}' {
				break
			}
			return nil, fmt.Errorf("composer: malformed packages.json")
		}
	}
	sc.pos++ // consume '}'
	if !sc.eof() {
		return nil, errors.New("composer: trailing data in packages.json")
	}

	out = append(out, '}')
	return out, nil
}

// appendAbsolutizedSectionURLs appends raw with relative URLs in *-url string fields
// (such as api-url and summary-url) resolved against upstream, keeping all other members
// and order unchanged.
func appendAbsolutizedSectionURLs(dst, raw []byte, upstream *url.URL) ([]byte, error) {
	sc := jsonScanner{b: raw}
	if !sc.expectByte('{') {
		return nil, errors.New("expected JSON object")
	}
	dst = append(dst, '{')
	first := true
	var unescKey, unescVal []byte
	var seenStack [16][]byte
	seen := seenStack[:0]
	var seenMap map[string]struct{}

	if sc.peek() != '}' {
		for {
			ks, ke, kesc, err := sc.readString()
			if err != nil {
				return nil, errors.New("expected string key")
			}
			kBytes, err := unquoteStringBytes(raw, ks, ke, kesc, unescKey)
			if err != nil {
				return nil, errors.New("expected string key")
			}
			if kesc {
				unescKey = kBytes
			}
			if seenMap != nil {
				if _, dup := seenMap[string(kBytes)]; dup {
					return nil, errors.New("duplicate key in section")
				}
				seenMap[string(kBytes)] = struct{}{}
			} else {
				for _, prev := range seen {
					if bytes.Equal(prev, kBytes) {
						return nil, errors.New("duplicate key in section")
					}
				}
				if len(seen) < len(seenStack) {
					if kesc {
						seen = append(seen, bytes.Clone(kBytes))
					} else {
						seen = append(seen, kBytes)
					}
				} else {
					seenMap = make(map[string]struct{}, len(seen)+8)
					for _, prev := range seen {
						seenMap[string(prev)] = struct{}{}
					}
					seenMap[string(kBytes)] = struct{}{}
				}
			}

			if !sc.expectByte(':') {
				return nil, errJSONSyntax
			}

			if !first {
				dst = append(dst, ',')
			}
			first = false
			dst = appendJSONStringBytes(dst, kBytes)
			dst = append(dst, ':')

			if len(kBytes) >= 4 && string(kBytes[len(kBytes)-4:]) == "-url" && sc.peek() == '"' {
				vs, ve, vesc, err := sc.readString()
				if err != nil {
					return nil, err
				}
				vBytes, err := unquoteStringBytes(raw, vs, ve, vesc, unescVal)
				if err != nil {
					return nil, err
				}
				if vesc {
					unescVal = vBytes
				}
				dst = appendResolvedURLValue(dst, upstream, raw[vs:ve], vBytes)
			} else {
				vs, ve, err := sc.skipValue()
				if err != nil {
					return nil, err
				}
				dst = append(dst, raw[vs:ve]...)
			}

			p := sc.peek()
			if p == ',' {
				sc.pos++
				continue
			}
			if p == '}' {
				break
			}
			return nil, errJSONSyntax
		}
	}
	sc.pos++ // consume '}'
	if !sc.eof() {
		return nil, errJSONSyntax
	}
	dst = append(dst, '}')
	return dst, nil
}

func appendResolvedURLValue(dst []byte, upstream *url.URL, rawQuoted, unquoted []byte) []byte {
	if upstream == nil || len(unquoted) == 0 {
		return append(dst, rawQuoted...)
	}
	// Fast path: already has an explicit http(s):// scheme -> unchanged.
	if (len(unquoted) > 8 && string(unquoted[:8]) == "https://") ||
		(len(unquoted) > 7 && string(unquoted[:7]) == "http://") {
		return append(dst, rawQuoted...)
	}
	// Fast path: clean root-relative path ("/...") against a standard upstream URL.
	if unquoted[0] == '/' && (len(unquoted) == 1 || unquoted[1] != '/') &&
		upstream.Scheme != "" && upstream.Host != "" && upstream.User == nil &&
		isCleanRootRelPath(unquoted) {
		if isSimpleJSONString(upstream.Scheme) && isSimpleJSONString(upstream.Host) {
			allSimple := true
			for i := range len(unquoted) {
				if !jsonSimpleChar[unquoted[i]] {
					allSimple = false
					break
				}
			}
			if allSimple {
				dst = append(dst, '"')
				dst = append(dst, upstream.Scheme...)
				dst = append(dst, "://"...)
				dst = append(dst, upstream.Host...)
				dst = append(dst, unquoted...)
				dst = append(dst, '"')
				return dst
			}
		}
		return appendJSONString(dst, upstream.Scheme+"://"+upstream.Host+string(unquoted))
	}
	s := string(unquoted)
	resolved := resolveUpstreamURL(upstream, s)
	if resolved == s {
		return append(dst, rawQuoted...)
	}
	return appendJSONString(dst, resolved)
}

func isCleanRootRelPath(p []byte) bool {
	segStart := 1
	for i := 1; i < len(p); i++ {
		c := p[i]
		if c == '/' {
			seg := p[segStart:i]
			if string(seg) == "." || string(seg) == ".." {
				return false
			}
			segStart = i + 1
			continue
		}
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~') {
			return false
		}
	}
	seg := p[segStart:]
	return string(seg) != "." && string(seg) != ".."
}

func resolveUpstreamURL(upstream *url.URL, raw string) string {
	if upstream == nil || raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return raw
	}
	return upstream.ResolveReference(u).String()
}

// Refuse answers HTTP 403 JSON naming the package, version, reason, and request ID.
// Never returns 404 or 410 so Composer does not treat a policy refusal as missing metadata.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	return jsonError(403, msg, nil)
}

// Challenge answers HTTP 401 with Basic auth, which Composer satisfies from auth.json (http-basic).
func (Adapter) Challenge(adapter.Request) core.Response {
	return jsonError(401, "decant needs a token: configure http-basic credentials for this host in auth.json",
		map[string][]string{"WWW-Authenticate": {`Basic realm="decant"`}})
}

func jsonError(status int, msg string, header map[string][]string) core.Response {
	h := map[string][]string{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	return core.Response{Status: status, Header: h, Body: append(body, '\n')}
}

func unescapeSegments(p string, dst []string) (out []string, escaped bool, err error) {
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
			escaped = true
			s, err = url.PathUnescape(raw)
			if err != nil || strings.IndexByte(s, '/') >= 0 {
				return nil, false, fmt.Errorf("%w: path %q", ErrNotSupported, p)
			}
		}
		if s == "" || s == "." || s == ".." {
			return nil, false, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		if len(out) >= 5 {
			return nil, false, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		out = append(out, s)
		if i < 0 {
			return out, escaped, nil
		}
	}
}

func normalizePackageParts(vendorRaw, pkgRaw string) (vendor, pkg string, ok bool) {
	vendor = strings.ToLower(vendorRaw)
	pkg = strings.ToLower(pkgRaw)
	if !validNamePart(vendor) || !validNamePart(pkg) {
		return "", "", false
	}
	return vendor, pkg, true
}

func validNamePart(s string) bool {
	if len(s) == 0 || s == "." || s == ".." {
		return false
	}
	if !isLowerAlnum(s[0]) || !isLowerAlnum(s[len(s)-1]) {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func isLowerAlnum(c byte) bool {
	return ('a' <= c && c <= 'z') || ('0' <= c && c <= '9')
}

func validVersionSegment(s string) bool {
	if len(s) == 0 || s == "." || s == ".." {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c <= ' ' || c >= 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' {
			return false
		}
	}
	return true
}

func validDistType(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

func validRefSegment(s string) bool {
	if len(s) == 0 || s == "." || s == ".." {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '+' || c == '~') {
			return false
		}
	}
	return true
}

func splitRefAndType(seg string) (refSeg, distType string, typeLower, ok bool) {
	dot := strings.LastIndexByte(seg, '.')
	if dot <= 0 || dot+1 >= len(seg) {
		return "", "", false, false
	}
	refSeg = seg[:dot]
	rawType := seg[dot+1:]
	distType = strings.ToLower(rawType)
	if !validRefSegment(refSeg) || !validDistType(distType) {
		return "", "", false, false
	}
	return refSeg, distType, distType == rawType, true
}

func artifactKey(vendor, pkg, ver, refSeg, distType string) core.ArtifactKey {
	return core.ArtifactKey("dist/" + vendor + "/" + pkg + "/" + ver + "/" + refSeg + "." + distType)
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
		if i := bytes.IndexByte(userPass, ':'); i >= 0 && i+1 < len(userPass) {
			return core.PresentedCredential{Scheme: "basic", Secret: string(userPass[i+1:])}
		}
	}
	return none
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
