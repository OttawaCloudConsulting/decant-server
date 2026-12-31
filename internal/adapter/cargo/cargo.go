// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cargo adapts the Cargo sparse registry index protocol (RFC 2789) for Decant:
// config.json, per-crate sparse index files (1/, 2/, 3/<c>/, <c1c2>/<c3c4>/), and
// .crate downloads at crates/<crate>/<version>/download.
package cargo

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for requests outside the Cargo sparse index
// protocol endpoints (including git index routes and publish/search/owner/yank APIs).
var ErrNotSupported = errors.New("cargo: request not supported")

const (
	variantConfig   = "config"
	variantIndex    = "index"
	variantDownload = "download"
)

var (
	headerTextPlainUTF8 = map[string][]string{"Content-Type": []string{"text/plain; charset=utf-8"}[:1:1]}

	validCrateChar    [256]bool
	lowerCrateChar    [256]bool
	validVersChar     [256]bool
	hexChar           [256]bool
	simpleJSONStrChar [256]bool
	jsonWSChar        [256]bool
)

func init() {
	for c := 'a'; c <= 'z'; c++ {
		validCrateChar[c] = true
		lowerCrateChar[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		validCrateChar[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		validCrateChar[c] = true
		lowerCrateChar[c] = true
		hexChar[c] = true
	}
	validCrateChar['-'] = true
	validCrateChar['_'] = true
	lowerCrateChar['-'] = true
	lowerCrateChar['_'] = true

	for c := 'a'; c <= 'f'; c++ {
		hexChar[c] = true
	}
	for c := 'A'; c <= 'F'; c++ {
		hexChar[c] = true
	}

	for c := byte(0x21); c < 0x7f; c++ {
		if c != '/' && c != '\\' && c != '?' && c != '#' {
			validVersChar[c] = true
		}
	}

	for c := byte(0x20); c < 0x7f; c++ {
		if c != '"' && c != '\\' {
			simpleJSONStrChar[c] = true
		}
	}

	jsonWSChar[' '] = true
	jsonWSChar['\t'] = true
	jsonWSChar['\r'] = true
	jsonWSChar['\n'] = true
}

type Adapter struct{}

var _ adapter.Plumber = Adapter{}

func (Adapter) Ecosystem() core.Ecosystem { return core.Cargo }

// Parse classifies a Cargo sparse registry request:
//   - config.json                             -> Plumbing (config)
//   - 1/<name>, 2/<name>, 3/<c>/<name>,
//     <c1c2>/<c3c4>/<name>                    -> Metadata (index)
//   - crates/<crate>/<version>/download       -> Artifact (download)
//
// Sparse index paths are strictly lower-case and keep '-' and '_' as published for upstream
// requests, while Package.Name uses the normalized form (lower-case, '_' -> '-').
// Artifact downloads accept the crate name in any valid case (Cargo substitutes the exact
// "name" from the index line) and map to the lower-case sparse index path.
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	trimmed := strings.TrimPrefix(in.Path, "/")
	if trimmed == "" {
		return adapter.Request{}, fmt.Errorf("%w: empty path", ErrNotSupported)
	}
	cred := credential(in.Header)
	if trimmed == "config.json" {
		return adapter.Request{
			Kind:       adapter.Plumbing,
			Credential: cred,
			Variant:    variantConfig,
		}, nil
	}

	var segBuf [4]string
	segs, hadPct, err := unescapeSegments(trimmed, segBuf[:0])
	if err != nil {
		return adapter.Request{}, err
	}

	// Artifact download: crates/<crate>/<version>/download
	if len(segs) == 4 && segs[0] == "crates" && segs[3] == "download" {
		rawCrate, rawVer := segs[1], segs[2]
		if !isValidCrateName(rawCrate) || !validVersionPath(rawVer) {
			return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
		}
		lowerCrate := lowerASCII(rawCrate)
		return adapter.Request{
			Kind:       adapter.Artifact,
			Credential: cred,
			Package:    core.PackageRef{Ecosystem: core.Cargo, Name: core.Cargo.NormalizeName(rawCrate)},
			Artifact:   core.ArtifactKey(lowerCrate + "/" + rawVer),
			Variant:    variantDownload,
			Upstream:   core.UpstreamRef{Path: IndexPath(lowerCrate)},
		}, nil
	}

	// Sparse index files: 1/<name>, 2/<name>, 3/<first>/<name>, <c1c2>/<c3c4>/<name>.
	var crate string
	switch len(segs) {
	case 2:
		switch segs[0] {
		case "1":
			if len(segs[1]) == 1 && isLowerCrateName(segs[1]) {
				crate = segs[1]
			}
		case "2":
			if len(segs[1]) == 2 && isLowerCrateName(segs[1]) {
				crate = segs[1]
			}
		}
	case 3:
		name := segs[2]
		if isLowerCrateName(name) {
			if segs[0] == "3" && len(name) == 3 && segs[1] == name[:1] {
				crate = name
			} else if len(name) >= 4 && segs[0] == name[:2] && segs[1] == name[2:4] {
				crate = name
			}
		}
	}
	if crate == "" {
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}
	upstreamPath := trimmed
	if hadPct {
		upstreamPath = IndexPath(crate)
	}
	return adapter.Request{
		Kind:       adapter.Metadata,
		Credential: cred,
		Package:    core.PackageRef{Ecosystem: core.Cargo, Name: core.Cargo.NormalizeName(crate)},
		Variant:    variantIndex,
		Upstream:   core.UpstreamRef{Path: upstreamPath},
	}, nil
}

type configDoc struct {
	DL           string `json:"dl"`
	AuthRequired bool   `json:"auth-required,omitempty"`
}

// RenderPlumbing builds Decant's own config.json pointing .crate downloads through Decant
// with no "api" member. Authenticated callers receive "auth-required": true with
// Cache-Control: private, no-store and Vary: Authorization.
func (Adapter) RenderPlumbing(req adapter.Request, base *url.URL) core.Response {
	root := strings.TrimSuffix(base.String(), "/") + "/"
	doc := configDoc{
		DL:           root + "crates/{crate}/{version}/download",
		AuthRequired: req.Credential.Scheme != "none",
	}
	body, _ := json.Marshal(doc)
	body = append(body, '\n')
	h := map[string][]string{
		"Content-Type":  {"application/json"},
		"Cache-Control": {"private, no-store"},
		"Vary":          {"Authorization"},
	}
	return core.Response{
		Status: 200,
		Header: h,
		Body:   body,
	}
}

// Refuse answers HTTP 403 text/plain naming the crate, version, reason and request ID.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	return text(403, msg, nil)
}

// Challenge answers HTTP 401 so Cargo retries with its configured credential provider.
func (Adapter) Challenge(adapter.Request) core.Response {
	return text(401, `decant needs a token: configure credential-provider = "cargo:token" and export CARGO_REGISTRIES_DECANT_TOKEN`,
		map[string][]string{"WWW-Authenticate": {`Cargo realm="decant"`}})
}

func text(status int, msg string, header map[string][]string) core.Response {
	h := map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: []byte(msg + "\n")}
}

// IndexPath returns the sparse index path for a crate name (lowercased, preserving '-' and '_').
func IndexPath(name string) string {
	lower := lowerASCII(name)
	switch len(lower) {
	case 1:
		return "1/" + lower
	case 2:
		return "2/" + lower
	case 3:
		return "3/" + lower[:1] + "/" + lower
	default:
		return lower[:2] + "/" + lower[2:4] + "/" + lower
	}
}

// prefixPath returns the Cargo {prefix} directory component for name, preserving its case.
func prefixPath(name string) string {
	switch len(name) {
	case 1:
		return "1"
	case 2:
		return "2"
	case 3:
		return "3/" + name[:1]
	default:
		return name[:2] + "/" + name[2:4]
	}
}

// credential reads Cargo's Authorization header: a single token value with no scheme and no
// whitespace. Anything else returns Scheme "none", which gateway turns into "invalid" when
// an Authorization header was present.
func credential(h map[string][]string) core.PresentedCredential {
	none := core.PresentedCredential{Scheme: "none"}
	v := headerValues(h, "Authorization")
	if len(v) != 1 {
		return none
	}
	raw := v[0]
	if raw == "" {
		return none
	}
	for i := range len(raw) {
		c := raw[i]
		if c <= ' ' || c >= 0x7f {
			return none
		}
	}
	return core.PresentedCredential{Scheme: "bearer", Secret: raw}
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
			if err != nil || strings.IndexByte(s, '/') >= 0 {
				return nil, hadPct, fmt.Errorf("%w: path %q", ErrNotSupported, p)
			}
		}
		if s == "" || s == "." || s == ".." {
			return nil, hadPct, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		if len(out) == cap(out) {
			return nil, hadPct, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		out = append(out, s)
		if i < 0 {
			return out, hadPct, nil
		}
	}
}

func isValidCrateName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !validCrateChar[s[i]] {
			return false
		}
	}
	return true
}

func isValidCrateNameBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !validCrateChar[c] {
			return false
		}
	}
	return true
}

func isLowerCrateName(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if !lowerCrateChar[s[i]] {
			return false
		}
	}
	return true
}

func validVersionPath(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := range len(s) {
		if !validVersChar[s[i]] {
			return false
		}
	}
	return true
}

func validVersionPathBytes(b []byte) bool {
	if len(b) == 0 || (len(b) == 1 && b[0] == '.') || (len(b) == 2 && b[0] == '.' && b[1] == '.') {
		return false
	}
	for _, c := range b {
		if !validVersChar[c] {
			return false
		}
	}
	return true
}

func equalFoldASCIILower(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := range len(b) {
		c := b[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func lowerASCII(s string) string {
	for i := range len(s) {
		if 'A' <= s[i] && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if 'A' <= b[j] && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}
