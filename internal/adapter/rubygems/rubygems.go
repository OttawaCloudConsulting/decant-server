// SPDX-License-Identifier: AGPL-3.0-or-later

// Package rubygems adapts the RubyGems compact index and legacy index protocols for Decant:
//   - /info/<gem>                            -> Metadata (filtered per version; Range ignored)
//   - /gems/<file>.gem                       -> Artifact (SHA-256 verified against /info/<gem>)
//   - /versions, /names                      -> Streamed PassThrough (HEAD, 304, 206/416, If-Range, Repr-Digest)
//   - /specs.4.8.gz, /latest_specs.4.8.gz,
//     /prerelease_specs.4.8.gz,
//     /quick/Marshal.4.8/<file>.gemspec.rz   -> Streamed PassThrough (legacy index)
package rubygems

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

// ErrNotSupported is returned by Parse for requests outside the supported RubyGems endpoints,
// including the retired /api/v1/dependencies API and publishing endpoints.
var ErrNotSupported = errors.New("rubygems: request not supported")

const (
	variantInfo        = "info"
	variantGem         = "gem"
	variantVersions    = "versions"
	variantNames       = "names"
	variantLegacySpecs = "legacy-specs"
	variantLegacyQuick = "legacy-quick"
)

var (
	headerTextPlainUTF8 = map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}}
	headerOctetStream   = map[string][]string{"Content-Type": {"application/octet-stream"}}
)

type Adapter struct{}

var _ adapter.PassThroughStreamPolicy = Adapter{}

func (Adapter) Ecosystem() core.Ecosystem { return core.RubyGems }

// Parse classifies a RubyGems client request without any I/O.
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	trimmed := strings.TrimPrefix(in.Path, "/")
	if trimmed == "" {
		return adapter.Request{}, fmt.Errorf("%w: empty path", ErrNotSupported)
	}
	cred := credential(in.Header)

	switch trimmed {
	case "versions":
		return adapter.Request{
			Kind:       adapter.PassThrough,
			Credential: cred,
			Variant:    variantVersions,
			Upstream:   core.UpstreamRef{Path: "versions"},
		}, nil
	case "names":
		return adapter.Request{
			Kind:       adapter.PassThrough,
			Credential: cred,
			Variant:    variantNames,
			Upstream:   core.UpstreamRef{Path: "names"},
		}, nil
	case "specs.4.8.gz", "latest_specs.4.8.gz", "prerelease_specs.4.8.gz":
		return adapter.Request{
			Kind:       adapter.PassThrough,
			Credential: cred,
			Variant:    variantLegacySpecs,
			Upstream:   core.UpstreamRef{Path: trimmed},
		}, nil
	}

	if rest, ok := strings.CutPrefix(trimmed, "info/"); ok {
		gem, err := singleSegment(rest)
		if err != nil || !validGemName(gem) {
			return adapter.Request{}, fmt.Errorf("%w: info path %q", ErrNotSupported, in.Path)
		}
		return adapter.Request{
			Kind:       adapter.Metadata,
			Credential: cred,
			Package:    core.PackageRef{Ecosystem: core.RubyGems, Name: gem},
			Variant:    variantInfo,
			Upstream:   core.UpstreamRef{Path: "info/" + gem},
		}, nil
	}

	if rest, ok := strings.CutPrefix(trimmed, "gems/"); ok {
		file, err := singleSegment(rest)
		if err != nil || !strings.HasSuffix(file, ".gem") {
			return adapter.Request{}, fmt.Errorf("%w: gem path %q", ErrNotSupported, in.Path)
		}
		gem, _, _, ok := ParseGemFilename(file)
		if !ok {
			return adapter.Request{}, fmt.Errorf("%w: cannot parse gem filename %q", ErrNotSupported, file)
		}
		return adapter.Request{
			Kind:       adapter.Artifact,
			Credential: cred,
			Package:    core.PackageRef{Ecosystem: core.RubyGems, Name: gem},
			Artifact:   core.ArtifactKey("gems/" + file),
			Variant:    variantGem,
			Upstream:   core.UpstreamRef{Path: "info/" + gem},
		}, nil
	}

	if rest, ok := strings.CutPrefix(trimmed, "quick/Marshal.4.8/"); ok {
		file, err := singleSegment(rest)
		if err != nil || !strings.HasSuffix(file, ".gemspec.rz") || !validSafeFileChars(file) {
			return adapter.Request{}, fmt.Errorf("%w: quick marshal path %q", ErrNotSupported, in.Path)
		}
		return adapter.Request{
			Kind:       adapter.PassThrough,
			Credential: cred,
			Variant:    variantLegacyQuick,
			Upstream:   core.UpstreamRef{Path: "quick/Marshal.4.8/" + file},
		}, nil
	}

	return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
}

// PassThroughHeaders configures streamed delivery for /versions, /names, and legacy index files.
func (Adapter) PassThroughHeaders(req adapter.Request, upstreamHeader map[string][]string) (map[string][]string, bool) {
	if vs := headerValues(upstreamHeader, "Content-Type"); len(vs) > 0 && vs[0] != "" {
		return map[string][]string{"Content-Type": {vs[0]}}, true
	}
	switch req.Variant {
	case variantVersions, variantNames:
		return headerTextPlainUTF8, true
	default:
		return headerOctetStream, true
	}
}

// Refuse answers with HTTP 403 text/plain naming the gem, version, reason and request ID.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	return text(403, msg, nil)
}

// Challenge answers 401 with Basic auth, which Bundler and gem satisfy with pull tokens.
func (Adapter) Challenge(adapter.Request) core.Response {
	return text(401, `decant needs a token: run bundle config set --local <url> "__token__:$DECANT_TOKEN"`,
		map[string][]string{"WWW-Authenticate": {`Basic realm="decant"`}})
}

func text(status int, msg string, header map[string][]string) core.Response {
	h := map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: []byte(msg + "\n")}
}

func singleSegment(raw string) (string, error) {
	if raw == "" || strings.IndexByte(raw, '/') >= 0 {
		return "", ErrNotSupported
	}
	s := raw
	if strings.IndexByte(raw, '%') >= 0 {
		var err error
		s, err = url.PathUnescape(raw)
		if err != nil || strings.IndexByte(s, '/') >= 0 {
			return "", ErrNotSupported
		}
	}
	if s == "" || s == "." || s == ".." {
		return "", ErrNotSupported
	}
	return s, nil
}

// validGemName checks RubyGems' VALID_NAME_PATTERN (/\A[a-zA-Z0-9\.\-\_]+\z/) and rejects
// dot segments.
func validGemName(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func validSafeFileChars(s string) bool {
	if s == "" || s == "." || s == ".." {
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

// ParseGemFilename splits a RubyGems archive filename ("<gem>-<version>[-<platform>].gem")
// without an upstream lookup.
//
// Rule: if a valid version segment is followed by a known RubyGems platform suffix (java,
// jruby, mingw32, mswin32, mswin64, <cpu>-<os>, <cpu>-<os>-<abi/ver>, etc.), split there;
// otherwise the segment after the last '-' is the version. The caller always confirms the
// exact filename against /info/<gem>, so any unrecognized platform fails as 404 Not Found,
// never as allowed.
func ParseGemFilename(file string) (gem, version, platform string, ok bool) {
	stem, hasExt := strings.CutSuffix(file, ".gem")
	if !hasExt || stem == "" || !validSafeFileChars(stem) {
		return "", "", "", false
	}
	parts := strings.Split(stem, "-")
	if len(parts) < 2 {
		return "", "", "", false
	}

	// Check longest known platform suffix first (3, 2, then 1 hyphen-separated parts).
	for platLen := min(3, len(parts)-2); platLen >= 1; platLen-- {
		verIdx := len(parts) - platLen - 1
		if verIdx < 1 {
			continue
		}
		if !isGemFileVersion(parts[verIdx]) {
			continue
		}
		if !isKnownPlatform(parts[verIdx+1:]) {
			continue
		}
		g := strings.Join(parts[:verIdx], "-")
		if !validGemName(g) {
			continue
		}
		return g, parts[verIdx], strings.Join(parts[verIdx+1:], "-"), true
	}

	// Fallback: part after the last '-' is the version.
	last := parts[len(parts)-1]
	if !isGemFileVersion(last) {
		return "", "", "", false
	}
	g := strings.Join(parts[:len(parts)-1], "-")
	if !validGemName(g) {
		return "", "", "", false
	}
	return g, last, "", true
}

// isGemFileVersion reports whether s matches a normalized RubyGems version segment inside
// a .gem filename (^[0-9]+(\.[0-9a-zA-Z]+)*$). Gem::Specification converts '-' in versions
// to ".pre." before naming .gem files.
func isGemFileVersion(s string) bool {
	if len(s) == 0 || s[0] < '0' || s[0] > '9' {
		return false
	}
	i := 0
	for i < len(s) && '0' <= s[i] && s[i] <= '9' {
		i++
	}
	for i < len(s) {
		if s[i] != '.' {
			return false
		}
		i++
		start := i
		for i < len(s) && isASCIIAlnumByte(s[i]) {
			i++
		}
		if i == start {
			return false
		}
	}
	return true
}

func isASCIIAlnumByte(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isAllDigitsOrDots(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	prevDot := false
	for i := range len(s) {
		c := s[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		prevDot = false
	}
	return !prevDot
}

func isAllDigits(s string) bool {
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

func isAllAlphaLower(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

func isAllAlnumLower(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9') {
			return false
		}
	}
	return true
}

func isKnownPlatform(parts []string) bool {
	switch len(parts) {
	case 1:
		return isSingleTokenPlatform(parts[0])
	case 2:
		if isKnownCPU(parts[0]) && isKnownOS(parts[1]) {
			return true
		}
		// OS + version/libc without CPU (e.g. mswin32-60, java-11, darwin-20, linux-gnu).
		return isOSWithExtra(parts[0], parts[1])
	case 3:
		return isKnownCPU(parts[0]) && isOSWithExtra(parts[1], parts[2])
	}
	return false
}

func isSingleTokenPlatform(p string) bool {
	switch p {
	case "java", "jruby", "mingw32", "mswin32", "mswin64", "cygwin", "macruby", "wasi",
		"dalvik", "dotnet", "darwin", "linux":
		return true
	}
	for _, pfx := range []string{"mswin32_", "mswin64_"} {
		if rest, ok := strings.CutPrefix(p, pfx); ok && isAllDigits(rest) {
			return true
		}
	}
	for _, pfx := range []string{"java", "dotnet"} {
		if rest, ok := strings.CutPrefix(p, pfx); ok && isAllDigitsOrDots(rest) {
			return true
		}
	}
	for _, pfx := range []string{"dalvik", "darwin", "freebsd", "openbsd", "solaris", "aix"} {
		if rest, ok := strings.CutPrefix(p, pfx); ok && isAllDigitsOrDots(rest) {
			return true
		}
	}
	return false
}

func isKnownCPU(c string) bool {
	switch c {
	case "x86", "x64", "x86_64", "amd64", "universal",
		"arm", "arm64", "aarch64", "armel", "armhf",
		"i386", "i486", "i586", "i686", "ia64",
		"powerpc", "powerpc64", "powerpc64le", "ppc", "ppc64", "ppc64le",
		"sparc", "sparc64", "sparcv9", "s390x", "riscv64", "riscv32",
		"mips", "mips64", "mipsel", "mips64el", "loongarch64", "hppa", "alpha", "sh4", "wasm32", "m68k":
		return true
	}
	if rest, ok := strings.CutPrefix(c, "armv"); ok && len(rest) > 0 && isAllAlnumLower(rest) {
		return true
	}
	if len(c) == 4 && c[0] == 'i' && '3' <= c[1] && c[1] <= '6' && c[2] == '8' && c[3] == '6' {
		return true
	}
	return false
}

func isKnownOS(os string) bool {
	switch os {
	case "linux", "darwin", "mingw32", "mingw64", "mingw", "mswin32", "mswin64",
		"cygwin", "freebsd", "openbsd", "netbsd", "netbsdelf", "solaris", "sunos",
		"aix", "java", "jruby", "dotnet", "dalvik", "wasi", "dragonfly", "haiku", "ios", "android":
		return true
	}
	for _, pfx := range []string{"mswin32_", "mswin64_"} {
		if rest, ok := strings.CutPrefix(os, pfx); ok && isAllDigits(rest) {
			return true
		}
	}
	for _, pfx := range []string{"darwin", "freebsd", "openbsd", "netbsd", "netbsdelf", "solaris", "sunos", "aix", "java", "dotnet", "dalvik", "ios"} {
		if rest, ok := strings.CutPrefix(os, pfx); ok && isAllDigitsOrDots(rest) {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(os, "linux"); ok && isAllAlnumLower(rest) {
		return true
	}
	if rest, ok := strings.CutPrefix(os, "mingw"); ok && isAllAlnumLower(rest) {
		return true
	}
	return false
}

func isOSWithExtra(os, extra string) bool {
	switch os {
	case "linux":
		switch extra {
		case "gnu", "musl", "gnueabi", "gnueabihf", "musleabi", "musleabihf",
			"eabi", "eabihf", "uclibc", "android", "androideabi", "gnuabi64", "gnuabin32", "gnuspe":
			return true
		}
		for _, pfx := range []string{"gnu", "musl", "eabi", "uclibc", "android"} {
			if strings.HasPrefix(extra, pfx) && isAllAlnumLower(extra) {
				return true
			}
		}
		return false
	case "mingw":
		return extra == "ucrt" || extra == "msvcrt" || extra == "32" || extra == "64" || isAllAlphaLower(extra)
	case "darwin", "freebsd", "openbsd", "netbsd", "netbsdelf", "solaris", "sunos", "aix",
		"java", "dotnet", "dalvik", "ios", "mswin32", "mswin64":
		return isAllDigitsOrDots(extra)
	}
	return false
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
