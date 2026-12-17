// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// index is one packument, parsed in a single pass. It keeps the raw body and the byte spans
// that Render copies or replaces, so Render never decodes or re-encodes a version object.
type index struct {
	name             string
	path             string // name escaped for a URL path, scope slash kept
	relPrefix        string // path + "/-/"
	tarballDirSuffix string // "/" + name + "/-/"
	variant          string
	body             []byte
	members          []member  // top-level members, in document order
	versions         []version // entries of "versions", in document order
	tags             []tag     // entries of "dist-tags", in document order
	times            []timeEntry
	byFile           map[string]int
	byVersion        map[string]int
}

// span is body[start:end].
type span struct{ start, end int }

type member struct {
	name string
	key  span // the quoted name
	end  int  // where the value ends
}

type version struct {
	v           string
	key         span // the quoted version
	value       span // the version object
	tarball     span // the quoted dist.tarball string
	deprecated  span // the value of "deprecated"; zero when absent
	file        string
	escapedFile string // set only when file differs from url.PathEscape(file)
	digestAlg   core.HashAlgorithm
	digestLen   uint8
	digestBuf   [64]byte
}

type tag struct {
	name   string
	key    span
	target string
}

type timeEntry struct {
	keySpan span   // unquoted inner span when unescaped; zero when keyStr is used
	keyStr  string // non-empty only when the JSON key contained escape sequences
	raw     span   // from the quoted key to the end of the value
}

// Index reads the full or abbreviated packument behind req. A tarball request reads the full one.
// It fails when a version has no tarball under .../<name>/-/<file>.tgz or no usable checksum,
// or when two versions name the same file, so Locate is defined for every listed version.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	if req.Kind != adapter.Metadata && req.Kind != adapter.Artifact {
		return nil, fmt.Errorf("npm: no index for request kind %d", req.Kind)
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, fmt.Errorf("npm: read packument %s: %w", req.Package.Name, err)
	}
	x, err := parse(doc.Body, req.Package.Name)
	if err != nil {
		return nil, fmt.Errorf("npm: packument %s: %w", req.Package.Name, err)
	}
	x.variant = req.Variant
	return x, nil
}

func parse(body []byte, name string) (*index, error) {
	s := scanner{jsontext.NewDecoder(bytes.NewBuffer(body))}
	escaped := escapeName(name)
	x := &index{
		name:             name,
		path:             escaped,
		relPrefix:        escaped + "/-/",
		tarballDirSuffix: "/" + name + "/-/",
		body:             body,
	}
	if _, err := s.open(); err != nil {
		return nil, err
	}
	for s.d.PeekKind() != '}' {
		k, key, err := s.str()
		if err != nil {
			return nil, err
		}
		switch k {
		case "versions":
			err = x.readVersions(&s)
		case "dist-tags":
			err = x.readTags(&s)
		case "time":
			err = x.readTimes(&s)
		case "name":
			var got []byte
			var escaped bool
			if got, _, escaped, err = s.rawStr(); err == nil {
				if !escaped {
					if string(got) != name {
						err = fmt.Errorf("document is for %q", string(got))
					}
				} else if u, uerr := unquote(got); uerr != nil {
					err = uerr
				} else if u != name {
					err = fmt.Errorf("document is for %q", u)
				}
			}
		default:
			err = s.d.SkipValue()
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		x.members = append(x.members, member{name: k, key: key, end: s.off()})
	}
	if _, err := s.d.ReadToken(); err != nil {
		return nil, err
	}
	if _, err := s.d.ReadToken(); err != io.EOF {
		return nil, fmt.Errorf("data after the packument: %v", err)
	}
	x.byFile = make(map[string]int, len(x.versions))
	x.byVersion = make(map[string]int, len(x.versions))
	for i := range x.versions {
		v := &x.versions[i]
		x.byVersion[v.v] = i
		if j, dup := x.byFile[v.file]; dup {
			return nil, fmt.Errorf("versions %q and %q both name %s", x.versions[j].v, v.v, artifactKey(name, v.file))
		}
		x.byFile[v.file] = i
	}
	return x, nil
}

func (x *index) readVersions(s *scanner) error {
	if _, err := s.open(); err != nil {
		return err
	}
	if x.versions == nil {
		x.versions = make([]version, 0, max(8, len(x.body)/1024))
	}
	for s.d.PeekKind() != '}' {
		v, key, err := s.str()
		if err != nil {
			return err
		}
		ver, err := x.readVersion(s, v)
		if err != nil {
			return fmt.Errorf("%q: %w", v, err)
		}
		ver.key = key
		x.versions = append(x.versions, ver)
	}
	_, err := s.close()
	return err
}

func (x *index) readVersion(s *scanner, v string) (version, error) {
	ver := version{v: v}
	start, err := s.open()
	if err != nil {
		return ver, err
	}
	ver.value.start = start
	var (
		tarballRaw, sriRaw, shasumRaw []byte
		tarballEsc, sriEsc, shasumEsc bool
		hasTarball, hasSRI, hasShasum bool
		tarballStr, sriStr, shasumStr string
	)
	for s.d.PeekKind() != '}' {
		kraw, _, kesc, err := s.rawStr()
		if err != nil {
			return ver, err
		}
		var kname string
		if !kesc {
			switch string(kraw) {
			case "dist":
				tarballRaw, tarballEsc, hasTarball, sriRaw, sriEsc, hasSRI, shasumRaw, shasumEsc, hasShasum, err = readDist(s, &ver)
			case "version":
				err = expectStr(s, v)
			case "name":
				err = expectStr(s, x.name)
			case "deprecated":
				var raw jsontext.Value
				if raw, err = s.d.ReadValue(); err == nil {
					ver.deprecated = span{s.off() - len(raw), s.off()}
				}
			default:
				err = s.d.SkipValue()
			}
			if err != nil {
				return ver, fmt.Errorf("%s: %w", string(kraw), err)
			}
			continue
		}
		kname, err = unquote(kraw)
		if err != nil {
			return ver, err
		}
		switch kname {
		case "dist":
			tarballRaw, tarballEsc, hasTarball, sriRaw, sriEsc, hasSRI, shasumRaw, shasumEsc, hasShasum, err = readDist(s, &ver)
		case "version":
			err = expectStr(s, v)
		case "name":
			err = expectStr(s, x.name)
		case "deprecated":
			var raw jsontext.Value
			if raw, err = s.d.ReadValue(); err == nil {
				ver.deprecated = span{s.off() - len(raw), s.off()}
			}
		default:
			err = s.d.SkipValue()
		}
		if err != nil {
			return ver, fmt.Errorf("%s: %w", kname, err)
		}
	}
	if ver.value.end, err = s.close(); err != nil {
		return ver, err
	}
	if !hasTarball || len(tarballRaw) == 0 {
		return ver, errors.New("no dist.tarball")
	}
	if !tarballEsc {
		if ver.file, err = tarballFileBytes(tarballRaw, x.tarballDirSuffix, x.name); err != nil {
			return ver, err
		}
	} else {
		tarballStr, err = unquote(tarballRaw)
		if err != nil {
			return ver, err
		}
		if ver.file, err = tarballFile(tarballStr, x.tarballDirSuffix, x.name); err != nil {
			return ver, err
		}
	}
	if needsPathEscape(ver.file) {
		ver.escapedFile = url.PathEscape(ver.file)
	}
	if hasSRI && len(sriRaw) > 0 {
		if !sriEsc {
			err = integrityOfSRIBytes(sriRaw, &ver)
		} else {
			if sriStr, err = unquote(sriRaw); err == nil {
				err = integrityOfSRIBytes([]byte(sriStr), &ver)
			}
		}
	} else {
		if !hasShasum {
			err = fmt.Errorf("no dist.integrity, and dist.shasum %q is not a SHA-1", "")
		} else if !shasumEsc {
			err = integrityOfShasumBytes(shasumRaw, &ver)
		} else {
			if shasumStr, err = unquote(shasumRaw); err == nil {
				err = integrityOfShasumBytes([]byte(shasumStr), &ver)
			}
		}
	}
	return ver, err
}

func expectStr(s *scanner, want string) error {
	raw, _, esc, err := s.rawStr()
	if err != nil {
		return err
	}
	if !esc {
		if string(raw) != want {
			return fmt.Errorf("is %q, want %q", string(raw), want)
		}
		return nil
	}
	got, err := unquote(raw)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("is %q, want %q", got, want)
	}
	return nil
}

func readDist(s *scanner, ver *version) (
	tarballRaw []byte, tarballEsc, hasTarball bool,
	sriRaw []byte, sriEsc, hasSRI bool,
	shasumRaw []byte, shasumEsc, hasShasum bool,
	err error,
) {
	if _, err = s.open(); err != nil {
		return
	}
	for s.d.PeekKind() != '}' {
		var kraw []byte
		var kesc bool
		if kraw, _, kesc, err = s.rawStr(); err != nil {
			return
		}
		if !kesc {
			switch string(kraw) {
			case "tarball":
				tarballRaw, ver.tarball, tarballEsc, err = s.rawStr()
				hasTarball = true
			case "integrity":
				sriRaw, _, sriEsc, err = s.rawStr()
				hasSRI = true
			case "shasum":
				shasumRaw, _, shasumEsc, err = s.rawStr()
				hasShasum = true
			default:
				err = s.d.SkipValue()
			}
			if err != nil {
				err = fmt.Errorf("%s: %w", string(kraw), err)
				return
			}
			continue
		}
		var k string
		if k, err = unquote(kraw); err != nil {
			return
		}
		switch k {
		case "tarball":
			tarballRaw, ver.tarball, tarballEsc, err = s.rawStr()
			hasTarball = true
		case "integrity":
			sriRaw, _, sriEsc, err = s.rawStr()
			hasSRI = true
		case "shasum":
			shasumRaw, _, shasumEsc, err = s.rawStr()
			hasShasum = true
		default:
			err = s.d.SkipValue()
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", k, err)
			return
		}
	}
	_, err = s.close()
	return
}

func (x *index) readTags(s *scanner) error {
	if _, err := s.open(); err != nil {
		return err
	}
	for s.d.PeekKind() != '}' {
		k, key, err := s.str()
		if err != nil {
			return err
		}
		target, _, err := s.str()
		if err != nil {
			return fmt.Errorf("%q: %w", k, err)
		}
		x.tags = append(x.tags, tag{name: k, key: key, target: target})
	}
	_, err := s.close()
	return err
}

func (x *index) readTimes(s *scanner) error {
	if _, err := s.open(); err != nil {
		return err
	}
	if x.times == nil && len(x.versions) > 0 {
		x.times = make([]timeEntry, 0, len(x.versions)+2)
	}
	for s.d.PeekKind() != '}' {
		kraw, key, kesc, err := s.rawStr()
		if err != nil {
			return err
		}
		if err := s.d.SkipValue(); err != nil {
			return err
		}
		te := timeEntry{raw: span{key.start, s.off()}}
		if !kesc {
			te.keySpan = span{key.start + 1, key.end - 1}
		} else {
			if te.keyStr, err = unquote(kraw); err != nil {
				return err
			}
		}
		x.times = append(x.times, te)
	}
	_, err := s.close()
	return err
}

// tarballFileBytes extracts the filename from an unescaped dist.tarball URL without
// allocating a *url.URL in the common ASCII case.
func tarballFileBytes(raw []byte, dirSuffix, name string) (string, error) {
	// Fast path: standard http(s)://host/path without percent-escapes, query, or fragment.
	if schemeIdx := bytes.Index(raw, []byte("://")); schemeIdx > 0 {
		fast := true
		for i := range raw {
			b := raw[i]
			if b == '%' || b == '?' || b == '#' || b <= ' ' || b >= 0x7f {
				fast = false
				break
			}
		}
		if fast {
			rest := raw[schemeIdx+3:]
			if slash := bytes.IndexByte(rest, '/'); slash >= 0 {
				urlPath := rest[slash:]
				if lastSlash := bytes.LastIndexByte(urlPath, '/'); lastSlash >= 0 {
					dir := urlPath[:lastSlash+1]
					file := urlPath[lastSlash+1:]
					if len(dir) >= len(dirSuffix) && string(dir[len(dir)-len(dirSuffix):]) == dirSuffix && validFileBytes(file) {
						return string(file), nil
					}
					return "", fmt.Errorf("dist.tarball %q is not .../%s/-/<file>.tgz", string(raw), name)
				}
			}
		}
	}
	return tarballFile(string(raw), dirSuffix, name)
}

// tarballFile returns the file name of a dist.tarball URL whose path ends in /<name>/-/<file>.tgz.
// The host is ignored: the gateway fetches the file from the repository's own upstream.
func tarballFile(tarball, dirSuffix, name string) (string, error) {
	if tarball == "" {
		return "", errors.New("no dist.tarball")
	}
	u, err := url.Parse(tarball)
	if err != nil {
		return "", fmt.Errorf("dist.tarball: %w", err)
	}
	dir, file := path.Split(u.Path)
	if !strings.HasSuffix(dir, dirSuffix) || !validFile(file) {
		return "", fmt.Errorf("dist.tarball %q is not .../%s/-/<file>.tgz", tarball, name)
	}
	return file, nil
}

func needsPathEscape(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			continue
		}
		return true
	}
	return false
}

func integrityOfShasumBytes(shasum []byte, ver *version) error {
	if len(shasum) != 40 {
		return fmt.Errorf("no dist.integrity, and dist.shasum %q is not a SHA-1", string(shasum))
	}
	n, err := hex.Decode(ver.digestBuf[:20], shasum)
	if err != nil || n != 20 {
		return fmt.Errorf("no dist.integrity, and dist.shasum %q is not a SHA-1", string(shasum))
	}
	ver.digestAlg = core.SHA1
	ver.digestLen = 20
	return nil
}

func integrityOfSRIBytes(sri []byte, ver *version) error {
	var (
		bestAlg core.HashAlgorithm
		bestLen uint8
		bestBuf [64]byte
		tmpBuf  [72]byte
	)
	i := 0
	for i < len(sri) {
		for i < len(sri) {
			b := sri[i]
			if b < utf8.RuneSelf {
				if b == ' ' || (b >= '\t' && b <= '\r') {
					i++
					continue
				}
				break
			}
			r, w := utf8.DecodeRune(sri[i:])
			if unicode.IsSpace(r) {
				i += w
				continue
			}
			break
		}
		start := i
		for i < len(sri) {
			b := sri[i]
			if b < utf8.RuneSelf {
				if b == ' ' || (b >= '\t' && b <= '\r') {
					break
				}
				i++
				continue
			}
			r, w := utf8.DecodeRune(sri[i:])
			if unicode.IsSpace(r) {
				break
			}
			i += w
		}
		if i == start {
			break
		}
		tok := sri[start:i]
		dash := bytes.IndexByte(tok, '-')
		if dash <= 0 {
			continue
		}
		a, size := hashOfBytes(tok[:dash])
		if a == 0 || a <= bestAlg {
			continue
		}
		dig := tok[dash+1:]
		if q := bytes.IndexByte(dig, '?'); q >= 0 {
			dig = dig[:q]
		}
		if base64.StdEncoding.DecodedLen(len(dig)) > len(tmpBuf) {
			continue
		}
		n, err := base64.StdEncoding.Decode(tmpBuf[:], dig)
		if err != nil || n != size {
			continue
		}
		bestAlg = a
		bestLen = uint8(n)
		copy(bestBuf[:n], tmpBuf[:n])
	}
	if bestAlg == 0 {
		return fmt.Errorf("dist.integrity %q holds no sha1, sha256 or sha512 digest", string(sri))
	}
	ver.digestAlg = bestAlg
	ver.digestLen = bestLen
	ver.digestBuf = bestBuf
	return nil
}

func hashOfBytes(alg []byte) (core.HashAlgorithm, int) {
	switch string(alg) {
	case "sha512":
		return core.SHA512, 64
	case "sha256":
		return core.SHA256, 32
	case "sha1":
		return core.SHA1, 20
	}
	return 0, 0
}

func escapeName(name string) string {
	scope, rest, ok := strings.Cut(name, "/")
	if !ok {
		return url.PathEscape(name)
	}
	return url.PathEscape(scope) + "/" + url.PathEscape(rest)
}

func (x *index) Versions() []core.VersionRef {
	out := make([]core.VersionRef, len(x.versions))
	for i := range x.versions {
		out[i] = core.VersionRef{Version: x.versions[i].v}
	}
	return out
}

func (x *index) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	file, ok := strings.CutPrefix(string(key), x.name+"/-/")
	if !ok {
		return adapter.Located{}, false
	}
	i, ok := x.byFile[file]
	if !ok {
		return adapter.Located{}, false
	}
	v := &x.versions[i]
	relFile := v.file
	if v.escapedFile != "" {
		relFile = v.escapedFile
	}
	digest := make([]byte, v.digestLen)
	copy(digest, v.digestBuf[:v.digestLen])
	return adapter.Located{
		Version:   core.VersionRef{Version: v.v},
		Source:    core.UpstreamRef{Path: x.relPrefix + relFile},
		Integrity: core.Integrity{Algorithm: v.digestAlg, Digest: digest},
	}, true
}

// scanner reads a document from bytes.Buffer, so offsets index the body directly.
type scanner struct{ d *jsontext.Decoder }

func (s *scanner) off() int { return int(s.d.InputOffset()) }

func (s *scanner) open() (int, error) {
	t, err := s.d.ReadToken()
	if err != nil {
		return 0, err
	}
	if t.Kind() != '{' {
		return 0, fmt.Errorf("got %v, want an object", t.Kind())
	}
	return s.off() - 1, nil
}

func (s *scanner) close() (int, error) {
	_, err := s.d.ReadToken()
	return s.off(), err
}

// rawStr reads a JSON string without allocating. When escaped is false, raw is the unquoted
// bytes directly inside the buffer. When escaped is true, raw is the full quoted JSON value
// suitable for unquote.
func (s *scanner) rawStr() (raw []byte, at span, escaped bool, err error) {
	if k := s.d.PeekKind(); k != '"' {
		if k == 0 {
			_, err = s.d.ReadValue()
			return nil, span{}, false, err
		}
		return nil, span{}, false, fmt.Errorf("got %v, want a string", k)
	}
	val, err := s.d.ReadValue()
	if err != nil {
		return nil, span{}, false, err
	}
	end := s.off()
	at = span{end - len(val), end}
	if bytes.IndexByte(val, '\\') < 0 {
		return val[1 : len(val)-1], at, false, nil
	}
	return val, at, true, nil
}

func unquote(raw []byte) (string, error) {
	b, err := jsontext.AppendUnquote(nil, raw)
	return string(b), err
}

func (s *scanner) str() (string, span, error) {
	raw, at, esc, err := s.rawStr()
	if err != nil {
		return "", span{}, err
	}
	if !esc {
		return string(raw), at, nil
	}
	u, err := unquote(raw)
	return u, at, err
}
