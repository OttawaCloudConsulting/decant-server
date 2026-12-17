// SPDX-License-Identifier: AGPL-3.0-or-later

package nuget

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

var comparer, _ = vercmp.For(core.NuGet)

func trimSpaceFast(s string) string {
	if len(s) == 0 {
		return s
	}
	if s[0] > ' ' && s[0] < utf8.RuneSelf && s[len(s)-1] > ' ' && s[len(s)-1] < utf8.RuneSelf {
		return s
	}
	return strings.TrimSpace(s)
}

func isDigit(b byte) bool { return '0' <= b && b <= '9' }

func isIdentChar(b byte) bool {
	return isDigit(b) || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '-'
}

// canonical returns v as the flat container writes it: NuGet's normalized form, which drops
// build metadata, leading zeros and a zero fourth number, lowercased. It reports false when
// NuGet.Versioning would not parse v.
func canonical(v string) (string, bool) {
	s := trimSpaceFast(v)
	if s == "" {
		return "", false
	}
	end := 0
	for end < len(s) && s[end] != '-' && s[end] != '+' {
		end++
	}
	numbers, suffix := s[:end], s[end:]
	var nums [4]int32
	count := 0
	alreadyCanonNums := len(s) == len(v)
	for rest, more := numbers, true; more; {
		if count == 4 {
			return "", false
		}
		var part string
		part, rest, more = strings.Cut(rest, ".")
		t := trimSpaceFast(part)
		if t == "" {
			return "", false
		}
		if len(t) != len(part) || (len(t) > 1 && t[0] == '0') {
			alreadyCanonNums = false
		}
		var n int64
		for i := 0; i < len(t); i++ {
			if !isDigit(t[i]) {
				return "", false
			}
			if n = n*10 + int64(t[i]-'0'); n > math.MaxInt32 {
				return "", false
			}
		}
		nums[count] = int32(n)
		count++
	}
	if count < 3 || (count == 4 && nums[3] == 0) {
		alreadyCanonNums = false
	}

	var pre string
	hasPre := false
	preHasUpper := false
	hasBuild := false
	if len(suffix) > 0 && suffix[0] == '-' {
		hasPre = true
		var build string
		pre, build, hasBuild = strings.Cut(suffix[1:], "+")
		if pre == "" {
			return "", false
		}
		for i := 0; ; {
			j := i
			allDigits := true
			for j < len(pre) && isIdentChar(pre[j]) {
				c := pre[j]
				if !isDigit(c) {
					allDigits = false
					if 'A' <= c && c <= 'Z' {
						preHasUpper = true
					}
				}
				j++
			}
			if j == i || (allDigits && j-i > 1 && pre[i] == '0') {
				return "", false
			}
			if j == len(pre) {
				break
			}
			if pre[j] != '.' {
				return "", false
			}
			i = j + 1
		}
		if hasBuild && !validBuild(build) {
			return "", false
		}
	} else if len(suffix) > 0 && suffix[0] == '+' {
		hasBuild = true
		if !validBuild(suffix[1:]) {
			return "", false
		}
	}

	if alreadyCanonNums && !hasBuild && !preHasUpper {
		return v, true
	}

	var buf [64]byte
	b := buf[:0]
	b = strconv.AppendInt(b, int64(nums[0]), 10)
	b = append(b, '.')
	b = strconv.AppendInt(b, int64(nums[1]), 10)
	b = append(b, '.')
	b = strconv.AppendInt(b, int64(nums[2]), 10)
	if nums[3] > 0 {
		b = append(b, '.')
		b = strconv.AppendInt(b, int64(nums[3]), 10)
	}
	if hasPre {
		b = append(b, '-')
		for i := 0; i < len(pre); i++ {
			c := pre[i]
			if 'A' <= c && c <= 'Z' {
				c += 'a' - 'A'
			}
			b = append(b, c)
		}
	}
	return string(b), true
}

func validBuild(build string) bool {
	if build == "" {
		return false
	}
	for i := 0; ; {
		j := i
		for j < len(build) && isIdentChar(build[j]) {
			j++
		}
		if j == i {
			return false
		}
		if j == len(build) {
			return true
		}
		if build[j] != '.' {
			return false
		}
		i = j + 1
	}
}

// index is one package's version list, with the location of the requested file when Index was
// given an artifact request for a version the list names.
type index struct {
	versions []core.VersionRef // canonical, in the list's order, without repeats
	key      core.ArtifactKey
	at       adapter.Located
}

// Index reads the package's version list. For an artifact request whose version the list names,
// it then reads the request's registration leaf and the catalog leaf it links to, whose
// packageHash is the SHA-512 of the whole .nupkg: 3 documents. A version the list does not name
// is located nowhere, and its leaves are not read, so the gateway's recheck bounds the upstream
// reads that requests for missing files cause. The list is read even for a file so that every
// package served through decant has its list stored, which the vulnerability feed walks.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	if req.Kind != adapter.Metadata && req.Kind != adapter.Artifact {
		return nil, fmt.Errorf("nuget: no index for request kind %d", req.Kind)
	}
	id := req.Package.Name
	doc, err := src.Read(ctx, listRef(id))
	if err != nil {
		return nil, fmt.Errorf("nuget: read version list %s: %w", id, err)
	}
	x, err := readList(doc.Body)
	if err != nil {
		return nil, fmt.Errorf("nuget: version list %s: %w", id, err)
	}
	if req.Kind == adapter.Metadata {
		return x, nil
	}
	parts := strings.Split(string(req.Artifact), "/")
	if len(parts) != 3 || artifactKey(parts[0], parts[1]) != req.Artifact || parts[0] != id {
		return nil, fmt.Errorf("nuget: artifact key %q is not a package file of %s", req.Artifact, id)
	}
	v := parts[1]
	if !slices.Contains(x.versions, core.VersionRef{Version: v}) {
		return x, nil
	}
	digest, err := packageHash(ctx, src, req.Upstream, id, v)
	if err != nil {
		return nil, err
	}
	x.key = req.Artifact
	x.at = adapter.Located{
		Version:   core.VersionRef{Version: v},
		Source:    nupkgRef(id, v),
		Integrity: core.Integrity{Algorithm: core.SHA512, Digest: digest},
	}
	return x, nil
}

func readList(body []byte) (*index, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(body))
	tok, err := d.ReadToken()
	if err != nil {
		return nil, err
	}
	if tok.Kind() != '{' {
		return nil, fmt.Errorf("got %v, want an object", tok.Kind())
	}
	var (
		hasVersions bool
		x           = &index{}
		seen        map[string]struct{}
	)
	for d.PeekKind() != '}' {
		kraw, err := d.ReadValue()
		if err != nil {
			return nil, err
		}
		isVersions := false
		if bytes.IndexByte(kraw, '\\') < 0 {
			isVersions = string(kraw[1:len(kraw)-1]) == "versions"
		} else {
			b, err := jsontext.AppendUnquote(nil, kraw)
			if err != nil {
				return nil, err
			}
			isVersions = string(b) == "versions"
		}
		if !isVersions {
			if err := d.SkipValue(); err != nil {
				return nil, err
			}
			continue
		}
		if d.PeekKind() == 'n' {
			if err := d.SkipValue(); err != nil {
				return nil, err
			}
			continue
		}
		tok, err := d.ReadToken()
		if err != nil {
			return nil, err
		}
		if tok.Kind() != '[' {
			return nil, fmt.Errorf("versions: got %v, want array", tok.Kind())
		}
		hasVersions = true
		est := max(16, len(body)/12)
		x.versions = make([]core.VersionRef, 0, est)
		seen = make(map[string]struct{}, est)
		for d.PeekKind() != ']' {
			if d.PeekKind() != '"' {
				return nil, fmt.Errorf("versions: got %v, want string", d.PeekKind())
			}
			raw, err := d.ReadValue()
			if err != nil {
				return nil, err
			}
			var v string
			if bytes.IndexByte(raw, '\\') < 0 {
				v = string(raw[1 : len(raw)-1])
			} else {
				b, err := jsontext.AppendUnquote(nil, raw)
				if err != nil {
					return nil, err
				}
				v = string(b)
			}
			c, ok := canonical(v)
			if ok {
				if _, dup := seen[c]; !dup {
					seen[c] = struct{}{}
					x.versions = append(x.versions, core.VersionRef{Version: c})
				}
			}
		}
		if _, err := d.ReadToken(); err != nil {
			return nil, err
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return nil, err
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return nil, fmt.Errorf("trailing data")
	}
	if !hasVersions {
		return nil, errors.New("no versions member")
	}
	return x, nil
}

// packageHash reads the registration leaf at leaf and the catalog leaf it names, and returns the
// catalog's SHA-512 of version v of package id. The registration leaf names itself and the
// catalog leaf by absolute URLs. The part of its own URL before leaf's path is the upstream base
// as upstream writes it, and the catalog leaf must be under that base, so it is read by its path
// relative to the base. Only nuget.org publishes a catalog.
func packageHash(ctx context.Context, src adapter.MetadataSource, leaf core.UpstreamRef, id, v string) ([]byte, error) {
	doc, err := src.Read(ctx, leaf)
	if err != nil {
		return nil, fmt.Errorf("nuget: read registration leaf %s %s: %w", id, v, err)
	}
	var reg struct {
		ID           string `json:"@id"`
		CatalogEntry string `json:"catalogEntry"`
	}
	if err := json.Unmarshal(doc.Body, &reg); err != nil {
		return nil, fmt.Errorf("nuget: registration leaf %s %s: %w", id, v, err)
	}
	catalog, err := under(reg.ID, leaf.Path, reg.CatalogEntry)
	if err != nil {
		return nil, fmt.Errorf("nuget: registration leaf %s %s: %w", id, v, err)
	}
	doc, err = src.Read(ctx, catalog)
	if err != nil {
		return nil, fmt.Errorf("nuget: read catalog leaf %s %s: %w", id, v, err)
	}
	var cat struct {
		ID                   string `json:"id"`
		Version              string `json:"version"`
		PackageHash          string `json:"packageHash"`
		PackageHashAlgorithm string `json:"packageHashAlgorithm"`
	}
	if err := json.Unmarshal(doc.Body, &cat); err != nil {
		return nil, fmt.Errorf("nuget: catalog leaf %s %s: %w", id, v, err)
	}
	if c, ok := canonical(cat.Version); core.NuGet.NormalizeName(cat.ID) != id || !ok || c != v {
		return nil, fmt.Errorf("nuget: catalog leaf %s is for %s %s, want %s %s", catalog.Path, cat.ID, cat.Version, id, v)
	}
	digest, err := base64.StdEncoding.DecodeString(cat.PackageHash)
	if !strings.EqualFold(cat.PackageHashAlgorithm, "SHA512") || err != nil || len(digest) != 64 {
		return nil, fmt.Errorf("nuget: catalog leaf %s: packageHash %q, algorithm %q is not a SHA-512", catalog.Path, cat.PackageHash, cat.PackageHashAlgorithm)
	}
	return digest, nil
}

// under returns target's path relative to the base that self ends in path below, when target is
// under that base on the same origin.
func under(self, path, target string) (core.UpstreamRef, error) {
	s, err := url.Parse(self)
	if err != nil {
		return core.UpstreamRef{}, fmt.Errorf("@id %q: %w", self, err)
	}
	base, ok := strings.CutSuffix(s.EscapedPath(), "/"+path)
	if !s.IsAbs() || !ok {
		return core.UpstreamRef{}, fmt.Errorf("@id %q is not an absolute URL ending in %s", self, path)
	}
	t, err := url.Parse(target)
	if err != nil {
		return core.UpstreamRef{}, fmt.Errorf("catalogEntry %q: %w", target, err)
	}
	rel, ok := strings.CutPrefix(t.EscapedPath(), base+"/")
	if t.Scheme != s.Scheme || t.Host != s.Host || t.User != nil || t.RawQuery != "" || t.Fragment != "" || !ok || rel == "" {
		return core.UpstreamRef{}, fmt.Errorf("catalogEntry %q is not under %s://%s%s/", target, s.Scheme, s.Host, base)
	}
	return core.UpstreamRef{Path: rel}, nil
}

func (x *index) Versions() []core.VersionRef { return slices.Clone(x.versions) }

func (x *index) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	if x.key == "" || key != x.key {
		return adapter.Located{}, false
	}
	return x.at, true
}

// Render writes the version list without the withheld versions, each in canonical form, which is
// the form dotnet puts in a package's URL.
func (x *index) Render(view adapter.View) (core.Response, error) {
	if view.Withheld == nil {
		return core.Response{}, fmt.Errorf("nuget: Render needs View.Withheld")
	}
	out := make([]byte, 0, 16+len(x.versions)*12)
	out = append(out, `{"versions":[`...)
	first := true
	for _, v := range x.versions {
		if view.Withheld(v) {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = append(out, '"')
		out = append(out, v.Version...)
		out = append(out, '"')
	}
	out = append(out, "]}"...)
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: out}, nil
}
