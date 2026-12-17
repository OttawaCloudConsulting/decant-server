// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// page is a Simple page as Index reads it, from PEP 691 JSON or PEP 503 HTML. It holds only
// the members Render writes back, so a member it does not name, such as provenance, is dropped.
type page struct {
	apiVersion string
	name       string // empty for HTML, which does not carry it
	status     *projectStatus
	versions   []string // empty for HTML, which does not carry them
	files      []file
}

type projectStatus struct {
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// file is one file of a page. release is set when Index joins the page with "releases".
type file struct {
	name           string
	url            string // as the page lists it
	release        string
	sha256         [32]byte
	hasSHA         bool
	requiresPython string
	yanked         string
	isYanked       bool
	size           int64
	hasSize        bool
	uploadTime     string
	metadata       [32]byte // sha256 of the core metadata; valid when hasMeta is true
	hasMeta        bool
}

// index is one project's Simple page joined with the JSON API's "releases", which names the
// release that lists each file.
type index struct {
	project    string
	variant    string
	apiVersion string
	status     *projectStatus
	versions   []string
	files      []file // the page's files that "releases" lists once, with the same sha256
	byName     map[string]int
}

type releaseListing struct {
	release   string
	sha256    [32]byte
	hasSHA    bool
	n         int
	pageCount int
}

// Index reads the project's Simple page, then its JSON API document, through src. A file the
// page lists is kept only when "releases" lists it under exactly one release, with the same
// sha256, and its name parses back as a file URL. Index fails when "releases" is absent.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	if req.Kind != adapter.Metadata && req.Kind != adapter.Artifact {
		return nil, fmt.Errorf("pypi: no index for request kind %d", req.Kind)
	}
	project := req.Package.Name
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, fmt.Errorf("pypi: read Simple page %s: %w", project, err)
	}
	p, err := readPage(doc)
	if err != nil {
		return nil, fmt.Errorf("pypi: Simple page %s: %w", project, err)
	}
	if major, _, _ := strings.Cut(p.apiVersion, "."); major != "1" {
		return nil, fmt.Errorf("pypi: Simple page %s: api-version %q is not 1.x", project, p.apiVersion)
	}
	if p.name != "" && core.PyPI.NormalizeName(p.name) != project {
		return nil, fmt.Errorf("pypi: Simple page %s is for %q", project, p.name)
	}
	doc, err = src.Read(ctx, releasesRef(project))
	if err != nil {
		return nil, fmt.Errorf("pypi: read JSON API %s: %w", project, err)
	}
	listed, hasReleases, err := readReleases(doc.Body, len(p.files))
	if err != nil {
		return nil, fmt.Errorf("pypi: JSON API %s: %w", project, err)
	}
	if !hasReleases {
		return nil, fmt.Errorf("pypi: JSON API %s has no releases", project)
	}

	for i := range p.files {
		name := p.files[i].name
		if l, ok := listed[name]; ok {
			l.pageCount++
			listed[name] = l
		}
	}
	x := &index{
		project:    project,
		variant:    req.Variant,
		apiVersion: p.apiVersion,
		status:     p.status,
		versions:   p.versions,
		files:      make([]file, 0, len(p.files)),
		byName:     make(map[string]int, len(p.files)),
	}
	for i := range p.files {
		f := &p.files[i]
		l, ok := listed[f.name]
		if !ok || l.n != 1 || l.pageCount != 1 || !l.hasSHA || !f.hasSHA || l.sha256 != f.sha256 || !validFile(f.name) || f.url == "" {
			continue
		}
		f.release = l.release
		x.byName[f.name] = len(x.files)
		x.files = append(x.files, *f)
	}
	return x, nil
}

func readReleases(body []byte, hint int) (map[string]releaseListing, bool, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(body))
	k := d.PeekKind()
	if k == 'n' {
		if err := d.SkipValue(); err != nil {
			return nil, false, err
		}
		if err := expectEOF(d); err != nil {
			return nil, false, err
		}
		return nil, false, nil
	}
	if err := readDelim(d, '{'); err != nil {
		return nil, false, err
	}
	var listed map[string]releaseListing
	hasReleases := false
	for d.PeekKind() != '}' {
		key, err := readKeyBytes(d)
		if err != nil {
			return nil, false, err
		}
		if string(key) == "releases" {
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return nil, false, err
				}
				continue
			}
			if err := readDelim(d, '{'); err != nil {
				return nil, false, err
			}
			hasReleases = true
			if listed == nil {
				listed = make(map[string]releaseListing, max(hint, 16))
			}
			for d.PeekKind() != '}' {
				ver, err := readStr(d)
				if err != nil {
					return nil, false, err
				}
				if d.PeekKind() == 'n' {
					if err := d.SkipValue(); err != nil {
						return nil, false, err
					}
					continue
				}
				if err := readDelim(d, '['); err != nil {
					return nil, false, err
				}
				for d.PeekKind() != ']' {
					if d.PeekKind() == 'n' {
						if err := d.SkipValue(); err != nil {
							return nil, false, err
						}
						l := listed[""]
						listed[""] = releaseListing{release: ver, n: l.n + 1}
						continue
					}
					if err := readDelim(d, '{'); err != nil {
						return nil, false, err
					}
					var filename string
					var sha [32]byte
					var hasSHA bool
					for d.PeekKind() != '}' {
						fk, err := readKeyBytes(d)
						if err != nil {
							return nil, false, err
						}
						switch string(fk) {
						case "filename":
							if d.PeekKind() == 'n' {
								if err := d.SkipValue(); err != nil {
									return nil, false, err
								}
								continue
							}
							filename, err = readStr(d)
							if err != nil {
								return nil, false, err
							}
							continue
						case "digests":
							if d.PeekKind() == 'n' {
								if err := d.SkipValue(); err != nil {
									return nil, false, err
								}
								continue
							}
							sha, hasSHA, err = readSHA256Obj(d)
							if err != nil {
								return nil, false, err
							}
							continue
						}
						if err := d.SkipValue(); err != nil {
							return nil, false, err
						}
					}
					if err := readDelim(d, '}'); err != nil {
						return nil, false, err
					}
					l := listed[filename]
					listed[filename] = releaseListing{release: ver, sha256: sha, hasSHA: hasSHA, n: l.n + 1}
				}
				if err := readDelim(d, ']'); err != nil {
					return nil, false, err
				}
			}
			if err := readDelim(d, '}'); err != nil {
				return nil, false, err
			}
			continue
		}
		if err := d.SkipValue(); err != nil {
			return nil, false, err
		}
	}
	if err := readDelim(d, '}'); err != nil {
		return nil, false, err
	}
	if err := expectEOF(d); err != nil {
		return nil, false, err
	}
	return listed, hasReleases, nil
}

func readPage(doc adapter.RawDocument) (page, error) {
	if ct := headerValues(doc.Header, "Content-Type"); len(ct) > 0 {
		media, _, _ := strings.Cut(ct[0], ";")
		switch strings.ToLower(strings.TrimSpace(media)) {
		case "text/html", "application/vnd.pypi.simple.v1+html":
			return readHTML(doc.Body)
		}
	}
	return readJSON(doc.Body)
}

func readJSON(body []byte) (page, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(body))
	if d.PeekKind() == 'n' {
		if err := d.SkipValue(); err != nil {
			return page{}, err
		}
		if err := expectEOF(d); err != nil {
			return page{}, err
		}
		return page{}, nil
	}
	if err := readDelim(d, '{'); err != nil {
		return page{}, err
	}
	var p page
	for d.PeekKind() != '}' {
		k, err := readKeyBytes(d)
		if err != nil {
			return page{}, err
		}
		switch string(k) {
		case "meta":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
				continue
			}
			if err := readDelim(d, '{'); err != nil {
				return page{}, err
			}
			for d.PeekKind() != '}' {
				mk, err := readKeyBytes(d)
				if err != nil {
					return page{}, err
				}
				if string(mk) == "api-version" {
					if d.PeekKind() == 'n' {
						if err := d.SkipValue(); err != nil {
							return page{}, err
						}
						continue
					}
					p.apiVersion, err = readStr(d)
					if err != nil {
						return page{}, err
					}
					continue
				}
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
			}
			if err := readDelim(d, '}'); err != nil {
				return page{}, err
			}
			continue
		case "name":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
				continue
			}
			p.name, err = readStr(d)
			if err != nil {
				return page{}, err
			}
			continue
		case "project-status":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
				continue
			}
			if err := readDelim(d, '{'); err != nil {
				return page{}, err
			}
			st := &projectStatus{}
			for d.PeekKind() != '}' {
				sk, err := readKeyBytes(d)
				if err != nil {
					return page{}, err
				}
				switch string(sk) {
				case "status":
					if d.PeekKind() == 'n' {
						if err := d.SkipValue(); err != nil {
							return page{}, err
						}
						continue
					}
					st.Status, err = readStr(d)
					if err != nil {
						return page{}, err
					}
					continue
				case "reason":
					if d.PeekKind() == 'n' {
						if err := d.SkipValue(); err != nil {
							return page{}, err
						}
						continue
					}
					st.Reason, err = readStr(d)
					if err != nil {
						return page{}, err
					}
					continue
				}
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
			}
			if err := readDelim(d, '}'); err != nil {
				return page{}, err
			}
			p.status = st
			continue
		case "versions":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
				continue
			}
			if err := readDelim(d, '['); err != nil {
				return page{}, err
			}
			for d.PeekKind() != ']' {
				if d.PeekKind() == 'n' {
					if err := d.SkipValue(); err != nil {
						return page{}, err
					}
					p.versions = append(p.versions, "")
					continue
				}
				v, err := readStr(d)
				if err != nil {
					return page{}, err
				}
				p.versions = append(p.versions, v)
			}
			if err := readDelim(d, ']'); err != nil {
				return page{}, err
			}
			continue
		case "files":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return page{}, err
				}
				continue
			}
			if err := readDelim(d, '['); err != nil {
				return page{}, err
			}
			for d.PeekKind() != ']' {
				f, err := readFile(d)
				if err != nil {
					return page{}, err
				}
				p.files = append(p.files, f)
			}
			if err := readDelim(d, ']'); err != nil {
				return page{}, err
			}
			continue
		}
		if err := d.SkipValue(); err != nil {
			return page{}, err
		}
	}
	if err := readDelim(d, '}'); err != nil {
		return page{}, err
	}
	if err := expectEOF(d); err != nil {
		return page{}, err
	}
	return p, nil
}

func readFile(d *jsontext.Decoder) (file, error) {
	if d.PeekKind() == 'n' {
		return file{}, d.SkipValue()
	}
	if err := readDelim(d, '{'); err != nil {
		return file{}, err
	}
	var f file
	var yankedErr error
	for d.PeekKind() != '}' {
		k, err := readKeyBytes(d)
		if err != nil {
			return file{}, err
		}
		switch string(k) {
		case "filename":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				continue
			}
			f.name, err = readStr(d)
			if err != nil {
				return file{}, err
			}
			continue
		case "url":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				continue
			}
			f.url, err = readStr(d)
			if err != nil {
				return file{}, err
			}
			continue
		case "hashes":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				continue
			}
			f.sha256, f.hasSHA, err = readSHA256Obj(d)
			if err != nil {
				return file{}, err
			}
			continue
		case "requires-python":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				continue
			}
			f.requiresPython, err = readStr(d)
			if err != nil {
				return file{}, err
			}
			continue
		case "yanked":
			switch kind := d.PeekKind(); kind {
			case 'n', 'f':
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				f.isYanked = false
				f.yanked = ""
			case 't':
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				f.isYanked = true
				f.yanked = ""
			case '"':
				reason, err := readStr(d)
				if err != nil {
					return file{}, err
				}
				if reason != "" {
					f.isYanked = true
					f.yanked = reason
				} else {
					f.isYanked = false
					f.yanked = ""
				}
			default:
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				yankedErr = fmt.Errorf("got %v, want a boolean or a string", kind)
			}
			continue
		case "size":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				continue
			}
			tok, err := d.ReadToken()
			if err != nil {
				return file{}, err
			}
			if tok.Kind() != '0' {
				return file{}, fmt.Errorf("got %v, want a number", tok.Kind())
			}
			sz, err := tok.Int()
			if err != nil {
				return file{}, err
			}
			f.size = sz
			f.hasSize = true
			continue
		case "upload-time":
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return file{}, err
				}
				continue
			}
			f.uploadTime, err = readStr(d)
			if err != nil {
				return file{}, err
			}
			continue
		case "core-metadata":
			if d.PeekKind() == '{' {
				sha, ok, err := readSHA256Obj(d)
				if err != nil {
					return file{}, err
				}
				f.metadata = sha
				f.hasMeta = ok
			} else if err := d.SkipValue(); err != nil {
				return file{}, err
			}
			continue
		}
		if err := d.SkipValue(); err != nil {
			return file{}, err
		}
	}
	if err := readDelim(d, '}'); err != nil {
		return file{}, err
	}
	if yankedErr != nil {
		return file{}, fmt.Errorf("%s: yanked: %w", f.name, yankedErr)
	}
	return f, nil
}

func readSHA256Obj(d *jsontext.Decoder) ([32]byte, bool, error) {
	var out [32]byte
	var has bool
	if err := readDelim(d, '{'); err != nil {
		return out, false, err
	}
	for d.PeekKind() != '}' {
		k, err := readKeyBytes(d)
		if err != nil {
			return out, false, err
		}
		if string(k) == "sha256" {
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return out, false, err
				}
				continue
			}
			raw, vesc, err := readRawStr(d)
			if err != nil {
				return out, false, err
			}
			if !vesc {
				out, has = decodeSHA256Bytes(raw)
			} else {
				u, err := jsontext.AppendUnquote(nil, raw)
				if err != nil {
					return out, false, err
				}
				out, has = decodeSHA256Bytes(u)
			}
			continue
		}
		if err := d.SkipValue(); err != nil {
			return out, false, err
		}
	}
	if err := readDelim(d, '}'); err != nil {
		return out, false, err
	}
	return out, has, nil
}

func readDelim(d *jsontext.Decoder, want jsontext.Kind) error {
	tok, err := d.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != want {
		return fmt.Errorf("got %v, want %v", tok.Kind(), want)
	}
	return nil
}

func expectEOF(d *jsontext.Decoder) error {
	_, err := d.ReadToken()
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("unexpected trailing JSON token")
}

func readKeyBytes(d *jsontext.Decoder) ([]byte, error) {
	raw, esc, err := readRawStr(d)
	if err != nil {
		return nil, err
	}
	if !esc {
		return raw, nil
	}
	return jsontext.AppendUnquote(nil, raw)
}

func readRawStr(d *jsontext.Decoder) (raw []byte, escaped bool, err error) {
	if k := d.PeekKind(); k != '"' {
		if k == 0 {
			_, err = d.ReadValue()
			return nil, false, err
		}
		return nil, false, fmt.Errorf("got %v, want a string", k)
	}
	val, err := d.ReadValue()
	if err != nil {
		return nil, false, err
	}
	if bytes.IndexByte(val, '\\') < 0 {
		return val[1 : len(val)-1], false, nil
	}
	return val, true, nil
}

func readStr(d *jsontext.Decoder) (string, error) {
	raw, esc, err := readRawStr(d)
	if err != nil {
		return "", err
	}
	if !esc {
		return string(raw), nil
	}
	u, err := jsontext.AppendUnquote(nil, raw)
	return string(u), err
}

func decodeSHA256Bytes(b []byte) ([32]byte, bool) {
	var out [32]byte
	if len(b) != 64 {
		return out, false
	}
	n, err := hex.Decode(out[:], b)
	if err != nil || n != 32 {
		return out, false
	}
	return out, true
}

func decodeSHA256String(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != 64 {
		return out, false
	}
	var tmp [64]byte
	copy(tmp[:], s)
	n, err := hex.Decode(out[:], tmp[:])
	if err != nil || n != 32 {
		return out, false
	}
	return out, true
}

// readHTML reads a PEP 503 page: each anchor is a file named by its text, the href's fragment
// holds its sha256, and its data- attributes hold the members pip reads.
func readHTML(body []byte) (page, error) {
	p := page{apiVersion: "1.0"}
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict, d.AutoClose, d.Entity = false, xml.HTMLAutoClose, xml.HTMLEntity
	var a *file
	var text strings.Builder
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return p, nil
		}
		if err != nil {
			return page{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch strings.ToLower(t.Name.Local) {
			case "meta":
				var name, content string
				for _, at := range t.Attr {
					switch strings.ToLower(at.Name.Local) {
					case "name":
						name = at.Value
					case "content":
						content = at.Value
					}
				}
				switch name {
				case "pypi:repository-version":
					p.apiVersion = content
				case "pypi:project-status":
					p.status = &projectStatus{Status: content}
				case "pypi:project-status-reason":
					if p.status != nil {
						p.status.Reason = content
					}
				}
			case "a":
				f := anchorAttrs(t.Attr)
				a = &f
				text.Reset()
			}
		case xml.CharData:
			if a != nil {
				text.Write(t)
			}
		case xml.EndElement:
			if a != nil && strings.EqualFold(t.Name.Local, "a") {
				a.name = strings.TrimSpace(text.String())
				p.files = append(p.files, *a)
				a = nil
			}
		}
	}
}

func anchorAttrs(attrs []xml.Attr) file {
	var href, reqPy, yanked, coreMeta, distMeta string
	var hasYanked, hasCoreMeta bool
	for _, at := range attrs {
		switch strings.ToLower(at.Name.Local) {
		case "href":
			href = at.Value
		case "data-requires-python":
			reqPy = at.Value
		case "data-yanked":
			yanked = at.Value
			hasYanked = true
		case "data-core-metadata":
			coreMeta = at.Value
			hasCoreMeta = true
		case "data-dist-info-metadata":
			distMeta = at.Value
		}
	}
	u, fragment, _ := strings.Cut(href, "#")
	f := file{url: u, requiresPython: reqPy}
	if h, ok := strings.CutPrefix(fragment, "sha256="); ok {
		f.sha256, f.hasSHA = decodeSHA256String(h)
	}
	if hasYanked {
		f.isYanked = true
		f.yanked = yanked
	}
	meta := coreMeta
	if !hasCoreMeta {
		meta = distMeta
	}
	if h, ok := strings.CutPrefix(meta, "sha256="); ok {
		f.metadata, f.hasMeta = decodeSHA256String(h)
	}
	return f
}

// Versions lists the page's "versions", then the release of each file it lists that the
// page's "versions" does not hold.
func (x *index) Versions() []core.VersionRef {
	seen := make(map[string]struct{}, len(x.versions))
	out := make([]core.VersionRef, 0, len(x.versions))
	for _, v := range x.versions {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, core.VersionRef{Version: v})
		}
	}
	for i := range x.files {
		v := x.files[i].release
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, core.VersionRef{Version: v})
		}
	}
	return out
}

// Locate maps "<project>/<file>" to the release that lists the file, its URL as the page lists
// it, and its sha256. "<project>/<file>.metadata" maps to "<URL>.metadata" and the sha256 in
// the file's "core-metadata".
func (x *index) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	project, name, _ := strings.Cut(string(key), "/")
	if project != x.project {
		return adapter.Located{}, false
	}
	if i, ok := x.byName[name]; ok {
		f := &x.files[i]
		return located(f, f.url, f.sha256), true
	}
	if base, ok := strings.CutSuffix(name, ".metadata"); ok {
		if i, ok := x.byName[base]; ok && x.files[i].hasMeta {
			f := &x.files[i]
			return located(f, f.url+".metadata", f.metadata), true
		}
	}
	return adapter.Located{}, false
}

func located(f *file, url string, sha [32]byte) adapter.Located {
	d := make([]byte, 32)
	copy(d, sha[:])
	return adapter.Located{
		Version:   core.VersionRef{Version: f.release},
		Source:    core.UpstreamRef{Path: url},
		Integrity: core.Integrity{Algorithm: core.SHA256, Digest: d},
	}
}
