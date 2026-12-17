// SPDX-License-Identifier: AGPL-3.0-or-later

package maven

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// Index reads the one document behind req. A file, or a file's .sha1 sidecar, reads the file's
// sidecar, and its index knows that file alone. maven-metadata.xml, or its .sha1, reads
// maven-metadata.xml.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	if req.Kind != adapter.Metadata && req.Kind != adapter.Artifact {
		return nil, fmt.Errorf("maven: no index for request kind %d", req.Kind)
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, fmt.Errorf("maven: read %s: %w", req.Upstream.Path, err)
	}
	if name, ok := strings.CutSuffix(req.Upstream.Path, sha1Suffix); ok {
		sum, ok := sidecarDigest(doc.Body)
		if !ok {
			return nil, fmt.Errorf("maven: %s is not a SHA-1 sidecar: %.80q", req.Upstream.Path, doc.Body)
		}
		return &file{pkg: req.Package.Name, path: name, version: path.Base(path.Dir(name)), sha1: sum}, nil
	}
	m, err := readMetadata(doc.Body)
	if err != nil {
		return nil, fmt.Errorf("maven: %s: %w", req.Upstream.Path, err)
	}
	m.sha1 = req.Variant == variantSHA1
	return m, nil
}

// file is one file as its .sha1 sidecar describes it. Its version is the directory it is under,
// whether or not maven-metadata.xml lists that version: Central serves files of versions that
// their metadata leaves out, such as asm:asm 2.2.3.
type file struct {
	pkg     string
	path    string // below the repository root
	version string
	sha1    []byte
}

// sidecarDigest reads a .sha1 sidecar in the three forms Central serves: bare hex, hex followed
// by a file name or path, and the BSD form "SHA1 (<path>) = <hex>".
func sidecarDigest(body []byte) ([]byte, bool) {
	s := strings.TrimSpace(string(body))
	var tok string
	if strings.HasPrefix(s, "SHA1") {
		tok = strings.TrimSpace(s[strings.LastIndexByte(s, '=')+1:])
	} else if fields := strings.Fields(s); len(fields) > 0 {
		tok = fields[0]
	}
	if len(tok) != 40 {
		return nil, false
	}
	sum, err := hex.DecodeString(tok)
	return sum, err == nil
}

func (f *file) Versions() []core.VersionRef { return []core.VersionRef{{Version: f.version}} }

// Locate maps the file whose sidecar Index read to the version directory it is under, its path,
// and the sidecar's SHA-1.
func (f *file) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	if string(key) != f.path {
		return adapter.Located{}, false
	}
	return adapter.Located{
		Version:   core.VersionRef{Version: f.version},
		Source:    core.UpstreamRef{Path: f.path},
		Integrity: core.Integrity{Algorithm: core.SHA1, Digest: f.sha1},
	}, true
}

// Render answers the file's .sha1 sidecar as Central writes it, bare lowercase hex, or 403 when
// the file's version is withheld.
func (f *file) Render(view adapter.View) (core.Response, error) {
	if view.Withheld == nil {
		return core.Response{}, errors.New("maven: render needs a Withheld function")
	}
	if view.Withheld(core.VersionRef{Version: f.version}) {
		return text(403, "decant withholds "+f.pkg+" "+f.version, nil), nil
	}
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"text/plain"}},
		Body: hex.AppendEncode(nil, f.sha1)}, nil
}

// metadata is a maven-metadata.xml as Index reads it: the raw bytes, and where each element
// that names a version lies in them, so that Render can drop or rewrite those elements and leave
// every other byte as upstream wrote it.
type metadata struct {
	raw []byte
	// sha1 renders the hex SHA-1 of the document, as maven-metadata.xml.sha1.
	sha1 bool
	// listed is each metadata/versioning/versions/version, in document order.
	listed []element
	// tags is each metadata/versioning/latest, metadata/versioning/release, and the legacy
	// metadata/version, in document order.
	tags []element
}

// element is one element whose text is a version.
type element struct {
	version string // its text, without surrounding whitespace
	// text is the byte range between its start and end tags.
	text [2]int
	// whole is the byte range Render drops to remove it: the element, and the whitespace that
	// precedes it.
	whole [2]int
}

// versionPaths holds the path of each element whose text is a version, true for a listed one
// and false for a tag. Any other element, such as an entry of a group's plugin list or of a
// snapshot's snapshotVersions, names no version.
var versionPaths = map[string]bool{
	"metadata/versioning/versions/version": true,
	"metadata/versioning/latest":           false,
	"metadata/versioning/release":          false,
	"metadata/version":                     false,
}

// readMetadata finds every element that names a version. The root element must be metadata.
func readMetadata(raw []byte) (*metadata, error) {
	if m, ok, err := readMetadataFast(raw); ok {
		return m, err
	}
	return readMetadataXML(raw)
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// isSupportedXMLDecl reports whether decl is a standard XML 1.0 declaration with no encoding or
// UTF-8 encoding (the only declarations safe for the ASCII fast path). Any other declaration or
// processing instruction falls back to encoding/xml.
func isSupportedXMLDecl(decl []byte) bool {
	if !bytes.HasPrefix(decl, []byte("<?xml")) || !bytes.HasSuffix(decl, []byte("?>")) {
		return false
	}
	b := decl[len("<?xml") : len(decl)-len("?>")]
	skipWS := func() bool {
		start := len(b)
		for len(b) > 0 && isXMLSpace(b[0]) {
			b = b[1:]
		}
		return len(b) < start
	}
	readPseudoAttr := func(name string) (string, bool) {
		if !bytes.HasPrefix(b, []byte(name)) {
			return "", false
		}
		b = b[len(name):]
		skipWS()
		if len(b) == 0 || b[0] != '=' {
			return "", false
		}
		b = b[1:]
		skipWS()
		if len(b) < 2 || (b[0] != '"' && b[0] != '\'') {
			return "", false
		}
		q := b[0]
		b = b[1:]
		end := bytes.IndexByte(b, q)
		if end < 0 {
			return "", false
		}
		val := string(b[:end])
		b = b[end+1:]
		return val, true
	}
	if !skipWS() {
		return false
	}
	ver, ok := readPseudoAttr("version")
	if !ok || ver != "1.0" {
		return false
	}
	hadWS := skipWS()
	if len(b) == 0 {
		return true
	}
	if !hadWS {
		return false
	}
	if bytes.HasPrefix(b, []byte("encoding")) {
		enc, ok := readPseudoAttr("encoding")
		if !ok || !strings.EqualFold(enc, "UTF-8") {
			return false
		}
		hadWS = skipWS()
		if len(b) == 0 {
			return true
		}
		if !hadWS {
			return false
		}
	}
	if bytes.HasPrefix(b, []byte("standalone")) {
		st, ok := readPseudoAttr("standalone")
		if !ok || (st != "yes" && st != "no") {
			return false
		}
		skipWS()
	}
	return len(b) == 0
}

func isXMLNameStartByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '_'
}

func isXMLNameByte(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9') || b == '-' || b == '_' || b == '.'
}

// readMetadataFast scans simple ASCII maven-metadata.xml documents without encoding/xml
// token allocations. If it encounters namespaces, entities, DOCTYPE, CDATA, non-ASCII bytes,
// or malformed syntax, it returns ok=false so readMetadataXML validates and parses with encoding/xml.
func readMetadataFast(raw []byte) (*metadata, bool, error) {
	n := len(raw)
	for i := range n {
		b := raw[i]
		if b >= 0x80 || b == '&' || (b < 0x20 && b != '\t' && b != '\n' && b != '\r') {
			return nil, false, nil
		}
	}
	m := &metadata{raw: raw}
	var (
		stackBuf [8][]byte
		stack    = stackBuf[:0]
		root     bool
		inCur    bool
		cur      element
		curList  bool
		space    = -1
	)
	i := 0
	for i < n {
		start := i
		if raw[i] != '<' {
			j := bytes.IndexByte(raw[i:], '<')
			if j < 0 {
				j = n
			} else {
				j += i
			}
			chunk := raw[i:j]
			if bytes.Contains(chunk, []byte("]]>")) {
				return nil, false, nil
			}
			if inCur {
				// Version text is collected on EndElement from raw[cur.text[0]:start].
			} else {
				allSpace := true
				for k := range chunk {
					if !isXMLSpace(chunk[k]) {
						allSpace = false
						break
					}
				}
				if allSpace {
					if space < 0 {
						space = start
					}
				} else {
					space = -1
				}
			}
			i = j
			continue
		}

		lead := start
		if space >= 0 {
			lead = space
		}
		space = -1

		if i+1 >= n {
			return nil, false, nil
		}
		next := raw[i+1]
		switch {
		case next == '?':
			// Only a single UTF-8/unencoded XML 1.0 declaration at byte 0 is handled on the fast
			// path; any other declaration or processing instruction falls back to encoding/xml.
			if i != 0 {
				return nil, false, nil
			}
			end := bytes.Index(raw[i+2:], []byte("?>"))
			if end < 0 {
				return nil, false, nil
			}
			decl := raw[i : i+2+end+2]
			if !isSupportedXMLDecl(decl) {
				return nil, false, nil
			}
			i = i + 2 + end + 2
			continue
		case next == '!':
			// Comments, CDATA, and DOCTYPE fall back to encoding/xml for full XML 1.0 validation.
			return nil, false, nil
		case next == '/':
			j := i + 2
			nameStart := j
			for j < n && isXMLNameByte(raw[j]) {
				j++
			}
			if j == nameStart {
				return nil, false, nil
			}
			tag := raw[nameStart:j]
			for j < n && isXMLSpace(raw[j]) {
				j++
			}
			if j >= n || raw[j] != '>' {
				return nil, false, nil
			}
			j++
			if len(stack) == 0 || !bytes.Equal(stack[len(stack)-1], tag) {
				return nil, false, nil
			}
			if inCur {
				cur.version = string(bytes.TrimSpace(raw[cur.text[0]:start]))
				cur.text[1], cur.whole[1] = start, j
				if curList {
					m.listed = append(m.listed, cur)
				} else {
					m.tags = append(m.tags, cur)
				}
				inCur = false
			}
			stack = stack[:len(stack)-1]
			i = j
			continue
		}

		// Start tag.
		j := i + 1
		nameStart := j
		if j >= n || !isXMLNameStartByte(raw[j]) {
			return nil, false, nil
		}
		j++
		for j < n && isXMLNameByte(raw[j]) {
			j++
		}
		tag := raw[nameStart:j]
		if j < n && raw[j] == ':' {
			// Namespace prefix: let encoding/xml handle it.
			return nil, false, nil
		}
		// Scan attributes until '>' or '/>'. Only accept at most one strictly valid XML
		// attribute (e.g. modelVersion="1.1.0"); fall back to encoding/xml otherwise.
		selfClose := false
		attrCount := 0
		for j < n {
			wsStart := j
			for j < n && isXMLSpace(raw[j]) {
				j++
			}
			if j >= n {
				return nil, false, nil
			}
			b := raw[j]
			if b == '>' {
				j++
				break
			}
			if b == '/' {
				if j+1 < n && raw[j+1] == '>' {
					selfClose = true
					j += 2
					break
				}
				return nil, false, nil
			}
			// Attribute requires separating whitespace; multiple attributes fall back to encoding/xml.
			if j == wsStart || attrCount > 0 || !isXMLNameStartByte(b) {
				return nil, false, nil
			}
			attrCount++
			j++
			for j < n && isXMLNameByte(raw[j]) {
				j++
			}
			if j < n && raw[j] == ':' {
				return nil, false, nil
			}
			for j < n && isXMLSpace(raw[j]) {
				j++
			}
			if j >= n || raw[j] != '=' {
				return nil, false, nil
			}
			j++
			for j < n && isXMLSpace(raw[j]) {
				j++
			}
			if j >= n || (raw[j] != '"' && raw[j] != '\'') {
				return nil, false, nil
			}
			q := raw[j]
			j++
			for j < n && raw[j] != q {
				if raw[j] == '<' || raw[j] == '&' {
					return nil, false, nil
				}
				j++
			}
			if j >= n {
				return nil, false, nil
			}
			j++
		}
		if j > n || (j == n && raw[n-1] != '>') {
			return nil, false, nil
		}
		if inCur {
			return nil, true, fmt.Errorf("<%s> holds an element", string(stack[len(stack)-1]))
		}
		stack = append(stack, tag)
		if len(stack) == 1 {
			if root || !bytes.Equal(tag, []byte("metadata")) {
				return nil, true, errors.New("the root element is not <metadata>")
			}
			root = true
		}
		isListed, isMatch := matchMavenPath(stack)
		if isMatch {
			if selfClose {
				el := element{version: "", text: [2]int{j, j}, whole: [2]int{lead, j}}
				if isListed {
					m.listed = append(m.listed, el)
				} else {
					m.tags = append(m.tags, el)
				}
			} else {
				inCur = true
				curList = isListed
				cur = element{text: [2]int{j, 0}, whole: [2]int{lead, 0}}
			}
		}
		if selfClose {
			stack = stack[:len(stack)-1]
		}
		i = j
	}
	if len(stack) != 0 {
		return nil, false, nil
	}
	if !root {
		return nil, true, errors.New("no root element")
	}
	return m, true, nil
}

func matchMavenPath(stack [][]byte) (listed, ok bool) {
	switch len(stack) {
	case 2:
		if bytes.Equal(stack[0], []byte("metadata")) && bytes.Equal(stack[1], []byte("version")) {
			return false, true
		}
	case 3:
		if bytes.Equal(stack[0], []byte("metadata")) && bytes.Equal(stack[1], []byte("versioning")) {
			if bytes.Equal(stack[2], []byte("latest")) || bytes.Equal(stack[2], []byte("release")) {
				return false, true
			}
		}
	case 4:
		if bytes.Equal(stack[0], []byte("metadata")) && bytes.Equal(stack[1], []byte("versioning")) &&
			bytes.Equal(stack[2], []byte("versions")) && bytes.Equal(stack[3], []byte("version")) {
			return true, true
		}
	}
	return false, false
}

func readMetadataXML(raw []byte) (*metadata, error) {
	m := &metadata{raw: raw}
	d := xml.NewDecoder(bytes.NewReader(raw))
	root := false
	var stack []string
	var cur *element
	var listed bool
	var content strings.Builder
	space := -1 // the offset of the whitespace run that ends where the next token starts
	for {
		start := int(d.InputOffset())
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		lead := start
		if space >= 0 {
			lead = space
		}
		space = -1
		switch t := tok.(type) {
		case xml.StartElement:
			if cur != nil {
				return nil, fmt.Errorf("<%s> holds an element", stack[len(stack)-1])
			}
			stack = append(stack, t.Name.Local)
			if len(stack) == 1 {
				if root || t.Name.Local != "metadata" {
					return nil, errors.New("the root element is not <metadata>")
				}
				root = true
			}
			var ok bool
			if listed, ok = versionPaths[strings.Join(stack, "/")]; ok {
				cur = &element{text: [2]int{int(d.InputOffset()), 0}, whole: [2]int{lead, 0}}
				content.Reset()
			}
		case xml.CharData:
			if cur != nil {
				content.Write(t)
			} else if len(bytes.TrimSpace(t)) == 0 {
				space = lead
			}
		case xml.EndElement:
			if cur != nil {
				cur.version = strings.TrimSpace(content.String())
				cur.text[1], cur.whole[1] = start, int(d.InputOffset())
				if listed {
					m.listed = append(m.listed, *cur)
				} else {
					m.tags = append(m.tags, *cur)
				}
				cur = nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	if !root {
		return nil, errors.New("no root element")
	}
	return m, nil
}

// Versions lists each listed version once, in document order, then each version that only a
// tag names. A group's plugin list names none.
func (m *metadata) Versions() []core.VersionRef {
	seen := map[string]bool{}
	var out []core.VersionRef
	for _, list := range [][]element{m.listed, m.tags} {
		for _, e := range list {
			if !seen[e.version] {
				seen[e.version] = true
				out = append(out, core.VersionRef{Version: e.version})
			}
		}
	}
	return out
}

// Locate finds nothing: maven-metadata.xml names versions, not files.
func (m *metadata) Locate(core.ArtifactKey) (adapter.Located, bool) { return adapter.Located{}, false }
