// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type component struct {
	Type, Name, Version, PURL string
}

// purlTypes maps each package URL type that decant checks to its ecosystem.
var purlTypes = map[string]core.Ecosystem{
	"npm":      core.NPM,
	"pypi":     core.PyPI,
	"maven":    core.Maven,
	"nuget":    core.NuGet,
	"golang":   core.Go,
	"gem":      core.RubyGems,
	"cargo":    core.Cargo,
	"composer": core.Composer,
}

// parseCycloneDX reads every component, nested ones included, in document order, by its package
// URL, because a component's name is not always the package's: npm's scope, Maven's group and an
// alias are in the URL. It keeps what each component names as it reads it, so the caps bound its
// memory however many components the file has.
func parseCycloneDX(b []byte) (File, error) {
	r := cdxReader{d: jsontext.NewDecoder(bytes.NewBuffer(b), jsontext.AllowDuplicateNames(true))}
	d := r.d
	tok, err := d.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: %v", cmp.Or(err, fmt.Errorf("got %v, want object", tok.Kind())))
	}
	var bomFormat string
	for d.PeekKind() != '}' {
		kraw, err := d.ReadValue()
		if err != nil {
			return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: %w", err)
		}
		switch {
		case keyMatches(kraw, "bomFormat"):
			if bomFormat, err = readJSONString(d); err != nil {
				return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: %w", err)
			}
		case keyMatches(kraw, "components"):
			// A later components replaces an earlier one, as a duplicate name does.
			r.entries, r.skipped, r.omitted, r.tooMany = r.entries[:0], r.skipped[:0], 0, false
			if err := r.components(); err != nil {
				return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: %w", err)
			}
		default:
			if err := d.SkipValue(); err != nil {
				return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: %w", err)
			}
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: %w", err)
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: trailing data")
	}
	if bomFormat != "CycloneDX" {
		return File{}, fmt.Errorf("lockfile: not a CycloneDX JSON document: bomFormat is %q, not \"CycloneDX\"", bomFormat)
	}
	return r.file()
}

// cdxReader keeps what each component names as the component closes. A component closes after
// the components nested in it, so each result carries the position where its component opens,
// which is its place in document order.
type cdxReader struct {
	d       *jsontext.Decoder
	opened  int
	entries []positioned[Entry]
	// skipped holds at most 2*MaxSkipped; trimSkipped keeps the first MaxSkipped and counts the
	// rest in omitted.
	skipped []positioned[Skipped]
	omitted int
	// tooMany is set once the file names more than MaxEntries versions. Reading goes on, so that
	// a file that is not CycloneDX at all fails as that.
	tooMany bool
}

type positioned[T any] struct {
	pos int
	v   T
}

func byPos[T any](a, b positioned[T]) int { return cmp.Compare(a.pos, b.pos) }

func (r *cdxReader) keep(pos int, c component) {
	if r.tooMany {
		return
	}
	e, reason := c.named()
	if reason == "" {
		if len(r.entries) == MaxEntries {
			r.tooMany = true
			return
		}
		r.entries = append(r.entries, positioned[Entry]{pos, e})
		return
	}
	r.skipped = append(r.skipped, positioned[Skipped]{pos, Skipped{Where: e.Where, Reason: reason}})
	if len(r.skipped) == 2*MaxSkipped {
		r.trimSkipped()
	}
}

func (r *cdxReader) trimSkipped() {
	slices.SortFunc(r.skipped, byPos)
	if len(r.skipped) > MaxSkipped {
		r.omitted += len(r.skipped) - MaxSkipped
		r.skipped = r.skipped[:MaxSkipped]
	}
}

func (r *cdxReader) file() (File, error) {
	if r.tooMany {
		return File{}, errTooManyEntries
	}
	slices.SortFunc(r.entries, byPos)
	r.trimSkipped()
	f := File{SkippedOmitted: r.omitted}
	for _, e := range r.entries {
		f.Entries = append(f.Entries, e.v)
	}
	for _, s := range r.skipped {
		f.Skipped = append(f.Skipped, s.v)
	}
	return f, nil
}

func (r *cdxReader) components() error {
	d := r.d
	if d.PeekKind() == 'n' {
		return d.SkipValue()
	}
	tok, err := d.ReadToken()
	if err != nil || tok.Kind() != '[' {
		return cmp.Or(err, fmt.Errorf("components: got %v, want array", tok.Kind()))
	}
	for d.PeekKind() != ']' {
		if err := r.component(); err != nil {
			return err
		}
	}
	_, err = d.ReadToken()
	return err
}

func (r *cdxReader) component() error {
	d, pos := r.d, r.opened
	r.opened++
	var c component
	if d.PeekKind() == 'n' {
		r.keep(pos, c)
		return d.SkipValue()
	}
	tok, err := d.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return cmp.Or(err, fmt.Errorf("component: got %v, want object", tok.Kind()))
	}
	for d.PeekKind() != '}' {
		kraw, err := d.ReadValue()
		if err != nil {
			return err
		}
		if bytes.IndexByte(kraw, '\\') < 0 {
			switch string(kraw[1 : len(kraw)-1]) {
			case "type":
				if c.Type, err = readJSONString(d); err != nil {
					return err
				}
			case "name":
				if c.Name, err = readJSONString(d); err != nil {
					return err
				}
			case "version":
				if c.Version, err = readJSONString(d); err != nil {
					return err
				}
			case "purl":
				if c.PURL, err = readJSONString(d); err != nil {
					return err
				}
			case "components":
				if err := r.components(); err != nil {
					return err
				}
			default:
				if err := d.SkipValue(); err != nil {
					return err
				}
			}
			continue
		}
		k, err := unquoteString(kraw)
		if err != nil {
			return err
		}
		switch k {
		case "type":
			if c.Type, err = readJSONString(d); err != nil {
				return err
			}
		case "name":
			if c.Name, err = readJSONString(d); err != nil {
				return err
			}
		case "version":
			if c.Version, err = readJSONString(d); err != nil {
				return err
			}
		case "purl":
			if c.PURL, err = readJSONString(d); err != nil {
				return err
			}
		case "components":
			if err := r.components(); err != nil {
				return err
			}
		default:
			if err := d.SkipValue(); err != nil {
				return err
			}
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return err
	}
	r.keep(pos, c)
	return nil
}

// named returns the package version that c names, or why it names none, with where it is.
func (c component) named() (Entry, string) {
	if c.PURL == "" {
		return Entry{Where: strings.TrimSpace(c.Type + " " + c.Name + " " + c.Version)}, "no package URL"
	}
	p, err := parsePURL(c.PURL)
	if err != nil {
		return Entry{Where: c.PURL}, err.Error()
	}
	eco, ok := purlTypes[p.typ]
	switch {
	case !ok:
		return Entry{Where: c.PURL}, fmt.Sprintf("pkg:%s is not an ecosystem that decant checks", p.typ)
	case p.version == "":
		return Entry{Where: c.PURL}, "the package URL has no version"
	case eco == core.Maven && p.namespace == "":
		return Entry{Where: c.PURL}, "a Maven package URL needs a group"
	case eco == core.Composer && p.namespace == "":
		return Entry{Where: c.PURL}, "a Composer package URL needs a vendor"
	}
	name := p.name
	switch {
	case eco == core.Maven:
		name = p.namespace + ":" + p.name
	case p.namespace != "":
		name = p.namespace + "/" + p.name
	}
	return Entry{Where: c.PURL, Ecosystem: eco, Name: name, Version: p.version}, ""
}

// purl is a package URL's type, namespace, name and version, decoded.
type purl struct {
	typ, namespace, name, version string
}

// parsePURL reads s as the package URL specification does: it drops the subpath after # and the
// qualifiers after ?, splits the version from the right at @, and the type from the left at /.
// The name is the last segment, and the namespace the segments before it.
func parsePURL(s string) (purl, error) {
	rest, ok := strings.CutPrefix(s, "pkg:")
	if !ok {
		return purl{}, errors.New("the package URL does not start with pkg:")
	}
	rest = strings.TrimLeft(rest, "/")
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	var p purl
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		v := rest[i+1:]
		if strings.IndexByte(v, '%') >= 0 {
			var err error
			if v, err = url.PathUnescape(v); err != nil {
				return purl{}, fmt.Errorf("the package URL's version: %w", err)
			}
		}
		rest, p.version = rest[:i], v
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || typ == "" {
		return purl{}, errors.New("the package URL has no type and name")
	}
	p.typ = lowerASCII(typ)
	path = strings.Trim(path, "/")
	if strings.IndexByte(path, '%') < 0 {
		if i := strings.LastIndexByte(path, '/'); i >= 0 {
			p.namespace, p.name = path[:i], path[i+1:]
		} else {
			p.name = path
		}
	} else {
		segs := strings.Split(path, "/")
		for i, seg := range segs {
			d, err := url.PathUnescape(seg)
			if err != nil {
				return purl{}, fmt.Errorf("the package URL's path: %w", err)
			}
			segs[i] = d
		}
		p.name, p.namespace = segs[len(segs)-1], strings.Join(segs[:len(segs)-1], "/")
	}
	if p.name == "" {
		return purl{}, errors.New("the package URL has no name")
	}
	return p, nil
}

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' || s[i] >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}
