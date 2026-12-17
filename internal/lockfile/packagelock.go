// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile

import (
	"bytes"
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type packageLockEntry struct {
	path string
	// name is set when the package is installed under another name, an npm alias such as
	// node_modules/@jest/react-is-18 for react-is.
	name     string
	version  string
	resolved string
	link     bool
}

const nodeModules = "node_modules/"

func unquoteString(raw jsontext.Value) (string, error) {
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw[1 : len(raw)-1]), nil
	}
	b, err := jsontext.AppendUnquote(nil, raw)
	return string(b), err
}

func readJSONString(d *jsontext.Decoder) (string, error) {
	if k := d.PeekKind(); k != '"' {
		if k == 'n' {
			return "", d.SkipValue()
		}
		if k == 0 {
			_, err := d.ReadValue()
			return "", err
		}
		return "", fmt.Errorf("got %v, want string", k)
	}
	raw, err := d.ReadValue()
	if err != nil {
		return "", err
	}
	return unquoteString(raw)
}

func keyMatches(raw jsontext.Value, lit string) bool {
	if bytes.IndexByte(raw, '\\') < 0 {
		return string(raw[1:len(raw)-1]) == lit
	}
	s, err := unquoteString(raw)
	return err == nil && s == lit
}

// parsePackageLock reads every entry of the packages map below node_modules, in path order. The
// root entry, "", is the project itself and is left out. A link, a workspace folder and a package
// resolved from somewhere other than a registry are skipped. A path named twice keeps its last
// entry, as a duplicate name does.
func parsePackageLock(b []byte) (File, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(b), jsontext.AllowDuplicateNames(true))
	tok, err := d.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return File{}, fmt.Errorf("lockfile: not a package-lock.json: %v", cmp.Or(err, fmt.Errorf("got %v, want object", tok.Kind())))
	}
	var (
		lockfileVersion int
		hasPackages     bool
		packages        lockPackages
	)
	for d.PeekKind() != '}' {
		kraw, err := d.ReadValue()
		if err != nil {
			return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
		}
		switch {
		case keyMatches(kraw, "lockfileVersion"):
			raw, err := d.ReadValue()
			if err != nil {
				return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
			}
			if err := json.Unmarshal(raw, &lockfileVersion); err != nil {
				return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
			}
		case keyMatches(kraw, "packages"):
			if d.PeekKind() == 'n' {
				if err := d.SkipValue(); err != nil {
					return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
				}
				continue
			}
			tok, err := d.ReadToken()
			if err != nil || tok.Kind() != '{' {
				return File{}, fmt.Errorf("lockfile: not a package-lock.json: %v", cmp.Or(err, fmt.Errorf("packages: got %v, want object", tok.Kind())))
			}
			hasPackages = true
			for d.PeekKind() != '}' {
				pathStr, err := readJSONString(d)
				if err != nil {
					return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
				}
				e, err := readPackageLockEntry(d, pathStr)
				if err != nil {
					return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
				}
				packages.add(e)
			}
			if _, err := d.ReadToken(); err != nil {
				return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
			}
		default:
			if err := d.SkipValue(); err != nil {
				return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
			}
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return File{}, fmt.Errorf("lockfile: not a package-lock.json: %w", err)
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return File{}, fmt.Errorf("lockfile: not a package-lock.json: trailing data")
	}
	if lockfileVersion != 2 && lockfileVersion != 3 {
		return File{}, fmt.Errorf("lockfile: package-lock.json lockfileVersion %d is not read; npm 7 and later write versions 2 and 3", lockfileVersion)
	}
	if !hasPackages {
		return File{}, fmt.Errorf("lockfile: package-lock.json has no packages map")
	}
	return packages.file()
}

// lockPackages keeps what each entry of the packages map names as it is read. Once it holds
// 2*(MaxEntries+MaxSkipped) records, compact sorts them by path, keeps the last record of each
// path and the first MaxSkipped skipped paths, and counts the rest, so memory stays bounded
// however long the map is.
type lockPackages struct {
	recs    []lockRecord
	omitted int
	// tooMany is set once the map names more than MaxEntries versions. Reading goes on, so that a
	// file that is not a package-lock.json at all fails as that.
	tooMany bool
}

type lockRecord struct {
	// e.Where is the path; the rest of e is set only when reason is "".
	e      Entry
	reason string
}

func (p *lockPackages) add(e packageLockEntry) {
	if e.path == "" || p.tooMany {
		return
	}
	ent, reason := e.named()
	if len(p.recs) == cap(p.recs) {
		// Doubling, not append's quarter at a time, keeps the bytes allocated to grow the buffer
		// near twice its size, not five times.
		p.recs = slices.Grow(p.recs, max(len(p.recs), 64))
	}
	p.recs = append(p.recs, lockRecord{ent, reason})
	if len(p.recs) == 2*(MaxEntries+MaxSkipped) {
		p.compact()
	}
}

func (p *lockPackages) compact() {
	slices.SortStableFunc(p.recs, func(a, b lockRecord) int { return strings.Compare(a.e.Where, b.e.Where) })
	kept, entries, skipped := p.recs[:0], 0, 0
	for i, r := range p.recs {
		switch {
		case i+1 < len(p.recs) && p.recs[i+1].e.Where == r.e.Where:
			continue
		case r.reason == "":
			entries++
		case skipped == MaxSkipped:
			p.omitted++
			continue
		default:
			skipped++
		}
		kept = append(kept, r)
	}
	p.recs = kept
	if entries > MaxEntries {
		p.tooMany, p.recs = true, nil
	}
}

func (p *lockPackages) file() (File, error) {
	if !p.tooMany {
		p.compact()
	}
	if p.tooMany {
		return File{}, errTooManyEntries
	}
	f := File{SkippedOmitted: p.omitted}
	for _, r := range p.recs {
		if r.reason == "" {
			f.Entries = append(f.Entries, r.e)
		} else {
			f.Skipped = append(f.Skipped, Skipped{Where: r.e.Where, Reason: r.reason})
		}
	}
	return f, nil
}

// named returns the package version that e names, or why it names none.
func (e packageLockEntry) named() (Entry, string) {
	path := e.path
	i := strings.LastIndex(path, nodeModules)
	switch {
	case i < 0:
		return Entry{Where: path}, "a workspace folder of the project, not a package from a registry"
	case e.link:
		return Entry{Where: path}, fmt.Sprintf("a link to %s, a folder of the project, not a package from a registry", e.resolved)
	case e.resolved != "" && !strings.HasPrefix(e.resolved, "https://") && !strings.HasPrefix(e.resolved, "http://"):
		return Entry{Where: path}, fmt.Sprintf("resolved from %s, not from a registry", e.resolved)
	case e.version == "":
		return Entry{Where: path}, "no version"
	}
	name := e.name
	if name == "" {
		name = path[i+len(nodeModules):]
	}
	return Entry{Where: path, Ecosystem: core.NPM, Name: name, Version: e.version}, ""
}

func readPackageLockEntry(d *jsontext.Decoder, path string) (packageLockEntry, error) {
	e := packageLockEntry{path: path}
	if d.PeekKind() == 'n' {
		return e, d.SkipValue()
	}
	tok, err := d.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return e, cmp.Or(err, fmt.Errorf("entry: got %v, want object", tok.Kind()))
	}
	for d.PeekKind() != '}' {
		kraw, err := d.ReadValue()
		if err != nil {
			return e, err
		}
		if bytes.IndexByte(kraw, '\\') < 0 {
			switch string(kraw[1 : len(kraw)-1]) {
			case "name":
				if e.name, err = readJSONString(d); err != nil {
					return e, err
				}
			case "version":
				if e.version, err = readJSONString(d); err != nil {
					return e, err
				}
			case "resolved":
				if e.resolved, err = readJSONString(d); err != nil {
					return e, err
				}
			case "link":
				k := d.PeekKind()
				switch k {
				case 't', 'f':
					tok, err := d.ReadToken()
					if err != nil {
						return e, err
					}
					e.link = tok.Bool()
				case 'n':
					if err := d.SkipValue(); err != nil {
						return e, err
					}
				default:
					return e, fmt.Errorf("link: got %v, want bool", k)
				}
			default:
				if err := d.SkipValue(); err != nil {
					return e, err
				}
			}
			continue
		}
		k, err := unquoteString(kraw)
		if err != nil {
			return e, err
		}
		switch k {
		case "name":
			if e.name, err = readJSONString(d); err != nil {
				return e, err
			}
		case "version":
			if e.version, err = readJSONString(d); err != nil {
				return e, err
			}
		case "resolved":
			if e.resolved, err = readJSONString(d); err != nil {
				return e, err
			}
		case "link":
			tok, err := d.ReadToken()
			if err != nil {
				return e, err
			}
			if tok.Kind() == 't' || tok.Kind() == 'f' {
				e.link = tok.Bool()
			} else if tok.Kind() != 'n' {
				return e, fmt.Errorf("link: got %v, want bool", tok.Kind())
			}
		default:
			if err := d.SkipValue(); err != nil {
				return e, err
			}
		}
	}
	_, err = d.ReadToken()
	return e, err
}
