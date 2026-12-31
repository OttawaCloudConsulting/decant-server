// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// record is one OSV entry as it is stored. A defective record keeps only its id, its modified
// time when that parsed, its defect, and the package names it mentions in affected.
type record struct {
	id        string
	modified  time.Time
	withdrawn time.Time
	class     core.FindingClass
	severity  core.Severity
	summary   string
	aliases   []string
	affected  []affected
	defect    string
	// gone is set for a record that a poll found missing upstream. Nothing else is set.
	gone bool
}

type affected struct {
	pkg string
	set core.VersionSet
}

type osvRecord struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Summary   string   `json:"summary"`
	Aliases   []string `json:"aliases"`
	Affected  []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	// DatabaseSpecific stays raw so that an unexpected shape in a field this package does not
	// read cannot make the record defective.
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type encodedAffected struct {
	pkg          string
	versionsJSON string
}

type loadRecord struct {
	id          string
	modified    time.Time
	withdrawn   time.Time
	class       core.FindingClass
	severity    core.Severity
	summary     string
	aliasesJSON string
	affected    []encodedAffected
	defect      string
}

type encodedAffWork struct {
	pkg        string
	verItems   []byte
	rangeItems []byte
}

type recordParser struct {
	br         bytes.Reader
	dec        *jsontext.Decoder
	aliasBuf   []byte
	pkgNameBuf []byte
	verBuf     []byte
	rangeBuf   []byte
	evBuf      []byte
	outBuf     []byte
	scratch    []byte
	affWork    []encodedAffWork
}

func newRecordParser() *recordParser {
	p := &recordParser{}
	p.dec = jsontext.NewDecoder(&p.br, jsontext.AllowDuplicateNames(true))
	return p
}

func (p *recordParser) trimScratch() {
	if cap(p.aliasBuf) > maxScratchBuf {
		p.aliasBuf = nil
	}
	if cap(p.pkgNameBuf) > maxScratchBuf {
		p.pkgNameBuf = nil
	}
	if cap(p.verBuf) > maxScratchBuf {
		p.verBuf = nil
	}
	if cap(p.rangeBuf) > maxScratchBuf {
		p.rangeBuf = nil
	}
	if cap(p.evBuf) > maxScratchBuf {
		p.evBuf = nil
	}
	if cap(p.outBuf) > maxScratchBuf {
		p.outBuf = nil
	}
	if cap(p.scratch) > maxScratchBuf {
		p.scratch = nil
	}
	if cap(p.affWork) > 64 {
		p.affWork = nil
	}
}

// parseEncoded parses OSV JSON directly into pre-encoded JSON strings for bulk loading,
// avoiding intermediate []string / []VersionRange allocations for versions, ranges, and aliases.
// Any multi-entry same-package merge, escaping edge case, or schema defect falls back to
// parse + encodeRecord so output is byte-identical.
func (p *recordParser) parseEncoded(b []byte, id, dir string) loadRecord {
	if lr, ok := p.parseEncodedStream(b, id, dir); ok {
		return lr
	}
	return p.encodeRecord(p.parse(b, id, dir))
}

func (p *recordParser) encodeRecord(r record) loadRecord {
	lr := loadRecord{
		id:        r.id,
		modified:  r.modified,
		withdrawn: r.withdrawn,
		class:     r.class,
		severity:  r.severity,
		summary:   r.summary,
		defect:    r.defect,
	}
	if r.defect != "" {
		if len(r.affected) > 0 {
			lr.affected = make([]encodedAffected, len(r.affected))
			for i, a := range r.affected {
				lr.affected[i] = encodedAffected{pkg: a.pkg}
			}
		}
		return lr
	}
	if len(r.aliases) == 0 {
		lr.aliasesJSON = "[]"
	} else {
		p.scratch, _ = appendEncodedAliases(p.scratch, r.aliases)
		lr.aliasesJSON = string(p.scratch)
	}
	if len(r.affected) > 0 {
		lr.affected = make([]encodedAffected, len(r.affected))
		for i, a := range r.affected {
			p.scratch, _ = appendEncodedSet(p.scratch, a.set)
			lr.affected[i] = encodedAffected{pkg: a.pkg, versionsJSON: string(p.scratch)}
		}
	}
	return lr
}

// isSafeRawJSONString reports whether raw is a JSON string token whose inner bytes need no
// unescaping or re-escaping by appendJSONString (ASCII printable without \, ", <, >, &).
func isSafeRawJSONString(raw []byte) bool {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return false
	}
	for _, c := range raw[1 : len(raw)-1] {
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

func (p *recordParser) parseEncodedStream(b []byte, id, dir string) (loadRecord, bool) {
	p.br.Reset(b)
	p.dec.Reset(&p.br, jsontext.AllowDuplicateNames(true))
	dec := p.dec

	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return loadRecord{}, false
	}

	eco := ecosystem(dir)
	var (
		idMatched    bool
		hasID        bool
		modified     time.Time
		hasModified  bool
		withdrawn    time.Time
		hasWithdrawn bool
		summary      string
		aliasesJSON  = "[]"
		sev          = core.SeverityUnrated
		affs         []encodedAffected
	)

	for dec.PeekKind() != '}' {
		rawKey, err := dec.ReadValue()
		if err != nil || len(rawKey) < 2 || rawKey[0] != '"' {
			return loadRecord{}, false
		}
		switch string(rawKey) {
		case `"id"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				hasID = true
				idMatched = id == ""
				continue
			}
			rawVal, err := dec.ReadValue()
			if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
				return loadRecord{}, false
			}
			hasID = true
			idMatched = string(rawVal[1:len(rawVal)-1]) == id
		case `"modified"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				hasModified = false
				continue
			}
			rawVal, err := dec.ReadValue()
			if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
				return loadRecord{}, false
			}
			t, err := time.Parse(time.RFC3339Nano, string(rawVal[1:len(rawVal)-1]))
			if err != nil {
				return loadRecord{}, false
			}
			modified = t
			hasModified = true
		case `"withdrawn"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				hasWithdrawn = false
				withdrawn = time.Time{}
				continue
			}
			rawVal, err := dec.ReadValue()
			if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
				return loadRecord{}, false
			}
			inner := rawVal[1 : len(rawVal)-1]
			if len(inner) == 0 {
				hasWithdrawn = false
				withdrawn = time.Time{}
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, string(inner))
			if err != nil {
				return loadRecord{}, false
			}
			withdrawn = t
			hasWithdrawn = true
		case `"summary"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				summary = ""
				continue
			}
			if dec.PeekKind() != '"' {
				return loadRecord{}, false
			}
			t, err := dec.ReadToken()
			if err != nil {
				return loadRecord{}, false
			}
			summary = t.String()
		case `"aliases"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				aliasesJSON = "[]"
				continue
			}
			if dec.PeekKind() != '[' {
				return loadRecord{}, false
			}
			if _, err := dec.ReadToken(); err != nil {
				return loadRecord{}, false
			}
			p.aliasBuf = append(p.aliasBuf[:0], '[')
			alCount := 0
			for dec.PeekKind() != ']' {
				if alCount > 0 {
					p.aliasBuf = append(p.aliasBuf, ',')
				}
				if dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return loadRecord{}, false
					}
					p.aliasBuf = append(p.aliasBuf, '"', '"')
					alCount++
					continue
				}
				if dec.PeekKind() != '"' {
					return loadRecord{}, false
				}
				rv, err := dec.ReadValue()
				if err != nil || !isSafeRawJSONString(rv) {
					return loadRecord{}, false
				}
				p.aliasBuf = append(p.aliasBuf, rv...)
				alCount++
			}
			if _, err := dec.ReadToken(); err != nil {
				return loadRecord{}, false
			}
			if alCount == 0 {
				aliasesJSON = "[]"
			} else {
				p.aliasBuf = append(p.aliasBuf, ']')
				aliasesJSON = string(p.aliasBuf)
			}
		case `"database_specific"`:
			if dec.PeekKind() != '{' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				sev = core.SeverityUnrated
				continue
			}
			s, ok := parseDatabaseSpecificSeverity(dec)
			if !ok {
				return loadRecord{}, false
			}
			sev = s
		case `"affected"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return loadRecord{}, false
				}
				affs = nil
				continue
			}
			if dec.PeekKind() != '[' {
				return loadRecord{}, false
			}
			parsedAffs, ok := p.parseEncodedAffectedArray(dec, dir, eco)
			if !ok {
				return loadRecord{}, false
			}
			affs = parsedAffs
		default:
			if isCaseFoldedTopKey(rawKey) {
				return loadRecord{}, false
			}
			if err := dec.SkipValue(); err != nil {
				return loadRecord{}, false
			}
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return loadRecord{}, false
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return loadRecord{}, false
	}
	if !hasModified || !hasID || !idMatched {
		return loadRecord{}, false
	}

	lr := loadRecord{
		id:          id,
		modified:    modified,
		summary:     summary,
		aliasesJSON: aliasesJSON,
		class:       core.Vulnerability,
		severity:    sev,
	}
	if strings.HasPrefix(id, "MAL-") {
		lr.class = core.Malware
	}
	if hasWithdrawn {
		lr.withdrawn = withdrawn
		return lr, true
	}
	if len(affs) > 1 {
		slices.SortFunc(affs, func(a, b encodedAffected) int { return cmp.Compare(a.pkg, b.pkg) })
	}
	lr.affected = affs
	return lr, true
}

func (p *recordParser) parseEncodedAffectedArray(dec *jsontext.Decoder, dir string, eco core.Ecosystem) ([]encodedAffected, bool) {
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	p.affWork = p.affWork[:0]
	var singleOut []encodedAffected
	for dec.PeekKind() != ']' {
		if dec.PeekKind() == 'n' {
			if err := dec.SkipValue(); err != nil {
				return nil, false
			}
			continue
		}
		if dec.PeekKind() != '{' {
			return nil, false
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		var (
			pkgSeen     bool
			ecoMatch    bool
			hasVersions bool
			hasRanges   bool
		)
		p.pkgNameBuf = p.pkgNameBuf[:0]
		p.verBuf = p.verBuf[:0]
		p.rangeBuf = p.rangeBuf[:0]

		for dec.PeekKind() != '}' {
			rawKey, err := dec.ReadValue()
			if err != nil || len(rawKey) < 2 || rawKey[0] != '"' {
				return nil, false
			}
			switch string(rawKey) {
			case `"package"`:
				if dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					continue
				}
				if dec.PeekKind() != '{' {
					return nil, false
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				ecoMatch = false
				p.pkgNameBuf = p.pkgNameBuf[:0]
				for dec.PeekKind() != '}' {
					pk, err := dec.ReadValue()
					if err != nil || len(pk) < 2 || pk[0] != '"' {
						return nil, false
					}
					switch string(pk) {
					case `"ecosystem"`:
						if dec.PeekKind() == 'n' {
							if err := dec.SkipValue(); err != nil {
								return nil, false
							}
							ecoMatch = false
							continue
						}
						rv, err := dec.ReadValue()
						if err != nil || len(rv) < 2 || rv[0] != '"' || bytes.IndexByte(rv, '\\') >= 0 {
							return nil, false
						}
						ecoMatch = inEcosystemBytes(rv[1:len(rv)-1], dir)
					case `"name"`:
						if dec.PeekKind() == 'n' {
							if err := dec.SkipValue(); err != nil {
								return nil, false
							}
							p.pkgNameBuf = p.pkgNameBuf[:0]
							continue
						}
						if dec.PeekKind() != '"' {
							return nil, false
						}
						rv, err := dec.ReadValue()
						if err != nil || len(rv) < 2 || rv[0] != '"' || bytes.IndexByte(rv, '\\') >= 0 {
							return nil, false
						}
						p.pkgNameBuf = append(p.pkgNameBuf[:0], rv[1:len(rv)-1]...)
					default:
						if isCaseFoldedPackageKey(pk) {
							return nil, false
						}
						if err := dec.SkipValue(); err != nil {
							return nil, false
						}
					}
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				pkgSeen = true
			case `"versions"`:
				if (pkgSeen && !ecoMatch) || dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					if !pkgSeen || ecoMatch {
						p.verBuf = p.verBuf[:0]
						hasVersions = false
					}
					continue
				}
				if dec.PeekKind() != '[' {
					return nil, false
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				p.verBuf = p.verBuf[:0]
				vCount := 0
				for dec.PeekKind() != ']' {
					if vCount > 0 {
						p.verBuf = append(p.verBuf, ',')
					}
					if dec.PeekKind() == 'n' {
						if err := dec.SkipValue(); err != nil {
							return nil, false
						}
						p.verBuf = append(p.verBuf, '"', '"')
						vCount++
						continue
					}
					if dec.PeekKind() != '"' {
						return nil, false
					}
					rv, err := dec.ReadValue()
					if err != nil || !isSafeRawJSONString(rv) {
						return nil, false
					}
					p.verBuf = append(p.verBuf, rv...)
					vCount++
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				hasVersions = vCount > 0
			case `"ranges"`:
				if (pkgSeen && !ecoMatch) || dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					if !pkgSeen || ecoMatch {
						p.rangeBuf = p.rangeBuf[:0]
						hasRanges = false
					}
					continue
				}
				if dec.PeekKind() != '[' {
					return nil, false
				}
				ok := p.parseEncodedRangesArray(dec, eco)
				if !ok {
					return nil, false
				}
				hasRanges = len(p.rangeBuf) > 0
			default:
				if isCaseFoldedAffectedKey(rawKey) {
					return nil, false
				}
				if err := dec.SkipValue(); err != nil {
					return nil, false
				}
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		if !ecoMatch {
			continue
		}
		if len(p.pkgNameBuf) == 0 {
			return nil, false
		}
		if !hasVersions && !hasRanges {
			continue
		}
		name := eco.NormalizeName(string(p.pkgNameBuf))
		// Fast path: single affected entry in the whole array (common case) needs no copy into affWork.
		if len(p.affWork) == 0 && dec.PeekKind() == ']' {
			p.outBuf = p.appendEncodedSetRaw(p.outBuf[:0], p.verBuf, p.rangeBuf)
			singleOut = []encodedAffected{{pkg: name, versionsJSON: string(p.outBuf)}}
			break
		}
		merged := false
		for i := range p.affWork {
			if p.affWork[i].pkg == name {
				w := &p.affWork[i]
				if len(p.verBuf) > 0 {
					if len(w.verItems) > 0 {
						w.verItems = append(w.verItems, ',')
					}
					w.verItems = append(w.verItems, p.verBuf...)
				}
				if len(p.rangeBuf) > 0 {
					if len(w.rangeItems) > 0 {
						w.rangeItems = append(w.rangeItems, ',')
					}
					w.rangeItems = append(w.rangeItems, p.rangeBuf...)
				}
				merged = true
				break
			}
		}
		if !merged {
			var vi, ri []byte
			if len(p.verBuf) > 0 {
				vi = make([]byte, len(p.verBuf))
				copy(vi, p.verBuf)
			}
			if len(p.rangeBuf) > 0 {
				ri = make([]byte, len(p.rangeBuf))
				copy(ri, p.rangeBuf)
			}
			p.affWork = append(p.affWork, encodedAffWork{pkg: name, verItems: vi, rangeItems: ri})
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if singleOut != nil {
		return singleOut, true
	}
	if len(p.affWork) == 0 {
		return nil, true
	}
	out := make([]encodedAffected, len(p.affWork))
	for i := range p.affWork {
		w := &p.affWork[i]
		p.outBuf = p.appendEncodedSetRaw(p.outBuf[:0], w.verItems, w.rangeItems)
		out[i] = encodedAffected{pkg: w.pkg, versionsJSON: string(p.outBuf)}
	}
	clear(p.affWork)
	p.affWork = p.affWork[:0]
	return out, true
}

func (p *recordParser) appendEncodedSetRaw(dst, verItems, rangeItems []byte) []byte {
	dst = append(dst, '{')
	if len(verItems) > 0 {
		dst = append(dst, `"versions":[`...)
		dst = append(dst, verItems...)
		dst = append(dst, ']')
		if len(rangeItems) > 0 {
			dst = append(dst, ',')
		}
	}
	if len(rangeItems) > 0 {
		dst = append(dst, `"ranges":[`...)
		dst = append(dst, rangeItems...)
		dst = append(dst, ']')
	}
	dst = append(dst, '}')
	return dst
}

func (p *recordParser) parseEncodedRangesArray(dec *jsontext.Decoder, eco core.Ecosystem) bool {
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	p.rangeBuf = p.rangeBuf[:0]
	rangeCount := 0
	for dec.PeekKind() != ']' {
		if dec.PeekKind() == 'n' {
			return false
		}
		if dec.PeekKind() != '{' {
			return false
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		const (
			rtUnset = 0
			rtValid = 1
			rtGit   = 2
		)
		rangeType := rtUnset
		eventsParsed := false
		p.evBuf = p.evBuf[:0]
		for dec.PeekKind() != '}' {
			rk, err := dec.ReadValue()
			if err != nil || len(rk) < 2 || rk[0] != '"' {
				return false
			}
			switch string(rk) {
			case `"type"`:
				rv, err := dec.ReadValue()
				if err != nil || len(rv) < 2 || rv[0] != '"' || bytes.IndexByte(rv, '\\') >= 0 {
					return false
				}
				switch string(rv) {
				case `"SEMVER"`, `"ECOSYSTEM"`:
					rangeType = rtValid
				case `"GIT"`:
					rangeType = rtGit
				default:
					return false
				}
			case `"events"`:
				if rangeType == rtGit {
					if err := dec.SkipValue(); err != nil {
						return false
					}
					continue
				}
				if dec.PeekKind() != '[' {
					return false
				}
				if !p.parseEncodedEventsArray(dec, eco) {
					return false
				}
				eventsParsed = true
			default:
				if isCaseFoldedRangeKey(rk) {
					return false
				}
				if err := dec.SkipValue(); err != nil {
					return false
				}
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		switch rangeType {
		case rtGit:
			continue
		case rtValid:
			if !eventsParsed {
				return false
			}
			if len(p.evBuf) > 0 {
				if rangeCount > 0 {
					p.rangeBuf = append(p.rangeBuf, ',')
				}
				p.rangeBuf = append(p.rangeBuf, p.evBuf...)
				rangeCount++
			}
		default:
			return false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	return true
}

func (p *recordParser) parseEncodedEventsArray(dec *jsontext.Decoder, eco core.Ecosystem) bool {
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	p.evBuf = p.evBuf[:0]
	hasOpen := false
	openHasIntro := false
	emitted := 0
	count := 0
	for dec.PeekKind() != ']' {
		count++
		if dec.PeekKind() != '{' {
			return false
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		keys := 0
		var evKind uint8
		const (
			evIntro = 1
			evFixed = 2
			evLast  = 3
		)
		var valBuf [128]byte
		var valRaw []byte
		isNull := false
		for dec.PeekKind() != '}' {
			keys++
			if keys > 1 {
				return false
			}
			ek, err := dec.ReadValue()
			if err != nil || len(ek) < 2 || ek[0] != '"' {
				return false
			}
			switch string(ek) {
			case `"introduced"`:
				evKind = evIntro
			case `"fixed"`:
				evKind = evFixed
			case `"last_affected"`:
				evKind = evLast
			default:
				return false
			}
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return false
				}
				isNull = true
			} else if dec.PeekKind() == '"' {
				rv, err := dec.ReadValue()
				if err != nil || !isSafeRawJSONString(rv) {
					return false
				}
				if len(rv) <= len(valBuf) {
					valRaw = valBuf[:len(rv)]
					copy(valRaw, rv)
				} else {
					valRaw = append([]byte(nil), rv...)
				}
			} else {
				return false
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return false
		}
		if keys != 1 {
			return false
		}
		switch {
		case evKind == evIntro && !hasOpen:
			if emitted > 0 {
				p.evBuf = append(p.evBuf, ',')
			}
			p.evBuf = append(p.evBuf, '{')
			hasOpen = true
			openHasIntro = false
			if !isNull && len(valRaw) > 2 && !(len(valRaw) == 3 && valRaw[1] == '0') {
				p.evBuf = append(p.evBuf, `"introduced":`...)
				p.evBuf = appendRawBound(p.evBuf, eco, valRaw)
				openHasIntro = true
			}
		case (evKind == evFixed || evKind == evLast) && hasOpen:
			if !isNull && len(valRaw) > 2 {
				if openHasIntro {
					p.evBuf = append(p.evBuf, ',')
				}
				if evKind == evFixed {
					p.evBuf = append(p.evBuf, `"fixed":`...)
				} else {
					p.evBuf = append(p.evBuf, `"last_affected":`...)
				}
				p.evBuf = appendRawBound(p.evBuf, eco, valRaw)
			}
			p.evBuf = append(p.evBuf, '}')
			hasOpen = false
			emitted++
		default:
			return false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return false
	}
	if count == 0 {
		return false
	}
	if hasOpen {
		p.evBuf = append(p.evBuf, '}')
	}
	return true
}

// parseRecord converts the OSV JSON b, served as the record named id, for the OSV ecosystem
// dir. Only affected entries for dir are kept, under their normalized names. A record that
// cannot be converted exactly comes back with defect set, never with a guessed range.
func parseRecord(b []byte, id, dir string) record {
	p := newRecordParser()
	return p.parse(b, id, dir)
}

func (p *recordParser) parse(b []byte, id, dir string) record {
	if r, ok := p.parseStream(b, id, dir); ok {
		return r
	}
	return parseRecordFallback(b, id, dir)
}

func isCaseFoldedTopKey(raw []byte) bool {
	if bytes.IndexByte(raw, '\\') >= 0 {
		return true
	}
	k := raw[1 : len(raw)-1]
	switch len(k) {
	case 2:
		return strings.EqualFold(string(k), "id")
	case 7:
		return strings.EqualFold(string(k), "summary") || strings.EqualFold(string(k), "aliases")
	case 8:
		return strings.EqualFold(string(k), "modified") || strings.EqualFold(string(k), "affected")
	case 9:
		return strings.EqualFold(string(k), "withdrawn")
	case 17:
		return strings.EqualFold(string(k), "database_specific")
	}
	return false
}

func isCaseFoldedAffectedKey(raw []byte) bool {
	if bytes.IndexByte(raw, '\\') >= 0 {
		return true
	}
	k := raw[1 : len(raw)-1]
	switch len(k) {
	case 6:
		return strings.EqualFold(string(k), "ranges")
	case 7:
		return strings.EqualFold(string(k), "package")
	case 8:
		return strings.EqualFold(string(k), "versions")
	}
	return false
}

func isCaseFoldedPackageKey(raw []byte) bool {
	if bytes.IndexByte(raw, '\\') >= 0 {
		return true
	}
	k := raw[1 : len(raw)-1]
	switch len(k) {
	case 4:
		return strings.EqualFold(string(k), "name")
	case 9:
		return strings.EqualFold(string(k), "ecosystem")
	}
	return false
}

func isCaseFoldedRangeKey(raw []byte) bool {
	if bytes.IndexByte(raw, '\\') >= 0 {
		return true
	}
	k := raw[1 : len(raw)-1]
	switch len(k) {
	case 4:
		return strings.EqualFold(string(k), "type")
	case 6:
		return strings.EqualFold(string(k), "events")
	}
	return false
}

// parseStream decodes standard OSV JSON without reflection using jsontext.Decoder, skipping
// unused fields in zero allocations. Any syntax error, unexpected JSON type, case-folded or
// escaped key, or schema defect returns ok=false so parseRecordFallback runs the exact
// encoding/json path and defect handling.
func (p *recordParser) parseStream(b []byte, id, dir string) (record, bool) {
	p.br.Reset(b)
	p.dec.Reset(&p.br, jsontext.AllowDuplicateNames(true))
	dec := p.dec

	tok, err := dec.ReadToken()
	if err != nil || tok.Kind() != '{' {
		return record{}, false
	}

	eco := ecosystem(dir)
	var (
		idMatched    bool
		hasID        bool
		modified     time.Time
		hasModified  bool
		withdrawn    time.Time
		hasWithdrawn bool
		summary      string
		aliases      []string
		sev          = core.SeverityUnrated
		affs         []affected
	)

	for dec.PeekKind() != '}' {
		rawKey, err := dec.ReadValue()
		if err != nil || len(rawKey) < 2 || rawKey[0] != '"' {
			return record{}, false
		}
		switch string(rawKey) {
		case `"id"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				hasID = true
				idMatched = id == ""
				continue
			}
			rawVal, err := dec.ReadValue()
			if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
				return record{}, false
			}
			hasID = true
			idMatched = string(rawVal[1:len(rawVal)-1]) == id
		case `"modified"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				hasModified = false
				continue
			}
			rawVal, err := dec.ReadValue()
			if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
				return record{}, false
			}
			t, err := time.Parse(time.RFC3339Nano, string(rawVal[1:len(rawVal)-1]))
			if err != nil {
				return record{}, false
			}
			modified = t
			hasModified = true
		case `"withdrawn"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				hasWithdrawn = false
				withdrawn = time.Time{}
				continue
			}
			rawVal, err := dec.ReadValue()
			if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
				return record{}, false
			}
			inner := rawVal[1 : len(rawVal)-1]
			if len(inner) == 0 {
				hasWithdrawn = false
				withdrawn = time.Time{}
				continue
			}
			t, err := time.Parse(time.RFC3339Nano, string(inner))
			if err != nil {
				return record{}, false
			}
			withdrawn = t
			hasWithdrawn = true
		case `"summary"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				summary = ""
				continue
			}
			if dec.PeekKind() != '"' {
				return record{}, false
			}
			t, err := dec.ReadToken()
			if err != nil {
				return record{}, false
			}
			summary = t.String()
		case `"aliases"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				aliases = nil
				continue
			}
			if dec.PeekKind() != '[' {
				return record{}, false
			}
			if _, err := dec.ReadToken(); err != nil {
				return record{}, false
			}
			al := []string{}
			for dec.PeekKind() != ']' {
				if dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return record{}, false
					}
					al = append(al, "")
					continue
				}
				if dec.PeekKind() != '"' {
					return record{}, false
				}
				t, err := dec.ReadToken()
				if err != nil {
					return record{}, false
				}
				al = append(al, t.String())
			}
			if _, err := dec.ReadToken(); err != nil {
				return record{}, false
			}
			aliases = al
		case `"database_specific"`:
			if dec.PeekKind() != '{' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				sev = core.SeverityUnrated
				continue
			}
			s, ok := parseDatabaseSpecificSeverity(dec)
			if !ok {
				return record{}, false
			}
			sev = s
		case `"affected"`:
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return record{}, false
				}
				affs = nil
				continue
			}
			if dec.PeekKind() != '[' {
				return record{}, false
			}
			parsedAffs, ok := parseAffectedArray(dec, dir, eco)
			if !ok {
				return record{}, false
			}
			affs = parsedAffs
		default:
			if isCaseFoldedTopKey(rawKey) {
				return record{}, false
			}
			if err := dec.SkipValue(); err != nil {
				return record{}, false
			}
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return record{}, false
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return record{}, false
	}
	if !hasModified || !hasID || !idMatched {
		return record{}, false
	}

	r := record{
		id:       id,
		modified: modified,
		summary:  summary,
		aliases:  aliases,
		class:    core.Vulnerability,
		severity: sev,
	}
	if strings.HasPrefix(id, "MAL-") {
		r.class = core.Malware
	}
	if hasWithdrawn {
		r.withdrawn = withdrawn
		return r, true
	}
	switch len(affs) {
	case 0:
	case 1:
		if len(affs[0].set.Exact) > 0 || len(affs[0].set.Ranges) > 0 {
			r.affected = affs
		}
	default:
		// Merge multiple affected entries for the same normalized package and sort by name.
		slices.SortStableFunc(affs, func(a, b affected) int { return cmp.Compare(a.pkg, b.pkg) })
		merged := affs[:0]
		for i := range affs {
			if len(merged) > 0 && merged[len(merged)-1].pkg == affs[i].pkg {
				dst := &merged[len(merged)-1].set
				dst.Exact = append(dst.Exact, affs[i].set.Exact...)
				dst.Ranges = append(dst.Ranges, affs[i].set.Ranges...)
			} else {
				merged = append(merged, affs[i])
			}
		}
		out := merged[:0]
		for i := range merged {
			if len(merged[i].set.Exact) > 0 || len(merged[i].set.Ranges) > 0 {
				out = append(out, merged[i])
			}
		}
		r.affected = out
	}
	return r, true
}

func parseDatabaseSpecificSeverity(dec *jsontext.Decoder) (core.Severity, bool) {
	if _, err := dec.ReadToken(); err != nil {
		return core.SeverityUnrated, false
	}
	sev := core.SeverityUnrated
	for dec.PeekKind() != '}' {
		rawKey, err := dec.ReadValue()
		if err != nil || len(rawKey) < 2 || rawKey[0] != '"' {
			return core.SeverityUnrated, false
		}
		isSev := string(rawKey) == `"severity"`
		if !isSev && len(rawKey) == len(`"severity"`) && bytes.IndexByte(rawKey, '\\') < 0 {
			isSev = strings.EqualFold(string(rawKey[1:len(rawKey)-1]), "severity")
		} else if !isSev && bytes.IndexByte(rawKey, '\\') >= 0 {
			return core.SeverityUnrated, false
		}
		if !isSev {
			if err := dec.SkipValue(); err != nil {
				return core.SeverityUnrated, false
			}
			continue
		}
		if dec.PeekKind() != '"' {
			if err := dec.SkipValue(); err != nil {
				return core.SeverityUnrated, false
			}
			sev = core.SeverityUnrated
			continue
		}
		rawVal, err := dec.ReadValue()
		if err != nil || len(rawVal) < 2 || rawVal[0] != '"' || bytes.IndexByte(rawVal, '\\') >= 0 {
			return core.SeverityUnrated, false
		}
		sev = parseSeverityBytes(rawVal[1 : len(rawVal)-1])
	}
	if _, err := dec.ReadToken(); err != nil {
		return core.SeverityUnrated, false
	}
	return sev, true
}

func parseSeverityBytes(b []byte) core.Severity {
	switch len(b) {
	case 3:
		if strings.EqualFold(string(b), "LOW") {
			return core.SeverityLow
		}
	case 4:
		if strings.EqualFold(string(b), "HIGH") {
			return core.SeverityHigh
		}
	case 6:
		if strings.EqualFold(string(b), "MEDIUM") {
			return core.SeverityMedium
		}
	case 8:
		if strings.EqualFold(string(b), "MODERATE") {
			return core.SeverityMedium
		}
		if strings.EqualFold(string(b), "CRITICAL") {
			return core.SeverityCritical
		}
	}
	return core.SeverityUnrated
}

func parseAffectedArray(dec *jsontext.Decoder, dir string, eco core.Ecosystem) ([]affected, bool) {
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	var out []affected
	for dec.PeekKind() != ']' {
		if dec.PeekKind() == 'n' {
			if err := dec.SkipValue(); err != nil {
				return nil, false
			}
			continue
		}
		if dec.PeekKind() != '{' {
			return nil, false
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		var (
			pkgSeen  bool
			ecoMatch bool
			pkgName  string
			versions []string
			ranges   []core.VersionRange
		)
		for dec.PeekKind() != '}' {
			rawKey, err := dec.ReadValue()
			if err != nil || len(rawKey) < 2 || rawKey[0] != '"' {
				return nil, false
			}
			switch string(rawKey) {
			case `"package"`:
				if dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					continue
				}
				if dec.PeekKind() != '{' {
					return nil, false
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				ecoMatch = false
				pkgName = ""
				for dec.PeekKind() != '}' {
					pk, err := dec.ReadValue()
					if err != nil || len(pk) < 2 || pk[0] != '"' {
						return nil, false
					}
					switch string(pk) {
					case `"ecosystem"`:
						if dec.PeekKind() == 'n' {
							if err := dec.SkipValue(); err != nil {
								return nil, false
							}
							ecoMatch = false
							continue
						}
						rv, err := dec.ReadValue()
						if err != nil || len(rv) < 2 || rv[0] != '"' || bytes.IndexByte(rv, '\\') >= 0 {
							return nil, false
						}
						ecoMatch = inEcosystemBytes(rv[1:len(rv)-1], dir)
					case `"name"`:
						if dec.PeekKind() == 'n' {
							if err := dec.SkipValue(); err != nil {
								return nil, false
							}
							pkgName = ""
							continue
						}
						if dec.PeekKind() != '"' {
							return nil, false
						}
						t, err := dec.ReadToken()
						if err != nil {
							return nil, false
						}
						pkgName = t.String()
					default:
						if isCaseFoldedPackageKey(pk) {
							return nil, false
						}
						if err := dec.SkipValue(); err != nil {
							return nil, false
						}
					}
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				pkgSeen = true
			case `"versions"`:
				if (pkgSeen && !ecoMatch) || dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					if !pkgSeen || ecoMatch {
						versions = nil
					}
					continue
				}
				if dec.PeekKind() != '[' {
					return nil, false
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				var vs []string
				for dec.PeekKind() != ']' {
					if dec.PeekKind() == 'n' {
						if err := dec.SkipValue(); err != nil {
							return nil, false
						}
						vs = append(vs, "")
						continue
					}
					if dec.PeekKind() != '"' {
						return nil, false
					}
					t, err := dec.ReadToken()
					if err != nil {
						return nil, false
					}
					vs = append(vs, t.String())
				}
				if _, err := dec.ReadToken(); err != nil {
					return nil, false
				}
				versions = vs
			case `"ranges"`:
				if (pkgSeen && !ecoMatch) || dec.PeekKind() == 'n' {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					if !pkgSeen || ecoMatch {
						ranges = nil
					}
					continue
				}
				if dec.PeekKind() != '[' {
					return nil, false
				}
				rgs, ok := parseRangesArray(dec, eco)
				if !ok {
					return nil, false
				}
				ranges = rgs
			default:
				if isCaseFoldedAffectedKey(rawKey) {
					return nil, false
				}
				if err := dec.SkipValue(); err != nil {
					return nil, false
				}
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		if !ecoMatch {
			continue
		}
		if pkgName == "" {
			return nil, false
		}
		name := eco.NormalizeName(pkgName)
		out = append(out, affected{
			pkg: name,
			set: core.VersionSet{Exact: versions, Ranges: ranges},
		})
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	return out, true
}

func parseRangesArray(dec *jsontext.Decoder, eco core.Ecosystem) ([]core.VersionRange, bool) {
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	var out []core.VersionRange
	for dec.PeekKind() != ']' {
		if dec.PeekKind() == 'n' {
			// A null element decodes to zero range (empty Type -> defective), fall back.
			return nil, false
		}
		if dec.PeekKind() != '{' {
			return nil, false
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		const (
			rtUnset = 0
			rtValid = 1
			rtGit   = 2
		)
		rangeType := rtUnset
		var evRanges []core.VersionRange
		eventsParsed := false
		for dec.PeekKind() != '}' {
			rk, err := dec.ReadValue()
			if err != nil || len(rk) < 2 || rk[0] != '"' {
				return nil, false
			}
			switch string(rk) {
			case `"type"`:
				rv, err := dec.ReadValue()
				if err != nil || len(rv) < 2 || rv[0] != '"' || bytes.IndexByte(rv, '\\') >= 0 {
					return nil, false
				}
				switch string(rv) {
				case `"SEMVER"`, `"ECOSYSTEM"`:
					rangeType = rtValid
				case `"GIT"`:
					rangeType = rtGit
				default:
					return nil, false
				}
			case `"events"`:
				if rangeType == rtGit {
					if err := dec.SkipValue(); err != nil {
						return nil, false
					}
					continue
				}
				if dec.PeekKind() != '[' {
					return nil, false
				}
				rgs, ok := parseEventsArray(dec, eco)
				if !ok {
					return nil, false
				}
				evRanges = rgs
				eventsParsed = true
			default:
				if isCaseFoldedRangeKey(rk) {
					return nil, false
				}
				if err := dec.SkipValue(); err != nil {
					return nil, false
				}
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		switch rangeType {
		case rtGit:
			continue
		case rtValid:
			if !eventsParsed {
				return nil, false
			}
			out = append(out, evRanges...)
		default:
			return nil, false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	return out, true
}

func parseEventsArray(dec *jsontext.Decoder, eco core.Ecosystem) ([]core.VersionRange, bool) {
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	var out []core.VersionRange
	var open core.VersionRange
	hasOpen := false
	count := 0
	for dec.PeekKind() != ']' {
		count++
		if dec.PeekKind() != '{' {
			return nil, false
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		keys := 0
		var evKind uint8
		const (
			evIntro = 1
			evFixed = 2
			evLast  = 3
		)
		var val string
		for dec.PeekKind() != '}' {
			keys++
			if keys > 1 {
				return nil, false
			}
			ek, err := dec.ReadValue()
			if err != nil || len(ek) < 2 || ek[0] != '"' {
				return nil, false
			}
			switch string(ek) {
			case `"introduced"`:
				evKind = evIntro
			case `"fixed"`:
				evKind = evFixed
			case `"last_affected"`:
				evKind = evLast
			default:
				return nil, false
			}
			if dec.PeekKind() == 'n' {
				if err := dec.SkipValue(); err != nil {
					return nil, false
				}
				val = ""
			} else if dec.PeekKind() == '"' {
				t, err := dec.ReadToken()
				if err != nil {
					return nil, false
				}
				val = t.String()
			} else {
				return nil, false
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return nil, false
		}
		if keys != 1 {
			return nil, false
		}
		switch {
		case evKind == evIntro && !hasOpen:
			if val == "0" {
				val = ""
			} else {
				val = normalizeBound(eco, val)
			}
			open = core.VersionRange{Introduced: val}
			hasOpen = true
		case evKind == evFixed && hasOpen:
			val = normalizeBound(eco, val)
			open.Fixed = val
			out = append(out, open)
			hasOpen = false
		case evKind == evLast && hasOpen:
			val = normalizeBound(eco, val)
			open.LastAffected = val
			out = append(out, open)
			hasOpen = false
		default:
			return nil, false
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if count == 0 {
		return nil, false
	}
	if hasOpen {
		out = append(out, open)
	}
	return out, true
}

func inEcosystemBytes(eco []byte, dir string) bool {
	if len(eco) < len(dir) || string(eco[:len(dir)]) != dir {
		return false
	}
	return len(eco) == len(dir) || eco[len(dir)] == ':'
}

func parseRecordFallback(b []byte, id, dir string) record {
	var j osvRecord
	if err := json.Unmarshal(b, &j); err != nil {
		return defective(b, id, dir, time.Time{}, "json: "+err.Error())
	}
	modified, err := time.Parse(time.RFC3339Nano, j.Modified)
	if err != nil {
		return defective(b, id, dir, time.Time{}, fmt.Sprintf("modified %q is not RFC 3339", j.Modified))
	}
	if j.ID != id {
		return defective(b, id, dir, modified, fmt.Sprintf("record id %q is served as %q", j.ID, id))
	}
	r := record{id: id, modified: modified, summary: j.Summary, aliases: j.Aliases, class: core.Vulnerability}
	if strings.HasPrefix(id, "MAL-") {
		r.class = core.Malware
	}
	r.severity = severity(j.DatabaseSpecific)
	if j.Withdrawn != "" {
		if r.withdrawn, err = time.Parse(time.RFC3339Nano, j.Withdrawn); err != nil {
			return defective(b, id, dir, modified, fmt.Sprintf("withdrawn %q is not RFC 3339", j.Withdrawn))
		}
		return r
	}
	eco := ecosystem(dir)
	sets := map[string]*core.VersionSet{}
	for _, a := range j.Affected {
		if !inEcosystem(a.Package.Ecosystem, dir) {
			continue
		}
		if a.Package.Name == "" {
			return defective(b, id, dir, modified, "affected package has no name")
		}
		name := eco.NormalizeName(a.Package.Name)
		set := sets[name]
		if set == nil {
			set = &core.VersionSet{}
			sets[name] = set
		}
		set.Exact = append(set.Exact, a.Versions...)
		for _, rg := range a.Ranges {
			switch rg.Type {
			case "GIT":
				continue
			case "SEMVER", "ECOSYSTEM":
			default:
				return defective(b, id, dir, modified, fmt.Sprintf("range type %q", rg.Type))
			}
			ranges, err := pairEvents(rg.Events)
			if err != nil {
				return defective(b, id, dir, modified, err.Error())
			}
			for i := range ranges {
				ranges[i].Introduced = normalizeBound(eco, ranges[i].Introduced)
				ranges[i].Fixed = normalizeBound(eco, ranges[i].Fixed)
				ranges[i].LastAffected = normalizeBound(eco, ranges[i].LastAffected)
			}
			set.Ranges = append(set.Ranges, ranges...)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		if s := sets[name]; len(s.Exact) > 0 || len(s.Ranges) > 0 {
			r.affected = append(r.affected, affected{name, *s})
		}
	}
	return r
}

// pairEvents reads events as alternating introduced and fixed or last_affected events, with a
// final introduced allowed to stay open. Every range in the npm export has that shape. The OSV
// schema lets events come in any order and sorts them by version, so any other shape is refused
// rather than sorted with bounds that may not parse. OSV's introduced "0" means no lower bound.
func pairEvents(events []map[string]string) ([]core.VersionRange, error) {
	if len(events) == 0 {
		return nil, fmt.Errorf("range has no events")
	}
	var out []core.VersionRange
	var open *core.VersionRange
	for _, ev := range events {
		if len(ev) != 1 {
			return nil, fmt.Errorf("event %v does not hold exactly one key", ev)
		}
		for k, v := range ev {
			switch {
			case k == "introduced" && open == nil:
				if v == "0" {
					v = ""
				}
				open = &core.VersionRange{Introduced: v}
			case (k == "fixed" || k == "last_affected") && open != nil:
				if k == "fixed" {
					open.Fixed = v
				} else {
					open.LastAffected = v
				}
				out = append(out, *open)
				open = nil
			default:
				return nil, fmt.Errorf("event %s %q out of order", k, v)
			}
		}
	}
	if open != nil {
		out = append(out, *open)
	}
	return out, nil
}

// boundNormalizer returns how eco's range bounds are rewritten before they are stored, or nil
// when they are stored as published. Every parser goes through it (via normalizeBound or
// appendRawBound), so a record is stored the same way by a bulk load and by a poll.
func boundNormalizer(eco core.Ecosystem) func(string) string {
	switch eco {
	case core.Go:
		return padGoBound
	case core.Cargo:
		return padCargoBound
	}
	return nil
}

// normalizeBound returns the stored form of a range bound. OSV's "0" lower bound must already
// be turned into an empty string.
func normalizeBound(eco core.Ecosystem, s string) string {
	if f := boundNormalizer(eco); f != nil {
		return f(s)
	}
	return s
}

// appendRawBound appends the stored form of raw, a JSON string token that isSafeRawJSONString
// accepts. It allocates only for an ecosystem with a normalizer.
func appendRawBound(dst []byte, eco core.Ecosystem, raw []byte) []byte {
	f := boundNormalizer(eco)
	if f == nil {
		return append(dst, raw...)
	}
	dst = append(dst, '"')
	dst = append(dst, f(string(raw[1:len(raw)-1]))...)
	return append(dst, '"')
}

// padCargoBound pads a short Cargo range bound's numeric core with zeros to three components
// (e.g., "0.9" -> "0.9.0", "1" -> "1.0.0", "0.9-rc.1" -> "0.9.0-rc.1").
// Called after pairEvents turns OSV's "0" into an empty open lower bound.
// Leading 'v' and malformed numeric parts (such as leading zeros like "0.09") are returned
// unchanged so vercmp reports them as unparseable rather than guessing.
func padCargoBound(s string) string {
	if s == "" {
		return ""
	}
	end := len(s)
	for i := range len(s) {
		if s[i] == '-' || s[i] == '+' {
			end = i
			break
		}
	}
	num, rest := s[:end], s[end:]
	dots := strings.Count(num, ".")
	if dots > 1 {
		return s
	}
	for part := range strings.SplitSeq(num, ".") {
		if len(part) == 0 || (len(part) > 1 && part[0] == '0') {
			return s
		}
		for i := range len(part) {
			if part[i] < '0' || part[i] > '9' {
				return s
			}
		}
	}
	pad := ".0"
	if dots == 0 {
		pad = ".0.0"
	}
	return num + pad + rest
}

// padGoBound pads a short Go range bound's numeric core with zeros to three components
// (e.g., "3.4" -> "3.4.0", "2.10-rc2" -> "2.10.0-rc2", "136" -> "136.0.0").
// Called after pairEvents turns OSV's "0" into an empty open lower bound.
// Malformed numeric parts (such as leading zeros like "1.07") are returned unchanged so
// vercmp reports them as unparseable rather than guessing.
func padGoBound(s string) string {
	if s == "" {
		return ""
	}
	v := s
	hasV := false
	if v[0] == 'v' {
		hasV = true
		v = v[1:]
	}
	end := len(v)
	for i := range len(v) {
		if v[i] == '-' || v[i] == '+' {
			end = i
			break
		}
	}
	num, rest := v[:end], v[end:]
	dots := strings.Count(num, ".")
	if dots > 1 {
		return s
	}
	for part := range strings.SplitSeq(num, ".") {
		if len(part) == 0 || (len(part) > 1 && part[0] == '0') {
			return s
		}
		for i := range len(part) {
			if part[i] < '0' || part[i] > '9' {
				return s
			}
		}
	}
	pad := ".0"
	if dots == 0 {
		pad = ".0.0"
	}
	if hasV {
		return "v" + num + pad + rest
	}
	return num + pad + rest
}

// defective keeps what a broken record still says: the normalized names of the packages it
// mentions, when a lenient decode finds them, so that Lookup can report those packages
// Unparseable.
func defective(b []byte, id, dir string, modified time.Time, why string) record {
	r := record{id: id, modified: modified, defect: why}
	var j struct {
		Affected []struct {
			Package osvPackage `json:"package"`
		} `json:"affected"`
	}
	if json.Unmarshal(b, &j) != nil {
		return r
	}
	eco := ecosystem(dir)
	var names []string
	for _, a := range j.Affected {
		if inEcosystem(a.Package.Ecosystem, dir) && a.Package.Name != "" {
			names = append(names, eco.NormalizeName(a.Package.Name))
		}
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		r.affected = append(r.affected, affected{pkg: n})
	}
	return r
}

// inEcosystem reports whether an affected package's ecosystem, such as "Maven" or
// "Maven:https://maven.google.com", is dir's. The OSV schema lets an ecosystem carry a suffix
// after a colon. A Maven advisory scoped to a repository other than Maven Central still applies
// here: decant's Maven packages may come from any upstream, and a block it should not have made
// is safer than an advisory dropped without a word.
func inEcosystem(eco, dir string) bool {
	suffix, ok := strings.CutPrefix(eco, dir)
	return ok && (suffix == "" || suffix[0] == ':')
}

// ecosystem returns the ecosystem whose OSV directory is dir.
func ecosystem(dir string) core.Ecosystem {
	for e, d := range dirs {
		if d == dir {
			return e
		}
	}
	return ""
}

// severity reads GitHub's database_specific.severity, which GHSA records carry. Every other
// record is Unrated.
func severity(raw json.RawMessage) core.Severity {
	var ds struct {
		Severity any `json:"severity"`
	}
	if json.Unmarshal(raw, &ds) != nil {
		return core.SeverityUnrated
	}
	s, _ := ds.Severity.(string)
	switch strings.ToUpper(s) {
	case "LOW":
		return core.SeverityLow
	case "MODERATE", "MEDIUM":
		return core.SeverityMedium
	case "HIGH":
		return core.SeverityHigh
	case "CRITICAL":
		return core.SeverityCritical
	}
	return core.SeverityUnrated
}

// setJSON is how osv_affected stores a VersionSet, in OSV's own words.
type setJSON struct {
	Exact  []string    `json:"versions,omitempty"`
	Ranges []rangeJSON `json:"ranges,omitempty"`
}

type rangeJSON struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

func appendJSONString(buf []byte, s string) ([]byte, error) {
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			b, err := json.Marshal(s)
			if err != nil {
				return buf, err
			}
			return append(buf, b...), nil
		}
	}
	buf = append(buf, '"')
	buf = append(buf, s...)
	buf = append(buf, '"')
	return buf, nil
}

func appendEncodedAliases(buf []byte, aliases []string) ([]byte, error) {
	buf = append(buf[:0], '[')
	for i, a := range aliases {
		if i > 0 {
			buf = append(buf, ',')
		}
		var err error
		if buf, err = appendJSONString(buf, a); err != nil {
			return buf, err
		}
	}
	buf = append(buf, ']')
	return buf, nil
}

func appendEncodedSet(buf []byte, s core.VersionSet) ([]byte, error) {
	buf = append(buf[:0], '{')
	wrote := false
	if len(s.Exact) > 0 {
		buf = append(buf, `"versions":[`...)
		for i, v := range s.Exact {
			if i > 0 {
				buf = append(buf, ',')
			}
			var err error
			if buf, err = appendJSONString(buf, v); err != nil {
				return buf, err
			}
		}
		buf = append(buf, ']')
		wrote = true
	}
	if len(s.Ranges) > 0 {
		if wrote {
			buf = append(buf, ',')
		}
		buf = append(buf, `"ranges":[`...)
		for i, r := range s.Ranges {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, '{')
			rf := false
			var err error
			if r.Introduced != "" {
				buf = append(buf, `"introduced":`...)
				if buf, err = appendJSONString(buf, r.Introduced); err != nil {
					return buf, err
				}
				rf = true
			}
			if r.Fixed != "" {
				if rf {
					buf = append(buf, ',')
				}
				buf = append(buf, `"fixed":`...)
				if buf, err = appendJSONString(buf, r.Fixed); err != nil {
					return buf, err
				}
				rf = true
			}
			if r.LastAffected != "" {
				if rf {
					buf = append(buf, ',')
				}
				buf = append(buf, `"last_affected":`...)
				if buf, err = appendJSONString(buf, r.LastAffected); err != nil {
					return buf, err
				}
			}
			buf = append(buf, '}')
		}
		buf = append(buf, ']')
	}
	buf = append(buf, '}')
	return buf, nil
}

func encodeSet(s core.VersionSet) (string, error) {
	var stackBuf [256]byte
	b, err := appendEncodedSet(stackBuf[:0], s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeSet(s string) (core.VersionSet, error) {
	var j setJSON
	if err := json.Unmarshal([]byte(s), &j); err != nil {
		return core.VersionSet{}, err
	}
	set := core.VersionSet{Exact: j.Exact}
	if len(j.Ranges) > 0 {
		set.Ranges = make([]core.VersionRange, len(j.Ranges))
		for i, r := range j.Ranges {
			set.Ranges[i] = core.VersionRange(r)
		}
	}
	return set, nil
}

var classNames = map[core.FindingClass]string{core.Malware: "malware", core.Vulnerability: "vulnerability"}

var severityNames = map[core.Severity]string{
	core.SeverityUnrated:  "unrated",
	core.SeverityLow:      "low",
	core.SeverityMedium:   "medium",
	core.SeverityHigh:     "high",
	core.SeverityCritical: "critical",
}

func parseClass(name string) (core.FindingClass, bool) {
	switch name {
	case "malware":
		return core.Malware, true
	case "vulnerability":
		return core.Vulnerability, true
	}
	return 0, false
}

func parseSeverity(name string) (core.Severity, bool) {
	switch name {
	case "unrated":
		return core.SeverityUnrated, true
	case "low":
		return core.SeverityLow, true
	case "medium":
		return core.SeverityMedium, true
	case "high":
		return core.SeverityHigh, true
	case "critical":
		return core.SeverityCritical, true
	}
	return 0, false
}
