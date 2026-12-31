// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const escapedMarker = ^uint32(0)

type indexLine struct {
	Name  string `json:"name"`
	Vers  string `json:"vers"`
	Cksum string `json:"cksum"`
}

// indexEntry holds pointer-free offsets into crateIndex.raw and crateIndex.versions so the
// entries slice is noscan for the Go GC. Escaped JSON lines store overrides in crateIndex.escaped.
type indexEntry struct {
	start    uint32
	end      uint32
	verIdx   uint32
	cksumOff uint32 // byte offset into raw (always 64 hex bytes), or escapedMarker
	nameOff  uint32 // byte offset into raw (nameLen bytes), or escapedMarker
	nameLen  uint32
}

type escapedEntry struct {
	name     string
	cksumHex string
}

type crateIndex struct {
	lowerCrate string
	raw        []byte
	cleanRaw   bool // true when raw consists solely of the parsed entries with no skipped blank lines
	hasDups    bool // true when multiple entries share a version string
	entries    []indexEntry
	versions   []core.VersionRef
	// tab is an open-addressed hash table storing (entryIdx+1) for O(1) Locate on crates
	// with > 64 entries. For smaller crates, Locate scans entries backwards without a map.
	tab        []uint32
	escaped    map[int]escapedEntry
	dlTemplate string // upstream config.json "dl", populated for Artifact requests
}

// Index parses a crate's sparse index NDJSON file. For Artifact requests whose version is
// listed in the index, it also reads upstream's config.json so Locate can build the download
// URL from its "dl" template.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	if req.Kind != adapter.Metadata && req.Kind != adapter.Artifact {
		return nil, fmt.Errorf("cargo: no index for request kind %d", req.Kind)
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	lowerCrate := req.Upstream.Path
	if i := strings.LastIndexByte(lowerCrate, '/'); i >= 0 {
		lowerCrate = lowerCrate[i+1:]
	}
	idx, err := parseCrateIndex(doc.Body, lowerCrate)
	if err != nil {
		return nil, fmt.Errorf("cargo: %s: %w", req.Upstream.Path, err)
	}
	if req.Kind == adapter.Artifact {
		// Only read upstream config.json when the requested artifact version exists in the index.
		if _, ok := idx.entryForKey(req.Artifact); ok {
			cfgDoc, err := src.Read(ctx, core.UpstreamRef{Path: "config.json"})
			if err != nil {
				return nil, fmt.Errorf("cargo: read upstream config.json: %w", err)
			}
			dl, err := parseUpstreamDL(cfgDoc.Body)
			if err != nil {
				return nil, fmt.Errorf("cargo: upstream config.json: %w", err)
			}
			idx.dlTemplate = dl
		}
	}
	return idx, nil
}

func nextPow2(n int) int {
	if n <= 16 {
		return 16
	}
	p := 16
	for p < n {
		p <<= 1
	}
	return p
}

func hashVersionBytes(s []byte) uint64 {
	const (
		prime1 = 11400714785074694791
		prime2 = 14029467366897019727
		prime3 = 1609587929392839161
	)
	h := uint64(len(s)) * prime1
	i := 0
	for ; i+4 <= len(s); i += 4 {
		v := uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24
		h ^= v * prime2
		h = (h<<27 | h>>37) * prime3
	}
	for ; i < len(s); i++ {
		h ^= uint64(s[i]) * prime2
		h = (h<<11 | h>>53) * prime1
	}
	h ^= h >> 33
	h *= prime2
	h ^= h >> 29
	return h
}

func hashVersionString(s string) uint64 {
	const (
		prime1 = 11400714785074694791
		prime2 = 14029467366897019727
		prime3 = 1609587929392839161
	)
	h := uint64(len(s)) * prime1
	i := 0
	for ; i+4 <= len(s); i += 4 {
		v := uint64(s[i]) | uint64(s[i+1])<<8 | uint64(s[i+2])<<16 | uint64(s[i+3])<<24
		h ^= v * prime2
		h = (h<<27 | h>>37) * prime3
	}
	for ; i < len(s); i++ {
		h ^= uint64(s[i]) * prime2
		h = (h<<11 | h>>53) * prime1
	}
	h ^= h >> 33
	h *= prime2
	h ^= h >> 29
	return h
}

// minValidIndexLineLen is a strict lower bound on the byte length of any valid Cargo index
// line: {"name":"a","vers":"a","cksum":"<64 hex>"} is at least 98 bytes.
const minValidIndexLineLen = 96

func countCandidateIndexLines(body []byte) int {
	n := 0
	for pos := 0; pos < len(body); {
		nl := bytes.IndexByte(body[pos:], '\n')
		var lineLen int
		if nl >= 0 {
			lineLen = nl
			pos += nl + 1
		} else {
			lineLen = len(body) - pos
			pos = len(body)
		}
		if lineLen >= minValidIndexLineLen {
			n++
		}
	}
	return n
}

func parseCrateIndex(body []byte, expectedLower string) (*crateIndex, error) {
	idx := &crateIndex{
		lowerCrate: expectedLower,
		raw:        body,
		cleanRaw:   true,
	}
	if len(body) == 0 {
		return idx, nil
	}
	if uint64(len(body)) >= uint64(escapedMarker) {
		return nil, errors.New("index document too large")
	}

	est := bytes.Count(body, []byte{'\n'})
	if body[len(body)-1] != '\n' {
		est++
	}
	if maxEst := len(body)/minValidIndexLineLen + 1; est > maxEst {
		est = countCandidateIndexLines(body)
	}
	if est < 1 {
		est = 1
	}

	idx.entries = make([]indexEntry, 0, est)

	tabSize := nextPow2(est * 2)
	var stackTab [128]uint32
	var tab []uint32
	var keepTab []uint32
	if tabSize <= len(stackTab) {
		tab = stackTab[:tabSize]
	} else {
		heapTab := make([]uint32, tabSize)
		tab = heapTab
		keepTab = heapTab
	}
	mask := uint64(tabSize - 1)

	var stackVerSpans [64][2]uint32
	var verSpans [][2]uint32
	if est <= len(stackVerSpans) {
		verSpans = stackVerSpans[:0]
	} else {
		verSpans = make([][2]uint32, 0, est)
	}

	var versBuf strings.Builder
	versBuf.Grow(est * 10)

	expectedValid := expectedLower != "" && isLowerCrateName(expectedLower)

	for pos := 0; pos < len(body); {
		lineStart := pos
		nl := bytes.IndexByte(body[pos:], '\n')
		var lineEnd, recEnd int
		if nl >= 0 {
			lineEnd = pos + nl
			recEnd = lineEnd + 1
			pos = recEnd
		} else {
			lineEnd = len(body)
			recEnd = lineEnd
			pos = len(body)
		}
		line := body[lineStart:lineEnd]
		if len(line) == 0 || (line[0] != '{' && len(bytes.TrimSpace(line)) == 0) {
			idx.cleanRaw = false
			continue
		}

		entryIdx := len(idx.entries)
		var (
			versBytes []byte
			versStr   string
			useStr    bool
			cksumOff  uint32
			nameOff   uint32
			nameLen   uint32
		)

		if ns, ne, vs, ve, cs, ce, ok := scanIndexLine(line); ok {
			nameBytes := line[ns:ne]
			if expectedValid {
				if string(nameBytes) != expectedLower && !equalFoldASCIILower(nameBytes, expectedLower) {
					if !isValidCrateNameBytes(nameBytes) {
						return nil, fmt.Errorf("invalid crate name %q", string(nameBytes))
					}
					return nil, fmt.Errorf("crate name %q does not match index path %q", string(nameBytes), expectedLower)
				}
			} else {
				if !isValidCrateNameBytes(nameBytes) {
					return nil, fmt.Errorf("invalid crate name %q", string(nameBytes))
				}
				if expectedLower != "" && !equalFoldASCIILower(nameBytes, expectedLower) {
					return nil, fmt.Errorf("crate name %q does not match index path %q", string(nameBytes), expectedLower)
				}
			}
			versBytes = line[vs:ve]
			if !validVersionPathBytes(versBytes) {
				return nil, fmt.Errorf("invalid crate version %q", string(versBytes))
			}
			cksumBytes := line[cs:ce]
			if !isValidSHA256HexBytes(cksumBytes) {
				return nil, fmt.Errorf("version %q has invalid sha256 cksum %q", string(versBytes), string(cksumBytes))
			}
			cksumOff = uint32(lineStart + cs)
			nameOff = uint32(lineStart + ns)
			nameLen = uint32(ne - ns)
		} else {
			meta, err := parseIndexLineFallback(line, expectedLower)
			if err != nil {
				return nil, err
			}
			versStr = meta.Vers
			useStr = true
			cksumOff = escapedMarker
			nameOff = escapedMarker
			if idx.escaped == nil {
				idx.escaped = make(map[int]escapedEntry, 4)
			}
			idx.escaped[entryIdx] = escapedEntry{
				name:     meta.Name,
				cksumHex: lowerASCII(meta.Cksum),
			}
		}

		var h uint64
		if useStr {
			h = hashVersionString(versStr)
		} else {
			h = hashVersionBytes(versBytes)
		}
		slot := h & mask
		dup := false
		var verIdx uint32
		curSlab := versBuf.String()
		for {
			prev := tab[slot]
			if prev == 0 {
				break
			}
			pvIdx := idx.entries[prev-1].verIdx
			sp := verSpans[pvIdx]
			existing := curSlab[sp[0]:sp[1]]
			var eq bool
			if useStr {
				eq = existing == versStr
			} else {
				eq = existing == string(versBytes)
			}
			if eq {
				dup = true
				verIdx = pvIdx
				break
			}
			slot = (slot + 1) & mask
		}
		if dup {
			idx.hasDups = true
		} else {
			verIdx = uint32(len(verSpans))
			vStart := uint32(versBuf.Len())
			if useStr {
				versBuf.WriteString(versStr)
			} else {
				versBuf.Write(versBytes)
			}
			vEnd := uint32(versBuf.Len())
			verSpans = append(verSpans, [2]uint32{vStart, vEnd})
		}
		// Always store the latest entry index for this version, matching byVers[vers] = entryIdx.
		tab[slot] = uint32(entryIdx + 1)
		idx.entries = append(idx.entries, indexEntry{
			start:    uint32(lineStart),
			end:      uint32(recEnd),
			verIdx:   verIdx,
			cksumOff: cksumOff,
			nameOff:  nameOff,
			nameLen:  nameLen,
		})
	}

	versSlab := versBuf.String()
	idx.versions = make([]core.VersionRef, len(verSpans))
	for i, sp := range verSpans {
		idx.versions[i] = core.VersionRef{Version: versSlab[sp[0]:sp[1]]}
	}
	if len(idx.entries) > 64 {
		idx.tab = keepTab
	}
	return idx, nil
}

//go:noinline
func parseIndexLineFallback(line []byte, expectedLower string) (indexLine, error) {
	var meta indexLine
	if err := json.Unmarshal(line, &meta); err != nil {
		return indexLine{}, fmt.Errorf("invalid index JSON line: %w", err)
	}
	if !isValidCrateName(meta.Name) {
		return indexLine{}, fmt.Errorf("invalid crate name %q", meta.Name)
	}
	if expectedLower != "" && lowerASCII(meta.Name) != expectedLower {
		return indexLine{}, fmt.Errorf("crate name %q does not match index path %q", meta.Name, expectedLower)
	}
	if !validVersionPath(meta.Vers) {
		return indexLine{}, fmt.Errorf("invalid crate version %q", meta.Vers)
	}
	if !isValidSHA256Hex(meta.Cksum) {
		return indexLine{}, fmt.Errorf("version %q has invalid sha256 cksum %q", meta.Vers, meta.Cksum)
	}
	return meta, nil
}

// scanIndexLine parses one compact or pretty-printed RFC 8259 JSON object line, extracting
// raw byte offsets of "name", "vers", and "cksum" when all strings in the line are unescaped
// ASCII. Any escape sequence, non-ASCII byte, duplicate or case-folded target key, missing
// target key, deep nesting, or syntax error returns ok=false so the caller falls back to
// encoding/json.Unmarshal.
func scanIndexLine(line []byte) (nameStart, nameEnd, versStart, versEnd, cksumStart, cksumEnd int, ok bool) {
	n := len(line)
	i := 0
	for i < n && jsonWSChar[line[i]] {
		i++
	}
	if i >= n || line[i] != '{' {
		return 0, 0, 0, 0, 0, 0, false
	}
	i++
	if i < n && line[i] <= ' ' {
		for i < n && jsonWSChar[line[i]] {
			i++
		}
	}
	if i >= n || line[i] == '}' {
		return 0, 0, 0, 0, 0, 0, false
	}

	var hasName, hasVers, hasCksum bool
	for {
		if i >= n || line[i] != '"' {
			return 0, 0, 0, 0, 0, 0, false
		}
		i++
		keyStart := i
		for i < n && simpleJSONStrChar[line[i]] {
			i++
		}
		if i >= n || line[i] != '"' {
			return 0, 0, 0, 0, 0, 0, false
		}
		keyEnd := i
		i++

		if i < n && line[i] <= ' ' {
			for i < n && jsonWSChar[line[i]] {
				i++
			}
		}
		if i >= n || line[i] != ':' {
			return 0, 0, 0, 0, 0, 0, false
		}
		i++
		if i < n && line[i] <= ' ' {
			for i < n && jsonWSChar[line[i]] {
				i++
			}
		}
		if i >= n {
			return 0, 0, 0, 0, 0, 0, false
		}

		key := line[keyStart:keyEnd]
		switch len(key) {
		case 4:
			if key[0] == 'n' && key[1] == 'a' && key[2] == 'm' && key[3] == 'e' {
				if hasName || line[i] != '"' {
					return 0, 0, 0, 0, 0, 0, false
				}
				i++
				nameStart = i
				for i < n && simpleJSONStrChar[line[i]] {
					i++
				}
				if i >= n || line[i] != '"' {
					return 0, 0, 0, 0, 0, 0, false
				}
				nameEnd = i
				i++
				hasName = true
			} else if key[0] == 'v' && key[1] == 'e' && key[2] == 'r' && key[3] == 's' {
				if hasVers || line[i] != '"' {
					return 0, 0, 0, 0, 0, 0, false
				}
				i++
				versStart = i
				for i < n && simpleJSONStrChar[line[i]] {
					i++
				}
				if i >= n || line[i] != '"' {
					return 0, 0, 0, 0, 0, 0, false
				}
				versEnd = i
				i++
				hasVers = true
			} else {
				if equalFoldASCIILower(key, "name") || equalFoldASCIILower(key, "vers") {
					return 0, 0, 0, 0, 0, 0, false
				}
				i, ok = skipJSONValue(line, i)
				if !ok {
					return 0, 0, 0, 0, 0, 0, false
				}
			}
		case 5:
			if key[0] == 'c' && key[1] == 'k' && key[2] == 's' && key[3] == 'u' && key[4] == 'm' {
				if hasCksum || line[i] != '"' {
					return 0, 0, 0, 0, 0, 0, false
				}
				i++
				cksumStart = i
				for i < n && simpleJSONStrChar[line[i]] {
					i++
				}
				if i >= n || line[i] != '"' {
					return 0, 0, 0, 0, 0, 0, false
				}
				cksumEnd = i
				i++
				hasCksum = true
			} else {
				if equalFoldASCIILower(key, "cksum") {
					return 0, 0, 0, 0, 0, 0, false
				}
				i, ok = skipJSONValue(line, i)
				if !ok {
					return 0, 0, 0, 0, 0, 0, false
				}
			}
		default:
			i, ok = skipJSONValue(line, i)
			if !ok {
				return 0, 0, 0, 0, 0, 0, false
			}
		}

		if i < n && line[i] <= ' ' {
			for i < n && jsonWSChar[line[i]] {
				i++
			}
		}
		if i >= n {
			return 0, 0, 0, 0, 0, 0, false
		}
		if line[i] == ',' {
			i++
			if i < n && line[i] <= ' ' {
				for i < n && jsonWSChar[line[i]] {
					i++
				}
			}
			continue
		}
		if line[i] == '}' {
			i++
			break
		}
		return 0, 0, 0, 0, 0, 0, false
	}

	if i < n && line[i] <= ' ' {
		for i < n && jsonWSChar[line[i]] {
			i++
		}
	}
	if i != n || !hasName || !hasVers || !hasCksum {
		return 0, 0, 0, 0, 0, 0, false
	}
	return nameStart, nameEnd, versStart, versEnd, cksumStart, cksumEnd, true
}

// skipJSONValue strictly validates and skips one RFC 8259 JSON value starting at line[i],
// returning ok=false on any string escape, non-ASCII byte, syntax error, or nesting depth > 32.
func skipJSONValue(line []byte, i int) (int, bool) {
	n := len(line)
	if i >= n {
		return 0, false
	}
	// Fast path for non-container primitives (yanked, pubtime, rust_version, links, v).
	switch line[i] {
	case '"':
		i++
		for i < n && simpleJSONStrChar[line[i]] {
			i++
		}
		if i >= n || line[i] != '"' {
			return 0, false
		}
		return i + 1, true
	case 'f':
		if i+5 <= n && line[i+1] == 'a' && line[i+2] == 'l' && line[i+3] == 's' && line[i+4] == 'e' {
			return i + 5, true
		}
		return 0, false
	case 't':
		if i+4 <= n && line[i+1] == 'r' && line[i+2] == 'u' && line[i+3] == 'e' {
			return i + 4, true
		}
		return 0, false
	case 'n':
		if i+4 <= n && line[i+1] == 'u' && line[i+2] == 'l' && line[i+3] == 'l' {
			return i + 4, true
		}
		return 0, false
	case '[', '{':
		// Handled by iterative container stack below.
	default:
		if line[i] == '-' || ('0' <= line[i] && line[i] <= '9') {
			return skipJSONNumber(line, i)
		}
		return 0, false
	}

	var stack [32]byte
	depth := 0
	wantValue := true
	for {
		if wantValue {
			if i >= n {
				return 0, false
			}
			c := line[i]
			switch c {
			case '"':
				i++
				for i+4 <= n && simpleJSONStrChar[line[i]] && simpleJSONStrChar[line[i+1]] && simpleJSONStrChar[line[i+2]] && simpleJSONStrChar[line[i+3]] {
					i += 4
				}
				for i < n && simpleJSONStrChar[line[i]] {
					i++
				}
				if i >= n || line[i] != '"' {
					return 0, false
				}
				i++
				wantValue = false
			case '[':
				if depth >= len(stack) {
					return 0, false
				}
				i++
				if i < n && line[i] <= ' ' {
					for i < n && jsonWSChar[line[i]] {
						i++
					}
				}
				if i >= n {
					return 0, false
				}
				if line[i] == ']' {
					i++
					wantValue = false
				} else {
					stack[depth] = '['
					depth++
				}
			case '{':
				if depth >= len(stack) {
					return 0, false
				}
				i++
				if i < n && line[i] <= ' ' {
					for i < n && jsonWSChar[line[i]] {
						i++
					}
				}
				if i >= n {
					return 0, false
				}
				if line[i] == '}' {
					i++
					wantValue = false
				} else {
					if line[i] != '"' {
						return 0, false
					}
					i++
					for i < n && simpleJSONStrChar[line[i]] {
						i++
					}
					if i >= n || line[i] != '"' {
						return 0, false
					}
					i++
					if i < n && line[i] <= ' ' {
						for i < n && jsonWSChar[line[i]] {
							i++
						}
					}
					if i >= n || line[i] != ':' {
						return 0, false
					}
					i++
					if i < n && line[i] <= ' ' {
						for i < n && jsonWSChar[line[i]] {
							i++
						}
					}
					stack[depth] = '{'
					depth++
				}
			case 'f':
				if i+5 > n || line[i+1] != 'a' || line[i+2] != 'l' || line[i+3] != 's' || line[i+4] != 'e' {
					return 0, false
				}
				i += 5
				wantValue = false
			case 't':
				if i+4 > n || line[i+1] != 'r' || line[i+2] != 'u' || line[i+3] != 'e' {
					return 0, false
				}
				i += 4
				wantValue = false
			case 'n':
				if i+4 > n || line[i+1] != 'u' || line[i+2] != 'l' || line[i+3] != 'l' {
					return 0, false
				}
				i += 4
				wantValue = false
			default:
				if c == '-' || ('0' <= c && c <= '9') {
					var ok bool
					i, ok = skipJSONNumber(line, i)
					if !ok {
						return 0, false
					}
					wantValue = false
				} else {
					return 0, false
				}
			}
			if wantValue {
				continue
			}
		}

		if depth == 0 {
			return i, true
		}
		if i < n && line[i] <= ' ' {
			for i < n && jsonWSChar[line[i]] {
				i++
			}
		}
		if i >= n {
			return 0, false
		}
		top := stack[depth-1]
		if line[i] == ',' {
			i++
			if i < n && line[i] <= ' ' {
				for i < n && jsonWSChar[line[i]] {
					i++
				}
			}
			if top == '{' {
				if i >= n || line[i] != '"' {
					return 0, false
				}
				i++
				for i < n && simpleJSONStrChar[line[i]] {
					i++
				}
				if i >= n || line[i] != '"' {
					return 0, false
				}
				i++
				if i < n && line[i] <= ' ' {
					for i < n && jsonWSChar[line[i]] {
						i++
					}
				}
				if i >= n || line[i] != ':' {
					return 0, false
				}
				i++
				if i < n && line[i] <= ' ' {
					for i < n && jsonWSChar[line[i]] {
						i++
					}
				}
			}
			wantValue = true
			continue
		}
		if (top == '[' && line[i] == ']') || (top == '{' && line[i] == '}') {
			i++
			depth--
			continue
		}
		return 0, false
	}
}

func skipJSONNumber(line []byte, i int) (int, bool) {
	n := len(line)
	if i < n && line[i] == '-' {
		i++
	}
	if i >= n {
		return 0, false
	}
	if line[i] == '0' {
		i++
		if i < n && '0' <= line[i] && line[i] <= '9' {
			return 0, false
		}
	} else if '1' <= line[i] && line[i] <= '9' {
		i++
		for i < n && '0' <= line[i] && line[i] <= '9' {
			i++
		}
	} else {
		return 0, false
	}
	if i < n && line[i] == '.' {
		i++
		if i >= n || line[i] < '0' || line[i] > '9' {
			return 0, false
		}
		for i < n && '0' <= line[i] && line[i] <= '9' {
			i++
		}
	}
	if i < n && (line[i] == 'e' || line[i] == 'E') {
		i++
		if i < n && (line[i] == '+' || line[i] == '-') {
			i++
		}
		if i >= n || line[i] < '0' || line[i] > '9' {
			return 0, false
		}
		for i < n && '0' <= line[i] && line[i] <= '9' {
			i++
		}
	}
	return i, true
}

func (x *crateIndex) Versions() []core.VersionRef {
	return x.versions
}

func (x *crateIndex) entryForKey(key core.ArtifactKey) (int, bool) {
	crate, ver, ok := strings.Cut(string(key), "/")
	if !ok || crate != x.lowerCrate {
		return -1, false
	}
	if len(x.tab) > 0 {
		mask := uint64(len(x.tab) - 1)
		slot := hashVersionString(ver) & mask
		for {
			idx := x.tab[slot]
			if idx == 0 {
				return -1, false
			}
			eIdx := int(idx - 1)
			if x.versions[x.entries[eIdx].verIdx].Version == ver {
				return eIdx, true
			}
			slot = (slot + 1) & mask
		}
	}
	for i := len(x.entries) - 1; i >= 0; i-- {
		if x.versions[x.entries[i].verIdx].Version == ver {
			return i, true
		}
	}
	return -1, false
}

func (x *crateIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	if x.dlTemplate == "" {
		return adapter.Located{}, false
	}
	entryIdx, ok := x.entryForKey(key)
	if !ok {
		return adapter.Located{}, false
	}
	e := x.entries[entryIdx]
	ver := x.versions[e.verIdx]

	var name string
	var cksumHex string
	digest := make([]byte, 32)
	if e.cksumOff == escapedMarker {
		esc := x.escaped[entryIdx]
		name = esc.name
		cksumHex = esc.cksumHex
		n, err := hex.Decode(digest, []byte(cksumHex))
		if err != nil || n != 32 {
			return adapter.Located{}, false
		}
	} else {
		nameBytes := x.raw[e.nameOff : e.nameOff+e.nameLen]
		if string(nameBytes) == x.lowerCrate {
			name = x.lowerCrate
		} else {
			name = string(nameBytes)
		}
		ckBytes := x.raw[e.cksumOff : e.cksumOff+64]
		n, err := hex.Decode(digest, ckBytes)
		if err != nil || n != 32 {
			return adapter.Located{}, false
		}
		if strings.Contains(x.dlTemplate, "{sha256-checksum}") {
			cksumHex = lowerASCII(string(ckBytes))
		}
	}

	dlURL, err := expandDL(x.dlTemplate, name, ver.Version, cksumHex)
	if err != nil {
		return adapter.Located{}, false
	}
	return adapter.Located{
		Version:   ver,
		Source:    core.UpstreamRef{Path: dlURL},
		Integrity: core.Integrity{Algorithm: core.SHA256, Digest: digest},
	}, true
}

type rawSpan struct {
	start uint32
	end   uint32
}

// Render removes withheld version lines and leaves every remaining line byte-for-byte
// unchanged (including yanked, cksum, features, and whitespace).
func (x *crateIndex) Render(view adapter.View) (core.Response, error) {
	if view.Withheld == nil {
		return core.Response{}, errors.New("cargo: Render needs View.Withheld")
	}
	if len(x.entries) == 0 {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
		}, nil
	}
	withheld := view.Withheld
	if x.cleanRaw {
		firstWithheld := -1
		if !x.hasDups {
			for i := range x.versions {
				if withheld(x.versions[i]) {
					firstWithheld = i
					break
				}
			}
		} else {
			for i := range x.entries {
				if withheld(x.versions[x.entries[i].verIdx]) {
					firstWithheld = i
					break
				}
			}
		}
		if firstWithheld < 0 {
			return core.Response{
				Status: 200,
				Header: headerTextPlainUTF8,
				Body:   x.raw[:len(x.raw):len(x.raw)],
			}, nil
		}
		return x.renderFiltered(firstWithheld, true, withheld), nil
	}
	return x.renderFiltered(0, false, withheld), nil
}

func (x *crateIndex) renderFiltered(firstWithheld int, cleanPrefix bool, withheld func(core.VersionRef) bool) core.Response {
	var stackSpans [128]rawSpan
	spans := stackSpans[:0]
	totalBytes := 0

	appendEntry := func(e indexEntry) {
		if n := len(spans); n > 0 && spans[n-1].end == e.start {
			spans[n-1].end = e.end
		} else {
			spans = append(spans, rawSpan{start: e.start, end: e.end})
		}
		totalBytes += int(e.end - e.start)
	}

	if cleanPrefix {
		if firstWithheld > 0 {
			end := x.entries[firstWithheld-1].end
			spans = append(spans, rawSpan{start: 0, end: end})
			totalBytes = int(end)
		}
		if !x.hasDups {
			for i := firstWithheld + 1; i < len(x.entries); i++ {
				if !withheld(x.versions[i]) {
					appendEntry(x.entries[i])
				}
			}
		} else {
			for i := firstWithheld + 1; i < len(x.entries); i++ {
				e := x.entries[i]
				if !withheld(x.versions[e.verIdx]) {
					appendEntry(e)
				}
			}
		}
	} else {
		for i := range x.entries {
			e := x.entries[i]
			if !withheld(x.versions[e.verIdx]) {
				appendEntry(e)
			}
		}
	}

	if len(spans) == 0 {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
		}
	}
	out := make([]byte, totalBytes)
	off := 0
	for _, sp := range spans {
		off += copy(out[off:], x.raw[sp.start:sp.end])
	}
	return core.Response{
		Status: 200,
		Header: headerTextPlainUTF8,
		Body:   out,
	}
}

func parseUpstreamDL(body []byte) (string, error) {
	var cfg struct {
		DL string `json:"dl"`
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return "", err
	}
	if cfg.DL == "" {
		return "", errors.New(`missing "dl" field`)
	}
	if !strings.HasPrefix(cfg.DL, "https://") && !strings.HasPrefix(cfg.DL, "http://") {
		return "", fmt.Errorf("dl %q must be an http or https URL", cfg.DL)
	}
	return cfg.DL, nil
}

// expandDL builds the upstream .crate download URL from upstream config.json's "dl" template,
// supporting all five Cargo markers ({crate}, {version}, {prefix}, {lowerprefix},
// {sha256-checksum}), or appending /{crate}/{version}/download when dl contains no markers.
func expandDL(dl, crate, version, cksum string) (string, error) {
	var res string
	if strings.IndexByte(dl, '{') < 0 {
		res = strings.TrimSuffix(dl, "/") + "/" + crate + "/" + version + "/download"
	} else {
		res = dl
		hasMarker := false
		if strings.Contains(res, "{crate}") {
			res = strings.ReplaceAll(res, "{crate}", crate)
			hasMarker = true
		}
		if strings.Contains(res, "{version}") {
			res = strings.ReplaceAll(res, "{version}", version)
			hasMarker = true
		}
		if strings.Contains(res, "{prefix}") {
			res = strings.ReplaceAll(res, "{prefix}", prefixPath(crate))
			hasMarker = true
		}
		if strings.Contains(res, "{lowerprefix}") {
			res = strings.ReplaceAll(res, "{lowerprefix}", prefixPath(lowerASCII(crate)))
			hasMarker = true
		}
		if strings.Contains(res, "{sha256-checksum}") {
			res = strings.ReplaceAll(res, "{sha256-checksum}", cksum)
			hasMarker = true
		}
		if !hasMarker {
			res = strings.TrimSuffix(res, "/") + "/" + crate + "/" + version + "/download"
		}
	}
	u, err := url.Parse(res)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid expanded dl URL %q", res)
	}
	return res, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if !hexChar[s[i]] {
			return false
		}
	}
	return true
}

func isValidSHA256HexBytes(b []byte) bool {
	if len(b) != 64 {
		return false
	}
	for _, c := range b {
		if !hexChar[c] {
			return false
		}
	}
	return true
}
