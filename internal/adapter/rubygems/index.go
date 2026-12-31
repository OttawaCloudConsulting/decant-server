// SPDX-License-Identifier: AGPL-3.0-or-later

package rubygems

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type infoEntry struct {
	verIdx    uint32
	lineStart uint32
	lineEnd   uint32
	spEnd     uint32
	verEnd    uint32
}

type infoIndex struct {
	gem       string
	raw       []byte
	rawDigest [32]byte
	headerEnd int
	cleanRaw  bool
	allUnique bool
	entries   []infoEntry
	versions  []core.VersionRef
	// verTab is an immutable open-addressed hash table storing firstEntryIdx+1 into entries,
	// giving lock-free O(1) deduplication in parseInfo and O(1) version lookup in Locate.
	verTab []uint32
	// Reverse chains per version, allocated lazily only when a gem has multiple lines for the
	// same version (e.g. multi-platform gems).
	lastByVer   []uint32
	prevSameVer []uint32
}

// Index reads /info/<gem> and parses every version/platform line.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	return parseInfo(req.Package.Name, doc.Body, doc.Digest)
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

func hashBytes(b []byte) uint64 {
	const (
		prime1 = 11400714785074694791
		prime2 = 14029467366897019727
		prime3 = 1609587929392839161
	)
	h := uint64(len(b)) * prime1
	i := 0
	for ; i+4 <= len(b); i += 4 {
		v := uint64(b[i]) | uint64(b[i+1])<<8 | uint64(b[i+2])<<16 | uint64(b[i+3])<<24
		h ^= v * prime2
		h = (h<<27 | h>>37) * prime3
	}
	for ; i < len(b); i++ {
		h ^= uint64(b[i]) * prime2
		h = (h<<11 | h>>53) * prime1
	}
	h ^= h >> 33
	h *= prime2
	h ^= h >> 29
	return h
}

func hashString(s string) uint64 {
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

func parseInfo(gem string, body []byte, digest [32]byte) (*infoIndex, error) {
	if len(body) > math.MaxUint32 {
		return nil, fmt.Errorf("rubygems: /info/%s exceeds maximum size", gem)
	}
	idx := &infoIndex{
		gem:       gem,
		raw:       body,
		rawDigest: digest,
		cleanRaw:  true,
		allUnique: true,
	}

	// Scan for header separator line "---" (matches Gem::CompactIndexClient::Parser#lines).
	pos := 0
	bodyStart := 0
	for pos < len(body) {
		nl := bytes.IndexByte(body[pos:], '\n')
		var lineEnd, nextPos int
		if nl >= 0 {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			lineEnd = len(body)
			nextPos = len(body)
		}
		line := trimCR(body[pos:lineEnd])
		if len(line) == 3 && line[0] == '-' && line[1] == '-' && line[2] == '-' {
			idx.headerEnd = nextPos
			bodyStart = nextPos
			break
		}
		pos = nextPos
	}

	if bodyStart >= len(body) {
		return idx, nil
	}

	est := bytes.Count(body[bodyStart:], []byte{'\n'})
	if body[len(body)-1] != '\n' {
		est++
	}
	if est == 0 {
		return idx, nil
	}

	entries := make([]infoEntry, 0, est)
	tabSize := nextPow2(est * 2)
	verTab := make([]uint32, tabSize)
	mask := uint64(tabSize - 1)

	allUnique := true
	var lastByVer, prevSameVer []uint32
	numVersions := 0
	totalVerBytes := 0
	lastEntryIdx := -1

	for pos = bodyStart; pos < len(body); {
		nl := bytes.IndexByte(body[pos:], '\n')
		var lineEnd, nextPos int
		if nl >= 0 {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			lineEnd = len(body)
			nextPos = len(body)
		}
		trimmedEnd := lineEnd
		if trimmedEnd > pos && body[trimmedEnd-1] == '\r' {
			trimmedEnd--
		}
		if trimmedEnd == pos {
			idx.cleanRaw = false
			pos = nextPos
			continue
		}

		// Format: "<version>[-<platform>] [deps]|<reqs>"
		spRel := bytes.IndexByte(body[pos:trimmedEnd], ' ')
		if spRel <= 0 {
			return nil, fmt.Errorf("rubygems: malformed /info/%s line %q", gem, string(body[pos:trimmedEnd]))
		}
		spEnd := pos + spRel
		dashRel := bytes.IndexByte(body[pos:spEnd], '-')
		if dashRel == 0 {
			return nil, fmt.Errorf("rubygems: empty version in /info/%s line %q", gem, string(body[pos:trimmedEnd]))
		}
		verEnd := spEnd
		if dashRel > 0 {
			verEnd = pos + dashRel
		}
		verBytes := body[pos:verEnd]

		var verIdx uint32
		dup := false
		if lastEntryIdx >= 0 {
			le := &entries[lastEntryIdx]
			if bytes.Equal(body[le.lineStart:le.verEnd], verBytes) {
				verIdx = le.verIdx
				dup = true
			}
		}
		if !dup {
			slot := hashBytes(verBytes) & mask
			for {
				slotVal := verTab[slot]
				if slotVal == 0 {
					verIdx = uint32(numVersions)
					numVersions++
					totalVerBytes += len(verBytes)
					verTab[slot] = uint32(len(entries) + 1)
					break
				}
				fe := &entries[slotVal-1]
				if bytes.Equal(body[fe.lineStart:fe.verEnd], verBytes) {
					verIdx = fe.verIdx
					dup = true
					break
				}
				slot = (slot + 1) & mask
			}
		}

		curEntryIdx := len(entries)
		if dup {
			if allUnique {
				allUnique = false
				lastByVer = make([]uint32, numVersions, est)
				for j := range numVersions {
					lastByVer[j] = uint32(j)
				}
				prevSameVer = make([]uint32, curEntryIdx+1, est)
			} else {
				prevSameVer = append(prevSameVer, 0)
			}
			prevSameVer[curEntryIdx] = lastByVer[verIdx] + 1
			lastByVer[verIdx] = uint32(curEntryIdx)
		} else if !allUnique {
			lastByVer = append(lastByVer, uint32(curEntryIdx))
			prevSameVer = append(prevSameVer, 0)
		}

		entries = append(entries, infoEntry{
			verIdx:    verIdx,
			lineStart: uint32(pos),
			lineEnd:   uint32(nextPos),
			spEnd:     uint32(spEnd),
			verEnd:    uint32(verEnd),
		})
		lastEntryIdx = curEntryIdx
		pos = nextPos
	}

	versions := make([]core.VersionRef, numVersions)
	if numVersions > 0 {
		var sb strings.Builder
		sb.Grow(totalVerBytes)
		if allUnique {
			for i := range entries {
				e := &entries[i]
				sb.Write(body[e.lineStart:e.verEnd])
			}
			verStr := sb.String()
			off := 0
			for i := range entries {
				e := &entries[i]
				ln := int(e.verEnd - e.lineStart)
				versions[i].Version = verStr[off : off+ln]
				off += ln
			}
		} else {
			nextVer := uint32(0)
			for i := range entries {
				e := &entries[i]
				if e.verIdx == nextVer {
					sb.Write(body[e.lineStart:e.verEnd])
					nextVer++
				}
			}
			verStr := sb.String()
			off := 0
			nextVer = 0
			for i := range entries {
				e := &entries[i]
				if e.verIdx == nextVer {
					ln := int(e.verEnd - e.lineStart)
					versions[nextVer].Version = verStr[off : off+ln]
					off += ln
					nextVer++
				}
			}
		}
	}

	idx.allUnique = allUnique
	idx.entries = entries
	idx.versions = versions
	idx.verTab = verTab
	idx.lastByVer = lastByVer
	idx.prevSameVer = prevSameVer
	return idx, nil
}

func (idx *infoIndex) Versions() []core.VersionRef {
	return idx.versions
}

// UnchangedDigest returns the cached SHA-256 digest of the raw document when body aliases
// the exact unmodified bytes of the indexed document.
func (idx *infoIndex) UnchangedDigest(body []byte) ([32]byte, bool) {
	if idx.rawDigest == ([32]byte{}) || len(body) != len(idx.raw) {
		return [32]byte{}, false
	}
	if len(body) == 0 || &body[0] == &idx.raw[0] {
		return idx.rawDigest, true
	}
	return [32]byte{}, false
}

func (idx *infoIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	if len(idx.verTab) == 0 {
		return adapter.Located{}, false
	}
	s := string(key)
	const prefix = "gems/"
	const suffix = ".gem"
	minLen := len(prefix) + len(idx.gem) + 1 + len(suffix)
	if len(s) <= minLen || !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, suffix) {
		return adapter.Located{}, false
	}
	rest := s[len(prefix) : len(s)-len(suffix)]
	if !strings.HasPrefix(rest, idx.gem) || rest[len(idx.gem)] != '-' {
		return adapter.Located{}, false
	}
	middle := rest[len(idx.gem)+1:]
	ver, plat, hasDash := strings.Cut(middle, "-")
	if ver == "" {
		return adapter.Located{}, false
	}
	// gemFileName omits empty and "ruby" platforms, so "-ruby.gem" or "-.gem" never matches.
	if hasDash && (plat == "" || plat == "ruby") {
		return adapter.Located{}, false
	}

	mask := uint64(len(idx.verTab) - 1)
	slot := hashString(ver) & mask
	var firstEntryIdx uint32
	for {
		slotVal := idx.verTab[slot]
		if slotVal == 0 {
			return adapter.Located{}, false
		}
		fe := &idx.entries[slotVal-1]
		if int(fe.verEnd-fe.lineStart) == len(ver) && string(idx.raw[fe.lineStart:fe.verEnd]) == ver {
			firstEntryIdx = slotVal - 1
			break
		}
		slot = (slot + 1) & mask
	}

	var matched *infoEntry
	if idx.allUnique {
		e := &idx.entries[firstEntryIdx]
		if idx.platformMatches(e, plat, hasDash) {
			matched = e
		}
	} else {
		verIdx := idx.entries[firstEntryIdx].verIdx
		for eIdx := int(idx.lastByVer[verIdx]); ; {
			e := &idx.entries[eIdx]
			if idx.platformMatches(e, plat, hasDash) {
				matched = e
				break
			}
			prev := idx.prevSameVer[eIdx]
			if prev == 0 {
				break
			}
			eIdx = int(prev - 1)
		}
	}
	if matched == nil {
		return adapter.Located{}, false
	}

	end := int(matched.lineEnd)
	if end > int(matched.spEnd) && idx.raw[end-1] == '\n' {
		end--
	}
	if end > int(matched.spEnd) && idx.raw[end-1] == '\r' {
		end--
	}
	integrity := core.Integrity{Algorithm: core.HashNone}
	if int(matched.spEnd)+1 < end {
		lineRest := idx.raw[int(matched.spEnd)+1 : end]
		if pipe := bytes.IndexByte(lineRest, '|'); pipe >= 0 {
			if digest, ok := extractChecksum(lineRest[pipe+1:]); ok {
				integrity = core.Integrity{Algorithm: core.SHA256, Digest: digest}
			}
		}
	}

	return adapter.Located{
		Version:   idx.versions[matched.verIdx],
		Source:    core.UpstreamRef{Path: s},
		Integrity: integrity,
	}, true
}

func (idx *infoIndex) platformMatches(e *infoEntry, wantPlat string, hasDash bool) bool {
	if e.verEnd == e.spEnd {
		return !hasDash
	}
	// Entry has a '-' at e.verEnd, so platform bytes are raw[e.verEnd+1 : e.spEnd].
	ePlat := idx.raw[e.verEnd+1 : e.spEnd]
	if !hasDash {
		return len(ePlat) == 0 || (len(ePlat) == 4 && string(ePlat) == "ruby")
	}
	return len(ePlat) == len(wantPlat) && string(ePlat) == wantPlat
}

// Render omits withheld versions while leaving allowed version lines completely unchanged.
// It never forwards upstream ETag, Digest, or Repr-Digest headers.
func (idx *infoIndex) Render(view adapter.View) (core.Response, error) {
	withheld := view.Withheld
	if withheld == nil {
		return core.Response{}, errors.New("rubygems: Render needs View.Withheld")
	}
	if len(idx.versions) == 0 {
		return idx.renderAll(), nil
	}

	nVer := len(idx.versions)
	var stackKeep [64]uint64
	var keep []uint64
	words := (nVer + 63) >> 6
	if words <= len(stackKeep) {
		keep = stackKeep[:words]
	} else {
		keep = make([]uint64, words)
	}

	anyWithheld := false
	outSize := idx.headerEnd
	if idx.allUnique {
		for i := range nVer {
			if withheld(idx.versions[i]) {
				anyWithheld = true
				continue
			}
			keep[i>>6] |= uint64(1) << (uint(i) & 63)
			e := &idx.entries[i]
			outSize += int(e.lineEnd - e.lineStart)
		}
	} else {
		for i := range nVer {
			if withheld(idx.versions[i]) {
				anyWithheld = true
				continue
			}
			keep[i>>6] |= uint64(1) << (uint(i) & 63)
		}
		if anyWithheld {
			for i := range idx.entries {
				e := &idx.entries[i]
				if keep[e.verIdx>>6]&(uint64(1)<<(uint(e.verIdx)&63)) != 0 {
					outSize += int(e.lineEnd - e.lineStart)
				}
			}
		}
	}

	if !anyWithheld {
		return idx.renderAll(), nil
	}
	if outSize == idx.headerEnd {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
			Body:   idx.raw[:idx.headerEnd],
		}, nil
	}

	out := make([]byte, outSize)
	pos := copy(out, idx.raw[:idx.headerEnd])
	var runStart, runEnd uint32
	for i := range idx.entries {
		e := &idx.entries[i]
		if keep[e.verIdx>>6]&(uint64(1)<<(uint(e.verIdx)&63)) == 0 {
			if runEnd > runStart {
				pos += copy(out[pos:], idx.raw[runStart:runEnd])
				runStart, runEnd = 0, 0
			}
			continue
		}
		if runEnd == e.lineStart && runEnd > runStart {
			runEnd = e.lineEnd
		} else {
			if runEnd > runStart {
				pos += copy(out[pos:], idx.raw[runStart:runEnd])
			}
			runStart, runEnd = e.lineStart, e.lineEnd
		}
	}
	if runEnd > runStart {
		pos += copy(out[pos:], idx.raw[runStart:runEnd])
	}
	return core.Response{
		Status: 200,
		Header: headerTextPlainUTF8,
		Body:   out[:pos],
	}, nil
}

func (idx *infoIndex) renderAll() core.Response {
	if idx.cleanRaw {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
			Body:   idx.raw,
		}
	}
	size := idx.headerEnd
	for i := range idx.entries {
		e := &idx.entries[i]
		size += int(e.lineEnd - e.lineStart)
	}
	out := make([]byte, size)
	pos := copy(out, idx.raw[:idx.headerEnd])
	var runStart, runEnd uint32
	for i := range idx.entries {
		e := &idx.entries[i]
		if runEnd == e.lineStart && runEnd > runStart {
			runEnd = e.lineEnd
		} else {
			if runEnd > runStart {
				pos += copy(out[pos:], idx.raw[runStart:runEnd])
			}
			runStart, runEnd = e.lineStart, e.lineEnd
		}
	}
	if runEnd > runStart {
		pos += copy(out[pos:], idx.raw[runStart:runEnd])
	}
	return core.Response{
		Status: 200,
		Header: headerTextPlainUTF8,
		Body:   out[:pos],
	}
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

var checksumPrefix = []byte("checksum:")

func extractChecksum(reqs []byte) ([]byte, bool) {
	rem := reqs
	for len(rem) > 0 {
		var part []byte
		if comma := bytes.IndexByte(rem, ','); comma >= 0 {
			part, rem = rem[:comma], rem[comma+1:]
		} else {
			part, rem = rem, nil
		}
		if val, ok := bytes.CutPrefix(part, checksumPrefix); ok {
			if len(val) != sha256.Size*2 {
				return nil, false
			}
			dst := make([]byte, sha256.Size)
			if _, err := hex.Decode(dst, val); err != nil {
				return nil, false
			}
			return dst, true
		}
	}
	return nil, false
}
