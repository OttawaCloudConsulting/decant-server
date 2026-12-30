// SPDX-License-Identifier: AGPL-3.0-or-later

package gomod

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const maxFastSemverComp = (1 << 20) - 1

func bitLen(n uint) int {
	l := 0
	for n > 0 {
		l++
		n >>= 1
	}
	return l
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

func hashVersion(s string) uint64 {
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

// Index reads upstream Go module proxy documents for list, latest, or zip requests.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	switch req.Variant {
	case variantList:
		return indexList(ctx, req, src)
	case variantLatest:
		return indexLatest(ctx, req, src)
	case variantZip:
		return indexZip(ctx, req, src)
	default:
		return nil, fmt.Errorf("gomod: unexpected variant %q", req.Variant)
	}
}

type infoDoc struct {
	Version string `json:"Version"`
}

// listIndex indexes /@v/list.
type listIndex struct {
	realMod    string
	escapedMod string
	raw        string
	cleanRaw   bool
	versions   []core.VersionRef
	// tab is an immutable open-addressed hash table storing index+1 into versions when
	// len(versions) > 32, enabling lock-free O(1) Locate without a map[string]struct{}.
	tab []uint32
}

func indexList(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	escapedMod, ok := strings.CutSuffix(req.Upstream.Path, "/@v/list")
	if !ok {
		return nil, fmt.Errorf("gomod: invalid list upstream path %q", req.Upstream.Path)
	}
	realMod, err := UnescapeBang(escapedMod)
	if err != nil {
		return nil, err
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	if len(doc.Body) == 0 {
		return &listIndex{realMod: realMod, escapedMod: escapedMod, cleanRaw: true}, nil
	}

	raw := string(doc.Body)
	est := bytes.Count(doc.Body, []byte{'\n'})
	cleanRaw := raw[len(raw)-1] == '\n'
	if !cleanRaw {
		est++
	}

	versions := make([]core.VersionRef, 0, est)
	tabSize := nextPow2(est * 2)
	var stackTab [64]uint32
	var tab []uint32
	var keepTab []uint32
	if tabSize <= len(stackTab) {
		tab = stackTab[:tabSize]
	} else {
		tab = make([]uint32, tabSize)
		keepTab = tab
	}
	mask := uint64(tabSize - 1)

	for pos := 0; pos < len(raw); {
		nl := strings.IndexByte(raw[pos:], '\n')
		var line string
		if nl >= 0 {
			line = raw[pos : pos+nl]
			pos += nl + 1
		} else {
			line = raw[pos:]
			pos = len(raw)
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
			cleanRaw = false
		}
		if len(line) == 0 {
			cleanRaw = false
			continue
		}
		slot := hashVersion(line) & mask
		dup := false
		for {
			idx := tab[slot]
			if idx == 0 {
				break
			}
			if versions[idx-1].Version == line {
				dup = true
				break
			}
			slot = (slot + 1) & mask
		}
		if dup {
			cleanRaw = false
			continue
		}
		tab[slot] = uint32(len(versions) + 1)
		versions = append(versions, core.VersionRef{Version: line})
	}

	return &listIndex{
		realMod:    realMod,
		escapedMod: escapedMod,
		raw:        raw,
		cleanRaw:   cleanRaw,
		versions:   versions,
		tab:        keepTab,
	}, nil
}

func (l *listIndex) Versions() []core.VersionRef { return l.versions }

func (l *listIndex) hasVersion(v string) bool {
	if len(l.tab) > 0 {
		mask := uint64(len(l.tab) - 1)
		slot := hashVersion(v) & mask
		for {
			idx := l.tab[slot]
			if idx == 0 {
				return false
			}
			if l.versions[idx-1].Version == v {
				return true
			}
			slot = (slot + 1) & mask
		}
	}
	for i := range l.versions {
		if l.versions[i].Version == v {
			return true
		}
	}
	return false
}

func (l *listIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	s := string(key)
	modLen := len(l.realMod)
	const mid = "/@v/"
	const suf = ".zip"
	if len(s) <= modLen+len(mid)+len(suf) || !strings.HasPrefix(s, l.realMod) || s[modLen:modLen+len(mid)] != mid || !strings.HasSuffix(s, suf) {
		return adapter.Located{}, false
	}
	v := s[modLen+len(mid) : len(s)-len(suf)]
	if !l.hasVersion(v) {
		return adapter.Located{}, false
	}
	return adapter.Located{
		Version:   core.VersionRef{Version: v},
		Source:    core.UpstreamRef{Path: l.escapedMod + "/@v/" + EscapeBang(v) + ".zip"},
		Integrity: core.Integrity{Algorithm: core.LocalSHA256},
	}, true
}

func (l *listIndex) Render(view adapter.View) (core.Response, error) {
	vs := l.versions
	if len(vs) == 0 {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
		}, nil
	}
	withheld := view.Withheld
	if l.cleanRaw {
		prefixEnd := 0
		for i := range vs {
			if withheld(vs[i]) {
				return l.renderFiltered(vs, i+1, prefixEnd, withheld), nil
			}
			prefixEnd += len(vs[i].Version) + 1
		}
		body := make([]byte, len(l.raw))
		copy(body, l.raw)
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
			Body:   body,
		}, nil
	}
	return l.renderFiltered(vs, 0, 0, withheld), nil
}

func (l *listIndex) renderFiltered(vs []core.VersionRef, startIdx, prefixEnd int, withheld func(core.VersionRef) bool) core.Response {
	var stackBuf [1280]byte
	sLen := 0
	var heapBuf []byte
	if prefixEnd > 0 {
		if prefixEnd <= len(stackBuf) {
			sLen = copy(stackBuf[:], l.raw[:prefixEnd])
		} else {
			heapBuf = make([]byte, prefixEnd, max(prefixEnd*2, len(l.raw)))
			copy(heapBuf, l.raw[:prefixEnd])
		}
	}
	for _, vr := range vs[startIdx:] {
		if withheld(vr) {
			continue
		}
		v := vr.Version
		need := len(v) + 1
		if heapBuf != nil {
			heapBuf = append(heapBuf, v...)
			heapBuf = append(heapBuf, '\n')
		} else if sLen+need <= len(stackBuf) {
			sLen += copy(stackBuf[sLen:], v)
			stackBuf[sLen] = '\n'
			sLen++
		} else {
			heapBuf = make([]byte, sLen, max(sLen*2+need, 4096))
			copy(heapBuf, stackBuf[:sLen])
			heapBuf = append(heapBuf, v...)
			heapBuf = append(heapBuf, '\n')
		}
	}
	if heapBuf != nil {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
			Body:   heapBuf,
		}
	}
	if sLen == 0 {
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
		}
	}
	body := make([]byte, sLen)
	copy(body, stackBuf[:sLen])
	return core.Response{
		Status: 200,
		Header: headerTextPlainUTF8,
		Body:   body,
	}
}

// latestIndex indexes /@latest. When /@v/list has versions, they are ordered by Go's @latest
// preference (releases before prereleases, newest first). When /@v/list is empty (no tags),
// upstream's /@latest document is read and passed through unchanged when its pseudo-version is
// allowed.
type latestIndex struct {
	versions []core.VersionRef
	// rawLatest is set only for no-tag modules whose /@v/list was empty, so Render passes
	// through upstream's /@latest JSON unchanged when allowed.
	rawLatest []byte
}

type latestEntry struct {
	key   uint64
	start uint32
	end   uint32
}

func indexLatest(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	escapedMod, ok := strings.CutSuffix(req.Upstream.Path, "/@latest")
	if !ok {
		return nil, fmt.Errorf("gomod: invalid latest upstream path %q", req.Upstream.Path)
	}
	listDoc, err := src.Read(ctx, core.UpstreamRef{Path: escapedMod + "/@v/list"})
	if err != nil {
		return nil, err
	}
	if len(listDoc.Body) > 0 {
		refs := parseAndSortLatest(listDoc.Body)
		if len(refs) > 0 {
			return &latestIndex{versions: refs}, nil
		}
	}

	// No tags in /@v/list: fall back to upstream /@latest (e.g., pseudo-version).
	latestDoc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	var info infoDoc
	if err := json.Unmarshal(latestDoc.Body, &info); err != nil || info.Version == "" {
		return nil, fmt.Errorf("gomod: invalid @latest document for %s", req.Package.Name)
	}
	return &latestIndex{
		versions:  []core.VersionRef{{Version: info.Version}},
		rawLatest: latestDoc.Body,
	}, nil
}

func (l *latestIndex) Versions() []core.VersionRef { return l.versions }

func (l *latestIndex) Locate(core.ArtifactKey) (adapter.Located, bool) {
	return adapter.Located{}, false
}

func (l *latestIndex) Render(view adapter.View) (core.Response, error) {
	for _, v := range l.versions {
		if view.Withheld(v) {
			continue
		}
		if l.rawLatest != nil {
			return core.Response{
				Status: 200,
				Header: headerJSON,
				Body:   slices.Clone(l.rawLatest),
			}, nil
		}
		b, err := marshalLatestVersion(v.Version)
		if err != nil {
			return core.Response{}, err
		}
		return core.Response{
			Status: 200,
			Header: headerJSON,
			Body:   b,
		}, nil
	}
	return core.Response{}, adapter.ErrAllWithheld
}

func marshalLatestVersion(v string) ([]byte, error) {
	for i := range len(v) {
		c := v[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return json.Marshal(infoDoc{Version: v})
		}
	}
	const prefix = `{"Version":"`
	b := make([]byte, len(prefix)+len(v)+2)
	copy(b, prefix)
	copy(b[len(prefix):], v)
	b[len(b)-2] = '"'
	b[len(b)-1] = '}'
	return b, nil
}

// zipIndex resolves a .zip artifact through its .info document (never through /@v/list),
// so pseudo-versions and +incompatible versions missing from the list are still decided and audited.
type zipIndex struct {
	key     core.ArtifactKey
	located adapter.Located
	version []core.VersionRef
}

func indexZip(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	var info infoDoc
	if err := json.Unmarshal(doc.Body, &info); err != nil || info.Version == "" {
		return nil, fmt.Errorf("gomod: invalid .info document at %q", req.Upstream.Path)
	}
	zipPath, ok := strings.CutSuffix(req.Upstream.Path, ".info")
	if !ok {
		return nil, fmt.Errorf("gomod: invalid .info path %q", req.Upstream.Path)
	}
	// Verify the .info document's version matches the requested artifact key.
	if _, verZip, ok := strings.Cut(string(req.Artifact), "/@v/"); ok {
		reqVer := strings.TrimSuffix(verZip, ".zip")
		if info.Version != reqVer {
			return nil, fmt.Errorf("gomod: .info version %q does not match requested %q", info.Version, reqVer)
		}
	}
	vref := core.VersionRef{Version: info.Version}
	return &zipIndex{
		key: req.Artifact,
		located: adapter.Located{
			Version:   vref,
			Source:    core.UpstreamRef{Path: zipPath + ".zip"},
			Integrity: core.Integrity{Algorithm: core.LocalSHA256},
		},
		version: []core.VersionRef{vref},
	}, nil
}

func (z *zipIndex) Versions() []core.VersionRef { return z.version }

func (z *zipIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	if key != z.key {
		return adapter.Located{}, false
	}
	return z.located, true
}

func (z *zipIndex) Render(adapter.View) (core.Response, error) {
	return core.Response{}, fmt.Errorf("gomod: Render called on artifact index")
}

// parseAndSortLatest parses, deduplicates, and orders /@v/list in Go's @latest preference:
// valid releases before valid prereleases, newest semver first within each class,
// with any unparseable strings placed last and ties broken deterministically.
func parseAndSortLatest(body []byte) []core.VersionRef {
	raw := string(body)
	if len(raw) > math.MaxUint32 {
		return parseAndSortLatestSlow(raw)
	}
	est := bytes.Count(body, []byte{'\n'})
	if raw[len(raw)-1] != '\n' {
		est++
	}

	tabSize := nextPow2(est * 2)
	var stackTab [64]uint32
	var tab []uint32
	if tabSize <= len(stackTab) {
		tab = stackTab[:tabSize]
	} else {
		tab = make([]uint32, tabSize)
	}
	mask := uint64(tabSize - 1)

	var stackEntries [64]latestEntry
	var entries []latestEntry
	if est <= len(stackEntries) {
		entries = stackEntries[:0]
	} else {
		entries = make([]latestEntry, 0, est)
	}

	hasOverflow := false
	for pos := 0; pos < len(raw); {
		lineStart := pos
		nl := strings.IndexByte(raw[pos:], '\n')
		var lineEnd int
		if nl >= 0 {
			lineEnd = pos + nl
			pos = lineEnd + 1
		} else {
			lineEnd = len(raw)
			pos = len(raw)
		}
		if lineEnd > lineStart && raw[lineEnd-1] == '\r' {
			lineEnd--
		}
		if lineEnd == lineStart {
			continue
		}
		line := raw[lineStart:lineEnd]
		slot := hashVersion(line) & mask
		dup := false
		for {
			idx := tab[slot]
			if idx == 0 {
				break
			}
			prev := entries[idx-1]
			if raw[prev.start:prev.end] == line {
				dup = true
				break
			}
			slot = (slot + 1) & mask
		}
		if dup {
			continue
		}
		var key uint64
		if gv, ok := vercmp.ParseGo(line); ok {
			maj, min, pat, big := gv.MajorMinorPatch()
			var class uint64
			if gv.HasPrerelease() {
				class = 1
			}
			if !big && maj <= maxFastSemverComp && min <= maxFastSemverComp && pat <= maxFastSemverComp {
				key = (class << 62) |
					((maxFastSemverComp - maj) << 41) |
					((maxFastSemverComp - min) << 21) |
					((maxFastSemverComp - pat) << 1)
				if class == 0 && strings.HasSuffix(line, "+incompatible") {
					key |= 1
				}
			} else {
				hasOverflow = true
				key = class << 62
			}
		} else {
			key = 2 << 62
		}
		tab[slot] = uint32(len(entries) + 1)
		entries = append(entries, latestEntry{key: key, start: uint32(lineStart), end: uint32(lineEnd)})
	}

	if len(entries) == 0 {
		return nil
	}
	if !hasOverflow {
		sortLatestFast(entries, raw)
	} else {
		slices.SortFunc(entries, func(a, b latestEntry) int {
			ac, bc := a.key>>62, b.key>>62
			if ac != bc {
				return cmp.Compare(ac, bc)
			}
			return compareLatestGeneral(raw[a.start:a.end], raw[b.start:b.end], ac)
		})
	}

	refs := make([]core.VersionRef, len(entries))
	for i, e := range entries {
		refs[i] = core.VersionRef{Version: raw[e.start:e.end]}
	}
	return refs
}

// sortLatestFast sorts entries by ascending key (breaking rare key ties via compareLatestTie)
// without indirect comparator closure calls.
func sortLatestFast(a []latestEntry, raw string) {
	if len(a) <= 1 {
		return
	}
	// Fast path for already-sorted or strictly-reversed lists (common for upstream /@v/list).
	asc, desc := true, true
	for i := 1; i < len(a); i++ {
		if a[i-1].key >= a[i].key {
			asc = false
		}
		if a[i-1].key <= a[i].key {
			desc = false
		}
		if !asc && !desc {
			break
		}
	}
	if asc {
		return
	}
	if desc {
		slices.Reverse(a)
		return
	}
	qsortLatestFast(a, raw, 0, len(a)-1, 2*bitLen(uint(len(a))))
}

func lessLatestFast(a, b latestEntry, raw string) bool {
	if a.key != b.key {
		return a.key < b.key
	}
	return compareLatestTie(raw[a.start:a.end], raw[b.start:b.end], a.key>>62) < 0
}

func qsortLatestFast(a []latestEntry, raw string, lo, hi, depth int) {
	for hi-lo >= 16 {
		if depth == 0 {
			heapsortLatestFast(a[lo:hi+1], raw)
			return
		}
		depth--
		// Median-of-three pivot selection.
		mid := lo + (hi-lo)>>1
		if lessLatestFast(a[mid], a[lo], raw) {
			a[lo], a[mid] = a[mid], a[lo]
		}
		if lessLatestFast(a[hi], a[lo], raw) {
			a[lo], a[hi] = a[hi], a[lo]
		}
		if lessLatestFast(a[hi], a[mid], raw) {
			a[mid], a[hi] = a[hi], a[mid]
		}
		pivot := a[mid]
		i, j := lo, hi
		for {
			for a[i].key < pivot.key || (a[i].key == pivot.key && lessLatestFast(a[i], pivot, raw)) {
				i++
			}
			for pivot.key < a[j].key || (pivot.key == a[j].key && lessLatestFast(pivot, a[j], raw)) {
				j--
			}
			if i >= j {
				break
			}
			a[i], a[j] = a[j], a[i]
			i++
			j--
		}
		if j-lo < hi-j {
			qsortLatestFast(a, raw, lo, j, depth)
			lo = j + 1
		} else {
			qsortLatestFast(a, raw, j+1, hi, depth)
			hi = j
		}
	}
	// Insertion sort for small subarrays.
	for i := lo + 1; i <= hi; i++ {
		cur := a[i]
		j := i - 1
		for j >= lo && (cur.key < a[j].key || (cur.key == a[j].key && lessLatestFast(cur, a[j], raw))) {
			a[j+1] = a[j]
			j--
		}
		a[j+1] = cur
	}
}

func heapsortLatestFast(a []latestEntry, raw string) {
	n := len(a)
	for i := n/2 - 1; i >= 0; i-- {
		siftDownLatestFast(a, raw, i, n)
	}
	for i := n - 1; i > 0; i-- {
		a[0], a[i] = a[i], a[0]
		siftDownLatestFast(a, raw, 0, i)
	}
}

func siftDownLatestFast(a []latestEntry, raw string, root, hi int) {
	for {
		child := 2*root + 1
		if child >= hi {
			break
		}
		if child+1 < hi && lessLatestFast(a[child], a[child+1], raw) {
			child++
		}
		if !lessLatestFast(a[root], a[child], raw) {
			return
		}
		a[root], a[child] = a[child], a[root]
		root = child
	}
}

func compareLatestTie(aRaw, bRaw string, class uint64) int {
	if class == 1 {
		pa, _ := vercmp.ParseGo(aRaw)
		pb, _ := vercmp.ParseGo(bRaw)
		if c := vercmp.CompareGo(pb, pa); c != 0 {
			return c
		}
		aInc := strings.HasSuffix(aRaw, "+incompatible")
		bInc := strings.HasSuffix(bRaw, "+incompatible")
		if aInc != bInc {
			if !aInc {
				return -1
			}
			return 1
		}
	}
	return cmp.Compare(bRaw, aRaw)
}

func compareLatestGeneral(aRaw, bRaw string, class uint64) int {
	if class == 2 {
		return cmp.Compare(bRaw, aRaw)
	}
	pa, _ := vercmp.ParseGo(aRaw)
	pb, _ := vercmp.ParseGo(bRaw)
	if c := vercmp.CompareGo(pb, pa); c != 0 {
		return c
	}
	aInc := strings.HasSuffix(aRaw, "+incompatible")
	bInc := strings.HasSuffix(bRaw, "+incompatible")
	if aInc != bInc {
		if !aInc {
			return -1
		}
		return 1
	}
	return cmp.Compare(bRaw, aRaw)
}

func parseAndSortLatestSlow(raw string) []core.VersionRef {
	type slowEntry struct {
		raw      string
		parsed   vercmp.GoVersion
		valid    bool
		isPrerel bool
		incompat bool
	}
	seen := map[string]struct{}{}
	var entries []slowEntry
	for pos := 0; pos < len(raw); {
		nl := strings.IndexByte(raw[pos:], '\n')
		var line string
		if nl >= 0 {
			line = raw[pos : pos+nl]
			pos += nl + 1
		} else {
			line = raw[pos:]
			pos = len(raw)
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		pv, ok := vercmp.ParseGo(line)
		entries = append(entries, slowEntry{
			raw:      line,
			parsed:   pv,
			valid:    ok,
			isPrerel: ok && pv.HasPrerelease(),
			incompat: strings.HasSuffix(line, "+incompatible"),
		})
	}
	slices.SortFunc(entries, func(a, b slowEntry) int {
		if a.valid != b.valid {
			if a.valid {
				return -1
			}
			return 1
		}
		if !a.valid {
			return cmp.Compare(b.raw, a.raw)
		}
		if a.isPrerel != b.isPrerel {
			if !a.isPrerel {
				return -1
			}
			return 1
		}
		if c := vercmp.CompareGo(b.parsed, a.parsed); c != 0 {
			return c
		}
		if a.incompat != b.incompat {
			if !a.incompat {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.raw, a.raw)
	})
	refs := make([]core.VersionRef, len(entries))
	for i, e := range entries {
		refs[i] = core.VersionRef{Version: e.raw}
	}
	return refs
}
