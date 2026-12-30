// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// rubyGemsComparer parses and orders RubyGems versions exactly as Ruby's Gem::Version does
// (without accepting empty or whitespace-padded strings as version 0).
//
// Do not use deps.dev/util/semver's RubyGems system: it treats "1.0.0.a.0.1" as equal to
// "1.0.0.a" and orders "1.0.0.RC1" after "1.0.0.a", whereas Ruby does neither.
type rubyGemsComparer struct{}

type rubySeg struct {
	isStr bool
	num   uint64
	big   string // non-empty canonical decimal digits (no leading zeros) when numeric value > uint64
	str   string // ASCII letters when isStr == true
}

func (s rubySeg) isZero() bool {
	return !s.isStr && s.big == "" && s.num == 0
}

type rubyGemsVersion struct {
	raw            string
	n0, n1, n2, n3 uint64
	segs           []rubySeg
	simple         bool
}

// packKey encodes pure-numeric versions with <= 4 canonical segments all < 65536 into a
// single order-preserving uint64. A packed version can never compare equal to a non-packed
// version (which has a segment >= 65536, a non-zero 5th+ segment, a bigint, or letters).
func (v *rubyGemsVersion) packKey() (uint64, bool) {
	if v.simple && (v.n0|v.n1|v.n2|v.n3) < 65536 {
		return (v.n0 << 48) | (v.n1 << 32) | (v.n2 << 16) | v.n3, true
	}
	return 0, false
}

// RubyGemsVersion is a parsed RubyGems version that can be stored by value.
type RubyGemsVersion struct {
	v rubyGemsVersion
}

// ParseRubyGems parses a RubyGems version string by value.
func ParseRubyGems(s string) (RubyGemsVersion, bool) {
	var v RubyGemsVersion
	if !parseRubyGemsInto(s, &v.v) {
		return RubyGemsVersion{}, false
	}
	return v, true
}

// CompareRubyGems orders two RubyGemsVersion values identically to Version.Compare.
func CompareRubyGems(a, b RubyGemsVersion) int {
	return compareRubyGems(&a.v, &b.v)
}

func (rubyGemsComparer) Parse(s string) (Version, error) {
	var v rubyGemsVersion
	if !parseRubyGemsInto(s, &v) {
		return nil, fmt.Errorf("%w: rubygems: %q", ErrInvalid, s)
	}
	return &v, nil
}

func (v *rubyGemsVersion) Compare(other Version) (int, error) {
	w, ok := other.(*rubyGemsVersion)
	if !ok {
		return 0, fmt.Errorf("%w: rubygems and %T", ErrIncomparable, other)
	}
	return compareRubyGems(v, w), nil
}

func (v *rubyGemsVersion) String() string { return v.raw }

func isASCIIAlpha(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isDigit(c) || isASCIIAlpha(c)
}

// validRubyGemsSyntax checks Gem::Version::VERSION_PATTERN without surrounding whitespace
// or empty string:
//
//	^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$
func validRubyGemsSyntax(s string) (hasDash, hasAlpha bool, ok bool) {
	n := len(s)
	if n == 0 || !isDigit(s[0]) {
		return false, false, false
	}
	i := 0
	for i < n && isDigit(s[i]) {
		i++
	}
	for i < n && s[i] == '.' {
		i++
		start := i
		for i < n && isASCIIAlnum(s[i]) {
			if isASCIIAlpha(s[i]) {
				hasAlpha = true
			}
			i++
		}
		if i == start {
			return false, false, false
		}
	}
	if i == n {
		return false, hasAlpha, true
	}
	if s[i] != '-' {
		return false, false, false
	}
	hasDash = true
	hasAlpha = true // '-' becomes ".pre.", which contains letters
	i++
	start := i
	for i < n && (isASCIIAlnum(s[i]) || s[i] == '-') {
		i++
	}
	if i == start {
		return false, false, false
	}
	for i < n && s[i] == '.' {
		i++
		start = i
		for i < n && (isASCIIAlnum(s[i]) || s[i] == '-') {
			i++
		}
		if i == start {
			return false, false, false
		}
	}
	return hasDash, hasAlpha, i == n
}

// parseRubyGemsInto parses s into dst matching Ruby's Gem::Version#canonical_segments.
// Pure-numeric versions with at most 4 non-zero canonical segments (each <= 19 significant
// digits) take a single-pass, zero-allocation fast path.
func parseRubyGemsInto(s string, dst *rubyGemsVersion) bool {
	n := len(s)
	if n == 0 || !isDigit(s[0]) {
		return false
	}

	// Fast path: pure numeric [0-9]+(\.[0-9]+)* with <= 4 non-zero segments and <= 19 digits each.
	var n0, n1, n2, n3 uint64
	segIdx := 0
	i := 0
	for {
		// Skip leading zeros in this numeric segment.
		for i < n && s[i] == '0' {
			i++
		}
		var val uint64
		digits := 0
		for i < n && isDigit(s[i]) {
			digits++
			if digits > 19 {
				return parseRubyGemsGeneral(s, dst)
			}
			val = val*10 + uint64(s[i]-'0')
			i++
		}
		if i < n {
			c := s[i]
			if c != '.' {
				if isASCIIAlpha(c) || c == '-' {
					return parseRubyGemsGeneral(s, dst)
				}
				return false
			}
		}
		switch segIdx {
		case 0:
			n0 = val
		case 1:
			n1 = val
		case 2:
			n2 = val
		case 3:
			n3 = val
		default:
			if val != 0 {
				return parseRubyGemsGeneral(s, dst)
			}
		}
		segIdx++
		if i == n {
			*dst = rubyGemsVersion{
				raw:    s,
				n0:     n0,
				n1:     n1,
				n2:     n2,
				n3:     n3,
				simple: true,
			}
			return true
		}
		// Advance past '.'.
		i++
		if i == n {
			return false
		}
		if !isDigit(s[i]) {
			if isASCIIAlpha(s[i]) {
				return parseRubyGemsGeneral(s, dst)
			}
			return false
		}
	}
}

func parseRubyGemsGeneral(s string, dst *rubyGemsVersion) bool {
	hasDash, hasAlpha, ok := validRubyGemsSyntax(s)
	if !ok {
		return false
	}

	// Build working bytes with '-' replaced by ".pre." (matching Ruby's @version.gsub!("-", ".pre.")).
	var stack [128]byte
	var work []byte
	if !hasDash {
		if len(s) <= len(stack) {
			work = stack[:len(s)]
		} else {
			work = make([]byte, len(s))
		}
		copy(work, s)
	} else {
		dashes := strings.Count(s, "-")
		need := len(s) + dashes*4 // each '-' (1) -> ".pre." (5)
		if need <= len(stack) {
			work = stack[:0]
		} else {
			work = make([]byte, 0, need)
		}
		for i := range len(s) {
			if s[i] == '-' {
				work = append(work, '.', 'p', 'r', 'e', '.')
			} else {
				work = append(work, s[i])
			}
		}
	}

	// Step 1: Ruby's canonical_version = @version.sub(/(?<=[a-zA-Z.])[.0]+\z/, "")
	// Find the longest suffix consisting only of '.' and '0', then advance until its
	// preceding byte is '.' or ASCII letter (matching the leftmost lookbehind match).
	if len(work) > 1 {
		sufStart := len(work)
		for sufStart > 0 && (work[sufStart-1] == '0' || work[sufStart-1] == '.') {
			sufStart--
		}
		for pos := max(1, sufStart); pos < len(work); pos++ {
			prev := work[pos-1]
			if prev == '.' || isASCIIAlpha(prev) {
				work = work[:pos]
				break
			}
		}
	}

	// Step 2: Ruby's canonical_version.sub!(/(?<=\.|\A)[0.]+(?=[a-zA-Z])/, "") if prerelease?
	// Remove the first run of '0'/'.' that begins at start or after '.' and is immediately
	// followed by an ASCII letter.
	delStart := len(work)
	delLen := 0
	if hasAlpha {
		for i := 0; i < len(work); i++ {
			if i > 0 && work[i-1] != '.' {
				continue
			}
			if work[i] != '0' && work[i] != '.' {
				continue
			}
			j := i
			for j < len(work) && (work[j] == '0' || work[j] == '.') {
				j++
			}
			if j < len(work) && isASCIIAlpha(work[j]) {
				delStart = i
				delLen = j - i
				work = append(work[:i], work[j:]...)
				break
			}
		}
	}

	// Step 3: Ruby's partition_segments: scan(/\d+|[a-z]+/i).
	segs := make([]rubySeg, 0, 6)
	for i := 0; i < len(work); {
		c := work[i]
		if c == '.' {
			i++
			continue
		}
		if isDigit(c) {
			j := i
			for j < len(work) && isDigit(work[j]) {
				j++
			}
			segs = append(segs, parseRubyNumSeg(work[i:j], s, hasDash, i, delStart, delLen))
			i = j
			continue
		}
		j := i
		for j < len(work) && isASCIIAlpha(work[j]) {
			j++
		}
		var str string
		if !hasDash {
			if i < delStart {
				str = s[i:j]
			} else {
				str = s[i+delLen : j+delLen]
			}
		} else if j-i == 3 && work[i] == 'p' && work[i+1] == 'r' && work[i+2] == 'e' {
			str = "pre"
		} else {
			str = string(work[i:j])
		}
		segs = append(segs, rubySeg{isStr: true, str: str})
		i = j
	}
	*dst = rubyGemsVersion{raw: s, segs: segs}
	return true
}

func parseRubyNumSeg(digits []byte, orig string, hasDash bool, workOff, delStart, delLen int) rubySeg {
	i := 0
	for i < len(digits) && digits[i] == '0' {
		i++
	}
	digits = digits[i:]
	if len(digits) == 0 {
		return rubySeg{}
	}
	// Up to 19 decimal digits always fit in uint64 without overflow.
	if len(digits) <= 19 {
		var n uint64
		for _, c := range digits {
			n = n*10 + uint64(c-'0')
		}
		return rubySeg{num: n}
	}
	if !hasDash {
		start := workOff + i
		if start >= delStart {
			start += delLen
		}
		return rubySeg{big: orig[start : start+len(digits)]}
	}
	return rubySeg{big: string(digits)}
}

func compareRubySeg(a, b rubySeg) int {
	switch {
	case a.isStr && b.isStr:
		return strings.Compare(a.str, b.str)
	case a.isStr:
		return -1
	case b.isStr:
		return 1
	}
	// Both numeric.
	if a.big == "" && b.big == "" {
		return cmp.Compare(a.num, b.num)
	}
	if a.big != "" && b.big != "" {
		return compareNumericStrings(a.big, b.big)
	}
	// One is big (>= 10^19 > max 19-digit uint64) and the other fits in <= 19 digits.
	if a.big != "" {
		return 1
	}
	return -1
}

// compareRubyGems implements Ruby's Gem::Version#<=> on canonical_segments.
func compareRubyGems(v, w *rubyGemsVersion) int {
	if !v.simple || !w.simple {
		return compareRubyGemsSlow(v, w)
	}
	if v.n0 != w.n0 {
		if v.n0 < w.n0 {
			return -1
		}
		return 1
	}
	if v.n1 != w.n1 {
		if v.n1 < w.n1 {
			return -1
		}
		return 1
	}
	if v.n2 != w.n2 {
		if v.n2 < w.n2 {
			return -1
		}
		return 1
	}
	if v.n3 != w.n3 {
		if v.n3 < w.n3 {
			return -1
		}
		return 1
	}
	return 0
}

func compareRubyGemsSlow(v, w *rubyGemsVersion) int {
	if v.simple {
		return compareRubySimpleToGeneral(v, w)
	}
	if w.simple {
		return -compareRubySimpleToGeneral(w, v)
	}
	a, b := v.segs, w.segs
	limit := min(len(a), len(b))
	for i := range limit {
		if c := compareRubySeg(a[i], b[i]); c != 0 {
			return c
		}
	}
	if len(a) < len(b) {
		for i := limit; i < len(b); i++ {
			if b[i].isStr {
				return 1
			}
			if !b[i].isZero() {
				return -1
			}
		}
		return 0
	}
	for i := limit; i < len(a); i++ {
		if a[i].isStr {
			return -1
		}
		if !a[i].isZero() {
			return 1
		}
	}
	return 0
}

func compareRubySimpleToGeneral(v, w *rubyGemsVersion) int {
	b := w.segs
	for i := range b {
		var vn uint64
		switch i {
		case 0:
			vn = v.n0
		case 1:
			vn = v.n1
		case 2:
			vn = v.n2
		case 3:
			vn = v.n3
		}
		bs := b[i]
		if bs.isStr {
			return 1
		}
		if bs.big != "" {
			return -1
		}
		if vn != bs.num {
			if vn < bs.num {
				return -1
			}
			return 1
		}
	}
	switch len(b) {
	case 0:
		if v.n0|v.n1|v.n2|v.n3 != 0 {
			return 1
		}
	case 1:
		if v.n1|v.n2|v.n3 != 0 {
			return 1
		}
	case 2:
		if v.n2|v.n3 != 0 {
			return 1
		}
	case 3:
		if v.n3 != 0 {
			return 1
		}
	}
	return 0
}

type rubyMaskKey struct {
	packed uint64
	v      *rubyGemsVersion // nil when packed holds the canonical 4x16-bit key
}

type rubyMaskVal struct {
	at    uint64
	after uint64
}

// rubyMaskTable is an elementary-interval sweep-line index for RubyGems MatcherSets with
// <= 64 sets and no broken bounds. It reduces matching against arbitrary combinations of
// exact versions and overlapping/left-open/bounded ranges to a single O(log K) binary search
// over deduplicated boundary points, avoiding linear span scans when long-lived spans
// (e.g. introduced: 0) defeat prefixMax pruning.
type rubyMaskTable struct {
	beforeFirst uint64
	keys        []rubyMaskKey
	vals        []rubyMaskVal
}

const (
	rubySweepEnter uint8 = iota
	rubySweepLeaveBefore
	rubySweepLeaveAfter
)

type rubySweepEvent struct {
	pos    uint32
	setIdx uint8
	kind   uint8
}

func buildRubyMaskTable(ms *MatcherSet) *rubyMaskTable {
	pts := make([]*rubyGemsVersion, 0, len(ms.leftOpen)+len(ms.rightOpen)+2*len(ms.spans)+min(len(ms.exact), 64))
	var prevExact *rubyGemsVersion
	for _, item := range ms.exact {
		v := item.v.(*rubyGemsVersion)
		if prevExact == nil || compareRubyGems(prevExact, v) != 0 {
			pts = append(pts, v)
			prevExact = v
		}
	}
	for _, s := range ms.leftOpen {
		pts = append(pts, s.hi.v.(*rubyGemsVersion))
	}
	for _, s := range ms.rightOpen {
		pts = append(pts, s.lo.v.(*rubyGemsVersion))
	}
	for _, s := range ms.spans {
		pts = append(pts, s.lo.v.(*rubyGemsVersion), s.hi.v.(*rubyGemsVersion))
	}
	if len(pts) == 0 {
		return &rubyMaskTable{beforeFirst: ms.unboundedMask}
	}

	slices.SortFunc(pts, compareRubyGems)
	uniq := pts[:0]
	for _, v := range pts {
		if len(uniq) == 0 || compareRubyGems(uniq[len(uniq)-1], v) != 0 {
			uniq = append(uniq, v)
		}
	}
	kCount := len(uniq)
	keys := make([]rubyMaskKey, kCount)
	vals := make([]rubyMaskVal, kCount)
	for i, v := range uniq {
		if p, ok := v.packKey(); ok {
			keys[i] = rubyMaskKey{packed: p}
		} else {
			keys[i] = rubyMaskKey{v: v}
		}
	}

	findIdx := func(target *rubyGemsVersion) int {
		lo, hi := 0, kCount
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareRubyGems(uniq[mid], target)
			if c < 0 {
				lo = mid + 1
			} else if c > 0 {
				hi = mid
			} else {
				return mid
			}
		}
		return lo
	}

	exactAt := make([]uint64, kCount)
	u := 0
	for _, item := range ms.exact {
		v := item.v.(*rubyGemsVersion)
		for compareRubyGems(uniq[u], v) < 0 {
			u++
		}
		exactAt[u] |= uint64(1) << item.setIdx
	}

	events := make([]rubySweepEvent, 0, len(ms.leftOpen)+len(ms.rightOpen)+2*len(ms.spans))
	var active [64]int32
	var curMask uint64

	for _, s := range ms.leftOpen {
		g := s.setIdx
		if active[g] == 0 {
			curMask |= uint64(1) << g
		}
		active[g]++
		hiIdx := findIdx(s.hi.v.(*rubyGemsVersion))
		kind := rubySweepLeaveBefore
		if s.closed {
			kind = rubySweepLeaveAfter
		}
		events = append(events, rubySweepEvent{pos: uint32(hiIdx), setIdx: uint8(g), kind: kind})
	}
	for _, s := range ms.rightOpen {
		loIdx := findIdx(s.lo.v.(*rubyGemsVersion))
		events = append(events, rubySweepEvent{pos: uint32(loIdx), setIdx: uint8(s.setIdx), kind: rubySweepEnter})
	}
	for _, s := range ms.spans {
		loIdx := findIdx(s.lo.v.(*rubyGemsVersion))
		hiIdx := findIdx(s.hi.v.(*rubyGemsVersion))
		if loIdx > hiIdx || (loIdx == hiIdx && !s.closed) {
			continue
		}
		events = append(events, rubySweepEvent{pos: uint32(loIdx), setIdx: uint8(s.setIdx), kind: rubySweepEnter})
		kind := rubySweepLeaveBefore
		if s.closed {
			kind = rubySweepLeaveAfter
		}
		events = append(events, rubySweepEvent{pos: uint32(hiIdx), setIdx: uint8(s.setIdx), kind: kind})
	}

	slices.SortFunc(events, func(a, b rubySweepEvent) int {
		if a.pos != b.pos {
			return cmp.Compare(a.pos, b.pos)
		}
		return cmp.Compare(a.kind, b.kind)
	})

	beforeFirst := curMask | ms.unboundedMask
	ei := 0
	for j := range kCount {
		for ei < len(events) && int(events[ei].pos) == j && events[ei].kind < rubySweepLeaveAfter {
			ev := events[ei]
			if ev.kind == rubySweepEnter {
				if active[ev.setIdx] == 0 {
					curMask |= uint64(1) << ev.setIdx
				}
				active[ev.setIdx]++
			} else {
				active[ev.setIdx]--
				if active[ev.setIdx] == 0 {
					curMask &^= uint64(1) << ev.setIdx
				}
			}
			ei++
		}
		vals[j].at = curMask | exactAt[j] | ms.unboundedMask
		for ei < len(events) && int(events[ei].pos) == j {
			ev := events[ei]
			active[ev.setIdx]--
			if active[ev.setIdx] == 0 {
				curMask &^= uint64(1) << ev.setIdx
			}
			ei++
		}
		vals[j].after = curMask | ms.unboundedMask
	}

	return &rubyMaskTable{
		beforeFirst: beforeFirst,
		keys:        keys,
		vals:        vals,
	}
}

func (t *rubyMaskTable) matchMask(rv *rubyGemsVersion, exactErrMask uint64) (inMask, openMask uint64) {
	keys := t.keys
	if len(keys) == 0 {
		inMask = t.beforeFirst
		return inMask, exactErrMask &^ inMask
	}
	lo, hi := 0, len(keys)
	if p, ok := rv.packKey(); ok {
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			k := keys[mid]
			if k.v == nil {
				if p < k.packed {
					hi = mid
				} else if p > k.packed {
					lo = mid + 1
				} else {
					inMask = t.vals[mid].at
					return inMask, exactErrMask &^ inMask
				}
			} else {
				c := compareRubyGems(rv, k.v)
				if c < 0 {
					hi = mid
				} else if c > 0 {
					lo = mid + 1
				} else {
					inMask = t.vals[mid].at
					return inMask, exactErrMask &^ inMask
				}
			}
		}
	} else {
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			k := keys[mid]
			var c int
			if k.v == nil {
				tmp := rubyGemsVersion{
					n0:     k.packed >> 48,
					n1:     (k.packed >> 32) & 0xffff,
					n2:     (k.packed >> 16) & 0xffff,
					n3:     k.packed & 0xffff,
					simple: true,
				}
				c = compareRubyGems(rv, &tmp)
			} else {
				c = compareRubyGems(rv, k.v)
			}
			if c < 0 {
				hi = mid
			} else if c > 0 {
				lo = mid + 1
			} else {
				inMask = t.vals[mid].at
				return inMask, exactErrMask &^ inMask
			}
		}
	}
	if lo == 0 {
		inMask = t.beforeFirst
	} else {
		inMask = t.vals[lo-1].after
	}
	return inMask, exactErrMask &^ inMask
}
