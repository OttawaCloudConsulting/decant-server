// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"math/bits"
	"regexp"
	"slices"
	"strings"
)

// composerComparer parses and orders PHP Composer versions exactly as composer/semver
// (Composer\Semver\VersionParser::normalize + Comparator::compare / PHP version_compare)
// does for non-branch versions.
//
// We intentionally do not use deps.dev/util/semver's Composer system, which orders RC before
// alpha, patch before release, and rejects unhyphenated modifiers such as 1.0.0RC1.
type composerComparer struct{}

// Token kinds ordered strictly according to PHP's php_version_compare special-form ranking:
// unknown < dev < alpha < beta < RC < end-of-version < numeric < patch.
const (
	compTokUnknown uint8 = iota
	compTokDev
	compTokAlpha
	compTokBeta
	compTokRC
	compTokEnd
	compTokNum
	compTokPatch
)

type composerTok struct {
	kind uint8
	num  uint64
	big  string // non-empty only when the numeric value exceeds 19 digits (leading zeros stripped)
}

type composerVersion struct {
	raw     string
	nums    [8]uint64
	kinds   [8]uint8
	nToks   uint8
	classic bool // true iff extra == nil && !hasBig && nToks >= 4 && kinds[0..3] are compTokNum
	hasBig  bool
	extra   []composerTok // non-nil only when >8 tokens or any token has a >19-digit integer
}

// composerKey is a cache-compact (40-byte) key for sorted binary search tables in MatcherSet.
// When full == nil, the version is a pure 4-part classic numeric version (c0.c1.c2.c3).
type composerKey struct {
	c0, c1, c2, c3 uint64
	full           *composerVersion
}

func makeComposerKey(v *composerVersion) composerKey {
	if v.classic && v.nToks == 4 {
		return composerKey{c0: v.nums[0], c1: v.nums[1], c2: v.nums[2], c3: v.nums[3]}
	}
	return composerKey{full: v}
}

func (composerComparer) Parse(s string) (Version, error) {
	v := new(composerVersion)
	if !parseComposerInto(s, v) {
		return nil, fmt.Errorf("%w: composer: %q", ErrInvalid, s)
	}
	return v, nil
}

func (v *composerVersion) Compare(other Version) (int, error) {
	w, ok := other.(*composerVersion)
	if !ok {
		return 0, fmt.Errorf("%w: composer and %T", ErrIncomparable, other)
	}
	return compareComposer(v, w), nil
}

func (v *composerVersion) String() string { return v.raw }

func (v *composerVersion) resetTokens() {
	v.nToks = 0
	v.classic = false
	v.hasBig = false
	v.extra = nil
}

func (v *composerVersion) spillToExtra() {
	n := int(v.nToks)
	v.extra = make([]composerTok, n, n+4)
	for i := range n {
		v.extra[i] = composerTok{kind: v.kinds[i], num: v.nums[i]}
	}
	v.classic = false
}

func (v *composerVersion) appendTok(kind uint8, num uint64) {
	if v.extra != nil {
		v.extra = append(v.extra, composerTok{kind: kind, num: num})
		return
	}
	if int(v.nToks) < len(v.kinds) {
		i := v.nToks
		v.kinds[i] = kind
		v.nums[i] = num
		v.nToks = i + 1
		return
	}
	v.spillToExtra()
	v.extra = append(v.extra, composerTok{kind: kind, num: num})
}

func (v *composerVersion) appendBigNum(digits string) {
	if v.extra == nil {
		v.spillToExtra()
	}
	v.hasBig = true
	v.classic = false
	v.extra = append(v.extra, composerTok{kind: compTokNum, big: digits})
}

var (
	// Date/calver pattern from Composer\Semver\VersionParser::normalize (anchored, case-insensitive).
	composerDateRe = regexp.MustCompile(`(?i)^v?(\d{4}(?:[.:-]?\d{2}){1,6}(?:[.:-]?\d{1,3}){0,2})([._-]?(?:(?:stable|beta|b|RC|alpha|a|patch|pl|p)(?:(?:[.-]?\d+)*)?)?(?:[.-]?dev)?)$`)
)

// parseComposerInto parses a Composer version string into dst, storing up to 8 tokens inline
// without heap allocation. Non-numeric dev branches (dev-master, master, trunk, default),
// aliases ("a as b"), stability flags ("@beta"), and strings with whitespace are rejected
// because they cannot be totally ordered against numeric versions.
func parseComposerInto(raw string, dst *composerVersion) bool {
	if len(raw) == 0 {
		return false
	}
	plus := -1
	for i := range len(raw) {
		c := raw[i]
		if c <= ' ' || c == ',' || c == '@' || c == 0x7f {
			return false
		}
		if c == '+' && plus < 0 {
			plus = i
		}
	}
	s := raw
	// Reject non-numeric branch names and default branch aliases.
	if len(s) >= 4 && (s[0] == 'd' || s[0] == 'D') && strings.EqualFold(s[:4], "dev-") {
		return false
	}
	if s == "master" || s == "trunk" || s == "default" {
		return false
	}
	// Strip build metadata (+[^\s]+). Composer requires non-empty prefix without '+' or ','
	// and non-empty suffix without whitespace (whitespace and ',' already rejected above).
	if plus >= 0 {
		if plus == 0 || plus+1 >= len(s) {
			return false
		}
		s = s[:plus]
	}

	dst.raw = raw
	dst.resetTokens()

	// Branch 1: Classic 1..4-part version ^v?(\d{1,5})(\.\d+)?(\.\d+)?(\.\d+)?<modifier>$
	if parseComposerClassic(s, dst) {
		return true
	}

	// Branch 2: Date / calver version.
	dst.resetTokens()
	if parseComposerDate(s, dst) {
		return true
	}

	// Branch 3: Numeric branch ending in [.-]?dev (e.g. 8.x-dev, 2024.92.x-dev, v1.0.x-dev).
	dst.resetTokens()
	return parseComposerNumericBranch(s, dst)
}

func appendComposerNum(dst *composerVersion, digits string) {
	// Strip leading zeros for canonical numeric comparison.
	i := 0
	for i < len(digits) && digits[i] == '0' {
		i++
	}
	trimmed := digits[i:]
	if len(trimmed) == 0 {
		dst.appendTok(compTokNum, 0)
		return
	}
	if len(trimmed) <= 19 {
		var n uint64
		for j := range len(trimmed) {
			n = n*10 + uint64(trimmed[j]-'0')
		}
		dst.appendTok(compTokNum, n)
		return
	}
	dst.appendBigNum(trimmed)
}

func parseComposerClassic(s string, dst *composerVersion) bool {
	i := 0
	if i < len(s) && (s[i] == 'v' || s[i] == 'V') {
		i++
	}
	// First component: 1 to 5 digits (always fits in uint64).
	start := i
	var n0 uint64
	for i < len(s) && isDigit(s[i]) && i-start < 5 {
		n0 = n0*10 + uint64(s[i]-'0')
		i++
	}
	if i == start {
		return false
	}
	// If a 6th digit follows immediately, this cannot match \d{1,5} + (\.\d+)* + modifier
	// because modifier cannot begin with a digit.
	if i < len(s) && isDigit(s[i]) {
		return false
	}
	dst.kinds[0] = compTokNum
	dst.nums[0] = n0
	dst.nToks = 1

	parts := 1
	for parts < 4 && i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		i++
		pStart := i
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		appendComposerNum(dst, s[pStart:i])
		parts++
	}
	for parts < 4 {
		dst.appendTok(compTokNum, 0)
		parts++
	}
	if dst.extra == nil && !dst.hasBig {
		dst.classic = true
	}
	if i == len(s) {
		return true
	}
	return parseComposerModifier(s[i:], dst)
}

func parseComposerDate(s string, dst *composerVersion) bool {
	// Quick pre-check: must start with optional v/V followed by 4 digits.
	i := 0
	if i < len(s) && (s[i] == 'v' || s[i] == 'V') {
		i++
	}
	if i+4 > len(s) || !isDigit(s[i]) || !isDigit(s[i+1]) || !isDigit(s[i+2]) || !isDigit(s[i+3]) {
		return false
	}
	m := composerDateRe.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	coreStr, modStr := m[1], m[2]
	// VersionParser replaces every non-digit in the matched date with '.' and splits on '.'.
	j := 0
	for j < len(coreStr) {
		if !isDigit(coreStr[j]) {
			j++
			continue
		}
		start := j
		for j < len(coreStr) && isDigit(coreStr[j]) {
			j++
		}
		appendComposerNum(dst, coreStr[start:j])
	}
	if !parseComposerModifier(modStr, dst) {
		return false
	}
	if dst.extra == nil && !dst.hasBig && dst.nToks >= 4 &&
		dst.kinds[0] == compTokNum && dst.kinds[1] == compTokNum &&
		dst.kinds[2] == compTokNum && dst.kinds[3] == compTokNum {
		dst.classic = true
	}
	return true
}

func parseComposerNumericBranch(s string, dst *composerVersion) bool {
	// Must end with [.-]?dev (case-insensitive).
	if len(s) < 4 || !strings.EqualFold(s[len(s)-3:], "dev") {
		return false
	}
	base := s[:len(s)-3]
	if len(base) > 0 && (base[len(base)-1] == '.' || base[len(base)-1] == '-') {
		base = base[:len(base)-1]
	}
	if len(base) == 0 {
		return false
	}
	// VersionParser::normalizeBranch: ^v?(\d+)(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?(\.(?:\d+|[xX*]))?$
	i := 0
	if base[i] == 'v' || base[i] == 'V' {
		i++
	}
	start := i
	for i < len(base) && isDigit(base[i]) {
		i++
	}
	if i == start {
		return false
	}
	appendComposerNum(dst, base[start:i])
	parts := 1
	for i < len(base) {
		if parts >= 4 || base[i] != '.' || i+1 >= len(base) {
			return false
		}
		i++
		if base[i] == 'x' || base[i] == 'X' || base[i] == '*' {
			dst.appendTok(compTokNum, 9999999)
			i++
			parts++
			continue
		}
		pStart := i
		for i < len(base) && isDigit(base[i]) {
			i++
		}
		if i == pStart {
			return false
		}
		appendComposerNum(dst, base[pStart:i])
		parts++
	}
	for parts < 4 {
		dst.appendTok(compTokNum, 9999999)
		parts++
	}
	dst.appendTok(compTokDev, 0)
	if dst.extra == nil && !dst.hasBig {
		dst.classic = true
	}
	return true
}

// parseComposerModifier matches:
//
//	[._-]?(?:(stable|beta|b|RC|alpha|a|patch|pl|p)((?:[.-]?\d+)*)?)?([.-]?dev)?$
//
// case-insensitively, appending the normalized stability, numeric, and dev tokens to dst.
func parseComposerModifier(rem string, dst *composerVersion) bool {
	if len(rem) == 0 {
		return true
	}
	i := 0
	if rem[i] == '.' || rem[i] == '_' || rem[i] == '-' {
		i++
	}
	if i == len(rem) {
		return true
	}

	var stabKind uint8
	exactLowerStable := false
	hasStab := false

	switch {
	case hasPrefixFold(rem[i:], "stable"):
		hasStab = true
		if rem[i:i+6] == "stable" {
			exactLowerStable = true
		} else {
			stabKind = compTokUnknown
		}
		i += 6
	case hasPrefixFold(rem[i:], "alpha"):
		hasStab = true
		stabKind = compTokAlpha
		i += 5
	case hasPrefixFold(rem[i:], "beta"):
		hasStab = true
		stabKind = compTokBeta
		i += 4
	case hasPrefixFold(rem[i:], "patch"):
		hasStab = true
		stabKind = compTokPatch
		i += 5
	case hasPrefixFold(rem[i:], "rc"):
		hasStab = true
		stabKind = compTokRC
		i += 2
	case hasPrefixFold(rem[i:], "pl"):
		hasStab = true
		stabKind = compTokPatch
		i += 2
	case rem[i] == 'a' || rem[i] == 'A':
		hasStab = true
		stabKind = compTokAlpha
		i++
	case rem[i] == 'b' || rem[i] == 'B':
		hasStab = true
		stabKind = compTokBeta
		i++
	case rem[i] == 'p' || rem[i] == 'P':
		hasStab = true
		stabKind = compTokPatch
		i++
	}

	if hasStab {
		if !exactLowerStable {
			dst.appendTok(stabKind, 0)
		}
		// Consume ((?:[.-]?\d+)*)
		for i < len(rem) {
			j := i
			if rem[j] == '.' || rem[j] == '-' {
				j++
			}
			if j >= len(rem) || !isDigit(rem[j]) {
				break
			}
			numStart := j
			for j < len(rem) && isDigit(rem[j]) {
				j++
			}
			if !exactLowerStable {
				appendComposerNum(dst, rem[numStart:j])
			}
			i = j
		}
	}

	// Consume optional ([.-]?dev) at end of string.
	if i < len(rem) {
		j := i
		if rem[j] == '.' || rem[j] == '-' {
			j++
		}
		if len(rem)-j == 3 && strings.EqualFold(rem[j:], "dev") {
			if !exactLowerStable {
				dst.appendTok(compTokDev, 0)
			}
			i = len(rem)
		}
	}

	return i == len(rem)
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func compareComposer(a, b *composerVersion) int {
	if a.classic && b.classic {
		if a.nums[0] != b.nums[0] {
			if a.nums[0] < b.nums[0] {
				return -1
			}
			return 1
		}
		if a.nums[1] != b.nums[1] {
			if a.nums[1] < b.nums[1] {
				return -1
			}
			return 1
		}
		if a.nums[2] != b.nums[2] {
			if a.nums[2] < b.nums[2] {
				return -1
			}
			return 1
		}
		if a.nums[3] != b.nums[3] {
			if a.nums[3] < b.nums[3] {
				return -1
			}
			return 1
		}
		na, nb := a.nToks, b.nToks
		if na == 4 && nb == 4 {
			return 0
		}
		n := max(na, nb)
		for i := uint8(4); i < n; i++ {
			ka, kb := compTokEnd, compTokEnd
			if i < na {
				ka = a.kinds[i]
			}
			if i < nb {
				kb = b.kinds[i]
			}
			if ka != kb {
				if ka < kb {
					return -1
				}
				return 1
			}
			if ka == compTokNum {
				va, vb := a.nums[i], b.nums[i]
				if va != vb {
					if va < vb {
						return -1
					}
					return 1
				}
			}
		}
		return 0
	}
	return compareComposerSlow(a, b)
}

func compareComposerKey(a *composerVersion, k *composerKey) int {
	if k.full != nil {
		return compareComposer(a, k.full)
	}
	if a.classic {
		if a.nums[0] != k.c0 {
			if a.nums[0] < k.c0 {
				return -1
			}
			return 1
		}
		if a.nums[1] != k.c1 {
			if a.nums[1] < k.c1 {
				return -1
			}
			return 1
		}
		if a.nums[2] != k.c2 {
			if a.nums[2] < k.c2 {
				return -1
			}
			return 1
		}
		if a.nums[3] != k.c3 {
			if a.nums[3] < k.c3 {
				return -1
			}
			return 1
		}
		if a.nToks == 4 {
			return 0
		}
		if a.kinds[4] < compTokEnd {
			return -1
		}
		return 1
	}
	var kv composerVersion
	kv.classic = true
	kv.nToks = 4
	kv.kinds[0], kv.kinds[1], kv.kinds[2], kv.kinds[3] = compTokNum, compTokNum, compTokNum, compTokNum
	kv.nums[0], kv.nums[1], kv.nums[2], kv.nums[3] = k.c0, k.c1, k.c2, k.c3
	return compareComposerSlow(a, &kv)
}

func (v *composerVersion) tokLen() int {
	if v.extra != nil {
		return len(v.extra)
	}
	return int(v.nToks)
}

func (v *composerVersion) tokAt(i int) composerTok {
	if v.extra != nil {
		if i < len(v.extra) {
			return v.extra[i]
		}
		return composerTok{kind: compTokEnd}
	}
	if i < int(v.nToks) {
		return composerTok{kind: v.kinds[i], num: v.nums[i]}
	}
	return composerTok{kind: compTokEnd}
}

func compareComposerSlow(a, b *composerVersion) int {
	na, nb := a.tokLen(), b.tokLen()
	n := max(na, nb)
	for i := range n {
		ta, tb := a.tokAt(i), b.tokAt(i)
		if ta.kind != tb.kind {
			if ta.kind < tb.kind {
				return -1
			}
			return 1
		}
		if ta.kind == compTokNum {
			if c := compareComposerNum(ta, tb); c != 0 {
				return c
			}
		}
	}
	return 0
}

func compareComposerNum(a, b composerTok) int {
	if a.big == "" && b.big == "" {
		if a.num < b.num {
			return -1
		}
		if a.num > b.num {
			return 1
		}
		return 0
	}
	if a.big == "" {
		return -1 // any >19-digit canonical number is larger than any <=19-digit number
	}
	if b.big == "" {
		return 1
	}
	if len(a.big) != len(b.big) {
		return cmp.Compare(len(a.big), len(b.big))
	}
	return strings.Compare(a.big, b.big)
}

const maxComposerSweepWords = 32768 // 256 KiB cap for precomputed elementary interval bitsets

// composerSweepTable compresses all unbounded, left-open, right-open, bounded, and exact
// Composer sets into 2*K+1 elementary intervals over K strictly ascending unique boundary
// versions. Every query runs in a single O(log K) binary search over cache-compact 40-byte
// keys plus a flat words-length bitset copy, avoiding duplicate exact scans and wide-span
// prefixMax linear walks.
type composerSweepTable struct {
	pts   []composerKey
	words int
	slots []uint64
}

func buildComposerSweepTable(ms *MatcherSet) *composerSweepTable {
	const (
		evEndOpen uint8 = iota
		evStart
		evPoint
		evEndClosed
	)
	type sweepEv struct {
		v      *composerVersion
		setIdx int
		kind   uint8
	}

	evCap := len(ms.exact) + len(ms.leftOpen) + len(ms.rightOpen) + len(ms.spans)*2
	events := make([]sweepEv, 0, evCap)
	activeCount := make([]int, ms.n)
	curWords := make([]uint64, ms.words)

	for _, g := range ms.unbounded {
		if activeCount[g] == 0 {
			curWords[g>>6] |= uint64(1) << (uint(g) & 63)
		}
		activeCount[g]++
	}
	for _, s := range ms.leftOpen {
		g := s.setIdx
		if activeCount[g] == 0 {
			curWords[g>>6] |= uint64(1) << (uint(g) & 63)
		}
		activeCount[g]++
		kind := evEndOpen
		if s.closed {
			kind = evEndClosed
		}
		events = append(events, sweepEv{v: s.hi.v.(*composerVersion), setIdx: g, kind: kind})
	}
	for _, s := range ms.rightOpen {
		events = append(events, sweepEv{v: s.lo.v.(*composerVersion), setIdx: s.setIdx, kind: evStart})
	}
	for _, s := range ms.spans {
		loV := s.lo.v.(*composerVersion)
		hiV := s.hi.v.(*composerVersion)
		c := compareComposer(loV, hiV)
		if c > 0 || (c == 0 && !s.closed) {
			continue
		}
		if c == 0 {
			events = append(events, sweepEv{v: loV, setIdx: s.setIdx, kind: evPoint})
			continue
		}
		events = append(events, sweepEv{v: loV, setIdx: s.setIdx, kind: evStart})
		kind := evEndOpen
		if s.closed {
			kind = evEndClosed
		}
		events = append(events, sweepEv{v: hiV, setIdx: s.setIdx, kind: kind})
	}
	for _, it := range ms.exact {
		events = append(events, sweepEv{v: it.v.(*composerVersion), setIdx: it.setIdx, kind: evPoint})
	}

	slices.SortFunc(events, func(a, b sweepEv) int {
		if c := compareComposer(a.v, b.v); c != 0 {
			return c
		}
		return cmp.Compare(a.kind, b.kind)
	})

	uniquePts := 0
	for i := range events {
		if i == 0 || compareComposer(events[i-1].v, events[i].v) != 0 {
			uniquePts++
		}
	}
	words := ms.words
	if (2*uniquePts+1)*words > maxComposerSweepWords {
		return nil
	}

	pts := make([]composerKey, 0, uniquePts)
	slots := make([]uint64, (2*uniquePts+1)*words)
	copy(slots[:words], curWords)

	for i, ptIdx := 0, 0; i < len(events); ptIdx++ {
		v := events[i].v
		j := i + 1
		for j < len(events) && compareComposer(v, events[j].v) == 0 {
			j++
		}
		pts = append(pts, makeComposerKey(v))

		p := i
		for p < j && events[p].kind == evEndOpen {
			g := events[p].setIdx
			activeCount[g]--
			if activeCount[g] == 0 {
				curWords[g>>6] &^= uint64(1) << (uint(g) & 63)
			}
			p++
		}
		for p < j && events[p].kind == evStart {
			g := events[p].setIdx
			if activeCount[g] == 0 {
				curWords[g>>6] |= uint64(1) << (uint(g) & 63)
			}
			activeCount[g]++
			p++
		}
		ptDst := slots[(2*ptIdx+1)*words : (2*ptIdx+2)*words]
		copy(ptDst, curWords)
		for p < j && events[p].kind == evPoint {
			g := events[p].setIdx
			ptDst[g>>6] |= uint64(1) << (uint(g) & 63)
			p++
		}
		for p < j && events[p].kind == evEndClosed {
			g := events[p].setIdx
			activeCount[g]--
			if activeCount[g] == 0 {
				curWords[g>>6] &^= uint64(1) << (uint(g) & 63)
			}
			p++
		}
		openDst := slots[(2*ptIdx+2)*words : (2*ptIdx+3)*words]
		copy(openDst, curWords)
		i = j
	}
	return &composerSweepTable{pts: pts, words: words, slots: slots}
}

func (t *composerSweepTable) slotFor(cv *composerVersion) int {
	pts := t.pts
	lo, hi := 0, len(pts)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		c := compareComposerKey(cv, &pts[mid])
		if c == 0 {
			return 2*mid + 1
		}
		if c < 0 {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return 2 * lo
}

func (s span) containsComposer(v *composerVersion) (bool, error) {
	if s.err != nil {
		return false, s.err
	}
	var unknown error
	if s.hasLo {
		if s.lo.err != nil {
			unknown = s.lo.err
		} else if compareComposer(v, s.lo.v.(*composerVersion)) < 0 {
			return false, nil
		}
	}
	if s.hasHi {
		if s.hi.err != nil {
			unknown = s.hi.err
		} else {
			c := compareComposer(v, s.hi.v.(*composerVersion))
			if c > 0 || (c == 0 && !s.closed) {
				return false, nil
			}
		}
	}
	if unknown != nil {
		return false, unknown
	}
	return true, nil
}

func (ms *MatcherSet) matchMaskComposer(cv *composerVersion) (inMask, openMask uint64) {
	if t := ms.composerTable; t != nil {
		inMask = t.slots[t.slotFor(cv)]
	} else {
		inMask = ms.unboundedMask
		if len(ms.exact) > 0 {
			lo, hi := 0, len(ms.exact)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.exact[mid].v.(*composerVersion)) <= 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo; i < len(ms.exact); i++ {
				if compareComposer(cv, ms.exact[i].v.(*composerVersion)) != 0 {
					break
				}
				inMask |= uint64(1) << ms.exact[i].setIdx
			}
		}
		if len(ms.leftOpen) > 0 {
			lo, hi := 0, len(ms.leftOpen)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				c := compareComposer(cv, ms.leftOpen[mid].hi.v.(*composerVersion))
				if c < 0 || (c == 0 && ms.leftOpen[mid].closed) {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			if lo < len(ms.leftOpen) {
				inMask |= ms.leftSuffixMask[lo]
			}
		}
		if len(ms.rightOpen) > 0 {
			lo, hi := 0, len(ms.rightOpen)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.rightOpen[mid].lo.v.(*composerVersion)) < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			if lo > 0 {
				inMask |= ms.rightPrefixMask[lo-1]
			}
		}
		if len(ms.spans) > 0 {
			lo, hi := 0, len(ms.spans)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.spans[mid].lo.v.(*composerVersion)) < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo - 1; i >= 0; i-- {
				pm := ms.prefixMax[i]
				if pm.hasHi {
					c := compareComposer(cv, pm.v.(*composerVersion))
					if c > 0 || (c == 0 && !pm.closed) {
						break
					}
				}
				s := ms.spans[i]
				bit := uint64(1) << s.setIdx
				if inMask&bit != 0 {
					continue
				}
				c := compareComposer(cv, s.hi.v.(*composerVersion))
				if c < 0 || (c == 0 && s.closed) {
					inMask |= bit
				}
			}
		}
	}
	openMask = ms.exactErrMask &^ inMask
	for _, s := range ms.broken {
		bit := uint64(1) << s.setIdx
		if inMask&bit != 0 {
			continue
		}
		in, err := s.containsComposer(cv)
		switch {
		case in:
			inMask |= bit
			openMask &^= bit
		case err != nil:
			openMask |= bit
		}
	}
	return inMask, openMask
}

func (ms *MatcherSet) matchWordsComposer(cv *composerVersion, inWords, openWords []uint64) {
	words := ms.words
	inW := inWords[:words]
	openW := openWords[:words]
	if t := ms.composerTable; t != nil {
		off := t.slotFor(cv) * words
		copy(inW, t.slots[off:off+words])
	} else {
		copy(inW, ms.unboundedWords)
		if len(ms.exact) > 0 {
			lo, hi := 0, len(ms.exact)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.exact[mid].v.(*composerVersion)) <= 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo; i < len(ms.exact); i++ {
				if compareComposer(cv, ms.exact[i].v.(*composerVersion)) != 0 {
					break
				}
				idx := ms.exact[i].setIdx
				inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
			}
		}
		if len(ms.leftOpen) > 0 {
			lo, hi := 0, len(ms.leftOpen)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				c := compareComposer(cv, ms.leftOpen[mid].hi.v.(*composerVersion))
				if c < 0 || (c == 0 && ms.leftOpen[mid].closed) {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			if lo < len(ms.leftOpen) {
				if len(ms.leftSuffixWords) > 0 {
					src := ms.leftSuffixWords[lo*words : (lo+1)*words]
					for w := range words {
						inW[w] |= src[w]
					}
				} else {
					for i := lo; i < len(ms.leftOpen); i++ {
						idx := ms.leftOpen[i].setIdx
						inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
					}
				}
			}
		}
		if len(ms.rightOpen) > 0 {
			lo, hi := 0, len(ms.rightOpen)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.rightOpen[mid].lo.v.(*composerVersion)) < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			if lo > 0 {
				if len(ms.rightPrefixWords) > 0 {
					src := ms.rightPrefixWords[(lo-1)*words : lo*words]
					for w := range words {
						inW[w] |= src[w]
					}
				} else {
					for i := range lo {
						idx := ms.rightOpen[i].setIdx
						inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
					}
				}
			}
		}
		if len(ms.spans) > 0 {
			lo, hi := 0, len(ms.spans)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.spans[mid].lo.v.(*composerVersion)) < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo - 1; i >= 0; i-- {
				pm := ms.prefixMax[i]
				if pm.hasHi {
					c := compareComposer(cv, pm.v.(*composerVersion))
					if c > 0 || (c == 0 && !pm.closed) {
						break
					}
				}
				s := ms.spans[i]
				wIdx := s.setIdx >> 6
				bit := uint64(1) << (uint(s.setIdx) & 63)
				if inW[wIdx]&bit != 0 {
					continue
				}
				c := compareComposer(cv, s.hi.v.(*composerVersion))
				if c < 0 || (c == 0 && s.closed) {
					inW[wIdx] |= bit
				}
			}
		}
	}
	for w := range words {
		openW[w] = ms.exactErrWords[w] &^ inW[w]
	}
	for _, s := range ms.broken {
		wIdx := s.setIdx >> 6
		bit := uint64(1) << (uint(s.setIdx) & 63)
		if inW[wIdx]&bit != 0 {
			continue
		}
		in, err := s.containsComposer(cv)
		switch {
		case in:
			inW[wIdx] |= bit
			openW[wIdx] &^= bit
		case err != nil:
			openW[wIdx] |= bit
		}
	}
}

func (ms *MatcherSet) matchComposer(cv *composerVersion, out []uint8) {
	clear(out[:ms.n])
	if t := ms.composerTable; t != nil {
		words := t.words
		off := t.slotFor(cv) * words
		src := t.slots[off : off+words]
		for w, mask := range src {
			base := w << 6
			for mask != 0 {
				tz := bits.TrailingZeros64(mask)
				out[base+tz] = SetIn
				mask &= mask - 1
			}
		}
	} else {
		for _, g := range ms.unbounded {
			out[g] = SetIn
		}
		if len(ms.exact) > 0 {
			lo, hi := 0, len(ms.exact)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.exact[mid].v.(*composerVersion)) <= 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo; i < len(ms.exact); i++ {
				if compareComposer(cv, ms.exact[i].v.(*composerVersion)) != 0 {
					break
				}
				out[ms.exact[i].setIdx] = SetIn
			}
		}
		if len(ms.leftOpen) > 0 {
			lo, hi := 0, len(ms.leftOpen)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				c := compareComposer(cv, ms.leftOpen[mid].hi.v.(*composerVersion))
				if c < 0 || (c == 0 && ms.leftOpen[mid].closed) {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo; i < len(ms.leftOpen); i++ {
				out[ms.leftOpen[i].setIdx] = SetIn
			}
		}
		if len(ms.rightOpen) > 0 {
			lo, hi := 0, len(ms.rightOpen)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.rightOpen[mid].lo.v.(*composerVersion)) < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := range lo {
				out[ms.rightOpen[i].setIdx] = SetIn
			}
		}
		if len(ms.spans) > 0 {
			lo, hi := 0, len(ms.spans)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if compareComposer(cv, ms.spans[mid].lo.v.(*composerVersion)) < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			for i := lo - 1; i >= 0; i-- {
				pm := ms.prefixMax[i]
				if pm.hasHi {
					c := compareComposer(cv, pm.v.(*composerVersion))
					if c > 0 || (c == 0 && !pm.closed) {
						break
					}
				}
				s := ms.spans[i]
				if out[s.setIdx] == SetIn {
					continue
				}
				c := compareComposer(cv, s.hi.v.(*composerVersion))
				if c < 0 || (c == 0 && s.closed) {
					out[s.setIdx] = SetIn
				}
			}
		}
	}
	for _, g := range ms.exactErrSets {
		if out[g] == SetOut {
			out[g] = SetOpen
		}
	}
	for _, s := range ms.broken {
		if out[s.setIdx] == SetIn {
			continue
		}
		in, err := s.containsComposer(cv)
		switch {
		case in:
			out[s.setIdx] = SetIn
		case err != nil:
			out[s.setIdx] = SetOpen
		}
	}
}
