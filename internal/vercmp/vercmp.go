// SPDX-License-Identifier: AGPL-3.0-or-later

// Package vercmp orders versions per ecosystem and matches them against a core.VersionSet.
// It is the one place that decides whether a version is inside an advisory range or a rule.
package vercmp

import (
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

var (
	// ErrInvalid wraps every Parse failure.
	ErrInvalid = errors.New("vercmp: invalid version")
	// ErrIncomparable is returned when two versions come from different comparers.
	ErrIncomparable = errors.New("vercmp: versions from different ecosystems")
	// ErrInvalidRange is returned for a range that sets both Fixed and LastAffected.
	ErrInvalidRange = errors.New("vercmp: range sets both fixed and last_affected")
)

type Version interface {
	// Compare returns <0, 0, >0. An error means the two cannot be ordered. The order need not
	// be transitive: Maven's is not.
	Compare(other Version) (int, error)
	// String returns the string that Parse was given.
	String() string
}

type Comparer interface {
	Parse(s string) (Version, error)
}

// For returns the comparer for an ecosystem. OCI has none: its findings are keyed by digest.
func For(e core.Ecosystem) (Comparer, bool) {
	switch e {
	case core.NPM:
		return npmComparer{}, true
	case core.PyPI:
		return pypiComparer{}, true
	case core.NuGet:
		return nugetComparer{}, true
	case core.Maven:
		return mavenComparer{}, true
	case core.Go:
		return goComparer{}, true
	case core.RubyGems:
		return rubyGemsComparer{}, true
	case core.Cargo:
		return cargoComparer{}, true
	case core.Composer:
		return composerComparer{}, true
	case core.Helm:
		return helmComparer{}, true
	}
	return nil, false
}

// isTransitive reports whether c defines a transitive total order, so sorted binary search
// and interval pruning agree with linear comparison. Maven's order is not transitive.
func isTransitive(c Comparer) bool {
	switch c.(type) {
	case npmComparer, pypiComparer, nugetComparer, goComparer, rubyGemsComparer, cargoComparer, composerComparer, helmComparer:
		return true
	}
	return false
}

// fastCmp compares two versions from the same ecosystem, bypassing interface dispatch for
// the built-in comparers.
func fastCmp(a, b Version) (int, error) {
	switch va := a.(type) {
	case *npmVersion:
		if vb, ok := b.(*npmVersion); ok {
			return compareNPM(va, vb), nil
		}
	case *pypiVersion:
		if vb, ok := b.(*pypiVersion); ok {
			return comparePyPI(va, vb), nil
		}
	case *nugetVersion:
		if vb, ok := b.(*nugetVersion); ok {
			return compareNuGet(va, vb), nil
		}
	case *goVersion:
		if vb, ok := b.(*goVersion); ok {
			return compareGo(va, vb), nil
		}
	case *rubyGemsVersion:
		if vb, ok := b.(*rubyGemsVersion); ok {
			return compareRubyGems(va, vb), nil
		}
	case *cargoVersion:
		if vb, ok := b.(*cargoVersion); ok {
			return compareCargo(va, vb), nil
		}
	case *composerVersion:
		if vb, ok := b.(*composerVersion); ok {
			return compareComposer(va, vb), nil
		}
	}
	return a.Compare(b)
}

// Contains is the single range matcher, used for advisories and for rules. It returns true
// when an exact version or a range holds v. Otherwise it returns an error when v does not parse,
// or when a bound that does not parse leaves open whether its range holds v. It returns false
// with a nil error only when every entry is known not to hold v. All holds any string.
func Contains(c Comparer, set core.VersionSet, v string) (bool, error) {
	if set.All {
		return true, nil
	}
	pv, err := c.Parse(v)
	if err != nil {
		return false, err
	}
	return NewMatcher(c, set).Contains(pv)
}

// upperBound is the upper endpoint of a valid span, used for prefix-max pruning.
type upperBound struct {
	hasHi  bool
	v      Version
	closed bool
}

func upperCompare(a, b upperBound) int {
	if !a.hasHi && !b.hasHi {
		return 0
	}
	if !a.hasHi {
		return 1
	}
	if !b.hasHi {
		return -1
	}
	c, _ := fastCmp(a.v, b.v)
	if c != 0 {
		return c
	}
	if a.closed == b.closed {
		return 0
	}
	if a.closed {
		return 1
	}
	return -1
}

// below reports whether v lies strictly above u (so a range bounded above by u cannot hold v).
func (u upperBound) below(v Version) (bool, error) {
	if !u.hasHi {
		return false, nil
	}
	c, err := fastCmp(v, u.v)
	if err != nil {
		return false, err
	}
	return c > 0 || (c == 0 && !u.closed), nil
}

// Matcher is a VersionSet with every bound parsed once, for callers that test many
// versions against one set. Contains(c, set, v) and NewMatcher(c, set).Contains(v) agree.
type Matcher struct {
	all          bool
	transitive   bool
	exact        []bound
	sortedExact  []Version
	exactErrs    []error
	ranges       []span
	indexedRange bool
	hasUnbounded bool
	hasLeftOpen  bool
	maxLeftOpen  upperBound
	hasRightOpen bool
	minRightOpen Version
	sortedRanges []span // only bounded (hasLo && hasHi) valid ranges
	prefixMax    []upperBound
	brokenRanges []span
}

type bound struct {
	v   Version
	err error
}

type span struct {
	lo, hi       bound
	hasLo, hasHi bool
	closed       bool // hi is LastAffected, so hi itself is inside
	err          error
	setIdx       int // used by MatcherSet
}

// hasLargeNPMPre reports whether v is an npmVersion containing an all-digit prerelease
// identifier of 16 or more digits, where IEEE-754 float64 rounding in node-semver can break
// transitivity across neighboring values.
func hasLargeNPMPre(v Version) bool {
	nv, ok := v.(*npmVersion)
	if !ok || nv.pre == "" {
		return false
	}
	pre := nv.pre
	for pre != "" {
		var id string
		if dot := strings.IndexByte(pre, '.'); dot >= 0 {
			id, pre = pre[:dot], pre[dot+1:]
		} else {
			id, pre = pre, ""
		}
		if len(id) >= 16 && isAllDigits(id) {
			return true
		}
	}
	return false
}

// NewMatcher parses every bound in set. A bound that does not parse is kept, and
// Contains reports its error only for versions that the bound decides.
func NewMatcher(c Comparer, set core.VersionSet) *Matcher {
	m := &Matcher{all: set.All, transitive: isTransitive(c)}
	if set.All {
		return m
	}
	parse := func(s string) bound {
		v, err := c.Parse(s)
		if err == nil && m.transitive && hasLargeNPMPre(v) {
			m.transitive = false
		}
		return bound{v, err}
	}
	if len(set.Exact) > 0 {
		m.exact = make([]bound, len(set.Exact))
		for i, e := range set.Exact {
			m.exact[i] = parse(e)
		}
	}
	if len(set.Ranges) > 0 {
		m.ranges = make([]span, len(set.Ranges))
		for i, r := range set.Ranges {
			var s span
			switch {
			case r.Fixed != "" && r.LastAffected != "":
				s.err = fmt.Errorf("%w: %+v", ErrInvalidRange, r)
			case r.Fixed != "":
				s.hi, s.hasHi = parse(r.Fixed), true
			case r.LastAffected != "":
				s.hi, s.hasHi, s.closed = parse(r.LastAffected), true, true
			}
			if r.Introduced != "" {
				s.lo, s.hasLo = parse(r.Introduced), true
			}
			m.ranges[i] = s
		}
	}
	if m.transitive {
		if len(m.exact) >= 4 {
			m.sortedExact = make([]Version, 0, len(m.exact))
			for _, b := range m.exact {
				if b.err != nil {
					m.exactErrs = append(m.exactErrs, b.err)
				} else {
					m.sortedExact = append(m.sortedExact, b.v)
				}
			}
			slices.SortFunc(m.sortedExact, func(a, b Version) int {
				r, _ := fastCmp(a, b)
				return r
			})
		}
		if len(m.ranges) >= 4 {
			m.indexedRange = true
			for _, s := range m.ranges {
				if s.err != nil || (s.hasLo && s.lo.err != nil) || (s.hasHi && s.hi.err != nil) {
					m.brokenRanges = append(m.brokenRanges, s)
					continue
				}
				switch {
				case !s.hasLo && !s.hasHi:
					m.hasUnbounded = true
				case !s.hasLo && s.hasHi:
					u := upperBound{hasHi: true, v: s.hi.v, closed: s.closed}
					if !m.hasLeftOpen || upperCompare(u, m.maxLeftOpen) > 0 {
						m.hasLeftOpen = true
						m.maxLeftOpen = u
					}
				case s.hasLo && !s.hasHi:
					if !m.hasRightOpen {
						m.hasRightOpen = true
						m.minRightOpen = s.lo.v
					} else if r, _ := fastCmp(s.lo.v, m.minRightOpen); r < 0 {
						m.minRightOpen = s.lo.v
					}
				default:
					m.sortedRanges = append(m.sortedRanges, s)
				}
			}
			sortSpansByLo(m.sortedRanges)
			m.prefixMax = buildPrefixMax(m.sortedRanges)
		}
	}
	return m
}

func sortSpansByLo(spans []span) {
	slices.SortFunc(spans, func(a, b span) int {
		r, _ := fastCmp(a.lo.v, b.lo.v)
		return r
	})
}

func sortSpansByHi(spans []span) {
	slices.SortFunc(spans, func(a, b span) int {
		return upperCompare(
			upperBound{hasHi: true, v: a.hi.v, closed: a.closed},
			upperBound{hasHi: true, v: b.hi.v, closed: b.closed},
		)
	})
}

func buildPrefixMax(spans []span) []upperBound {
	if len(spans) == 0 {
		return nil
	}
	pm := make([]upperBound, len(spans))
	cur := upperBound{hasHi: spans[0].hasHi, v: spans[0].hi.v, closed: spans[0].closed}
	pm[0] = cur
	for i := 1; i < len(spans); i++ {
		u := upperBound{hasHi: spans[i].hasHi, v: spans[i].hi.v, closed: spans[i].closed}
		if upperCompare(u, cur) > 0 {
			cur = u
		}
		pm[i] = cur
	}
	return pm
}

func binarySearchExact(sorted []Version, v Version) (bool, error) {
	lo, hi := 0, len(sorted)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		c, err := fastCmp(v, sorted[mid])
		if err != nil {
			return false, err
		}
		if c == 0 {
			return true, nil
		}
		if c < 0 {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return false, nil
}

// upperBoundLoIdx returns the first index in spans (sorted by lo) where v < spans[i].lo.v.
func upperBoundLoIdx(spans []span, v Version) (int, error) {
	lo, hi := 0, len(spans)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		c, err := fastCmp(v, spans[mid].lo.v)
		if err != nil {
			return 0, err
		}
		if c < 0 {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo, nil
}

// firstHoldingHiIdx returns the first index in spans (sorted by hi ascending) whose upper bound holds v.
func firstHoldingHiIdx(spans []span, v Version) (int, error) {
	lo, hi := 0, len(spans)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		c, err := fastCmp(v, spans[mid].hi.v)
		if err != nil {
			return 0, err
		}
		if c < 0 || (c == 0 && spans[mid].closed) {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo, nil
}

// Contains follows the same rules as the package-level Contains for a parsed version.
func (m *Matcher) Contains(v Version) (bool, error) {
	if m.all {
		return true, nil
	}
	var first error
	keep := func(err error) {
		if first == nil {
			first = err
		}
	}
	if m.sortedExact != nil {
		if ok, err := binarySearchExact(m.sortedExact, v); err != nil {
			keep(err)
		} else if ok {
			return true, nil
		}
		if len(m.exactErrs) > 0 {
			keep(m.exactErrs[0])
		}
	} else {
		for _, e := range m.exact {
			if e.err != nil {
				keep(e.err)
				continue
			}
			c, err := fastCmp(v, e.v)
			if err != nil {
				keep(err)
				continue
			}
			if c == 0 {
				return true, nil
			}
		}
	}
	if m.indexedRange {
		if m.hasUnbounded {
			return true, nil
		}
		if m.hasLeftOpen {
			below, err := m.maxLeftOpen.below(v)
			if err != nil {
				keep(err)
			} else if !below {
				return true, nil
			}
		}
		if m.hasRightOpen {
			c, err := fastCmp(v, m.minRightOpen)
			if err != nil {
				keep(err)
			} else if c >= 0 {
				return true, nil
			}
		}
		if len(m.sortedRanges) > 0 {
			idx, err := upperBoundLoIdx(m.sortedRanges, v)
			if err != nil {
				keep(err)
			} else {
				for i := idx - 1; i >= 0; i-- {
					below, err := m.prefixMax[i].below(v)
					if err != nil {
						keep(err)
						break
					}
					if below {
						break
					}
					s := m.sortedRanges[i]
					c, err := fastCmp(v, s.hi.v)
					if err != nil {
						keep(err)
						continue
					}
					if c < 0 || (c == 0 && s.closed) {
						return true, nil
					}
				}
			}
		}
		for _, s := range m.brokenRanges {
			in, err := s.contains(v)
			if err != nil {
				keep(err)
				continue
			}
			if in {
				return true, nil
			}
		}
	} else {
		for _, s := range m.ranges {
			in, err := s.contains(v)
			if err != nil {
				keep(err)
				continue
			}
			if in {
				return true, nil
			}
		}
	}
	return false, first
}

// contains checks each bound that parsed first, so a range whose other bound is broken
// still answers false for a version it cannot hold.
func (s span) contains(v Version) (bool, error) {
	if s.err != nil {
		return false, s.err
	}
	var unknown error
	if s.hasLo {
		if s.lo.err != nil {
			unknown = s.lo.err
		} else {
			c, err := fastCmp(v, s.lo.v)
			if err != nil {
				return false, err
			}
			if c < 0 {
				return false, nil
			}
		}
	}
	if s.hasHi {
		if s.hi.err != nil {
			unknown = s.hi.err
		} else {
			c, err := fastCmp(v, s.hi.v)
			if err != nil {
				return false, err
			}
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

// SetOutcome is a MatcherSet's answer for one version against one set.
const (
	SetOut uint8 = iota
	SetIn
	SetOpen
)

type exactItem struct {
	v      Version
	setIdx int
}

type cargoExactItem struct {
	v      cargoKey
	setIdx int
}

type cargoBoundItem struct {
	v      cargoKey
	setIdx int
	closed bool
}

type cargoSpanItem struct {
	lo     cargoKey
	hi     cargoKey
	setIdx int
	closed bool
}

type cargoUpperItem struct {
	hi     cargoKey
	hasHi  bool
	closed bool
}

const maxWordMaskTable = 8192

// MatcherSet compiles multiple VersionSets into a single indexed structure so callers that
// match many versions against many sets (such as OSV advisories for one package) do O(log K)
// work per version on transitive ecosystems instead of O(K).
type MatcherSet struct {
	c                Comparer
	n                int
	words            int
	transitive       bool
	cargoFast        bool
	unbounded        []int
	unboundedMask    uint64
	unboundedWords   []uint64
	exact            []exactItem
	exactErrSets     []int
	exactErrMask     uint64
	exactErrWords    []uint64
	leftOpen         []span // !hasLo && hasHi, sorted by hi ascending
	leftSuffixMask   []uint64
	leftSuffixWords  []uint64
	rightOpen        []span // hasLo && !hasHi, sorted by lo ascending
	rightPrefixMask  []uint64
	rightPrefixWords []uint64
	spans            []span // hasLo && hasHi, sorted by lo ascending
	prefixMax        []upperBound
	broken           []span
	cargoExact       []cargoExactItem
	cargoLeftOpen    []cargoBoundItem
	cargoRightOpen   []cargoBoundItem
	cargoSpans       []cargoSpanItem
	cargoPrefixMax   []cargoUpperItem
	cargoEndpoints   []cargoKey
	cargoSlotMask    []uint64
	cargoSlotWords   []uint64
	fallback         []*Matcher
	rubyTable        *rubyMaskTable
	composerTable    *composerSweepTable
}

// NewMatcherSet builds an indexed matcher across matchers. Any nil entry is treated as
// unbounded (matching every version).
func NewMatcherSet(c Comparer, matchers []*Matcher) *MatcherSet {
	ms := &MatcherSet{c: c, n: len(matchers), transitive: isTransitive(c)}
	if !ms.transitive || len(matchers) < 4 {
		ms.fallback = matchers
		return ms
	}
	for _, m := range matchers {
		if m != nil && !m.all && !m.transitive {
			ms.transitive = false
			ms.fallback = matchers
			return ms
		}
	}
	ms.words = (len(matchers) + 63) >> 6
	useMask := ms.words == 1
	if !useMask {
		ms.unboundedWords = make([]uint64, ms.words)
		ms.exactErrWords = make([]uint64, ms.words)
	}
	for g, m := range matchers {
		if m == nil || m.all {
			ms.unbounded = append(ms.unbounded, g)
			if useMask {
				ms.unboundedMask |= uint64(1) << g
			} else {
				ms.unboundedWords[g>>6] |= uint64(1) << (uint(g) & 63)
			}
			continue
		}
		hasExactErr := false
		for _, b := range m.exact {
			if b.err != nil {
				hasExactErr = true
			} else {
				ms.exact = append(ms.exact, exactItem{v: b.v, setIdx: g})
			}
		}
		if hasExactErr {
			ms.exactErrSets = append(ms.exactErrSets, g)
			if useMask {
				ms.exactErrMask |= uint64(1) << g
			} else {
				ms.exactErrWords[g>>6] |= uint64(1) << (uint(g) & 63)
			}
		}
		for _, s := range m.ranges {
			s.setIdx = g
			if s.err != nil || (s.hasLo && s.lo.err != nil) || (s.hasHi && s.hi.err != nil) {
				ms.broken = append(ms.broken, s)
				continue
			}
			switch {
			case !s.hasLo && !s.hasHi:
				ms.unbounded = append(ms.unbounded, g)
				if useMask {
					ms.unboundedMask |= uint64(1) << g
				} else {
					ms.unboundedWords[g>>6] |= uint64(1) << (uint(g) & 63)
				}
			case !s.hasLo && s.hasHi:
				ms.leftOpen = append(ms.leftOpen, s)
			case s.hasLo && !s.hasHi:
				ms.rightOpen = append(ms.rightOpen, s)
			default:
				ms.spans = append(ms.spans, s)
			}
		}
	}
	slices.SortFunc(ms.exact, func(a, b exactItem) int {
		r, _ := fastCmp(a.v, b.v)
		return r
	})
	sortSpansByHi(ms.leftOpen)
	sortSpansByLo(ms.rightOpen)
	sortSpansByLo(ms.spans)
	ms.prefixMax = buildPrefixMax(ms.spans)
	if useMask {
		if len(ms.leftOpen) > 0 {
			ms.leftSuffixMask = make([]uint64, len(ms.leftOpen))
			var acc uint64
			for i := len(ms.leftOpen) - 1; i >= 0; i-- {
				acc |= uint64(1) << ms.leftOpen[i].setIdx
				ms.leftSuffixMask[i] = acc
			}
		}
		if len(ms.rightOpen) > 0 {
			ms.rightPrefixMask = make([]uint64, len(ms.rightOpen))
			var acc uint64
			for i := range ms.rightOpen {
				acc |= uint64(1) << ms.rightOpen[i].setIdx
				ms.rightPrefixMask[i] = acc
			}
		}
		if _, ok := c.(rubyGemsComparer); ok && len(ms.broken) == 0 {
			ms.rubyTable = buildRubyMaskTable(ms)
		}
	} else {
		w := ms.words
		if len(ms.leftOpen) > 0 && len(ms.leftOpen)*w <= maxWordMaskTable {
			ms.leftSuffixWords = make([]uint64, len(ms.leftOpen)*w)
			for i := len(ms.leftOpen) - 1; i >= 0; i-- {
				dst := ms.leftSuffixWords[i*w : (i+1)*w]
				if i+1 < len(ms.leftOpen) {
					copy(dst, ms.leftSuffixWords[(i+1)*w:(i+2)*w])
				}
				idx := ms.leftOpen[i].setIdx
				dst[idx>>6] |= uint64(1) << (uint(idx) & 63)
			}
		}
		if len(ms.rightOpen) > 0 && len(ms.rightOpen)*w <= maxWordMaskTable {
			ms.rightPrefixWords = make([]uint64, len(ms.rightOpen)*w)
			for i := range ms.rightOpen {
				dst := ms.rightPrefixWords[i*w : (i+1)*w]
				if i > 0 {
					copy(dst, ms.rightPrefixWords[(i-1)*w:i*w])
				}
				idx := ms.rightOpen[i].setIdx
				dst[idx>>6] |= uint64(1) << (uint(idx) & 63)
			}
		}
	}
	if _, isCargo := c.(cargoComparer); isCargo && len(ms.broken) == 0 {
		ms.cargoFast = true
		ms.buildCargoIndex()
	}
	if _, isComposer := c.(composerComparer); isComposer {
		ms.composerTable = buildComposerSweepTable(ms)
	}
	return ms
}

func (ms *MatcherSet) buildCargoIndex() {
	// First try building a 1-D elementary interval point-location table over all sorted
	// unique endpoints. A lookup then needs a single binary search + one mask/word copy
	// instead of scanning overlapping spans (e.g., RustSec's "0.0.0-0" lower bounds).
	rawCap := len(ms.exact) + len(ms.leftOpen) + len(ms.rightOpen) + 2*len(ms.spans)
	eps := make([]cargoKey, 0, rawCap)
	for _, it := range ms.exact {
		eps = append(eps, it.v.(*cargoVersion).key)
	}
	for _, s := range ms.leftOpen {
		eps = append(eps, s.hi.v.(*cargoVersion).key)
	}
	for _, s := range ms.rightOpen {
		eps = append(eps, s.lo.v.(*cargoVersion).key)
	}
	for _, s := range ms.spans {
		eps = append(eps, s.lo.v.(*cargoVersion).key)
		eps = append(eps, s.hi.v.(*cargoVersion).key)
	}
	if len(eps) > 1 {
		slices.SortFunc(eps, func(a, b cargoKey) int { return compareCargoKey(&a, &b) })
		uniq := eps[:1]
		for i := 1; i < len(eps); i++ {
			if compareCargoKey(&eps[i], &uniq[len(uniq)-1]) != 0 {
				uniq = append(uniq, eps[i])
			}
		}
		eps = uniq
	}

	slots := 2*len(eps) + 1
	if slots*ms.words <= maxWordMaskTable {
		ms.cargoEndpoints = eps
		findEp := func(k *cargoKey) int {
			lo, hi := 0, len(eps)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				c := compareCargoKey(k, &eps[mid])
				if c == 0 {
					return mid
				}
				if c < 0 {
					hi = mid
				} else {
					lo = mid + 1
				}
			}
			return lo
		}

		type sweepEvent struct {
			slot  int32
			delta int32 // +(setIdx+1) to enter, -(setIdx+1) to leave
		}
		evCap := len(ms.unbounded) + 2*(len(ms.exact)+len(ms.leftOpen)+len(ms.rightOpen)+len(ms.spans))
		events := make([]sweepEvent, 0, evCap)
		addInterval := func(start, end, setIdx int) {
			if start >= end {
				return
			}
			d := int32(setIdx + 1)
			events = append(events, sweepEvent{slot: int32(start), delta: d})
			if end < slots {
				events = append(events, sweepEvent{slot: int32(end), delta: -d})
			}
		}
		for _, g := range ms.unbounded {
			addInterval(0, slots, g)
		}
		for _, it := range ms.exact {
			k := it.v.(*cargoVersion).key
			idx := findEp(&k)
			addInterval(2*idx+1, 2*idx+2, it.setIdx)
		}
		for _, s := range ms.leftOpen {
			k := s.hi.v.(*cargoVersion).key
			idx := findEp(&k)
			end := 2*idx + 1
			if s.closed {
				end++
			}
			addInterval(0, end, s.setIdx)
		}
		for _, s := range ms.rightOpen {
			k := s.lo.v.(*cargoVersion).key
			idx := findEp(&k)
			addInterval(2*idx+1, slots, s.setIdx)
		}
		for _, s := range ms.spans {
			loK := s.lo.v.(*cargoVersion).key
			hiK := s.hi.v.(*cargoVersion).key
			loIdx := findEp(&loK)
			hiIdx := findEp(&hiK)
			end := 2*hiIdx + 1
			if s.closed {
				end++
			}
			addInterval(2*loIdx+1, end, s.setIdx)
		}

		// Counting-sort events by slot in O(slots + len(events)).
		counts := make([]int32, slots+1)
		for _, ev := range events {
			counts[ev.slot+1]++
		}
		for i := 1; i <= slots; i++ {
			counts[i] += counts[i-1]
		}
		sorted := make([]sweepEvent, len(events))
		offsets := make([]int32, slots)
		copy(offsets, counts[:slots])
		for _, ev := range events {
			pos := offsets[ev.slot]
			sorted[pos] = ev
			offsets[ev.slot] = pos + 1
		}

		active := make([]int32, ms.n)
		if ms.words == 1 {
			ms.cargoSlotMask = make([]uint64, slots)
			var cur uint64
			for slot := range slots {
				for idx := counts[slot]; idx < counts[slot+1]; idx++ {
					d := sorted[idx].delta
					if d > 0 {
						g := int(d - 1)
						if active[g] == 0 {
							cur |= uint64(1) << uint(g)
						}
						active[g]++
					} else {
						g := int(-d - 1)
						active[g]--
						if active[g] == 0 {
							cur &^= uint64(1) << uint(g)
						}
					}
				}
				ms.cargoSlotMask[slot] = cur
			}
		} else {
			w := ms.words
			ms.cargoSlotWords = make([]uint64, slots*w)
			cur := make([]uint64, w)
			for slot := range slots {
				for idx := counts[slot]; idx < counts[slot+1]; idx++ {
					d := sorted[idx].delta
					if d > 0 {
						g := int(d - 1)
						if active[g] == 0 {
							cur[g>>6] |= uint64(1) << (uint(g) & 63)
						}
						active[g]++
					} else {
						g := int(-d - 1)
						active[g]--
						if active[g] == 0 {
							cur[g>>6] &^= uint64(1) << (uint(g) & 63)
						}
					}
				}
				copy(ms.cargoSlotWords[slot*w:(slot+1)*w], cur)
			}
		}
		return
	}

	if len(ms.exact) > 0 {
		ms.cargoExact = make([]cargoExactItem, len(ms.exact))
		for i, it := range ms.exact {
			ms.cargoExact[i] = cargoExactItem{v: it.v.(*cargoVersion).key, setIdx: it.setIdx}
		}
	}
	if len(ms.leftOpen) > 0 {
		ms.cargoLeftOpen = make([]cargoBoundItem, len(ms.leftOpen))
		for i, s := range ms.leftOpen {
			ms.cargoLeftOpen[i] = cargoBoundItem{v: s.hi.v.(*cargoVersion).key, setIdx: s.setIdx, closed: s.closed}
		}
	}
	if len(ms.rightOpen) > 0 {
		ms.cargoRightOpen = make([]cargoBoundItem, len(ms.rightOpen))
		for i, s := range ms.rightOpen {
			ms.cargoRightOpen[i] = cargoBoundItem{v: s.lo.v.(*cargoVersion).key, setIdx: s.setIdx}
		}
	}
	if len(ms.spans) > 0 {
		ms.cargoSpans = make([]cargoSpanItem, len(ms.spans))
		ms.cargoPrefixMax = make([]cargoUpperItem, len(ms.prefixMax))
		for i, s := range ms.spans {
			ms.cargoSpans[i] = cargoSpanItem{
				lo:     s.lo.v.(*cargoVersion).key,
				hi:     s.hi.v.(*cargoVersion).key,
				setIdx: s.setIdx,
				closed: s.closed,
			}
		}
		for i, pm := range ms.prefixMax {
			var hi cargoKey
			if pm.hasHi {
				hi = pm.v.(*cargoVersion).key
			}
			ms.cargoPrefixMax[i] = cargoUpperItem{hi: hi, hasHi: pm.hasHi, closed: pm.closed}
		}
	}
}

func (ms *MatcherSet) cargoSlot(ck *cargoKey) int {
	eps := ms.cargoEndpoints
	lo, hi := 0, len(eps)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		e := &eps[mid]
		var c int
		if ck.major != e.major {
			if ck.major < e.major {
				c = -1
			} else {
				c = 1
			}
		} else if ck.minor != e.minor {
			if ck.minor < e.minor {
				c = -1
			} else {
				c = 1
			}
		} else if ck.patch != e.patch {
			if ck.patch < e.patch {
				c = -1
			} else {
				c = 1
			}
		} else if ck.pre != e.pre {
			c = compareCargoPrerelease(ck.pre, e.pre)
		}
		if c == 0 {
			return mid*2 + 1
		}
		if c < 0 {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo * 2
}

// SupportsMask reports whether MatchStringMask can be used (transitive comparer with <= 64 sets).
func (ms *MatcherSet) SupportsMask() bool {
	return ms.fallback == nil && ms.n <= 64
}

// SupportsWords reports whether MatchStringWords can be used (transitive comparer with indexed sets).
func (ms *MatcherSet) SupportsWords() bool {
	return ms.fallback == nil && ms.words > 0
}

// WordCount returns the number of uint64 words needed by MatchStringWords, or 0 when unsupported.
func (ms *MatcherSet) WordCount() int {
	if ms.fallback != nil {
		return 0
	}
	return ms.words
}

// MatchStringMask parses s without heap-allocating for built-in ecosystems and returns the
// bitmasks of sets that hold s (inMask) and sets left open by broken bounds (openMask).
// parsed is false when s does not parse.
func (ms *MatcherSet) MatchStringMask(s string) (inMask, openMask uint64, parsed bool) {
	switch ms.c.(type) {
	case npmComparer:
		var nv npmVersion
		if !parseNPMStrictInto(s, &nv) {
			return 0, 0, false
		}
		if len(ms.broken) == 0 {
			inMask, openMask = ms.matchMaskNPM(&nv)
		} else {
			inMask, openMask = ms.matchMaskNPMFallback(nv)
		}
		return inMask, openMask, true
	case nugetComparer:
		var nv nugetVersion
		if !parseNuGetStrictInto(s, &nv) {
			return 0, 0, false
		}
		inMask, openMask = ms.matchMask(&nv)
		return inMask, openMask, true
	case pypiComparer:
		var pv pypiVersion
		if scanPEP440Into(s, &pv) != nil {
			return 0, 0, false
		}
		inMask, openMask = ms.matchMask(&pv)
		return inMask, openMask, true
	case goComparer:
		var gv goVersion
		if !parseGoInto(s, &gv) {
			return 0, 0, false
		}
		if len(ms.broken) == 0 {
			inMask, openMask = ms.matchMaskGo(&gv)
		} else {
			inMask, openMask = ms.matchMaskGoFallback(gv)
		}
		return inMask, openMask, true
	case rubyGemsComparer:
		var rv rubyGemsVersion
		if !parseRubyGemsInto(s, &rv) {
			return 0, 0, false
		}
		if len(ms.broken) == 0 {
			inMask, openMask = ms.matchMaskRubyGems(&rv)
		} else {
			inMask, openMask = ms.matchMaskRubyGemsFallback(rv)
		}
		return inMask, openMask, true
	case cargoComparer:
		if ms.cargoFast {
			var ck cargoKey
			if !parseCargoKey(s, &ck) {
				return 0, 0, false
			}
			inMask, openMask = ms.matchMaskCargo(&ck)
			return inMask, openMask, true
		}
		var cv cargoVersion
		if !parseCargoInto(s, &cv) {
			return 0, 0, false
		}
		inMask, openMask = ms.matchMask(&cv)
		return inMask, openMask, true
	case composerComparer:
		var cv composerVersion
		if !parseComposerInto(s, &cv) {
			return 0, 0, false
		}
		inMask, openMask = ms.matchMaskComposer(&cv)
		return inMask, openMask, true
	default:
		pv, err := ms.c.Parse(s)
		if err != nil {
			return 0, 0, false
		}
		inMask, openMask = ms.matchMask(pv)
		return inMask, openMask, true
	}
}

func (ms *MatcherSet) matchMaskNPMFallback(nv npmVersion) (inMask, openMask uint64) {
	return ms.matchMask(&nv)
}

func (ms *MatcherSet) matchMaskRubyGemsFallback(rv rubyGemsVersion) (inMask, openMask uint64) {
	return ms.matchMask(&rv)
}

func (ms *MatcherSet) matchMaskRubyGems(rv *rubyGemsVersion) (inMask, openMask uint64) {
	if ms.rubyTable != nil {
		return ms.rubyTable.matchMask(rv, ms.exactErrMask)
	}
	inMask = ms.unboundedMask
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareRubyGems(rv, ms.exact[mid].v.(*rubyGemsVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareRubyGems(rv, ms.exact[i].v.(*rubyGemsVersion)) != 0 {
				break
			}
			inMask |= uint64(1) << ms.exact[i].setIdx
		}
	}
	if len(ms.leftOpen) > 0 {
		lo, hi := 0, len(ms.leftOpen)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareRubyGems(rv, ms.leftOpen[mid].hi.v.(*rubyGemsVersion))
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
			if compareRubyGems(rv, ms.rightOpen[mid].lo.v.(*rubyGemsVersion)) < 0 {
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
			if compareRubyGems(rv, ms.spans[mid].lo.v.(*rubyGemsVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareRubyGems(rv, pm.v.(*rubyGemsVersion))
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := ms.spans[i]
			bit := uint64(1) << s.setIdx
			if inMask&bit != 0 {
				continue
			}
			c := compareRubyGems(rv, s.hi.v.(*rubyGemsVersion))
			if c < 0 || (c == 0 && s.closed) {
				inMask |= bit
			}
		}
	}
	openMask = ms.exactErrMask &^ inMask
	return inMask, openMask
}

func (ms *MatcherSet) matchMaskNPM(nv *npmVersion) (inMask, openMask uint64) {
	inMask = ms.unboundedMask
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareNPM(nv, ms.exact[mid].v.(*npmVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareNPM(nv, ms.exact[i].v.(*npmVersion)) != 0 {
				break
			}
			inMask |= uint64(1) << ms.exact[i].setIdx
		}
	}
	if len(ms.leftOpen) > 0 {
		lo, hi := 0, len(ms.leftOpen)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareNPM(nv, ms.leftOpen[mid].hi.v.(*npmVersion))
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
			if compareNPM(nv, ms.rightOpen[mid].lo.v.(*npmVersion)) < 0 {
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
			if compareNPM(nv, ms.spans[mid].lo.v.(*npmVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareNPM(nv, pm.v.(*npmVersion))
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := ms.spans[i]
			bit := uint64(1) << s.setIdx
			if inMask&bit != 0 {
				continue
			}
			c := compareNPM(nv, s.hi.v.(*npmVersion))
			if c < 0 || (c == 0 && s.closed) {
				inMask |= bit
			}
		}
	}
	openMask = ms.exactErrMask &^ inMask
	return inMask, openMask
}

func (ms *MatcherSet) matchMaskCargo(ck *cargoKey) (inMask, openMask uint64) {
	if ms.cargoSlotMask != nil {
		inMask = ms.cargoSlotMask[ms.cargoSlot(ck)]
		openMask = ms.exactErrMask &^ inMask
		return inMask, openMask
	}
	inMask = ms.unboundedMask
	if len(ms.cargoExact) > 0 {
		exact := ms.cargoExact
		lo, hi := 0, len(exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &exact[mid].v) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(exact); i++ {
			if compareCargoKey(ck, &exact[i].v) != 0 {
				break
			}
			inMask |= uint64(1) << exact[i].setIdx
		}
	}
	if len(ms.cargoLeftOpen) > 0 {
		left := ms.cargoLeftOpen
		lo, hi := 0, len(left)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareCargoKey(ck, &left[mid].v)
			if c < 0 || (c == 0 && left[mid].closed) {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		if lo < len(left) {
			inMask |= ms.leftSuffixMask[lo]
		}
	}
	if len(ms.cargoRightOpen) > 0 {
		right := ms.cargoRightOpen
		lo, hi := 0, len(right)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &right[mid].v) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		if lo > 0 {
			inMask |= ms.rightPrefixMask[lo-1]
		}
	}
	if len(ms.cargoSpans) > 0 {
		spans := ms.cargoSpans
		pmax := ms.cargoPrefixMax
		lo, hi := 0, len(spans)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &spans[mid].lo) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := &pmax[i]
			if pm.hasHi {
				c := compareCargoKey(ck, &pm.hi)
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := &spans[i]
			bit := uint64(1) << s.setIdx
			if inMask&bit != 0 {
				continue
			}
			c := compareCargoKey(ck, &s.hi)
			if c < 0 || (c == 0 && s.closed) {
				inMask |= bit
			}
		}
	}
	openMask = ms.exactErrMask &^ inMask
	return inMask, openMask
}

func (ms *MatcherSet) matchWordsCargo(ck *cargoKey, inWords, openWords []uint64) {
	words := ms.words
	inW := inWords[:words]
	openW := openWords[:words]
	if ms.cargoSlotWords != nil {
		slot := ms.cargoSlot(ck)
		copy(inW, ms.cargoSlotWords[slot*words:(slot+1)*words])
		for w := range words {
			openW[w] = ms.exactErrWords[w] &^ inW[w]
		}
		return
	}
	copy(inW, ms.unboundedWords)
	if len(ms.cargoExact) > 0 {
		exact := ms.cargoExact
		lo, hi := 0, len(exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &exact[mid].v) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(exact); i++ {
			if compareCargoKey(ck, &exact[i].v) != 0 {
				break
			}
			idx := exact[i].setIdx
			inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
		}
	}
	if len(ms.cargoLeftOpen) > 0 {
		left := ms.cargoLeftOpen
		lo, hi := 0, len(left)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareCargoKey(ck, &left[mid].v)
			if c < 0 || (c == 0 && left[mid].closed) {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		if lo < len(left) {
			if len(ms.leftSuffixWords) > 0 {
				src := ms.leftSuffixWords[lo*words : (lo+1)*words]
				for w := range words {
					inW[w] |= src[w]
				}
			} else {
				for i := lo; i < len(left); i++ {
					idx := left[i].setIdx
					inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
				}
			}
		}
	}
	if len(ms.cargoRightOpen) > 0 {
		right := ms.cargoRightOpen
		lo, hi := 0, len(right)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &right[mid].v) < 0 {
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
					idx := right[i].setIdx
					inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
				}
			}
		}
	}
	if len(ms.cargoSpans) > 0 {
		spans := ms.cargoSpans
		pmax := ms.cargoPrefixMax
		lo, hi := 0, len(spans)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &spans[mid].lo) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := &pmax[i]
			if pm.hasHi {
				c := compareCargoKey(ck, &pm.hi)
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := &spans[i]
			wIdx := s.setIdx >> 6
			bit := uint64(1) << (uint(s.setIdx) & 63)
			if inW[wIdx]&bit != 0 {
				continue
			}
			c := compareCargoKey(ck, &s.hi)
			if c < 0 || (c == 0 && s.closed) {
				inW[wIdx] |= bit
			}
		}
	}
	for w := range words {
		openW[w] = ms.exactErrWords[w] &^ inW[w]
	}
}

func (ms *MatcherSet) matchCargo(ck *cargoKey, out []uint8) {
	clear(out[:ms.n])
	if ms.cargoSlotMask != nil {
		inMask := ms.cargoSlotMask[ms.cargoSlot(ck)]
		for m := inMask; m != 0; m &= m - 1 {
			out[bits.TrailingZeros64(m)] = SetIn
		}
		for _, g := range ms.exactErrSets {
			if out[g] == SetOut {
				out[g] = SetOpen
			}
		}
		return
	}
	if ms.cargoSlotWords != nil {
		w := ms.words
		slot := ms.cargoSlot(ck)
		src := ms.cargoSlotWords[slot*w : (slot+1)*w]
		for wi, word := range src {
			base := wi << 6
			for m := word; m != 0; m &= m - 1 {
				out[base+bits.TrailingZeros64(m)] = SetIn
			}
		}
		for _, g := range ms.exactErrSets {
			if out[g] == SetOut {
				out[g] = SetOpen
			}
		}
		return
	}
	for _, g := range ms.unbounded {
		out[g] = SetIn
	}
	if len(ms.cargoExact) > 0 {
		exact := ms.cargoExact
		lo, hi := 0, len(exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &exact[mid].v) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(exact); i++ {
			if compareCargoKey(ck, &exact[i].v) != 0 {
				break
			}
			out[exact[i].setIdx] = SetIn
		}
	}
	if len(ms.cargoLeftOpen) > 0 {
		left := ms.cargoLeftOpen
		lo, hi := 0, len(left)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareCargoKey(ck, &left[mid].v)
			if c < 0 || (c == 0 && left[mid].closed) {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(left); i++ {
			out[left[i].setIdx] = SetIn
		}
	}
	if len(ms.cargoRightOpen) > 0 {
		right := ms.cargoRightOpen
		lo, hi := 0, len(right)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &right[mid].v) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := range lo {
			out[right[i].setIdx] = SetIn
		}
	}
	if len(ms.cargoSpans) > 0 {
		spans := ms.cargoSpans
		pmax := ms.cargoPrefixMax
		lo, hi := 0, len(spans)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareCargoKey(ck, &spans[mid].lo) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := &pmax[i]
			if pm.hasHi {
				c := compareCargoKey(ck, &pm.hi)
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := &spans[i]
			if out[s.setIdx] == SetIn {
				continue
			}
			c := compareCargoKey(ck, &s.hi)
			if c < 0 || (c == 0 && s.closed) {
				out[s.setIdx] = SetIn
			}
		}
	}
	for _, g := range ms.exactErrSets {
		if out[g] == SetOut {
			out[g] = SetOpen
		}
	}
}

func (ms *MatcherSet) matchMaskGoFallback(gv goVersion) (inMask, openMask uint64) {
	return ms.matchMask(&gv)
}

func (ms *MatcherSet) matchMaskGo(gv *goVersion) (inMask, openMask uint64) {
	inMask = ms.unboundedMask
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareGo(gv, ms.exact[mid].v.(*goVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareGo(gv, ms.exact[i].v.(*goVersion)) != 0 {
				break
			}
			inMask |= uint64(1) << ms.exact[i].setIdx
		}
	}
	if len(ms.leftOpen) > 0 {
		lo, hi := 0, len(ms.leftOpen)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareGo(gv, ms.leftOpen[mid].hi.v.(*goVersion))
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
			if compareGo(gv, ms.rightOpen[mid].lo.v.(*goVersion)) < 0 {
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
			if compareGo(gv, ms.spans[mid].lo.v.(*goVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareGo(gv, pm.v.(*goVersion))
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := ms.spans[i]
			bit := uint64(1) << s.setIdx
			if inMask&bit != 0 {
				continue
			}
			c := compareGo(gv, s.hi.v.(*goVersion))
			if c < 0 || (c == 0 && s.closed) {
				inMask |= bit
			}
		}
	}
	openMask = ms.exactErrMask &^ inMask
	return inMask, openMask
}

// MatchStringWords parses s without heap-allocating for built-in ecosystems and fills
// inWords[:WordCount()] and openWords[:WordCount()] with bitmasks of sets holding s and sets
// left open by broken bounds. parsed is false when s does not parse.
func (ms *MatcherSet) MatchStringWords(s string, inWords, openWords []uint64) (parsed bool) {
	if ms.words == 1 {
		inMask, openMask, ok := ms.MatchStringMask(s)
		if !ok {
			return false
		}
		inWords[0] = inMask
		openWords[0] = openMask
		return true
	}
	switch ms.c.(type) {
	case goComparer:
		var gv goVersion
		if !parseGoInto(s, &gv) {
			return false
		}
		if len(ms.broken) == 0 {
			ms.matchWordsGo(&gv, inWords, openWords)
		} else {
			ms.matchWordsGoFallback(gv, inWords, openWords)
		}
		return true
	case npmComparer:
		var nv npmVersion
		if !parseNPMStrictInto(s, &nv) {
			return false
		}
		if len(ms.broken) == 0 {
			ms.matchWordsNPM(&nv, inWords, openWords)
		} else {
			ms.matchWordsNPMFallback(nv, inWords, openWords)
		}
		return true
	case nugetComparer:
		var nv nugetVersion
		if !parseNuGetStrictInto(s, &nv) {
			return false
		}
		ms.matchWords(&nv, inWords, openWords)
		return true
	case pypiComparer:
		var pv pypiVersion
		if scanPEP440Into(s, &pv) != nil {
			return false
		}
		ms.matchWords(&pv, inWords, openWords)
		return true
	case rubyGemsComparer:
		var rv rubyGemsVersion
		if !parseRubyGemsInto(s, &rv) {
			return false
		}
		if len(ms.broken) == 0 {
			ms.matchWordsRubyGems(&rv, inWords, openWords)
		} else {
			ms.matchWordsRubyGemsFallback(rv, inWords, openWords)
		}
		return true
	case cargoComparer:
		if ms.cargoFast {
			var ck cargoKey
			if !parseCargoKey(s, &ck) {
				return false
			}
			ms.matchWordsCargo(&ck, inWords, openWords)
			return true
		}
		var cv cargoVersion
		if !parseCargoInto(s, &cv) {
			return false
		}
		ms.matchWords(&cv, inWords, openWords)
		return true
	case composerComparer:
		var cv composerVersion
		if !parseComposerInto(s, &cv) {
			return false
		}
		ms.matchWordsComposer(&cv, inWords, openWords)
		return true
	default:
		pv, err := ms.c.Parse(s)
		if err != nil {
			return false
		}
		ms.matchWords(pv, inWords, openWords)
		return true
	}
}

func (ms *MatcherSet) matchWordsGoFallback(gv goVersion, inWords, openWords []uint64) {
	ms.matchWords(&gv, inWords, openWords)
}

func (ms *MatcherSet) matchWordsNPMFallback(nv npmVersion, inWords, openWords []uint64) {
	ms.matchWords(&nv, inWords, openWords)
}

func (ms *MatcherSet) matchWordsRubyGemsFallback(rv rubyGemsVersion, inWords, openWords []uint64) {
	ms.matchWords(&rv, inWords, openWords)
}

func (ms *MatcherSet) matchWordsRubyGems(rv *rubyGemsVersion, inWords, openWords []uint64) {
	words := ms.words
	inW := inWords[:words]
	openW := openWords[:words]
	copy(inW, ms.unboundedWords)
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareRubyGems(rv, ms.exact[mid].v.(*rubyGemsVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareRubyGems(rv, ms.exact[i].v.(*rubyGemsVersion)) != 0 {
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
			c := compareRubyGems(rv, ms.leftOpen[mid].hi.v.(*rubyGemsVersion))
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
			if compareRubyGems(rv, ms.rightOpen[mid].lo.v.(*rubyGemsVersion)) < 0 {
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
			if compareRubyGems(rv, ms.spans[mid].lo.v.(*rubyGemsVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareRubyGems(rv, pm.v.(*rubyGemsVersion))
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
			c := compareRubyGems(rv, s.hi.v.(*rubyGemsVersion))
			if c < 0 || (c == 0 && s.closed) {
				inW[wIdx] |= bit
			}
		}
	}
	for w := range words {
		openW[w] = ms.exactErrWords[w] &^ inW[w]
	}
}

func (ms *MatcherSet) matchWordsGo(gv *goVersion, inWords, openWords []uint64) {
	words := ms.words
	inW := inWords[:words]
	openW := openWords[:words]
	copy(inW, ms.unboundedWords)
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareGo(gv, ms.exact[mid].v.(*goVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareGo(gv, ms.exact[i].v.(*goVersion)) != 0 {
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
			c := compareGo(gv, ms.leftOpen[mid].hi.v.(*goVersion))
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
			if compareGo(gv, ms.rightOpen[mid].lo.v.(*goVersion)) < 0 {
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
			if compareGo(gv, ms.spans[mid].lo.v.(*goVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareGo(gv, pm.v.(*goVersion))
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
			c := compareGo(gv, s.hi.v.(*goVersion))
			if c < 0 || (c == 0 && s.closed) {
				inW[wIdx] |= bit
			}
		}
	}
	for w := range words {
		openW[w] = ms.exactErrWords[w] &^ inW[w]
	}
}

func (ms *MatcherSet) matchWordsNPM(nv *npmVersion, inWords, openWords []uint64) {
	words := ms.words
	inW := inWords[:words]
	openW := openWords[:words]
	copy(inW, ms.unboundedWords)
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareNPM(nv, ms.exact[mid].v.(*npmVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareNPM(nv, ms.exact[i].v.(*npmVersion)) != 0 {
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
			c := compareNPM(nv, ms.leftOpen[mid].hi.v.(*npmVersion))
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
			if compareNPM(nv, ms.rightOpen[mid].lo.v.(*npmVersion)) < 0 {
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
			if compareNPM(nv, ms.spans[mid].lo.v.(*npmVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareNPM(nv, pm.v.(*npmVersion))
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
			c := compareNPM(nv, s.hi.v.(*npmVersion))
			if c < 0 || (c == 0 && s.closed) {
				inW[wIdx] |= bit
			}
		}
	}
	for w := range words {
		openW[w] = ms.exactErrWords[w] &^ inW[w]
	}
}

func (ms *MatcherSet) matchWords(v Version, inWords, openWords []uint64) {
	words := ms.words
	inW := inWords[:words]
	openW := openWords[:words]
	copy(inW, ms.unboundedWords)
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c, err := fastCmp(v, ms.exact[mid].v)
			if err != nil {
				lo = len(ms.exact)
				break
			}
			if c <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			c, err := fastCmp(v, ms.exact[i].v)
			if err != nil || c != 0 {
				break
			}
			idx := ms.exact[i].setIdx
			inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
		}
	}
	if len(ms.leftOpen) > 0 {
		if k, err := firstHoldingHiIdx(ms.leftOpen, v); err == nil && k < len(ms.leftOpen) {
			if len(ms.leftSuffixWords) > 0 {
				src := ms.leftSuffixWords[k*words : (k+1)*words]
				for w := range words {
					inW[w] |= src[w]
				}
			} else {
				for i := k; i < len(ms.leftOpen); i++ {
					idx := ms.leftOpen[i].setIdx
					inW[idx>>6] |= uint64(1) << (uint(idx) & 63)
				}
			}
		}
	}
	if len(ms.rightOpen) > 0 {
		if idx, err := upperBoundLoIdx(ms.rightOpen, v); err == nil && idx > 0 {
			if len(ms.rightPrefixWords) > 0 {
				src := ms.rightPrefixWords[(idx-1)*words : idx*words]
				for w := range words {
					inW[w] |= src[w]
				}
			} else {
				for i := range idx {
					sIdx := ms.rightOpen[i].setIdx
					inW[sIdx>>6] |= uint64(1) << (uint(sIdx) & 63)
				}
			}
		}
	}
	if len(ms.spans) > 0 {
		if idx, err := upperBoundLoIdx(ms.spans, v); err == nil {
			for i := idx - 1; i >= 0; i-- {
				below, err := ms.prefixMax[i].below(v)
				if err != nil || below {
					break
				}
				s := ms.spans[i]
				wIdx := s.setIdx >> 6
				bit := uint64(1) << (uint(s.setIdx) & 63)
				if inW[wIdx]&bit != 0 {
					continue
				}
				c, err := fastCmp(v, s.hi.v)
				if err == nil && (c < 0 || (c == 0 && s.closed)) {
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
		in, err := s.contains(v)
		switch {
		case in:
			inW[wIdx] |= bit
			openW[wIdx] &^= bit
		case err != nil:
			openW[wIdx] |= bit
		}
	}
}

func (ms *MatcherSet) matchGoFallback(gv goVersion, out []uint8) {
	ms.Match(&gv, out)
}

func (ms *MatcherSet) matchRubyGemsFallback(rv rubyGemsVersion, out []uint8) {
	ms.Match(&rv, out)
}

func (ms *MatcherSet) matchRubyGems(rv *rubyGemsVersion, out []uint8) {
	if ms.rubyTable != nil {
		inMask, openMask := ms.rubyTable.matchMask(rv, ms.exactErrMask)
		for i := range ms.n {
			bit := uint64(1) << i
			switch {
			case inMask&bit != 0:
				out[i] = SetIn
			case openMask&bit != 0:
				out[i] = SetOpen
			default:
				out[i] = SetOut
			}
		}
		return
	}
	clear(out[:ms.n])
	for _, g := range ms.unbounded {
		out[g] = SetIn
	}
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareRubyGems(rv, ms.exact[mid].v.(*rubyGemsVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareRubyGems(rv, ms.exact[i].v.(*rubyGemsVersion)) != 0 {
				break
			}
			out[ms.exact[i].setIdx] = SetIn
		}
	}
	if len(ms.leftOpen) > 0 {
		lo, hi := 0, len(ms.leftOpen)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareRubyGems(rv, ms.leftOpen[mid].hi.v.(*rubyGemsVersion))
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
			if compareRubyGems(rv, ms.rightOpen[mid].lo.v.(*rubyGemsVersion)) < 0 {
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
			if compareRubyGems(rv, ms.spans[mid].lo.v.(*rubyGemsVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareRubyGems(rv, pm.v.(*rubyGemsVersion))
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := ms.spans[i]
			if out[s.setIdx] == SetIn {
				continue
			}
			c := compareRubyGems(rv, s.hi.v.(*rubyGemsVersion))
			if c < 0 || (c == 0 && s.closed) {
				out[s.setIdx] = SetIn
			}
		}
	}
	for _, g := range ms.exactErrSets {
		if out[g] == SetOut {
			out[g] = SetOpen
		}
	}
}

func (ms *MatcherSet) matchGo(gv *goVersion, out []uint8) {
	clear(out[:ms.n])
	for _, g := range ms.unbounded {
		out[g] = SetIn
	}
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if compareGo(gv, ms.exact[mid].v.(*goVersion)) <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			if compareGo(gv, ms.exact[i].v.(*goVersion)) != 0 {
				break
			}
			out[ms.exact[i].setIdx] = SetIn
		}
	}
	if len(ms.leftOpen) > 0 {
		lo, hi := 0, len(ms.leftOpen)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c := compareGo(gv, ms.leftOpen[mid].hi.v.(*goVersion))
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
			if compareGo(gv, ms.rightOpen[mid].lo.v.(*goVersion)) < 0 {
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
			if compareGo(gv, ms.spans[mid].lo.v.(*goVersion)) < 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo - 1; i >= 0; i-- {
			pm := ms.prefixMax[i]
			if pm.hasHi {
				c := compareGo(gv, pm.v.(*goVersion))
				if c > 0 || (c == 0 && !pm.closed) {
					break
				}
			}
			s := ms.spans[i]
			if out[s.setIdx] == SetIn {
				continue
			}
			c := compareGo(gv, s.hi.v.(*goVersion))
			if c < 0 || (c == 0 && s.closed) {
				out[s.setIdx] = SetIn
			}
		}
	}
	for _, g := range ms.exactErrSets {
		if out[g] == SetOut {
			out[g] = SetOpen
		}
	}
}

func (ms *MatcherSet) matchMask(v Version) (inMask, openMask uint64) {
	inMask = ms.unboundedMask
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c, err := fastCmp(v, ms.exact[mid].v)
			if err != nil {
				lo = len(ms.exact)
				break
			}
			if c <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		for i := lo; i < len(ms.exact); i++ {
			c, err := fastCmp(v, ms.exact[i].v)
			if err != nil || c != 0 {
				break
			}
			inMask |= uint64(1) << ms.exact[i].setIdx
		}
	}
	if len(ms.leftOpen) > 0 {
		if k, err := firstHoldingHiIdx(ms.leftOpen, v); err == nil && k < len(ms.leftOpen) {
			inMask |= ms.leftSuffixMask[k]
		}
	}
	if len(ms.rightOpen) > 0 {
		if idx, err := upperBoundLoIdx(ms.rightOpen, v); err == nil && idx > 0 {
			inMask |= ms.rightPrefixMask[idx-1]
		}
	}
	if len(ms.spans) > 0 {
		if idx, err := upperBoundLoIdx(ms.spans, v); err == nil {
			for i := idx - 1; i >= 0; i-- {
				below, err := ms.prefixMax[i].below(v)
				if err != nil || below {
					break
				}
				s := ms.spans[i]
				bit := uint64(1) << s.setIdx
				if inMask&bit != 0 {
					continue
				}
				c, err := fastCmp(v, s.hi.v)
				if err == nil && (c < 0 || (c == 0 && s.closed)) {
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
		in, err := s.contains(v)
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

// MatchString parses s without heap-allocating for built-in ecosystems and fills out[0:n].
// parsed is false when s does not parse.
func (ms *MatcherSet) MatchString(s string, out []uint8) (parsed bool) {
	switch ms.c.(type) {
	case npmComparer:
		var nv npmVersion
		if !parseNPMStrictInto(s, &nv) {
			return false
		}
		ms.Match(&nv, out)
		return true
	case nugetComparer:
		var nv nugetVersion
		if !parseNuGetStrictInto(s, &nv) {
			return false
		}
		ms.Match(&nv, out)
		return true
	case pypiComparer:
		var pv pypiVersion
		if scanPEP440Into(s, &pv) != nil {
			return false
		}
		ms.Match(&pv, out)
		return true
	case goComparer:
		var gv goVersion
		if !parseGoInto(s, &gv) {
			return false
		}
		if ms.fallback == nil && len(ms.broken) == 0 {
			ms.matchGo(&gv, out)
		} else {
			ms.matchGoFallback(gv, out)
		}
		return true
	case rubyGemsComparer:
		var rv rubyGemsVersion
		if !parseRubyGemsInto(s, &rv) {
			return false
		}
		if ms.fallback == nil && len(ms.broken) == 0 {
			ms.matchRubyGems(&rv, out)
		} else {
			ms.matchRubyGemsFallback(rv, out)
		}
		return true
	case cargoComparer:
		if ms.cargoFast {
			var ck cargoKey
			if !parseCargoKey(s, &ck) {
				return false
			}
			ms.matchCargo(&ck, out)
			return true
		}
		var cv cargoVersion
		if !parseCargoInto(s, &cv) {
			return false
		}
		ms.Match(&cv, out)
		return true
	case composerComparer:
		var cv composerVersion
		if !parseComposerInto(s, &cv) {
			return false
		}
		if ms.fallback == nil {
			ms.matchComposer(&cv, out)
		} else {
			ms.matchComposerFallback(cv, out)
		}
		return true
	default:
		pv, err := ms.c.Parse(s)
		if err != nil {
			return false
		}
		ms.Match(pv, out)
		return true
	}
}

func (ms *MatcherSet) matchComposerFallback(cv composerVersion, out []uint8) {
	ms.Match(&cv, out)
}

// Match fills out[0:n] with SetOut, SetIn, or SetOpen for parsed version v.
// out must have length at least n.
func (ms *MatcherSet) Match(v Version, out []uint8) {
	if ms.cargoFast {
		if cv, ok := v.(*cargoVersion); ok {
			ms.matchCargo(&cv.key, out)
			return
		}
	}
	if ms.fallback == nil {
		if cv, ok := v.(*composerVersion); ok {
			ms.matchComposer(cv, out)
			return
		}
	}
	clear(out[:ms.n])
	if ms.fallback != nil {
		for g, m := range ms.fallback {
			if m == nil || m.all {
				out[g] = SetIn
				continue
			}
			ok, err := m.Contains(v)
			switch {
			case ok:
				out[g] = SetIn
			case err != nil:
				out[g] = SetOpen
			}
		}
		return
	}
	for _, g := range ms.unbounded {
		out[g] = SetIn
	}
	if len(ms.exact) > 0 {
		lo, hi := 0, len(ms.exact)
		var cmpErr error
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			c, err := fastCmp(v, ms.exact[mid].v)
			if err != nil {
				cmpErr = err
				break
			}
			if c <= 0 {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		if cmpErr != nil {
			for _, it := range ms.exact {
				if out[it.setIdx] == SetOut {
					out[it.setIdx] = SetOpen
				}
			}
		} else {
			for i := lo; i < len(ms.exact); i++ {
				c, err := fastCmp(v, ms.exact[i].v)
				if err != nil || c != 0 {
					break
				}
				out[ms.exact[i].setIdx] = SetIn
			}
		}
	}
	if len(ms.leftOpen) > 0 {
		k, err := firstHoldingHiIdx(ms.leftOpen, v)
		if err != nil {
			for _, s := range ms.leftOpen {
				if out[s.setIdx] == SetOut {
					out[s.setIdx] = SetOpen
				}
			}
		} else {
			for i := k; i < len(ms.leftOpen); i++ {
				out[ms.leftOpen[i].setIdx] = SetIn
			}
		}
	}
	if len(ms.rightOpen) > 0 {
		idx, err := upperBoundLoIdx(ms.rightOpen, v)
		if err != nil {
			for _, s := range ms.rightOpen {
				if out[s.setIdx] == SetOut {
					out[s.setIdx] = SetOpen
				}
			}
		} else {
			for i := range idx {
				out[ms.rightOpen[i].setIdx] = SetIn
			}
		}
	}
	if len(ms.spans) > 0 {
		idx, err := upperBoundLoIdx(ms.spans, v)
		if err != nil {
			for _, s := range ms.spans {
				if out[s.setIdx] == SetOut {
					out[s.setIdx] = SetOpen
				}
			}
		} else {
			for i := idx - 1; i >= 0; i-- {
				below, err := ms.prefixMax[i].below(v)
				if err != nil {
					for j := i; j >= 0; j-- {
						if out[ms.spans[j].setIdx] == SetOut {
							out[ms.spans[j].setIdx] = SetOpen
						}
					}
					break
				}
				if below {
					break
				}
				s := ms.spans[i]
				if out[s.setIdx] == SetIn {
					continue
				}
				c, err := fastCmp(v, s.hi.v)
				if err != nil {
					if out[s.setIdx] == SetOut {
						out[s.setIdx] = SetOpen
					}
					continue
				}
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
		in, err := s.contains(v)
		switch {
		case in:
			out[s.setIdx] = SetIn
		case err != nil:
			out[s.setIdx] = SetOpen
		}
	}
}
