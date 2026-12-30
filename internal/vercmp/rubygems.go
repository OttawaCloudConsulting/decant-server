// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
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
	raw    string
	segBuf [8]rubySeg
	segs   []rubySeg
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
func parseRubyGemsInto(s string, dst *rubyGemsVersion) bool {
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
				work = append(work[:i], work[j:]...)
				break
			}
		}
	}

	// Step 3: Ruby's partition_segments: scan(/\d+|[a-z]+/i).
	dst.raw = s
	segs := dst.segBuf[:0]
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
			segs = append(segs, parseRubyNumSeg(work[i:j]))
			i = j
			continue
		}
		j := i
		for j < len(work) && isASCIIAlpha(work[j]) {
			j++
		}
		segs = append(segs, rubySeg{isStr: true, str: string(work[i:j])})
		i = j
	}
	dst.segs = segs
	return true
}

func parseRubyNumSeg(digits []byte) rubySeg {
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
