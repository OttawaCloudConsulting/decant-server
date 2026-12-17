// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The limits of node-semver 7.8.6, internal/constants.js.
const (
	npmMaxLength      = 256
	npmMaxSafeInteger = 1<<53 - 1
)

// npmComparer parses npm versions exactly as node-semver's semver.valid does in strict
// mode.
type npmComparer struct{}

type npmVersion struct {
	raw                 string
	major, minor, patch uint64
	pre                 string
}

func (npmComparer) Parse(s string) (Version, error) {
	var v npmVersion
	if !parseNPMStrictInto(s, &v) {
		return nil, fmt.Errorf("%w: npm: %q", ErrInvalid, s)
	}
	return &v, nil
}

func (v *npmVersion) Compare(other Version) (int, error) {
	w, ok := other.(*npmVersion)
	if !ok {
		return 0, fmt.Errorf("%w: npm and %T", ErrIncomparable, other)
	}
	return compareNPM(v, w), nil
}

func compareNPM(v, w *npmVersion) int {
	if v.major != w.major {
		if v.major < w.major {
			return -1
		}
		return 1
	}
	if v.minor != w.minor {
		if v.minor < w.minor {
			return -1
		}
		return 1
	}
	if v.patch != w.patch {
		if v.patch < w.patch {
			return -1
		}
		return 1
	}
	if v.pre == w.pre {
		return 0
	}
	return compareNPMPrerelease(v.pre, w.pre)
}

func compareNPMPrerelease(a, b string) int {
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	for a != "" && b != "" {
		var x, y string
		x, a, _ = strings.Cut(a, ".")
		y, b, _ = strings.Cut(b, ".")
		if x == y {
			continue
		}
		xNum := isAllDigits(x)
		yNum := isAllDigits(y)
		switch {
		case xNum && yNum:
			// Validated numeric prerelease identifiers have no leading zeros, so
			// up to 15 digits (exact in IEEE 754 float64) compare by length then text.
			if len(x) <= 15 && len(y) <= 15 {
				if len(x) != len(y) {
					return cmp.Compare(len(x), len(y))
				}
				return strings.Compare(x, y)
			}
			// node-semver stops at the first different spelling, even when
			// both numbers round to the same JavaScript Number. Validated
			// digits fit in float64's range under the 256-character limit.
			m, _ := strconv.ParseFloat(x, 64)
			n, _ := strconv.ParseFloat(y, 64)
			return cmp.Compare(m, n)
		case xNum:
			return -1
		case yNum:
			return 1
		default:
			return strings.Compare(x, y)
		}
	}
	return cmp.Compare(len(a), len(b))
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func (v *npmVersion) String() string { return v.raw }

// parseNPMStrictInto parses s into dst in a single pass following node-semver's SemVer constructor
// in classes/semver.js and the FULL expression in internal/re.js: the UTF-16 length is checked
// before trimming, then one optional "v", three numbers without leading zeros and at
// most 2^53-1, an optional prerelease and optional build metadata.
func parseNPMStrictInto(raw string, dst *npmVersion) bool {
	if len(raw) > npmMaxLength {
		if utf16Len(raw) > npmMaxLength {
			return false
		}
	}
	s := trimJS(raw)
	if len(s) > 0 && s[0] == 'v' {
		s = s[1:]
	}
	i := 0
	major, j, ok := scanSafeUint(s, i)
	if !ok || j >= len(s) || s[j] != '.' {
		return false
	}
	minor, j, ok := scanSafeUint(s, j+1)
	if !ok || j >= len(s) || s[j] != '.' {
		return false
	}
	patch, i, ok := scanSafeUint(s, j+1)
	if !ok {
		return false
	}
	var pre string
	if i < len(s) && s[i] == '-' {
		start := i + 1
		j, ok := scanPrereleaseIdentifiers(s, start)
		if !ok {
			return false
		}
		pre = s[start:j]
		i = j
	}
	if i < len(s) && s[i] == '+' {
		j, ok := scanBuildIdentifiers(s, i+1)
		if !ok {
			return false
		}
		i = j
	}
	if i != len(s) {
		return false
	}
	*dst = npmVersion{raw: raw, major: major, minor: minor, patch: patch, pre: pre}
	return true
}

// scanSafeUint parses NUMERICIDENTIFIER (0|[1-9]\d*) <= 2^53-1 at s[i:].
func scanSafeUint(s string, i int) (uint64, int, bool) {
	if i >= len(s) || !isDigit(s[i]) {
		return 0, i, false
	}
	if s[i] == '0' {
		if i+1 < len(s) && isDigit(s[i+1]) {
			return 0, i, false
		}
		return 0, i + 1, true
	}
	var n uint64
	j := i
	for j < len(s) && isDigit(s[j]) {
		n = n*10 + uint64(s[j]-'0')
		j++
		if j-i > 16 {
			return 0, i, false
		}
	}
	if n > npmMaxSafeInteger {
		return 0, i, false
	}
	return n, j, true
}

func scanPrereleaseIdentifiers(s string, i int) (int, bool) {
	for {
		j := i
		allDigits := true
		for j < len(s) && isIdentChar(s[j]) {
			if !isDigit(s[j]) {
				allDigits = false
			}
			j++
		}
		if j == i || (allDigits && j-i > 1 && s[i] == '0') {
			return i, false
		}
		if j < len(s) && s[j] == '.' {
			i = j + 1
			continue
		}
		return j, true
	}
}

func scanBuildIdentifiers(s string, i int) (int, bool) {
	for {
		j := i
		for j < len(s) && isIdentChar(s[j]) {
			j++
		}
		if j == i {
			return i, false
		}
		if j < len(s) && s[j] == '.' {
			i = j + 1
			continue
		}
		return j, true
	}
}

// strictSemver checks all three components and both optional suffixes.
func strictSemver(s string, withinLimit func(string) bool) bool {
	i := 0
	for n := range 3 {
		j, ok := scanNumeric(s, i)
		if !ok || (withinLimit != nil && !withinLimit(s[i:j])) {
			return false
		}
		i = j
		if n < 2 {
			if i >= len(s) || s[i] != '.' {
				return false
			}
			i++
		}
	}
	if i < len(s) && s[i] == '-' {
		j, ok := scanPrereleaseIdentifiers(s, i+1)
		if !ok {
			return false
		}
		i = j
	}
	if i < len(s) && s[i] == '+' {
		j, ok := scanBuildIdentifiers(s, i+1)
		if !ok {
			return false
		}
		i = j
	}
	return i == len(s)
}

// scanNumeric matches NUMERICIDENTIFIER, 0|[1-9]\d*, at s[i:].
func scanNumeric(s string, i int) (int, bool) {
	j := i
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	if j == i || (s[i] == '0' && j-i > 1) {
		return i, false
	}
	return j, true
}

func isDigit(b byte) bool { return '0' <= b && b <= '9' }

func isIdentChar(b byte) bool {
	return isDigit(b) || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '-'
}

// utf16Len is JavaScript's String.length.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// trimJS is String.prototype.trim: the whitespace and line terminators listed in
// node-semver's WHITESPACE_CHARACTERS.
func trimJS(s string) string {
	for len(s) > 0 {
		b := s[0]
		if b < utf8.RuneSelf {
			if b != ' ' && (b < '\t' || b > '\r') {
				break
			}
			s = s[1:]
			continue
		}
		r, n := utf8.DecodeRuneInString(s)
		if !jsSpace(r) {
			break
		}
		s = s[n:]
	}
	for len(s) > 0 {
		b := s[len(s)-1]
		if b < utf8.RuneSelf {
			if b != ' ' && (b < '\t' || b > '\r') {
				break
			}
			s = s[:len(s)-1]
			continue
		}
		r, n := utf8.DecodeLastRuneInString(s)
		if !jsSpace(r) {
			break
		}
		s = s[:len(s)-n]
	}
	return s
}

func jsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return 0x2000 <= r && r <= 0x200a
}
