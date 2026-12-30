// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"strings"
)

// goComparer parses and orders Go module versions exactly as golang.org/x/mod/semver does,
// plus accepting OSV's omitted leading 'v' (so "1.5.2" and "v1.5.2" are equal).
type goComparer struct{}

type goVersion struct {
	raw                 string
	pre                 string
	major, minor, patch uint64
	bigNum              bool
}

// GoVersion is a parsed Go module version that can be stored by value without heap allocation.
type GoVersion struct {
	v goVersion
}

// ParseGo parses a Go module version by value, matching golang.org/x/mod/semver plus OSV's
// optional omitted leading 'v'.
func ParseGo(s string) (GoVersion, bool) {
	var v GoVersion
	if !parseGoInto(s, &v.v) {
		return GoVersion{}, false
	}
	return v, true
}

// CompareGo orders two GoVersion values identically to Version.Compare.
func CompareGo(a, b GoVersion) int {
	return compareGo(&a.v, &b.v)
}

// HasPrerelease reports whether v has a prerelease suffix.
func (v GoVersion) HasPrerelease() bool { return v.v.pre != "" }

// MajorMinorPatch returns the numeric core components when they fit in uint64 (big == false).
func (v GoVersion) MajorMinorPatch() (major, minor, patch uint64, big bool) {
	return v.v.major, v.v.minor, v.v.patch, v.v.bigNum
}

func (goComparer) Parse(s string) (Version, error) {
	var v goVersion
	if !parseGoInto(s, &v) {
		return nil, fmt.Errorf("%w: go: %q", ErrInvalid, s)
	}
	return &v, nil
}

func (v *goVersion) Compare(other Version) (int, error) {
	w, ok := other.(*goVersion)
	if !ok {
		return 0, fmt.Errorf("%w: go and %T", ErrIncomparable, other)
	}
	return compareGo(v, w), nil
}

func (v *goVersion) String() string { return v.raw }

// scanGoUint parses a semver NUMERICIDENTIFIER (0|[1-9]\d*) at s[i:].
// Numbers up to 19 digits always fit in uint64 without overflow; longer valid numbers set big=true.
func scanGoUint(s string, i int) (val uint64, end int, big bool, ok bool) {
	if i >= len(s) || !isDigit(s[i]) {
		return 0, i, false, false
	}
	if s[i] == '0' {
		if i+1 < len(s) && isDigit(s[i+1]) {
			return 0, i, false, false
		}
		return 0, i + 1, false, true
	}
	var n uint64
	j := i
	limit := min(i+19, len(s))
	for j < limit && isDigit(s[j]) {
		n = n*10 + uint64(s[j]-'0')
		j++
	}
	if j < len(s) && isDigit(s[j]) {
		big = true
		for j < len(s) && isDigit(s[j]) {
			j++
		}
	}
	return n, j, big, true
}

// parseGoInto parses s into dst matching golang.org/x/mod/semver's grammar,
// allowing an omitted leading 'v' when s begins with an ASCII digit (OSV spelling).
// Short forms vMAJOR and vMAJOR.MINOR are valid only with no prerelease or build suffix.
func parseGoInto(raw string, dst *goVersion) bool {
	if len(raw) == 0 {
		return false
	}
	s := raw
	if s[0] == 'v' {
		s = s[1:]
	} else if !isDigit(s[0]) {
		return false
	}
	major, majorEnd, bigMaj, ok := scanGoUint(s, 0)
	if !ok {
		return false
	}
	if majorEnd == len(s) {
		*dst = goVersion{raw: raw, major: major, bigNum: bigMaj}
		return true
	}
	if s[majorEnd] != '.' {
		return false
	}
	minor, minorEnd, bigMin, ok := scanGoUint(s, majorEnd+1)
	if !ok {
		return false
	}
	if minorEnd == len(s) {
		*dst = goVersion{raw: raw, major: major, minor: minor, bigNum: bigMaj || bigMin}
		return true
	}
	if s[minorEnd] != '.' {
		return false
	}
	patch, patchEnd, bigPat, ok := scanGoUint(s, minorEnd+1)
	if !ok {
		return false
	}
	i := patchEnd
	var pre string
	if i < len(s) && s[i] == '-' {
		start := i + 1
		end, ok := scanPrereleaseIdentifiers(s, start)
		if !ok {
			return false
		}
		pre = s[start:end]
		i = end
	}
	if i < len(s) && s[i] == '+' {
		end, ok := scanBuildIdentifiers(s, i+1)
		if !ok {
			return false
		}
		i = end
	}
	if i != len(s) {
		return false
	}
	*dst = goVersion{raw: raw, pre: pre, major: major, minor: minor, patch: patch, bigNum: bigMaj || bigMin || bigPat}
	return true
}

func compareGo(v, w *goVersion) int {
	if v.bigNum || w.bigNum {
		return compareGoBig(v, w)
	}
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
	return compareGoPrerelease(v.pre, w.pre)
}

func extractGoNumStrings(raw string) (major, minor, patch string) {
	s := raw
	if len(s) > 0 && s[0] == 'v' {
		s = s[1:]
	}
	end := len(s)
	for i := range len(s) {
		if s[i] == '-' || s[i] == '+' {
			end = i
			break
		}
	}
	core := s[:end]
	major, rest, ok := strings.Cut(core, ".")
	if !ok {
		return major, "0", "0"
	}
	minor, patch, ok = strings.Cut(rest, ".")
	if !ok {
		return major, minor, "0"
	}
	return major, minor, patch
}

func compareGoBig(v, w *goVersion) int {
	vmaj, vmin, vpat := extractGoNumStrings(v.raw)
	wmaj, wmin, wpat := extractGoNumStrings(w.raw)
	if c := compareNumericStrings(vmaj, wmaj); c != 0 {
		return c
	}
	if c := compareNumericStrings(vmin, wmin); c != 0 {
		return c
	}
	if c := compareNumericStrings(vpat, wpat); c != 0 {
		return c
	}
	if v.pre == w.pre {
		return 0
	}
	return compareGoPrerelease(v.pre, w.pre)
}

func compareNumericStrings(a, b string) int {
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func compareGoPrerelease(a, b string) int {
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
			return compareNumericStrings(x, y)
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
