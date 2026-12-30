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
	major, minor, patch string
	pre                 string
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
	majorEnd, ok := scanNumeric(s, 0)
	if !ok {
		return false
	}
	major := s[:majorEnd]
	if majorEnd == len(s) {
		*dst = goVersion{raw: raw, major: major, minor: "0", patch: "0"}
		return true
	}
	if s[majorEnd] != '.' {
		return false
	}
	minorEnd, ok := scanNumeric(s, majorEnd+1)
	if !ok {
		return false
	}
	minor := s[majorEnd+1 : minorEnd]
	if minorEnd == len(s) {
		*dst = goVersion{raw: raw, major: major, minor: minor, patch: "0"}
		return true
	}
	if s[minorEnd] != '.' {
		return false
	}
	patchEnd, ok := scanNumeric(s, minorEnd+1)
	if !ok {
		return false
	}
	patch := s[minorEnd+1 : patchEnd]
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
	*dst = goVersion{raw: raw, major: major, minor: minor, patch: patch, pre: pre}
	return true
}

func compareGo(v, w *goVersion) int {
	if c := compareNumericStrings(v.major, w.major); c != 0 {
		return c
	}
	if c := compareNumericStrings(v.minor, w.minor); c != 0 {
		return c
	}
	if c := compareNumericStrings(v.patch, w.patch); c != 0 {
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
