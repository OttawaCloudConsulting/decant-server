// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"
)

// nugetComparer parses NuGet versions exactly as NuGet.Versioning 8.0.0's NuGetVersion.TryParse
// does, and orders them as VersionComparer.Default does.
type nugetComparer struct{}

type nugetVersion struct {
	raw  string
	nums [4]int32
	pre  string
}

func (nugetComparer) Parse(s string) (Version, error) {
	var v nugetVersion
	if !parseNuGetStrictInto(s, &v) {
		return nil, fmt.Errorf("%w: nuget: %q", ErrInvalid, s)
	}
	return &v, nil
}

func (v *nugetVersion) Compare(other Version) (int, error) {
	w, ok := other.(*nugetVersion)
	if !ok {
		return 0, fmt.Errorf("%w: nuget and %T", ErrIncomparable, other)
	}
	return compareNuGet(v, w), nil
}

func compareNuGet(v, w *nugetVersion) int {
	for i := range 4 {
		if v.nums[i] != w.nums[i] {
			if v.nums[i] < w.nums[i] {
				return -1
			}
			return 1
		}
	}
	if v.pre == w.pre {
		return 0
	}
	return compareNuGetPrerelease(v.pre, w.pre)
}

func compareNuGetPrerelease(a, b string) int {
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
		xn, xNum := nugetPreInt32(x)
		yn, yNum := nugetPreInt32(y)
		switch {
		case xNum && yNum:
			if xn != yn {
				if xn < yn {
					return -1
				}
				return 1
			}
		case xNum:
			return -1
		case yNum:
			return 1
		default:
			if c := compareASCIIFold(x, y); c != 0 {
				return c
			}
		}
	}
	return cmp.Compare(len(a), len(b))
}

func nugetPreInt32(s string) (int32, bool) {
	if s == "" {
		return 0, false
	}
	neg := false
	i := 0
	if s[0] == '-' {
		neg = true
		i = 1
		if i == len(s) {
			return 0, false
		}
	}
	var limit uint64 = math.MaxInt32
	if neg {
		limit = math.MaxInt32 + 1
	}
	var n uint64
	for ; i < len(s); i++ {
		if !isDigit(s[i]) {
			return 0, false
		}
		n = n*10 + uint64(s[i]-'0')
		if n > limit {
			return 0, false
		}
	}
	if neg {
		return int32(-int64(n)), true
	}
	return int32(n), true
}

func compareASCIIFold(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			if ca < cb {
				return -1
			}
			return 1
		}
	}
	return cmp.Compare(len(a), len(b))
}

func (v *nugetVersion) String() string { return v.raw }

func trimSpaceFast(s string) string {
	if len(s) == 0 {
		return s
	}
	if s[0] > ' ' && s[0] < utf8.RuneSelf && s[len(s)-1] > ' ' && s[len(s)-1] < utf8.RuneSelf {
		return s
	}
	return strings.TrimSpace(s)
}

// parseNuGetStrict parses a NuGet version in a single pass, accepting exactly what
// NuGet.Versioning 8.0.0's NuGetVersion.TryParse accepts: surrounding Unicode whitespace,
// 1 to 4 dot-separated int32 version numbers (each optionally surrounded by Unicode whitespace,
// leading zeros allowed), an optional "-" prerelease of dot-separated [0-9A-Za-z-] labels
// without leading-zero numeric labels, and an optional "+" build metadata of dot-separated
// [0-9A-Za-z-] labels.
func parseNuGetStrictInto(raw string, dst *nugetVersion) bool {
	s := trimSpaceFast(raw)
	if s == "" {
		return false
	}
	end := 0
	for end < len(s) && s[end] != '-' && s[end] != '+' {
		end++
	}
	numbers, suffix := s[:end], s[end:]
	var nums [4]int32
	count := 0
	for rest, more := numbers, true; more; {
		if count == 4 {
			return false
		}
		var part string
		part, rest, more = strings.Cut(rest, ".")
		t := trimSpaceFast(part)
		n, ok := parseNuGetInt32(t)
		if !ok {
			return false
		}
		nums[count] = n
		count++
	}
	var pre string
	if len(suffix) > 0 && suffix[0] == '-' {
		rest := suffix[1:]
		preStr, build, hasBuild := strings.Cut(rest, "+")
		if !validNuGetPrerelease(preStr) {
			return false
		}
		pre = preStr
		if hasBuild && !validNuGetBuild(build) {
			return false
		}
	} else if len(suffix) > 0 && suffix[0] == '+' {
		if !validNuGetBuild(suffix[1:]) {
			return false
		}
	}
	*dst = nugetVersion{raw: raw, nums: nums, pre: pre}
	return true
}

func validNuGetPrerelease(pre string) bool {
	if pre == "" {
		return false
	}
	for i := 0; ; {
		j := i
		allDigits := true
		for j < len(pre) && isIdentChar(pre[j]) {
			if !isDigit(pre[j]) {
				allDigits = false
			}
			j++
		}
		if j == i || (allDigits && j-i > 1 && pre[i] == '0') {
			return false
		}
		if j == len(pre) {
			return true
		}
		if pre[j] != '.' {
			return false
		}
		i = j + 1
	}
}

func validNuGetBuild(build string) bool {
	if build == "" {
		return false
	}
	for i := 0; ; {
		j := i
		for j < len(build) && isIdentChar(build[j]) {
			j++
		}
		if j == i {
			return false
		}
		if j == len(build) {
			return true
		}
		if build[j] != '.' {
			return false
		}
		i = j + 1
	}
}

// parseNuGetInt32 parses a decimal number of at most 2^31-1, leading zeros allowed.
func parseNuGetInt32(digits string) (int32, bool) {
	if digits == "" {
		return 0, false
	}
	var n int64
	for i := 0; i < len(digits); i++ {
		if !isDigit(digits[i]) {
			return 0, false
		}
		if n = n*10 + int64(digits[i]-'0'); n > math.MaxInt32 {
			return 0, false
		}
	}
	return int32(n), true
}
