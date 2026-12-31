// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"math"
	"strings"
)

// cargoComparer parses and orders Rust crate versions matching Rust's semver::Version::parse
// and semver::Version::cmp_precedence: strict 3-part MAJOR.MINOR.PATCH (u64 components, no
// leading zeros, no wildcards or partial versions), optional SemVer 2.0.0 prerelease, and
// optional build metadata (validated and ignored in precedence).
type cargoComparer struct{}

// cargoKey holds the precedence-relevant fields of a Cargo version by value so MatcherSet
// can store and binary-search Cargo bounds contiguously without interface or pointer chasing.
type cargoKey struct {
	major, minor, patch uint64
	pre                 string
}

type cargoVersion struct {
	raw string
	key cargoKey
}

func (cargoComparer) Parse(s string) (Version, error) {
	var v cargoVersion
	if !parseCargoInto(s, &v) {
		return nil, fmt.Errorf("%w: cargo: %q", ErrInvalid, s)
	}
	return &v, nil
}

func (v *cargoVersion) Compare(other Version) (int, error) {
	w, ok := other.(*cargoVersion)
	if !ok {
		return 0, fmt.Errorf("%w: cargo and %T", ErrIncomparable, other)
	}
	return compareCargo(v, w), nil
}

func (v *cargoVersion) String() string { return v.raw }

// scanCargoUint64 parses a strict semver NUMERICIDENTIFIER (0|[1-9]\d*) fitting in uint64,
// matching Rust semver::Version's u64 major/minor/patch fields.
func scanCargoUint64(s string, i int) (val uint64, end int, ok bool) {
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
	// Any 1..19-digit decimal integer fits in uint64 without overflow.
	limit := min(i+19, len(s))
	for j < limit && isDigit(s[j]) {
		n = n*10 + uint64(s[j]-'0')
		j++
	}
	if j < len(s) && isDigit(s[j]) {
		d := uint64(s[j] - '0')
		if n > (math.MaxUint64-d)/10 {
			return 0, i, false
		}
		n = n*10 + d
		j++
		if j < len(s) && isDigit(s[j]) {
			return 0, i, false
		}
	}
	return n, j, true
}

func parseCargoKey(raw string, dst *cargoKey) bool {
	if len(raw) == 0 {
		return false
	}
	major, j, ok := scanCargoUint64(raw, 0)
	if !ok || j >= len(raw) || raw[j] != '.' {
		return false
	}
	minor, j, ok := scanCargoUint64(raw, j+1)
	if !ok || j >= len(raw) || raw[j] != '.' {
		return false
	}
	patch, i, ok := scanCargoUint64(raw, j+1)
	if !ok {
		return false
	}
	var pre string
	if i < len(raw) && raw[i] == '-' {
		start := i + 1
		end, ok := scanPrereleaseIdentifiers(raw, start)
		if !ok {
			return false
		}
		pre = raw[start:end]
		i = end
	}
	if i < len(raw) && raw[i] == '+' {
		end, ok := scanBuildIdentifiers(raw, i+1)
		if !ok {
			return false
		}
		i = end
	}
	if i != len(raw) {
		return false
	}
	*dst = cargoKey{major: major, minor: minor, patch: patch, pre: pre}
	return true
}

func parseCargoInto(raw string, dst *cargoVersion) bool {
	if !parseCargoKey(raw, &dst.key) {
		return false
	}
	dst.raw = raw
	return true
}

func compareCargoKey(v, w *cargoKey) int {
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
	return compareCargoPrerelease(v.pre, w.pre)
}

func compareCargo(v, w *cargoVersion) int {
	return compareCargoKey(&v.key, &w.key)
}

func compareCargoPrerelease(a, b string) int {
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
