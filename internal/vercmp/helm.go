// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"deps.dev/util/semver"
)

type helmComparer struct{}
type helmVersion struct {
	raw string
	v   *semver.Version
}

// Match explicit SemVer chart versions. The registry encodes '+' as '_' only
// on the wire. Refuse prereleases the comparison library misorders.
func (helmComparer) Parse(s string) (Version, error) {
	number := strings.TrimPrefix(s, "v")
	if !strictSemver(number, nil) {
		return nil, fmt.Errorf("%w: helm: %q", ErrInvalid, s)
	}
	if id, bad := misordered(number); bad {
		return nil, fmt.Errorf("%w: helm: unsupported prerelease identifier %q", ErrInvalid, id)
	}
	v, err := semver.DefaultSystem.Parse(number)
	if err != nil {
		return nil, fmt.Errorf("%w: helm: %q: %v", ErrInvalid, s, err)
	}
	return helmVersion{s, v}, nil
}

func (v helmVersion) Compare(other Version) (int, error) {
	w, ok := other.(helmVersion)
	if !ok {
		return 0, fmt.Errorf("%w: helm and %T", ErrIncomparable, other)
	}
	return v.v.Compare(w.v), nil
}

func (v helmVersion) String() string { return v.raw }

// deps.dev treats hyphen-prefixed digits as negative numbers and integers
// above MaxInt64 as text. Keep refusing those chart versions.
func misordered(core string) (string, bool) {
	pre, _, _ := strings.Cut(core, "+")
	_, pre, ok := strings.Cut(pre, "-")
	if !ok {
		return "", false
	}
	for id := range strings.SplitSeq(pre, ".") {
		digits := strings.TrimPrefix(id, "-")
		if digits == "" || strings.Trim(digits, "0123456789") != "" {
			continue
		}
		if digits != id {
			return id, true
		}
		if n, err := strconv.ParseUint(id, 10, 64); err != nil || n > math.MaxInt64 {
			return id, true
		}
	}
	return "", false
}
