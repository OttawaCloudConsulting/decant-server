// SPDX-License-Identifier: AGPL-3.0-or-later

package update

import (
	"regexp"
	"strconv"
	"strings"
)

// version is a MAJOR.MINOR.PATCH release. A prerelease sorts before the release it precedes.
type version struct {
	core [3]int
	pre  bool
}

var releaseTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// parseVersion reads "0.14.2" or "v0.14.2-rc.1". Anything else, such as "(devel)", is not a version.
func parseVersion(s string) (version, bool) {
	s = strings.TrimPrefix(s, "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 || hasPre && pre == "" {
		return version{}, false
	}
	v := version{pre: hasPre}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return version{}, false
		}
		v.core[i] = n
	}
	return v, true
}

func (a version) less(b version) bool {
	for i := range a.core {
		if a.core[i] != b.core[i] {
			return a.core[i] < b.core[i]
		}
	}
	return a.pre && !b.pre
}
