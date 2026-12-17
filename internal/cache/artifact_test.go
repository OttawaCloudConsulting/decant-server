// SPDX-License-Identifier: AGPL-3.0-or-later

package cache

import (
	"bytes"
	"strings"
	"testing"
)

func TestCopyArtifactStreamLimit(t *testing.T) {
	for _, tc := range []struct {
		body, staged, remaining string
		count                   int64
	}{
		{"abc", "abc", "", 3},
		{"abcd", "abcd", "", 4},
		{"abcdef", "abcd", "f", 5},
	} {
		src := strings.NewReader(tc.body)
		var dst bytes.Buffer
		n, err := copyArtifact(&dst, src, 4)
		if err != nil || n != tc.count || dst.String() != tc.staged || src.Len() != len(tc.remaining) {
			t.Errorf("copyArtifact(%q) = %d, %v, staged %q, %d bytes left", tc.body, n, err, dst.String(), src.Len())
		}
	}
}
