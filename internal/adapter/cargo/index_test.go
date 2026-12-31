// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseCrateIndexBlankLineHeavyBoundedAlloc(t *testing.T) {
	ck := strings.Repeat("a", 64)
	validLine := `{"name":"demo","vers":"1.0.0","deps":[],"cksum":"` + ck + `","features":{},"yanked":false}` + "\n"

	// 1 MiB of blank lines surrounding a single valid entry must not size tables by newline count.
	var buf bytes.Buffer
	buf.Write(bytes.Repeat([]byte{'\n'}, 512<<10))
	buf.WriteString(validLine)
	buf.Write(bytes.Repeat([]byte{'\n'}, 512<<10))

	idx, err := parseCrateIndex(buf.Bytes(), "demo")
	if err != nil {
		t.Fatalf("parseCrateIndex: %v", err)
	}
	if len(idx.entries) != 1 || len(idx.versions) != 1 || idx.versions[0].Version != "1.0.0" {
		t.Fatalf("got %d entries / %+v, want 1 entry 1.0.0", len(idx.entries), idx.versions)
	}
	if cap(idx.entries) > 16 {
		t.Fatalf("cap(idx.entries) = %d, want bounded preallocation", cap(idx.entries))
	}
	if idx.tab != nil {
		t.Fatalf("idx.tab allocated (%d slots) for 1-entry index", len(idx.tab))
	}

	// Pure blank-line body also bounds preallocation.
	emptyIdx, err := parseCrateIndex(bytes.Repeat([]byte{'\n'}, 1<<20), "demo")
	if err != nil {
		t.Fatalf("parseCrateIndex(blank): %v", err)
	}
	if len(emptyIdx.entries) != 0 || cap(emptyIdx.entries) > 16 {
		t.Fatalf("emptyIdx len=%d cap=%d", len(emptyIdx.entries), cap(emptyIdx.entries))
	}
}
