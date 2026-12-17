// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile_test

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
)

// TestRequirementsContinuationLinear: joining continuation lines takes memory in proportion to
// the file. 200,000 lines of a lone backslash, 400 KB, continue into one logical line; joining
// them by copying the line so far for each one allocated about 40 GB and took seconds.
func TestRequirementsContinuationLinear(t *testing.T) {
	b := []byte(strings.Repeat("\\\n", 200_000))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f, err := lockfile.Parse(lockfile.Requirements, b)
	runtime.ReadMemStats(&after)
	if err != nil || len(f.Entries) != 0 || len(f.Skipped) != 0 {
		t.Fatalf("Parse: %v, %d entries, %d skipped; want an empty file", err, len(f.Entries), len(f.Skipped))
	}
	if alloc, bound := after.TotalAlloc-before.TotalAlloc, 64*uint64(len(b)); alloc > bound {
		t.Errorf("parsing %d bytes of continuation lines allocated %d bytes, want at most %d", len(b), alloc, bound)
	}
	// The join keeps pip's meaning: the backslash goes and a space joins the next line.
	f, err = lockfile.Parse(lockfile.Requirements, []byte("six\\\n==\\\n1.16.0 \\\n  --hash=sha256:00\nidna==3.10\n"))
	if got := fmt.Sprint(f.Entries); err != nil || len(f.Skipped) != 0 || got != "[{line 1 pypi six 1.16.0} {line 5 pypi idna 3.10}]" {
		t.Errorf("joined lines: %v, %s, %+v", err, got, f.Skipped)
	}
}

// boundsFormats builds a file of each format that names n package versions, or has n parts that
// name none.
var boundsFormats = []struct {
	format            lockfile.Format
	entries, unusable func(n int) []byte
	firstSkipped      string
}{
	{
		format: lockfile.Requirements,
		entries: func(n int) []byte {
			var b strings.Builder
			for i := range n {
				fmt.Fprintf(&b, "p%d==1.0\n", i)
			}
			return []byte(b.String())
		},
		unusable:     func(n int) []byte { return []byte(strings.Repeat("a\n", n)) },
		firstSkipped: "line 1",
	},
	{
		format: lockfile.CycloneDX,
		entries: func(n int) []byte {
			cs := make([]string, n)
			for i := range cs {
				cs[i] = fmt.Sprintf(`{"purl":"pkg:npm/p%d@1.0.0"}`, i)
			}
			return []byte(`{"bomFormat":"CycloneDX","components":[` + strings.Join(cs, ",") + `]}`)
		},
		unusable: func(n int) []byte {
			return []byte(`{"bomFormat":"CycloneDX","components":[` + strings.TrimSuffix(strings.Repeat("{},", n), ",") + `]}`)
		},
		firstSkipped: "",
	},
	{
		format: lockfile.PackageLock,
		entries: func(n int) []byte {
			ps := make([]string, n)
			for i := range ps {
				ps[i] = fmt.Sprintf(`"node_modules/p%07d":{"version":"1.0.0","resolved":"https://registry.npmjs.org/p/-/p-1.0.0.tgz"}`, i)
			}
			return []byte(`{"lockfileVersion":3,"packages":{` + strings.Join(ps, ",") + `}}`)
		},
		unusable: func(n int) []byte {
			ps := make([]string, n)
			for i := range ps {
				ps[i] = fmt.Sprintf(`"packages/w%07d":{}`, i)
			}
			return []byte(`{"lockfileVersion":3,"packages":{` + strings.Join(ps, ",") + `}}`)
		},
		firstSkipped: "packages/w0000000",
	},
}

// TestEntryCap: each format reads a file of MaxEntries package versions, and refuses one more.
func TestEntryCap(t *testing.T) {
	for _, tc := range boundsFormats {
		f, err := lockfile.Parse(tc.format, tc.entries(lockfile.MaxEntries))
		if err != nil || len(f.Entries) != lockfile.MaxEntries {
			t.Errorf("%s with %d entries: %d read, %v; want all", tc.format, lockfile.MaxEntries, len(f.Entries), err)
		}
		f, err = lockfile.Parse(tc.format, tc.entries(lockfile.MaxEntries+1))
		if err == nil || !strings.Contains(err.Error(), "more than 50000 package versions") {
			t.Errorf("%s with %d entries: %d read, %v; want refused", tc.format, lockfile.MaxEntries+1, len(f.Entries), err)
		}
	}
}

// TestSkippedCap: each format keeps the first MaxSkipped parts that name no version, and counts
// the rest.
func TestSkippedCap(t *testing.T) {
	const n = lockfile.MaxSkipped + 4_000
	for _, tc := range boundsFormats {
		f, err := lockfile.Parse(tc.format, tc.unusable(n))
		if err != nil || len(f.Skipped) != lockfile.MaxSkipped || f.SkippedOmitted != n-lockfile.MaxSkipped {
			t.Errorf("%s with %d unusable parts: %v, %d skipped and %d omitted; want %d and %d",
				tc.format, n, err, len(f.Skipped), f.SkippedOmitted, lockfile.MaxSkipped, n-lockfile.MaxSkipped)
			continue
		}
		if f.Skipped[0].Where != tc.firstSkipped {
			t.Errorf("%s: the first skipped is %q, want %q, the file's first", tc.format, f.Skipped[0].Where, tc.firstSkipped)
		}
	}
}

// TestLargestFileMemory: a file as large as a check reads, 8 MiB (maxCheckBody in internal/api),
// of the smallest parts that each format reads, parses in memory bounded by the caps, not by how
// many parts it has. Bytes allocated bound the heap's peak from above. Keeping every component
// until the end, an 8 MiB CycloneDX document of empty components allocated 1.2 GB.
func TestLargestFileMemory(t *testing.T) {
	const size, bound = 8 << 20, 64 << 20
	for _, tc := range []struct {
		name             string
		format           lockfile.Format
		head, part, tail string
		// skipped is whether each part is skipped; refused is whether the file names too many
		// versions.
		skipped, refused bool
	}{
		{"empty components", lockfile.CycloneDX, `{"bomFormat":"CycloneDX","components":[`, `{},`, `{}]}`, true, false},
		{"components", lockfile.CycloneDX, `{"bomFormat":"CycloneDX","components":[`, `{"purl":"pkg:npm/a@1"},`, `{}]}`, false, true},
		{"workspace folders", lockfile.PackageLock, `{"lockfileVersion":3,"packages":{`, `"w%07d":{},`, `"":{}}}`, true, false},
		{"packages", lockfile.PackageLock, `{"lockfileVersion":3,"packages":{`, `"node_modules/a%07d":{"version":"1"},`, `"":{}}}`, false, true},
		{"blank lines", lockfile.Requirements, "", "\n", "", false, false},
	} {
		var b strings.Builder
		b.WriteString(tc.head)
		n := 0
		for ; ; n++ {
			part := tc.part
			if strings.Contains(part, "%") {
				part = fmt.Sprintf(part, n)
			}
			if b.Len()+len(part)+len(tc.tail) > size {
				break
			}
			b.WriteString(part)
		}
		b.WriteString(tc.tail)
		in := []byte(b.String())
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f, err := lockfile.Parse(tc.format, in)
		runtime.ReadMemStats(&after)
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > bound {
			t.Errorf("%s of %d %s: allocated %d MiB, want at most %d", tc.format, n, tc.name, alloc>>20, bound>>20)
		}
		wantSkipped := 0
		if tc.skipped {
			wantSkipped = n
			if tc.format == lockfile.CycloneDX {
				wantSkipped++ // the tail's component
			}
		}
		switch {
		case tc.refused:
			if err == nil || !strings.Contains(err.Error(), "more than 50000 package versions") {
				t.Errorf("%s of %d %s: %v, want refused", tc.format, n, tc.name, err)
			}
		case err != nil || len(f.Entries) != 0 || len(f.Skipped)+f.SkippedOmitted != wantSkipped || len(f.Skipped) > lockfile.MaxSkipped:
			t.Errorf("%s of %d %s: %v, %d entries, %d skipped and %d omitted; want %d skipped in all",
				tc.format, n, tc.name, err, len(f.Entries), len(f.Skipped), f.SkippedOmitted, wantSkipped)
		}
	}
}

// TestCycloneDXNestedOrder: entries and skipped parts come in the order their components open,
// a parent before what it nests, even when the parent's package URL follows its components.
func TestCycloneDXNestedOrder(t *testing.T) {
	f, err := lockfile.Parse(lockfile.CycloneDX, []byte(`{"bomFormat":"CycloneDX","components":[
		{"components":[{"purl":"pkg:npm/child@1.0.0"},{"name":"r"}],"purl":"pkg:npm/parent@1.0.0"},
		{"components":[{"name":"s"}],"name":"q"},
		{"purl":"pkg:npm/last@1.0.0"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var entries, skipped []string
	for _, e := range f.Entries {
		entries = append(entries, e.Name)
	}
	for _, s := range f.Skipped {
		skipped = append(skipped, s.Where)
	}
	if !slices.Equal(entries, []string{"parent", "child", "last"}) || !slices.Equal(skipped, []string{"r", "q", "s"}) {
		t.Errorf("entries %v and skipped %v, want [parent child last] and [r q s]", entries, skipped)
	}
}
