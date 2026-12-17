// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
)

func BenchmarkPerfLockfile(b *testing.B) {
	for _, tc := range []struct {
		name   string
		format lockfile.Format
		file   string
	}{
		{"package-lock", lockfile.PackageLock, "ci-load.lock-v2.json"},
		{"cyclonedx", lockfile.CycloneDX, "ci-load.syft.cdx.json"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(raw)))
			for b.Loop() {
				if _, err := lockfile.Parse(tc.format, raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
