// SPDX-License-Identifier: AGPL-3.0-or-later

package fs_test

import (
	"bytes"
	"io"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
)

func TestOpenRange(t *testing.T) {
	s, err := blobfs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var _ blob.RangeReader = s

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	w, err := s.Stage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	d, err := w.Commit(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name           string
		offset, length int64
		want           string
	}{
		{"full", 0, -1, string(payload)},
		{"prefix", 0, 10, "0123456789"},
		{"middle", 10, 6, "abcdef"},
		{"suffix-unbounded", 30, -1, "uvwxyz"},
		{"suffix-bounded", 30, 6, "uvwxyz"},
		{"zero-length", 5, 0, ""},
		{"at-eof", int64(len(payload)), -1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc, err := s.OpenRange(t.Context(), d, tc.offset, tc.length)
			if err != nil {
				t.Fatalf("OpenRange(%d, %d): %v", tc.offset, tc.length, err)
			}
			got, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, []byte(tc.want)) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}

	if _, err := s.OpenRange(t.Context(), d, -1, 5); err == nil {
		t.Error("expected error for negative offset")
	}
}
