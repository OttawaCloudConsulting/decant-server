// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeUpstreamZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func zipNames(t *testing.T, path string) []string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var names []string
	for _, zf := range zr.File {
		names = append(names, zf.Name)
	}
	slices.Sort(names)
	return names
}

func TestFixtureExportAge(t *testing.T) {
	for _, age := range []time.Duration{0, 59 * time.Minute, 61 * time.Minute, 48 * time.Hour} {
		t.Run(age.String(), func(t *testing.T) {
			out := t.TempDir()
			before := time.Now().Add(-age)
			if err := runBuild([]string{"-fixtures-only", "-age", age.String(), "-ecosystem", "NuGet", "-records", "records", "-out", out}); err != nil {
				t.Fatal(err)
			}
			after := time.Now().Add(-age)
			h, closeZips, err := mirror(out)
			if err != nil {
				t.Fatal(err)
			}
			defer closeZips()

			csv, err := os.ReadFile(filepath.Join(out, "NuGet", "modified_id.csv"))
			if err != nil {
				t.Fatal(err)
			}
			stamp, _, _ := strings.Cut(string(csv), ",")
			snapshot, err := time.Parse(time.RFC3339Nano, stamp)
			if err != nil || snapshot.Before(before) || snapshot.After(after) {
				t.Fatalf("modified time %q outside [%s, %s]: %v", stamp, before, after, err)
			}
			for _, name := range []string{"all.zip", "modified_id.csv"} {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					w := httptest.NewRecorder()
					h.ServeHTTP(w, httptest.NewRequest(method, "/NuGet/"+name, nil))
					want := snapshot.Format(http.TimeFormat)
					if got := w.Header().Get("Last-Modified"); w.Code != http.StatusOK || got != want {
						t.Errorf("%s %s: %d Last-Modified %q, want 200 %q", method, name, w.Code, got, want)
					}
				}
			}
		})
	}
}

func TestInvalidFixtureOptions(t *testing.T) {
	for _, args := range [][]string{
		{"-fixtures-only", "-age", "-1h"},
		{"-age", "48h"},
		{"-fixtures-only", "-zip", "all.zip"},
		{"-fixtures-only", "-csv", "modified_id.csv"},
	} {
		if err := runBuild(args); err == nil {
			t.Errorf("build %v succeeded", args)
		}
	}
}

func TestBuildsAndServesEachEcosystem(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "mirror")
	records := filepath.Join(dir, "records")
	os.Mkdir(records, 0o755)
	for name, body := range map[string]string{
		"MAL-T-1.json": `{"id":"MAL-T-1","affected":[{"package":{"ecosystem":"npm","name":"left-pad"}}]}`,
		"MAL-T-2.json": `{"id":"MAL-T-2","affected":[{"package":{"ecosystem":"PyPI","name":"pyjokes"}}]}`,
	} {
		if err := os.WriteFile(filepath.Join(records, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for eco, record := range map[string]string{"npm": `{"id":"GHSA-1","summary":"npm"}`, "PyPI": `{"id":"GHSA-1","summary":"PyPI"}`} {
		zipPath, csvPath := filepath.Join(dir, eco+".zip"), filepath.Join(dir, eco+".csv")
		writeUpstreamZip(t, zipPath, map[string]string{"GHSA-1.json": record})
		if err := os.WriteFile(csvPath, []byte("2026-01-01T00:00:00Z,GHSA-1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := runBuild([]string{"-ecosystem", eco, "-out", out, "-zip", zipPath, "-csv", csvPath, "-records", records}); err != nil {
			t.Fatalf("build -ecosystem %s: %v", eco, err)
		}
	}
	if got := zipNames(t, filepath.Join(out, "npm", "all.zip")); !slices.Equal(got, []string{"GHSA-1.json", "MAL-T-1.json"}) {
		t.Errorf("npm/all.zip holds %v", got)
	}
	if got := zipNames(t, filepath.Join(out, "PyPI", "all.zip")); !slices.Equal(got, []string{"GHSA-1.json", "MAL-T-2.json"}) {
		t.Errorf("PyPI/all.zip holds %v", got)
	}
	if err := runBuild([]string{"-ecosystem", "Maven", "-out", out, "-zip", filepath.Join(dir, "npm.zip"), "-csv", filepath.Join(dir, "npm.csv"), "-records", records}); err == nil ||
		!strings.Contains(err.Error(), "no crafted records for Maven") {
		t.Errorf("build -ecosystem Maven: %v, want no crafted records", err)
	}

	h, closeZips, err := mirror(out)
	if err != nil {
		t.Fatal(err)
	}
	defer closeZips()
	for _, tc := range []struct {
		path   string
		status int
		body   string
	}{
		{"/npm/GHSA-1.json", 200, `{"id":"GHSA-1","summary":"npm"}`},
		{"/PyPI/GHSA-1.json", 200, `{"id":"GHSA-1","summary":"PyPI"}`},
		{"/PyPI/MAL-T-2.json", 200, `"pyjokes"`},
		{"/PyPI/MAL-T-1.json", 404, ""},
		{"/npm/modified_id.csv", 200, ",MAL-T-1\n2026-01-01T00:00:00Z,GHSA-1\n"},
		{"/Maven/GHSA-1.json", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.body) {
			t.Errorf("GET %s: %d %q, want %d containing %q", tc.path, w.Code, w.Body, tc.status, tc.body)
		}
	}
}
