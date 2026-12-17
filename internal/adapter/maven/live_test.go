// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package maven_test

import (
	"crypto/sha1"
	"encoding/hex"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// dataDir is where scripts/record-maven-fixtures writes the live set, recorded from Central by:
//
//	go run ./scripts/record-maven-fixtures -out data/maven < internal/adapter/maven/testdata/live-artifacts.txt
func dataDir() string {
	if d := os.Getenv("DECANT_MAVEN_DATA"); d != "" {
		return d
	}
	return "../../../data/maven"
}

// recorded lists every document in the live set by path below the repository root, split into
// maven-metadata.xml documents and file sidecars.
func recorded(t *testing.T) (metadata, sidecars []string) {
	t.Helper()
	dir := dataDir()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		switch {
		case d.Name() == "maven-metadata.xml":
			metadata = append(metadata, rel)
		case strings.HasSuffix(rel, ".sha1") && d.Name() != "maven-metadata.xml.sha1":
			sidecars = append(sidecars, rel)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(metadata) == 0 {
		t.Fatalf("no maven-metadata.xml under %s. Run: go run ./scripts/record-maven-fixtures -out data/maven < internal/adapter/maven/testdata/live-artifacts.txt", dir)
	}
	return metadata, sidecars
}

// TestLiveRenderUnchanged renders every recorded maven-metadata.xml with nothing withheld. The
// bytes equal Central's, and the rendered maven-metadata.xml.sha1 equals the digest in Central's
// own sidecar. It logs one line per document, the list of what was recorded.
func TestLiveRenderUnchanged(t *testing.T) {
	metadata, _ := recorded(t)
	var versions int
	for _, meta := range metadata {
		raw := read(t, dataDir(), meta)
		src := adaptertest.Source{meta: {Body: raw}}
		idx := index(t, parse(t, meta, nil), src)
		if got := render(t, idx); got.Status != 200 || string(got.Body) != string(raw) {
			t.Errorf("%s: render with nothing withheld differs from Central's %d bytes", meta, len(raw))
		}
		sum := sha1.Sum(raw)
		got := string(render(t, index(t, parse(t, meta+".sha1", nil), src)).Body)
		central := sidecarHex(read(t, dataDir(), meta+".sha1"))
		switch {
		case got != hex.EncodeToString(sum[:]):
			t.Errorf("%s: rendered sidecar %s is not the SHA-1 of the document, %x", meta, got, sum)
		case got != central:
			t.Errorf("%s: rendered sidecar %s, Central's %s", meta, got, central)
		}
		versions += len(idx.Versions())
		t.Logf("%s\t%d bytes\t%d versions\tsha1 %s", meta, len(raw), len(idx.Versions()), got)
	}
	t.Logf("%d documents, %d versions: bytes and SHA-1 equal Central's", len(metadata), versions)
}

// TestLiveConformance runs adaptertest on every recorded artifact metadata, under adaptertest's
// views and a fourth that withholds the newest version by the Maven comparer.
func TestLiveConformance(t *testing.T) {
	metadata, _ := recorded(t)
	comparer, _ := vercmp.For(core.Maven)
	var files int
	for _, meta := range metadata {
		f := load(t, dataDir(), meta)
		t.Run(f.Name, func(t *testing.T) {
			adaptertest.Run(t, maven.Adapter{}, f, base, links(f))
			var newest vercmp.Version
			for _, v := range index(t, parse(t, meta, nil), adaptertest.Source{meta: f.Doc}).Versions() {
				pv, _ := comparer.Parse(v.Version)
				if newest == nil {
					newest = pv
				} else if c, _ := pv.Compare(newest); c > 0 {
					newest = pv
				}
			}
			withhold := func(_ int, v core.VersionRef) bool { return newest != nil && v.Version == newest.String() }
			for _, err := range adaptertest.Check(maven.Adapter{}, f, base, withhold, links(f)) {
				t.Errorf("newest %s withheld: %v", newest, err)
			}
			files += len(f.Others)
		})
	}
	t.Logf("%d documents, %d file sidecars", len(metadata), files)
}

// TestLiveSidecars indexes every recorded file sidecar through the file's own request, and counts
// the body forms Central serves.
func TestLiveSidecars(t *testing.T) {
	_, sidecars := recorded(t)
	forms := map[string]int{}
	for _, s := range sidecars {
		body := read(t, dataDir(), s)
		file := strings.TrimSuffix(s, ".sha1")
		req := parse(t, file, nil)
		at, ok := index(t, req, adaptertest.Source{s: {Body: body}}).Locate(req.Artifact)
		if want := path.Base(path.Dir(file)); !ok || at.Version.Version != want || at.Integrity.Algorithm != core.SHA1 {
			t.Errorf("%s: Locate = %+v %v, want version %s", file, at, ok, want)
		}
		switch fields := strings.Fields(string(body)); {
		case strings.HasPrefix(string(body), "SHA1"):
			forms["BSD"]++
		case len(fields) == 1:
			forms["bare hex"]++
		default:
			forms["hex and name"]++
		}
	}
	t.Logf("%d sidecars located: %v", len(sidecars), forms)
}

// TestLiveUnlisted locates each file of a version that its artifact's metadata does not list.
func TestLiveUnlisted(t *testing.T) {
	b, err := os.ReadFile("testdata/live-artifacts.txt")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		parts := strings.Split(strings.TrimSpace(line), ":")
		if len(parts) != 3 || strings.HasPrefix(parts[0], "#") {
			continue
		}
		dir := strings.ReplaceAll(parts[0], ".", "/") + "/" + parts[1]
		listed := readListing(t, read(t, dataDir(), dir+"/maven-metadata.xml")).Versioning.Versions
		if slices.Contains(listed, parts[2]) {
			t.Errorf("%s: maven-metadata.xml lists %s", dir, parts[2])
		}
		for _, ext := range []string{".pom", ".jar"} {
			file := dir + "/" + parts[2] + "/" + parts[1] + "-" + parts[2] + ext
			body, err := os.ReadFile(filepath.Join(dataDir(), filepath.FromSlash(file+".sha1")))
			if err != nil {
				continue
			}
			req := parse(t, file, nil)
			at, ok := index(t, req, adaptertest.Source{file + ".sha1": {Body: body}}).Locate(req.Artifact)
			if !ok || at.Version.Version != parts[2] {
				t.Errorf("%s: Locate = %+v %v", file, at, ok)
			}
			t.Logf("%s: unlisted, located at %s with SHA-1 %x", file, at.Version.Version, at.Integrity.Digest)
		}
	}
}
