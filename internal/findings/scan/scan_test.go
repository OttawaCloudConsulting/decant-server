// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

var _ findings.Source = (*Source)(nil)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func digest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

type blobs map[string][]byte

func (b blobs) fetch(_ context.Context, _ Image, key string, size int64) (io.ReadCloser, error) {
	data, ok := b[key]
	if !ok || int64(len(data)) != size {
		return nil, fmt.Errorf("unexpected descriptor %s (%d bytes)", key, size)
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func image(t *testing.T, config []byte, layers ...[]byte) (Image, blobs) {
	t.Helper()
	b := blobs{}
	add := func(media string, data []byte) descriptor {
		key := digest(data)
		b[key] = data
		return descriptor{media, key, int64(len(data))}
	}
	m := manifest{SchemaVersion: 2, MediaType: ociManifest, Config: add("application/vnd.oci.image.config.v1+json", config), Layers: []descriptor{}}
	for _, layer := range layers {
		m.Layers = append(m.Layers, add("application/vnd.oci.image.layer.v1.tar", layer))
	}
	data, err := json.Marshal(m)
	check(t, err)
	return Image{Repo: "registry", Name: "team/app", Manifest: data, Digest: digest(data)}, b
}

func fixture(t *testing.T) (*Source, Image, metadata) {
	t.Helper()
	img, b := image(t, []byte("{}"), []byte("layer"))
	s, err := New(t.Context(), storetest.Open(t, time.Second), t.TempDir(), b.fetch)
	check(t, err)
	m := metadata{UpdatedAt: time.Now().UTC().Add(-time.Hour), NextUpdate: time.Now().UTC().Add(time.Hour)}
	setDB(t, s, m)
	return s, img, m
}

func setDB(t *testing.T, s *Source, m metadata) {
	t.Helper()
	dir := filepath.Join(s.cacheDir, "db")
	check(t, os.MkdirAll(dir, 0700))
	data, err := json.Marshal(m)
	check(t, err)
	check(t, os.WriteFile(filepath.Join(dir, "metadata.json"), data, 0600))
}

func take(t *testing.T, s *Source, m metadata, want string) job {
	t.Helper()
	j, err := s.take(t.Context(), m)
	check(t, err)
	if j.Digest != want {
		t.Fatalf("claimed %q, want %q", j.Digest, want)
	}
	return j
}

func expire(t *testing.T, s *Source) {
	t.Helper()
	check(t, s.db.Write(t.Context(), func(tx store.Tx) error {
		_, err := tx.Exec(`UPDATE scan_image SET ready_at=0`)
		return err
	}))
}

func lookup(t *testing.T, s *Source, key string) core.FindingSet {
	t.Helper()
	fs, err := s.Lookup(t.Context(), core.PackageRef{Ecosystem: "oci"}, []core.VersionRef{
		{Digest: key, Version: "latest"}, {Version: key}, {Digest: "missing", Version: key},
	})
	check(t, err)
	if len(fs.ByVersion) != 3 || fs.ByVersion[0].State != fs.ByVersion[1].State || fs.ByVersion[2].State != core.Pending || len(fs.ByVersion[2].Findings) != 0 {
		t.Fatalf("wrong version order or digest precedence: %+v", fs)
	}
	return fs
}

func TestQueueAndRefresh(t *testing.T) {
	ctx := t.Context()
	s, img, m := fixture(t)
	s.fetch = func(context.Context, Image, string, int64) (io.ReadCloser, error) {
		t.Fatal("unexpected fetch")
		return nil, nil
	}
	for range 2 {
		if fs := lookup(t, s, img.Digest); fs.ByVersion[0].State != core.Pending || fs.Gen != 0 {
			t.Fatalf("missing result: %+v", fs)
		}
		check(t, s.Enqueue(ctx, img))
	}
	j := take(t, s, m, img.Digest)
	check(t, s.Enqueue(ctx, img))
	take(t, s, m, "")
	known := []core.Finding{{ID: "CVE-1", Class: core.Vulnerability, Severity: core.SeverityCritical}}
	check(t, s.finish(ctx, j, known, nil))
	check(t, s.Enqueue(ctx, img))
	take(t, s, m, "")
	assert := func(state core.DataState) {
		t.Helper()
		fs := lookup(t, s, img.Digest)
		if fs.Gen != 1 || !fs.AsOf.Equal(m.UpdatedAt) {
			t.Fatalf("generation/as of: %+v", fs)
		}
		for _, v := range fs.ByVersion[:2] {
			if v.State != state || len(v.Findings) != 1 || v.Findings[0].ID != "CVE-1" {
				t.Fatalf("got %+v, want state %d and known finding", v, state)
			}
		}
	}
	assert(core.Complete)
	setDB(t, s, metadata{UpdatedAt: m.UpdatedAt, NextUpdate: time.Now().Add(-time.Minute)})
	assert(core.Stale)
	check(t, os.Remove(filepath.Join(s.cacheDir, "db", "metadata.json")))
	assert(core.Stale)
	newDB := m
	newDB.UpdatedAt = m.UpdatedAt.Add(time.Minute)
	expired := metadata{UpdatedAt: newDB.UpdatedAt, NextUpdate: time.Now().Add(-time.Minute)}
	setDB(t, s, expired)
	take(t, s, expired, "")
	assert(core.Stale)
	setDB(t, s, newDB)
	assert(core.Stale)
	s.fetch = func(context.Context, Image, string, int64) (io.ReadCloser, error) {
		return nil, errors.New("upstream offline")
	}
	if more, err := s.work(ctx); !more || err == nil {
		t.Fatalf("refresh: more=%v err=%v", more, err)
	}
	assert(core.Stale)
	check(t, s.Enqueue(ctx, img))
	take(t, s, newDB, "")
	expire(t, s)
	j = take(t, s, newDB, img.Digest)
	check(t, s.finish(ctx, j, nil, nil))
	fs := lookup(t, s, img.Digest)
	if fs.Gen != 2 || !fs.AsOf.Equal(newDB.UpdatedAt) || fs.ByVersion[0].State != core.Complete || len(fs.ByVersion[0].Findings) != 0 {
		t.Fatalf("retry did not publish clean result: %+v", fs)
	}
}

func TestExpiredAndSupersededClaims(t *testing.T) {
	ctx := t.Context()
	s, img, m := fixture(t)
	check(t, s.Enqueue(ctx, img))
	old := take(t, s, m, img.Digest)
	expire(t, s)
	check(t, s.finish(ctx, old, nil, nil))
	if fs := lookup(t, s, img.Digest); fs.Gen != 0 || fs.ByVersion[0].State != core.Pending {
		t.Fatalf("expired worker published: %+v", fs)
	}
	second := take(t, s, m, img.Digest)
	check(t, s.finish(ctx, old, nil, nil))
	check(t, s.finish(ctx, old, nil, errors.New("late failure")))
	if fs := lookup(t, s, img.Digest); fs.Gen != 0 {
		t.Fatal("superseded claim published")
	}
	next := m
	next.UpdatedAt = m.UpdatedAt.Add(time.Minute)
	setDB(t, s, next)
	current := take(t, s, next, img.Digest)
	take(t, s, m, "")
	check(t, s.finish(ctx, second, nil, nil))
	check(t, s.finish(ctx, current, []core.Finding{{ID: "current"}}, nil))
	check(t, s.finish(ctx, second, nil, errors.New("late failure")))
	check(t, s.finish(ctx, second, nil, nil))
	take(t, s, next, "")
	fs := lookup(t, s, img.Digest)
	if fs.Gen != 1 || len(fs.ByVersion[0].Findings) != 1 || fs.ByVersion[0].Findings[0].ID != "current" {
		t.Fatalf("obsolete worker affected publication: %+v", fs)
	}
}

func TestLayout(t *testing.T) {
	s, _, _ := fixture(t)
	config, layer := []byte("{}"), []byte("layer")
	img, b := image(t, config, layer, layer)
	ctx := t.Context()
	calls := 0
	s.fetch = func(ctx context.Context, got Image, key string, size int64) (io.ReadCloser, error) {
		if got.Repo != img.Repo || got.Name != img.Name || got.Digest != img.Digest || !bytes.Equal(got.Manifest, img.Manifest) {
			t.Fatalf("fetch got %+v", got)
		}
		calls++
		return b.fetch(ctx, got, key, size)
	}
	dir := t.TempDir()
	id, err := s.layout(ctx, dir, img)
	check(t, err)
	if id != digest(config) || calls != 2 {
		t.Fatalf("config %s, calls %d", id, calls)
	}
	for _, want := range [][]byte{config, layer, img.Manifest} {
		data, err := os.ReadFile(filepath.Join(dir, "blobs", "sha256", digest(want)[7:]))
		check(t, err)
		if !bytes.Equal(data, want) {
			t.Fatal("layout changed bytes")
		}
	}
	for _, bad := range []string{"laye", "layex", "layers"} {
		s.fetch = func(ctx context.Context, i Image, key string, n int64) (io.ReadCloser, error) {
			if key == digest(layer) {
				return io.NopCloser(bytes.NewBufferString(bad)), nil
			}
			return b.fetch(ctx, i, key, n)
		}
		if _, err := s.layout(ctx, t.TempDir(), img); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	img.Digest = digest(nil)
	if err := s.Enqueue(ctx, img); err == nil {
		t.Fatal("accepted wrong digest")
	}
	for _, data := range []string{`{"schemaVersion":2,"manifests":[]}`, `{"schemaVersion":2,"config":{"digest":"../bad"},"layers":[]}`} {
		img.Manifest = []byte(data)
		img.Digest = digest(img.Manifest)
		if err := s.Enqueue(ctx, img); err == nil {
			t.Fatal("accepted invalid image")
		}
	}
}

func TestReport(t *testing.T) {
	const header = `{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":"cfg"}`
	const report = header + `,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"HIGH","Title":"bad","PrimaryURL":"https://example.org","DataSource":{"ID":"ghsa"},"FixedVersion":"1, 2"}]}]}`
	fs, err := parseReport([]byte(report), "cfg")
	check(t, err)
	if len(fs) != 1 || fs[0].ID != "CVE-1" || fs[0].Class != core.Vulnerability || fs[0].Severity != core.SeverityHigh ||
		fs[0].Summary != "bad" || fs[0].URL != "https://example.org" || fs[0].Source != "GitHub Advisory Database (https://github.com/advisories) via Trivy, CC-BY-4.0, shown as a modified excerpt" || !slices.Equal(fs[0].FixedIn, []string{"1", "2"}) {
		t.Fatalf("%+v", fs)
	}
	const sources = header + `,"Results":[{"Vulnerabilities":[
		{"VulnerabilityID":"CVE-2","DataSource":{"ID":"alpine","Name":"Alpine Secdb","URL":"https://secdb.alpinelinux.org/"}},
		{"VulnerabilityID":"CVE-3","DataSource":{"ID":"redhat-oval","Name":"Red Hat OVAL v2","URL":"https://www.redhat.com/security/data/oval/v2/"}},
		{"VulnerabilityID":"CVE-4","DataSource":{"ID":"new-feed","Name":"New Feed","URL":"https://feed.example/"}},
		{"VulnerabilityID":"CVE-5","PrimaryURL":"https://avd.aquasec.com/nvd/cve-5"}]}]}`
	fs, err = parseReport([]byte(sources), "cfg")
	check(t, err)
	var got, links []string
	for _, f := range fs {
		got = append(got, f.Source)
		links = append(links, f.URL)
	}
	if want := []string{
		"Alpine Secdb (https://secdb.alpinelinux.org/) via Trivy, CC-BY-SA-4.0, shown as a modified excerpt",
		"Red Hat OVAL v2 (https://www.redhat.com/security/data/oval/v2/) via Trivy, CC-BY-4.0, shown as a modified excerpt",
		"New Feed (https://feed.example/) via Trivy, licence unknown, shown as a modified excerpt",
		"Unrecorded source via Trivy, licence unknown, shown as a modified excerpt",
	}; !slices.Equal(got, want) {
		t.Errorf("credits\n%q\nwant\n%q", got, want)
	}
	// Red Hat findings link to Red Hat's own record, as its terms require.
	if want := []string{"", "https://access.redhat.com/security/cve/CVE-3", "", "https://avd.aquasec.com/nvd/cve-5"}; !slices.Equal(links, want) {
		t.Errorf("links\n%q\nwant\n%q", links, want)
	}
	if _, err := parseReport([]byte(report), "different"); err == nil {
		t.Fatal("accepted report for a different image")
	}
	for _, bad := range []string{"{}", "null", header, header + `,"Results":[{"Vulnerabilities":[{}]}]}`} {
		if _, err := parseReport([]byte(bad), "cfg"); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// fakeTrivy puts a trivy in dir that records its arguments in a file named args and prints report.
// It returns the program's path.
func fakeTrivy(t *testing.T, dir, report string) string {
	t.Helper()
	path, script := filepath.Join(dir, "trivy"), "#!/bin/sh\necho \"$@\" >\"${0%/*}/args\"\necho '"+report+"'\n"
	if runtime.GOOS == "windows" {
		path, script = path+".cmd", "@echo %* >\"%~dp0args\"\r\n@type \"%~dp0report.json\"\r\n"
		check(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte(report), 0600))
	}
	check(t, os.WriteFile(path, []byte(script), 0700))
	return path
}

func TestRevisionChangesDuringScan(t *testing.T) {
	ctx := t.Context()
	s, img, m := fixture(t)
	check(t, s.Enqueue(ctx, img))
	m.UpdatedAt = m.UpdatedAt.Add(time.Minute)
	fetch := s.fetch
	s.fetch = func(ctx context.Context, i Image, key string, n int64) (io.ReadCloser, error) {
		setDB(t, s, m)
		return fetch(ctx, i, key, n)
	}
	dir := t.TempDir()
	report := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactType":"container_image","Metadata":{"ImageID":%q}}`, digest([]byte("{}")))
	fakeTrivy(t, dir, report)
	t.Setenv("PATH", dir)
	if more, err := s.work(ctx); !more || err == nil {
		t.Fatalf("changed revision accepted: more=%v err=%v", more, err)
	}
	if fs := lookup(t, s, img.Digest); fs.Gen != 0 || fs.ByVersion[0].State != core.Pending {
		t.Fatalf("unverified revision published: %+v", fs)
	}
	if more, err := s.work(ctx); !more || err != nil {
		t.Fatalf("new revision blocked: more=%v err=%v", more, err)
	}
	if fs := lookup(t, s, img.Digest); fs.Gen != 1 || fs.ByVersion[0].State != core.Complete || !fs.AsOf.Equal(m.UpdatedAt) {
		t.Fatalf("new revision not published: %+v", fs)
	}
	args, err := os.ReadFile(filepath.Join(dir, "args"))
	check(t, err)
	if !strings.HasSuffix(strings.TrimSpace(string(args)), "--input .") {
		t.Errorf("Trivy cannot open an absolute Windows path as its input: %s", args)
	}
}

func TestPurgeStopsRescansUntilNextPull(t *testing.T) {
	s, img, meta := fixture(t)
	ctx := t.Context()
	check(t, s.Enqueue(ctx, img))
	check(t, s.finish(ctx, take(t, s, meta, img.Digest), []core.Finding{{ID: "known"}}, nil))
	resume := s.PauseForPurge()
	if resume == nil || s.PauseForPurge() != nil {
		t.Fatal("purge must own the idle worker exclusively")
	}
	check(t, s.db.Write(ctx, ClearManifests))
	resume()
	meta.UpdatedAt = meta.UpdatedAt.Add(time.Minute)
	take(t, s, meta, "")
	fs, err := s.Lookup(ctx, core.PackageRef{}, []core.VersionRef{{Digest: img.Digest}})
	check(t, err)
	if len(fs.ByVersion[0].Findings) != 1 {
		t.Fatal("lost published findings")
	}
	check(t, s.Enqueue(ctx, img))
	take(t, s, meta, img.Digest)
}

func TestDesktopScanStatus(t *testing.T) {
	s, _, m := fixture(t)
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	want := func(state string) {
		t.Helper()
		if got := s.Status(); got != state {
			t.Errorf("scan status %q, want %q", got, state)
		}
	}
	program := fakeTrivy(t, bin, "")
	want("unavailable")
	check(t, os.WriteFile(filepath.Join(s.cacheDir, "db", "trivy.db"), []byte("db"), 0600))
	want("active")
	m.NextUpdate = time.Now().Add(-time.Minute)
	setDB(t, s, m)
	want("stale")
	check(t, os.Remove(program))
	want("unavailable")
}
