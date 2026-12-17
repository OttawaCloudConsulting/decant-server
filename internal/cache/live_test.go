// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package cache_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const registry = "https://registry.npmjs.org/"

// livePackages are 50 packages whose latest tarballs the live test fills, 8 of them scoped.
// is-number is left out because step 4 fills is-number 7.0.0 through a corrupting upstream.
var livePackages = []string{
	"next", "typescript", "react", "react-dom", "vue", "lodash", "express", "axios", "chalk", "commander",
	"webpack", "eslint", "prettier", "esbuild", "rxjs", "moment", "date-fns", "semver", "uuid", "debug",
	"yargs", "glob", "minimist", "ms", "jest", "mocha", "chai", "three", "d3", "zod",
	"tailwindcss", "postcss", "sass", "less", "monaco-editor", "pdfjs-dist", "aws-sdk", "playwright-core", "puppeteer-core", "echarts",
	"@angular/core", "@babel/core", "@types/node", "@types/react", "@mui/material", "@swc/core", "@vue/compiler-sfc", "@aws-sdk/client-s3", "left-pad", "renovate",
}

// fakeUpstream is the cmd/fakeupstream binary, running.
type fakeUpstream struct {
	cmd  *exec.Cmd
	url  string
	log  string
	done bool
}

func buildFakeUpstream(t testing.TB) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fakeupstream")
	out, err := exec.Command("go", "build", "-o", bin, "github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream").CombinedOutput()
	if err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func startFakeUpstream(t testing.TB, bin string, args ...string) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{log: filepath.Join(t.TempDir(), "requests.jsonl")}
	f.cmd = exec.Command(bin, append([]string{"-log", f.log}, args...)...)
	stderr, err := f.cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.stop(t) })
	line, err := bufio.NewReader(stderr).ReadString('\n')
	if err != nil {
		t.Fatalf("fakeupstream did not start: %v", err)
	}
	f.url = strings.TrimSpace(strings.TrimPrefix(line, "fakeupstream: listening on "))
	return f
}

// stop sends SIGTERM, which lets requests in flight finish and log, and returns the log.
func (f *fakeUpstream) stop(t testing.TB) []upstream.LogEntry {
	t.Helper()
	if !f.done {
		f.done = true
		f.cmd.Process.Signal(syscall.SIGTERM)
		if err := f.cmd.Wait(); err != nil {
			t.Errorf("fakeupstream: %v", err)
		}
	}
	b, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	var log []upstream.LogEntry
	dec := json.NewDecoder(bytes.NewReader(b))
	for dec.More() {
		var e upstream.LogEntry
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		log = append(log, e)
	}
	return log
}

// latest reads the manifest of name's latest version through c, as gateway's Locate will, and
// returns the tarball's path below the registry and its published checksum.
func latest(ctx context.Context, c *cache.Cache, name string) (string, adapter.Located, error) {
	doc, err := c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: strings.Replace(name, "/", "%2f", 1) + "/latest"})
	if err != nil {
		return "", adapter.Located{}, err
	}
	return locate(doc.Body)
}

func locate(manifest []byte) (string, adapter.Located, error) {
	var m struct {
		Version string
		Dist    struct{ Tarball, Integrity, Shasum string }
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return "", adapter.Located{}, err
	}
	path, ok := strings.CutPrefix(m.Dist.Tarball, registry)
	if !ok {
		return "", adapter.Located{}, errors.New("tarball outside the registry: " + m.Dist.Tarball)
	}
	at := adapter.Located{Version: core.VersionRef{Version: m.Version}, Source: core.UpstreamRef{Path: path}}
	for _, sri := range strings.Fields(m.Dist.Integrity) {
		if b64, ok := strings.CutPrefix(sri, "sha512-"); ok {
			d, err := base64.StdEncoding.DecodeString(b64)
			at.Integrity = core.Integrity{Algorithm: core.SHA512, Digest: d}
			return path, at, err
		}
	}
	d, err := hex.DecodeString(m.Dist.Shasum)
	at.Integrity = core.Integrity{Algorithm: core.SHA1, Digest: d}
	return path, at, err
}

func listing(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return err
	})
	return files
}

func TestLiveRegistry(t *testing.T) {
	ctx := context.Background()
	bin := buildFakeUpstream(t)
	args := []string{"-proxy", registry}
	if dir := os.Getenv("DECANT_RECORD"); dir != "" {
		args = append(args, "-record", dir)
	}
	fake := startFakeUpstream(t, bin, args...)
	f := &fixture{blobs: t.TempDir(), db: storetest.Open(t, 2*time.Second)}
	c := f.open(t, fake.url, 0)

	t.Log("step 2: read the full renovate packument twice through Source")
	var bodies [][]byte
	for range 2 {
		d, err := c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "renovate"})
		if err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, d.Body)
		t.Logf("  read %d bytes, gen %d, ETag %q", len(d.Body), d.Gen, d.Header["Etag"])
	}

	t.Log("step 3: fill the latest tarball of 50 packages, at most 8 at a time")
	type filled struct {
		name string
		e    cache.Entry
		took time.Duration
	}
	results := make([]filled, len(livePackages))
	errs := make([]error, len(livePackages))
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, name := range livePackages {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			path, at, err := latest(ctx, c, name)
			if err != nil {
				errs[i] = err
				return
			}
			start := time.Now()
			e, err := c.Fill(ctx, repo, core.ArtifactKey(path), at)
			results[i], errs[i] = filled{name, e, time.Since(start)}, err
		})
	}
	wg.Wait()
	verified := 0
	for i, name := range livePackages {
		if errs[i] != nil {
			t.Errorf("  %s: %v", name, errs[i])
			continue
		}
		verified++
	}
	slices.SortFunc(results, func(a, b filled) int { return int(b.e.Size - a.e.Size) })
	for _, r := range results[:5] {
		t.Logf("  largest: %s@%s %d bytes, %v, %s", r.name, r.e.Version.Version, r.e.Size, r.took.Round(time.Millisecond), r.e.Key)
	}
	t.Logf("  %d of %d tarballs verified against dist.integrity; %d blob files", verified, len(livePackages), len(listing(t, filepath.Join(f.blobs, "sha256"))))

	log := fake.stop(t)
	var renovate, tarballs []upstream.LogEntry
	for _, e := range log {
		switch {
		case e.Path == "/renovate":
			renovate = append(renovate, e)
		case strings.HasSuffix(e.Path, ".tgz"):
			tarballs = append(tarballs, e)
		}
	}
	for _, e := range renovate {
		line, _ := json.Marshal(e)
		t.Logf("  fakeupstream log: %s", line)
	}
	if len(renovate) != 2 || renovate[0].IfNoneMatch != "" || renovate[0].Status != 200 || renovate[1].IfNoneMatch == "" {
		t.Errorf("renovate requests: want one full fetch, then one conditional request")
	}
	if len(renovate) == 2 && renovate[1].Status == 304 && !bytes.Equal(bodies[0], bodies[1]) {
		t.Errorf("after a 304, the second read returned different bytes")
	}
	if len(tarballs) != len(livePackages) {
		t.Errorf("fakeupstream saw %d tarball requests, want %d", len(tarballs), len(livePackages))
	}

	t.Log("step 4: restart fakeupstream with -corrupt is-number-7.0.0.tgz and fill that tarball")
	fake = startFakeUpstream(t, bin, "-proxy", registry, "-corrupt", "is-number-7.0.0.tgz")
	c = f.open(t, fake.url, 0)
	doc, err := c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "is-number/7.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	path, at, err := locate(doc.Body)
	if err != nil {
		t.Fatal(err)
	}
	before := listing(t, f.blobs)
	_, err = c.Fill(ctx, repo, core.ArtifactKey(path), at)
	after := listing(t, f.blobs)
	t.Logf("  Fill: %v", err)
	t.Logf("  blob directory: %d files before, %d after, equal: %v", len(before), len(after), slices.Equal(before, after))
	if !errors.Is(err, cache.ErrIntegrity) {
		t.Errorf("Fill of the corrupted tarball: %v, want ErrIntegrity", err)
	}
	if !slices.Equal(before, after) {
		t.Errorf("the blob directory changed")
	}
	for _, e := range fake.stop(t) {
		if e.Corrupted {
			line, _ := json.Marshal(e)
			t.Logf("  fakeupstream log: %s", line)
		}
	}
}
