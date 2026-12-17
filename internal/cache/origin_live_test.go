// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package cache_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const (
	pypiRepo    core.RepoID = "pypi-public"
	pypi                    = "https://pypi.org/"
	filesOrigin             = "https://files.pythonhosted.org/packages/"
)

var livePyPI = []string{"six", "requests", "idna", "certifi", "urllib3", "packaging", "pyyaml", "attrs", "click", "charset-normalizer"}

type simpleFile struct {
	Filename string
	URL      string
	Hashes   map[string]string
	Size     int64
}

func newestFiles(ctx context.Context, c *cache.Cache, project string, n int) ([]simpleFile, error) {
	ref := core.UpstreamRef{Path: "simple/" + project + "/", Header: map[string][]string{"Accept": {"application/vnd.pypi.simple.v1+json"}}}
	doc, err := c.Source(pypiRepo, cache.DefaultBudget).Read(ctx, ref)
	if err != nil {
		return nil, err
	}
	var page struct{ Files []simpleFile }
	if err := json.Unmarshal(doc.Body, &page); err != nil {
		return nil, err
	}
	var picked []simpleFile
	for _, f := range slices.Backward(page.Files) {
		if f.Size < 5<<20 && len(picked) < n {
			picked = append(picked, f)
		}
	}
	if len(picked) < n {
		return nil, fmt.Errorf("%s lists %d files under 5 MB, want %d", project, len(picked), n)
	}
	return picked, nil
}

func located(f simpleFile) (adapter.Located, error) {
	d, err := hex.DecodeString(f.Hashes["sha256"])
	if len(d) == 0 {
		err = errors.Join(err, fmt.Errorf("%s has no sha256", f.Filename))
	}
	return adapter.Located{
		Version:   core.VersionRef{Version: "live"},
		Source:    core.UpstreamRef{Path: f.URL},
		Integrity: core.Integrity{Algorithm: core.SHA256, Digest: d},
	}, err
}

type hosts struct {
	mu sync.Mutex
	n  map[string]int
}

func (h *hosts) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.n[r.URL.Host]++
	h.mu.Unlock()
	return http.DefaultTransport.RoundTrip(r)
}

func TestLiveOrigins(t *testing.T) {
	ctx := context.Background()
	f := &fixture{blobs: t.TempDir(), db: storetest.Open(t, 2*time.Second)}
	sent := &hosts{n: map[string]int{}}
	open := func(base string) *cache.Cache {
		return f.openConfig(t, cache.Config{
			Repos:  []cache.Repo{{ID: pypiRepo, Upstream: parseURL(t, pypi), ArtifactOrigins: map[string]*url.URL{filesOrigin: parseURL(t, base)}}},
			Client: &http.Client{Transport: sent},
		})
	}
	c := open(filesOrigin)

	t.Logf("step 1: read the Simple pages of %d projects from pypi.org, and fill 2 files of each through the origin %s", len(livePyPI), filesOrigin)
	var files []simpleFile
	var keys []core.ArtifactKey
	for _, project := range livePyPI {
		picked, err := newestFiles(ctx, c, project, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range picked {
			files = append(files, p)
			keys = append(keys, core.ArtifactKey(project+"/"+p.Filename))
		}
	}
	errs := make([]error, len(files))
	took := make([]time.Duration, len(files))
	slots := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, file := range files {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			at, err := located(file)
			if err != nil {
				errs[i] = err
				return
			}
			start := time.Now()
			_, errs[i] = c.Fill(ctx, pypiRepo, keys[i], at)
			took[i] = time.Since(start)
		})
	}
	wg.Wait()
	verified := 0
	for i, file := range files {
		if errs[i] != nil {
			t.Errorf("  %s: %v", keys[i], errs[i])
			continue
		}
		verified++
		t.Logf("  %s %d bytes in %v, sha256 %s…, from %s", keys[i], file.Size, took[i].Round(time.Millisecond), file.Hashes["sha256"][:12], file.URL)
	}
	t.Logf("  %d of %d files verified against the Simple page's sha256; %d cache_artifact rows; %d blob files, the files and the Simple pages",
		verified, len(files), f.count(t, "cache_artifact"), len(listing(t, f.blobs)))
	t.Logf("  requests by host: %v", sent.n)
	if verified != 20 {
		t.Errorf("%d files verified, want 20", verified)
	}
	if sent.n["pypi.org"] != len(livePyPI) || sent.n["files.pythonhosted.org"] != len(files) || len(sent.n) != 2 {
		t.Errorf("requests by host %v, want %d to pypi.org and %d to files.pythonhosted.org", sent.n, len(livePyPI), len(files))
	}

	t.Log("step 1b: the same file by its path below pypi.org, which answers 301, is refused")
	at, err := located(files[0])
	if err != nil {
		t.Fatal(err)
	}
	at.Source.Path = strings.TrimPrefix(files[0].URL, "https://files.pythonhosted.org/")
	_, err = c.Fill(ctx, pypiRepo, keys[0]+"#relative", at)
	t.Logf("  Fill of %s: %v", at.Source.Path, err)
	if !errors.Is(err, cache.ErrUpstream) {
		t.Errorf("Fill through pypi.org's redirect: %v, want ErrUpstream", err)
	}

	i := slices.IndexFunc(files, func(f simpleFile) bool { return strings.HasSuffix(f.Filename, ".whl") })
	if i < 0 {
		t.Fatal("no wheel among the filled files")
	}
	wheelName := path.Base(files[i].URL)
	t.Logf("step 2: map the origin to fakeupstream -proxy https://files.pythonhosted.org -corrupt %s, and fill that wheel", wheelName)
	fake := startFakeUpstream(t, buildFakeUpstream(t), "-proxy", "https://files.pythonhosted.org", "-corrupt", wheelName)
	c = open(fake.url + "/packages/")
	at, err = located(files[i])
	if err != nil {
		t.Fatal(err)
	}
	before := listing(t, f.blobs)
	_, err = c.Fill(ctx, pypiRepo, keys[i]+"#corrupt", at)
	after := listing(t, f.blobs)
	t.Logf("  Fill: %v", err)
	t.Logf("  blob directory: %d files before, %d after, equal: %v", len(before), len(after), slices.Equal(before, after))
	if !errors.Is(err, cache.ErrIntegrity) {
		t.Errorf("Fill of the corrupted wheel: %v, want ErrIntegrity", err)
	}
	if !slices.Equal(before, after) {
		t.Errorf("the blob directory changed")
	}
	corrupted := 0
	for _, e := range fake.stop(t) {
		line, _ := json.Marshal(e)
		t.Logf("  fakeupstream log: %s", line)
		if e.Corrupted {
			corrupted++
		}
	}
	if corrupted != 1 {
		t.Errorf("fakeupstream corrupted %d answers, want 1", corrupted)
	}
	t.Logf("  requests by host, all steps: %v", sent.n)
}
