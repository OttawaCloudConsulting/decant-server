// SPDX-License-Identifier: AGPL-3.0-or-later

package cache_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

const repo core.RepoID = "npm-public"

const abbreviatedAccept = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"

type fixture struct {
	*fakeServer
	blobs string
	files *blobfs.Store
	db    *store.DB
	c     *cache.Cache
}

type fakeServer struct {
	dir string
	srv *httptest.Server
	log *syncBuffer
}

func newFixture(t *testing.T, ttl time.Duration, corrupt ...string) *fixture {
	t.Helper()
	f := &fixture{fakeServer: newFakeServer(t, corrupt...), blobs: t.TempDir()}
	f.db = storetest.Open(t, 2*time.Second)
	f.c = f.open(t, f.srv.URL, ttl)
	return f
}

func newFakeServer(t *testing.T, corrupt ...string) *fakeServer {
	t.Helper()
	s := &fakeServer{dir: t.TempDir(), log: &syncBuffer{}}
	h, err := upstream.New(upstream.Config{Dir: s.dir, Corrupt: corrupt, Log: s.log})
	if err != nil {
		t.Fatal(err)
	}
	s.srv = httptest.NewServer(h)
	t.Cleanup(s.srv.Close)
	return s
}

func (f *fixture) open(t testing.TB, base string, ttl time.Duration) *cache.Cache {
	t.Helper()
	return f.openConfig(t, cache.Config{Repos: []cache.Repo{{ID: repo, Upstream: parseURL(t, base)}}, TTL: ttl})
}

func (f *fixture) openConfig(t testing.TB, cfg cache.Config) *cache.Cache {
	t.Helper()
	if f.files == nil {
		blobs, err := blobfs.New(f.blobs)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { blobs.Close() })
		f.files = blobs
	}
	cfg.Blobs = f.files
	c, err := cache.New(context.Background(), f.db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func parseURL(t testing.TB, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// put writes body where fakeupstream serves the GET of path with the given Accept header.
func (f *fakeServer) put(t *testing.T, path, accept string, body []byte) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/"+path, nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	if err := os.WriteFile(upstream.File(f.dir, r), body, 0o644); err != nil {
		t.Fatal(err)
	}
}

// requests stops fakeupstream, which waits for requests in flight, and returns its log.
func (f *fakeServer) requests(t *testing.T) []upstream.LogEntry {
	t.Helper()
	f.srv.Close()
	var log []upstream.LogEntry
	dec := json.NewDecoder(bytes.NewReader(f.log.Bytes()))
	for dec.More() {
		var e upstream.LogEntry
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		log = append(log, e)
	}
	return log
}

func (f *fixture) blobFiles(t testing.TB) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(f.blobs, func(p string, d fs.DirEntry, err error) error {
		// The store's own .decant- files are not blobs.
		if err == nil && d.Type().IsRegular() && !strings.HasPrefix(d.Name(), ".decant-") {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func (f *fixture) count(t *testing.T, table string) int {
	t.Helper()
	var n int
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.b.Bytes())
}

func tarball(t *testing.T, f *fixture, name string, size int) (core.ArtifactKey, adapter.Located, []byte) {
	t.Helper()
	body := []byte(rand.Text())
	body = append(body, make([]byte, size)...)
	path := "pkg/-/" + name
	f.put(t, path, "", body)
	sum := sha512.Sum512(body)
	return core.ArtifactKey(path), adapter.Located{
		Version:   core.VersionRef{Version: "1.0.0"},
		Source:    core.UpstreamRef{Path: path},
		Integrity: core.Integrity{Algorithm: core.SHA512, Digest: sum[:]},
	}, body
}

func TestFillCommitsOneBlobAndOneRow(t *testing.T) {
	f := newFixture(t, 0)
	key, at, body := tarball(t, f, "pkg-1.0.0.tgz", 100_000)
	ctx := context.Background()

	e, err := f.c.Fill(ctx, repo, key, at)
	if err != nil {
		t.Fatal(err)
	}
	if e.Version != at.Version || e.Size != int64(len(body)) {
		t.Errorf("Fill returned version %v, size %d; want %v, %d", e.Version, e.Size, at.Version, len(body))
	}
	got, ok, err := f.c.Lookup(ctx, repo, key)
	if err != nil || !ok {
		t.Fatalf("Lookup after Fill: ok %v, err %v", ok, err)
	}
	if got.Blob != e.Blob || got.Version != at.Version || got.Integrity.Algorithm != core.SHA512 {
		t.Errorf("Lookup returned %+v, Fill returned %+v", got, e)
	}
	r, err := f.c.Open(ctx, got)
	if err != nil {
		t.Fatal(err)
	}
	served, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(served, body) {
		t.Errorf("Open served %d bytes (err %v), want the %d upstream bytes", len(served), err, len(body))
	}
	if files := f.blobFiles(t); len(files) != 1 {
		t.Errorf("blob files: %v, want one", files)
	}
	if n := f.count(t, "cache_artifact"); n != 1 {
		t.Errorf("cache_artifact rows: %d, want 1", n)
	}
}

func TestFillMismatchKeepsNothing(t *testing.T) {
	f := newFixture(t, 0, "pkg-1.0.0.tgz")
	key, at, _ := tarball(t, f, "pkg-1.0.0.tgz", 100_000)
	ctx := context.Background()

	_, err := f.c.Fill(ctx, repo, key, at)
	if !errors.Is(err, cache.ErrIntegrity) {
		t.Fatalf("Fill of a corrupted tarball: %v, want ErrIntegrity", err)
	}
	if _, ok, err := f.c.Lookup(ctx, repo, key); ok || err != nil {
		t.Errorf("Lookup after a failed Fill: ok %v, err %v", ok, err)
	}
	if files := f.blobFiles(t); len(files) != 0 {
		t.Errorf("files left under the blob root, staging included: %v", files)
	}
	if n := f.count(t, "cache_artifact"); n != 0 {
		t.Errorf("cache_artifact rows: %d, want 0", n)
	}
	log := f.requests(t)
	if len(log) != 1 || !log[0].Corrupted {
		t.Errorf("fakeupstream log %+v, want one corrupted answer", log)
	}
}

func TestFillRefusesMissingChecksum(t *testing.T) {
	f := newFixture(t, 0)
	key, at, _ := tarball(t, f, "pkg-1.0.0.tgz", 1000)
	for _, want := range []core.Integrity{
		{Algorithm: core.HashNone},
		{},
		{Algorithm: core.SHA512, Digest: []byte{1, 2, 3}},
	} {
		at.Integrity = want
		if _, err := f.c.Fill(context.Background(), repo, key, at); !errors.Is(err, cache.ErrIntegrity) {
			t.Errorf("Fill with integrity %+v: %v, want ErrIntegrity", want, err)
		}
	}
	if log := f.requests(t); len(log) != 0 {
		t.Errorf("Fill without a usable checksum reached upstream: %+v", log)
	}
}

func TestConcurrentFillsMakeOneRequest(t *testing.T) {
	f := newFixture(t, 0)
	key, at, _ := tarball(t, f, "pkg-1.0.0.tgz", 4<<20)

	entries := make([]cache.Entry, 50)
	errs := make([]error, 50)
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Go(func() { entries[i], errs[i] = f.c.Fill(context.Background(), repo, key, at) })
	}
	wg.Wait()
	for i := range 50 {
		if errs[i] != nil {
			t.Fatalf("Fill %d: %v", i, errs[i])
		}
		if entries[i].Blob != entries[0].Blob {
			t.Errorf("Fill %d returned blob %v, Fill 0 returned %v", i, entries[i].Blob, entries[0].Blob)
		}
	}
	if log := f.requests(t); len(log) != 1 {
		t.Errorf("50 concurrent Fills sent %d upstream requests, want 1: %+v", len(log), log)
	}
}

func TestReadRevalidatesWithETag(t *testing.T) {
	f := newFixture(t, 0)
	first := []byte(`{"name":"pkg","versions":{"1.0.0":{}}}`)
	f.put(t, "pkg", "", first)
	ctx := context.Background()

	d1, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	d2, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d2.Body, first) || d2.Gen != d1.Gen {
		t.Errorf("after a 304, Read returned %q gen %d, want %q gen %d", d2.Body, d2.Gen, first, d1.Gen)
	}
	second := []byte(`{"name":"pkg","versions":{"1.0.0":{},"1.1.0":{}}}`)
	f.put(t, "pkg", "", second)
	d3, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d3.Body, second) || d3.Gen != d1.Gen+1 {
		t.Errorf("after a change upstream, Read returned %q gen %d, want %q gen %d", d3.Body, d3.Gen, second, d1.Gen+1)
	}

	log := f.requests(t)
	if len(log) != 3 {
		t.Fatalf("fakeupstream log has %d requests, want 3: %+v", len(log), log)
	}
	etag := d1.Header["Etag"]
	if log[0].IfNoneMatch != "" || log[0].Status != http.StatusOK {
		t.Errorf("first read: %+v, want an unconditional 200", log[0])
	}
	if len(etag) != 1 || log[1].IfNoneMatch != etag[0] || log[1].Status != http.StatusNotModified {
		t.Errorf("second read: %+v, want If-None-Match %q answered 304", log[1], etag)
	}
	if log[2].IfNoneMatch == "" || log[2].Status != http.StatusOK {
		t.Errorf("third read: %+v, want a conditional request answered 200", log[2])
	}
}

func TestReadWithinTTLStaysLocal(t *testing.T) {
	f := newFixture(t, time.Hour)
	f.put(t, "pkg", "", []byte(`{"name":"pkg"}`))
	for range 3 {
		if _, err := f.c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: "pkg"}); err != nil {
			t.Fatal(err)
		}
	}
	if log := f.requests(t); len(log) != 1 {
		t.Errorf("3 reads within the TTL sent %d upstream requests, want 1", len(log))
	}
}

func TestRevalidateIgnoresTheTTL(t *testing.T) {
	f := newFixture(t, time.Hour)
	ctx := context.Background()
	f.put(t, "pkg", "", []byte(`{"name":"pkg","versions":{"1.0.0":{}}}`))
	if _, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"}); err != nil {
		t.Fatal(err)
	}
	newer := []byte(`{"name":"pkg","versions":{"1.0.0":{},"1.1.0":{}}}`)
	f.put(t, "pkg", "", newer)
	d, err := f.c.Revalidate(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.Body, newer) {
		t.Errorf("Revalidate within the TTL returned %q, want the newer %q", d.Body, newer)
	}
	if d, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"}); err != nil || !bytes.Equal(d.Body, newer) {
		t.Errorf("Source after Revalidate returned %q, %v; want the newer copy", d.Body, err)
	}
	if log := f.requests(t); len(log) != 2 || log[1].IfNoneMatch == "" {
		t.Errorf("fakeupstream log %+v, want a fetch and one conditional request", log)
	}
}

func TestReadKeepsVariantsApart(t *testing.T) {
	f := newFixture(t, time.Hour)
	full, abbreviated := []byte(`{"name":"@scope/pkg","readme":"long"}`), []byte(`{"name":"@scope/pkg"}`)
	f.put(t, "@scope%2fpkg", "", full)
	f.put(t, "@scope%2fpkg", abbreviatedAccept, abbreviated)
	src := f.c.Source(repo, cache.DefaultBudget)
	ctx := context.Background()
	for _, tc := range []struct {
		accept string
		want   []byte
	}{{"", full}, {abbreviatedAccept, abbreviated}, {"", full}, {abbreviatedAccept, abbreviated}} {
		ref := core.UpstreamRef{Path: "@scope%2fpkg"}
		if tc.accept != "" {
			ref.Header = map[string][]string{"Accept": {tc.accept}}
		}
		d, err := src.Read(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(d.Body, tc.want) {
			t.Errorf("Read with Accept %q returned %q, want %q", tc.accept, d.Body, tc.want)
		}
	}
	if n := f.count(t, "cache_metadata"); n != 2 {
		t.Errorf("cache_metadata rows: %d, want one per variant", n)
	}
}

func TestReadServesStaleCopyWhenUpstreamIsDown(t *testing.T) {
	f := newFixture(t, 0)
	body := []byte(`{"name":"pkg"}`)
	f.put(t, "pkg", "", body)
	f.put(t, "other", "", body)
	ctx := context.Background()
	first, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.Close()

	d, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"})
	if err != nil || !bytes.Equal(d.Body, body) || d.Gen != first.Gen {
		t.Errorf("Read with upstream down: %q gen %d, err %v; want the stored copy", d.Body, d.Gen, err)
	}
	if _, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "other"}); !errors.Is(err, cache.ErrUpstream) {
		t.Errorf("Read of a never-stored document with upstream down: %v, want ErrUpstream", err)
	}
}

func TestReadEnforcesBudget(t *testing.T) {
	f := newFixture(t, 0)
	f.put(t, "big", "", bytes.Repeat([]byte("x"), 2048))
	f.put(t, "small", "", []byte(`{}`))
	ctx := context.Background()

	small := cache.Budget{Docs: 4, DocBytes: 1024}
	if _, err := f.c.Source(repo, small).Read(ctx, core.UpstreamRef{Path: "big"}); !errors.Is(err, cache.ErrBudget) {
		t.Errorf("Read of 2048 bytes under a 1024-byte cap: %v, want ErrBudget", err)
	}
	if n := f.count(t, "cache_metadata"); n != 0 {
		t.Errorf("an over-budget document was stored: %d rows", n)
	}

	src := f.c.Source(repo, small)
	for i := range 5 {
		_, err := src.Read(ctx, core.UpstreamRef{Path: "small"})
		if i < 4 && err != nil {
			t.Fatalf("read %d: %v", i+1, err)
		}
		if i == 4 && !errors.Is(err, cache.ErrBudget) {
			t.Errorf("fifth read under a 4-document budget: %v, want ErrBudget", err)
		}
	}
}

func TestConcurrentReadsShareOneFetch(t *testing.T) {
	f := newFixture(t, 0)
	body := bytes.Repeat([]byte("x"), 8<<20)
	f.put(t, "pkg", "", body)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			d, err := f.c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: "pkg"})
			if err != nil || len(d.Body) != len(body) {
				t.Errorf("Read: %d bytes, err %v", len(d.Body), err)
			}
		})
	}
	wg.Wait()
	full := 0
	for _, e := range f.requests(t) {
		if e.Status == http.StatusOK {
			full++
		}
	}
	if full != 1 {
		t.Errorf("20 concurrent first reads fetched the full document %d times, want 1", full)
	}
}

func TestReadRefusesPathsOutsideTheUpstream(t *testing.T) {
	f := newFixture(t, 0)
	c := f.open(t, f.srv.URL+"/npm", 0)
	for _, p := range []string{"", "../secret", "a/../../secret", "/secret", "//evil.example/x", "https://evil.example/x", "pkg?write=1", "pkg#frag", "%2e%2e/secret", "a/%2e%2e/%2e%2e/secret", ".%2e/secret"} {
		if _, err := c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: p}); err == nil {
			t.Errorf("Read of %q succeeded, want an error", p)
		}
	}
	if log := f.requests(t); len(log) != 0 {
		t.Errorf("refused paths reached upstream: %+v", log)
	}
}

func TestReadRefusesRedirects(t *testing.T) {
	f := newFixture(t, 0)
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("redirect target was requested: %s", r.URL)
		w.Write([]byte(`{"name":"pkg"}`))
	}))
	defer elsewhere.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/pkg", http.StatusFound)
	}))
	defer redirector.Close()
	c := f.open(t, redirector.URL, 0)
	if _, err := c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: "pkg"}); !errors.Is(err, cache.ErrUpstream) {
		t.Errorf("Read through a redirect: %v, want ErrUpstream", err)
	}
	if n := f.count(t, "cache_metadata"); n != 0 {
		t.Errorf("a redirected document was stored: %d rows", n)
	}
}

func TestReadKeepsGenerationWhenBytesRepeat(t *testing.T) {
	f := newFixture(t, 0)
	noValidators := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"name":"pkg"}`))
	}))
	defer noValidators.Close()
	c := f.open(t, noValidators.URL, 0)
	var gens []uint64
	for range 2 {
		d, err := c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: "pkg"})
		if err != nil {
			t.Fatal(err)
		}
		gens = append(gens, d.Gen)
	}
	if gens[0] != gens[1] {
		t.Errorf("two 200 answers with equal bytes gave generations %v, want one generation", gens)
	}
}

func TestStoredNeverReachesUpstream(t *testing.T) {
	f := newFixture(t, 0)
	old := []byte(`{"name":"pkg","versions":{"1.0.0":{}}}`)
	f.put(t, "pkg", "", old)
	f.put(t, "other", "", []byte(`{"name":"other"}`))
	ctx := context.Background()
	if _, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "pkg"}); err != nil {
		t.Fatal(err)
	}
	f.put(t, "pkg", "", []byte(`{"name":"pkg","versions":{"1.0.0":{},"1.1.0":{}}}`))

	src := f.c.Stored(repo, cache.DefaultBudget)
	if d, err := src.Read(ctx, core.UpstreamRef{Path: "pkg"}); err != nil || !bytes.Equal(d.Body, old) {
		t.Errorf("Stored read past a zero TTL: %q, %v; want the stored copy", d.Body, err)
	}
	if _, err := src.Read(ctx, core.UpstreamRef{Path: "other"}); !errors.Is(err, cache.ErrNotFound) {
		t.Errorf("Stored read of a document upstream has but the cache does not: %v, want ErrNotFound", err)
	}
	if log := f.requests(t); len(log) != 1 {
		t.Errorf("fakeupstream log %+v, want only the first Source read", log)
	}
}

func TestStoredEnforcesBudget(t *testing.T) {
	f := newFixture(t, 0)
	f.put(t, "big", "", bytes.Repeat([]byte("x"), 2048))
	ctx := context.Background()
	if _, err := f.c.Source(repo, cache.DefaultBudget).Read(ctx, core.UpstreamRef{Path: "big"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.c.Stored(repo, cache.Budget{Docs: 4, DocBytes: 1024}).Read(ctx, core.UpstreamRef{Path: "big"}); !errors.Is(err, cache.ErrBudget) {
		t.Errorf("Stored read of 2048 bytes under a 1024-byte cap: %v, want ErrBudget", err)
	}
	src := f.c.Stored(repo, cache.Budget{Docs: 2, DocBytes: 4096})
	for i := range 3 {
		_, err := src.Read(ctx, core.UpstreamRef{Path: "big"})
		if i < 2 && err != nil {
			t.Fatalf("read %d: %v", i+1, err)
		}
		if i == 2 && !errors.Is(err, cache.ErrBudget) {
			t.Errorf("third read under a 2-document budget: %v, want ErrBudget", err)
		}
	}
}

func TestStoredRefsListsOneRepository(t *testing.T) {
	f := newFixture(t, time.Hour)
	const second core.RepoID = "npm-second"
	f.c = f.openConfig(t, cache.Config{Repos: []cache.Repo{
		{ID: repo, Upstream: parseURL(t, f.srv.URL)}, {ID: second, Upstream: parseURL(t, f.srv.URL)},
	}})
	abbreviated := map[string][]string{"Accept": {abbreviatedAccept}}
	bodies := map[string][]byte{}
	for _, ref := range []core.UpstreamRef{{Path: "pkg"}, {Path: "@scope%2fpkg", Header: abbreviated}, {Path: "a-pkg"}, {Path: "pkg", Header: abbreviated}} {
		body := []byte(`{"name":"` + ref.Path + `","v":"` + rand.Text() + `"}`)
		f.put(t, ref.Path, strings.Join(ref.Header["Accept"], ", "), body)
		bodies[ref.Path+" "+strings.Join(ref.Header["Accept"], ", ")] = body
		if _, err := f.c.Source(repo, cache.DefaultBudget).Read(context.Background(), ref); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.c.Source(second, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: "a-pkg"}); err != nil {
		t.Fatal(err)
	}

	refs, err := f.c.StoredRefs(context.Background(), repo)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	src := f.c.Stored(repo, cache.Budget{Docs: len(refs), DocBytes: 1 << 20})
	for _, ref := range refs {
		key := ref.Path + " " + strings.Join(ref.Header["Accept"], ", ")
		got = append(got, key)
		d, err := src.Read(context.Background(), ref)
		if err != nil || !bytes.Equal(d.Body, bodies[key]) {
			t.Errorf("Stored read of listed ref %q: %q, %v; want %q", key, d.Body, err, bodies[key])
		}
	}
	want := []string{"@scope%2fpkg " + abbreviatedAccept, "a-pkg ", "pkg ", "pkg " + abbreviatedAccept}
	if !slices.Equal(got, want) {
		t.Errorf("StoredRefs = %q, want %q", got, want)
	}
	if refs, err := f.c.StoredRefs(context.Background(), second); err != nil || len(refs) != 1 || refs[0].Path != "a-pkg" {
		t.Errorf("StoredRefs of the second repository = %+v, %v; want a-pkg alone", refs, err)
	}
}

// TestUpstreamCredentialsStayOutOfErrors gives the repository an upstream URL with a password,
// as an operator may configure, and checks that no error a failed fetch returns quotes it. The
// gateway logs these errors.
func TestUpstreamCredentialsStayOutOfErrors(t *testing.T) {
	const secret = "s3cret-upstream-password"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "missing", "pkg/-/missing.tgz":
			http.NotFound(w, r)
		case "big":
			w.Write(bytes.Repeat([]byte("x"), 2048))
		case "cut", "pkg/-/cut.tgz":
			// Promise more than is sent, so the client's read of the body fails.
			w.Header().Set("Content-Length", "1000")
			w.Write([]byte("partial"))
		default:
			http.Error(w, "down", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	u := parseURL(t, srv.URL)
	u.User = url.UserPassword("decant", secret)
	f := &fixture{blobs: t.TempDir(), db: storetest.Open(t, 2*time.Second)}
	c := f.openConfig(t, cache.Config{Repos: []cache.Repo{{ID: repo, Upstream: u}}})
	ctx := context.Background()

	var errs []error
	for _, path := range []string{"missing", "down", "big", "cut"} {
		_, err := c.Source(repo, cache.Budget{Docs: 1, DocBytes: 1024}).Read(ctx, core.UpstreamRef{Path: path})
		errs = append(errs, err)
	}
	for _, path := range []string{"pkg/-/missing.tgz", "pkg/-/down.tgz", "pkg/-/cut.tgz"} {
		sum := sha512.Sum512(nil)
		_, err := c.Fill(ctx, repo, core.ArtifactKey(path), adapter.Located{
			Source: core.UpstreamRef{Path: path}, Integrity: core.Integrity{Algorithm: core.SHA512, Digest: sum[:]},
		})
		errs = append(errs, err)
	}
	for _, err := range errs {
		if err == nil {
			t.Fatal("a failed fetch returned no error")
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error quotes the upstream password: %v", err)
		}
	}
}

// TestReadDoesNotTrustContentLength sends a Content-Length of 100 MB and then 7 bytes. Read must
// not set aside the promised size before the bytes arrive: an upstream that stalls after the header
// would hold that memory for as long as it liked.
func TestReadDoesNotTrustContentLength(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100000000")
		w.Write([]byte("partial"))
	}))
	t.Cleanup(srv.Close)
	f := &fixture{blobs: t.TempDir(), db: storetest.Open(t, 2*time.Second)}
	c := f.openConfig(t, cache.Config{Repos: []cache.Repo{{ID: repo, Upstream: parseURL(t, srv.URL)}}})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := c.Source(repo, cache.DefaultBudget).Read(context.Background(), core.UpstreamRef{Path: "doc"})
	runtime.ReadMemStats(&after)
	if !errors.Is(err, cache.ErrUpstream) {
		t.Fatalf("Read of a cut body: %v, want ErrUpstream", err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 32<<20 {
		t.Errorf("Read allocated %d MiB for 7 bytes", n>>20)
	}
}
