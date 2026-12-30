// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/rubygems"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type rubyGatewayFixture struct {
	gw       http.Handler
	pol      *policy.Service
	db       *store.DB
	rec      *audit.Writer
	token    string
	otherTok string
	versions atomic.Pointer[[]byte]
	verETag  atomic.Pointer[string]
	findings *fakeRubyFindings
}

type fakeRubyFindings struct {
	mu      sync.RWMutex
	blocked map[string]core.Finding // "gem@ver"
}

func (f *fakeRubyFindings) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i].State = core.Complete
		if finding, ok := f.blocked[p.Name+"@"+v.Version]; ok {
			fs.ByVersion[i].Findings = []core.Finding{finding}
		}
	}
	return fs, nil
}

func rubySHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func expectedReprDigest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(s[:]) + ":"
}

func craftedMarshalSpec() []byte {
	// Small synthetic zlib-compressed placeholder (never recorded from upstream).
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	zw.Write([]byte("crafted-marshal-spec-fixture"))
	zw.Close()
	return buf.Bytes()
}

func newRubyGatewayFixture(t *testing.T, ttl time.Duration) *rubyGatewayFixture {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw-ruby.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blobs.Close() })

	ffiLinux := []byte("ffi-1.17.4-linux-bytes")
	ffiDarwin := []byte("ffi-1.17.4-darwin-bytes")
	ffiRuby := []byte("ffi-1.17.4-ruby-bytes")
	http2Bytes := []byte("http-2-0.11.0-bytes")
	http2NextBytes := []byte("http-2-next-0.1.0-bytes")
	badChecksumBytes := []byte("tampered-gem-bytes")
	quickSpec := craftedMarshalSpec()

	ffiInfo := fmt.Sprintf("---\n"+
		"1.17.3 |checksum:%s\n"+
		"1.17.4-x86_64-linux-gnu |checksum:%s\n"+
		"1.17.4-arm64-darwin |checksum:%s\n"+
		"1.17.4 |checksum:%s\n",
		rubySHA256Hex([]byte("ffi-1.17.3-bytes")),
		rubySHA256Hex(ffiLinux),
		rubySHA256Hex(ffiDarwin),
		rubySHA256Hex(ffiRuby),
	)
	http2Info := fmt.Sprintf("---\n0.11.0 |checksum:%s\n", rubySHA256Hex(http2Bytes))
	http2NextInfo := fmt.Sprintf("---\n0.1.0 |checksum:%s\n", rubySHA256Hex(http2NextBytes))
	badGemInfo := fmt.Sprintf("---\n1.0.0 |checksum:%s\n", rubySHA256Hex([]byte("expected-original-bytes")))

	f := &rubyGatewayFixture{
		db:       db,
		rec:      rec,
		findings: &fakeRubyFindings{blocked: map[string]core.Finding{}},
	}
	v1 := []byte("created_at: 2026-12-30T00:00:00Z\n---\nffi 1.17.3,1.17.4 aaa\nhttp-2 0.11.0 bbb\n")
	e1 := `"upstream-v1"`
	f.versions.Store(&v1)
	f.verETag.Store(&e1)

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			curTag := *f.verETag.Load()
			if r.Header.Get("If-None-Match") == curTag {
				w.Header().Set("ETag", curTag)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("ETag", curTag)
			w.Write(*f.versions.Load())
		case "/names":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte("---\nffi\nhttp-2\nhttp-2-next\n"))
		case "/quick/Marshal.4.8/ffi-1.17.4.gemspec.rz":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(quickSpec)
		case "/info/ffi":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("ETag", `"upstream-ffi-etag"`)
			w.Header().Set("Digest", `sha-256="upstream-digest"`)
			w.Header().Set("Repr-Digest", `sha-256="upstream-repr-digest"`)
			w.Write([]byte(ffiInfo))
		case "/info/http-2":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(http2Info))
		case "/info/http-2-next":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(http2NextInfo))
		case "/info/badgem":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write([]byte(badGemInfo))
		case "/gems/ffi-1.17.4-x86_64-linux-gnu.gem":
			w.Write(ffiLinux)
		case "/gems/ffi-1.17.4-arm64-darwin.gem":
			w.Write(ffiDarwin)
		case "/gems/ffi-1.17.4.gem":
			w.Write(ffiRuby)
		case "/gems/http-2-0.11.0.gem":
			w.Write(http2Bytes)
		case "/gems/http-2-next-0.1.0.gem":
			w.Write(http2NextBytes)
		case "/gems/badgem-1.0.0.gem":
			w.Write(badChecksumBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)

	upURL, _ := url.Parse(up.URL)
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{ID: "rubygems", Upstream: upURL}},
		Blobs: blobs,
		TTL:   ttl,
	})
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"rubygems": core.RubyGems},
		Findings: func(core.Ecosystem) findings.Source { return f.findings },
	})
	if err != nil {
		t.Fatal(err)
	}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"rubygems", "other"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, "dev"); err != nil {
		t.Fatal(err)
	}
	_, tok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "dev", []core.RepoID{"rubygems"})
	if err != nil {
		t.Fatal(err)
	}
	_, otherTok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "dev", []core.RepoID{"other"})
	if err != nil {
		t.Fatal(err)
	}
	gwURL, _ := url.Parse("https://decant.example/")
	f.pol = pol
	f.token = tok
	f.otherTok = otherTok
	f.gw = gateway.New([]gateway.Repo{{ID: "rubygems", Adapter: rubygems.Adapter{}}}, ids, pol, c, rec, nil, "https://decant.example", gwURL)
	return f
}

func (f *rubyGatewayFixture) do(method, path, tok string, hdrs map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	if tok != "" {
		req.SetBasicAuth("__token__", tok)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rw := httptest.NewRecorder()
	f.gw.ServeHTTP(rw, req)
	return rw
}

func TestRubyGemsVersionsRangeTableAndHEAD(t *testing.T) {
	f := newRubyGatewayFixture(t, 40*time.Millisecond)
	v1 := *f.versions.Load()

	// Auth checks on /versions: anonymous -> 401 + Basic challenge; wrong-repo token -> 403.
	anon := f.do("GET", "/rubygems/versions", "", nil)
	if anon.Code != http.StatusUnauthorized || anon.Header().Get("WWW-Authenticate") != `Basic realm="decant"` {
		t.Fatalf("anonymous /versions: status=%d auth=%q", anon.Code, anon.Header().Get("WWW-Authenticate"))
	}
	forb := f.do("GET", "/rubygems/versions", f.otherTok, nil)
	if forb.Code != http.StatusForbidden {
		t.Fatalf("forbidden token /versions: status=%d, want 403", forb.Code)
	}

	// HEAD /versions must answer 200 with Content-Length, ETag, Repr-Digest, Accept-Ranges, empty body.
	head := f.do("HEAD", "/rubygems/versions", f.token, nil)
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD /versions: status=%d len=%d", head.Code, head.Body.Len())
	}
	tag1 := head.Header().Get("ETag")
	if tag1 == "" || head.Header().Get("Repr-Digest") != expectedReprDigest(v1) || head.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("HEAD /versions headers: etag=%q repr=%q accept-ranges=%q",
			tag1, head.Header().Get("Repr-Digest"), head.Header().Get("Accept-Ranges"))
	}

	// Complete GET /versions -> 200 with full body & Repr-Digest.
	full := f.do("GET", "/rubygems/versions", f.token, nil)
	if full.Code != http.StatusOK || !bytes.Equal(full.Body.Bytes(), v1) || full.Header().Get("Repr-Digest") != expectedReprDigest(v1) {
		t.Fatalf("GET /versions: status=%d len=%d repr=%q", full.Code, full.Body.Len(), full.Header().Get("Repr-Digest"))
	}

	// Row 1: If-None-Match matches (even when Range is also sent, as Bundler does) -> 304.
	notMod := f.do("GET", "/rubygems/versions", f.token, map[string]string{
		"If-None-Match": tag1,
		"Range":         fmt.Sprintf("bytes=%d-", len(v1)-1),
	})
	if notMod.Code != http.StatusNotModified || notMod.Body.Len() != 0 || notMod.Header().Get("ETag") != tag1 {
		t.Fatalf("If-None-Match match: status=%d len=%d etag=%q", notMod.Code, notMod.Body.Len(), notMod.Header().Get("ETag"))
	}

	// Row 2: Range + non-matching If-None-Match (Bundler append after /versions grows upstream) -> 206 with Repr-Digest of COMPLETE file!
	v2 := append(append([]byte{}, v1...), []byte("http-2-next 0.1.0 ccc\n")...)
	e2 := `"upstream-v2"`
	f.versions.Store(&v2)
	f.verETag.Store(&e2)
	time.Sleep(50 * time.Millisecond)

	start := len(v1) - 1
	part := f.do("GET", "/rubygems/versions", f.token, map[string]string{
		"If-None-Match": tag1,
		"Range":         fmt.Sprintf("bytes=%d-", start),
	})
	if part.Code != http.StatusPartialContent {
		t.Fatalf("growth append: status=%d, want 206", part.Code)
	}
	wantCR := fmt.Sprintf("bytes %d-%d/%d", start, len(v2)-1, len(v2))
	if part.Header().Get("Content-Range") != wantCR {
		t.Errorf("Content-Range = %q, want %q", part.Header().Get("Content-Range"), wantCR)
	}
	if part.Header().Get("Repr-Digest") != expectedReprDigest(v2) {
		t.Errorf("206 Repr-Digest = %q, want complete file digest %q", part.Header().Get("Repr-Digest"), expectedReprDigest(v2))
	}
	if !bytes.Equal(part.Body.Bytes(), v2[start:]) {
		t.Errorf("206 body = %q, want %q", part.Body.String(), string(v2[start:]))
	}
	tag2 := part.Header().Get("ETag")
	if tag2 == tag1 || tag2 == "" {
		t.Errorf("new ETag %q should differ from old %q", tag2, tag1)
	}

	// Exact middle byte range [5, 19] with matching If-Range -> 206 with exact 15 bytes.
	mid := f.do("GET", "/rubygems/versions", f.token, map[string]string{
		"If-Range": tag2,
		"Range":    "bytes=5-19",
	})
	if mid.Code != http.StatusPartialContent || !bytes.Equal(mid.Body.Bytes(), v2[5:20]) || mid.Header().Get("Content-Range") != fmt.Sprintf("bytes 5-19/%d", len(v2)) {
		t.Fatalf("exact middle range: status=%d cr=%q body=%q", mid.Code, mid.Header().Get("Content-Range"), mid.Body.String())
	}

	// Row 3: Range + If-Range mismatch -> complete 200 with full new file.
	v3 := []byte("created_at: 2026-12-30T01:00:00Z\n---\nreplaced 9.9.9 zzz\n")
	e3 := `"upstream-v3"`
	f.versions.Store(&v3)
	f.verETag.Store(&e3)
	time.Sleep(50 * time.Millisecond)

	mismatch := f.do("GET", "/rubygems/versions", f.token, map[string]string{
		"If-Range": tag2,
		"Range":    "bytes=0-10",
	})
	if mismatch.Code != http.StatusOK || !bytes.Equal(mismatch.Body.Bytes(), v3) || mismatch.Header().Get("Repr-Digest") != expectedReprDigest(v3) {
		t.Fatalf("If-Range mismatch: status=%d len=%d want 200 full v3", mismatch.Code, mismatch.Body.Len())
	}
	// Weak If-Range also fails strong comparison -> complete 200.
	weak := f.do("GET", "/rubygems/versions", f.token, map[string]string{
		"If-Range": "W/" + mismatch.Header().Get("ETag"),
		"Range":    "bytes=0-10",
	})
	if weak.Code != http.StatusOK || !bytes.Equal(weak.Body.Bytes(), v3) {
		t.Fatalf("weak If-Range: status=%d, want 200", weak.Code)
	}

	// Row 4: Range beyond end of file -> 416 with Content-Range: bytes */<size>.
	beyond := f.do("GET", "/rubygems/versions", f.token, map[string]string{
		"Range": fmt.Sprintf("bytes=%d-", len(v3)),
	})
	if beyond.Code != http.StatusRequestedRangeNotSatisfiable || beyond.Header().Get("Content-Range") != fmt.Sprintf("bytes */%d", len(v3)) {
		t.Fatalf("range beyond EOF: status=%d cr=%q", beyond.Code, beyond.Header().Get("Content-Range"))
	}

	// Legacy quick/Marshal.4.8 pass-through works with auth.
	quick := f.do("GET", "/rubygems/quick/Marshal.4.8/ffi-1.17.4.gemspec.rz", f.token, nil)
	if quick.Code != http.StatusOK || !bytes.Equal(quick.Body.Bytes(), craftedMarshalSpec()) {
		t.Fatalf("legacy quick marshal: status=%d len=%d", quick.Code, quick.Body.Len())
	}
}

func TestRubyGemsInfoIgnoresRangeAndStripsUpstreamValidators(t *testing.T) {
	f := newRubyGatewayFixture(t, time.Hour)
	f.findings.mu.Lock()
	f.findings.blocked["ffi@1.17.3"] = core.Finding{ID: "GHSA-test-ffi", Class: core.Vulnerability, Severity: core.SeverityHigh}
	f.findings.mu.Unlock()

	// Send Range header on /info/ffi: must be IGNORED, answer complete 200, omit 1.17.3,
	// never forward upstream ETag/Digest/Repr-Digest.
	rw := f.do("GET", "/rubygems/info/ffi", f.token, map[string]string{"Range": "bytes=0-10"})
	if rw.Code != http.StatusOK {
		t.Fatalf("GET /info/ffi with Range: status=%d, want 200", rw.Code)
	}
	if rw.Header().Get("Digest") != "" || rw.Header().Get("Repr-Digest") != "" {
		t.Errorf("filtered /info forwarded digest headers: Digest=%q Repr-Digest=%q", rw.Header().Get("Digest"), rw.Header().Get("Repr-Digest"))
	}
	etag := rw.Header().Get("ETag")
	if etag == "" || etag == `"upstream-ffi-etag"` {
		t.Errorf("filtered /info ETag = %q, must be computed over filtered bytes", etag)
	}
	body := rw.Body.String()
	if bytes.Contains(rw.Body.Bytes(), []byte("1.17.3 ")) {
		t.Errorf("filtered /info/ffi still contains withheld 1.17.3:\n%s", body)
	}
	if !bytes.Contains(rw.Body.Bytes(), []byte("1.17.4-x86_64-linux-gnu ")) {
		t.Errorf("filtered /info/ffi missing allowed 1.17.4:\n%s", body)
	}

	// Conditional GET with filtered ETag -> 304 (even if Range is also sent).
	rw304 := f.do("GET", "/rubygems/info/ffi", f.token, map[string]string{
		"If-None-Match": etag,
		"Range":         "bytes=0-5",
	})
	if rw304.Code != http.StatusNotModified {
		t.Fatalf("conditional /info/ffi: status=%d, want 304", rw304.Code)
	}
}

func TestRubyGemsPlatformsChecksumsAndParsing(t *testing.T) {
	f := newRubyGatewayFixture(t, time.Hour)

	// 1. http-2 and http-2-next parse to distinct gems and download with valid SHA-256.
	for _, tc := range []struct {
		path, want string
	}{
		{"/rubygems/gems/http-2-0.11.0.gem", "http-2-0.11.0-bytes"},
		{"/rubygems/gems/http-2-next-0.1.0.gem", "http-2-next-0.1.0-bytes"},
		{"/rubygems/gems/ffi-1.17.4-x86_64-linux-gnu.gem", "ffi-1.17.4-linux-bytes"},
		{"/rubygems/gems/ffi-1.17.4-arm64-darwin.gem", "ffi-1.17.4-darwin-bytes"},
		{"/rubygems/gems/ffi-1.17.4.gem", "ffi-1.17.4-ruby-bytes"},
	} {
		rw := f.do("GET", tc.path, f.token, nil)
		if rw.Code != http.StatusOK || rw.Body.String() != tc.want {
			t.Fatalf("GET %s: status=%d body=%q, want 200 %q", tc.path, rw.Code, rw.Body.String(), tc.want)
		}
	}

	// 2. Unlisted platform file in /info/ffi must return 404 (never allowed).
	unlisted := f.do("GET", "/rubygems/gems/ffi-1.17.4-java.gem", f.token, nil)
	if unlisted.Code != http.StatusNotFound {
		t.Fatalf("unlisted platform gem: status=%d, want 404", unlisted.Code)
	}

	// 3. Block ffi 1.17.4 -> EVERY platform variant (even already cached!) is refused with 403
	// naming gem, version, reason, request ID, and recording its own artifact_refused event.
	f.findings.mu.Lock()
	f.findings.blocked["ffi@1.17.4"] = core.Finding{ID: "GHSA-ffi-block", Class: core.Vulnerability, Severity: core.SeverityHigh}
	f.findings.mu.Unlock()

	for _, path := range []string{
		"/rubygems/gems/ffi-1.17.4-x86_64-linux-gnu.gem",
		"/rubygems/gems/ffi-1.17.4-arm64-darwin.gem",
		"/rubygems/gems/ffi-1.17.4.gem",
	} {
		rw := f.do("GET", path, f.token, nil)
		if rw.Code != http.StatusForbidden {
			t.Fatalf("blocked %s: status=%d, want 403", path, rw.Code)
		}
		reqID := rw.Header().Get("X-Request-Id")
		for _, needle := range []string{"ffi", "1.17.4", "severity_high", reqID} {
			if !bytes.Contains(rw.Body.Bytes(), []byte(needle)) {
				t.Errorf("403 body for %s missing %q: %q", path, needle, rw.Body.String())
			}
		}
	}

	// 4. Bad .gem SHA-256 checksum must fail (502 integrity_mismatch) and NEVER be cached or served.
	bad1 := f.do("GET", "/rubygems/gems/badgem-1.0.0.gem", f.token, nil)
	if bad1.Code != http.StatusBadGateway {
		t.Fatalf("bad checksum first try: status=%d, want 502", bad1.Code)
	}
	bad2 := f.do("GET", "/rubygems/gems/badgem-1.0.0.gem", f.token, nil)
	if bad2.Code != http.StatusBadGateway {
		t.Fatalf("bad checksum second try (must not be cached): status=%d, want 502", bad2.Code)
	}
	// Verify all three ffi platform refusals recorded separate artifact_refused audit events.
	var refusedCount int
	err := f.db.Read(t.Context(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit_event WHERE repo='rubygems' AND package='ffi' AND version='1.17.4' AND kind='artifact_refused'`).Scan(&refusedCount)
	})
	if err != nil {
		t.Fatal(err)
	}
	if refusedCount != 3 {
		t.Errorf("ffi 1.17.4 artifact_refused events = %d, want 3", refusedCount)
	}
	var badCached int
	err = f.db.Read(t.Context(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM cache_artifact WHERE repo='rubygems' AND key='gems/badgem-1.0.0.gem'`).Scan(&badCached)
	})
	if err != nil {
		t.Fatal(err)
	}
	if badCached != 0 {
		t.Errorf("tampered gem was unexpectedly cached (count=%d)", badCached)
	}
	_ = io.Discard
}
