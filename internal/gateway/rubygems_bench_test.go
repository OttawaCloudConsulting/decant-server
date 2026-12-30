// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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

type benchRubyHarness struct {
	gw           http.Handler
	srv          *httptest.Server
	cache        *cache.Cache
	token        string
	versionsPath string
	versionsSize int64
	versionsTag  string
	versionsRepr string
	versionsTail []byte
	tailOffset   int64
	smallSz      int64
	largeSz      int64
}

type noopRubyFindings struct{}

func (noopRubyFindings) Lookup(_ context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	for i := range fs.ByVersion {
		fs.ByVersion[i].State = core.Complete
	}
	return fs, nil
}

// buildOrLoadVersionsFile returns the path, size, SHA-256 digest, and last tailSize bytes of
// the /versions fixture. When DECANT_RUBYGEMS_VERSIONS is set, it uses that recorded file;
// otherwise it generates a realistic ~26 MiB /versions file on disk (never pinned in Go heap).
func buildOrLoadVersionsFile(b *testing.B, dir string, tailSize int64) (path string, size int64, sum [32]byte, tail []byte) {
	b.Helper()
	if envPath := os.Getenv("DECANT_RUBYGEMS_VERSIONS"); envPath != "" {
		f, err := os.Open(envPath)
		if err != nil {
			b.Fatalf("open DECANT_RUBYGEMS_VERSIONS %q: %v", envPath, err)
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			b.Fatal(err)
		}
		h.Sum(sum[:0])
		off := max(int64(0), n-tailSize)
		tail = make([]byte, n-off)
		if _, err := f.ReadAt(tail, off); err != nil {
			b.Fatal(err)
		}
		return envPath, n, sum, tail
	}

	path = filepath.Join(dir, "versions-26mb")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	h := sha256.New()
	mw := io.MultiWriter(f, h)
	header := []byte("created_at: 2026-12-30T00:00:00Z\n---\n")
	if _, err := mw.Write(header); err != nil {
		f.Close()
		b.Fatal(err)
	}
	size = int64(len(header))
	const targetSize = 26 << 20
	var lineBuf bytes.Buffer
	for i := 0; size < targetSize; i++ {
		lineBuf.Reset()
		fmt.Fprintf(&lineBuf, "synthetic-gem-%07d 0.1.0,1.0.0,1.2.3,2.0.0 %032x\n", i, i)
		n, err := mw.Write(lineBuf.Bytes())
		if err != nil {
			f.Close()
			b.Fatal(err)
		}
		size += int64(n)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		b.Fatal(err)
	}
	h.Sum(sum[:0])
	off := max(int64(0), size-tailSize)
	tail = make([]byte, size-off)
	if _, err := f.ReadAt(tail, off); err != nil {
		f.Close()
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
	return path, size, sum, tail
}

func newBenchRubyHarness(b *testing.B, withVersions bool) *benchRubyHarness {
	b.Helper()
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.Cleanup(func() { slog.SetDefault(prev) })

	ctx := context.Background()
	dir := b.TempDir()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(dir, "gw-ruby.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(rec.Close)
	blobs, err := blobfs.New(filepath.Join(dir, "blobs"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { blobs.Close() })

	smallGem := bytes.Repeat([]byte("small-rubygems-gem-payload-0123\n"), 256)   // 8 KiB
	largeGem := bytes.Repeat([]byte("large-rubygems-gem-payload-0123\n"), 32768) // 1 MiB
	sSum := sha256.Sum256(smallGem)
	lSum := sha256.Sum256(largeGem)
	smallInfo := fmt.Appendf(nil, "---\n1.0.0 |checksum:%s\n", hex.EncodeToString(sSum[:]))
	largeInfo := fmt.Appendf(nil, "---\n1.0.0 |checksum:%s\n", hex.EncodeToString(lSum[:]))

	var verPath string
	var verSize int64
	var verSum [32]byte
	var verTail []byte
	const tailLen = 4096
	if withVersions {
		verPath, verSize, verSum, verTail = buildOrLoadVersionsFile(b, dir, tailLen)
	}

	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.ServeFile(w, r, verPath)
		case "/info/smallgem":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write(smallInfo)
		case "/gems/smallgem-1.0.0.gem":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(smallGem)
		case "/info/largegem":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Write(largeInfo)
		case "/gems/largegem-1.0.0.gem":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(largeGem)
		default:
			http.NotFound(w, r)
		}
	}))
	b.Cleanup(upSrv.Close)

	upURL, _ := url.Parse(upSrv.URL)
	c, err := cache.New(ctx, db, cache.Config{
		Repos: []cache.Repo{{ID: "rubygems", Upstream: upURL}},
		Blobs: blobs,
		TTL:   time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}

	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    map[core.RepoID]core.Ecosystem{"rubygems": core.RubyGems},
		Findings: func(core.Ecosystem) findings.Source { return noopRubyFindings{} },
	})
	if err != nil {
		b.Fatal(err)
	}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"rubygems"}})
	if err != nil {
		b.Fatal(err)
	}
	if _, err := ids.CreateAccount(ctx, identity.Actor{ID: identity.AdminActor}, "bench"); err != nil {
		b.Fatal(err)
	}
	_, tok, err := ids.CreateToken(ctx, identity.Actor{ID: identity.AdminActor}, "bench", []core.RepoID{"rubygems"})
	if err != nil {
		b.Fatal(err)
	}

	gwURL, _ := url.Parse("https://decant.example/")
	gw := gateway.New([]gateway.Repo{{ID: "rubygems", Adapter: rubygems.Adapter{}}}, ids, pol, c, rec, nil, "https://decant.example", gwURL)
	srv := httptest.NewServer(gw)
	b.Cleanup(srv.Close)

	var tag, repr string
	if withVersions {
		tag = `"` + base64.RawURLEncoding.EncodeToString(verSum[:]) + `"`
		repr = "sha-256=:" + base64.StdEncoding.EncodeToString(verSum[:]) + ":"
	}
	return &benchRubyHarness{
		gw:           gw,
		srv:          srv,
		cache:        c,
		token:        tok,
		versionsPath: verPath,
		versionsSize: verSize,
		versionsTag:  tag,
		versionsRepr: repr,
		versionsTail: verTail,
		tailOffset:   max(int64(0), verSize-int64(len(verTail))),
		smallSz:      int64(len(smallGem)),
		largeSz:      int64(len(largeGem)),
	}
}

// BenchmarkPerfRubyGemsVersions benchmarks /versions pass-through through the real HTTP
// gateway with 1, 8, and 32 concurrent clients for complete (200), partial (206), and
// unchanged (304) responses, recording bytes sent and peak heap memory while verifying exact
// status, headers (Repr-Digest, Content-Range, ETag), and body bytes.
func BenchmarkPerfRubyGemsVersions(b *testing.B) {
	h := newBenchRubyHarness(b, true)

	// Warm Decant's blob cache once before timing.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 64
	client := &http.Client{Transport: tr}
	b.Cleanup(tr.CloseIdleConnections)

	warmReq, _ := http.NewRequest(http.MethodHead, h.srv.URL+"/rubygems/versions", nil)
	warmReq.SetBasicAuth("__token__", h.token)
	warmResp, err := client.Do(warmReq)
	if err != nil {
		b.Fatal(err)
	}
	warmResp.Body.Close()
	if warmResp.StatusCode != http.StatusOK || warmResp.Header.Get("ETag") != h.versionsTag || warmResp.Header.Get("Repr-Digest") != h.versionsRepr {
		b.Fatalf("warmup HEAD /versions: status=%d etag=%q repr=%q", warmResp.StatusCode, warmResp.Header.Get("ETag"), warmResp.Header.Get("Repr-Digest"))
	}

	wantFullHash := h.versionsRepr
	wantPartialRange := fmt.Sprintf("bytes %d-%d/%d", h.tailOffset, h.versionsSize-1, h.versionsSize)
	rangeHeader := fmt.Sprintf("bytes=%d-", h.tailOffset)

	for _, mode := range []string{"200", "206", "304"} {
		for _, clients := range []int{1, 8, 32} {
			b.Run(fmt.Sprintf("%s/c%d", mode, clients), func(b *testing.B) {
				runtime.GC()
				var totalBytes atomic.Int64
				var peakHeap atomic.Uint64
				sampleMem := func() {
					var ms runtime.MemStats
					runtime.ReadMemStats(&ms)
					for {
						cur := peakHeap.Load()
						if ms.HeapInuse <= cur || peakHeap.CompareAndSwap(cur, ms.HeapInuse) {
							break
						}
					}
				}

				b.ReportAllocs()
				b.ResetTimer()
				for range b.N {
					var wg sync.WaitGroup
					var firstErr atomic.Value
					wg.Add(clients)
					for range clients {
						go func() {
							defer wg.Done()
							req, _ := http.NewRequest(http.MethodGet, h.srv.URL+"/rubygems/versions", nil)
							req.SetBasicAuth("__token__", h.token)
							switch mode {
							case "206":
								req.Header.Set("Range", rangeHeader)
							case "304":
								req.Header.Set("If-None-Match", h.versionsTag)
								req.Header.Set("Range", rangeHeader)
							}
							resp, err := client.Do(req)
							if err != nil {
								firstErr.CompareAndSwap(nil, err)
								return
							}
							defer resp.Body.Close()

							switch mode {
							case "200":
								if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != h.versionsTag || resp.Header.Get("Repr-Digest") != wantFullHash {
									firstErr.CompareAndSwap(nil, fmt.Errorf("200 mismatch: status=%d etag=%q repr=%q", resp.StatusCode, resp.Header.Get("ETag"), resp.Header.Get("Repr-Digest")))
									io.Copy(io.Discard, resp.Body)
									return
								}
								sum := sha256.New()
								n, err := io.Copy(sum, resp.Body)
								if err != nil || n != h.versionsSize {
									firstErr.CompareAndSwap(nil, fmt.Errorf("200 body len=%d want=%d err=%v", n, h.versionsSize, err))
									return
								}
								gotRepr := "sha-256=:" + base64.StdEncoding.EncodeToString(sum.Sum(nil)) + ":"
								if gotRepr != wantFullHash {
									firstErr.CompareAndSwap(nil, fmt.Errorf("200 body digest mismatch"))
									return
								}
								totalBytes.Add(n)
							case "206":
								if resp.StatusCode != http.StatusPartialContent || resp.Header.Get("ETag") != h.versionsTag ||
									resp.Header.Get("Repr-Digest") != wantFullHash || resp.Header.Get("Content-Range") != wantPartialRange {
									firstErr.CompareAndSwap(nil, fmt.Errorf("206 mismatch: status=%d cr=%q repr=%q", resp.StatusCode, resp.Header.Get("Content-Range"), resp.Header.Get("Repr-Digest")))
									io.Copy(io.Discard, resp.Body)
									return
								}
								got, err := io.ReadAll(resp.Body)
								if err != nil || !bytes.Equal(got, h.versionsTail) {
									firstErr.CompareAndSwap(nil, fmt.Errorf("206 body mismatch: len=%d want=%d err=%v", len(got), len(h.versionsTail), err))
									return
								}
								totalBytes.Add(int64(len(got)))
							case "304":
								if resp.StatusCode != http.StatusNotModified || resp.Header.Get("ETag") != h.versionsTag {
									firstErr.CompareAndSwap(nil, fmt.Errorf("304 mismatch: status=%d etag=%q", resp.StatusCode, resp.Header.Get("ETag")))
									return
								}
								n, err := io.Copy(io.Discard, resp.Body)
								if err != nil || n != 0 {
									firstErr.CompareAndSwap(nil, fmt.Errorf("304 unexpected body len=%d err=%v", n, err))
									return
								}
							}
						}()
					}
					wg.Wait()
					if v := firstErr.Load(); v != nil {
						b.Fatal(v.(error))
					}
					sampleMem()
				}
				b.StopTimer()
				if b.N > 0 {
					b.ReportMetric(float64(totalBytes.Load())/float64(b.N), "bytes-sent/op")
					b.ReportMetric(float64(peakHeap.Load()), "peak-heap-bytes/op")
				}
			})
		}
	}
}

func (h *benchRubyHarness) doGetGem(b *testing.B, path string, wantLen int64) {
	b.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.SetBasicAuth("__token__", h.token)
	rw := httptest.NewRecorder()
	h.gw.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || int64(rw.Body.Len()) != wantLen || rw.Header().Get("Content-Length") != strconv.FormatInt(wantLen, 10) {
		b.Fatalf("GET %s: status=%d len=%d want=%d", path, rw.Code, rw.Body.Len(), wantLen)
	}
}

// BenchmarkPerfRubyGemsGem benchmarks .gem downloads with SHA-256 verification (cold) and
// delivery of verified cached files (warm).
func BenchmarkPerfRubyGemsGem(b *testing.B) {
	for _, tc := range []struct {
		name string
		path string
		size func(*benchRubyHarness) int64
	}{
		{"small", "/rubygems/gems/smallgem-1.0.0.gem", func(h *benchRubyHarness) int64 { return h.smallSz }},
		{"large", "/rubygems/gems/largegem-1.0.0.gem", func(h *benchRubyHarness) int64 { return h.largeSz }},
	} {
		b.Run(tc.name+"/warm", func(b *testing.B) {
			h := newBenchRubyHarness(b, false)
			sz := tc.size(h)
			h.doGetGem(b, tc.path, sz)
			b.ReportAllocs()
			b.SetBytes(sz)
			b.ResetTimer()
			for b.Loop() {
				h.doGetGem(b, tc.path, sz)
			}
		})
		b.Run(tc.name+"/cold", func(b *testing.B) {
			h := newBenchRubyHarness(b, false)
			sz := tc.size(h)
			h.doGetGem(b, tc.path, sz)
			b.ReportAllocs()
			b.SetBytes(sz)
			b.ResetTimer()
			for b.Loop() {
				b.StopTimer()
				if err := h.cache.ClearCatalog(context.Background(), nil); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
				h.doGetGem(b, tc.path, sz)
			}
		})
	}
}
