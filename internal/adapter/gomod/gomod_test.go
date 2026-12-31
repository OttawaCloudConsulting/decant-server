// SPDX-License-Identifier: AGPL-3.0-or-later

package gomod_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/gomod"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestParseEndpointsAndCaseEscaping(t *testing.T) {
	a := gomod.Adapter{}
	if a.Ecosystem() != core.Go {
		t.Fatalf("Ecosystem = %q, want go", a.Ecosystem())
	}

	// Valid endpoints with !x escaping in module path and version.
	for _, tc := range []struct {
		name     string
		in       core.Inbound
		kind     adapter.Kind
		pkg      string
		upstream string
		artifact core.ArtifactKey
	}{
		{
			name:     "list mixed case",
			in:       core.Inbound{Method: "GET", Path: "github.com/!masterminds/goutils/@v/list"},
			kind:     adapter.Metadata,
			pkg:      "github.com/masterminds/goutils",
			upstream: "github.com/!masterminds/goutils/@v/list",
		},
		{
			name:     "latest",
			in:       core.Inbound{Method: "GET", Path: "github.com/!masterminds/goutils/@latest"},
			kind:     adapter.Metadata,
			pkg:      "github.com/masterminds/goutils",
			upstream: "github.com/!masterminds/goutils/@latest",
		},
		{
			name:     "info pass-through",
			in:       core.Inbound{Method: "GET", Path: "github.com/!masterminds/goutils/@v/v1.1.0.info"},
			kind:     adapter.PassThrough,
			pkg:      "github.com/masterminds/goutils",
			upstream: "github.com/!masterminds/goutils/@v/v1.1.0.info",
		},
		{
			name:     "mod pass-through",
			in:       core.Inbound{Method: "HEAD", Path: "github.com/!masterminds/goutils/@v/v1.1.0.mod"},
			kind:     adapter.PassThrough,
			pkg:      "github.com/masterminds/goutils",
			upstream: "github.com/!masterminds/goutils/@v/v1.1.0.mod",
		},
		{
			name:     "zip with real case artifact key and version escaping",
			in:       core.Inbound{Method: "GET", Path: "github.com/!masterminds/goutils/@v/v1.1.0-!r!c1.zip"},
			kind:     adapter.Artifact,
			pkg:      "github.com/masterminds/goutils",
			upstream: "github.com/!masterminds/goutils/@v/v1.1.0-!r!c1.info",
			artifact: "github.com/Masterminds/goutils/@v/v1.1.0-RC1.zip",
		},
		{
			name:     "zip with +incompatible and percent-escaped +",
			in:       core.Inbound{Method: "GET", Path: "github.com/foo/bar/@v/v2.0.0%2Bincompatible.zip"},
			kind:     adapter.Artifact,
			pkg:      "github.com/foo/bar",
			upstream: "github.com/foo/bar/@v/v2.0.0+incompatible.info",
			artifact: "github.com/foo/bar/@v/v2.0.0+incompatible.zip",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := a.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if req.Kind != tc.kind || req.Package.Ecosystem != core.Go || req.Package.Name != tc.pkg ||
				req.Upstream.Path != tc.upstream || req.Artifact != tc.artifact {
				t.Errorf("got %+v, want kind=%d pkg=%q upstream=%q artifact=%q", req, tc.kind, tc.pkg, tc.upstream, tc.artifact)
			}
		})
	}

	// Rejected paths: unescaped uppercase, bad ! escape, sumdb, unsupported method, traversal.
	for _, in := range []core.Inbound{
		{Method: "GET", Path: "github.com/Masterminds/goutils/@v/list"},
		{Method: "GET", Path: "github.com/!masterminds/goutils/@v/v1.0.0-RC1.zip"},
		{Method: "GET", Path: "github.com/!1/goutils/@v/list"},
		{Method: "GET", Path: "github.com/foo!/@v/list"},
		{Method: "GET", Path: "sumdb/sum.golang.org/supported"},
		{Method: "GET", Path: "sumdb/sum.golang.org/lookup/rsc.io/quote@v1.5.2"},
		{Method: "POST", Path: "rsc.io/quote/@v/list"},
		{Method: "GET", Path: "rsc.io/../quote/@v/list"},
		{Method: "GET", Path: "rsc.io/quote/@v/v1.5.2.txt"},
		{Method: "GET", Path: "@v/list"},
		{Method: "GET", Path: "@latest"},
	} {
		if req, err := a.Parse(in); err == nil {
			t.Errorf("Parse(%+v) = %+v, want error", in, req)
		}
	}
}

func TestConformanceRecordedFixtures(t *testing.T) {
	a := gomod.Adapter{}
	base, _ := url.Parse("https://decant.example/go/")
	fixtures := []string{
		"rsc.io/quote",
		"github.com/!masterminds/goutils",
		"gopkg.in/yaml.v3",
		"github.com/gorilla/websocket",
	}
	for _, escapedMod := range fixtures {
		t.Run(escapedMod, func(t *testing.T) {
			f := loadRecordedFixture(t, escapedMod)
			links := func(body []byte) (map[string]core.VersionRef, error) {
				out := map[string]core.VersionRef{}
				for line := range strings.SplitSeq(string(body), "\n") {
					if line == "" {
						continue
					}
					u := base.String() + escapedMod + "/@v/" + gomod.EscapeBang(line) + ".zip"
					out[u] = core.VersionRef{Version: line}
				}
				return out, nil
			}
			adaptertest.Run(t, a, f, base, links)
		})
	}
}

func TestLatestSelectionAndEdgeCases(t *testing.T) {
	a := gomod.Adapter{}
	base, _ := url.Parse("https://decant.example/go/")
	ctx := context.Background()

	t.Run("releases before prereleases and skips withheld", func(t *testing.T) {
		req, err := a.Parse(core.Inbound{Method: "GET", Path: "example.com/mod/@latest"})
		if err != nil {
			t.Fatal(err)
		}
		src := adaptertest.Source{
			"example.com/mod/@v/list": {Body: []byte("v1.0.0\nv2.0.0-rc.1\nv1.2.0\nv1.1.0\nv1.2.0-beta.1\n")},
		}
		idx, err := a.Index(ctx, req, src)
		if err != nil {
			t.Fatal(err)
		}
		wantOrder := []string{"v1.2.0", "v1.1.0", "v1.0.0", "v2.0.0-rc.1", "v1.2.0-beta.1"}
		gotOrder := make([]string, len(idx.Versions()))
		for i, v := range idx.Versions() {
			gotOrder[i] = v.Version
		}
		if !slices.Equal(gotOrder, wantOrder) {
			t.Fatalf("Versions() = %v, want %v", gotOrder, wantOrder)
		}

		// No versions withheld -> newest release v1.2.0
		resp, err := idx.Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return false }})
		if err != nil || string(resp.Body) != `{"Version":"v1.2.0"}` {
			t.Fatalf("Render(none) = %q, %v", resp.Body, err)
		}
		// Newest release withheld -> v1.1.0
		resp, err = idx.Render(adapter.View{Base: base, Withheld: func(v core.VersionRef) bool { return v.Version == "v1.2.0" }})
		if err != nil || string(resp.Body) != `{"Version":"v1.1.0"}` {
			t.Fatalf("Render(v1.2.0 withheld) = %q, %v", resp.Body, err)
		}
		// All releases withheld -> newest prerelease v2.0.0-rc.1
		resp, err = idx.Render(adapter.View{Base: base, Withheld: func(v core.VersionRef) bool { return !strings.Contains(v.Version, "-") }})
		if err != nil || string(resp.Body) != `{"Version":"v2.0.0-rc.1"}` {
			t.Fatalf("Render(releases withheld) = %q, %v", resp.Body, err)
		}
		// All versions withheld -> ErrAllWithheld
		if _, err := idx.Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return true }}); !errors.Is(err, adapter.ErrAllWithheld) {
			t.Fatalf("Render(all withheld) err = %v, want ErrAllWithheld", err)
		}
	})

	t.Run("prerelease-only module", func(t *testing.T) {
		req, _ := a.Parse(core.Inbound{Method: "GET", Path: "example.com/pre/@latest"})
		src := adaptertest.Source{
			"example.com/pre/@v/list": {Body: []byte("v0.1.0-alpha.1\nv0.1.0-beta.2\nv0.1.0-beta.1\n")},
		}
		idx, err := a.Index(ctx, req, src)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := idx.Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return false }})
		if err != nil || string(resp.Body) != `{"Version":"v0.1.0-beta.2"}` {
			t.Fatalf("got %q, %v", resp.Body, err)
		}
	})

	t.Run("no tags passes through upstream @latest pseudo-version when allowed", func(t *testing.T) {
		req, _ := a.Parse(core.Inbound{Method: "GET", Path: "example.com/notags/@latest"})
		raw := []byte(`{"Version":"v0.0.0-20240102030405-abcdef012345","Time":"2024-01-02T03:04:05Z"}`)
		src := adaptertest.Source{
			"example.com/notags/@v/list": {Body: []byte("")},
			"example.com/notags/@latest": {Body: raw},
		}
		idx, err := a.Index(ctx, req, src)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := idx.Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return false }})
		if err != nil || !bytes.Equal(resp.Body, raw) {
			t.Fatalf("got %q, %v; want %q", resp.Body, err, raw)
		}
		if _, err := idx.Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return true }}); !errors.Is(err, adapter.ErrAllWithheld) {
			t.Fatalf("withheld pseudo-version err = %v, want ErrAllWithheld", err)
		}
	})

	t.Run("+incompatible versions", func(t *testing.T) {
		req, _ := a.Parse(core.Inbound{Method: "GET", Path: "example.com/inc/@latest"})
		src := adaptertest.Source{
			"example.com/inc/@v/list": {Body: []byte("v1.9.0\nv2.1.0+incompatible\nv2.0.0+incompatible\n")},
		}
		idx, err := a.Index(ctx, req, src)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := idx.Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return false }})
		if err != nil || string(resp.Body) != `{"Version":"v2.1.0+incompatible"}` {
			t.Fatalf("got %q, %v", resp.Body, err)
		}
	})
}

func TestZipResolvesThroughInfoNotList(t *testing.T) {
	a := gomod.Adapter{}
	ctx := context.Background()
	infoBytes, err := os.ReadFile("testdata/gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.info")
	if err != nil {
		t.Fatal(err)
	}
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.zip"})
	if err != nil {
		t.Fatal(err)
	}
	// Notice: no /@v/list in src at all!
	src := adaptertest.Source{
		"gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.info": {Body: infoBytes},
	}
	idx, err := a.Index(ctx, req, src)
	if err != nil {
		t.Fatal(err)
	}
	at, ok := idx.Locate(req.Artifact)
	if !ok {
		t.Fatal("Locate returned false")
	}
	if at.Version.Version != "v3.0.0-20210107192922-496545a6307b" ||
		at.Source.Path != "gopkg.in/yaml.v3/@v/v3.0.0-20210107192922-496545a6307b.zip" ||
		at.Integrity.Algorithm != core.LocalSHA256 || len(at.Integrity.Digest) != 0 {
		t.Errorf("Locate = %+v", at)
	}
}

func TestRefuseAndChallenge(t *testing.T) {
	a := gomod.Adapter{}
	req, _ := a.Parse(core.Inbound{Method: "GET", Path: "gopkg.in/yaml.v3/@v/v3.0.0.zip"})
	explain, _ := url.Parse("https://decant.example/requests/0123456789abcdef0123456789abcdef")
	resp := a.Refuse(req, adapter.Refusal{
		Decision:  core.Decision{Version: core.VersionRef{Version: "v3.0.0"}, Reason: "severity_high"},
		RequestID: "0123456789abcdef0123456789abcdef",
		Explain:   explain,
	})
	if resp.Status != 403 {
		t.Errorf("Refuse status = %d, want 403", resp.Status)
	}
	if ct := resp.Header["Content-Type"]; len(ct) == 0 || !strings.HasPrefix(ct[0], "text/plain") {
		t.Errorf("Refuse Content-Type = %v, want text/plain", ct)
	}
	body := string(resp.Body)
	for _, want := range []string{"gopkg.in/yaml.v3", "v3.0.0", "severity_high", "0123456789abcdef0123456789abcdef"} {
		if !strings.Contains(body, want) {
			t.Errorf("Refuse body %q missing %q", body, want)
		}
	}
	ch := a.Challenge(req)
	if ch.Status != 401 || len(ch.Header["WWW-Authenticate"]) == 0 || ch.Header["WWW-Authenticate"][0] != `Basic realm="decant"` {
		t.Errorf("Challenge = %+v", ch)
	}
}

// TestBaselineByteIdenticalEquivalence verifies deterministic, byte-identical output across
// all recorded fixtures for RM-34 (#37) section 4: conformance views (none, every-third, all),
// newest only, first + middle, and 20 random sets from a recorded seed, with fixed base URL
// and request ID.
func TestBaselineByteIdenticalEquivalence(t *testing.T) {
	const (
		seed      = 20261230
		fixedReq  = "01950000000070008000000000000001"
		fixedRepo = "https://decant.example/go/"
	)
	base, _ := url.Parse(fixedRepo)
	explain, _ := url.Parse("https://decant.example/requests/" + fixedReq)
	a := gomod.Adapter{}
	ctx := context.Background()

	modules := []string{
		"rsc.io/quote",
		"github.com/!masterminds/goutils",
		"gopkg.in/yaml.v3",
		"github.com/gorilla/websocket",
		"github.com/aws/aws-sdk-go",
	}

	for _, mod := range modules {
		t.Run(mod, func(t *testing.T) {
			listBody, err := os.ReadFile(filepath.Join("testdata", mod, "@v", "list"))
			if err != nil {
				t.Fatal(err)
			}
			src := adaptertest.Source{mod + "/@v/list": {Body: listBody}}

			listReq, err := a.Parse(core.Inbound{Method: "GET", Path: mod + "/@v/list"})
			if err != nil {
				t.Fatal(err)
			}
			latestReq, err := a.Parse(core.Inbound{Method: "GET", Path: mod + "/@latest"})
			if err != nil {
				t.Fatal(err)
			}

			listIdx, err := a.Index(ctx, listReq, src)
			if err != nil {
				t.Fatal(err)
			}
			latestIdx, err := a.Index(ctx, latestReq, src)
			if err != nil {
				t.Fatal(err)
			}

			allVers := listIdx.Versions()
			latestVers := latestIdx.Versions()
			if len(allVers) == 0 || len(latestVers) == 0 {
				t.Fatalf("empty versions for %s", mod)
			}

			type viewCase struct {
				name     string
				withheld map[string]bool
			}
			cases := []viewCase{
				{"none", map[string]bool{}},
				{"every-third", func() map[string]bool {
					m := map[string]bool{}
					for i, v := range allVers {
						if i%3 == 0 {
							m[v.Version] = true
						}
					}
					return m
				}()},
				{"all", func() map[string]bool {
					m := map[string]bool{}
					for _, v := range allVers {
						m[v.Version] = true
					}
					return m
				}()},
				{"newest-only", map[string]bool{latestVers[0].Version: true}},
				{"first-and-middle", map[string]bool{
					allVers[0].Version:              true,
					allVers[len(allVers)/2].Version: true,
				}},
			}

			rng := rand.New(rand.NewPCG(seed, uint64(len(mod))))
			for r := range 20 {
				m := map[string]bool{}
				for _, v := range allVers {
					if rng.IntN(2) == 0 {
						m[v.Version] = true
					}
				}
				cases = append(cases, viewCase{name: "rand-" + string(rune('a'+r)), withheld: m})
			}

			for _, vc := range cases {
				view := adapter.View{
					Base:     base,
					Withheld: func(v core.VersionRef) bool { return vc.withheld[v.Version] },
				}

				// Verify /@v/list output matches reference line-by-line filter byte-for-byte
				// and is repeatable across fresh index builds.
				gotList, err := listIdx.Render(view)
				if err != nil {
					t.Fatalf("%s list Render: %v", vc.name, err)
				}
				freshListIdx, _ := a.Index(ctx, listReq, src)
				againList, err := freshListIdx.Render(view)
				if err != nil || !bytes.Equal(gotList.Body, againList.Body) {
					t.Fatalf("%s list Render non-deterministic", vc.name)
				}
				var wantList bytes.Buffer
				for _, v := range allVers {
					if !vc.withheld[v.Version] {
						wantList.WriteString(v.Version)
						wantList.WriteByte('\n')
					}
				}
				if !bytes.Equal(gotList.Body, wantList.Bytes()) {
					t.Fatalf("%s list body mismatch", vc.name)
				}

				// Verify /@latest output matches reference selection byte-for-byte.
				var wantLatest string
				for _, v := range latestVers {
					if !vc.withheld[v.Version] {
						wantLatest = v.Version
						break
					}
				}
				gotLatest, err := latestIdx.Render(view)
				if wantLatest == "" {
					if !errors.Is(err, adapter.ErrAllWithheld) {
						t.Fatalf("%s latest err = %v, want ErrAllWithheld", vc.name, err)
					}
					ref := a.Refuse(latestReq, adapter.Refusal{
						Decision:  core.Decision{Version: latestVers[0], Reason: "severity_high"},
						RequestID: fixedReq,
						Explain:   explain,
					})
					ref2 := a.Refuse(latestReq, adapter.Refusal{
						Decision:  core.Decision{Version: latestVers[0], Reason: "severity_high"},
						RequestID: fixedReq,
						Explain:   explain,
					})
					if ref.Status != 403 || !bytes.Equal(ref.Body, ref2.Body) || len(ref.Header["ETag"]) != 0 {
						t.Fatalf("%s latest refusal mismatch: %+v", vc.name, ref)
					}
				} else {
					if err != nil {
						t.Fatalf("%s latest Render: %v", vc.name, err)
					}
					wantJSON, _ := json.Marshal(struct{ Version string }{wantLatest})
					if !bytes.Equal(gotLatest.Body, wantJSON) {
						t.Fatalf("%s latest body = %q, want %q", vc.name, gotLatest.Body, wantJSON)
					}
					freshLatestIdx, _ := a.Index(ctx, latestReq, src)
					againLatest, err := freshLatestIdx.Render(view)
					if err != nil || !bytes.Equal(gotLatest.Body, againLatest.Body) {
						t.Fatalf("%s latest Render non-deterministic", vc.name)
					}
				}
			}
		})
	}
}

func loadRecordedFixture(t *testing.T, escapedMod string) adaptertest.Fixture {
	t.Helper()
	dir := filepath.Join("testdata", escapedMod, "@v")
	listBody, err := os.ReadFile(filepath.Join(dir, "list"))
	if err != nil {
		t.Fatal(err)
	}
	others := adaptertest.Source{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, de := range entries {
		if strings.HasSuffix(de.Name(), ".info") {
			b, err := os.ReadFile(filepath.Join(dir, de.Name()))
			if err != nil {
				t.Fatal(err)
			}
			others[escapedMod+"/@v/"+de.Name()] = adapter.RawDocument{Body: b}
		}
	}
	return adaptertest.Fixture{
		Name:    escapedMod,
		Request: core.Inbound{Method: "GET", Path: escapedMod + "/@v/list"},
		Doc:     adapter.RawDocument{Body: listBody},
		Others:  others,
	}
}

func TestTimestampedVersionList(t *testing.T) {
	a := gomod.Adapter{}
	ctx := t.Context()
	listBody := []byte("v1.0.0 2023-01-02T03:04:05Z\nv1.1.0 2024-02-03T04:05:06Z\nv1.2.0\t2025-03-04T05:06:07Z\n")
	src := adaptertest.Source{
		"example.com/mod/@v/list": {Body: listBody},
	}

	// /@v/list parses bare version tokens so advisory withholding matches and output omits blocked versions.
	listReq, err := a.Parse(core.Inbound{Method: "GET", Path: "example.com/mod/@v/list"})
	if err != nil {
		t.Fatal(err)
	}
	listIdx, err := a.Index(ctx, listReq, src)
	if err != nil {
		t.Fatal(err)
	}
	gotVers := listIdx.Versions()
	wantVers := []string{"v1.0.0", "v1.1.0", "v1.2.0"}
	if len(gotVers) != len(wantVers) {
		t.Fatalf("Versions() = %v, want %v", gotVers, wantVers)
	}
	for i, w := range wantVers {
		if gotVers[i].Version != w {
			t.Fatalf("Versions()[%d] = %q, want %q", i, gotVers[i].Version, w)
		}
	}
	resp, err := listIdx.Render(adapter.View{
		Withheld: func(v core.VersionRef) bool { return v.Version == "v1.2.0" },
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "v1.0.0\nv1.1.0\n" {
		t.Fatalf("list Render = %q, want %q", resp.Body, "v1.0.0\nv1.1.0\n")
	}

	// /@latest strips timestamps and selects the newest allowed release.
	latestReq, err := a.Parse(core.Inbound{Method: "GET", Path: "example.com/mod/@latest"})
	if err != nil {
		t.Fatal(err)
	}
	latestIdx, err := a.Index(ctx, latestReq, src)
	if err != nil {
		t.Fatal(err)
	}
	latestResp, err := latestIdx.Render(adapter.View{
		Withheld: func(v core.VersionRef) bool { return v.Version == "v1.2.0" },
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(latestResp.Body) != `{"Version":"v1.1.0"}` {
		t.Fatalf("latest Render = %q, want %q", latestResp.Body, `{"Version":"v1.1.0"}`)
	}
}
