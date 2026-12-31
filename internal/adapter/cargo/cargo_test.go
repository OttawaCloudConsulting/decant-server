// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/cargo"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestParseEndpointsAndCredentials(t *testing.T) {
	a := cargo.Adapter{}
	if a.Ecosystem() != core.Cargo {
		t.Fatalf("Ecosystem = %q, want cargo", a.Ecosystem())
	}

	for _, tc := range []struct {
		name     string
		in       core.Inbound
		kind     adapter.Kind
		pkg      string
		upstream string
		artifact core.ArtifactKey
		cred     core.PresentedCredential
	}{
		{
			name: "config.json anonymous",
			in:   core.Inbound{Method: "GET", Path: "config.json"},
			kind: adapter.Plumbing,
			cred: core.PresentedCredential{Scheme: "none"},
		},
		{
			name: "config.json raw token",
			in:   core.Inbound{Method: "HEAD", Path: "config.json", Header: map[string][]string{"Authorization": {"decant_tok_123"}}},
			kind: adapter.Plumbing,
			cred: core.PresentedCredential{Scheme: "bearer", Secret: "decant_tok_123"},
		},
		{
			name:     "1-char crate index",
			in:       core.Inbound{Method: "GET", Path: "1/a"},
			kind:     adapter.Metadata,
			pkg:      "a",
			upstream: "1/a",
			cred:     core.PresentedCredential{Scheme: "none"},
		},
		{
			name:     "2-char crate index",
			in:       core.Inbound{Method: "GET", Path: "2/h2"},
			kind:     adapter.Metadata,
			pkg:      "h2",
			upstream: "2/h2",
			cred:     core.PresentedCredential{Scheme: "none"},
		},
		{
			name:     "3-char crate index",
			in:       core.Inbound{Method: "GET", Path: "3/t/tar"},
			kind:     adapter.Metadata,
			pkg:      "tar",
			upstream: "3/t/tar",
			cred:     core.PresentedCredential{Scheme: "none"},
		},
		{
			name:     "4+ char crate with underscores keeps _ upstream and normalizes pkg",
			in:       core.Inbound{Method: "GET", Path: "re/mo/remove_dir_all"},
			kind:     adapter.Metadata,
			pkg:      "remove-dir-all",
			upstream: "re/mo/remove_dir_all",
			cred:     core.PresentedCredential{Scheme: "none"},
		},
		{
			name:     "download mixed-case Inflector",
			in:       core.Inbound{Method: "GET", Path: "crates/Inflector/0.11.4/download"},
			kind:     adapter.Artifact,
			pkg:      "inflector",
			upstream: "in/fl/inflector",
			artifact: "inflector/0.11.4",
			cred:     core.PresentedCredential{Scheme: "none"},
		},
		{
			name:     "download underscore crate with +build",
			in:       core.Inbound{Method: "GET", Path: "crates/remove_dir_all/0.7.0%2Bbuild.1/download"},
			kind:     adapter.Artifact,
			pkg:      "remove-dir-all",
			upstream: "re/mo/remove_dir_all",
			artifact: "remove_dir_all/0.7.0+build.1",
			cred:     core.PresentedCredential{Scheme: "none"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := a.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if req.Kind != tc.kind || req.Credential != tc.cred || req.Upstream.Path != tc.upstream || req.Artifact != tc.artifact {
				t.Errorf("got %+v, want kind=%d cred=%+v upstream=%q artifact=%q", req, tc.kind, tc.cred, tc.upstream, tc.artifact)
			}
			if tc.pkg != "" && (req.Package.Ecosystem != core.Cargo || req.Package.Name != tc.pkg) {
				t.Errorf("Package = %+v, want cargo %q", req.Package, tc.pkg)
			}
		})
	}

	// Non-raw Authorization values must not be mapped to bearer (gateway turns them into "invalid").
	for _, hdr := range [][]string{
		{"Bearer mytoken"},
		{"Basic dXNlcjpwdw=="},
		{"tok with space"},
		{"tok\twith\ttab"},
		{" tok"},
		{"tok "},
		{""},
		{"tok1", "tok2"},
	} {
		req, err := a.Parse(core.Inbound{Method: "GET", Path: "config.json", Header: map[string][]string{"Authorization": hdr}})
		if err != nil {
			t.Fatalf("Parse(auth=%q): %v", hdr, err)
		}
		if req.Credential.Scheme != "none" {
			t.Errorf("Authorization %q mapped to %+v, want none", hdr, req.Credential)
		}
	}

	// Rejected paths and methods.
	for _, in := range []core.Inbound{
		{Method: "POST", Path: "config.json"},
		{Method: "PUT", Path: "api/v1/crates/new"},
		{Method: "GET", Path: "info/refs"},
		{Method: "GET", Path: "in/fl/Inflector"},      // uppercase in index path
		{Method: "GET", Path: "IN/FL/inflector"},      // uppercase prefix
		{Method: "GET", Path: "1/ab"},                 // length mismatch
		{Method: "GET", Path: "2/a"},                  // length mismatch
		{Method: "GET", Path: "2/abc"},                // length mismatch
		{Method: "GET", Path: "3/a/tar"},              // prefix mismatch
		{Method: "GET", Path: "3/t/ta"},               // length mismatch
		{Method: "GET", Path: "ab/cd/efgh"},           // prefix mismatch
		{Method: "GET", Path: "ab/cd/abc"},            // 3-char crate under 4+ path
		{Method: "GET", Path: "re/../remove_dir_all"}, // traversal
		{Method: "GET", Path: "crates/../1.0/download"},
		{Method: "GET", Path: "crates/foo/1.0/other"},
		{Method: "GET", Path: "crates/foo.bar/1.0.0/download"},
	} {
		if req, err := a.Parse(in); err == nil {
			t.Errorf("Parse(%+v) = %+v, want error", in, req)
		}
	}
}

func TestConfigJSONPlumbing(t *testing.T) {
	a := cargo.Adapter{}
	base, _ := url.Parse("https://packages.example.org/cargo/")

	// Anonymous config.json: dl present, no api, no auth-required.
	anonReq, _ := a.Parse(core.Inbound{Method: "GET", Path: "config.json"})
	anonResp := a.RenderPlumbing(anonReq, base)
	if anonResp.Status != 200 {
		t.Fatalf("status = %d, want 200", anonResp.Status)
	}
	var anonDoc map[string]any
	if err := json.Unmarshal(anonResp.Body, &anonDoc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if anonDoc["dl"] != "https://packages.example.org/cargo/crates/{crate}/{version}/download" {
		t.Errorf("dl = %v", anonDoc["dl"])
	}
	if _, hasAPI := anonDoc["api"]; hasAPI {
		t.Errorf("config.json must not have api member: %s", anonResp.Body)
	}
	if _, hasAuth := anonDoc["auth-required"]; hasAuth {
		t.Errorf("anonymous config.json must not have auth-required: %s", anonResp.Body)
	}

	// Authenticated config.json: auth-required: true + Cache-Control: private, no-store + Vary: Authorization.
	authReq, _ := a.Parse(core.Inbound{Method: "GET", Path: "config.json", Header: map[string][]string{"Authorization": {"secret-token"}}})
	authResp := a.RenderPlumbing(authReq, base)
	var authDoc map[string]any
	if err := json.Unmarshal(authResp.Body, &authDoc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if authDoc["auth-required"] != true {
		t.Errorf("authenticated config.json missing auth-required:true: %s", authResp.Body)
	}
	if _, hasAPI := authDoc["api"]; hasAPI {
		t.Errorf("authenticated config.json must not have api member: %s", authResp.Body)
	}
	if got := authResp.Header["Cache-Control"]; len(got) != 1 || got[0] != "private, no-store" {
		t.Errorf("Cache-Control = %v, want [private, no-store]", got)
	}
	if got := authResp.Header["Vary"]; len(got) != 1 || got[0] != "Authorization" {
		t.Errorf("Vary = %v, want [Authorization]", got)
	}
}

func TestConformanceRecordedFixtures(t *testing.T) {
	a := cargo.Adapter{}
	base, _ := url.Parse("https://decant.example/cargo/")
	cfgBytes, err := os.ReadFile(filepath.Join("testdata", "config.json"))
	if err != nil {
		t.Fatal(err)
	}

	fixtures := []string{
		"1/a",
		"2/h2",
		"3/t/tar",
		"re/mo/remove_dir_all",
		"in/fl/inflector",
		"it/oa/itoa",
		"aw/s-/aws-sdk-ec2",
	}
	for _, indexPath := range fixtures {
		t.Run(indexPath, func(t *testing.T) {
			docBytes, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(indexPath)))
			if err != nil {
				t.Fatal(err)
			}
			f := adaptertest.Fixture{
				Name:    indexPath,
				Request: core.Inbound{Method: "GET", Path: indexPath},
				Doc:     adapter.RawDocument{Body: docBytes},
				Others: adaptertest.Source{
					"config.json": {Body: cfgBytes},
				},
			}
			links := func(body []byte) (map[string]core.VersionRef, error) {
				out := map[string]core.VersionRef{}
				for line := range strings.SplitSeq(string(body), "\n") {
					if strings.TrimSpace(line) == "" {
						continue
					}
					var obj struct {
						Name string `json:"name"`
						Vers string `json:"vers"`
					}
					if err := json.Unmarshal([]byte(line), &obj); err != nil {
						return nil, err
					}
					u := base.String() + "crates/" + obj.Name + "/" + obj.Vers + "/download"
					out[u] = core.VersionRef{Version: obj.Vers}
				}
				return out, nil
			}
			adaptertest.Run(t, a, f, base, links)
		})
	}
}

func TestDLTemplateMarkersAndCasePreservation(t *testing.T) {
	a := cargo.Adapter{}
	ctx := context.Background()
	inflectorDoc, err := os.ReadFile(filepath.Join("testdata", "in", "fl", "inflector"))
	if err != nil {
		t.Fatal(err)
	}
	// Read expected cksum of Inflector 0.11.4 from recorded fixture.
	var wantCksum string
	for line := range strings.SplitSeq(string(inflectorDoc), "\n") {
		var obj struct {
			Name, Vers, Cksum string
		}
		if json.Unmarshal([]byte(line), &obj) == nil && obj.Vers == "0.11.4" {
			wantCksum = obj.Cksum
		}
	}
	if wantCksum == "" {
		t.Fatal("Inflector 0.11.4 not found in fixture")
	}
	wantDigest, _ := hex.DecodeString(wantCksum)

	req, err := a.Parse(core.Inbound{Method: "GET", Path: "crates/Inflector/0.11.4/download"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		dl   string
		want string
	}{
		{
			name: "no markers without trailing slash",
			dl:   "https://static.crates.io/crates",
			want: "https://static.crates.io/crates/Inflector/0.11.4/download",
		},
		{
			name: "no markers with trailing slash",
			dl:   "https://static.crates.io/crates/",
			want: "https://static.crates.io/crates/Inflector/0.11.4/download",
		},
		{
			name: "crate and version markers",
			dl:   "https://static.crates.io/crates/{crate}/{crate}-{version}.crate",
			want: "https://static.crates.io/crates/Inflector/Inflector-0.11.4.crate",
		},
		{
			name: "all five Cargo markers",
			dl:   "https://mirror.example/{prefix}/{lowerprefix}/{crate}-{version}-{sha256-checksum}.crate",
			want: "https://mirror.example/In/fl/in/fl/Inflector-0.11.4-" + wantCksum + ".crate",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := adaptertest.Source{
				"in/fl/inflector": {Body: inflectorDoc},
				"config.json":     {Body: []byte(`{"dl":"` + tc.dl + `"}`)},
			}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				t.Fatalf("Index: %v", err)
			}
			at, ok := idx.Locate(req.Artifact)
			if !ok {
				t.Fatal("Locate returned false")
			}
			if at.Source.Path != tc.want {
				t.Errorf("Source.Path = %q, want %q", at.Source.Path, tc.want)
			}
			if at.Version.Version != "0.11.4" || at.Integrity.Algorithm != core.SHA256 || !bytes.Equal(at.Integrity.Digest, wantDigest) {
				t.Errorf("Locate = %+v", at)
			}
		})
	}
}

func TestByteForBytePreservationOfKeptLines(t *testing.T) {
	a := cargo.Adapter{}
	ctx := context.Background()
	ck1 := strings.Repeat("a", 64)
	ck2 := strings.Repeat("b", 64)
	ck3 := strings.Repeat("c", 64)
	// Unusual key order, extra spaces, yanked:true, features preserved verbatim.
	line1 := `{"yanked": true, "name":"demo",  "vers":"0.1.0","deps":[],"cksum":"` + ck1 + `","features":{"f1":["a"]}}` + "\n"
	line2 := `{"name":"demo","vers":"0.2.0","deps":[],"cksum":"` + ck2 + `","features":{},"yanked":false}` + "\n"
	line3 := `{"features":{"x":[]}, "vers":"0.3.0","name":"demo","cksum":"` + ck3 + `","yanked":true}` + "\n"
	raw := []byte(line1 + line2 + line3)

	req, err := a.Parse(core.Inbound{Method: "GET", Path: "de/mo/demo"})
	if err != nil {
		t.Fatal(err)
	}
	idx, err := a.Index(ctx, req, adaptertest.Source{"de/mo/demo": {Body: raw}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := idx.Render(adapter.View{
		Withheld: func(v core.VersionRef) bool { return v.Version == "0.2.0" },
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte(line1 + line3)
	if !bytes.Equal(resp.Body, want) {
		t.Fatalf("Render changed kept lines:\n got  %q\n want %q", resp.Body, want)
	}
}

func TestRefuseAndChallenge(t *testing.T) {
	a := cargo.Adapter{}
	req, _ := a.Parse(core.Inbound{Method: "GET", Path: "crates/remove_dir_all/0.7.0/download"})
	explain, _ := url.Parse("https://decant.example/requests/0123456789abcdef0123456789abcdef")
	resp := a.Refuse(req, adapter.Refusal{
		Decision:  core.Decision{Version: core.VersionRef{Version: "0.7.0"}, Reason: "severity_high"},
		RequestID: "0123456789abcdef0123456789abcdef",
		Explain:   explain,
	})
	if resp.Status != 403 {
		t.Errorf("Refuse status = %d, want 403", resp.Status)
	}
	body := string(resp.Body)
	for _, want := range []string{"remove-dir-all", "0.7.0", "severity_high", "0123456789abcdef0123456789abcdef"} {
		if !strings.Contains(body, want) {
			t.Errorf("Refuse body %q missing %q", body, want)
		}
	}
	ch := a.Challenge(req)
	if ch.Status != 401 || len(ch.Header["WWW-Authenticate"]) == 0 {
		t.Errorf("Challenge = %+v", ch)
	}
}

// TestBaselineByteIdenticalEquivalence verifies deterministic, byte-identical output across
// all recorded fixtures for RM-36 (#39) section 4: conformance views (none, every-third, all),
// newest only, first + middle, and 20 random sets from a recorded seed, with fixed base URL
// and request ID.
func TestBaselineByteIdenticalEquivalence(t *testing.T) {
	const (
		seed      = 20261230
		fixedReq  = "01950000000070008000000000000001"
		fixedRepo = "https://decant.example/cargo/"
	)
	base, _ := url.Parse(fixedRepo)
	explain, _ := url.Parse("https://decant.example/requests/" + fixedReq)
	a := cargo.Adapter{}
	ctx := context.Background()

	fixtures := []string{
		"1/a",
		"2/h2",
		"3/t/tar",
		"re/mo/remove_dir_all",
		"in/fl/inflector",
		"it/oa/itoa",
		"aw/s-/aws-sdk-ec2",
	}

	for _, indexPath := range fixtures {
		t.Run(indexPath, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", filepath.FromSlash(indexPath)))
			if err != nil {
				t.Fatal(err)
			}
			req, err := a.Parse(core.Inbound{Method: "GET", Path: indexPath})
			if err != nil {
				t.Fatal(err)
			}
			src := adaptertest.Source{indexPath: {Body: raw}}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				t.Fatal(err)
			}
			allVers := idx.Versions()
			if len(allVers) == 0 {
				t.Fatalf("empty versions for %s", indexPath)
			}

			// Independent reference line table for exact byte-for-byte comparison.
			type refLine struct {
				ver  string
				data []byte
			}
			var refLines []refLine
			for pos := 0; pos < len(raw); {
				nl := bytes.IndexByte(raw[pos:], '\n')
				var end int
				if nl >= 0 {
					end = pos + nl + 1
				} else {
					end = len(raw)
				}
				chunk := raw[pos:end]
				pos = end
				if len(bytes.TrimSpace(chunk)) == 0 {
					continue
				}
				var obj struct {
					Vers string `json:"vers"`
				}
				if err := json.Unmarshal(bytes.TrimSpace(chunk), &obj); err != nil {
					t.Fatal(err)
				}
				refLines = append(refLines, refLine{ver: obj.Vers, data: chunk})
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
				{"newest-only", map[string]bool{allVers[len(allVers)-1].Version: true}},
				{"first-and-middle", map[string]bool{
					allVers[0].Version:              true,
					allVers[len(allVers)/2].Version: true,
				}},
			}
			rng := rand.New(rand.NewPCG(seed, uint64(len(indexPath))))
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
				got, err := idx.Render(view)
				if err != nil {
					t.Fatalf("%s Render: %v", vc.name, err)
				}
				fresh, err := a.Index(ctx, req, src)
				if err != nil {
					t.Fatalf("%s fresh Index: %v", vc.name, err)
				}
				again, err := fresh.Render(view)
				if err != nil || !bytes.Equal(got.Body, again.Body) {
					t.Fatalf("%s Render non-deterministic", vc.name)
				}
				var want bytes.Buffer
				for _, rl := range refLines {
					if !vc.withheld[rl.ver] {
						want.Write(rl.data)
					}
				}
				if !bytes.Equal(got.Body, want.Bytes()) {
					t.Fatalf("%s body mismatch: got %d bytes, want %d bytes", vc.name, len(got.Body), want.Len())
				}
			}

			// Verify fixed-ID refusal determinism too.
			ref1 := a.Refuse(req, adapter.Refusal{
				Decision:  core.Decision{Version: allVers[0], Reason: "severity_high"},
				RequestID: fixedReq,
				Explain:   explain,
			})
			ref2 := a.Refuse(req, adapter.Refusal{
				Decision:  core.Decision{Version: allVers[0], Reason: "severity_high"},
				RequestID: fixedReq,
				Explain:   explain,
			})
			if ref1.Status != 403 || !bytes.Equal(ref1.Body, ref2.Body) {
				t.Fatalf("refusal mismatch: %+v vs %+v", ref1, ref2)
			}
		})
	}
}

func TestIndexParserEdgeCasesAndFallback(t *testing.T) {
	a := cargo.Adapter{}
	ctx := context.Background()
	ck1 := strings.Repeat("a", 64)
	ck2 := strings.Repeat("B", 64)
	ck3 := strings.Repeat("c", 64)

	// Valid edge cases exercising fallback (escaped strings, case-folded keys, duplicate keys,
	// non-ASCII in ignored fields, numbers, blank lines, missing trailing newline, duplicate version).
	raw := []byte("\n" +
		"   \t\n" +
		`{"Name":"Demo","vers":"0.1.0","cksum":"` + ck1 + `","v":2,"extra":-1.25e+3,"arr":[true,false,null,0,{}]}` + "\n" +
		`{"name":"\u0044emo","vers":"0.2.0","cksum":"` + ck2 + `","deps":[{"name":"caf\u00e9","req":"^1"}],"features":{"f":["a","b"]}}` + "\n" +
		`{"name":"demo","vers":"0.2.0","cksum":"` + ck3 + `","deps":[],"features":{"uni":"héllo"},"yanked":true}`)

	req, err := a.Parse(core.Inbound{Method: "GET", Path: "de/mo/demo"})
	if err != nil {
		t.Fatal(err)
	}
	idx, err := a.Index(ctx, req, adaptertest.Source{"de/mo/demo": {Body: raw}})
	if err != nil {
		t.Fatalf("Index valid edge cases: %v", err)
	}
	vs := idx.Versions()
	if len(vs) != 2 || vs[0].Version != "0.1.0" || vs[1].Version != "0.2.0" {
		t.Fatalf("Versions = %v, want [0.1.0 0.2.0]", vs)
	}
	// Render with none withheld omits blank lines and preserves kept lines verbatim.
	resp, err := idx.Render(adapter.View{Withheld: func(core.VersionRef) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(resp.Body), "\n") || strings.Count(string(resp.Body), "\n") != 2 {
		t.Fatalf("unexpected rendered body: %q", resp.Body)
	}
	// Artifact locate on duplicate version 0.2.0 must pick the last entry (ck3).
	areq, err := a.Parse(core.Inbound{Method: "GET", Path: "crates/demo/0.2.0/download"})
	if err != nil {
		t.Fatal(err)
	}
	aidx, err := a.Index(ctx, areq, adaptertest.Source{
		"de/mo/demo":  {Body: raw},
		"config.json": {Body: []byte(`{"dl":"https://static.crates.io/crates/{crate}/{version}/{sha256-checksum}.crate"}`)},
	})
	if err != nil {
		t.Fatalf("Artifact Index: %v", err)
	}
	at, ok := aidx.Locate(areq.Artifact)
	if !ok || !strings.HasSuffix(at.Source.Path, ck3+".crate") {
		t.Fatalf("Locate duplicate version = %+v, %v; want cksum %s", at, ok, ck3)
	}

	// Invalid JSON lines must NEVER be accepted by the fast scanner.
	badLines := []string{
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `",}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","deps":[1,]}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","v":01}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","v":1.}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","v":1e}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","v":truefalse}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","deps":[{}]}` + " trailing",
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","deps":[{"a":1]}}`,
		`{"name":"demo","vers":"0.1.0","cksum":"` + ck1 + `","x":"unterminated`,
		`{"name":"other","vers":"0.1.0","cksum":"` + ck1 + `"}`,
		`{"name":"demo","vers":"0.1.0","cksum":"nothex"}`,
		`{"name":"demo","vers":"../bad","cksum":"` + ck1 + `"}`,
		`[]`,
	}
	for _, bad := range badLines {
		if _, err := a.Index(ctx, req, adaptertest.Source{"de/mo/demo": {Body: []byte(bad + "\n")}}); err == nil {
			t.Errorf("Index accepted invalid line %q", bad)
		}
	}
}
