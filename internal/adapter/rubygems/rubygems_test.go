// SPDX-License-Identifier: AGPL-3.0-or-later

package rubygems_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/rubygems"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestEcosystem(t *testing.T) {
	a := rubygems.Adapter{}
	if a.Ecosystem() != core.RubyGems {
		t.Fatalf("Ecosystem() = %q, want rubygems", a.Ecosystem())
	}
}

func TestParseRequests(t *testing.T) {
	a := rubygems.Adapter{}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("__token__:secret-tok"))

	for _, tc := range []struct {
		name     string
		in       core.Inbound
		kind     adapter.Kind
		pkg      string
		art      core.ArtifactKey
		upstream string
		scheme   string
		secret   string
	}{
		{
			name:     "info simple",
			in:       core.Inbound{Method: "GET", Path: "/info/rexml"},
			kind:     adapter.Metadata,
			pkg:      "rexml",
			upstream: "info/rexml",
			scheme:   "none",
		},
		{
			name:     "info case sensitive and underscore",
			in:       core.Inbound{Method: "GET", Path: "info/My_Gem-2", Header: map[string][]string{"Authorization": {basic}}},
			kind:     adapter.Metadata,
			pkg:      "My_Gem-2",
			upstream: "info/My_Gem-2",
			scheme:   "basic",
			secret:   "secret-tok",
		},
		{
			name:     "gem http-2",
			in:       core.Inbound{Method: "GET", Path: "/gems/http-2-0.11.0.gem"},
			kind:     adapter.Artifact,
			pkg:      "http-2",
			art:      "gems/http-2-0.11.0.gem",
			upstream: "info/http-2",
			scheme:   "none",
		},
		{
			name:     "gem http-2-next",
			in:       core.Inbound{Method: "GET", Path: "/gems/http-2-next-0.1.0.gem"},
			kind:     adapter.Artifact,
			pkg:      "http-2-next",
			art:      "gems/http-2-next-0.1.0.gem",
			upstream: "info/http-2-next",
			scheme:   "none",
		},
		{
			name:     "gem ffi linux-gnu",
			in:       core.Inbound{Method: "GET", Path: "/gems/ffi-1.17.4-x86_64-linux-gnu.gem"},
			kind:     adapter.Artifact,
			pkg:      "ffi",
			art:      "gems/ffi-1.17.4-x86_64-linux-gnu.gem",
			upstream: "info/ffi",
			scheme:   "none",
		},
		{
			name:     "gem ffi mingw-ucrt",
			in:       core.Inbound{Method: "GET", Path: "/gems/ffi-1.17.4-x64-mingw-ucrt.gem"},
			kind:     adapter.Artifact,
			pkg:      "ffi",
			art:      "gems/ffi-1.17.4-x64-mingw-ucrt.gem",
			upstream: "info/ffi",
			scheme:   "none",
		},
		{
			name:     "gem ffi arm64-darwin",
			in:       core.Inbound{Method: "GET", Path: "/gems/ffi-1.17.4-arm64-darwin.gem"},
			kind:     adapter.Artifact,
			pkg:      "ffi",
			art:      "gems/ffi-1.17.4-arm64-darwin.gem",
			upstream: "info/ffi",
			scheme:   "none",
		},
		{
			name:     "gem ffi java",
			in:       core.Inbound{Method: "GET", Path: "/gems/ffi-1.17.4-java.gem"},
			kind:     adapter.Artifact,
			pkg:      "ffi",
			art:      "gems/ffi-1.17.4-java.gem",
			upstream: "info/ffi",
			scheme:   "none",
		},
		{
			name:     "gem ffi ruby",
			in:       core.Inbound{Method: "GET", Path: "/gems/ffi-1.17.4.gem"},
			kind:     adapter.Artifact,
			pkg:      "ffi",
			art:      "gems/ffi-1.17.4.gem",
			upstream: "info/ffi",
			scheme:   "none",
		},
		{
			name:     "versions HEAD",
			in:       core.Inbound{Method: "HEAD", Path: "/versions"},
			kind:     adapter.PassThrough,
			upstream: "versions",
			scheme:   "none",
		},
		{
			name:     "names GET",
			in:       core.Inbound{Method: "GET", Path: "names"},
			kind:     adapter.PassThrough,
			upstream: "names",
			scheme:   "none",
		},
		{
			name:     "legacy specs",
			in:       core.Inbound{Method: "GET", Path: "specs.4.8.gz"},
			kind:     adapter.PassThrough,
			upstream: "specs.4.8.gz",
			scheme:   "none",
		},
		{
			name:     "legacy latest specs",
			in:       core.Inbound{Method: "GET", Path: "latest_specs.4.8.gz"},
			kind:     adapter.PassThrough,
			upstream: "latest_specs.4.8.gz",
			scheme:   "none",
		},
		{
			name:     "legacy prerelease specs",
			in:       core.Inbound{Method: "GET", Path: "prerelease_specs.4.8.gz"},
			kind:     adapter.PassThrough,
			upstream: "prerelease_specs.4.8.gz",
			scheme:   "none",
		},
		{
			name:     "legacy quick marshal",
			in:       core.Inbound{Method: "GET", Path: "quick/Marshal.4.8/rexml-3.4.2.gemspec.rz"},
			kind:     adapter.PassThrough,
			pkg:      "rexml",
			upstream: "quick/Marshal.4.8/rexml-3.4.2.gemspec.rz",
			scheme:   "none",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := a.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%+v): %v", tc.in, err)
			}
			if req.Kind != tc.kind || req.Package.Name != tc.pkg || req.Artifact != tc.art ||
				req.Upstream.Path != tc.upstream || req.Credential.Scheme != tc.scheme || req.Credential.Secret != tc.secret {
				t.Errorf("got %+v, want kind=%d pkg=%q art=%q up=%q cred=%s:%s",
					req, tc.kind, tc.pkg, tc.art, tc.upstream, tc.scheme, tc.secret)
			}
			if (tc.kind == adapter.Metadata || tc.kind == adapter.Artifact) && req.Package.Ecosystem != core.RubyGems {
				t.Errorf("ecosystem = %q, want rubygems", req.Package.Ecosystem)
			}
		})
	}

	// Unsupported / malformed paths must be rejected.
	for _, in := range []core.Inbound{
		{Method: "POST", Path: "/api/v1/gems"},
		{Method: "DELETE", Path: "/api/v1/gems/yank"},
		{Method: "GET", Path: "/api/v1/dependencies"},
		{Method: "GET", Path: "/"},
		{Method: "GET", Path: "/info/"},
		{Method: "GET", Path: "/info/.."},
		{Method: "GET", Path: "/info/a/b"},
		{Method: "GET", Path: "/info/a%2fb"},
		{Method: "GET", Path: "/gems/"},
		{Method: "GET", Path: "/gems/noext"},
		{Method: "GET", Path: "/gems/noversion.gem"},
		{Method: "GET", Path: "/gems/foo-notaver.gem"},
		{Method: "GET", Path: "/gems/a/b-1.0.0.gem"},
		{Method: "GET", Path: "/quick/Marshal.4.8/.."},
		{Method: "GET", Path: "/quick/Marshal.4.8/foo.txt"},
		{Method: "GET", Path: "/quick/Marshal.4.8/a/b.gemspec.rz"},
	} {
		if req, err := a.Parse(in); err == nil {
			t.Errorf("Parse(%+v) unexpectedly succeeded: %+v", in, req)
		}
	}
}

func TestParseGemFilename(t *testing.T) {
	for _, tc := range []struct {
		file          string
		gem, ver, plt string
		ok            bool
	}{
		{"http-2-0.11.0.gem", "http-2", "0.11.0", "", true},
		{"http-2-next-0.1.0.gem", "http-2-next", "0.1.0", "", true},
		{"ffi-1.17.4.gem", "ffi", "1.17.4", "", true},
		{"ffi-1.17.4-java.gem", "ffi", "1.17.4", "java", true},
		{"ffi-1.17.4-x86_64-linux-gnu.gem", "ffi", "1.17.4", "x86_64-linux-gnu", true},
		{"ffi-1.17.4-x86_64-linux-musl.gem", "ffi", "1.17.4", "x86_64-linux-musl", true},
		{"ffi-1.17.4-aarch64-linux-gnu.gem", "ffi", "1.17.4", "aarch64-linux-gnu", true},
		{"ffi-1.17.4-x64-mingw-ucrt.gem", "ffi", "1.17.4", "x64-mingw-ucrt", true},
		{"ffi-1.17.4-x64-mingw32.gem", "ffi", "1.17.4", "x64-mingw32", true},
		{"ffi-1.17.4-arm64-darwin.gem", "ffi", "1.17.4", "arm64-darwin", true},
		{"ffi-1.17.4-x86_64-darwin.gem", "ffi", "1.17.4", "x86_64-darwin", true},
		{"nokogiri-1.19.8-x86_64-linux-gnu.gem", "nokogiri", "1.19.8", "x86_64-linux-gnu", true},
		{"google-protobuf-4.29.0-universal-darwin-21.gem", "google-protobuf", "4.29.0", "universal-darwin-21", true},
		{"foo-java-1.0.0.gem", "foo-java", "1.0.0", "", true},
		{"foo-java-1.0.0-java.gem", "foo-java", "1.0.0", "java", true},
		{"foo-1.0.0.pre.alpha.1-x86-mswin32-60.gem", "foo", "1.0.0.pre.alpha.1", "x86-mswin32-60", true},
		{"foo-1.0.0-jruby.gem", "foo", "1.0.0", "jruby", true},
		{"foo-1.0.0-mingw32.gem", "foo", "1.0.0", "mingw32", true},
		{"foo-1.0.0-mswin32.gem", "foo", "1.0.0", "mswin32", true},
		{"foo-1.0.0-mswin64.gem", "foo", "1.0.0", "mswin64", true},
		{"foo-1.0.0-unknownplat.gem", "", "", "", false},
		{"invalid.gem", "", "", "", false},
		{"-1.0.0.gem", "", "", "", false},
	} {
		g, v, p, ok := rubygems.ParseGemFilename(tc.file)
		if ok != tc.ok || g != tc.gem || v != tc.ver || p != tc.plt {
			t.Errorf("ParseGemFilename(%q) = (%q, %q, %q, %v), want (%q, %q, %q, %v)",
				tc.file, g, v, p, ok, tc.gem, tc.ver, tc.plt, tc.ok)
		}
	}
}

func TestConformanceRecordedFixtures(t *testing.T) {
	a := rubygems.Adapter{}
	base, _ := url.Parse("https://decant.example/rubygems/")
	gems := []string{"rexml", "rack-cors", "i18n", "rest-client", "ffi", "http-2", "http-2-next", "aws-sdk-ec2"}

	for _, gem := range gems {
		t.Run(gem, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "info", gem))
			if err != nil {
				t.Fatal(err)
			}
			f := adaptertest.Fixture{
				Name:    gem,
				Request: core.Inbound{Method: "GET", Path: "/info/" + gem},
				Doc: adapter.RawDocument{
					Header: map[string][]string{
						"Content-Type": {"text/plain; charset=utf-8"},
						"ETag":         {`"upstream-etag"`},
						"Repr-Digest":  {`sha-256=:upstream:`},
						"Digest":       {`sha-256=upstream`},
					},
					Body: raw,
				},
			}
			// Independent links extractor that does NOT use the adapter's parser.
			links := func(body []byte) (map[string]core.VersionRef, error) {
				out := make(map[string]core.VersionRef)
				lines := strings.Split(string(body), "\n")
				start := 0
				for i, l := range lines {
					if strings.TrimRight(l, "\r") == "---" {
						start = i + 1
						break
					}
				}
				for _, l := range lines[start:] {
					l = strings.TrimRight(l, "\r")
					if l == "" {
						continue
					}
					vp, _, _ := strings.Cut(l, " ")
					ver, plat, _ := strings.Cut(vp, "-")
					file := gem + "-" + ver + ".gem"
					if plat != "" && plat != "ruby" {
						file = gem + "-" + ver + "-" + plat + ".gem"
					}
					out[base.String()+"gems/"+file] = core.VersionRef{Version: ver}
				}
				return out, nil
			}
			adaptertest.Run(t, a, f, base, links)
		})
	}
}

// TestRenderByteIdenticalAndDeterministic checks RM-38 §4's full set of withheld views on
// every recorded fixture: conformance views (none, every-third, all), newest only, first +
// middle, and 20 random sets from a fixed seed, verifying byte-identical output and absence
// of upstream validator headers.
func TestRenderByteIdenticalAndDeterministic(t *testing.T) {
	a := rubygems.Adapter{}
	ctx := context.Background()
	base, _ := url.Parse("https://decant.example/rubygems/")
	gems := []string{"rexml", "rack-cors", "i18n", "rest-client", "ffi", "http-2", "http-2-next", "aws-sdk-ec2"}

	for _, gem := range gems {
		t.Run(gem, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "info", gem))
			if err != nil {
				t.Fatal(err)
			}
			req, err := a.Parse(core.Inbound{Method: "GET", Path: "/info/" + gem})
			if err != nil {
				t.Fatal(err)
			}
			src := adaptertest.Source{
				req.Upstream.Path: {
					Header: map[string][]string{
						"Content-Type": {"text/plain; charset=utf-8"},
						"ETag":         {`"upstream-etag"`},
						"Digest":       {`sha-256="upstream"`},
						"Repr-Digest":  {`sha-256="upstream"`},
					},
					Body: raw,
				},
			}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				t.Fatal(err)
			}
			versions := idx.Versions()
			if len(versions) == 0 {
				t.Fatalf("no versions parsed for %s", gem)
			}

			type namedSet struct {
				name string
				drop map[core.VersionRef]bool
			}
			var sets []namedSet
			// Conformance views: none, every-third, all.
			sets = append(sets, namedSet{"none", map[core.VersionRef]bool{}})
			everyThird := map[core.VersionRef]bool{}
			all := map[core.VersionRef]bool{}
			for i, v := range versions {
				all[v] = true
				if i%3 == 0 {
					everyThird[v] = true
				}
			}
			sets = append(sets, namedSet{"every-third", everyThird}, namedSet{"all", all})
			// Newest only (last version in /info).
			sets = append(sets, namedSet{"newest-only", map[core.VersionRef]bool{versions[len(versions)-1]: true}})
			// First + middle.
			sets = append(sets, namedSet{"first-and-middle", map[core.VersionRef]bool{
				versions[0]:               true,
				versions[len(versions)/2]: true,
			}})
			// 20 random sets from a fixed seed.
			rng := rand.New(rand.NewPCG(20261230, 4041))
			for k := range 20 {
				m := map[core.VersionRef]bool{}
				for _, v := range versions {
					if rng.IntN(2) == 0 {
						m[v] = true
					}
				}
				sets = append(sets, namedSet{name: "rand-" + string(rune('a'+k)), drop: m})
			}

			if _, err := idx.Render(adapter.View{Base: base}); err == nil {
				t.Error("Render without View.Withheld served the index unfiltered")
			}

			for _, ns := range sets {
				view := adapter.View{Base: base, Withheld: func(v core.VersionRef) bool { return ns.drop[v] }}
				r1, err := idx.Render(view)
				if err != nil {
					t.Fatalf("%s: Render: %v", ns.name, err)
				}
				fresh, err := a.Index(ctx, req, src)
				if err != nil {
					t.Fatalf("%s: fresh Index: %v", ns.name, err)
				}
				r2, err := fresh.Render(view)
				if err != nil {
					t.Fatalf("%s: fresh Render: %v", ns.name, err)
				}
				if !bytes.Equal(r1.Body, r2.Body) {
					t.Errorf("%s: non-deterministic Render output", ns.name)
				}
				// Must never forward upstream validators on /info.
				for _, forbidden := range []string{"ETag", "Etag", "Digest", "Repr-Digest"} {
					if len(r1.Header[forbidden]) != 0 {
						t.Errorf("%s: Render leaked upstream header %s", ns.name, forbidden)
					}
				}
				// Reference oracle: filter raw lines directly and assert exact byte equality.
				want := filterInfoReference(raw, ns.drop)
				if !bytes.Equal(r1.Body, want) {
					t.Errorf("%s: Render output differs from reference filter (got %d bytes, want %d bytes)", ns.name, len(r1.Body), len(want))
				}
			}
		})
	}
}

func filterInfoReference(raw []byte, withheld map[core.VersionRef]bool) []byte {
	var out bytes.Buffer
	inHeader := true
	rem := raw
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var line []byte
		if nl >= 0 {
			line, rem = rem[:nl+1], rem[nl+1:]
		} else {
			line, rem = rem, nil
		}
		trimmed := bytes.TrimRight(line, "\r\n")
		if inHeader {
			out.Write(line)
			if bytes.Equal(trimmed, []byte("---")) {
				inHeader = false
			}
			continue
		}
		if len(trimmed) == 0 {
			continue
		}
		vp, _, _ := strings.Cut(string(trimmed), " ")
		ver, _, _ := strings.Cut(vp, "-")
		if withheld[core.VersionRef{Version: ver}] {
			continue
		}
		out.Write(line)
	}
	return out.Bytes()
}

func TestRefuseAndChallenge(t *testing.T) {
	a := rubygems.Adapter{}
	req, _ := a.Parse(core.Inbound{Method: "GET", Path: "/gems/i18n-0.7.0.gem"})
	explain, _ := url.Parse("https://decant.example/requests/01900000000070008000000000000001")
	resp := a.Refuse(req, adapter.Refusal{
		Decision: core.Decision{
			Version: core.VersionRef{Version: "0.7.0"},
			Reason:  "severity_high",
		},
		RequestID: "01900000000070008000000000000001",
		Explain:   explain,
	})
	if resp.Status != 403 {
		t.Fatalf("status = %d, want 403", resp.Status)
	}
	body := string(resp.Body)
	for _, want := range []string{"i18n", "0.7.0", "severity_high", "01900000000070008000000000000001", explain.String()} {
		if !strings.Contains(body, want) {
			t.Errorf("403 body %q missing %q", body, want)
		}
	}

	ch := a.Challenge(req)
	if ch.Status != 401 {
		t.Fatalf("challenge status = %d, want 401", ch.Status)
	}
	if got := ch.Header["WWW-Authenticate"]; len(got) != 1 || got[0] != `Basic realm="decant"` {
		t.Errorf("WWW-Authenticate = %v, want Basic realm=\"decant\"", got)
	}
}
