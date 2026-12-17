// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package nuget_test

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// dataDir is where scripts/record-nuget-fixtures writes the downloaded documents.
func dataDir() string {
	if d := os.Getenv("DECANT_NUGET_DATA"); d != "" {
		return d
	}
	return "../../../data/nuget"
}

func livePackages(t *testing.T) []string {
	b, err := os.ReadFile("testdata/live-packages.txt")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, id := range strings.Fields(string(b)) {
		ids = append(ids, core.NuGet.NormalizeName(id))
	}
	return ids
}

func indexOf(t *testing.T, f adaptertest.Fixture) adapter.Index {
	t.Helper()
	idx, err := nuget.Adapter{}.Index(context.Background(), parse(t, f.Request.Path), source(f))
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

// TestLiveConformance runs adaptertest on every package in testdata/live-packages.txt, as
// recorded from api.nuget.org with every version's leaves by:
//
//	go run ./scripts/record-nuget-fixtures -out data/nuget < internal/adapter/nuget/testdata/live-packages.txt
//
// Then it renders each version list with nothing withheld and expects upstream's list.
func TestLiveConformance(t *testing.T) {
	var versions int
	for _, id := range livePackages(t) {
		f := load(t, dataDir(), id)
		t.Run(id, func(t *testing.T) {
			adaptertest.Run(t, nuget.Adapter{}, f, base, links(id))
			got, want := listed(t, render(t, indexOf(t, f))), listed(t, f.Doc.Body)
			if !slices.Equal(got, want) {
				t.Errorf("rendered %d versions, upstream lists %d; first difference at %d", len(got), len(want),
					slices.IndexFunc(want, func(v string) bool { return !slices.Contains(got, v) }))
			}
			versions += len(got)
			t.Logf("%d versions, rendered with nothing withheld equal to upstream's list", len(got))
		})
	}
	t.Logf("%d packages, %d versions", len(livePackages(t)), versions)
}

// catalogLeaf is a recorded catalog leaf and the package file it describes.
type catalogLeaf struct {
	id, version string
	hash        []byte
	size        int64
}

func (c catalogLeaf) url() string {
	return nugetOrg + "v3-flatcontainer/" + c.id + "/" + c.version + "/" + c.id + "." + c.version + ".nupkg"
}

// leaves reads, with encoding/json, the catalog leaf behind every version of f.
func leaves(t *testing.T, f adaptertest.Fixture) []catalogLeaf {
	t.Helper()
	var out []catalogLeaf
	for _, v := range listed(t, f.Doc.Body) {
		leaf := f.Others["v3/registration5-gz-semver2/"+f.Name+"/"+v+".json"]
		cat := f.Others[strings.TrimPrefix(catalogEntry(t, leaf.Body), nugetOrg)]
		var doc struct {
			PackageHash          string
			PackageHashAlgorithm string
			PackageSize          int64
		}
		if err := json.Unmarshal(cat.Body, &doc); err != nil {
			t.Fatal(err)
		}
		hash, err := base64.StdEncoding.DecodeString(doc.PackageHash)
		if err != nil || doc.PackageHashAlgorithm != "SHA512" {
			t.Fatalf("%s %s: packageHash %q %q", f.Name, v, doc.PackageHashAlgorithm, doc.PackageHash)
		}
		out = append(out, catalogLeaf{f.Name, v, hash, doc.PackageSize})
	}
	return out
}

// TestLivePackageHash checks recorded packageHash values against nuget.org's files. For every
// recorded version it compares the SHA-512 that nuget.org's storage reports for the file, in the
// x-ms-meta-SHA512 header of a HEAD request. Then it downloads and hashes the .nupkg of every
// version in the committed fixtures, of the oldest and the newest two versions of each live
// package, and of each file whose HEAD carried no such header. Downloading every live version
// would be about 3 GB for AWSSDK.Core alone.
func TestLivePackageHash(t *testing.T) {
	var sample, all []catalogLeaf
	for _, id := range fixtures {
		sample = append(sample, leaves(t, load(t, "testdata", id))...)
	}
	for _, id := range livePackages(t) {
		ls := leaves(t, load(t, dataDir(), id))
		all = append(all, ls...)
		sample = append(sample, ls[:1]...)
		sample = append(sample, ls[len(ls)-2:]...)
	}
	client := &http.Client{}
	var mu sync.Mutex
	var unreported int
	run(len(all), func(i int) {
		c := all[i]
		resp, err := client.Head(c.url())
		if err != nil {
			t.Errorf("HEAD %s: %v", c.url(), err)
			return
		}
		resp.Body.Close()
		got := resp.Header.Get("x-ms-meta-SHA512")
		switch {
		case resp.StatusCode != 200:
			t.Errorf("HEAD %s: HTTP %d", c.url(), resp.StatusCode)
		case got == "":
			mu.Lock()
			unreported++
			sample = append(sample, c)
			mu.Unlock()
		case got != base64.StdEncoding.EncodeToString(c.hash):
			t.Errorf("HEAD %s: x-ms-meta-SHA512 %q does not match packageHash", c.url(), got)
		}
	})
	t.Logf("HEAD %d files: %d report a SHA-512, and each matches its recorded packageHash unless reported above; %d report none",
		len(all), len(all)-unreported, unreported)
	var bytesRead int64
	run(len(sample), func(i int) {
		c := sample[i]
		resp, err := client.Get(c.url())
		if err != nil {
			t.Errorf("%s: %v", c.url(), err)
			return
		}
		defer resp.Body.Close()
		h := sha512.New()
		n, err := io.Copy(h, resp.Body)
		if err != nil || resp.StatusCode != 200 || !bytes.Equal(h.Sum(nil), c.hash) || n != c.size {
			t.Errorf("%s: HTTP %d, %d bytes (catalog %d), err %v; SHA-512 of the bytes does not match packageHash", c.url(), resp.StatusCode, n, c.size, err)
		}
		mu.Lock()
		bytesRead += n
		mu.Unlock()
	})
	t.Logf("downloaded %d files, %d bytes: the SHA-512 of each matches its recorded packageHash unless reported above", len(sample), bytesRead)
}

// run calls f for 0..n-1 on 8 goroutines.
func run(n int, f func(i int)) {
	work := make(chan int)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range work {
				f(i)
			}
		})
	}
	for i := range n {
		work <- i
	}
	close(work)
	wg.Wait()
}

// TestLiveDotnetClient points dotnet 11.0.100 at an httptest server that answers every request
// through the adapter: Challenge without a token, the service index, version lists rendered from
// the recorded documents, each .nupkg by Locate, fetched from nuget.org and checked against its
// SHA-512 first, and the feed from RenderFeed.
func TestLiveDotnetClient(t *testing.T) {
	dotnet, err := exec.LookPath("dotnet")
	if err != nil {
		t.Fatal("dotnet 11.0.100 must be on PATH")
	}
	if out, err := exec.Command(dotnet, "--version").Output(); err != nil || strings.TrimSpace(string(out)) != "11.0.100" {
		t.Fatalf("dotnet --version = %q, %v; want 11.0.100", out, err)
	}

	t.Run("withheld and warned", func(t *testing.T) {
		s := newFeedServer(t, []string{"13.0.2"}, entry("newtonsoft.json", "13.0.3", core.SeverityMedium, "GHSA-5crp-9r3c-p9vr"))
		out, err := s.restore(dotnet, "13.0.2")
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		for _, want := range []string{
			"warning NU1603: app depends on Newtonsoft.Json (>= 13.0.2) but Newtonsoft.Json 13.0.2 was not found. Newtonsoft.Json 13.0.3 was resolved instead.",
			"warning NU1902: Package 'Newtonsoft.Json' 13.0.3 has a known moderate severity vulnerability, https://osv.dev/vulnerability/GHSA-5crp-9r3c-p9vr",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("restore did not print %q", want)
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		// dotnet sends the token only in answer to a challenge, so each document is asked for twice.
		token := core.PresentedCredential{Scheme: "basic", Secret: s.token}
		withToken := map[string]bool{}
		var challenged int
		for _, r := range s.log {
			switch r.cred {
			case token:
				withToken[r.path] = true
			case core.PresentedCredential{Scheme: "none"}:
				challenged++
			default:
				t.Errorf("%s: credential %+v, want none or the token", r.path, r.cred)
			}
		}
		for _, path := range []string{"v3/index.json", "v3-flatcontainer/newtonsoft.json/index.json",
			"v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", "v3/vulnerabilities/index.json", "v3/vulnerabilities/decant.json"} {
			if !withToken[path] {
				t.Errorf("%s was not served with the token", path)
			}
		}
		t.Logf("%d requests, %d challenged", len(s.log), challenged)
	})

	t.Run("unrated", func(t *testing.T) {
		s := newFeedServer(t, nil, entry("newtonsoft.json", "13.0.1", core.SeverityUnrated, "GHSA-0000-0000-0000"))
		out, err := s.restore(dotnet, "13.0.1")
		want := "warning NU1900: Package 'Newtonsoft.Json' 13.0.1 has a known unknown severity vulnerability, https://osv.dev/vulnerability/GHSA-0000-0000-0000"
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("restore = %v, want it to print %q", err, want)
		}
	})

	t.Run("empty feed", func(t *testing.T) {
		s := newFeedServer(t, nil)
		out, err := s.restore(dotnet, "13.0.1")
		if err != nil || strings.Contains(out, "NU19") {
			t.Errorf("restore = %v with an empty feed, want success and no NU19xx warning", err)
		}
	})
}

type feedServer struct {
	t        *testing.T
	srv      *httptest.Server
	src      adaptertest.Source
	withheld []string
	feed     []adapter.FeedEntry
	token    string

	mu  sync.Mutex
	log []served
}

type served struct {
	path string
	cred core.PresentedCredential
}

func newFeedServer(t *testing.T, withheld []string, feed ...adapter.FeedEntry) *feedServer {
	s := &feedServer{t: t, src: source(load(t, dataDir(), "newtonsoft.json")), withheld: withheld, feed: feed, token: "decant_live"}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *feedServer) base() *url.URL {
	u, _ := url.Parse(s.srv.URL + "/nuget-public/")
	return u
}

func (s *feedServer) serve(w http.ResponseWriter, r *http.Request) {
	a := nuget.Adapter{}
	resp := core.Response{Status: 404, Body: []byte("not found\n")}
	path, under := strings.CutPrefix(r.URL.EscapedPath(), "/nuget-public/")
	req, err := a.Parse(core.Inbound{Method: r.Method, Path: path, Query: r.URL.Query(), Header: r.Header})
	switch {
	case !under || err != nil:
	case req.Credential.Secret != s.token:
		resp = a.Challenge(req)
	case req.Kind == adapter.Plumbing:
		resp = a.RenderPlumbing(req, s.base())
	case req.Kind == adapter.AdvisoryFeed:
		if resp, err = a.RenderFeed(req, adapter.Feed{Base: s.base(), RequestID: "r1", Entries: s.feed}); err != nil {
			s.t.Error(err)
			resp = core.Response{Status: 500}
		}
	default:
		resp = s.document(req)
	}
	s.mu.Lock()
	s.log = append(s.log, served{path, req.Credential})
	s.mu.Unlock()
	s.t.Logf("request: %s %s -> %d (Parse: kind %d, err %v)", r.Method, r.URL.RequestURI(), resp.Status, req.Kind, err)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
}

// document answers a version list with Render, and a package by Locate.
func (s *feedServer) document(req adapter.Request) core.Response {
	idx, err := nuget.Adapter{}.Index(context.Background(), req, s.src)
	if err != nil {
		s.t.Logf("Index: %v", err)
		return core.Response{Status: 404}
	}
	if req.Kind == adapter.Metadata {
		resp, err := idx.Render(adapter.View{Base: s.base(), Withheld: func(v core.VersionRef) bool { return slices.Contains(s.withheld, v.Version) }})
		if err != nil {
			s.t.Error(err)
			return core.Response{Status: 502}
		}
		return resp
	}
	at, ok := idx.Locate(req.Artifact)
	if !ok {
		return core.Response{Status: 404}
	}
	resp, err := http.Get(nugetOrg + at.Source.Path)
	if err != nil {
		s.t.Error(err)
		return core.Response{Status: 502}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	sum := sha512.Sum512(body)
	if err != nil || resp.StatusCode != 200 || at.Integrity.Algorithm != core.SHA512 || !bytes.Equal(sum[:], at.Integrity.Digest) {
		s.t.Errorf("GET %s: %d %v, or its SHA-512 does not match Locate", at.Source.Path, resp.StatusCode, err)
		return core.Response{Status: 502}
	}
	s.t.Logf("fetched %s, %d bytes, SHA-512 matches Locate (version %s)", at.Source.Path, len(body), at.Version.Version)
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/octet-stream"}}, Body: body}
}

// restore runs "dotnet restore" on a new project that depends on Newtonsoft.Json at version, with
// this server as its only package source and audit source, the token as the source's password,
// and new package, HTTP-cache and home folders.
func (s *feedServer) restore(dotnet, version string) (string, error) {
	dir := s.t.TempDir()
	proj := filepath.Join(dir, "app")
	files := map[string]string{
		"app.csproj": `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework></PropertyGroup>` +
			`<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="` + version + `" /></ItemGroup></Project>`,
		"Program.cs": "class P { static void Main() {} }\n",
		"nuget.config": `<?xml version="1.0" encoding="utf-8"?><configuration>` +
			`<packageSources><clear /><add key="decant" value="` + s.base().String() + `v3/index.json" allowInsecureConnections="true" /></packageSources>` +
			`<packageSourceCredentials><decant><add key="Username" value="ci" /><add key="ClearTextPassword" value="` + s.token + `" /></decant></packageSourceCredentials>` +
			`<auditSources><clear /></auditSources></configuration>`,
	}
	if err := os.MkdirAll(proj, 0o755); err != nil {
		s.t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(proj, name), []byte(body), 0o644); err != nil {
			s.t.Fatal(err)
		}
	}
	cmd := exec.Command(dotnet, "restore", proj, "--force")
	cmd.Env = append(os.Environ(),
		"NUGET_PACKAGES="+filepath.Join(dir, "packages"), "NUGET_HTTP_CACHE_PATH="+filepath.Join(dir, "http-cache"),
		"NUGET_PLUGINS_CACHE_PATH="+filepath.Join(dir, "plugins"), "DOTNET_CLI_HOME="+filepath.Join(dir, "home"),
		"DOTNET_CLI_TELEMETRY_OPTOUT=1", "DOTNET_NOLOGO=1", "DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1")
	b, err := cmd.CombinedOutput()
	out := strings.ReplaceAll(string(b), proj+string(filepath.Separator), "")
	s.t.Logf("$ dotnet restore (%v)", err)
	for line := range strings.Lines(out) {
		s.t.Logf("  %s", strings.TrimRight(line, "\n"))
	}
	return out, err
}
