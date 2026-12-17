// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package pypi_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// dataDir is where scripts/record-pypi-fixtures writes the downloaded documents.
func dataDir() string {
	if d := os.Getenv("DECANT_PYPI_DATA"); d != "" {
		return d
	}
	return "../../../data/pypi"
}

// python is a Python 3.12.0 with pip 26.2.1, such as a virtual environment's bin/python.
func python(t *testing.T) string {
	py := os.Getenv("DECANT_PYTHON")
	if py == "" {
		t.Fatal("DECANT_PYTHON must name a Python 3.12.0 with pip 26.2.1")
	}
	out, err := exec.Command(py, "-I", "-c", "import platform, pip; print(platform.python_version(), pip.__version__)").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Python and pip: %s", bytes.TrimSpace(out))
	if string(bytes.TrimSpace(out)) != "3.12.0 26.2.1" {
		t.Fatal("want Python 3.12.0 with pip 26.2.1")
	}
	return py
}

func liveProjects(t *testing.T) []string {
	b, err := os.ReadFile("testdata/live-projects.txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b))
}

// TestLiveConformance runs adaptertest on every project in testdata/live-projects.txt, as
// recorded from pypi.org by:
//
//	go run ./scripts/record-pypi-fixtures -out data/pypi < internal/adapter/pypi/testdata/live-projects.txt
//
// in the JSON and the HTML form, under adaptertest's views and a fourth that withholds the
// newest release. It fails on each file Index left out, and, through pip's own code, reports
// every file whose release differs from the version pip reads from its name.
func TestLiveConformance(t *testing.T) {
	py := python(t)
	cmp, ok := vercmp.For(core.PyPI)
	if !ok {
		t.Fatal("vercmp has no PyPI comparer")
	}
	var files, versions int
	leftOut := map[string][]string{}
	var named []fileRelease
	for _, p := range liveProjects(t) {
		for _, accept := range []string{acceptPip, "text/html"} {
			f := load(t, dataDir(), p, accept)
			t.Run(f.Name, func(t *testing.T) {
				adaptertest.Run(t, pypi.Adapter{}, f, base, links(t, f))
				vs := index(t, f).Versions()
				var newest vercmp.Version
				for _, v := range vs {
					if pv, err := cmp.Parse(v.Version); err == nil && (newest == nil || less(newest, pv)) {
						newest = pv
					}
				}
				withhold := func(_ int, v core.VersionRef) bool { return newest != nil && v.Version == newest.String() }
				for _, err := range adaptertest.Check(pypi.Adapter{}, f, base, withhold, links(t, f)) {
					t.Errorf("newest %s withheld: %v", newest, err)
				}
				if accept != acceptPip {
					return
				}
				upstream := simpleFiles(t, f.Doc.Body)
				kept, err := renderedFiles(render(t, index(t, f)))
				if err != nil {
					t.Fatal(err)
				}
				byFile := releases(t, f)
				for _, r := range kept {
					delete(upstream, r.Filename)
					named = append(named, fileRelease{p, r.Filename, byFile[r.Filename]})
				}
				for name := range upstream {
					leftOut[p] = append(leftOut[p], name)
				}
				files += len(kept)
				versions += len(vs)
				t.Logf("%d versions, %d files kept, %d left out, newest %s", len(vs), len(kept), len(upstream), newest)
			})
		}
	}
	t.Logf("%d projects, %d versions, %d files kept", len(liveProjects(t)), versions, files)
	for p, names := range leftOut {
		t.Errorf("%s: Index left out %d files: %v", p, len(names), names)
	}
	reportNamedVersions(t, py, named)
}

func less(a, b vercmp.Version) bool {
	c, err := a.Compare(b)
	return err == nil && c < 0
}

type fileRelease struct{ Project, Filename, Release string }

// pipVersion reads each file's version as pip 26.2.1's LinkEvaluator does, and compares it with
// the release by packaging's Version.
const pipVersion = `
import json, sys
from pip._internal.index.package_finder import _extract_version_from_fragment
from pip._internal.models.wheel import Wheel
from pip._internal.utils.misc import splitext
from pip._internal.utils.unpacking import SUPPORTED_EXTENSIONS
from pip._vendor.packaging.utils import canonicalize_name
from pip._vendor.packaging.version import Version

for f in json.load(sys.stdin):
    stem, ext = splitext(f["Filename"])
    out = {"file": f["Filename"], "release": f["Release"]}
    try:
        if ext not in SUPPORTED_EXTENSIONS:
            out["status"] = "unsupported " + ext
        else:
            v = Wheel(f["Filename"]).version if ext == ".whl" else _extract_version_from_fragment(stem, canonicalize_name(f["Project"]))
            out["pip"] = v
            if not v:
                out["status"] = "no version"
            elif Version(v) != Version(f["Release"]):
                out["status"] = "differs"
            else:
                out["status"] = "same"
    except Exception as e:
        out["status"] = type(e).__name__
    print(json.dumps(out))
`

func reportNamedVersions(t *testing.T, py string, files []fileRelease) {
	in, err := json.Marshal(files)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-I", "-c", pipVersion)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for line := range strings.Lines(string(out)) {
		var r struct{ File, Release, Pip, Status string }
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		counts[r.Status]++
		if r.Status == "differs" {
			t.Logf("release %s lists %s, which pip reads as %s", r.Release, r.File, r.Pip)
		}
	}
	t.Logf("of %d files, pip reads: %v", len(files), counts)
}

// TestLiveWarehouseHTML reads pypi.org's own PEP 503 page for each project and expects the
// same versions and Locate results as from its PEP 691 page.
func TestLiveWarehouseHTML(t *testing.T) {
	for _, p := range []string{"six", "docutils", "requests"} {
		f := load(t, dataDir(), p, acceptPip)
		req, err := http.NewRequest("GET", "https://pypi.org/simple/"+p+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/html")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET %s: %d %v", req.URL, resp.StatusCode, err)
		}
		h := f
		h.Doc = adapter.RawDocument{Header: map[string][]string{"Content-Type": resp.Header.Values("Content-Type")}, Body: body}
		fromJSON, fromHTML := index(t, f), index(t, h)
		var want []string
		for _, v := range fromJSON.Versions() {
			want = append(want, v.Version)
		}
		var got []string
		for _, v := range fromHTML.Versions() {
			got = append(got, v.Version)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: versions from HTML %v, from JSON %v", p, got, want)
		}
		files := simpleFiles(t, f.Doc.Body)
		var located, metadata int
		for name := range files {
			for _, key := range []core.ArtifactKey{core.ArtifactKey(p + "/" + name), core.ArtifactKey(p + "/" + name + ".metadata")} {
				a, aok := fromJSON.Locate(key)
				b, bok := fromHTML.Locate(key)
				if aok != bok || !reflect.DeepEqual(a, b) {
					t.Errorf("%s: Locate(%s) from HTML %+v %v, from JSON %+v %v", p, key, b, bok, a, aok)
				}
				if aok && strings.HasSuffix(string(key), ".metadata") {
					metadata++
				} else if aok {
					located++
				}
			}
		}
		t.Logf("%s: %s, %d bytes, %d versions; %d files and %d .metadata located alike, of %d files", p,
			resp.Header.Get("Content-Type"), len(body), len(got), located, metadata, len(files))
	}
}

// TestLivePipClient serves Render output and the files from one httptest server and points
// pip 26.2.1 at it. The server parses every request with the adapter, and serves a file by
// Locate: it GETs Source.Path from files.pythonhosted.org and checks the sha256 first.
func TestLivePipClient(t *testing.T) {
	py := python(t)
	f := load(t, dataDir(), "six", acceptPip)
	refusal := adapter.Refusal{
		Decision:  core.Decision{Version: core.VersionRef{Version: "1.17.0"}, Effect: core.EffectBlock, Enforced: true, Reason: "malware"},
		RequestID: "019af1c2d3e4f5a6b7c8d9e0f1a2b3c4",
	}

	t.Run("withheld 1.17.0", func(t *testing.T) {
		s := newIndexServer(t, f, []string{"1.17.0"})
		dir, out, err := s.pip(py, nil, "download", "--no-deps", "six")
		if err != nil {
			t.Fatalf("pip download six: %v\n%s", err, out)
		}
		got, _ := filepath.Glob(filepath.Join(dir, "*"))
		if len(got) != 1 || filepath.Base(got[0]) != "six-1.16.0-py2.py3-none-any.whl" {
			t.Errorf("downloaded %v, want six-1.16.0-py2.py3-none-any.whl", got)
		}
	})

	for _, tt := range []struct {
		name  string
		plain bool
		args  []string
		want  string
	}{
		{"redirect, direct URL", false, []string{"six @ {base}files/six/six-1.17.0-py2.py3-none-any.whl"},
			"403 Client Error: Forbidden for url: {base}files/six/six-1.17.0-py2.py3-none-any.whl?decant-refused=malware-" + refusal.RequestID},
		{"redirect, .metadata", false, []string{"six==1.17.0"},
			"403 Client Error: Forbidden for url: {base}files/six/six-1.17.0-py2.py3-none-any.whl.metadata?decant-refused=malware-" + refusal.RequestID},
		{"plain 403, direct URL", true, []string{"six @ {base}files/six/six-1.17.0-py2.py3-none-any.whl"},
			"403 Client Error: Forbidden for url: {base}files/six/six-1.17.0-py2.py3-none-any.whl for URL"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newIndexServer(t, f, nil)
			s.refuse, s.plain, s.refusal = "1.17.0", tt.plain, refusal
			var args []string
			for _, a := range tt.args {
				args = append(args, strings.ReplaceAll(a, "{base}", s.base().String()))
			}
			_, out, err := s.pip(py, nil, append([]string{"download", "--no-deps"}, args...)...)
			if err == nil {
				t.Fatalf("pip download succeeded against a refused file\n%s", out)
			}
			if want := strings.ReplaceAll(tt.want, "{base}", s.base().String()); !strings.Contains(out, want) {
				t.Errorf("pip did not print %q", want)
			}
		})
	}

	t.Run("challenge", func(t *testing.T) {
		s := newIndexServer(t, f, nil)
		s.challenge = true
		_, out, err := s.pip(py, nil, "download", "--no-deps", "six")
		if err == nil || !strings.Contains(out, "(from versions: none)") {
			t.Errorf("pip download against a 401 = %v, want from versions: none\n%s", err, out)
		}
	})

	t.Run("Basic token", func(t *testing.T) {
		s := newIndexServer(t, f, nil)
		token := "decant_" + rand.Text()
		u := s.base().JoinPath("simple")
		u.User = url.UserPassword("__token__", token)
		_, out, err := s.pip(py, []string{"PIP_INDEX_URL=" + u.String() + "/"}, "download", "--no-deps", "six==1.16.0")
		if err != nil {
			t.Fatalf("pip download: %v\n%s", err, out)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		kinds := map[string]bool{}
		for _, r := range s.log {
			want := core.PresentedCredential{Scheme: "basic", Secret: token}
			if r.cred != want {
				t.Errorf("%s: credential %+v, want %+v", r.path, r.cred, want)
			}
			kinds[r.kind] = true
		}
		if !kinds["page"] || !kinds["metadata"] || !kinds["file"] {
			t.Errorf("requests seen %v, want a page, a .metadata and a file", kinds)
		}
	})
}

type indexServer struct {
	t   *testing.T
	srv *httptest.Server
	idx adapter.Index

	withheld  []string
	refuse    string // a release whose files are refused
	plain     bool   // refuse with the plain 403 at once, as without the redirect
	refusal   adapter.Refusal
	challenge bool // answer the page with Challenge

	mu  sync.Mutex
	log []logged
}

type logged struct {
	path, kind string
	cred       core.PresentedCredential
}

func newIndexServer(t *testing.T, f adaptertest.Fixture, withheld []string) *indexServer {
	s := &indexServer{t: t, idx: index(t, f), withheld: withheld}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *indexServer) base() *url.URL {
	u, _ := url.Parse(s.srv.URL + "/pypi-public/")
	return u
}

func (s *indexServer) serve(w http.ResponseWriter, r *http.Request) {
	a := pypi.Adapter{}
	resp := core.Response{Status: 404, Body: []byte("not found\n")}
	path, under := strings.CutPrefix(r.URL.EscapedPath(), "/pypi-public/")
	req, err := a.Parse(core.Inbound{Method: r.Method, Path: path, Query: r.URL.Query(), Header: r.Header})
	parsed := "not a repository path"
	kind := ""
	switch {
	case !under:
	case err != nil:
		parsed = err.Error()
	case req.Kind == adapter.Metadata:
		parsed, kind = fmt.Sprintf("Metadata %s, variant %s", req.Package.Name, req.Variant), "page"
		resp = s.page(req)
	default:
		parsed, kind = fmt.Sprintf("Artifact %s, variant %q", req.Artifact, req.Variant), "file"
		if strings.HasSuffix(string(req.Artifact), ".metadata") {
			kind = "metadata"
		}
		resp = s.file(path, req)
	}
	s.mu.Lock()
	s.log = append(s.log, logged{path: r.URL.RequestURI(), kind: kind, cred: req.Credential})
	s.mu.Unlock()
	auth := "none"
	if v := r.Header.Get("Authorization"); v != "" {
		scheme, secret, _ := strings.Cut(v, " ")
		user, _ := base64.StdEncoding.DecodeString(secret)
		name, _, _ := strings.Cut(string(user), ":")
		auth = scheme + " user " + name
	}
	s.t.Logf("request: %s %s Accept=%q Authorization=%s -> %d %s (Parse: %s)",
		r.Method, r.URL.RequestURI(), r.Header.Get("Accept"), auth, resp.Status, strings.Join(resp.Header["Location"], ""), parsed)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
}

func (s *indexServer) page(req adapter.Request) core.Response {
	if s.challenge {
		return pypi.Adapter{}.Challenge(req)
	}
	idx, err := pypi.Adapter{}.Index(context.Background(), req, s.source())
	if err != nil {
		s.t.Error(err)
		return core.Response{Status: 502}
	}
	resp, err := idx.Render(adapter.View{
		Base:     s.base(),
		Withheld: func(v core.VersionRef) bool { return slices.Contains(s.withheld, v.Version) },
	})
	if err != nil {
		s.t.Error(err)
		return core.Response{Status: 502}
	}
	return resp
}

// source serves the recorded documents behind the index, whatever variant asked.
func (s *indexServer) source() adaptertest.Source {
	f := load(s.t, dataDir(), "six", acceptPip)
	src := adaptertest.Source{"simple/six/": f.Doc}
	for k, d := range f.Others {
		src[k] = d
	}
	return src
}

func (s *indexServer) file(path string, req adapter.Request) core.Response {
	at, ok := s.idx.Locate(req.Artifact)
	if !ok {
		return core.Response{Status: 404, Body: []byte("not listed\n")}
	}
	if at.Version.Version == s.refuse {
		if s.plain {
			req, _ = pypi.Adapter{}.Parse(core.Inbound{Method: "GET", Path: path, Query: url.Values{"decant-refused": {""}}})
		}
		return pypi.Adapter{}.Refuse(req, s.refusal)
	}
	resp, err := http.Get(at.Source.Path)
	if err != nil {
		s.t.Error(err)
		return core.Response{Status: 502}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	sum := sha256.Sum256(body)
	if err != nil || resp.StatusCode != 200 || at.Integrity.Algorithm != core.SHA256 || !bytes.Equal(sum[:], at.Integrity.Digest) {
		s.t.Errorf("GET %s: %d %v, or its sha256 does not match Locate", at.Source.Path, resp.StatusCode, err)
		return core.Response{Status: 502}
	}
	s.t.Logf("fetched %s, %d bytes, sha256 matches Locate (release %s)", at.Source.Path, len(body), at.Version.Version)
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/octet-stream"}}, Body: body}
}

// pip runs "python -m pip" with no configuration file, cache, prompt, keyring or netrc, against
// this server's index unless env sets PIP_INDEX_URL, downloading into a new directory.
func (s *indexServer) pip(py string, env []string, args ...string) (dir, output string, err error) {
	home := s.t.TempDir()
	dir = filepath.Join(home, "download")
	full := append([]string{"-I", "-m", "pip"}, args...)
	full = append(full, "--dest", dir, "--no-cache-dir", "--no-input", "--disable-pip-version-check", "--keyring-provider", "disabled")
	if !slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, "PIP_INDEX_URL=") }) {
		full = append(full, "--index-url", s.base().String()+"simple/")
	}
	cmd := exec.Command(py, full...)
	cmd.Env = append([]string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "PIP_CONFIG_FILE=" + os.DevNull}, env...)
	b, err := cmd.CombinedOutput()
	output = string(b)
	status := "exit 0"
	if err != nil {
		status = err.Error()
	}
	s.t.Logf("$ pip %s (%s)", strings.Join(args, " "), status)
	for line := range strings.Lines(output) {
		s.t.Logf("  %s", strings.TrimRight(line, "\n"))
	}
	return dir, output, err
}
