// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package npm_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// dataDir is where scripts/record-npm-fixtures writes the downloaded packuments.
func dataDir() string {
	if d := os.Getenv("DECANT_NPM_DATA"); d != "" {
		return d
	}
	return "../../../data/npm"
}

func livePackages(t *testing.T) []string {
	b, err := os.ReadFile("testdata/live-packages.txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(b))
}

// TestLiveConformance runs adaptertest on every package in testdata/live-packages.txt, full
// and abbreviated, as recorded from registry.npmjs.org by:
//
//	go run ./scripts/record-npm-fixtures -out data/npm/full < internal/adapter/npm/testdata/live-packages.txt
//	go run ./scripts/record-npm-fixtures -abbreviated -out data/npm/abbreviated < internal/adapter/npm/testdata/live-packages.txt
//
// DECANT_NPM_CORPUS names another directory of recorded packuments to check as well.
func TestLiveConformance(t *testing.T) {
	type doc struct{ dir, name string }
	var docs []doc
	for _, variant := range []string{"full", "abbreviated"} {
		for _, name := range livePackages(t) {
			docs = append(docs, doc{filepath.Join(dataDir(), variant), name})
		}
	}
	if dir := os.Getenv("DECANT_NPM_CORPUS"); dir != "" {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var d struct{ Name string }
			if err := json.Unmarshal(b, &d); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if fileBase(d.Name)+".json" == filepath.Base(f) {
				docs = append(docs, doc{dir, d.Name})
			}
		}
	}
	var total, latestMoved int
	for _, d := range docs {
		fx := load(t, d.dir, d.name)
		idx := index(t, fx)
		vs := idx.Versions()
		total += len(vs)
		t.Run(fx.Name, func(t *testing.T) {
			adaptertest.Run(t, npm.Adapter{}, fx, base, links)
			old := render(t, idx, nil, nil).DistTags["latest"]
			if old == "" {
				return
			}
			withhold := func(_ int, v core.VersionRef) bool { return v.Version == old }
			for _, err := range adaptertest.Check(npm.Adapter{}, fx, base, withhold, links) {
				t.Error(err)
			}
			got := render(t, idx, []string{old}, nil)
			if l, ok := got.DistTags["latest"]; ok {
				if _, listed := got.Versions[l]; !listed || l == old {
					t.Errorf("latest %s moved to %q, which is not a visible version", old, l)
				}
				latestMoved++
			}
			t.Logf("%d versions, latest %s withheld: latest is now %q", len(vs), old, got.DistTags["latest"])
		})
	}
	t.Logf("%d documents, %d versions, latest re-pointed in %d", len(docs), total, latestMoved)
}

// TestLiveNpmClient serves Render output from a static file server and points the real npm
// client at it. Every request npm sends is logged with what Parse makes of it.
func TestLiveNpmClient(t *testing.T) {
	out, err := exec.Command("npm", "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("npm %s", bytes.TrimSpace(out))
	if v := string(bytes.TrimSpace(out)); v != "11.7.0" {
		t.Fatalf("npm %s, want 11.7.0", v)
	}

	fx := load(t, filepath.Join(dataDir(), "full"), "is-number")
	idx := index(t, fx)
	tarball := fetchTarball(t, idx, "is-number/-/is-number-6.0.0.tgz")

	t.Run("latest re-pointed", func(t *testing.T) {
		srv := newStatic(t)
		srv.packument(idx, []string{"7.0.0"})
		srv.files["/npm/public/is-number/-/is-number-6.0.0.tgz"] = core.Response{
			Status: 200, Header: map[string][]string{"Content-Type": {"application/octet-stream"}}, Body: tarball,
		}
		project, output, err := srv.npm("install", "is-number")
		if err != nil {
			t.Fatalf("npm install: %v", err)
		}
		var pkg struct{ Dependencies map[string]string }
		readJSON(t, filepath.Join(project, "package.json"), &pkg)
		var installed struct{ Version string }
		readJSON(t, filepath.Join(project, "node_modules", "is-number", "package.json"), &installed)
		t.Logf("package.json dependencies: %v; node_modules/is-number: %s", pkg.Dependencies, installed.Version)
		if pkg.Dependencies["is-number"] != "^6.0.0" || installed.Version != "6.0.0" {
			t.Errorf("installed %s and saved %q, want 6.0.0 and ^6.0.0\n%s", installed.Version, pkg.Dependencies["is-number"], output)
		}
	})

	t.Run("tarball refused", func(t *testing.T) {
		srv := newStatic(t)
		srv.packument(idx, nil)
		a := npm.Adapter{}
		req, err := a.Parse(core.Inbound{Method: "GET", Path: "/is-number/-/is-number-7.0.0.tgz"})
		if err != nil {
			t.Fatal(err)
		}
		explain, _ := url.Parse("https://decant.example/explain/req-p8-live")
		refusal := a.Refuse(req, adapter.Refusal{
			Decision:  core.Decision{Version: core.VersionRef{Version: "7.0.0"}, Effect: core.EffectBlock, Enforced: true, Reason: "rule_block"},
			RequestID: "req-p8-live",
			Explain:   explain,
		})
		srv.files["/npm/public/is-number/-/is-number-7.0.0.tgz"] = refusal
		_, output, err := srv.npm("install", "is-number")
		if err == nil {
			t.Fatalf("npm install succeeded against a refused tarball\n%s", output)
		}
		var body struct{ Error string }
		if err := json.Unmarshal(refusal.Body, &body); err != nil {
			t.Fatal(err)
		}
		line := ""
		for l := range strings.Lines(output) {
			if strings.HasPrefix(l, "npm error 403 403 Forbidden - ") {
				line = strings.TrimSpace(l)
			}
		}
		t.Logf("403 line: %s", line)
		if !strings.HasSuffix(line, " - "+body.Error) {
			t.Errorf("no npm error 403 line ends with %q\n%s", body.Error, output)
		}
	})

	t.Run("challenge", func(t *testing.T) {
		srv := newStatic(t)
		srv.files["/npm/public/is-number"] = npm.Adapter{}.Challenge(adapter.Request{})
		_, output, err := srv.npm("install", "is-number")
		if err == nil || !strings.Contains(output, "npm error code E401") || !strings.Contains(output, "your authentication token seems to be invalid") {
			t.Errorf("npm install against a 401 = %v, want E401 for a Bearer challenge\n%s", err, output)
		}
	})
}

// fetchTarball downloads a tarball from registry.npmjs.org at the path Locate returns and
// checks it against the integrity Locate returns.
func fetchTarball(t *testing.T, idx adapter.Index, key core.ArtifactKey) []byte {
	at, ok := idx.Locate(key)
	if !ok {
		t.Fatalf("Locate(%s) found nothing", key)
	}
	resp, err := http.Get("https://registry.npmjs.org/" + at.Source.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d %v", at.Source.Path, resp.StatusCode, err)
	}
	sum := sha512.Sum512(body)
	if at.Integrity.Algorithm != core.SHA512 || !bytes.Equal(sum[:], at.Integrity.Digest) {
		t.Fatalf("%s does not match the integrity Locate returned", at.Source.Path)
	}
	t.Logf("fetched %s, %d bytes, sha512 matches Locate", at.Source.Path, len(body))
	return body
}

type static struct {
	t     *testing.T
	srv   *httptest.Server
	files map[string]core.Response
}

func newStatic(t *testing.T) *static {
	s := &static{t: t, files: map[string]core.Response{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *static) base() *url.URL {
	u, _ := url.Parse(s.srv.URL + "/npm/public/")
	return u
}

// packument stores the full packument rendered with the given versions withheld.
func (s *static) packument(idx adapter.Index, withheld []string) {
	resp, err := idx.Render(adapter.View{
		Base:     s.base(),
		Withheld: func(v core.VersionRef) bool { return slices.Contains(withheld, v.Version) },
	})
	if err != nil {
		s.t.Fatal(err)
	}
	var tags struct {
		DistTags map[string]string `json:"dist-tags"`
	}
	_ = json.Unmarshal(resp.Body, &tags)
	s.t.Logf("serving /npm/public/is-number (%d bytes, %d withheld), dist-tags %v", len(resp.Body), len(withheld), tags.DistTags)
	s.files["/npm/public/is-number"] = resp
}

func (s *static) serve(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	resp, ok := s.files[r.URL.EscapedPath()]
	if !ok || r.Method != http.MethodGet {
		resp = core.Response{Status: 404, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: []byte(`{"error":"Not found"}`)}
	}
	parsed := "not a registry path"
	if path, under := strings.CutPrefix(r.URL.EscapedPath(), "/npm/public"); under {
		req, err := npm.Adapter{}.Parse(core.Inbound{Method: r.Method, Path: path, Header: r.Header})
		switch {
		case err != nil:
			parsed = err.Error()
		case req.Kind == adapter.Artifact:
			parsed = fmt.Sprintf("Artifact %s", req.Artifact)
		default:
			parsed = fmt.Sprintf("Metadata %s, %s", req.Package.Name, req.Variant)
		}
	}
	s.t.Logf("request: %s %s Accept=%q -> %d (Parse: %s)", r.Method, r.URL.EscapedPath(), r.Header.Get("Accept"), resp.Status, parsed)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(resp.Body)
}

// npm runs npm in a new project with its own cache, user config and global config, all in
// t.TempDir(), so neither the operator's npm settings nor an earlier run's cache take part.
func (s *static) npm(args ...string) (project, output string, err error) {
	dir := s.t.TempDir()
	project = filepath.Join(dir, "project")
	if err := os.MkdirAll(project, 0o755); err != nil {
		s.t.Fatal(err)
	}
	writeFile(s.t, filepath.Join(project, "package.json"), `{"name":"p8-live","version":"1.0.0","private":true}`+"\n")
	writeFile(s.t, filepath.Join(project, ".npmrc"), fmt.Sprintf("registry=%s\nupdate-notifier=false\ncache=%s\n", s.base(), filepath.Join(dir, "cache")))
	writeFile(s.t, filepath.Join(dir, "user-npmrc"), "")
	writeFile(s.t, filepath.Join(dir, "global-npmrc"), "")
	cmd := exec.CommandContext(context.Background(), "npm", args...)
	cmd.Dir = project
	cmd.Env = append(os.Environ(),
		"npm_config_userconfig="+filepath.Join(dir, "user-npmrc"),
		"npm_config_globalconfig="+filepath.Join(dir, "global-npmrc"),
	)
	b, err := cmd.CombinedOutput()
	output = string(b)
	sc := bufio.NewScanner(strings.NewReader(output))
	status := "exit 0"
	if err != nil {
		status = err.Error()
	}
	s.t.Logf("$ npm %s (%s)", strings.Join(args, " "), status)
	for sc.Scan() {
		s.t.Logf("  %s", sc.Text())
	}
	return project, output, err
}

func writeFile(t *testing.T, path, content string) {
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, path string, v any) {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
