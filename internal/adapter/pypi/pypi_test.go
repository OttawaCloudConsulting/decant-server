// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

var base = &url.URL{Scheme: "http", Host: "gateway.test", Path: "/pypi-public/"}

// acceptPip is what pip 26.2.1 sends for a project page.
const acceptPip = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"

// load reads the two documents scripts/record-pypi-fixtures wrote to dir for project. The
// fixture asks for the page with accept.
func load(t testing.TB, dir, project, accept string) adaptertest.Fixture {
	t.Helper()
	read := func(sub string) adapter.RawDocument {
		file := filepath.Join(dir, sub, project)
		body, err := os.ReadFile(file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var header map[string][]string
		if b, err := os.ReadFile(file + ".headers"); err == nil {
			if err := json.Unmarshal(b, &header); err != nil {
				t.Fatal(err)
			}
		}
		return adapter.RawDocument{Header: header, Body: body}
	}
	variant := "json"
	if accept == "text/html" {
		variant = "html"
	}
	return adaptertest.Fixture{
		Name:    variant + "/" + project,
		Request: core.Inbound{Method: "GET", Path: "/simple/" + project + "/", Header: map[string][]string{"Accept": {accept}}},
		Doc:     read("simple"),
		Others:  adaptertest.Source{"pypi/" + project + "/json": read("pypi")},
	}
}

// releases reads the JSON API document of f with encoding/json, independently of the adapter,
// and maps each file name to the release that lists it.
func releases(t testing.TB, f adaptertest.Fixture) map[string]string {
	t.Helper()
	var doc struct {
		Releases map[string][]struct{ Filename string }
	}
	for path, d := range f.Others {
		if strings.HasPrefix(path, "pypi/") {
			if err := json.Unmarshal(d.Body, &doc); err != nil {
				t.Fatal(err)
			}
		}
	}
	out := map[string]string{}
	for v, files := range doc.Releases {
		for _, file := range files {
			out[file.Filename] = v
		}
	}
	return out
}

// rendered is one file of a rendered page, read without the adapter's parser.
type rendered struct {
	Filename string
	URL      string
	Metadata string // the core-metadata sha256; empty when there is none
}

var anchorRE = regexp.MustCompile(`<a href="([^"#]*)#sha256=[0-9a-f]{64}"([^>]*)>([^<]*)</a>`)

// renderedFiles reads the files of a rendered page, JSON or HTML.
func renderedFiles(body []byte) ([]rendered, error) {
	var out []rendered
	if json.Valid(body) {
		var doc struct {
			Files []struct {
				Filename     string          `json:"filename"`
				URL          string          `json:"url"`
				CoreMetadata json.RawMessage `json:"core-metadata"`
			} `json:"files"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, err
		}
		for _, f := range doc.Files {
			var meta struct{ SHA256 string }
			_ = json.Unmarshal(f.CoreMetadata, &meta)
			out = append(out, rendered{f.Filename, f.URL, meta.SHA256})
		}
		return out, nil
	}
	for _, m := range anchorRE.FindAllStringSubmatch(string(body), -1) {
		meta := regexp.MustCompile(`data-core-metadata="sha256=([0-9a-f]{64})"`).FindStringSubmatch(m[2])
		r := rendered{Filename: html.UnescapeString(m[3]), URL: html.UnescapeString(m[1])}
		if meta != nil {
			r.Metadata = meta[1]
		}
		out = append(out, r)
	}
	if n := strings.Count(string(body), "<a "); n != len(out) {
		return nil, fmt.Errorf("read %d of %d anchors", len(out), n)
	}
	return out, nil
}

// links returns adaptertest's Links for f: every file URL and .metadata URL that a rendered
// page lists, with the release the JSON API lists the file under.
func links(t testing.TB, f adaptertest.Fixture) adaptertest.Links {
	byFile := releases(t, f)
	return func(body []byte) (map[string]core.VersionRef, error) {
		files, err := renderedFiles(body)
		if err != nil {
			return nil, err
		}
		out := map[string]core.VersionRef{}
		for _, r := range files {
			v, ok := byFile[r.Filename]
			if !ok {
				return nil, fmt.Errorf("%s is under no release", r.Filename)
			}
			out[r.URL] = core.VersionRef{Version: v}
			if r.Metadata != "" {
				out[r.URL+".metadata"] = core.VersionRef{Version: v}
			}
		}
		return out, nil
	}
}

var fixtures = []string{"six", "numpy", "docutils", "requests"}

func TestConformance(t *testing.T) {
	for _, accept := range []string{acceptPip, "text/html"} {
		for _, p := range fixtures {
			f := load(t, "testdata", p, accept)
			t.Run(f.Name, func(t *testing.T) { adaptertest.Run(t, pypi.Adapter{}, f, base, links(t, f)) })
		}
	}
}

func index(t *testing.T, f adaptertest.Fixture) adapter.Index {
	t.Helper()
	a := pypi.Adapter{}
	req, err := a.Parse(f.Request)
	if err != nil {
		t.Fatal(err)
	}
	src := adaptertest.Source{req.Upstream.Path: f.Doc}
	for k, d := range f.Others {
		src[k] = d
	}
	idx, err := a.Index(context.Background(), req, src)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func render(t *testing.T, idx adapter.Index, withheld ...string) []byte {
	t.Helper()
	resp, err := idx.Render(adapter.View{
		Base:     base,
		Withheld: func(v core.VersionRef) bool { return slices.Contains(withheld, v.Version) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp.Body
}

// simpleFile is a file entry of a Simple page, read with encoding/json.
type simpleFile map[string]json.RawMessage

func (f simpleFile) str(key string) string {
	var s string
	_ = json.Unmarshal(f[key], &s)
	return s
}

func (f simpleFile) sha256() string {
	var h struct{ SHA256 string }
	_ = json.Unmarshal(f["hashes"], &h)
	return h.SHA256
}

func (f simpleFile) metadata() string {
	var h struct{ SHA256 string }
	_ = json.Unmarshal(f["core-metadata"], &h)
	return h.SHA256
}

func simpleFiles(t *testing.T, body []byte) map[string]simpleFile {
	t.Helper()
	var doc struct{ Files []simpleFile }
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]simpleFile{}
	for _, f := range doc.Files {
		out[f.str("filename")] = f
	}
	return out
}

// TestLocate locates every file and .metadata URL that the page lists, with nothing withheld,
// and expects the release that the JSON API lists it under, the URL and sha256 that the Simple
// page gives, and "<URL>.metadata" with the core-metadata sha256.
func TestLocate(t *testing.T) {
	a := pypi.Adapter{}
	for _, p := range fixtures {
		f := load(t, "testdata", p, acceptPip)
		idx := index(t, f)
		upstream := simpleFiles(t, f.Doc.Body)
		byFile := releases(t, f)
		files, err := renderedFiles(render(t, idx))
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != len(upstream) {
			t.Errorf("%s: rendered %d files, the Simple page lists %d", p, len(files), len(upstream))
		}
		for _, r := range files {
			up := upstream[r.Filename]
			want := []struct{ url, path, sha256 string }{{r.URL, up.str("url"), up.sha256()}}
			if up.metadata() != "" {
				want = append(want, struct{ url, path, sha256 string }{r.URL + ".metadata", up.str("url") + ".metadata", up.metadata()})
			}
			for _, w := range want {
				u, _ := url.Parse(w.url)
				req, err := a.Parse(core.Inbound{Method: "GET", Path: strings.TrimPrefix(u.EscapedPath(), "/pypi-public/")})
				if err != nil {
					t.Errorf("Parse(%s): %v", w.url, err)
					continue
				}
				got, ok := idx.Locate(req.Artifact)
				digest, _ := hex.DecodeString(w.sha256)
				expect := adapter.Located{
					Version:   core.VersionRef{Version: byFile[r.Filename]},
					Source:    core.UpstreamRef{Path: w.path},
					Integrity: core.Integrity{Algorithm: core.SHA256, Digest: digest},
				}
				if !ok || !reflect.DeepEqual(got, expect) {
					t.Errorf("Locate(%s) = %+v, %v; want %+v", req.Artifact, got, ok, expect)
				}
			}
		}
	}
}

func TestLocateReleaseNotFilename(t *testing.T) {
	for key, want := range map[core.ArtifactKey]string{
		"numpy/numpy-1.10.0.post2.tar.gz":                    "1.10.0",
		"numpy/numpy-1.10.0.post2.zip":                       "1.10.0",
		"docutils/docutils-0.15.post1-py2-none-any.whl":      "0.15",
		"docutils/docutils-0.21.post1.tar.gz":                "0.21",
		"six/six-1.16.0-py2.py3-none-any.whl":                "1.16.0",
		"six/six-1.16.0-py2.py3-none-any.whl.metadata":       "1.16.0",
		"requests/requests-2.32.0-py3-none-any.whl":          "2.32.0",
		"requests/requests-2.32.0-py3-none-any.whl.metadata": "2.32.0",
	} {
		project, _, _ := strings.Cut(string(key), "/")
		got, ok := index(t, load(t, "testdata", project, acceptPip)).Locate(key)
		if !ok || got.Version.Version != want {
			t.Errorf("Locate(%s) = %q, %v; want %q", key, got.Version.Version, ok, want)
		}
	}
}

func TestLocateMisses(t *testing.T) {
	numpy := index(t, load(t, "testdata", "numpy", acceptPip))
	six := index(t, load(t, "testdata", "six", acceptPip))
	for _, tt := range []struct {
		idx adapter.Index
		key core.ArtifactKey
	}{
		{numpy, "numpy/six-1.16.0-py2.py3-none-any.whl"},
		{six, "numpy/six-1.16.0-py2.py3-none-any.whl"},
		{six, "six-1.16.0-py2.py3-none-any.whl"},
		{six, "six/six-1.16.0-py2.py3-none-any.whl.sha256"},
		{six, "six/six-1.17.0.tar.gz.metadata"}, // its core-metadata is false
		{six, "six/six-9.9.9.tar.gz"},
	} {
		if got, ok := tt.idx.Locate(tt.key); ok {
			t.Errorf("Locate(%s) = %+v, want nothing", tt.key, got)
		}
	}
}

// TestRenderMembers compares each rendered JSON file with the Simple page's entry for it.
func TestRenderMembers(t *testing.T) {
	keep := []string{"hashes", "requires-python", "yanked", "size", "upload-time"}
	for _, p := range fixtures {
		f := load(t, "testdata", p, acceptPip)
		body := render(t, index(t, f))
		if strings.Contains(string(body), "provenance") || strings.Contains(string(body), "data-dist-info-metadata") {
			t.Errorf("%s: rendered page holds provenance or data-dist-info-metadata", p)
		}
		upstream := simpleFiles(t, f.Doc.Body)
		for name, got := range simpleFiles(t, body) {
			up := upstream[name]
			for _, k := range keep {
				if !jsonEqual(got[k], up[k]) {
					t.Errorf("%s %s: %s = %s, upstream %s", p, name, k, got[k], up[k])
				}
			}
			if want := base.String() + "files/" + p + "/" + url.PathEscape(name); got.str("url") != want {
				t.Errorf("%s %s: url = %s, want %s", p, name, got.str("url"), want)
			}
			wantMeta := json.RawMessage("false")
			if up.metadata() != "" {
				wantMeta = up["core-metadata"]
			}
			if !jsonEqual(got["core-metadata"], wantMeta) {
				t.Errorf("%s %s: core-metadata = %s, upstream %s", p, name, got["core-metadata"], up["core-metadata"])
			}
			for k := range got {
				if !slices.Contains(append(keep, "filename", "url", "core-metadata"), k) {
					t.Errorf("%s %s: rendered member %q", p, name, k)
				}
			}
		}
	}
}

// jsonEqual compares two member values, with an absent member equal to null, as pip reads them.
func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if len(a) > 0 && json.Unmarshal(a, &x) != nil || len(b) > 0 && json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func TestRenderHTML(t *testing.T) {
	f := load(t, "testdata", "requests", "text/html")
	resp, err := index(t, f).Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	if ct := resp.Header["Content-Type"]; !slices.Equal(ct, []string{"text/html; charset=utf-8"}) {
		t.Errorf("Content-Type %v", ct)
	}
	body := string(resp.Body)
	for _, want := range []string{
		`<meta name="pypi:repository-version" content="1.4">`,
		`<meta name="pypi:project-status" content="active">`,
		`<a href="http://gateway.test/pypi-public/files/requests/requests-2.32.0-py3-none-any.whl#sha256=`,
		`data-requires-python="&gt;=3.8" data-yanked="Yanked due to conflicts with CVE-2024-35195 mitigation" data-core-metadata="sha256=`,
		`>requests-2.31.0.tar.gz</a><br />`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("HTML page lacks %s\n%s", want, body)
		}
	}
}

func TestRenderEveryVersionWithheld(t *testing.T) {
	idx := index(t, load(t, "testdata", "six", acceptPip))
	var all []string
	for _, v := range idx.Versions() {
		all = append(all, v.Version)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(render(t, idx, all...), &doc); err != nil {
		t.Fatal(err)
	}
	if string(doc["name"]) != `"six"` || string(doc["versions"]) != "[]" || string(doc["files"]) != "[]" ||
		string(doc["meta"]) != `{"api-version":"1.4"}` {
		t.Errorf("every version withheld: got %v", doc)
	}
}

func TestRenderNeedsBaseAndWithheld(t *testing.T) {
	idx := index(t, load(t, "testdata", "six", acceptPip))
	none := func(core.VersionRef) bool { return false }
	for _, view := range []adapter.View{{Withheld: none}, {Base: base}} {
		if _, err := idx.Render(view); err == nil {
			t.Errorf("Render(%+v) succeeded, want an error", view)
		}
	}
}

// synthetic is a fixture for project "pkg" whose Simple page lists files and whose JSON API
// document is api.
func synthetic(files []string, api string) adaptertest.Fixture {
	return adaptertest.Fixture{
		Request: core.Inbound{Method: "GET", Path: "/simple/pkg/", Header: map[string][]string{"Accept": {acceptPip}}},
		Doc: adapter.RawDocument{
			Header: map[string][]string{"Content-Type": {"application/vnd.pypi.simple.v1+json"}},
			Body: []byte(`{"meta":{"api-version":"1.4"},"name":"pkg","versions":["1.0","2.0"],"files":[` +
				strings.Join(files, ",") + `]}`),
		},
		Others: adaptertest.Source{"pypi/pkg/json": {Body: []byte(api)}},
	}
}

func entry(name, sha string) string {
	return fmt.Sprintf(`{"filename":%q,"url":"https://files.example/packages/%s","hashes":{"sha256":%q}}`, name, name, sha)
}

func release(v string, files ...[2]string) string {
	var fs []string
	for _, f := range files {
		fs = append(fs, fmt.Sprintf(`{"filename":%q,"digests":{"sha256":%q}}`, f[0], f[1]))
	}
	return fmt.Sprintf(`%q:[%s]`, v, strings.Join(fs, ","))
}

func TestIndexJoin(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	tests := []struct {
		name  string
		files []string
		api   string
		want  []string // files Render keeps
	}{
		{"both listed", []string{entry("pkg-1.0.tar.gz", a), entry("pkg-2.0.tar.gz", b)},
			`{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `,` + release("2.0", [2]string{"pkg-2.0.tar.gz", b}) + `}}`,
			[]string{"pkg-1.0.tar.gz", "pkg-2.0.tar.gz"}},
		{"releases omits a file", []string{entry("pkg-1.0.tar.gz", a), entry("pkg-2.0.tar.gz", b)},
			`{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `}}`,
			[]string{"pkg-1.0.tar.gz"}},
		{"sha256 differs", []string{entry("pkg-1.0.tar.gz", a), entry("pkg-2.0.tar.gz", b)},
			`{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `,` + release("2.0", [2]string{"pkg-2.0.tar.gz", a}) + `}}`,
			[]string{"pkg-1.0.tar.gz"}},
		{"file under two releases", []string{entry("pkg-1.0.tar.gz", a)},
			`{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `,` + release("2.0", [2]string{"pkg-1.0.tar.gz", a}) + `}}`,
			nil},
		{"file twice on the page", []string{entry("pkg-1.0.tar.gz", a), entry("pkg-1.0.tar.gz", a)},
			`{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `}}`,
			nil},
		{"no sha256", []string{`{"filename":"pkg-1.0.tar.gz","url":"https://files.example/p","hashes":{"md5":"00"}}`},
			`{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `}}`,
			nil},
		{"file names that do not parse back", []string{entry("../pkg-1.0.tar.gz", a), entry(".pkg.tar.gz", a), entry("pkg 1.0.tar.gz", a), entry("pkg-é.tar.gz", a)},
			`{"releases":{` + release("1.0", [2]string{"../pkg-1.0.tar.gz", a}, [2]string{".pkg.tar.gz", a}, [2]string{"pkg 1.0.tar.gz", a}, [2]string{"pkg-é.tar.gz", a}) + `}}`,
			nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, err := renderedFiles(render(t, index(t, synthetic(tt.files, tt.api))))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range files {
				got = append(got, f.Filename)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("rendered %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIndexRejects(t *testing.T) {
	a := strings.Repeat("a", 64)
	good := `{"releases":{` + release("1.0", [2]string{"pkg-1.0.tar.gz", a}) + `}}`
	page := func(body string) adaptertest.Fixture {
		f := synthetic(nil, good)
		f.Doc.Body = []byte(body)
		return f
	}
	tests := map[string]adaptertest.Fixture{
		"JSON API without releases":   synthetic([]string{entry("pkg-1.0.tar.gz", a)}, `{"info":{"name":"pkg"}}`),
		"JSON API with null releases": synthetic([]string{entry("pkg-1.0.tar.gz", a)}, `{"releases":null}`),
		"JSON API that is not JSON":   synthetic(nil, `{"releases":`),
		"page for another project":    page(`{"meta":{"api-version":"1.4"},"name":"other","files":[]}`),
		"page of api-version 2":       page(`{"meta":{"api-version":"2.0"},"name":"pkg","files":[]}`),
		"page without api-version":    page(`{"name":"pkg","files":[]}`),
		"page with duplicate members": page(`{"meta":{"api-version":"1.4"},"name":"pkg","files":[],"files":[]}`),
		"yanked that is a number":     page(`{"meta":{"api-version":"1.4"},"name":"pkg","files":[{"filename":"f","yanked":1}]}`),
		"page that is not JSON":       page(`<html>`),
	}
	for name, f := range tests {
		a := pypi.Adapter{}
		req, _ := a.Parse(f.Request)
		src := adaptertest.Source{req.Upstream.Path: f.Doc}
		for k, d := range f.Others {
			src[k] = d
		}
		if _, err := a.Index(context.Background(), req, src); err == nil {
			t.Errorf("%s: Index succeeded", name)
		}
	}
}

func TestIndexReadsTwoDocuments(t *testing.T) {
	var read []string
	src := recording{adaptertest.Source{}, &read}
	f := load(t, "testdata", "six", acceptPip)
	src.Source["simple/six/"] = f.Doc
	src.Source["pypi/six/json"] = f.Others["pypi/six/json"]
	a := pypi.Adapter{}
	for _, path := range []string{"/simple/Six/", "/files/six/six-1.16.0.tar.gz"} {
		read = nil
		req, err := a.Parse(core.Inbound{Method: "GET", Path: path, Header: map[string][]string{"Accept": {"text/html"}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Index(context.Background(), req, src); err != nil {
			t.Fatal(err)
		}
		want := []string{"simple/six/ Accept=application/vnd.pypi.simple.v1+json", "pypi/six/json"}
		if !slices.Equal(read, want) {
			t.Errorf("%s read %q, want %q", path, read, want)
		}
	}
}

type recording struct {
	adaptertest.Source
	read *[]string
}

func (r recording) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	s := ref.Path
	for k, v := range ref.Header {
		s += " " + k + "=" + strings.Join(v, ",")
	}
	*r.read = append(*r.read, s)
	return r.Source.Read(ctx, ref)
}

func TestParse(t *testing.T) {
	page := core.UpstreamRef{Path: "simple/six/", Header: map[string][]string{"Accept": {"application/vnd.pypi.simple.v1+json"}}}
	tests := []struct {
		in       core.Inbound
		kind     adapter.Kind
		name     string
		artifact core.ArtifactKey
		variant  string
	}{
		{core.Inbound{Method: "GET", Path: "simple/six/", Header: map[string][]string{"Accept": {acceptPip}}}, adapter.Metadata, "six", "", "json"},
		{core.Inbound{Method: "GET", Path: "/simple/Six/"}, adapter.Metadata, "six", "", "html"},
		{core.Inbound{Method: "HEAD", Path: "/simple/six/", Header: map[string][]string{"accept": {"text/html"}}}, adapter.Metadata, "six", "", "html"},
		{core.Inbound{Method: "GET", Path: "/files/six/six-1.16.0-py2.py3-none-any.whl"}, adapter.Artifact, "six", "six/six-1.16.0-py2.py3-none-any.whl", ""},
		{core.Inbound{Method: "GET", Path: "files/SIX/six-1.16.0-py2.py3-none-any.whl.metadata"}, adapter.Artifact, "six", "six/six-1.16.0-py2.py3-none-any.whl.metadata", ""},
		{core.Inbound{Method: "GET", Path: "files/six/six-1.16.0%2Blocal.tar.gz"}, adapter.Artifact, "six", "six/six-1.16.0+local.tar.gz", ""},
		{core.Inbound{Method: "GET", Path: "files/six/six-1.16.0.tar.gz", Query: map[string][]string{"decant-refused": {"malware-0123"}}}, adapter.Artifact, "six", "six/six-1.16.0.tar.gz", "refused"},
	}
	for _, tt := range tests {
		got, err := pypi.Adapter{}.Parse(tt.in)
		if err != nil {
			t.Errorf("Parse(%s %s): %v", tt.in.Method, tt.in.Path, err)
			continue
		}
		want := adapter.Request{
			Kind:       tt.kind,
			Credential: core.PresentedCredential{Scheme: "none"},
			Package:    core.PackageRef{Ecosystem: core.PyPI, Name: tt.name},
			Artifact:   tt.artifact,
			Variant:    tt.variant,
			Upstream:   page,
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Parse(%s %s)\n got %+v\nwant %+v", tt.in.Method, tt.in.Path, got, want)
		}
	}
	got, _ := pypi.Adapter{}.Parse(core.Inbound{Method: "GET", Path: "/simple/PyYAML/"})
	if got.Package.Name != "pyyaml" || got.Upstream.Path != "simple/pyyaml/" {
		t.Errorf("Parse(/simple/PyYAML/) = %+v, want pyyaml", got)
	}
}

func TestParseVariant(t *testing.T) {
	for accept, want := range map[string]string{
		acceptPip:                                              "json",
		"application/vnd.pypi.simple.v1+json":                  "json",
		"application/vnd.pypi.simple.latest+json":              "json",
		"application/vnd.pypi.simple.v1+json;q=0, text/html":   "html",
		"application/vnd.pypi.simple.v1+json;q=0.5, text/html": "html",
		"text/html, application/vnd.pypi.simple.v1+json":       "json",
		"application/vnd.pypi.simple.v1+html":                  "html",
		"*/*":                                                  "html",
		"":                                                     "html",
		"application/json":                                     "html",
	} {
		h := map[string][]string{"Accept": {accept}}
		if accept == "" {
			h = nil
		}
		req, err := pypi.Adapter{}.Parse(core.Inbound{Method: "GET", Path: "/simple/six/", Header: h})
		if err != nil || req.Variant != want {
			t.Errorf("Accept %q: variant %q, %v; want %q", accept, req.Variant, err, want)
		}
	}
}

func TestParseNotSupported(t *testing.T) {
	for _, in := range []core.Inbound{
		{Method: "POST", Path: "/simple/six/"},
		{Method: "PUT", Path: "/files/six/six-1.16.0.tar.gz"},
		{Method: "GET", Path: "/simple/"},
		{Method: "GET", Path: "/simple"},
		{Method: "GET", Path: "/"},
		{Method: "GET", Path: ""},
		{Method: "GET", Path: "/simple/six"},
		{Method: "GET", Path: "/simple/six/extra"},
		{Method: "GET", Path: "/simple/six/extra/"},
		{Method: "GET", Path: "/pypi/six/json"},
		{Method: "GET", Path: "/files/six/"},
		{Method: "GET", Path: "/files/six"},
		{Method: "GET", Path: "/files/six/.hidden"},
		{Method: "GET", Path: "/files/six/a%2Fb.tar.gz"},
		{Method: "GET", Path: "/files/six/..%2f..%2fetc%2fpasswd"},
		{Method: "GET", Path: "/files/six/.."},
		{Method: "GET", Path: "/files/six/a%20b.tar.gz"},
		{Method: "GET", Path: "/files/six/a%5Cb.tar.gz"},
		{Method: "GET", Path: "/files/../six-1.16.0.tar.gz"},
		{Method: "GET", Path: "/files/six/sub/six-1.16.0.tar.gz"},
		{Method: "GET", Path: "/simple/caf%C3%A9/"},
		{Method: "GET", Path: "/simple/-six/"},
		{Method: "GET", Path: "/simple/six-/"},
		{Method: "GET", Path: "/simple/six%2F/"},
		{Method: "GET", Path: "/simple/%zz/"},
		{Method: "GET", Path: "/simple/a b/"},
	} {
		if got, err := (pypi.Adapter{}).Parse(in); !errors.Is(err, pypi.ErrNotSupported) {
			t.Errorf("Parse(%s %q) = %+v, %v; want ErrNotSupported", in.Method, in.Path, got, err)
		}
	}
}

func TestParseCredential(t *testing.T) {
	basic := func(userPass string) string { return base64.StdEncoding.EncodeToString([]byte(userPass)) }
	tests := []struct {
		header map[string][]string
		want   core.PresentedCredential
	}{
		{nil, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Basic " + basic("__token__:decant_a")}}, core.PresentedCredential{Scheme: "basic", Secret: "decant_a"}},
		{map[string][]string{"authorization": {"basic " + basic("anyone:decant_a:b")}}, core.PresentedCredential{Scheme: "basic", Secret: "decant_a:b"}},
		{map[string][]string{"Authorization": {"Bearer decant_a"}}, core.PresentedCredential{Scheme: "bearer", Secret: "decant_a"}},
		{map[string][]string{"Authorization": {"Basic " + basic("__token__:")}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Basic " + basic("decant_a")}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Basic !!!"}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Token decant_a"}}, core.PresentedCredential{Scheme: "none"}},
	}
	for _, tt := range tests {
		got, err := pypi.Adapter{}.Parse(core.Inbound{Method: "GET", Path: "/files/six/six-1.16.0.tar.gz", Header: tt.header})
		if err != nil {
			t.Fatal(err)
		}
		if got.Credential != tt.want {
			t.Errorf("header %v: credential %+v, want %+v", tt.header, got.Credential, tt.want)
		}
	}
}

// TestRefuse follows the redirect: the first answer is a 302 to the same path with the reason
// and request ID in the query, and the request that carries it gets a plain 403.
func TestRefuse(t *testing.T) {
	a := pypi.Adapter{}
	path := "files/six/six-1.17.0-py2.py3-none-any.whl.metadata"
	first, err := a.Parse(core.Inbound{Method: "GET", Path: path})
	if err != nil {
		t.Fatal(err)
	}
	refusal := adapter.Refusal{
		Decision:  core.Decision{Version: core.VersionRef{Version: "1.17.0"}, Effect: core.EffectBlock, Reason: "malware"},
		RequestID: "0123abcd",
	}
	resp := a.Refuse(first, refusal)
	if resp.Status != 302 || !slices.Equal(resp.Header["Location"], []string{"?decant-refused=malware-0123abcd"}) {
		t.Fatalf("Refuse = %d %v, want 302 to ?decant-refused=malware-0123abcd", resp.Status, resp.Header)
	}

	target, err := url.Parse("http://gateway.test/pypi-public/" + path)
	if err != nil {
		t.Fatal(err)
	}
	target = target.ResolveReference(&url.URL{RawQuery: strings.TrimPrefix(resp.Header["Location"][0], "?")})
	second, err := a.Parse(core.Inbound{Method: "GET", Path: strings.TrimPrefix(target.EscapedPath(), "/pypi-public/"), Query: target.Query()})
	if err != nil {
		t.Fatal(err)
	}
	if second.Artifact != first.Artifact || !reflect.DeepEqual(second.Upstream, first.Upstream) || second.Package != first.Package {
		t.Errorf("the redirected request parses to %+v, want the same artifact as %+v", second, first)
	}
	resp = a.Refuse(second, refusal)
	want := "decant refused six 1.17.0 (malware), request ID 0123abcd\n"
	if resp.Status != 403 || string(resp.Body) != want || resp.Header["Location"] != nil {
		t.Errorf("Refuse after the redirect = %d %v %q, want 403 with %q", resp.Status, resp.Header, resp.Body, want)
	}

	odd := a.Refuse(first, adapter.Refusal{Decision: core.Decision{Reason: "a b&c=d"}, RequestID: "x/y"})
	if loc := odd.Header["Location"][0]; loc != "?decant-refused=a+b%26c%3Dd-x%2Fy" {
		t.Errorf("Location %q is not query-escaped", loc)
	}
}

func TestChallenge(t *testing.T) {
	resp := pypi.Adapter{}.Challenge(adapter.Request{})
	if resp.Status != 401 || !slices.Equal(resp.Header["WWW-Authenticate"], []string{`Basic realm="decant"`}) {
		t.Errorf("Challenge = %d %v", resp.Status, resp.Header)
	}
}

func TestEscapedJSONKeys(t *testing.T) {
	sha := strings.Repeat("a", 64)
	a := pypi.Adapter{}
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "/simple/demo/", Header: map[string][]string{"Accept": {acceptPip}}})
	if err != nil {
		t.Fatal(err)
	}
	// Escaped "name" must still enforce project-name validation.
	badName := `{"meta":{"api-version":"1.1"},"\u006eame":"other","files":[]}`
	rel := `{"releases":{"1.0":[{"filename":"demo-1.0.tar.gz","digests":{"sha256":"` + sha + `"}}]}}`
	if _, err := a.Index(context.Background(), req, adaptertest.Source{req.Upstream.Path: {Body: []byte(badName)}, "pypi/demo/json": {Body: []byte(rel)}}); err == nil {
		t.Fatal("escaped mismatched name was accepted")
	}
	// Escaped "yanked" must still mark the file as yanked.
	yanked := `{"meta":{"api-version":"1.1"},"name":"demo","versions":["1.0"],"files":[{"filename":"demo-1.0.tar.gz","url":"https://files.pythonhosted.org/demo-1.0.tar.gz","hashes":{"sha256":"` + sha + `"},"\u0079anked":true}]}`
	idx, err := a.Index(context.Background(), req, adaptertest.Source{req.Upstream.Path: {Body: []byte(yanked)}, "pypi/demo/json": {Body: []byte(rel)}})
	if err != nil {
		t.Fatal(err)
	}
	files := simpleFiles(t, render(t, idx))
	if got := string(files["demo-1.0.tar.gz"]["yanked"]); got != "true" {
		t.Errorf("escaped yanked rendered as %s, want true", got)
	}
}
