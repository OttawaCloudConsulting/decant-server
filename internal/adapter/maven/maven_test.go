// SPDX-License-Identifier: AGPL-3.0-or-later

package maven_test

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

var base = &url.URL{Scheme: "http", Host: "gateway.test", Path: "/maven-central/"}

// fixtureDir holds documents that scripts/record-maven-fixtures recorded from Maven Central:
//
//	go run ./scripts/record-maven-fixtures -out internal/adapter/maven/testdata/central \
//	    com.google.code.gson:gson asm:asm asm:asm:2.2.3 org.apache.maven.plugins dom4j:dom4j \
//	    org.apache.maven:maven-core:2.0-alpha-1 javax.activation:activation:1.1
const fixtureDir = "testdata/central"

// fixtures are the maven-metadata.xml documents adaptertest runs on: gson, asm:asm, whose files
// include an unlisted version, Maven's plugin group list, and dom4j, whose files date from 2005.
var fixtures = []string{
	"com/google/code/gson/gson/maven-metadata.xml",
	"asm/asm/maven-metadata.xml",
	"org/apache/maven/plugins/maven-metadata.xml",
	"dom4j/dom4j/maven-metadata.xml",
}

func read(t testing.TB, dir, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// load builds the fixture for the maven-metadata.xml at meta under dir. Others holds every file
// sidecar recorded under the same directory, by upstream path.
func load(t testing.TB, dir, meta string) adaptertest.Fixture {
	t.Helper()
	f := adaptertest.Fixture{
		Name:    strings.TrimSuffix(meta, "/maven-metadata.xml"),
		Request: core.Inbound{Method: "GET", Path: "/" + meta},
		Doc:     adapter.RawDocument{Body: read(t, dir, meta)},
		Others:  adaptertest.Source{},
	}
	root := filepath.Join(dir, filepath.FromSlash(path.Dir(meta)))
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".sha1") || d.Name() == "maven-metadata.xml.sha1" {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		body, err := os.ReadFile(p)
		f.Others[filepath.ToSlash(rel)] = adapter.RawDocument{Body: body}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// listing is a maven-metadata.xml read with encoding/xml, independently of the adapter.
type listing struct {
	Version    string `xml:"version"`
	Versioning struct {
		Latest   string   `xml:"latest"`
		Release  string   `xml:"release"`
		Versions []string `xml:"versions>version"`
	} `xml:"versioning"`
}

func readListing(t testing.TB, body []byte) listing {
	t.Helper()
	var l listing
	if err := xml.Unmarshal(body, &l); err != nil {
		t.Fatal(err)
	}
	return l
}

// filesByVersion maps each version directory under the fixture's artifact to the files whose
// sidecars were recorded there, by path below the repository root.
func filesByVersion(f adaptertest.Fixture) map[string][]string {
	out := map[string][]string{}
	for p := range f.Others {
		file := strings.TrimSuffix(p, ".sha1")
		v := path.Base(path.Dir(file))
		out[v] = append(out[v], file)
	}
	return out
}

// links returns adaptertest's Links for f: for each version the rendered <versions> lists, the
// URL of every file of that version whose sidecar was recorded.
func links(f adaptertest.Fixture) adaptertest.Links {
	files := filesByVersion(f)
	return func(body []byte) (map[string]core.VersionRef, error) {
		var l listing
		if err := xml.Unmarshal(body, &l); err != nil {
			return nil, err
		}
		out := map[string]core.VersionRef{}
		for _, v := range l.Versioning.Versions {
			v = strings.TrimSpace(v)
			for _, file := range files[v] {
				out[base.String()+file] = core.VersionRef{Version: v}
			}
		}
		return out, nil
	}
}

func TestConformance(t *testing.T) {
	for _, meta := range fixtures {
		f := load(t, fixtureDir, meta)
		t.Run(f.Name, func(t *testing.T) { adaptertest.Run(t, maven.Adapter{}, f, base, links(f)) })
	}
}

// TestFixturesCoverEveryVersion keeps the conformance run honest: every version an artifact
// fixture lists has a recorded file, so adaptertest locates a file of each. The one exception is
// dom4j 1.4-dev, which Central lists over an empty directory.
func TestFixturesCoverEveryVersion(t *testing.T) {
	for _, meta := range fixtures {
		f := load(t, fixtureDir, meta)
		files := filesByVersion(f)
		for _, v := range readListing(t, f.Doc.Body).Versioning.Versions {
			if len(files[strings.TrimSpace(v)]) == 0 && f.Name+"/"+v != "dom4j/dom4j/1.4-dev" {
				t.Errorf("%s: no recorded file of version %s", f.Name, v)
			}
		}
	}
}

func parse(t testing.TB, p string, query url.Values) adapter.Request {
	t.Helper()
	req, err := maven.Adapter{}.Parse(core.Inbound{Method: "GET", Path: p, Query: query})
	if err != nil {
		t.Fatalf("Parse(%s): %v", p, err)
	}
	return req
}

func index(t testing.TB, req adapter.Request, src adapter.MetadataSource) adapter.Index {
	t.Helper()
	idx, err := maven.Adapter{}.Index(context.Background(), req, src)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func render(t testing.TB, idx adapter.Index, withheld ...string) core.Response {
	t.Helper()
	resp, err := idx.Render(adapter.View{
		Base:     base,
		Withheld: func(v core.VersionRef) bool { return slices.Contains(withheld, v.Version) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func versions(idx adapter.Index) []string {
	var out []string
	for _, v := range idx.Versions() {
		out = append(out, v.Version)
	}
	return out
}

// sidecarHex reads the digest of a recorded sidecar as mvn does: the first field.
func sidecarHex(body []byte) string {
	if f := strings.Fields(string(body)); len(f) > 0 {
		return strings.ToLower(f[0])
	}
	return ""
}

// TestRenderUnchanged renders every fixture with nothing withheld. The bytes equal Central's,
// and maven-metadata.xml.sha1 equals both their SHA-1 and Central's own sidecar.
func TestRenderUnchanged(t *testing.T) {
	for _, meta := range fixtures {
		t.Run(path.Dir(meta), func(t *testing.T) {
			raw := read(t, fixtureDir, meta)
			src := adaptertest.Source{meta: {Body: raw}}
			resp := render(t, index(t, parse(t, meta, nil), src))
			if resp.Status != 200 || string(resp.Body) != string(raw) {
				t.Errorf("render with nothing withheld: status %d, %d bytes, want 200 and Central's %d bytes", resp.Status, len(resp.Body), len(raw))
			}
			if ct := resp.Header["Content-Type"]; !reflect.DeepEqual(ct, []string{"text/xml"}) {
				t.Errorf("Content-Type %q, want text/xml as Central sends", ct)
			}
			sum := sha1.Sum(raw)
			central := sidecarHex(read(t, fixtureDir, meta+".sha1"))
			if central != hex.EncodeToString(sum[:]) {
				t.Fatalf("Central's sidecar %s does not hash its document %x", central, sum)
			}
			got := render(t, index(t, parse(t, meta+".sha1", nil), src))
			if got.Status != 200 || string(got.Body) != central {
				t.Errorf("maven-metadata.xml.sha1: status %d body %q, want 200 %q", got.Status, got.Body, central)
			}
		})
	}
}

func TestGroupDocument(t *testing.T) {
	const meta = "org/apache/maven/plugins/maven-metadata.xml"
	req := parse(t, meta, nil)
	if req.Kind != adapter.Metadata || req.Package != (core.PackageRef{Ecosystem: core.Maven, Name: "org.apache.maven:plugins"}) {
		t.Fatalf("Parse = kind %d package %v", req.Kind, req.Package)
	}
	raw := read(t, fixtureDir, meta)
	idx := index(t, req, adaptertest.Source{meta: {Body: raw}})
	if v := idx.Versions(); len(v) != 0 {
		t.Errorf("Versions() = %v, want none", v)
	}
	withheld := render(t, idx, "1.0", "2.0")
	if string(withheld.Body) != string(raw) {
		t.Error("a plugin list renders changed")
	}
}

const gson = "com/google/code/gson/gson/maven-metadata.xml"

func TestTagRepair(t *testing.T) {
	raw := read(t, fixtureDir, gson)
	src := adaptertest.Source{gson: {Body: raw}}
	idx := index(t, parse(t, gson, nil), src)
	before := readListing(t, raw)
	if before.Versioning.Latest != "2.15.0" || before.Versioning.Release != "2.15.0" {
		t.Fatalf("recorded gson tags are latest %s release %s, want 2.15.0", before.Versioning.Latest, before.Versioning.Release)
	}

	t.Run("newest withheld", func(t *testing.T) {
		got := readListing(t, render(t, idx, "2.15.0").Body)
		if got.Versioning.Latest != "2.14.0" || got.Versioning.Release != "2.14.0" {
			t.Errorf("with 2.15.0 withheld: latest %q release %q, want both 2.14.0", got.Versioning.Latest, got.Versioning.Release)
		}
		if slices.Contains(got.Versioning.Versions, "2.15.0") || len(got.Versioning.Versions) != len(before.Versioning.Versions)-1 {
			t.Errorf("with 2.15.0 withheld, <versions> is %v", got.Versioning.Versions)
		}
	})

	t.Run("every version withheld", func(t *testing.T) {
		body := render(t, idx, versions(idx)...).Body
		got := readListing(t, body)
		if got.Version != "" || got.Versioning.Latest != "" || got.Versioning.Release != "" || len(got.Versioning.Versions) != 0 {
			t.Errorf("with every version withheld: %+v", got)
		}
		if strings.Contains(string(body), "<latest>") || strings.Contains(string(body), "<release>") {
			t.Errorf("tags left in:\n%s", body)
		}
		if v := index(t, parse(t, gson, nil), adaptertest.Source{gson: {Body: body}}).Versions(); len(v) != 0 {
			t.Errorf("Index(Render) lists %v", v)
		}
	})

	t.Run("sidecar hashes the filtered document", func(t *testing.T) {
		doc := render(t, idx, "2.15.0").Body
		sum := sha1.Sum(doc)
		got := render(t, index(t, parse(t, gson+".sha1", nil), src), "2.15.0")
		if string(got.Body) != hex.EncodeToString(sum[:]) {
			t.Errorf("maven-metadata.xml.sha1 = %q, want %x", got.Body, sum)
		}
	})
}

// TestTagRepairBytes pins the bytes Render writes: a dropped element takes the whitespace before
// it, and a repaired tag keeps its tags and changes only its text. asm:asm's legacy <version>
// names its oldest version, so it is rewritten only when that version is withheld.
func TestTagRepairBytes(t *testing.T) {
	const doc = `<?xml version="1.0" encoding="UTF-8"?>
<metadata xmlns="http://maven.apache.org/METADATA/1.1.0" modelVersion="1.1.0">
  <groupId>g</groupId>
  <artifactId>a</artifactId>
  <version>1.0</version>
  <versioning>
    <latest>2.0</latest>
    <release>2.0</release>
    <versions>
      <version>1.0</version>
      <version>1.10</version>
      <version>1.9</version>
      <version>2.0</version>
    </versions>
    <lastUpdated>20260101000000</lastUpdated>
  </versioning>
</metadata>
`
	const meta = "g/a/maven-metadata.xml"
	idx := index(t, parse(t, meta, nil), adaptertest.Source{meta: {Body: []byte(doc)}})
	if got, want := versions(idx), []string{"1.0", "1.10", "1.9", "2.0"}; !slices.Equal(got, want) {
		t.Fatalf("Versions() = %v, want %v", got, want)
	}
	for _, c := range []struct {
		withheld []string
		want     string
	}{
		{nil, doc},
		{[]string{"1.9"}, strings.Replace(doc, "\n      <version>1.9</version>", "", 1)},
		{[]string{"2.0"}, strings.NewReplacer(
			"<latest>2.0</latest>", "<latest>1.10</latest>",
			"<release>2.0</release>", "<release>1.10</release>",
			"\n      <version>2.0</version>", "").Replace(doc)},
		{[]string{"1.0", "1.10"}, strings.NewReplacer(
			"  <version>1.0</version>\n  <versioning>", "  <version>2.0</version>\n  <versioning>",
			"\n      <version>1.0</version>", "",
			"\n      <version>1.10</version>", "").Replace(doc)},
		{[]string{"1.0", "1.10", "1.9", "2.0"}, strings.NewReplacer(
			"\n  <version>1.0</version>", "",
			"\n    <latest>2.0</latest>", "",
			"\n    <release>2.0</release>", "",
			"\n      <version>1.0</version>", "",
			"\n      <version>1.10</version>", "",
			"\n      <version>1.9</version>", "",
			"\n      <version>2.0</version>", "").Replace(doc)},
	} {
		if got := string(render(t, idx, c.withheld...).Body); got != c.want {
			t.Errorf("withheld %v:\n%s\nwant:\n%s", c.withheld, got, c.want)
		}
	}
}

// TestTagOnlyVersion: a tag that names a version <versions> does not list is still a version
// the document mentions, so the gateway decides it.
func TestTagOnlyVersion(t *testing.T) {
	const doc = `<metadata><versioning><release>3.0</release><versions><version>1.0</version></versions></versioning></metadata>`
	const meta = "g/a/maven-metadata.xml"
	idx := index(t, parse(t, meta, nil), adaptertest.Source{meta: {Body: []byte(doc)}})
	if got := versions(idx); !slices.Equal(got, []string{"1.0", "3.0"}) {
		t.Errorf("Versions() = %v, want [1.0 3.0]", got)
	}
	if got := string(render(t, idx, "3.0").Body); got != strings.Replace(doc, "3.0", "1.0", 1) {
		t.Errorf("with 3.0 withheld: %s", got)
	}
}

func TestIndexRefusesOtherDocuments(t *testing.T) {
	const meta = "g/a/maven-metadata.xml"
	for _, body := range []string{"", "not xml", "<html><body>404</body></html>", "<metadata><versioning>", "<metadata/><metadata/>",
		"<metadata><versioning><versions><version><b>1.0</b></version></versions></versioning></metadata>",
		"<metadata bad><versioning><versions><version>1.0</version></versions></versioning></metadata>",
		"<metadata 1=\"x\"><versioning><versions><version>1.0</version></versions></versioning></metadata>",
		"<metadata a=\"\x01\"><versioning><versions><version>1.0</version></versions></versioning></metadata>",
		"<metadata><!-- a -- b --><versioning><versions><version>1.0</version></versions></versioning></metadata>",
		"<metadata><versioning><versions><version>1.0]]></version></versions></versioning></metadata>",
		`<?xml version="1.0" encoding="UTF-16"?><metadata/>`,
		`<??><metadata/>`} {
		if _, err := (maven.Adapter{}).Index(context.Background(), parse(t, meta, nil), adaptertest.Source{meta: {Body: []byte(body)}}); err == nil {
			t.Errorf("Index(%q) succeeded", body)
		}
	}
	// Processing instructions inside a version element must not alter the indexed version string.
	const piDoc = `<metadata><versioning><versions><version>1.0<?ignored x?></version><version>2.0</version></versions></versioning></metadata>`
	idx := index(t, parse(t, meta, nil), adaptertest.Source{meta: {Body: []byte(piDoc)}})
	if got := versions(idx); !slices.Equal(got, []string{"1.0", "2.0"}) {
		t.Errorf("Versions() with PI = %v, want [1.0 2.0]", got)
	}
	if got := string(render(t, idx, "1.0").Body); strings.Contains(got, "1.0") {
		t.Errorf("withheld version with PI survived render: %s", got)
	}
}

// TestSidecarForms reads the three forms of .sha1 body that Central serves, each from a recorded
// file. The digests are the ones Central's X-Checksum-SHA1 header gave for each file.
func TestSidecarForms(t *testing.T) {
	for _, c := range []struct{ form, file, sha1 string }{
		{"bare hex", "com/google/code/gson/gson/2.11.0/gson-2.11.0.pom", ""},
		{"hex and path", "asm/asm/2.0/asm-2.0.pom", "d3e7fb2481bd7f476bcc1db0e84363418c00eae4"},
		{"hex and -", "javax/activation/activation/1.1/activation-1.1.jar", "e6cb541461c2834bdea3eb920f1884d1eb508b50"},
		{"BSD", "org/apache/maven/maven-core/2.0-alpha-1/maven-core-2.0-alpha-1.jar", "c814cb75ded09d58a6cc3a6f797ee386446643ab"},
	} {
		t.Run(c.form, func(t *testing.T) {
			body := read(t, fixtureDir, c.file+".sha1")
			want := c.sha1
			switch c.form {
			case "bare hex":
				want = string(body)
				if len(body) != 40 {
					t.Fatalf("recorded body %q is not bare hex", body)
				}
			case "BSD":
				if !strings.HasPrefix(string(body), "SHA1 (") {
					t.Fatalf("recorded body %q is not in the BSD form", body)
				}
			default:
				if len(strings.Fields(string(body))) != 2 {
					t.Fatalf("recorded body %q is not hex and a name", body)
				}
			}
			req := parse(t, c.file, nil)
			at, ok := index(t, req, adaptertest.Source{c.file + ".sha1": {Body: body}}).Locate(req.Artifact)
			if !ok || at.Integrity.Algorithm != core.SHA1 || hex.EncodeToString(at.Integrity.Digest) != want {
				t.Errorf("Locate = %v %v, want SHA-1 %s", at, ok, want)
			}
		})
	}
	for _, body := range []string{"", "0123", "not a digest at all", strings.Repeat("g", 40), "SHA1 (x) = zz", strings.Repeat("a", 39)} {
		const file = "g/a/1.0/a-1.0.jar"
		if _, err := (maven.Adapter{}).Index(context.Background(), parse(t, file, nil), adaptertest.Source{file + ".sha1": {Body: []byte(body)}}); err == nil {
			t.Errorf("sidecar %q indexed", body)
		}
	}
}

// countingSource counts the documents Index reads.
type countingSource struct {
	adaptertest.Source
	reads []string
}

func (s *countingSource) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	s.reads = append(s.reads, ref.Path)
	return s.Source.Read(ctx, ref)
}

// TestUnlistedVersion: asm:asm 2.2.3 has files on Central that maven-metadata.xml does not list.
// Its jar is located from its own sidecar alone, in one read, at the version in its path.
func TestUnlistedVersion(t *testing.T) {
	const jar = "asm/asm/2.2.3/asm-2.2.3.jar"
	if slices.Contains(readListing(t, read(t, fixtureDir, "asm/asm/maven-metadata.xml")).Versioning.Versions, "2.2.3") {
		t.Fatal("the recorded metadata lists 2.2.3")
	}
	req := parse(t, "/"+jar, nil)
	if req.Kind != adapter.Artifact || req.Upstream.Path != jar+".sha1" || req.Artifact != jar {
		t.Fatalf("Parse = %+v", req)
	}
	sidecar := read(t, fixtureDir, jar+".sha1")
	src := &countingSource{Source: adaptertest.Source{jar + ".sha1": {Body: sidecar}}}
	at, ok := index(t, req, src).Locate(req.Artifact)
	want := adapter.Located{
		Version:   core.VersionRef{Version: "2.2.3"},
		Source:    core.UpstreamRef{Path: jar},
		Integrity: core.Integrity{Algorithm: core.SHA1, Digest: mustHex(t, sidecarHex(sidecar))},
	}
	if !ok || !reflect.DeepEqual(at, want) {
		t.Errorf("Locate = %+v %v, want %+v", at, ok, want)
	}
	if !slices.Equal(src.reads, []string{jar + ".sha1"}) {
		t.Errorf("Index read %v, want only the sidecar", src.reads)
	}
	if _, ok := index(t, req, src.Source).Locate("asm/asm/2.2.3/asm-2.2.3.pom"); ok {
		t.Error("the jar's index locates another file")
	}
}

func mustHex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestFileSidecar: a file's .sha1 is a metadata request for the file's version. It renders the
// digest as Central writes it, and 403 when the version is withheld.
func TestFileSidecar(t *testing.T) {
	const pom = "com/google/code/gson/gson/2.11.0/gson-2.11.0.pom"
	sidecar := read(t, fixtureDir, pom+".sha1")
	req := parse(t, pom+".sha1", nil)
	if req.Kind != adapter.Metadata || req.Upstream.Path != pom+".sha1" {
		t.Fatalf("Parse = %+v", req)
	}
	idx := index(t, req, adaptertest.Source{pom + ".sha1": {Body: sidecar}})
	if got := versions(idx); !slices.Equal(got, []string{"2.11.0"}) {
		t.Errorf("Versions() = %v, want [2.11.0]", got)
	}
	if got := render(t, idx); got.Status != 200 || string(got.Body) != string(sidecar) {
		t.Errorf("Render = %d %q, want 200 %q", got.Status, got.Body, sidecar)
	}
	if got := render(t, idx, "2.11.0"); got.Status != 403 || strings.Contains(string(got.Body), string(sidecar)) {
		t.Errorf("Render with 2.11.0 withheld = %d %q, want 403 without the digest", got.Status, got.Body)
	}
}

func TestParse(t *testing.T) {
	pkg := func(name string) core.PackageRef { return core.PackageRef{Ecosystem: core.Maven, Name: name} }
	for _, c := range []struct {
		path string
		want adapter.Request
	}{
		{"com/google/code/gson/gson/maven-metadata.xml", adapter.Request{Kind: adapter.Metadata,
			Package: pkg("com.google.code.gson:gson"), Upstream: core.UpstreamRef{Path: "com/google/code/gson/gson/maven-metadata.xml"}}},
		{"/com/google/code/gson/gson/maven-metadata.xml.sha1", adapter.Request{Kind: adapter.Metadata, Variant: "sha1",
			Package: pkg("com.google.code.gson:gson"), Upstream: core.UpstreamRef{Path: "com/google/code/gson/gson/maven-metadata.xml"}}},
		{"junit/junit/4.13.2/junit-4.13.2.jar", adapter.Request{Kind: adapter.Artifact, Package: pkg("junit:junit"),
			Artifact: "junit/junit/4.13.2/junit-4.13.2.jar", Upstream: core.UpstreamRef{Path: "junit/junit/4.13.2/junit-4.13.2.jar.sha1"}}},
		{"com/google/code/gson/gson/2.11.0/gson-2.11.0-sources.jar.sha1", adapter.Request{Kind: adapter.Metadata, Variant: "sha1",
			Package: pkg("com.google.code.gson:gson"), Upstream: core.UpstreamRef{Path: "com/google/code/gson/gson/2.11.0/gson-2.11.0-sources.jar.sha1"}}},
		{"org/Foo/Bar_x/1.0+b.2/Bar_x-1.0+b.2.pom", adapter.Request{Kind: adapter.Artifact, Package: pkg("org.Foo:Bar_x"),
			Artifact: "org/Foo/Bar_x/1.0+b.2/Bar_x-1.0+b.2.pom", Upstream: core.UpstreamRef{Path: "org/Foo/Bar_x/1.0+b.2/Bar_x-1.0+b.2.pom.sha1"}}},
		{"g/a/1%2E0/a-1.0.jar", adapter.Request{Kind: adapter.Artifact, Package: pkg("g:a"),
			Artifact: "g/a/1.0/a-1.0.jar", Upstream: core.UpstreamRef{Path: "g/a/1.0/a-1.0.jar.sha1"}}},
	} {
		got := parse(t, c.path, nil)
		c.want.Credential = core.PresentedCredential{Scheme: "none"}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Parse(%s) = %+v, want %+v", c.path, got, c.want)
		}
	}
	for _, p := range []string{
		"", "/", "maven-metadata.xml", "g/maven-metadata.xml", "g/a/", "g/a/1.0/", "g/a/1.0",
		"g/a/1.0/a-1.0.jar.md5", "g/a/1.0/a-1.0.jar.asc", "g/a/1.0/a-1.0.jar.asc.sha1", "g/a/1.0/a-1.0.jar.sha256",
		"g/a/1.0/a-1.0.jar.sha512", "g/a/1.0/a-1.0.jar.sha1.sha1", "g/a/maven-metadata.xml.md5",
		"g/a/1.0-SNAPSHOT/a-1.0-20260101.000000-1.jar", "g/a/1.0-SNAPSHOT/maven-metadata.xml",
		"g/a/1.0-SNAPSHOT/maven-metadata.xml.sha1", "g/a/1.0/b-1.0.jar", "g/a/1.0/a-1.0", "g/a/1.0/a-1.01.jar",
		"g/a/1.0/a-1.0.", "g/../a/1.0/a-1.0.jar", "g/./a/1.0/a-1.0.jar", "g/%2e%2e/a/1.0/a-1.0.jar", "g//a/1.0/a-1.0.jar",
		"g/a/1.0/a-1.0%2Fx.jar", "g/a b/1.0/a b-1.0.jar", "g/a/1.0/a-1.0.jar%3Fx", "g/a/1.0/a-1.0.jar#x",
	} {
		if req, err := (maven.Adapter{}).Parse(core.Inbound{Method: "GET", Path: p}); !errors.Is(err, maven.ErrNotSupported) {
			t.Errorf("Parse(%q) = %+v, %v, want ErrNotSupported", p, req, err)
		}
	}
	if _, err := (maven.Adapter{}).Parse(core.Inbound{Method: "PUT", Path: "g/a/1.0/a-1.0.jar"}); !errors.Is(err, maven.ErrNotSupported) {
		t.Errorf("PUT parsed: %v", err)
	}
}

func TestCredential(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:tok123"))
	for _, c := range []struct {
		header []string
		want   core.PresentedCredential
	}{
		{nil, core.PresentedCredential{Scheme: "none"}},
		{[]string{basic}, core.PresentedCredential{Scheme: "basic", Secret: "tok123"}},
		{[]string{"Bearer tok456"}, core.PresentedCredential{Scheme: "bearer", Secret: "tok456"}},
		{[]string{"Basic !!!"}, core.PresentedCredential{Scheme: "none"}},
		{[]string{"Basic " + base64.StdEncoding.EncodeToString([]byte("user:"))}, core.PresentedCredential{Scheme: "none"}},
	} {
		req, err := maven.Adapter{}.Parse(core.Inbound{Method: "GET", Path: "g/a/maven-metadata.xml",
			Header: map[string][]string{"authorization": c.header}})
		if err != nil || req.Credential != c.want {
			t.Errorf("Authorization %q: %+v %v, want %+v", c.header, req.Credential, err, c.want)
		}
	}
}

func TestChallenge(t *testing.T) {
	resp := maven.Adapter{}.Challenge(adapter.Request{})
	if resp.Status != 401 || !reflect.DeepEqual(resp.Header["WWW-Authenticate"], []string{`Basic realm="decant"`}) {
		t.Errorf("Challenge = %d %v", resp.Status, resp.Header)
	}
}

func TestRefuse(t *testing.T) {
	req := parse(t, "com/google/code/gson/gson/2.11.0/gson-2.11.0.pom", nil)
	resp := maven.Adapter{}.Refuse(req, adapter.Refusal{
		Decision:  core.Decision{Version: core.VersionRef{Version: "2.11.0"}, Effect: core.EffectBlock, Enforced: true, Reason: "malware"},
		RequestID: "0193e7a1b2c3",
	})
	var body struct{ Error string }
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		t.Fatal(err)
	}
	want := "decant refused com.google.code.gson:gson 2.11.0 (malware), request ID 0193e7a1b2c3"
	if resp.Status != 403 || body.Error != want || !slices.Equal(resp.Header["Content-Type"], []string{"application/json"}) {
		t.Errorf("Refuse = %d %v %s, want 403 with %q", resp.Status, resp.Header, resp.Body, want)
	}
}
