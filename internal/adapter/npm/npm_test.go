// SPDX-License-Identifier: AGPL-3.0-or-later

package npm_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

var base = &url.URL{Scheme: "http", Host: "gateway.test", Path: "/npm/public/"}

const acceptAbbreviated = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"

// load reads a packument that scripts/record-npm-fixtures wrote to dir, with its headers.
func load(t testing.TB, dir, name string) adaptertest.Fixture {
	t.Helper()
	file := filepath.Join(dir, fileBase(name))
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
	accept := "application/json"
	if filepath.Base(dir) == "abbreviated" {
		accept = acceptAbbreviated
	}
	return adaptertest.Fixture{
		Name:    filepath.Base(dir) + "/" + name,
		Request: core.Inbound{Method: "GET", Path: "/" + url.PathEscape(name), Header: map[string][]string{"Accept": {accept}}},
		Doc:     adapter.RawDocument{Header: header, Body: body},
	}
}

// fileBase is the file name scripts/record-npm-fixtures gives a package.
func fileBase(name string) string {
	if strings.ToLower(name) == name {
		return url.PathEscape(name)
	}
	sum := sha256.Sum256([]byte(name))
	return url.PathEscape(name) + "~" + hex.EncodeToString(sum[:4])
}

// links reads a rendered packument with encoding/json, independently of the adapter, and
// returns each version's dist.tarball. Every version must have one.
func links(body []byte) (map[string]core.VersionRef, error) {
	var doc struct {
		Versions map[string]struct {
			Dist struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := map[string]core.VersionRef{}
	for v, e := range doc.Versions {
		if e.Dist.Tarball == "" {
			return nil, fmt.Errorf("version %q has no dist.tarball", v)
		}
		if prev, dup := out[e.Dist.Tarball]; dup {
			return nil, fmt.Errorf("versions %q and %q share %s", prev.Version, v, e.Dist.Tarball)
		}
		out[e.Dist.Tarball] = core.VersionRef{Version: v}
	}
	return out, nil
}

var fixtures = []struct{ dir, name string }{
	{"testdata/full", "is-number"},
	{"testdata/full", "simple-plist"},
	{"testdata/full", "@sideway/formula"},
	{"testdata/abbreviated", "is-number"},
	{"testdata/abbreviated", "@sideway/formula"},
	{"testdata/abbreviated", "speaker"},
}

func TestConformance(t *testing.T) {
	for _, f := range fixtures {
		fx := load(t, f.dir, f.name)
		t.Run(fx.Name, func(t *testing.T) { adaptertest.Run(t, npm.Adapter{}, fx, base, links) })
	}
}

// packument is the part of a rendered document the tests below look at.
type packument struct {
	Name     string                     `json:"name"`
	DistTags map[string]string          `json:"dist-tags"`
	Versions map[string]json.RawMessage `json:"versions"`
	Time     map[string]string          `json:"time"`
}

func index(t *testing.T, f adaptertest.Fixture) adapter.Index {
	t.Helper()
	a := npm.Adapter{}
	req, err := a.Parse(f.Request)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := a.Index(context.Background(), req, adaptertest.Source{req.Upstream.Path: f.Doc})
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func render(t *testing.T, idx adapter.Index, withheld []string, warn map[string]string) packument {
	t.Helper()
	resp, err := idx.Render(adapter.View{
		Base:     base,
		Withheld: func(v core.VersionRef) bool { return slices.Contains(withheld, v.Version) },
		Warning:  func(v core.VersionRef) (string, bool) { s, ok := warn[v.Version]; return s, ok },
	})
	if err != nil {
		t.Fatal(err)
	}
	var p packument
	if err := json.Unmarshal(resp.Body, &p); err != nil {
		t.Fatalf("rendered packument is not JSON: %v", err)
	}
	return p
}

func TestRenderDistTags(t *testing.T) {
	tests := []struct {
		name     string
		fixture  adaptertest.Fixture
		withheld []string
		want     map[string]string
	}{
		{"nothing withheld", load(t, "testdata/full", "simple-plist"), nil,
			map[string]string{"latest": "1.3.1", "next": "1.4.0-0"}},
		{"latest moves to the highest version below it", load(t, "testdata/full", "is-number"), []string{"7.0.0"},
			map[string]string{"latest": "6.0.0"}},
		{"latest skips 1.4.0 above it and prereleases, next is dropped", load(t, "testdata/full", "simple-plist"), []string{"1.3.1", "1.4.0-0"},
			map[string]string{"latest": "1.3.0"}},
		{"latest skips a withheld lower version", load(t, "testdata/abbreviated", "is-number"), []string{"7.0.0", "6.0.0", "5.0.0"},
			map[string]string{"latest": "4.0.0"}},
		{"every version withheld", load(t, "testdata/full", "is-number"), allVersions(t, load(t, "testdata/full", "is-number")),
			map[string]string{}},
		{"latest with only prereleases below is dropped", synthetic(`"latest":"2.0.0","beta":"2.0.0-beta.1"`, "1.0.0-rc.1", "2.0.0-beta.1", "2.0.0"), []string{"2.0.0"},
			map[string]string{"beta": "2.0.0-beta.1"}},
		{"latest that npm cannot parse is dropped", synthetic(`"latest":"3.5.0pr1"`, "3.4.0", "3.5.0pr1"), []string{"3.5.0pr1"},
			map[string]string{}},
		{"unparseable versions are never a new latest", synthetic(`"latest":"3.5.0"`, "3.4.0", "3.4.1pr1", "3.5.0"), []string{"3.5.0"},
			map[string]string{"latest": "3.4.0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := render(t, index(t, tt.fixture), tt.withheld, nil)
			if !reflect.DeepEqual(got.DistTags, tt.want) {
				t.Errorf("dist-tags = %v, want %v", got.DistTags, tt.want)
			}
			for _, v := range tt.withheld {
				if _, ok := got.Versions[v]; ok {
					t.Errorf("versions still holds withheld %s", v)
				}
				if _, ok := got.Time[v]; ok {
					t.Errorf("time still holds withheld %s", v)
				}
			}
		})
	}
}

func allVersions(t *testing.T, f adaptertest.Fixture) []string {
	var out []string
	for _, v := range index(t, f).Versions() {
		out = append(out, v.Version)
	}
	return out
}

// synthetic builds a minimal packument for "pkg" with the given dist-tags members and versions.
func synthetic(tags string, versions ...string) adaptertest.Fixture {
	var vs []string
	for _, v := range versions {
		vs = append(vs, fmt.Sprintf(`%q:{"name":"pkg","version":%q,"dist":{"shasum":"%040d","tarball":"https://registry.npmjs.org/pkg/-/pkg-%s.tgz"}}`, v, v, 0, v))
	}
	body := fmt.Sprintf(`{"name":"pkg","dist-tags":{%s},"versions":{%s}}`, tags, strings.Join(vs, ","))
	return adaptertest.Fixture{
		Request: core.Inbound{Method: "GET", Path: "/pkg"},
		Doc:     adapter.RawDocument{Body: []byte(body)},
	}
}

func TestRenderEveryVersionWithheld(t *testing.T) {
	f := load(t, "testdata/full", "is-number")
	got := render(t, index(t, f), allVersions(t, f), nil)
	if got.Name != "is-number" || got.Versions == nil || len(got.Versions) != 0 || got.DistTags == nil || len(got.DistTags) != 0 {
		t.Errorf("got name %q, %d versions, dist-tags %v; want is-number with empty versions and dist-tags", got.Name, len(got.Versions), got.DistTags)
	}
	if _, ok := got.Time["created"]; !ok {
		t.Errorf("time lost its created entry: %v", got.Time)
	}
}

func TestRenderTarballsAndDeprecated(t *testing.T) {
	f := load(t, "testdata/full", "simple-plist")
	got := render(t, index(t, f), nil, map[string]string{
		"1.3.0": "decant: GHSA-test medium severity",
		"1.2.0": "decant: replaces the upstream message",
	})
	want := map[string]string{
		"1.3.0": "decant: GHSA-test medium severity",
		"1.2.0": "decant: replaces the upstream message",
		"1.2.1": "this package is faulty",
		"1.3.1": "",
	}
	for v, msg := range want {
		var e struct {
			Deprecated string `json:"deprecated"`
			Dist       struct {
				Tarball string `json:"tarball"`
			} `json:"dist"`
		}
		if err := json.Unmarshal(got.Versions[v], &e); err != nil {
			t.Fatal(err)
		}
		if e.Deprecated != msg {
			t.Errorf("%s: deprecated = %q, want %q", v, e.Deprecated, msg)
		}
		if tb := "http://gateway.test/npm/public/simple-plist/-/simple-plist-" + v + ".tgz"; e.Dist.Tarball != tb {
			t.Errorf("%s: tarball = %q, want %q", v, e.Dist.Tarball, tb)
		}
	}

	scoped := render(t, index(t, load(t, "testdata/abbreviated", "@sideway/formula")), nil, nil)
	if !strings.Contains(string(scoped.Versions["3.0.1"]), `"tarball":"http://gateway.test/npm/public/@sideway/formula/-/formula-3.0.1.tgz"`) {
		t.Errorf("scoped tarball not rewritten: %s", scoped.Versions["3.0.1"])
	}
}

func TestRenderNeedsBaseAndWithheld(t *testing.T) {
	idx := index(t, load(t, "testdata/full", "is-number"))
	none := func(core.VersionRef) bool { return false }
	for _, view := range []adapter.View{{Withheld: none}, {Base: base}} {
		if _, err := idx.Render(view); err == nil {
			t.Errorf("Render(%+v) succeeded, want an error", view)
		}
	}
}

func TestRenderDeprecatedBeforeDist(t *testing.T) {
	body := `{"name":"pkg","versions":{"1.0.0":{"deprecated":"old","dist":{"shasum":"` + strings.Repeat("0", 40) +
		`","tarball":"https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"}}}}`
	f := adaptertest.Fixture{Request: core.Inbound{Method: "GET", Path: "/pkg"}, Doc: adapter.RawDocument{Body: []byte(body)}}
	got := render(t, index(t, f), nil, map[string]string{"1.0.0": `new "quoted"`})
	want := `{"deprecated":"new \"quoted\"","dist":{"shasum":"` + strings.Repeat("0", 40) +
		`","tarball":"http://gateway.test/npm/public/pkg/-/pkg-1.0.0.tgz"}}`
	if string(got.Versions["1.0.0"]) != want {
		t.Errorf("got  %s\nwant %s", got.Versions["1.0.0"], want)
	}
}

func TestRenderDropsOtherManifestSources(t *testing.T) {
	dist := `{"dist":{"shasum":"` + strings.Repeat("0", 40) + `","tarball":"https://registry.npmjs.org/pkg/-/pkg-2.0.0.tgz"}}`
	mismatched := `{"name":"pkg","version":"1.0.0","dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-2.0.0.tgz"}}`
	for _, body := range []string{
		`{"stagedVersions":{"versions":{"2.0.0":` + dist + `}},"name":"pkg","versions":{}}`,
		`{"name":"pkg","versions":{},"stagedVersions":{"versions":{"2.0.0":` + dist + `}}}`,
		`{"name":"pkg","versions":{},"policyRestrictions":{"versions":{"2.0.0":` + mismatched + `}}}`,
		`{"policyRestrictions":{"versions":{"2.0.0":` + dist + `}},"name":"pkg","versions":{}}`,
	} {
		f := adaptertest.Fixture{Request: core.Inbound{Method: "GET", Path: "/pkg"}, Doc: adapter.RawDocument{Body: []byte(body)}}
		resp, err := index(t, f).Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(resp.Body, &doc); err != nil {
			t.Fatalf("Render gave invalid JSON %s: %v", resp.Body, err)
		}
		if _, ok := doc["stagedVersions"]; ok || doc["policyRestrictions"] != nil || strings.Contains(string(resp.Body), "2.0.0") {
			t.Errorf("Render kept another manifest source: %s", resp.Body)
		}
	}
}

func TestRenderContentType(t *testing.T) {
	for dir, want := range map[string]string{
		"testdata/full":        "application/json",
		"testdata/abbreviated": "application/vnd.npm.install-v1+json",
	} {
		resp, err := index(t, load(t, dir, "is-number")).Render(adapter.View{Base: base, Withheld: func(core.VersionRef) bool { return false }})
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.Header["Content-Type"]; !slices.Equal(got, []string{want}) {
			t.Errorf("%s: Content-Type %v, want %s", dir, got, want)
		}
	}
}

func TestLocate(t *testing.T) {
	sha512 := func(s string) []byte { b, _ := base64.StdEncoding.DecodeString(s); return b }
	sha1 := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	tests := []struct {
		dir, name string
		key       core.ArtifactKey
		want      adapter.Located
	}{
		{"testdata/full", "is-number", "is-number/-/is-number-7.0.0.tgz", adapter.Located{
			Version:   core.VersionRef{Version: "7.0.0"},
			Source:    core.UpstreamRef{Path: "is-number/-/is-number-7.0.0.tgz"},
			Integrity: core.Integrity{Algorithm: core.SHA512, Digest: sha512("41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==")},
		}},
		{"testdata/full", "@sideway/formula", "@sideway/formula/-/formula-3.0.1.tgz", adapter.Located{
			Version: core.VersionRef{Version: "3.0.1"},
			Source:  core.UpstreamRef{Path: "@sideway/formula/-/formula-3.0.1.tgz"},
		}},
		{"testdata/abbreviated", "speaker", "speaker/-/speaker-0.1.1.tgz", adapter.Located{
			Version:   core.VersionRef{Version: "0.1.1"},
			Source:    core.UpstreamRef{Path: "speaker/-/speaker-0.1.1.tgz"},
			Integrity: core.Integrity{Algorithm: core.SHA1, Digest: sha1("7d9e26ae1a2b3b07fb5ffcfa6c830ce56f52505a")},
		}},
	}
	for _, tt := range tests {
		got, ok := index(t, load(t, tt.dir, tt.name)).Locate(tt.key)
		if !ok {
			t.Errorf("Locate(%s) found nothing", tt.key)
			continue
		}
		if tt.want.Integrity.Algorithm == 0 {
			tt.want.Integrity = got.Integrity
			if got.Integrity.Algorithm != core.SHA512 || len(got.Integrity.Digest) != 64 {
				t.Errorf("Locate(%s) integrity = %v, want a SHA-512", tt.key, got.Integrity)
			}
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Locate(%s) = %+v, want %+v", tt.key, got, tt.want)
		}
	}
	idx := index(t, load(t, "testdata/full", "is-number"))
	for _, key := range []core.ArtifactKey{"is-number/-/is-number-8.0.0.tgz", "other/-/is-number-7.0.0.tgz", "is-number-7.0.0.tgz"} {
		if got, ok := idx.Locate(key); ok {
			t.Errorf("Locate(%s) = %+v, want nothing", key, got)
		}
	}
}

func TestIndexRejects(t *testing.T) {
	dist := func(tarball string) string {
		return `{"dist":{"shasum":"` + strings.Repeat("0", 40) + `","tarball":"` + tarball + `"}}`
	}
	good := dist("https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz")
	tests := map[string]string{
		"tarball of another package":   `{"name":"pkg","versions":{"1.0.0":` + dist("https://registry.npmjs.org/evil/-/pkg-1.0.0.tgz") + `}}`,
		"tarball that is not a .tgz":   `{"name":"pkg","versions":{"1.0.0":` + dist("https://registry.npmjs.org/pkg/-/pkg-1.0.0.zip") + `}}`,
		"no tarball":                   `{"name":"pkg","versions":{"1.0.0":{"dist":{"shasum":"` + strings.Repeat("0", 40) + `"}}}}`,
		"two versions, one file":       `{"name":"pkg","versions":{"1.0.0":` + good + `,"1.0.1":` + good + `}}`,
		"duplicate version":            `{"name":"pkg","versions":{"1.0.0":` + good + `,"1.0.0":` + good + `}}`,
		"duplicate top-level member":   `{"name":"pkg","versions":{},"versions":{"1.0.0":` + good + `}}`,
		"document for another package": `{"name":"evil","versions":{"1.0.0":` + good + `}}`,
		"integrity with no known hash": `{"name":"pkg","versions":{"1.0.0":{"dist":{"integrity":"md5-AAAA","shasum":"` + strings.Repeat("0", 40) + `","tarball":"https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"}}}}`,
		"no checksum":                  `{"name":"pkg","versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"}}}}`,
		"version field disagrees":      `{"name":"pkg","versions":{"1.0.0":{"version":"2.0.0","dist":{"shasum":"` + strings.Repeat("0", 40) + `","tarball":"https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"}}}}`,
		"name field disagrees":         `{"name":"pkg","versions":{"1.0.0":{"name":"evil","dist":{"shasum":"` + strings.Repeat("0", 40) + `","tarball":"https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz"}}}}`,
		"non-string dist-tag":          `{"name":"pkg","dist-tags":{"latest":1},"versions":{}}`,
		"trailing data":                `{"name":"pkg"} {}`,
		"not an object":                `[]`,
		"invalid JSON":                 `{"name":"pkg",`,
	}
	a := npm.Adapter{}
	req, _ := a.Parse(core.Inbound{Method: "GET", Path: "/pkg"})
	for name, body := range tests {
		_, err := a.Index(context.Background(), req, adaptertest.Source{"pkg": {Body: []byte(body)}})
		if err == nil {
			t.Errorf("%s: Index accepted %s", name, body)
		}
	}
}

func TestParse(t *testing.T) {
	full := map[string][]string{"Accept": {"application/json"}}
	abbreviated := map[string][]string{"Accept": {acceptAbbreviated}}
	tests := []struct {
		method, path string
		header       map[string][]string
		kind         adapter.Kind
		name         string
		artifact     core.ArtifactKey
		upstream     string
		accept       string
	}{
		{"GET", "/is-number", full, adapter.Metadata, "is-number", "", "is-number", "application/json"},
		{"GET", "is-number", nil, adapter.Metadata, "is-number", "", "is-number", "application/json"},
		{"GET", "/is-number", abbreviated, adapter.Metadata, "is-number", "", "is-number", "application/vnd.npm.install-v1+json"},
		{"GET", "/is-number", map[string][]string{"accept": {"application/vnd.npm.install-v1+json;q=0, application/json"}}, adapter.Metadata, "is-number", "", "is-number", "application/json"},
		{"HEAD", "/JSONStream", nil, adapter.Metadata, "JSONStream", "", "JSONStream", "application/json"},
		{"GET", "/@types%2fnode", full, adapter.Metadata, "@types/node", "", "@types%2Fnode", "application/json"},
		{"GET", "/@types%2Fnode", abbreviated, adapter.Metadata, "@types/node", "", "@types%2Fnode", "application/vnd.npm.install-v1+json"},
		{"GET", "/@types/node", full, adapter.Metadata, "@types/node", "", "@types%2Fnode", "application/json"},
		{"GET", "/is-number/-/is-number-7.0.0.tgz", abbreviated, adapter.Artifact, "is-number", "is-number/-/is-number-7.0.0.tgz", "is-number", "application/json"},
		{"HEAD", "/is-number/-/is-number-7.0.0.tgz", nil, adapter.Artifact, "is-number", "is-number/-/is-number-7.0.0.tgz", "is-number", "application/json"},
		{"GET", "/@types/node/-/node-20.0.0.tgz", nil, adapter.Artifact, "@types/node", "@types/node/-/node-20.0.0.tgz", "@types%2Fnode", "application/json"},
		{"GET", "/@types%2fnode/-/node-20.0.0.tgz", nil, adapter.Artifact, "@types/node", "@types/node/-/node-20.0.0.tgz", "@types%2Fnode", "application/json"},
		{"GET", "/foo%21/-/foo%21-1.0.0.tgz", nil, adapter.Artifact, "foo!", "foo!/-/foo!-1.0.0.tgz", "foo%21", "application/json"},
	}
	a := npm.Adapter{}
	for _, tt := range tests {
		got, err := a.Parse(core.Inbound{Method: tt.method, Path: tt.path, Header: tt.header})
		if err != nil {
			t.Errorf("Parse(%s %s): %v", tt.method, tt.path, err)
			continue
		}
		want := adapter.Request{
			Kind:       tt.kind,
			Credential: core.PresentedCredential{Scheme: "none"},
			Package:    core.PackageRef{Ecosystem: core.NPM, Name: tt.name},
			Artifact:   tt.artifact,
			Variant:    got.Variant,
			Upstream:   core.UpstreamRef{Path: tt.upstream, Header: map[string][]string{"Accept": {tt.accept}}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Parse(%s %s)\n got %+v\nwant %+v", tt.method, tt.path, got, want)
		}
	}
}

func TestParseNotSupported(t *testing.T) {
	for _, in := range []core.Inbound{
		{Method: "GET", Path: "/-/npm/v1/security/advisories/bulk"},
		{Method: "POST", Path: "/-/npm/v1/security/audits/quick"},
		{Method: "POST", Path: "/is-number"},
		{Method: "PUT", Path: "/is-number"},
		{Method: "DELETE", Path: "/is-number/-/is-number-7.0.0.tgz/-rev/1"},
		{Method: "GET", Path: "/-/v1/search"},
		{Method: "GET", Path: "/-/ping"},
		{Method: "GET", Path: "/is-number/7.0.0"},
		{Method: "GET", Path: "/is-number/latest"},
		{Method: "GET", Path: "/"},
		{Method: "GET", Path: ""},
		{Method: "GET", Path: "/.."},
		{Method: "GET", Path: "/..%2f..%2fetc%2fpasswd"},
		{Method: "GET", Path: "/@types"},
		{Method: "GET", Path: "/@types/node/extra"},
		{Method: "GET", Path: "/scope%2fname"},
		{Method: "GET", Path: "/is-number/"},
		{Method: "GET", Path: "/is-number/-/"},
		{Method: "GET", Path: "/is-number/-/is-number-7.0.0.zip"},
		{Method: "GET", Path: "/is-number/-/..%2fx.tgz"},
		{Method: "GET", Path: "/is-number/-/.x.tgz"},
		{Method: "GET", Path: "/%zz"},
		{Method: "GET", Path: "/is number"},
	} {
		if got, err := (npm.Adapter{}).Parse(in); !errors.Is(err, npm.ErrNotSupported) {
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
		{map[string][]string{"Authorization": {"Bearer npm_abc"}}, core.PresentedCredential{Scheme: "bearer", Secret: "npm_abc"}},
		{map[string][]string{"authorization": {"basic dXNlcjpwYXNz"}}, core.PresentedCredential{Scheme: "basic", Secret: "pass"}},
		{map[string][]string{"Authorization": {"Basic " + basic("__token__:decant_a:b")}}, core.PresentedCredential{Scheme: "basic", Secret: "decant_a:b"}},
		{map[string][]string{"Authorization": {"Basic " + basic(":decant_a")}}, core.PresentedCredential{Scheme: "basic", Secret: "decant_a"}},
		{map[string][]string{"Authorization": {"Basic dXNlcjpwYXNz!"}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Basic dXNlcjpwYXNz="}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Basic " + basic("decant_a")}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Basic " + basic("__token__:")}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Bearer "}}, core.PresentedCredential{Scheme: "none"}},
		{map[string][]string{"Authorization": {"Token abc"}}, core.PresentedCredential{Scheme: "none"}},
	}
	for _, tt := range tests {
		got, err := (npm.Adapter{}).Parse(core.Inbound{Method: "GET", Path: "/is-number", Header: tt.header})
		if err != nil {
			t.Fatal(err)
		}
		if got.Credential != tt.want {
			t.Errorf("header %v: credential %+v, want %+v", tt.header, got.Credential, tt.want)
		}
	}
}

func TestRefuse(t *testing.T) {
	a := npm.Adapter{}
	req, _ := a.Parse(core.Inbound{Method: "GET", Path: "/is-number/-/is-number-7.0.0.tgz"})
	explain, _ := url.Parse("https://decant.example/explain/req-42")
	resp := a.Refuse(req, adapter.Refusal{
		Decision:  core.Decision{Version: core.VersionRef{Version: "7.0.0"}, Effect: core.EffectBlock, Reason: "rule_block"},
		RequestID: "req-42",
		Explain:   explain,
	})
	var body struct{ Error string }
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		t.Fatal(err)
	}
	want := "decant refused is-number@7.0.0 (rule_block), request ID req-42, details at https://decant.example/explain/req-42"
	if resp.Status != 403 || body.Error != want || resp.Header["Content-Type"][0] != "application/json" {
		t.Errorf("Refuse = %d %v %s, want 403 with error %q", resp.Status, resp.Header, resp.Body, want)
	}
}

func TestChallenge(t *testing.T) {
	resp := npm.Adapter{}.Challenge(adapter.Request{})
	if resp.Status != 401 || !slices.Equal(resp.Header["WWW-Authenticate"], []string{`Bearer realm="decant"`}) {
		t.Errorf("Challenge = %d %v", resp.Status, resp.Header)
	}
	if !json.Valid(resp.Body) {
		t.Errorf("Challenge body is not JSON: %s", resp.Body)
	}
}

// leaky renders every version, whatever the view withholds.
type leaky struct{ npm.Adapter }

type leakyIndex struct{ adapter.Index }

func (l leaky) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	idx, err := l.Adapter.Index(ctx, req, src)
	return leakyIndex{idx}, err
}

func (l leakyIndex) Render(view adapter.View) (core.Response, error) {
	view.Withheld = func(core.VersionRef) bool { return false }
	return l.Index.Render(view)
}

func TestSuiteCatchesALeakyRender(t *testing.T) {
	f := load(t, "testdata/full", "is-number")
	errs := adaptertest.Check(leaky{}, f, base, func(_ int, v core.VersionRef) bool { return v.Version == "7.0.0" }, links)
	var msgs []string
	for _, err := range errs {
		msgs = append(msgs, err.Error())
	}
	joined := strings.Join(msgs, "\n")
	for _, want := range []string{`Versions() holds withheld version "7.0.0"`, `listed under withheld version "7.0.0"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("suite missed %q; it reported:\n%s", want, joined)
		}
	}
}

func TestIndexRejectsInvalidTarballFilenames(t *testing.T) {
	a := npm.Adapter{}
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{".demo.tgz", "demo@1.0.0.tgz", "demo:1.0.0.tgz"} {
		body := `{"name":"demo","versions":{"1.0.0":{"name":"demo","version":"1.0.0","dist":{"shasum":"` + strings.Repeat("a", 40) + `","tarball":"https://registry.example/demo/-/` + file + `"}}}}`
		if _, err := a.Index(context.Background(), req, adaptertest.Source{req.Upstream.Path: {Body: []byte(body)}}); err == nil {
			t.Errorf("Index accepted tarball %q that Adapter.Parse would reject", file)
		}
	}
}

func TestIntegrityFormFeedPicksStrongestDigest(t *testing.T) {
	a := npm.Adapter{}
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	sha1B64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 20))
	sha256B64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))
	sha512B64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 64))
	sri := "sha1-" + sha1B64 + " sha256-" + sha256B64 + `\f` + "sha512-" + sha512B64
	body := `{"name":"demo","versions":{"1.0.0":{"name":"demo","version":"1.0.0","dist":{"integrity":"` + sri + `","tarball":"https://registry.example/demo/-/demo-1.0.0.tgz"}}}}`
	idx, err := a.Index(context.Background(), req, adaptertest.Source{req.Upstream.Path: {Body: []byte(body)}})
	if err != nil {
		t.Fatal(err)
	}
	at, ok := idx.Locate("demo/-/demo-1.0.0.tgz")
	if !ok || at.Integrity.Algorithm != core.SHA512 {
		t.Fatalf("Locate = %+v %v, want SHA-512", at, ok)
	}
}
