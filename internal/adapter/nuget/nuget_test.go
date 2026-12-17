// SPDX-License-Identifier: AGPL-3.0-or-later

package nuget_test

import (
	"context"
	"encoding/base64"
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
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

var base = &url.URL{Scheme: "http", Host: "gateway.test", Path: "/nuget-public/"}

const nugetOrg = "https://api.nuget.org/"

// read loads one document that scripts/record-nuget-fixtures wrote under dir at its upstream path.
func read(t testing.TB, dir, path string) adapter.RawDocument {
	t.Helper()
	file := filepath.Join(dir, filepath.FromSlash(path))
	body, err := os.ReadFile(file)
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

// load reads what scripts/record-nuget-fixtures wrote to dir for id: the version list, and each
// registration leaf of the package with the catalog leaf it names, found with encoding/json.
func load(t testing.TB, dir, id string) adaptertest.Fixture {
	t.Helper()
	f := adaptertest.Fixture{
		Name:    id,
		Request: core.Inbound{Method: "GET", Path: "/v3-flatcontainer/" + id + "/index.json"},
		Doc:     read(t, dir, "v3-flatcontainer/"+id+"/index.json"),
		Others:  adaptertest.Source{},
	}
	leaves, err := filepath.Glob(filepath.Join(dir, "v3", "registration5-gz-semver2", id, "*.json"))
	if err != nil || len(leaves) == 0 {
		t.Fatalf("no registration leaves for %s in %s (err %v)", id, dir, err)
	}
	for _, file := range leaves {
		path := "v3/registration5-gz-semver2/" + id + "/" + filepath.Base(file)
		leaf := read(t, dir, path)
		f.Others[path] = leaf
		catalog := strings.TrimPrefix(catalogEntry(t, leaf.Body), nugetOrg)
		f.Others[catalog] = read(t, dir, catalog)
	}
	return f
}

func catalogEntry(t testing.TB, leaf []byte) string {
	t.Helper()
	var reg struct{ CatalogEntry string }
	if err := json.Unmarshal(leaf, &reg); err != nil || !strings.HasPrefix(reg.CatalogEntry, nugetOrg) {
		t.Fatalf("registration leaf: catalogEntry %q, err %v", reg.CatalogEntry, err)
	}
	return reg.CatalogEntry
}

// listed reads a version list with encoding/json, independently of the adapter.
func listed(t testing.TB, body []byte) []string {
	t.Helper()
	var doc struct{ Versions []string }
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Versions
}

// links builds the URL dotnet 11.0.100 requests for each version of a rendered list: the
// PackageBaseAddress, then "<id>/<version>/<id>.<version>.nupkg", lowercased.
func links(id string) adaptertest.Links {
	return func(body []byte) (map[string]core.VersionRef, error) {
		var doc struct{ Versions []string }
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, err
		}
		out := map[string]core.VersionRef{}
		for _, v := range doc.Versions {
			lv := strings.ToLower(v)
			out[base.String()+"v3-flatcontainer/"+id+"/"+lv+"/"+id+"."+lv+".nupkg"] = core.VersionRef{Version: v}
		}
		return out, nil
	}
}

var fixtures = []string{"newtonsoft.json", "polly", "awssdk.core"}

func TestConformance(t *testing.T) {
	for _, id := range fixtures {
		f := load(t, "testdata", id)
		t.Run(id, func(t *testing.T) { adaptertest.Run(t, nuget.Adapter{}, f, base, links(id)) })
	}
}

// recording is a Source that lists the paths read, in order.
type recording struct {
	adaptertest.Source
	paths *[]string
}

func (r recording) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	*r.paths = append(*r.paths, ref.Path)
	return r.Source.Read(ctx, ref)
}

func source(f adaptertest.Fixture) adaptertest.Source {
	src := adaptertest.Source{"v3-flatcontainer/" + f.Name + "/index.json": f.Doc}
	for k, d := range f.Others {
		src[k] = d
	}
	return src
}

func parse(t testing.TB, path string) adapter.Request {
	t.Helper()
	req, err := nuget.Adapter{}.Parse(core.Inbound{Method: "GET", Path: path})
	if err != nil {
		t.Fatalf("Parse(%s): %v", path, err)
	}
	return req
}

// TestLocate locates every recorded version's .nupkg and expects 3 reads in order, the file's
// path in the flat container, and the catalog leaf's packageHash, read with encoding/json.
func TestLocate(t *testing.T) {
	for _, id := range fixtures {
		f := load(t, "testdata", id)
		for _, v := range listed(t, f.Doc.Body) {
			path := "v3-flatcontainer/" + id + "/" + v + "/" + id + "." + v + ".nupkg"
			req := parse(t, path)
			var reads []string
			idx, err := nuget.Adapter{}.Index(context.Background(), req, recording{source(f), &reads})
			if err != nil {
				t.Fatalf("%s: Index: %v", path, err)
			}
			leaf := "v3/registration5-gz-semver2/" + id + "/" + v + ".json"
			catalog := strings.TrimPrefix(catalogEntry(t, f.Others[leaf].Body), nugetOrg)
			if want := []string{"v3-flatcontainer/" + id + "/index.json", leaf, catalog}; !slices.Equal(reads, want) {
				t.Errorf("%s: reads %v, want %v", path, reads, want)
			}
			var cat struct{ PackageHash string }
			if err := json.Unmarshal(f.Others[catalog].Body, &cat); err != nil {
				t.Fatal(err)
			}
			digest, _ := base64.StdEncoding.DecodeString(cat.PackageHash)
			at, ok := idx.Locate(req.Artifact)
			want := adapter.Located{
				Version:   core.VersionRef{Version: v},
				Source:    core.UpstreamRef{Path: path},
				Integrity: core.Integrity{Algorithm: core.SHA512, Digest: digest},
			}
			if !ok || !reflect.DeepEqual(at, want) || len(digest) != 64 {
				t.Errorf("%s: Locate = %+v, %v; want %+v", path, at, ok, want)
			}
			if _, ok := idx.Locate(core.ArtifactKey(id + "/0.0.1/" + id + ".0.0.1.nupkg")); ok {
				t.Errorf("%s: the index locates a file it was not asked for", path)
			}
		}
	}
}

// TestLocateUnlisted asks for a version the list does not name. Index reads the list alone and
// locates nothing, so the gateway rechecks the list instead of asking upstream for the leaves.
func TestLocateUnlisted(t *testing.T) {
	f := load(t, "testdata", "polly")
	req := parse(t, "v3-flatcontainer/polly/8.8.1/polly.8.8.1.nupkg")
	var reads []string
	idx, err := nuget.Adapter{}.Index(context.Background(), req, recording{source(f), &reads})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := idx.Locate(req.Artifact); ok || !slices.Equal(reads, []string{"v3-flatcontainer/polly/index.json"}) {
		t.Errorf("Locate found %v after reads %v, want nothing after the version list alone", ok, reads)
	}
}

func TestIndexMetadataReadsTheList(t *testing.T) {
	f := load(t, "testdata", "newtonsoft.json")
	var reads []string
	idx, err := nuget.Adapter{}.Index(context.Background(), parse(t, "v3-flatcontainer/Newtonsoft.Json/index.json"), recording{source(f), &reads})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reads, []string{"v3-flatcontainer/newtonsoft.json/index.json"}) {
		t.Errorf("reads %v, want the version list alone", reads)
	}
	if got := len(idx.Versions()); got != 6 {
		t.Errorf("%d versions, want 6", got)
	}
}

// synthetic is a source for package "pkg" whose list names list, whose registration leaf for
// version v is leaf, and whose catalog leaf at catalog/pkg.<v>.json is cat.
func synthetic(list, v, leaf, cat string) adaptertest.Source {
	return adaptertest.Source{
		"v3-flatcontainer/pkg/index.json":                {Body: []byte(list)},
		"v3/registration5-gz-semver2/pkg/" + v + ".json": {Body: []byte(leaf)},
		"catalog/pkg." + v + ".json":                     {Body: []byte(cat)},
	}
}

const hash = "DX1RPf+mkp7jnliqBCFfxeehno4k3QkmOHYlATaL1ktkBGEdCrT6OfjgN2M96+m0XzNFSFDyod3jKGQl35f9Kw=="

func leafDoc(self, catalog string) string {
	return fmt.Sprintf(`{"@id":%q,"catalogEntry":%q}`, self, catalog)
}

func catDoc(id, version, alg, h string) string {
	return fmt.Sprintf(`{"id":%q,"version":%q,"packageHashAlgorithm":%q,"packageHash":%q}`, id, version, alg, h)
}

// TestIndexLeaves checks how Index reads the two leaves. The catalog leaf is read by its path
// below the base that the registration leaf's own URL shows, which need not be the host's root.
func TestIndexLeaves(t *testing.T) {
	const self = "https://mirror.test/nuget/v3/registration5-gz-semver2/pkg/1.0.0-beta.json"
	const cat = "https://mirror.test/nuget/catalog/pkg.1.0.0-beta.json"
	list := `{"versions":["1.0.0-beta"]}`
	for _, tt := range []struct {
		name, leaf, cat string
		ok              bool
	}{
		{"valid", leafDoc(self, cat), catDoc("Pkg", "1.0.0-Beta+build", "SHA512", hash), true},
		{"four-part zero", leafDoc(self, cat), catDoc("pkg", "1.0.0.0-BETA", "sha512", hash), true},
		{"other host", leafDoc(self, "https://other.test/nuget/catalog/pkg.1.0.0-beta.json"), catDoc("pkg", "1.0.0-beta", "SHA512", hash), false},
		{"outside the base", leafDoc(self, "https://mirror.test/catalog/pkg.1.0.0-beta.json"), catDoc("pkg", "1.0.0-beta", "SHA512", hash), false},
		{"query", leafDoc(self, cat+"?x=1"), catDoc("pkg", "1.0.0-beta", "SHA512", hash), false},
		{"@id not its own path", leafDoc("https://mirror.test/nuget/elsewhere.json", cat), catDoc("pkg", "1.0.0-beta", "SHA512", hash), false},
		{"relative @id", leafDoc("v3/registration5-gz-semver2/pkg/1.0.0-beta.json", cat), catDoc("pkg", "1.0.0-beta", "SHA512", hash), false},
		{"other package", leafDoc(self, cat), catDoc("other", "1.0.0-beta", "SHA512", hash), false},
		{"other version", leafDoc(self, cat), catDoc("pkg", "1.0.0", "SHA512", hash), false},
		{"SHA256", leafDoc(self, cat), catDoc("pkg", "1.0.0-beta", "SHA256", hash), false},
		{"short digest", leafDoc(self, cat), catDoc("pkg", "1.0.0-beta", "SHA512", "AAAA"), false},
		{"no digest", leafDoc(self, cat), catDoc("pkg", "1.0.0-beta", "SHA512", ""), false},
		{"not JSON", "<html>", catDoc("pkg", "1.0.0-beta", "SHA512", hash), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := parse(t, "v3-flatcontainer/pkg/1.0.0-beta/pkg.1.0.0-beta.nupkg")
			idx, err := nuget.Adapter{}.Index(context.Background(), req, synthetic(list, "1.0.0-beta", tt.leaf, tt.cat))
			if !tt.ok {
				if err == nil {
					t.Error("Index succeeded, want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			at, ok := idx.Locate(req.Artifact)
			if !ok || at.Version.Version != "1.0.0-beta" || at.Integrity.Algorithm != core.SHA512 || base64.StdEncoding.EncodeToString(at.Integrity.Digest) != hash {
				t.Errorf("Locate = %+v, %v", at, ok)
			}
		})
	}
}

// TestIndexMissingLeaf answers a registration leaf that upstream does not have with the read's
// own error, so the gateway can tell a missing file from a broken document.
func TestIndexMissingLeaf(t *testing.T) {
	req := parse(t, "v3-flatcontainer/pkg/1.0.0/pkg.1.0.0.nupkg")
	src := adaptertest.Source{"v3-flatcontainer/pkg/index.json": {Body: []byte(`{"versions":["1.0.0"]}`)}}
	var reads []string
	if _, err := (nuget.Adapter{}).Index(context.Background(), req, recording{src, &reads}); err == nil {
		t.Fatal("Index succeeded without the registration leaf")
	}
	if !slices.Equal(reads, []string{"v3-flatcontainer/pkg/index.json", "v3/registration5-gz-semver2/pkg/1.0.0.json"}) {
		t.Errorf("reads %v", reads)
	}
}

func render(t *testing.T, idx adapter.Index, withheld ...string) []byte {
	t.Helper()
	resp, err := idx.Render(adapter.View{Base: base, Withheld: func(v core.VersionRef) bool { return slices.Contains(withheld, v.Version) }})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || !slices.Equal(resp.Header["Content-Type"], []string{"application/json"}) {
		t.Errorf("Render: status %d, header %v", resp.Status, resp.Header)
	}
	return resp.Body
}

func metadataIndex(t *testing.T, list string) adapter.Index {
	t.Helper()
	idx, err := nuget.Adapter{}.Index(context.Background(), parse(t, "v3-flatcontainer/pkg/index.json"),
		adaptertest.Source{"v3-flatcontainer/pkg/index.json": {Body: []byte(list)}})
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

// TestRenderNormalizedForm renders a list whose versions are not all in the form the flat
// container writes. Each is written normalized and lowercased, because upstream answers 404 for a
// package URL in any other form, and a version NuGet does not parse is left out.
func TestRenderNormalizedForm(t *testing.T) {
	idx := metadataIndex(t, `{"versions":["13.0.3.0","1.0","01.2.3","1.0.0-Beta","2.0.0+build.5","1.0.0","3.0.0.1-Preview","not a version","1.2.3.4.5","1.0.*"]}`)
	want := []string{"13.0.3", "1.0.0", "1.2.3", "1.0.0-beta", "2.0.0", "3.0.0.1-preview"}
	var got []string
	for _, v := range idx.Versions() {
		got = append(got, v.Version)
	}
	if !slices.Equal(got, want) {
		t.Errorf("Versions() = %v, want %v", got, want)
	}
	body := render(t, idx, "1.2.3")
	if string(body) != `{"versions":["13.0.3","1.0.0","1.0.0-beta","2.0.0","3.0.0.1-preview"]}` {
		t.Errorf("Render = %s", body)
	}
	for _, v := range listed(t, body) {
		if req := parse(t, "v3-flatcontainer/pkg/"+v+"/pkg."+v+".nupkg"); req.Kind != adapter.Artifact {
			t.Errorf("%s: kind %d", v, req.Kind)
		}
	}
}

func TestRenderEveryVersionWithheld(t *testing.T) {
	idx := metadataIndex(t, `{"versions":["1.0.0","2.0.0"]}`)
	if body := render(t, idx, "1.0.0", "2.0.0"); string(body) != `{"versions":[]}` {
		t.Errorf("Render = %s, want an empty list", body)
	}
}

func TestRenderNeedsWithheld(t *testing.T) {
	idx := metadataIndex(t, `{"versions":["1.0.0"]}`)
	if _, err := idx.Render(adapter.View{Base: base}); err == nil {
		t.Error("Render without View.Withheld succeeded")
	}
}

func TestIndexRejectsList(t *testing.T) {
	for _, list := range []string{`{}`, `{"versions":"1.0.0"}`, `[]`, `<html>`} {
		req := parse(t, "v3-flatcontainer/pkg/index.json")
		if _, err := (nuget.Adapter{}).Index(context.Background(), req, adaptertest.Source{"v3-flatcontainer/pkg/index.json": {Body: []byte(list)}}); err == nil {
			t.Errorf("Index(%s) succeeded", list)
		}
	}
}

func TestParse(t *testing.T) {
	const cyrillic = "cоstura.fody" // "costura.fody" with a Cyrillic o, as OSV's MAL- records name one
	for _, tt := range []struct {
		path string
		want adapter.Request
	}{
		{"/v3/index.json", adapter.Request{Kind: adapter.Plumbing}},
		{"v3/vulnerabilities/index.json", adapter.Request{Kind: adapter.AdvisoryFeed, Variant: "feed-index"}},
		{"v3/vulnerabilities/decant.json", adapter.Request{Kind: adapter.AdvisoryFeed, Variant: "feed-page"}},
		{"v3-flatcontainer/Newtonsoft.Json/index.json", adapter.Request{
			Kind: adapter.Metadata, Package: core.PackageRef{Ecosystem: core.NuGet, Name: "newtonsoft.json"},
			Upstream: core.UpstreamRef{Path: "v3-flatcontainer/newtonsoft.json/index.json"},
		}},
		{"/v3-flatcontainer/Newtonsoft.Json/13.0.3/Newtonsoft.Json.13.0.3.nupkg", adapter.Request{
			Kind: adapter.Artifact, Package: core.PackageRef{Ecosystem: core.NuGet, Name: "newtonsoft.json"},
			Artifact: "newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg",
			Upstream: core.UpstreamRef{Path: "v3/registration5-gz-semver2/newtonsoft.json/13.0.3.json"},
		}},
		{"v3-flatcontainer/awssdk.core/3.0.0.1-Preview/awssdk.core.3.0.0.1-preview.nupkg", adapter.Request{
			Kind: adapter.Artifact, Package: core.PackageRef{Ecosystem: core.NuGet, Name: "awssdk.core"},
			Artifact: "awssdk.core/3.0.0.1-preview/awssdk.core.3.0.0.1-preview.nupkg",
			Upstream: core.UpstreamRef{Path: "v3/registration5-gz-semver2/awssdk.core/3.0.0.1-preview.json"},
		}},
		{"v3-flatcontainer/C%D0%BEstura.Fody/index.json", adapter.Request{
			Kind: adapter.Metadata, Package: core.PackageRef{Ecosystem: core.NuGet, Name: cyrillic},
			Upstream: core.UpstreamRef{Path: "v3-flatcontainer/c%D0%BEstura.fody/index.json"},
		}},
	} {
		got, err := nuget.Adapter{}.Parse(core.Inbound{Method: "GET", Path: tt.path})
		tt.want.Credential = core.PresentedCredential{Scheme: "none"}
		if err != nil || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("Parse(%s) = %+v, %v\nwant %+v", tt.path, got, err, tt.want)
		}
	}
}

func TestParseNotSupported(t *testing.T) {
	for _, path := range []string{
		"v3/vulnerabilities/other.json",
		"v3/registration5-gz-semver2/polly/index.json",
		"v3/catalog0/index.json",
		"query?q=polly",
		"v3-flatcontainer/polly",
		"v3-flatcontainer/polly/8.8.0",
		"v3-flatcontainer/polly/8.8.0/polly.nuspec",
		"v3-flatcontainer/polly/8.8.0/polly.8.8.0.nupkg.sha512",
		"v3-flatcontainer/polly/8.8.0/other.8.8.0.nupkg",
		"v3-flatcontainer/polly/8.8.0/polly.8.8.1.nupkg",
		"v3-flatcontainer/polly/8.8.0.0/polly.8.8.0.0.nupkg",
		"v3-flatcontainer/polly/08.8.0/polly.08.8.0.nupkg",
		"v3-flatcontainer/polly/8.8.0+build/polly.8.8.0+build.nupkg",
		"v3-flatcontainer/polly/1.0.*/polly.1.0.*.nupkg",
		"v3-flatcontainer/polly/8.8.0/polly.8.8.0.nupkg/extra",
		"v3-flatcontainer/../index.json",
		"v3-flatcontainer/a..b/index.json",
		"v3-flatcontainer/-polly/index.json",
		"v3-flatcontainer/po%2Fly/index.json",
		"v3-flatcontainer//index.json",
		"v3-flatcontainer/po%zzly/index.json",
	} {
		if req, err := (nuget.Adapter{}).Parse(core.Inbound{Method: "GET", Path: path}); !errors.Is(err, nuget.ErrNotSupported) {
			t.Errorf("Parse(%s) = %+v, %v; want ErrNotSupported", path, req, err)
		}
	}
	if _, err := (nuget.Adapter{}).Parse(core.Inbound{Method: "PUT", Path: "v3-flatcontainer/polly/index.json"}); !errors.Is(err, nuget.ErrNotSupported) {
		t.Errorf("Parse(PUT) = %v", err)
	}
}

// TestParseCredential reads the token from every kind of request, the repository documents
// included, because the gateway identifies the consumer before it serves any of them.
func TestParseCredential(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ci:decant_token"))
	for _, tt := range []struct {
		header string
		want   core.PresentedCredential
	}{
		{basic, core.PresentedCredential{Scheme: "basic", Secret: "decant_token"}},
		{"Bearer decant_token", core.PresentedCredential{Scheme: "bearer", Secret: "decant_token"}},
		{"", core.PresentedCredential{Scheme: "none"}},
		{"Basic " + base64.StdEncoding.EncodeToString([]byte("ci:")), core.PresentedCredential{Scheme: "none"}},
		{"Basic not-base64!", core.PresentedCredential{Scheme: "none"}},
	} {
		for _, path := range []string{"v3/index.json", "v3/vulnerabilities/index.json", "v3/vulnerabilities/decant.json",
			"v3-flatcontainer/polly/index.json", "v3-flatcontainer/polly/8.8.0/polly.8.8.0.nupkg"} {
			in := core.Inbound{Method: "GET", Path: path, Header: map[string][]string{}}
			if tt.header != "" {
				in.Header["authorization"] = []string{tt.header}
			}
			req, err := nuget.Adapter{}.Parse(in)
			if err != nil || req.Credential != tt.want {
				t.Errorf("%s with %q: credential %+v, %v; want %+v", path, tt.header, req.Credential, err, tt.want)
			}
		}
	}
}

// TestServiceIndex expects exactly the two resources restore needs, each under the base, and
// expects every document they lead to to parse back to its kind.
func TestServiceIndex(t *testing.T) {
	resp := nuget.Adapter{}.RenderPlumbing(parse(t, "v3/index.json"), base)
	if resp.Status != 200 || !slices.Equal(resp.Header["Content-Type"], []string{"application/json"}) {
		t.Errorf("status %d, header %v", resp.Status, resp.Header)
	}
	var doc struct {
		Version   string
		Resources []map[string]string
	}
	dec := json.NewDecoder(strings.NewReader(string(resp.Body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	want := []map[string]string{
		{"@id": base.String() + "v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
		{"@id": base.String() + "v3/vulnerabilities/index.json", "@type": "VulnerabilityInfo/6.7.0"},
	}
	if doc.Version != "3.0.0" || !reflect.DeepEqual(doc.Resources, want) {
		t.Fatalf("service index %s", resp.Body)
	}
	rel := func(u string) string {
		t.Helper()
		path, ok := strings.CutPrefix(u, base.String())
		if !ok {
			t.Fatalf("%s is not under %s", u, base)
		}
		return path
	}
	if req := parse(t, rel(doc.Resources[0]["@id"])+"polly/index.json"); req.Kind != adapter.Metadata || req.Package.Name != "polly" {
		t.Errorf("PackageBaseAddress: version list parses as %+v", req)
	}
	if req := parse(t, rel(doc.Resources[0]["@id"])+"polly/8.8.0/polly.8.8.0.nupkg"); req.Kind != adapter.Artifact {
		t.Errorf("PackageBaseAddress: package parses as %+v", req)
	}
	feedReq := parse(t, rel(doc.Resources[1]["@id"]))
	if feedReq.Kind != adapter.AdvisoryFeed {
		t.Fatalf("VulnerabilityInfo parses as %+v", feedReq)
	}
	index := feedIndex(t, feedReq, adapter.Feed{Base: base, RequestID: "r1"})
	if req := parse(t, rel(index[0].ID)); req.Kind != adapter.AdvisoryFeed || req.Variant == feedReq.Variant {
		t.Errorf("the feed's page parses as %+v, want an AdvisoryFeed other than the index", req)
	}
}

func TestFeedRequest(t *testing.T) {
	a := nuget.Adapter{}
	for _, path := range []string{"v3-flatcontainer/newtonsoft.json/index.json", "v3-flatcontainer/c%D0%BEstura.fody/index.json"} {
		ref := core.UpstreamRef{Path: path}
		req, ok := a.FeedRequest(ref)
		if want := parse(t, path); !ok || !reflect.DeepEqual(req, want) || !reflect.DeepEqual(req.Upstream, ref) {
			t.Errorf("FeedRequest(%s) = %+v, %v; want %+v", path, req, ok, want)
		}
	}
	for _, ref := range []core.UpstreamRef{
		{Path: "v3/registration5-gz-semver2/newtonsoft.json/13.0.3.json"},
		{Path: "v3/catalog0/data/2023.03.08.07.46.17/newtonsoft.json.13.0.3.json"},
		{Path: "v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"},
		{Path: "v3-flatcontainer/Newtonsoft.Json/index.json"},
		{Path: "v3-flatcontainer/cоstura.fody/index.json"},
		{Path: "v3-flatcontainer/newtonsoft.json/index.json", Header: map[string][]string{"Accept": {"application/json"}}},
		{Path: "v3/index.json"},
		{Path: "v3/vulnerabilities/index.json"},
	} {
		if req, ok := a.FeedRequest(ref); ok {
			t.Errorf("FeedRequest(%+v) accepted it as %+v", ref, req)
		}
	}
}

func osv(id string) *url.URL {
	return &url.URL{Scheme: "https", Host: "osv.dev", Path: "/vulnerability/" + id}
}

func entry(name, version string, sev core.Severity, finding string) adapter.FeedEntry {
	return adapter.FeedEntry{
		Package: core.PackageRef{Ecosystem: core.NuGet, Name: name}, Version: core.VersionRef{Version: version},
		Severity: sev, Explain: osv(finding),
	}
}

type pageEntry struct {
	URL      string `json:"url"`
	Severity int    `json:"severity"`
	Versions string `json:"versions"`
}

func feedPage(t *testing.T, feed adapter.Feed) map[string][]pageEntry {
	t.Helper()
	resp, err := nuget.Adapter{}.RenderFeed(parse(t, "v3/vulnerabilities/decant.json"), feed)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || !slices.Equal(resp.Header["Content-Type"], []string{"application/json"}) {
		t.Errorf("status %d, header %v", resp.Status, resp.Header)
	}
	checkPage(t, resp.Body)
	var page map[string][]pageEntry
	if err := json.Unmarshal(resp.Body, &page); err != nil {
		t.Fatal(err)
	}
	return page
}

type indexEntry struct {
	Name    string  `json:"@name"`
	ID      string  `json:"@id"`
	Updated string  `json:"@updated"`
	Comment *string `json:"comment,omitempty"`
}

func feedIndex(t *testing.T, req adapter.Request, feed adapter.Feed) []indexEntry {
	t.Helper()
	resp, err := nuget.Adapter{}.RenderFeed(req, feed)
	if err != nil {
		t.Fatal(err)
	}
	checkIndex(t, resp.Body)
	var index []indexEntry
	if err := json.Unmarshal(resp.Body, &index); err != nil {
		t.Fatal(err)
	}
	return index
}

// TestRenderFeedPage expects the page to list exactly the versions the feed holds, each as an
// exact range under its lowercase id, with NuGet's severity and the entry's URL, newest first.
func TestRenderFeedPage(t *testing.T) {
	feed := adapter.Feed{Base: base, RequestID: "r1", Entries: []adapter.FeedEntry{
		entry("newtonsoft.json", "12.0.3", core.SeverityHigh, "GHSA-0001"),
		entry("newtonsoft.json", "13.0.1", core.SeverityMedium, "GHSA-0002"),
		entry("polly", "8.8.0", core.SeverityUnrated, "DECANT TEST/0003"),
		entry("awssdk.core", "3.0.0.1-preview", core.SeverityLow, "GHSA-0004"),
		entry("awssdk.core", "4.1.2", core.SeverityCritical, "GHSA-0005"),
	}}
	want := map[string][]pageEntry{
		"newtonsoft.json": {
			{"https://osv.dev/vulnerability/GHSA-0002", 1, "[13.0.1]"},
			{"https://osv.dev/vulnerability/GHSA-0001", 2, "[12.0.3]"},
		},
		"polly": {{"https://osv.dev/vulnerability/DECANT%20TEST%2F0003", -1, "[8.8.0]"}},
		"awssdk.core": {
			{"https://osv.dev/vulnerability/GHSA-0005", 3, "[4.1.2]"},
			{"https://osv.dev/vulnerability/GHSA-0004", 0, "[3.0.0.1-preview]"},
		},
	}
	feed.Entries[2].Explain = &url.URL{Scheme: "https", Host: "osv.dev", Path: "/vulnerability/DECANT TEST/0003", RawPath: "/vulnerability/DECANT%20TEST%2F0003"}
	if got := feedPage(t, feed); !reflect.DeepEqual(got, want) {
		t.Errorf("page %+v\nwant %+v", got, want)
	}
}

// TestRenderFeedEmpty renders a feed that warns about nothing as "{}". dotnet 11.0.100 reports
// NU1900 for the "[]" that the documentation gives.
func TestRenderFeedEmpty(t *testing.T) {
	resp, err := nuget.Adapter{}.RenderFeed(parse(t, "v3/vulnerabilities/decant.json"), adapter.Feed{Base: base, RequestID: "r1"})
	if err != nil || string(resp.Body) != "{}" {
		t.Errorf("RenderFeed = %s, %v; want {}", resp.Body, err)
	}
	if index := feedIndex(t, parse(t, "v3/vulnerabilities/index.json"), adapter.Feed{Base: base, RequestID: "r1"}); len(index) != 1 {
		t.Errorf("an empty feed's index names %d pages, want 1", len(index))
	}
}

// TestRenderFeedIndex expects one page, and "@updated" at the time of rendering, because the
// feed is decided anew on each request.
func TestRenderFeedIndex(t *testing.T) {
	before := time.Now().Truncate(time.Second)
	index := feedIndex(t, parse(t, "v3/vulnerabilities/index.json"), adapter.Feed{Base: base, RequestID: "r1"})
	after := time.Now()
	if len(index) != 1 || index[0].Name != "decant" || index[0].ID != base.String()+"v3/vulnerabilities/decant.json" {
		t.Fatalf("index %+v", index)
	}
	if updated, err := time.Parse(time.RFC3339, index[0].Updated); err != nil || updated.Before(before) || updated.After(after) {
		t.Errorf("@updated %q, want a time from %v to %v", index[0].Updated, before, after)
	}
}

func TestRenderFeedRejects(t *testing.T) {
	a := nuget.Adapter{}
	page := parse(t, "v3/vulnerabilities/decant.json")
	noURL := entry("polly", "8.8.0", core.SeverityHigh, "GHSA-0001")
	noURL.Explain = nil
	for _, tt := range []struct {
		name string
		req  adapter.Request
		feed adapter.Feed
	}{
		{"no URL", page, adapter.Feed{Base: base, Entries: []adapter.FeedEntry{noURL}}},
		{"bad version", page, adapter.Feed{Base: base, Entries: []adapter.FeedEntry{entry("polly", "1.0.*", core.SeverityHigh, "GHSA-0001")}}},
		{"not a feed request", parse(t, "v3-flatcontainer/polly/index.json"), adapter.Feed{Base: base}},
	} {
		if resp, err := a.RenderFeed(tt.req, tt.feed); err == nil {
			t.Errorf("%s: RenderFeed = %s", tt.name, resp.Body)
		}
	}
}

func TestRefuse(t *testing.T) {
	req := parse(t, "v3-flatcontainer/polly/8.8.0/polly.8.8.0.nupkg")
	resp := nuget.Adapter{}.Refuse(req, adapter.Refusal{
		Decision: core.Decision{
			Version: core.VersionRef{Version: "8.8.0"}, Effect: core.EffectBlock, Enforced: true, Reason: "malware",
			Findings: []core.Finding{{ID: "MAL-2026-4519"}, {ID: "GHSA-0001"}},
		},
		RequestID: "019af1c2d3e4",
	})
	var body struct{ Error string }
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		t.Fatal(err)
	}
	want := "decant refused polly 8.8.0 (malware: MAL-2026-4519, GHSA-0001), request ID 019af1c2d3e4"
	if resp.Status != 403 || body.Error != want || !slices.Equal(resp.Header["Content-Type"], []string{"application/json"}) {
		t.Errorf("Refuse = %d %v %s, want 403 with %q", resp.Status, resp.Header, resp.Body, want)
	}
}

func TestChallenge(t *testing.T) {
	resp := nuget.Adapter{}.Challenge(parse(t, "v3/index.json"))
	if resp.Status != 401 || !slices.Equal(resp.Header["WWW-Authenticate"], []string{`Basic realm="decant"`}) {
		t.Errorf("Challenge = %d %v", resp.Status, resp.Header)
	}
}
