// SPDX-License-Identifier: AGPL-3.0-or-later

package composer_test

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/composer"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// independentExpandP2 expands a Composer 2 p2 JSON document without calling any
// code from internal/adapter/composer, so an adapter expander bug cannot hide itself.
func independentExpandP2(body []byte, pkgName string) (map[string]any, []map[string]any, error) {
	var top map[string]any
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, nil, err
	}
	isMinified := top["minified"] == "composer/2.0"
	pkgsRaw, ok := top["packages"]
	if !ok {
		return nil, nil, errors.New("missing packages")
	}
	pkgsMap, ok := pkgsRaw.(map[string]any)
	if !ok {
		return top, nil, nil
	}
	var list []any
	for k, v := range pkgsMap {
		if strings.EqualFold(k, pkgName) {
			list, ok = v.([]any)
			if !ok {
				return nil, nil, fmt.Errorf("packages[%q] is not an array", k)
			}
			break
		}
	}
	var expanded []map[string]any
	var cur map[string]any
	for i, item := range list {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("version[%d] is not an object", i)
		}
		if !isMinified || cur == nil {
			cur = make(map[string]any, len(obj))
			for k, v := range obj {
				cur[k] = v
			}
		} else {
			next := make(map[string]any, len(cur)+len(obj))
			for k, v := range cur {
				next[k] = v
			}
			for k, v := range obj {
				if s, ok := v.(string); ok && s == "__unset" {
					delete(next, k)
				} else {
					next[k] = v
				}
			}
			cur = next
		}
		cp := make(map[string]any, len(cur))
		for k, v := range cur {
			cp[k] = v
		}
		expanded = append(expanded, cp)
	}
	return top, expanded, nil
}

// independentLinks implements adaptertest.Links using independentExpandP2 and asserts
// that no rendered version retains "source" or "dist.mirrors".
func independentLinks(pkgName string) adaptertest.Links {
	return func(body []byte) (map[string]core.VersionRef, error) {
		_, versions, err := independentExpandP2(body, pkgName)
		if err != nil {
			return nil, err
		}
		links := make(map[string]core.VersionRef, len(versions))
		for _, v := range versions {
			if _, hasSource := v["source"]; hasSource {
				return nil, fmt.Errorf("version %v still has source field", v["version"])
			}
			ver, _ := v["version"].(string)
			distRaw, hasDist := v["dist"]
			if !hasDist || distRaw == nil {
				continue
			}
			dist, ok := distRaw.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("version %q has non-object dist", ver)
			}
			if _, hasMirrors := dist["mirrors"]; hasMirrors {
				return nil, fmt.Errorf("version %q still has dist.mirrors", ver)
			}
			if u, ok := dist["url"].(string); ok && u != "" {
				links[u] = core.VersionRef{Version: ver}
			}
		}
		return links, nil
	}
}

type checkingSource struct {
	adaptertest.Source
	allow func(string) (string, bool)
}

func (s checkingSource) ArtifactSource(raw string) (string, bool) {
	return s.allow(raw)
}

func TestParse(t *testing.T) {
	a := composer.Adapter{}
	if a.Ecosystem() != core.Composer {
		t.Fatalf("Ecosystem() = %q, want composer", a.Ecosystem())
	}

	good := []struct {
		in   core.Inbound
		kind adapter.Kind
		pkg  string
		up   string
		art  core.ArtifactKey
	}{
		{
			in:   core.Inbound{Method: "GET", Path: "packages.json"},
			kind: adapter.PassThrough, up: "packages.json",
		},
		{
			in:   core.Inbound{Method: "HEAD", Path: "/packages.json"},
			kind: adapter.PassThrough, up: "packages.json",
		},
		{
			in:   core.Inbound{Method: "GET", Path: "p2/psr/log.json"},
			kind: adapter.Metadata, pkg: "psr/log", up: "p2/psr/log.json",
		},
		{
			in:   core.Inbound{Method: "GET", Path: "p2/PSR/Log.json"},
			kind: adapter.Metadata, pkg: "psr/log", up: "p2/psr/log.json",
		},
		{
			in:   core.Inbound{Method: "GET", Path: "dist/catfan/medoo/v1.7.4/54fbd8f509329c287600db05e10e4b3a7562b9d0.zip"},
			kind: adapter.Artifact, pkg: "catfan/medoo", up: "p2/catfan/medoo.json",
			art: "dist/catfan/medoo/v1.7.4/54fbd8f509329c287600db05e10e4b3a7562b9d0.zip",
		},
		{
			in:   core.Inbound{Method: "GET", Path: "dist/vendor/pkg/2.65.2+170606/ref123.tar"},
			kind: adapter.Artifact, pkg: "vendor/pkg", up: "p2/vendor/pkg.json",
			art: "dist/vendor/pkg/2.65.2+170606/ref123.tar",
		},
	}
	for _, tc := range good {
		req, err := a.Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%+v): %v", tc.in, err)
			continue
		}
		if req.Kind != tc.kind || req.Package.Name != tc.pkg || req.Upstream.Path != tc.up || req.Artifact != tc.art {
			t.Errorf("Parse(%+v) = %+v", tc.in, req)
		}
	}

	bad := []core.Inbound{
		{Method: "POST", Path: "packages.json"},
		{Method: "PUT", Path: "p2/psr/log.json"},
		{Method: "GET", Path: ""},
		{Method: "GET", Path: "p2/psr/log~dev.json"},
		{Method: "GET", Path: "p2/psr/log.txt"},
		{Method: "GET", Path: "p/psr/log$abc.json"},
		{Method: "GET", Path: "include/all$abc.json"},
		{Method: "GET", Path: "p2/../etc/passwd.json"},
		{Method: "GET", Path: "p2/psr/log/extra.json"},
		{Method: "GET", Path: "dist/psr/log/1.0.0/noext"},
		{Method: "GET", Path: "dist/psr/log/../abc.zip"},
		{Method: "GET", Path: "dist/psr/log/1.0.0/.zip"},
	}
	for _, in := range bad {
		if req, err := a.Parse(in); err == nil {
			t.Errorf("Parse(%+v) = %+v, want error", in, req)
		}
	}
}

func TestRenderPackagesJSON(t *testing.T) {
	a := composer.Adapter{}
	raw, err := os.ReadFile(filepath.Join("testdata", "packages.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Inject mirrors, non-empty packages, and relative URLs in security-advisories & filter.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["packages"] = map[string]any{"evil/pkg": map[string]any{"1.0.0": map[string]any{}}}
	doc["mirrors"] = []any{map[string]any{"dist-url": "https://mirror.example/%package%/%reference%.%type%", "preferred": true}}
	doc["includes"] = map[string]any{"include/all$abc.json": map[string]any{"sha1": "abc"}}
	doc["some-future-url"] = "https://elsewhere.example/%package%.json"
	doc["available-packages"] = []any{"psr/log"}
	doc["available-package-patterns"] = []any{"psr/*"}
	doc["infos"] = []any{map[string]any{"message": "hello", "versions": "*"}}
	doc["security-advisories"] = map[string]any{"metadata": true, "api-url": "/api/security-advisories/"}
	doc["filter"] = map[string]any{
		"metadata":    true,
		"lists":       map[string]any{"malware": map[string]any{"enabled": true}},
		"summary-url": "/lists/all/summary.json",
		"api-url":     "lists/api/",
	}
	modified, _ := json.Marshal(doc)

	base, _ := url.Parse("https://decant.example/composer/")
	upstream, _ := url.Parse("https://repo.packagist.org/")
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "packages.json"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.RenderPassThrough(req, base, upstream, adapter.RawDocument{
		Header: map[string][]string{"Last-Modified": {"Wed, 30 Dec 2026 00:00:00 GMT"}, "ETag": {`"up"`}},
		Body:   modified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || resp.Header["Content-Type"][0] != "application/json" {
		t.Fatalf("unexpected response header/status: %d %v", resp.Status, resp.Header)
	}
	if _, ok := resp.Header["Last-Modified"]; ok {
		t.Error("RenderPassThrough must not forward Last-Modified")
	}
	if _, ok := resp.Header["ETag"]; ok {
		t.Error("RenderPassThrough must not forward ETag")
	}

	var out map[string]any
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatal(err)
	}
	if out["metadata-url"] != "https://decant.example/composer/p2/%package%.json" {
		t.Errorf("metadata-url = %v", out["metadata-url"])
	}
	pkgs, ok := out["packages"].([]any)
	if !ok || len(pkgs) != 0 {
		t.Errorf("packages = %#v, want empty array []", out["packages"])
	}
	for _, removed := range []string{"mirrors", "providers-url", "providers-api", "providers", "metadata-changes-url", "search", "list", "notify-batch", "includes", "some-future-url"} {
		if _, exists := out[removed]; exists {
			t.Errorf("key %q was not removed from packages.json", removed)
		}
	}
	for _, kept := range []string{"available-packages", "available-package-patterns", "warning", "warning-versions", "infos"} {
		if !reflect.DeepEqual(out[kept], doc[kept]) {
			t.Errorf("key %q = %#v, want upstream's %#v", kept, out[kept], doc[kept])
		}
	}
	sa := out["security-advisories"].(map[string]any)
	if sa["api-url"] != "https://repo.packagist.org/api/security-advisories/" || sa["metadata"] != true {
		t.Errorf("security-advisories = %#v", sa)
	}
	flt := out["filter"].(map[string]any)
	if flt["summary-url"] != "https://repo.packagist.org/lists/all/summary.json" ||
		flt["api-url"] != "https://repo.packagist.org/lists/api/" || flt["metadata"] != true {
		t.Errorf("filter = %#v", flt)
	}
}

func TestConformanceRecordedFixtures(t *testing.T) {
	a := composer.Adapter{}
	base, _ := url.Parse("https://decant.example/composer/")
	fixtures := []string{
		"psr/log",
		"erusev/parsedown",
		"catfan/medoo",
		"symfony/polyfill-php72",
		"aws/aws-sdk-php",
	}
	for _, pkg := range fixtures {
		t.Run(pkg, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "p2", filepath.FromSlash(pkg)+".json"))
			if err != nil {
				t.Fatal(err)
			}
			f := adaptertest.Fixture{
				Name:    pkg,
				Request: core.Inbound{Method: "GET", Path: "p2/" + pkg + ".json"},
				Doc:     adapter.RawDocument{Body: raw},
			}
			adaptertest.Run(t, a, f, base, independentLinks(pkg))
		})
	}
}

func TestFirstMiddleAndTopLevelPreservation(t *testing.T) {
	a := composer.Adapter{}
	base, _ := url.Parse("https://decant.example/composer/")
	raw, err := os.ReadFile(filepath.Join("testdata", "p2", "erusev", "parsedown.json"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "p2/erusev/parsedown.json"})
	if err != nil {
		t.Fatal(err)
	}
	src := adaptertest.Source{req.Upstream.Path: {Body: raw}}
	idx, err := a.Index(context.Background(), req, src)
	if err != nil {
		t.Fatal(err)
	}
	all := idx.Versions()
	if len(all) < 5 {
		t.Fatalf("expected >=5 versions, got %d", len(all))
	}

	origTop, origExp, err := independentExpandP2(raw, "erusev/parsedown")
	if err != nil {
		t.Fatal(err)
	}
	origByVer := make(map[string]map[string]any, len(origExp))
	for _, v := range origExp {
		origByVer[v["version"].(string)] = v
	}

	// Remove first (newest) and a middle version.
	withheld := map[core.VersionRef]bool{
		all[0]:          true,
		all[len(all)/2]: true,
	}
	resp, err := idx.Render(adapter.View{
		Base:     base,
		Withheld: func(v core.VersionRef) bool { return withheld[v] },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := resp.Header["Last-Modified"]; ok {
		t.Error("p2 response must not include Last-Modified")
	}
	if _, ok := resp.Header["ETag"]; ok {
		t.Error("p2 response must not include upstream ETag")
	}

	gotTop, gotExp, err := independentExpandP2(resp.Body, "erusev/parsedown")
	if err != nil {
		t.Fatal(err)
	}
	// Every top-level key other than packages must be preserved unchanged.
	if !reflect.DeepEqual(gotTop["minified"], origTop["minified"]) {
		t.Errorf("minified changed: %v vs %v", gotTop["minified"], origTop["minified"])
	}
	if !reflect.DeepEqual(gotTop["security-advisories"], origTop["security-advisories"]) {
		t.Errorf("security-advisories changed: %v vs %v", gotTop["security-advisories"], origTop["security-advisories"])
	}
	if len(gotExp) != len(all)-2 {
		t.Fatalf("got %d versions, want %d", len(gotExp), len(all)-2)
	}
	// Verify every surviving version kept all inherited fields (name, description, require, etc.)
	// minus source and dist.mirrors, with dist.url rewritten to base.
	for _, gv := range gotExp {
		ver := gv["version"].(string)
		if withheld[core.VersionRef{Version: ver}] {
			t.Errorf("withheld version %q remained in rendered p2", ver)
		}
		if _, has := gv["source"]; has {
			t.Errorf("version %q still has source", ver)
		}
		ov := origByVer[ver]
		for k, wantVal := range ov {
			if k == "source" || k == "dist" {
				continue
			}
			if !reflect.DeepEqual(gv[k], wantVal) {
				t.Errorf("version %q field %q = %#v, want %#v", ver, k, gv[k], wantVal)
			}
		}
		dist := gv["dist"].(map[string]any)
		if !strings.HasPrefix(dist["url"].(string), base.String()+"dist/erusev/parsedown/") {
			t.Errorf("version %q dist.url = %q", ver, dist["url"])
		}
	}
}

func TestMetapackageUnsupportedHostMirrorsShasumAndRepublish(t *testing.T) {
	a := composer.Adapter{}
	base, _ := url.Parse("https://decant.example/composer/")
	shaBytes := sha1.Sum([]byte("archive-content"))
	validSHA := hex.EncodeToString(shaBytes[:])

	p2Doc := fmt.Sprintf(`{
  "minified": "composer/2.0",
  "filter": {"malware": []},
  "security-advisories": [{"advisoryId": "PKSA-1", "affectedVersions": "<1.0.0"}],
  "packages": {
    "acme/demo": [
      {
        "name": "acme/demo",
        "version": "2.0.0",
        "type": "metapackage",
        "require": {"psr/log": "^3.0"},
        "source": {"type": "git", "url": "https://evil.example/demo.git", "reference": "aaa"},
        "dist": {
          "type": "zip",
          "url": "https://untrusted.example/demo-2.0.0.zip",
          "reference": "aaa",
          "shasum": "",
          "mirrors": [{"url": "https://mirror.example/demo.zip", "preferred": true}]
        }
      },
      {
        "version": "1.9.0",
        "dist": "__unset"
      },
      {
        "version": "1.8.0",
        "dist": {
          "type": "tar",
          "url": "https://api.github.com/repos/acme/demo/tarball/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "reference": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "shasum": %q,
          "mirrors": [{"url": "https://mirror.example/demo.tar", "preferred": true}]
        }
      },
      {
        "version": "1.7.0",
        "type": "library",
        "dist": {
          "type": "zip",
          "url": "https://api.github.com/repos/acme/demo/zipball/cccccccccccccccccccccccccccccccccccccccc",
          "reference": "cccccccccccccccccccccccccccccccccccccccc",
          "shasum": ""
        }
      },
      {
        "version": "1.6.0",
        "dist": {
          "type": "zip",
          "url": "https://untrusted.example/demo-1.6.0.zip",
          "reference": "dddd",
          "shasum": ""
        }
      },
      {
        "version": "1.5.0",
        "dist": {
          "type": "zip",
          "url": "https://codeload.github.com/acme/demo/legacy.zip/eeee?token=secret",
          "reference": "eeee",
          "shasum": ""
        }
      },
      {
        "version": "1.4.0",
        "dist": "__unset"
      },
      {
        "version": "1.3.0",
        "dist": {
          "type": "zip",
          "url": "https://codeload.github.com/acme/demo/legacy.zip/ffff",
          "reference": "ffff",
          "shasum": "not-a-valid-sha1"
        }
      }
    ]
  }
}`, validSHA)

	req, err := a.Parse(core.Inbound{Method: "GET", Path: "p2/acme/demo.json"})
	if err != nil {
		t.Fatal(err)
	}
	src := checkingSource{
		Source: adaptertest.Source{req.Upstream.Path: {Body: []byte(p2Doc)}},
		allow: func(raw string) (string, bool) {
			if strings.Contains(raw, "?") {
				return "", false
			}
			if strings.HasPrefix(raw, "https://codeload.github.com/") {
				return raw, true
			}
			return "", false
		},
	}

	idx, err := a.Index(context.Background(), req, src)
	if err != nil {
		t.Fatal(err)
	}

	// Expected kept versions:
	// - 2.0.0 (metapackage, unsupported dist -> kept WITHOUT dist)
	// - 1.9.0 (metapackage, no dist -> kept WITHOUT dist)
	// - 1.8.0 (metapackage, valid github tarball + SHA-1 -> kept WITH rewritten dist)
	// - 1.7.0 (library, valid github zipball + empty shasum -> kept WITH rewritten dist)
	// Dropped:
	// - 1.6.0 (library, untrusted host)
	// - 1.5.0 (library, query string)
	// - 1.4.0 (library, no dist)
	// - 1.3.0 (library, malformed shasum)
	gotVersions := idx.Versions()
	wantVersions := []core.VersionRef{{Version: "2.0.0"}, {Version: "1.9.0"}, {Version: "1.8.0"}, {Version: "1.7.0"}}
	if !reflect.DeepEqual(gotVersions, wantVersions) {
		t.Fatalf("Versions() = %v, want %v", gotVersions, wantVersions)
	}

	resp, err := idx.Render(adapter.View{Base: base})
	if err != nil {
		t.Fatal(err)
	}
	top, exp, err := independentExpandP2(resp.Body, "acme/demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := top["filter"]; !ok {
		t.Error("top-level filter was dropped")
	}
	if len(exp) != 4 {
		t.Fatalf("expanded %d versions, want 4", len(exp))
	}
	// 2.0.0: metapackage, no dist, no source, require intact.
	if _, has := exp[0]["dist"]; has {
		t.Errorf("2.0.0 metapackage should have dist stripped: %#v", exp[0]["dist"])
	}
	if _, has := exp[0]["source"]; has {
		t.Error("2.0.0 still has source")
	}
	if !reflect.DeepEqual(exp[0]["require"], map[string]any{"psr/log": "^3.0"}) {
		t.Errorf("2.0.0 require changed: %#v", exp[0]["require"])
	}
	// 1.9.0: metapackage, no dist.
	if _, has := exp[1]["dist"]; has {
		t.Errorf("1.9.0 metapackage should have no dist")
	}
	// 1.8.0: metapackage with allowed GitHub tarball + SHA-1 + mirrors stripped.
	d18 := exp[2]["dist"].(map[string]any)
	if _, has := d18["mirrors"]; has {
		t.Error("1.8.0 still has dist.mirrors")
	}
	wantKey18 := core.ArtifactKey("dist/acme/demo/1.8.0/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.tar")
	if d18["url"] != base.String()+string(wantKey18) {
		t.Errorf("1.8.0 dist.url = %q", d18["url"])
	}
	loc18, ok := idx.Locate(wantKey18)
	if !ok {
		t.Fatal("Locate(1.8.0) failed")
	}
	if loc18.Source.Path != "https://codeload.github.com/acme/demo/legacy.tar.gz/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Errorf("1.8.0 mapped source = %q", loc18.Source.Path)
	}
	if loc18.Integrity.Algorithm != core.SHA1 || !bytes.Equal(loc18.Integrity.Digest, shaBytes[:]) {
		t.Errorf("1.8.0 integrity = %+v, want SHA1 %x", loc18.Integrity, shaBytes)
	}
	// 1.7.0: library with GitHub zipball + empty shasum -> LocalSHA256.
	wantKey17 := core.ArtifactKey("dist/acme/demo/1.7.0/cccccccccccccccccccccccccccccccccccccccc.zip")
	loc17, ok := idx.Locate(wantKey17)
	if !ok {
		t.Fatal("Locate(1.7.0) failed")
	}
	if loc17.Source.Path != "https://codeload.github.com/acme/demo/legacy.zip/cccccccccccccccccccccccccccccccccccccccc" {
		t.Errorf("1.7.0 mapped source = %q", loc17.Source.Path)
	}
	if loc17.Integrity.Algorithm != core.LocalSHA256 || len(loc17.Integrity.Digest) != 0 {
		t.Errorf("1.7.0 integrity = %+v, want LocalSHA256", loc17.Integrity)
	}

	// Republished tag pointing to a new reference MUST yield a distinct artifact key.
	repub := strings.ReplaceAll(p2Doc, "cccccccccccccccccccccccccccccccccccccccc", "9999999999999999999999999999999999999999")
	idx2, err := a.Index(context.Background(), req, checkingSource{
		Source: adaptertest.Source{req.Upstream.Path: {Body: []byte(repub)}},
		allow:  src.allow,
	})
	if err != nil {
		t.Fatal(err)
	}
	newKey17 := core.ArtifactKey("dist/acme/demo/1.7.0/9999999999999999999999999999999999999999.zip")
	if _, ok := idx2.Locate(wantKey17); ok {
		t.Error("republished p2 should no longer locate old reference key")
	}
	if loc, ok := idx2.Locate(newKey17); !ok || loc.Source.Path != "https://codeload.github.com/acme/demo/legacy.zip/9999999999999999999999999999999999999999" {
		t.Errorf("republished Locate = %+v, %v", loc, ok)
	}
}

// TestByteIdenticalVerification verifies determinism and byte-identical rendering across
// conformance views (none, every-third, all), newest-only, first-and-middle, and 20 random
// withheld sets from a fixed seed, with a fixed repository address.
func TestByteIdenticalVerification(t *testing.T) {
	a := composer.Adapter{}
	base, _ := url.Parse("https://decant.example/composer/")
	ctx := context.Background()

	fixtures := []string{
		"psr/log",
		"erusev/parsedown",
		"catfan/medoo",
		"symfony/polyfill-php72",
		"aws/aws-sdk-php",
	}

	for _, pkg := range fixtures {
		t.Run(pkg, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", "p2", filepath.FromSlash(pkg)+".json"))
			if err != nil {
				t.Fatal(err)
			}
			req, err := a.Parse(core.Inbound{Method: "GET", Path: "p2/" + pkg + ".json"})
			if err != nil {
				t.Fatal(err)
			}
			src := adaptertest.Source{req.Upstream.Path: {Body: raw}}
			idx, err := a.Index(ctx, req, src)
			if err != nil {
				t.Fatal(err)
			}
			all := idx.Versions()

			type viewCase struct {
				name     string
				withheld map[core.VersionRef]bool
			}
			cases := []viewCase{
				{name: "none", withheld: map[core.VersionRef]bool{}},
				{name: "every-third", withheld: func() map[core.VersionRef]bool {
					m := map[core.VersionRef]bool{}
					for i, v := range all {
						if i%3 == 0 {
							m[v] = true
						}
					}
					return m
				}()},
				{name: "all", withheld: func() map[core.VersionRef]bool {
					m := map[core.VersionRef]bool{}
					for _, v := range all {
						m[v] = true
					}
					return m
				}()},
				{name: "newest-only", withheld: func() map[core.VersionRef]bool {
					m := map[core.VersionRef]bool{}
					for i, v := range all {
						if i > 0 {
							m[v] = true
						}
					}
					return m
				}()},
				{name: "first-and-middle", withheld: func() map[core.VersionRef]bool {
					m := map[core.VersionRef]bool{}
					if len(all) > 0 {
						m[all[0]] = true
						m[all[len(all)/2]] = true
					}
					return m
				}()},
			}
			rng := rand.New(rand.NewPCG(42, 99))
			for r := range 20 {
				m := make(map[core.VersionRef]bool, len(all)/2)
				for _, v := range all {
					if rng.IntN(2) == 0 {
						m[v] = true
					}
				}
				cases = append(cases, viewCase{name: fmt.Sprintf("random-%02d", r), withheld: m})
			}

			for _, vc := range cases {
				view := adapter.View{
					Base:     base,
					Withheld: func(v core.VersionRef) bool { return vc.withheld[v] },
				}
				r1, err := idx.Render(view)
				if err != nil {
					t.Fatalf("%s: Render 1: %v", vc.name, err)
				}
				r2, err := idx.Render(view)
				if err != nil {
					t.Fatalf("%s: Render 2: %v", vc.name, err)
				}
				if !bytes.Equal(r1.Body, r2.Body) {
					t.Fatalf("%s: repeated Render bytes differ", vc.name)
				}
				fresh, err := a.Index(ctx, req, src)
				if err != nil {
					t.Fatalf("%s: fresh Index: %v", vc.name, err)
				}
				r3, err := fresh.Render(view)
				if err != nil {
					t.Fatalf("%s: fresh Render: %v", vc.name, err)
				}
				if !bytes.Equal(r1.Body, r3.Body) {
					t.Fatalf("%s: fresh Index+Render bytes differ", vc.name)
				}
				// Verify independent expander yields exact visible version set.
				_, exp, err := independentExpandP2(r1.Body, pkg)
				if err != nil {
					t.Fatalf("%s: independent expand: %v", vc.name, err)
				}
				wantCount := 0
				for _, v := range all {
					if !vc.withheld[v] {
						wantCount++
					}
				}
				if len(exp) != wantCount {
					t.Fatalf("%s: expanded %d versions, want %d", vc.name, len(exp), wantCount)
				}
			}
		})
	}
}

func TestP2EdgeCasesAndJSONValidation(t *testing.T) {
	a := composer.Adapter{}
	base, _ := url.Parse("https://decant.example/composer/")
	ctx := context.Background()
	req, err := a.Parse(core.Inbound{Method: "GET", Path: "p2/acme/edge.json"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. "minified":"composer/2.0" appearing AFTER "packages", escaped "__unset",
	// plus build-metadata version (2.65.2+170606) and >64 unique fields.
	var extraFields strings.Builder
	for i := range 70 {
		fmt.Fprintf(&extraFields, `,"x-f-%02d":%d`, i, i)
	}
	doc := fmt.Sprintf(`{
  "packages": {
    "acme/edge": [
      {
        "name": "acme/edge",
        "version": "2.65.2+170606",
        "type": "library",
        "source": {"type": "git", "url": "https://evil.example/edge.git", "reference": "aaa"},
        "dist": {"type": "zip", "url": "https://api.github.com/repos/acme/edge/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "shasum": "", "extra-html": "a<b&c>d"}%s
      },
      {
        "version": "1.0.0",
        "x-f-00": "\u005f_unset",
        "x-f-69": "__unset",
        "dist": {"type": "zip", "url": "https://api.github.com/repos/acme/edge/zipball/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "reference": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "shasum": ""}
      }
    ]
  },
  "minified": "composer/2.0"
}`, extraFields.String())

	idx, err := a.Index(ctx, req, adaptertest.Source{req.Upstream.Path: {Body: []byte(doc)}})
	if err != nil {
		t.Fatalf("Index(>64 fields, trailing minified): %v", err)
	}
	// Exercise both 1st linear Locate and 2nd+ map-backed Locate.
	k1 := core.ArtifactKey("dist/acme/edge/2.65.2+170606/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.zip")
	k2 := core.ArtifactKey("dist/acme/edge/1.0.0/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.zip")
	if loc, ok := idx.Locate(k1); !ok || loc.Version.Version != "2.65.2+170606" {
		t.Fatalf("1st Locate(%s) = %+v, %v", k1, loc, ok)
	}
	if loc, ok := idx.Locate(k2); !ok || loc.Version.Version != "1.0.0" {
		t.Fatalf("2nd Locate(%s) = %+v, %v", k2, loc, ok)
	}
	if loc, ok := idx.Locate(k1); !ok || loc.Version.Version != "2.65.2+170606" {
		t.Fatalf("3rd Locate(%s) = %+v, %v", k1, loc, ok)
	}
	resp, err := idx.Render(adapter.View{Base: base})
	if err != nil {
		t.Fatal(err)
	}
	_, exp, err := independentExpandP2(resp.Body, "acme/edge")
	if err != nil {
		t.Fatalf("independentExpandP2: %v", err)
	}
	if len(exp) != 2 {
		t.Fatalf("expanded %d versions, want 2", len(exp))
	}
	if _, has := exp[1]["x-f-00"]; has {
		t.Error("escaped __unset failed to remove x-f-00")
	}
	if _, has := exp[1]["x-f-69"]; has {
		t.Error("__unset failed to remove x-f-69 (>64 keys)")
	}
	if exp[1]["x-f-68"] != float64(68) {
		t.Errorf("x-f-68 = %#v, want 68", exp[1]["x-f-68"])
	}

	// 2. Duplicate keys in top-level, version, dist, and packages.json must be rejected.
	badDocs := []string{
		`{"packages":{},"packages":{}}`,
		`{"packages":{"acme/edge":[{"version":"1.0.0","version":"2.0.0","dist":{"type":"zip","url":"https://example.com/a.zip","reference":"a","shasum":""}}]}}`,
		`{"packages":{"acme/edge":[{"version":"1.0.0","dist":{"type":"zip","type":"tar","url":"https://example.com/a.zip","reference":"a","shasum":""}}]}}`,
		`{"packages":{}} trailing`,
	}
	for _, bad := range badDocs {
		if _, err := a.Index(ctx, req, adaptertest.Source{req.Upstream.Path: {Body: []byte(bad)}}); err == nil {
			t.Errorf("Index(%s) succeeded, want error", bad)
		}
	}
	pkgReq, _ := a.Parse(core.Inbound{Method: "GET", Path: "packages.json"})
	if _, err := a.RenderPassThrough(pkgReq, base, nil, adapter.RawDocument{Body: []byte(`{"warning":"a","warning":"b"}`)}); err == nil {
		t.Error("RenderPassThrough accepted duplicate keys, want error")
	}

	// 3. Ambiguous artifact key (conflicting source URL or conflicting integrity) must fail Locate.
	shaA := strings.Repeat("a", 40)
	shaB := strings.Repeat("b", 40)
	ambigCases := []struct {
		name string
		doc  string
	}{
		{
			name: "conflicting-source-url",
			doc: `{"packages":{"acme/edge":[
				{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/1111","reference":"1111","shasum":""}},
				{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/c/d/legacy.zip/1111","reference":"1111","shasum":""}}
			]}}`,
		},
		{
			name: "conflicting-integrity-algorithm",
			doc: fmt.Sprintf(`{"packages":{"acme/edge":[
				{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/1111","reference":"1111","shasum":""}},
				{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/1111","reference":"1111","shasum":%q}}
			]}}`, shaA),
		},
		{
			name: "conflicting-integrity-digest",
			doc: fmt.Sprintf(`{"packages":{"acme/edge":[
				{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/1111","reference":"1111","shasum":%q}},
				{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/1111","reference":"1111","shasum":%q}}
			]}}`, shaA, shaB),
		},
	}
	ak := core.ArtifactKey("dist/acme/edge/1.0.0/1111.zip")
	for _, tc := range ambigCases {
		t.Run(tc.name, func(t *testing.T) {
			aidx, err := a.Index(ctx, req, adaptertest.Source{req.Upstream.Path: {Body: []byte(tc.doc)}})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := aidx.Locate(ak); ok {
				t.Error("1st Locate returned true for ambiguous key")
			}
			if _, ok := aidx.Locate(ak); ok {
				t.Error("2nd Locate returned true for ambiguous key")
			}
		})
	}

	// 4. Case-insensitively colliding package keys must return an error, never panic.
	caseDup := `{"packages":{
		"acme/edge":[{"version":"1.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/1111","reference":"1111","shasum":""}}],
		"Acme/Edge":[{"version":"2.0.0","dist":{"type":"zip","url":"https://codeload.github.com/a/b/legacy.zip/2222","reference":"2222","shasum":""}}]
	}}`
	if _, err := a.Index(ctx, req, adaptertest.Source{req.Upstream.Path: {Body: []byte(caseDup)}}); err == nil {
		t.Error("Index accepted case-insensitively duplicate package keys, want error")
	}

	// 5. Minified p2 expansion bomb (many initial fields inherited across many empty deltas)
	// must be rejected cleanly before exhausting memory.
	var bomb strings.Builder
	bomb.WriteString(`{"minified":"composer/2.0","packages":{"acme/edge":[{"version":"1.0.0"`)
	for i := range 10000 {
		fmt.Fprintf(&bomb, `,"f%d":1`, i)
	}
	bomb.WriteByte('}')
	for range 10000 {
		bomb.WriteString(`,{}`)
	}
	bomb.WriteString(`]}}`)
	if _, err := a.Index(ctx, req, adaptertest.Source{req.Upstream.Path: {Body: []byte(bomb.String())}}); err == nil {
		t.Error("Index accepted minified p2 expansion bomb, want error")
	}
}
