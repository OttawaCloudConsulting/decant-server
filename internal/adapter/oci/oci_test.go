// SPDX-License-Identifier: AGPL-3.0-or-later

package oci_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/oci"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const (
	repo         = "registry"
	name         = "team/demo"
	base         = "v2/" + name + "/manifests/"
	amd          = "sha256:58450971d23287a78aee894227108f4c06bc9e526830a2679520258a53a0928f"
	arm          = "sha256:28f3821821c12ccf18b7460c43d255398af6c513eac5094ccc9a0ad4bfd99fb8"
	manifestType = "application/vnd.oci.image.manifest.v1+json"
	indexType    = "application/vnd.oci.image.index.v1+json"
)

func fixture(t testing.TB, file string) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func descriptor(t testing.TB, file, mediaType string) core.ImageDescriptor {
	t.Helper()
	body := fixture(t, file)
	return core.ImageDescriptor{Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(body)), Size: int64(len(body)), MediaType: mediaType}
}

func request(t testing.TB, ref string) adapter.Request {
	t.Helper()
	req, err := oci.ParseReference(name, ref)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestReference(t *testing.T) {
	for _, ref := range []string{"latest", "_Test.v1-0", strings.Repeat("a", 128), amd} {
		req := request(t, ref)
		if req.Kind != adapter.Artifact || req.Package != (core.PackageRef{Ecosystem: core.OCI, Name: name}) ||
			req.Upstream.Path != base+ref || string(req.Artifact) != name+"/manifests/"+ref {
			t.Errorf("parsed %q as %+v", ref, req)
		}
	}
	if _, err := oci.ParseReference("a.b-c__d/e--f", "v1"); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", "/team", "UPPER", "a//b", "a/../b", "a%2fb", "a___b", "a#b", "a:tag", "a?b", "a@host", strings.Repeat("x", 256)} {
		if _, err := oci.ParseReference(n, "v1"); err == nil {
			t.Errorf("accepted image %q", n)
		}
	}
	for _, ref := range []string{"", ".", "-v1", "a/b", "a?b", "../x", "v@" + amd, strings.Repeat("a", 129), amd + "0", amd[:70], strings.ToUpper(amd), "sha512:" + amd[7:]} {
		if _, err := oci.ParseReference(name, ref); err == nil {
			t.Errorf("accepted ref %q", ref)
		}
	}
}

func source(t testing.TB) adaptertest.Source {
	return adaptertest.Source{
		base + "latest": {Body: fixture(t, "index.json")},
		base + amd:      {Body: fixture(t, "manifest-amd64.json")},
		base + arm:      {Body: fixture(t, "manifest-arm64.json")},
	}
}

func TestIndex(t *testing.T) {
	src := source(t)
	req := request(t, "latest")
	x, err := oci.Resolve(t.Context(), repo, req, src)
	if err != nil {
		t.Fatal(err)
	}
	root := descriptor(t, "index.json", indexType)
	if x.Repo != repo || x.Name != name || x.Descriptor != root || len(x.Manifests) != 2 {
		t.Fatalf("image = %+v", x.Image)
	}
	layer := descriptor(t, "layer.tar.gz", "application/vnd.oci.image.layer.v1.tar+gzip")
	for i, platform := range []core.ImagePlatform{{OS: "linux", Architecture: "amd64"}, {OS: "linux", Architecture: "arm64", Variant: "v8"}} {
		m := x.Manifests[i]
		if m.Platform != platform || m.Descriptor != descriptor(t, "manifest-"+platform.Architecture+".json", manifestType) ||
			m.Config != descriptor(t, "config-"+platform.Architecture+".json", "application/vnd.oci.image.config.v1+json") ||
			!slices.Equal(m.Layers, []core.ImageDescriptor{layer}) {
			t.Errorf("manifest %d = %+v", i, m)
		}
	}
	versions := []core.VersionRef{{Digest: root.Digest}, {Digest: amd}, {Digest: arm}}
	if !slices.Equal(x.Versions(), versions) {
		t.Fatalf("versions = %v", x.Versions())
	}
	for _, v := range versions {
		key := request(t, v.Digest).Artifact
		if v.Digest == root.Digest {
			key = req.Artifact
		}
		at, ok := x.Locate(key)
		if !ok || at.Version != v || at.Source.Path != base+v.Digest || at.Integrity.Algorithm != core.SHA256 ||
			fmt.Sprintf("sha256:%x", at.Integrity.Digest) != v.Digest {
			t.Errorf("Locate(%s) = %+v, %t", key, at, ok)
		}
		resp, err := x.Render(adapter.View{Withheld: func(w core.VersionRef) bool { return w == v }})
		if err != nil || resp.Status != 403 || len(resp.Body) != 0 {
			t.Errorf("withheld %v: %+v, %v", v, resp, err)
		}
	}
	for _, key := range []core.ArtifactKey{core.ArtifactKey(name + "/blobs/" + layer.Digest), "other/manifests/latest", "team/demo/manifests/unknown"} {
		if _, ok := x.Locate(key); ok {
			t.Errorf("located %q", key)
		}
	}
	resp, err := x.Render(adapter.View{Withheld: func(core.VersionRef) bool { return false }})
	if err != nil || resp.Status != 200 || !bytes.Equal(resp.Body, src[base+"latest"].Body) || resp.Header["Docker-Content-Digest"][0] != root.Digest {
		t.Errorf("allowed response = %+v, %v", resp, err)
	}
}

func TestBuildKitAttestation(t *testing.T) {
	src := source(t)
	artifact := bytes.Replace(src[base+amd].Body, []byte("application/vnd.oci.image.layer.v1.tar+gzip"), []byte("application/vnd.in-toto+json"), 1)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(artifact))
	src[base+digest] = adapter.RawDocument{Body: artifact}
	runnable := fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}`, manifestType, amd, len(src[base+amd].Body))
	attestation := fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"unknown","architecture":"unknown"},
		"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":%q}}`, manifestType, digest, len(artifact), amd)
	index := func(children ...string) adapter.RawDocument {
		return adapter.RawDocument{Body: fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, indexType, strings.Join(children, ","))}
	}
	src[base+"latest"] = index(runnable, attestation)
	x, err := oci.Resolve(t.Context(), repo, request(t, "latest"), src)
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Manifests) != 1 || x.Manifests[0].Descriptor.Digest != amd || len(x.Versions()) != 2 {
		t.Fatalf("unexpected scanned images: %v", x.Versions())
	}
	if link := x.Companions[digest]; link.Subject != amd || link.Size != int64(len(artifact)) {
		t.Fatalf("companion: %+v", link)
	}
	for ref, doc := range map[string]adapter.RawDocument{
		"orphan":   index(runnable, strings.Replace(attestation, amd, arm, 1)),
		"conflict": index(runnable, attestation, strings.Replace(attestation, amd, arm, 1)),
		digest:     src[base+digest],
		"empty":    index(attestation),
		"linux":    index(runnable, strings.Replace(attestation, "unknown", "linux", 1)),
		"unmarked": index(runnable, strings.Replace(attestation, "attestation-manifest", "other", 1)),
	} {
		src[base+ref] = doc
		if _, err := oci.Resolve(t.Context(), repo, request(t, ref), src); err == nil {
			t.Errorf("accepted unsupported image %s", ref)
		}
	}
}

type countingSource struct {
	adaptertest.Source
	reads int
}

func (s *countingSource) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	s.reads++
	return s.Source.Read(ctx, ref)
}

func TestRepeatedChildAndLayer(t *testing.T) {
	src := &countingSource{Source: source(t)}
	src.Source[base+"latest"] = adapter.RawDocument{Body: bytes.Replace(fixture(t, "index.json"), []byte(arm), []byte(amd), 1)}
	x, err := oci.Resolve(t.Context(), repo, request(t, "latest"), src)
	if err != nil || src.reads != 2 || len(x.Versions()) != 2 || len(x.Manifests) != 2 || x.Manifests[1].Platform.Architecture != "arm64" {
		t.Fatalf("repeated child = %+v, reads %d, %v", x, src.reads, err)
	}
	body := fixture(t, "manifest-amd64.json")
	layer := body[bytes.IndexByte(body, '[')+1 : bytes.IndexByte(body, ']')]
	src.Source[base+"latest"] = adapter.RawDocument{Body: bytes.Replace(body, layer, []byte(string(layer)+","+string(layer)), 1)}
	x, err = oci.Resolve(t.Context(), repo, request(t, "latest"), src)
	if err != nil || len(x.Manifests) != 1 || x.Descriptor != x.Manifests[0].Descriptor || len(x.Versions()) != 1 {
		t.Fatalf("single manifest = %+v, %v", x, err)
	}
	layers := x.Manifests[0].Layers
	if len(layers) != 2 || layers[0] != layers[1] {
		t.Fatalf("repeated layers = %+v", layers)
	}
}

func TestInvalidManifest(t *testing.T) {
	for _, tc := range []struct{ ref, from, to string }{
		{"latest", `"schemaVersion": 2`, `"schemaVersion": 1`},
		{"latest", `"schemaVersion": 2`, `"schemaVersion": 2, "schemaVersion": 2`},
		{"latest", `"size": 477`, `"size": 478`},
		{"latest", manifestType, indexType},
		{"latest", `"amd64"`, `""`},
		{"latest", `"manifests"`, `"missing"`},
		{"latest", arm, strings.ToUpper(arm)},
		{amd, `"layers"`, `"missing"`},
		{amd, `"config"`, `"missing"`},
		{amd, `"size": 152`, `"size": -1`},
		{amd, `"size": 115`, `"missing": 115`},
		{amd, "sha256:", "sha512:"},
		{amd, ".layer.", ".unknown."},
		{amd, ".config.", ".unknown."},
		{amd, manifestType, "unknown"},
	} {
		src := source(t)
		body := src[base+tc.ref].Body
		bad := bytes.Replace(body, []byte(tc.from), []byte(tc.to), 1)
		src[base+"latest"] = adapter.RawDocument{Body: bad}
		if x, err := oci.Resolve(t.Context(), repo, request(t, "latest"), src); bytes.Equal(body, bad) || err == nil || x != nil {
			t.Errorf("replace %q with %q: %v, %v", tc.from, tc.to, x, err)
		}
	}
}

func TestMissingOrMismatched(t *testing.T) {
	for _, tc := range []struct {
		label, ref, key string
		doc             adapter.RawDocument
	}{
		{"missing child", "latest", arm, adapter.RawDocument{}},
		{"wrong child", "latest", arm, source(t)[base+amd]},
		{"wrong digest", amd, amd, source(t)[base+arm]},
		{"wrong header", "latest", "latest", adapter.RawDocument{Body: fixture(t, "index.json"), Header: map[string][]string{"docker-content-digest": {amd}}}},
		{"wrong media", amd, amd, adapter.RawDocument{Body: fixture(t, "manifest-amd64.json"), Header: map[string][]string{"Content-Type": {indexType}}}},
	} {
		t.Run(tc.label, func(t *testing.T) {
			src := source(t)
			if tc.doc.Body == nil {
				delete(src, base+tc.key)
			} else {
				src[base+tc.key] = tc.doc
			}
			if x, err := oci.Resolve(t.Context(), repo, request(t, tc.ref), src); err == nil || x != nil {
				t.Fatalf("got %v, %v", x, err)
			}
		})
	}
}

func TestDockerList(t *testing.T) {
	const dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	const dockerList = "application/vnd.docker.distribution.manifest.list.v2+json"
	body := strings.NewReplacer(
		manifestType, dockerManifest,
		"application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json",
		"application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.docker.image.rootfs.diff.tar.gzip",
	).Replace(string(fixture(t, "manifest-amd64.json")))
	sum := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body)))
	list := fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"amd64"}}]}`, dockerManifest, sum, len(body))
	src := adaptertest.Source{
		base + "latest": {Body: []byte(list), Header: map[string][]string{"Content-Type": {dockerList + "; charset=utf-8"}}},
		base + sum:      {Body: []byte(body)},
	}
	x, err := oci.Resolve(t.Context(), repo, request(t, "latest"), src)
	if err != nil || x.Descriptor.MediaType != dockerList || len(x.Manifests) != 1 || x.Manifests[0].Descriptor.Digest != sum {
		t.Fatalf("Docker list = %+v, %v", x, err)
	}
}

func TestRequestMismatch(t *testing.T) {
	req := request(t, "latest")
	req.Upstream.Path = base + amd
	src := &countingSource{Source: source(t)}
	if _, err := oci.Resolve(t.Context(), repo, req, src); err == nil || src.reads != 0 {
		t.Fatalf("mismatched request: %v, reads %d", err, src.reads)
	}
}

func TestAttestationArtifact(t *testing.T) {
	src := source(t)
	const empty = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	layer := fmt.Sprintf(`{"mediaType":"application/vnd.in-toto+json","digest":%q,"size":123}`, arm)
	body := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"artifactType":"application/vnd.docker.attestation.manifest.v1+json",
 "config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":%q,"size":2},
 "subject":{"mediaType":%q,"digest":%q,"size":477},"layers":[%s,%s]}`, manifestType, empty, manifestType, amd, layer, layer)
	resolve := func(body string) (*oci.Attestation, error) {
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body)))
		src[base+digest] = adapter.RawDocument{Body: []byte(body)}
		x, a, err := oci.ResolvePull(t.Context(), repo, request(t, digest), src)
		if x != nil {
			t.Fatal("attestation became an image")
		}
		return a, err
	}
	a, err := resolve(body)
	if err != nil || a == nil || a.Subject != amd || len(a.Manifest.Layers) != 2 || string(a.Body) != body {
		t.Fatalf("artifact = %+v, %v", a, err)
	}
	for _, bad := range []string{
		strings.Replace(body, empty, arm, 1),
		strings.Replace(body, "subject", "absent", 1),
		strings.Replace(body, layer+","+layer, layer+","+strings.Replace(layer, "application/vnd.in-toto+json", "application/vnd.oci.image.layer.v1.tar", 1), 1),
	} {
		if _, err := resolve(bad); err == nil {
			t.Errorf("accepted invalid attestation %s", bad)
		}
	}
}
