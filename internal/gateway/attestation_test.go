// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestRegistryBuildKitPull(t *testing.T) {
	f := newImageFixture(t)
	mux := f.upstream.Config.Handler.(*http.ServeMux)
	const manifest = "application/vnd.oci.image.manifest.v1+json"
	publish := func(kind, media string, b []byte) string {
		d := fmt.Sprintf("sha256:%x", sha256.Sum256(b))
		mux.HandleFunc("GET /v2/team/app/"+kind+"/"+d, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", media)
			w.Write(b)
		})
		return d
	}
	config := []byte(`{"architecture":"unknown","os":"unknown"}`)
	statement := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	cfg := publish("blobs", "application/octet-stream", config)
	layer := publish("blobs", "application/octet-stream", statement)
	companion := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,
 "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},
 "layers":[{"mediaType":"application/vnd.in-toto+json","digest":%q,"size":%d}]}`, manifest, cfg, len(config), layer, len(statement))
	att := publish("manifests", manifest, companion)
	const indexType = "application/vnd.oci.image.index.v1+json"
	index := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[
 {"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"linux","architecture":"arm64"}},
 {"mediaType":%q,"digest":%q,"size":%d,"platform":{"os":"unknown","architecture":"unknown"},
 "annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":%q}}]}`,
		indexType, manifest, f.child, len(f.manifest), manifest, att, len(companion), f.child)
	root := publish("manifests", indexType, index)
	get := func(path string, status int, body []byte) response {
		t.Helper()
		r := f.get(imagePath+path, f.token)
		if r.status != status || (body != nil && !bytes.Equal(r.body, body)) {
			t.Fatalf("%s: status %d, body %s", path, r.status, r.body)
		}
		return r
	}
	head := func(d string) {
		t.Helper()
		if r := f.do("HEAD", imagePath+"manifests/"+d, f.token); r.status != 200 || r.header.Get("Docker-Content-Digest") != d || len(r.body) != 0 {
			t.Fatalf("HEAD %s: %+v", d, r)
		}
	}
	head(root)
	get("manifests/"+att, 403, nil)
	get("manifests/"+root, 200, index)
	get("manifests/"+f.child, 200, f.manifest)
	get("blobs/"+att, 403, nil)
	head(att)
	get("blobs/"+layer, 403, nil)
	r := get("manifests/"+att, 200, companion)
	ev := f.one(audit.ArtifactServed, r)
	var detail struct {
		Digest string `json:"digest"`
	}
	if ev.Version != f.child || json.Unmarshal(ev.Detail, &detail) != nil || detail.Digest != att || r.header.Get("Docker-Content-Digest") != att {
		t.Fatalf("wrong subject or response digest: %+v, %s", ev, ev.Detail)
	}
	get("blobs/"+cfg, 200, config)
	get("blobs/"+layer, 200, statement)
	get("blobs/"+f.layer, 200, f.blob)
	rule, err := f.pol.PutRule(t.Context(), admin, core.Rule{
		Target: core.Target{Ecosystem: core.OCI, Name: core.NameMatch{Kind: core.NameExact, Value: "team/app"}, Versions: core.VersionSet{Exact: []string{f.child}}},
		Scope:  everyone, Action: core.Block, Reason: "block attested subject",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"manifests/" + att, "blobs/" + cfg, "blobs/" + layer} {
		r := get(path, 403, nil)
		if ev := f.one(audit.ArtifactRefused, r); ev.Decision.Rule != rule.ID || ev.Version != f.child {
			t.Fatalf("%s: wrong refusal %+v", path, ev)
		}
	}
}
