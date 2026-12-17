// SPDX-License-Identifier: AGPL-3.0-or-later

package agentfixture

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type Registry struct {
	*http.ServeMux
	Tags    map[string]string
	indexes map[string][]string
	scans   map[string][]core.Finding
}

func digest(body string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))) }

// Each tag is a two-platform scratch image. Labels distinguish the configs
// (and hence the manifests) without depending on a builder or a clock.
func NewRegistry() *Registry {
	r := &Registry{http.NewServeMux(), map[string]string{}, map[string][]string{}, map[string][]core.Finding{}}
	r.HandleFunc("GET /v2/{$}", func(http.ResponseWriter, *http.Request) {})
	r.HandleFunc("GET /v2/fixture/app/tags/list", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"name":"fixture/app","tags":["vulnerable","replacement"]}`)
	})
	for _, tag := range []string{"vulnerable", "replacement"} {
		var children, descriptors []string
		for _, arch := range []string{"amd64", "arm64"} {
			config := fmt.Sprintf(`{"architecture":%q,"os":"linux","config":{"Labels":{"fixture":%q}},"rootfs":{"type":"layers","diff_ids":[]}}`, arch, tag)
			r.document("blobs/"+digest(config), "application/octet-stream", config)
			const manifestType = "application/vnd.oci.image.manifest.v1+json"
			manifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`, manifestType, digest(config), len(config))
			d := digest(manifest)
			r.document("manifests/"+d, manifestType, manifest)
			children = append(children, d)
			descriptors = append(descriptors, fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}}`, manifestType, d, len(manifest), arch))
			r.scans[d] = nil
			if tag == "vulnerable" {
				r.scans[d] = []core.Finding{{ID: "CVE-2025-0000", Source: "fixture", Class: core.Vulnerability, Severity: core.SeverityHigh, Summary: "Synthetic image finding. Use the replacement tag."}}
			}
		}
		const indexType = "application/vnd.oci.image.index.v1+json"
		index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":%q,"manifests":[%s]}`, indexType, strings.Join(descriptors, ","))
		r.document("manifests/"+tag, indexType, index)
		r.document("manifests/"+digest(index), indexType, index)
		r.Tags[tag] = digest(index)
		r.indexes[digest(index)] = children
	}
	return r
}

func (r *Registry) document(route, media, body string) {
	r.HandleFunc("GET /v2/fixture/app/"+route, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", media)
		w.Header().Set("Docker-Content-Digest", digest(body))
		fmt.Fprint(w, body)
	})
}

func (r *Registry) Platforms(tag string) []string { return r.indexes[r.Tags[tag]] }

func (r *Registry) Status() string { return "active" }

func (r *Registry) Lookup(ctx context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	set := core.FindingSet{Gen: 1, AsOf: time.Now().UTC(), ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		set.ByVersion[i].State = core.Pending
		if fs, ok := r.scans[v.Digest]; ok {
			set.ByVersion[i] = core.VersionFindings{State: core.Complete, Findings: fs}
		}
	}
	return set, ctx.Err()
}
