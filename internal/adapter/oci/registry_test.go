// SPDX-License-Identifier: AGPL-3.0-or-later

package oci_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/oci"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// registry serves both immutable manifests, a moving tag and a platform index
// over loopback HTTP. There are deliberately no blob endpoints.
type registry struct {
	server *httptest.Server
	moved  atomic.Bool
	reads  int
}

func newRegistry(t testing.TB) *registry {
	files := source(t)
	r := &registry{}
	r.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		path := strings.TrimPrefix(req.URL.Path, "/")
		if path == base+"stable" {
			path = base + amd
			if r.moved.Load() {
				path = base + arm
			}
		}
		doc, ok := files[path]
		if !ok || req.Method != "GET" {
			http.NotFound(w, req)
			return
		}
		media := manifestType
		if path == base+"latest" {
			media = indexType
		}
		if !strings.Contains(req.Header.Get("Accept"), media) {
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", media)
		w.Header().Set("Docker-Content-Digest", fmt.Sprintf("sha256:%x", sha256.Sum256(doc.Body)))
		w.Write(doc.Body)
	}))
	t.Cleanup(r.server.Close)
	return r
}

func (r *registry) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	r.reads++
	req, err := http.NewRequestWithContext(ctx, "GET", r.server.URL+"/"+ref.Path, nil)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	req.Header = http.Header(ref.Header).Clone()
	resp, err := r.server.Client().Do(req)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return adapter.RawDocument{}, fmt.Errorf("read %s: %s", ref.Path, resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	return adapter.RawDocument{Header: resp.Header, Body: body}, err
}

func TestRegistryMoveTag(t *testing.T) {
	r := newRegistry(t)
	for _, step := range []struct {
		ref, want string
		moved     bool
	}{
		{"stable", amd, false},
		{"stable", arm, true},
		{amd, amd, true},
	} {
		r.moved.Store(step.moved)
		req := request(t, step.ref)
		x, err := oci.Resolve(t.Context(), repo, req, r)
		if err != nil {
			t.Fatal(err)
		}
		direct, err := r.Read(t.Context(), request(t, step.want).Upstream)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := x.Render(adapter.View{Withheld: func(core.VersionRef) bool { return false }})
		if err != nil || x.Descriptor.Digest != step.want || x.Descriptor.Digest != direct.Header["Docker-Content-Digest"][0] || !bytes.Equal(resp.Body, direct.Body) {
			t.Fatalf("%s after move=%t: got %+v, want %s, err %v", step.ref, step.moved, x.Descriptor, step.want, err)
		}
	}
}

func BenchmarkRegistry(b *testing.B) {
	r := newRegistry(b)
	for _, tc := range []struct {
		name string
		refs []string
	}{
		{"manifest", []string{"stable"}},
		{"index", []string{"latest", amd, arm}},
	} {
		var refs []core.UpstreamRef
		for _, ref := range tc.refs {
			refs = append(refs, request(b, ref).Upstream)
		}
		req := request(b, tc.refs[0])
		b.Run(tc.name+"/direct", func(b *testing.B) {
			r.reads = 0
			for b.Loop() {
				for _, ref := range refs {
					if _, err := r.Read(b.Context(), ref); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.ReportMetric(float64(r.reads)/float64(b.N), "reads/op")
		})
		b.Run(tc.name+"/resolve", func(b *testing.B) {
			r.reads = 0
			for b.Loop() {
				if _, err := oci.Resolve(b.Context(), repo, req, r); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(r.reads)/float64(b.N), "reads/op")
		})
	}
}
