// SPDX-License-Identifier: AGPL-3.0-or-later

// Package adaptertest is the conformance suite from section 3.3 that every adapter passes on
// recorded upstream documents. It checks the three methods the gateway trusts: Parse classifies
// every file URL that Render emits as an Artifact, Locate maps it to the version it is listed
// under in the index built for that file's request or for an earlier one that names the same
// upstream document, and Render omits withheld versions and is deterministic.
package adaptertest

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// Fixture is a client request for a metadata document, and the recorded upstream documents that
// Index reads for it and for each file request its rendered links make.
type Fixture struct {
	Name    string
	Request core.Inbound
	Doc     adapter.RawDocument // the document at the request's own upstream path
	Others  Source              // every other document those Index calls read, by upstream path
}

// source serves the fixture's documents, with doc at the request's own upstream path.
func (f Fixture) source(path string, doc adapter.RawDocument) Source {
	s := Source{}
	maps.Copy(s, f.Others)
	s[path] = doc
	return s
}

// Links lists every file URL in a rendered document with the version it is listed under.
// Each adapter's test supplies one that reads the rendered bytes without the adapter's own
// parser, so a parser bug cannot hide itself.
type Links func(body []byte) (map[string]core.VersionRef, error)

// Withhold picks the withheld versions by their position in Index.Versions().
type Withhold func(i int, v core.VersionRef) bool

// Views are the withheld sets Run checks every fixture under.
var Views = []struct {
	Name     string
	Withhold Withhold
}{
	{"none", func(int, core.VersionRef) bool { return false }},
	{"every-third", func(i int, _ core.VersionRef) bool { return i%3 == 0 }},
	{"all", func(int, core.VersionRef) bool { return true }},
}

// Run checks f under every view in Views.
func Run(t *testing.T, a adapter.Adapter, f Fixture, base *url.URL, links Links) {
	t.Helper()
	for _, view := range Views {
		t.Run(view.Name, func(t *testing.T) {
			for _, err := range Check(a, f, base, view.Withhold, links) {
				t.Error(err)
			}
		})
	}
}

// Source serves one document per upstream path, as cache does for one repository.
type Source map[string]adapter.RawDocument

func (s Source) Read(_ context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	d, ok := s[ref.Path]
	if !ok {
		return adapter.RawDocument{}, fmt.Errorf("adaptertest: no document at %q", ref.Path)
	}
	return d, nil
}

// Check runs the suite on one fixture with the versions that withhold picks withheld, and
// returns every failure it finds.
func Check(a adapter.Adapter, f Fixture, base *url.URL, withhold Withhold, links Links) []error {
	ctx := context.Background()
	req, err := a.Parse(f.Request)
	if err != nil {
		return []error{fmt.Errorf("Parse(%s): %w", f.Request.Path, err)}
	}
	if req.Kind != adapter.Metadata {
		return []error{fmt.Errorf("Parse(%s): kind %d, want Metadata", f.Request.Path, req.Kind)}
	}
	src := f.source(req.Upstream.Path, f.Doc)
	idx, err := a.Index(ctx, req, src)
	if err != nil {
		return []error{fmt.Errorf("Index: %w", err)}
	}
	all := idx.Versions()
	withheld := map[core.VersionRef]bool{}
	var visible []core.VersionRef
	for i, v := range all {
		if withhold(i, v) {
			withheld[v] = true
		} else {
			visible = append(visible, v)
		}
	}
	view := adapter.View{Base: base, Withheld: func(v core.VersionRef) bool { return withheld[v] }}

	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	resp, err := idx.Render(view)
	if err != nil {
		return []error{fmt.Errorf("Render: %w", err)}
	}
	if resp.Status != 200 {
		fail("Render: status %d, want 200", resp.Status)
	}
	again, err := idx.Render(view)
	if err != nil || !sameResponse(resp, again) {
		fail("Render: a second render of the same index differs (err %v)", err)
	}
	if fresh, err := a.Index(ctx, req, src); err != nil {
		fail("Index again: %v", err)
	} else if r, err := fresh.Render(view); err != nil || !sameResponse(resp, r) {
		fail("Render: a render of a fresh index of the same document differs (err %v)", err)
	}

	rendered, err := a.Index(ctx, req, f.source(req.Upstream.Path, adapter.RawDocument{Header: resp.Header, Body: resp.Body}))
	if err != nil {
		fail("Index(Render(view)): %v", err)
	} else {
		got := rendered.Versions()
		for _, v := range got {
			if withheld[v] {
				fail("Index(Render(view)).Versions() holds withheld version %q", v.Version)
			}
		}
		if !sameSet(got, visible) {
			fail("Index(Render(view)).Versions() has %d versions, want the %d visible ones", len(got), len(visible))
		}
	}

	files, err := links(resp.Body)
	if err != nil {
		return append(errs, fmt.Errorf("links: %w", err))
	}
	prefix := strings.TrimSuffix(base.String(), "/") + "/"
	// The gateway locates a file in the index that Index builds for that file's request, and
	// that index may know no other file. So a file fails only when its own index fails it.
	// shared keeps the last index built per upstream document and variant, and a file whose
	// request names the same ones passes when that index locates it, so a package document
	// whose index knows every file is parsed once, not once per file.
	shared := map[[2]string]adapter.Index{}
	for _, u := range slices.Sorted(maps.Keys(files)) {
		listed := files[u]
		if withheld[listed] {
			fail("%s: listed under withheld version %q", u, listed.Version)
		}
		if !strings.HasPrefix(u, prefix) {
			fail("%s: does not start with the base %s", u, prefix)
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil {
			fail("%s: %v", u, err)
			continue
		}
		in := core.Inbound{Method: "GET", Path: strings.TrimPrefix(parsed.EscapedPath(), strings.TrimSuffix(base.EscapedPath(), "/"))}
		areq, err := a.Parse(in)
		if err != nil {
			fail("%s: Parse(%s): %v", u, in.Path, err)
			continue
		}
		if areq.Kind != adapter.Artifact || areq.Package != req.Package {
			fail("%s: Parse(%s) = kind %d package %v, want Artifact of %v", u, in.Path, areq.Kind, areq.Package, req.Package)
			continue
		}
		doc := [2]string{areq.Upstream.Path, areq.Variant}
		if idx := shared[doc]; idx != nil && locate(idx, areq.Artifact, listed) == "" {
			continue
		}
		idx, err := a.Index(ctx, areq, src)
		if err != nil {
			fail("%s: Index: %v", u, err)
			continue
		}
		shared[doc] = idx
		if msg := locate(idx, areq.Artifact, listed); msg != "" {
			fail("%s: %s", u, msg)
		}
	}
	return errs
}

// locate reports what is wrong with where idx locates key, or "" when it is listed under want.
func locate(idx adapter.Index, key core.ArtifactKey, want core.VersionRef) string {
	at, ok := idx.Locate(key)
	switch {
	case !ok:
		return fmt.Sprintf("Locate(%s) found nothing, want %q", key, want.Version)
	case at.Version != want:
		return fmt.Sprintf("Locate(%s) = %q, want %q", key, at.Version.Version, want.Version)
	case at.Source.Path == "":
		return fmt.Sprintf("Locate(%s) has no upstream path", key)
	case at.Integrity.Algorithm == 0:
		return fmt.Sprintf("Locate(%s) has an unset integrity algorithm", key)
	}
	return ""
}

func sameResponse(a, b core.Response) bool {
	return a.Status == b.Status && reflect.DeepEqual(a.Header, b.Header) && bytes.Equal(a.Body, b.Body)
}

func sameSet(a, b []core.VersionRef) bool {
	key := func(v core.VersionRef) string { return v.Version + "\x00" + v.Digest }
	as, bs := make([]string, len(a)), make([]string, len(b))
	for i, v := range a {
		as[i] = key(v)
	}
	for i, v := range b {
		bs[i] = key(v)
	}
	slices.Sort(as)
	slices.Sort(bs)
	return slices.Equal(as, bs)
}
