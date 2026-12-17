// SPDX-License-Identifier: AGPL-3.0-or-later

package adaptertest_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/adaptertest"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// twoDocs builds its index from two documents, as adapter/pypi does: "pkg" lists the versions,
// one per line, and "pkg.files" lists each file with the version that lists it. Render writes
// each visible version with its file URLs, and Index reads only the first field of each "pkg"
// line.
type twoDocs struct{}

func (twoDocs) Ecosystem() core.Ecosystem { return "test" }

func (twoDocs) Parse(in core.Inbound) (adapter.Request, error) {
	req := adapter.Request{
		Kind:     adapter.Metadata,
		Package:  core.PackageRef{Ecosystem: "test", Name: "pkg"},
		Upstream: core.UpstreamRef{Path: "pkg"},
	}
	switch rest, _ := strings.CutPrefix(in.Path, "/pkg"); {
	case rest == "":
		return req, nil
	case strings.HasPrefix(rest, "/"):
		req.Kind, req.Artifact = adapter.Artifact, core.ArtifactKey(rest[1:])
		return req, nil
	}
	return adapter.Request{}, errors.New("not supported")
}

func (twoDocs) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	versions, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	files, err := src.Read(ctx, core.UpstreamRef{Path: "pkg.files"})
	if err != nil {
		return nil, err
	}
	x := twoDocsIndex{files: map[string]string{}}
	for line := range strings.Lines(string(versions.Body)) {
		x.versions = append(x.versions, strings.Fields(line)[0])
	}
	for line := range strings.Lines(string(files.Body)) {
		f := strings.Fields(line)
		x.files[f[0]] = f[1]
		x.order = append(x.order, f[0])
	}
	return x, nil
}

func (twoDocs) Refuse(adapter.Request, adapter.Refusal) core.Response {
	return core.Response{Status: 403}
}
func (twoDocs) Challenge(adapter.Request) core.Response { return core.Response{Status: 401} }

type twoDocsIndex struct {
	versions []string
	files    map[string]string // file to the version that lists it
	order    []string
}

func (x twoDocsIndex) Versions() []core.VersionRef {
	var out []core.VersionRef
	for _, v := range x.versions {
		out = append(out, core.VersionRef{Version: v})
	}
	return out
}

func (x twoDocsIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	v, ok := x.files[string(key)]
	if !ok {
		return adapter.Located{}, false
	}
	return adapter.Located{
		Version:   core.VersionRef{Version: v},
		Source:    core.UpstreamRef{Path: "files/" + string(key)},
		Integrity: core.Integrity{Algorithm: core.HashNone},
	}, true
}

func (x twoDocsIndex) Render(view adapter.View) (core.Response, error) {
	var b strings.Builder
	for _, v := range x.versions {
		if view.Withheld(core.VersionRef{Version: v}) {
			continue
		}
		b.WriteString(v)
		for _, f := range x.order {
			if x.files[f] == v {
				b.WriteString(" " + view.Base.JoinPath("pkg", f).String())
			}
		}
		b.WriteString("\n")
	}
	return core.Response{Status: 200, Body: []byte(b.String())}, nil
}

// twoDocsLinks reads the rendered lines: a version, then its file URLs.
func twoDocsLinks(body []byte) (map[string]core.VersionRef, error) {
	out := map[string]core.VersionRef{}
	for line := range strings.Lines(string(body)) {
		f := strings.Fields(line)
		if len(f) == 0 {
			return nil, fmt.Errorf("empty line")
		}
		for _, u := range f[1:] {
			out[u] = core.VersionRef{Version: f[0]}
		}
	}
	return out, nil
}

// perFile builds the index for a file request from that file alone, as an adapter does that
// reads one file's digest per request. "pkg" lists the versions, one per line, and version v
// has the one file "pkg-v.tgz". With ownDoc set, a file request names that file's ".sha1"
// sidecar as its upstream document, and its index takes the digest from it.
type perFile struct{ ownDoc bool }

func (perFile) Ecosystem() core.Ecosystem { return "test" }

func (a perFile) Parse(in core.Inbound) (adapter.Request, error) {
	req := adapter.Request{
		Kind:     adapter.Metadata,
		Package:  core.PackageRef{Ecosystem: "test", Name: "pkg"},
		Upstream: core.UpstreamRef{Path: "pkg"},
	}
	if in.Path == "/pkg" {
		return req, nil
	}
	file, ok := strings.CutPrefix(in.Path, "/pkg/")
	if !ok || file == "" {
		return adapter.Request{}, errors.New("not supported")
	}
	req.Kind, req.Artifact = adapter.Artifact, core.ArtifactKey(file)
	if a.ownDoc {
		req.Upstream.Path = file + ".sha1"
	}
	return req, nil
}

func (a perFile) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	x := perFileIndex{file: req.Artifact, integrity: core.Integrity{Algorithm: core.HashNone}}
	switch {
	case req.Kind == adapter.Metadata:
		for line := range strings.Lines(string(doc.Body)) {
			x.versions = append(x.versions, strings.Fields(line)[0])
		}
	case a.ownDoc:
		sum, err := hex.DecodeString(strings.TrimSpace(string(doc.Body)))
		if err != nil {
			return nil, err
		}
		x.integrity = core.Integrity{Algorithm: core.SHA1, Digest: sum}
	}
	return x, nil
}

func (perFile) Refuse(adapter.Request, adapter.Refusal) core.Response {
	return core.Response{Status: 403}
}
func (perFile) Challenge(adapter.Request) core.Response { return core.Response{Status: 401} }

type perFileIndex struct {
	versions  []string
	file      core.ArtifactKey // the one file Locate knows; empty for a metadata request
	integrity core.Integrity
}

func (x perFileIndex) Versions() []core.VersionRef {
	var out []core.VersionRef
	for _, v := range x.versions {
		out = append(out, core.VersionRef{Version: v})
	}
	return out
}

func (x perFileIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	v, ok := strings.CutSuffix(strings.TrimPrefix(string(key), "pkg-"), ".tgz")
	if key != x.file || !ok {
		return adapter.Located{}, false
	}
	return adapter.Located{
		Version:   core.VersionRef{Version: v},
		Source:    core.UpstreamRef{Path: "files/" + string(key)},
		Integrity: x.integrity,
	}, true
}

func (x perFileIndex) Render(view adapter.View) (core.Response, error) {
	var b strings.Builder
	for _, v := range x.versions {
		if !view.Withheld(core.VersionRef{Version: v}) {
			b.WriteString(v + " " + view.Base.JoinPath("pkg", "pkg-"+v+".tgz").String() + "\n")
		}
	}
	return core.Response{Status: 200, Body: []byte(b.String())}, nil
}

func TestPerFileIndex(t *testing.T) {
	f := adaptertest.Fixture{
		Name:    "pkg",
		Request: core.Inbound{Method: "GET", Path: "/pkg"},
		Doc:     adapter.RawDocument{Body: []byte("1.0\n1.1\n2.0\n")},
		Others: adaptertest.Source{
			"pkg-1.0.tgz.sha1": {Body: []byte("2fd4e1c67a2d28fced849ee1bb76e7391b93eb12\n")},
			"pkg-1.1.tgz.sha1": {Body: []byte("de9f2c7fd25e1b3afad3e85a0bd17d9b100db4b3\n")},
			"pkg-2.0.tgz.sha1": {Body: []byte("da39a3ee5e6b4b0d3255bfef95601890afd80709\n")},
		},
	}
	base := &url.URL{Scheme: "http", Host: "gateway.test", Path: "/test/"}
	for _, c := range []struct {
		name string
		a    perFile
	}{
		{"package document", perFile{}},
		{"own document", perFile{ownDoc: true}},
	} {
		t.Run(c.name, func(t *testing.T) { adaptertest.Run(t, c.a, f, base, twoDocsLinks) })
	}

	delete(f.Others, "pkg-1.1.tgz.sha1")
	none := func(int, core.VersionRef) bool { return false }
	errs := adaptertest.Check(perFile{ownDoc: true}, f, base, none, twoDocsLinks)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "/pkg/pkg-1.1.tgz:") {
		t.Errorf("with pkg-1.1.tgz's sidecar missing, Check = %v, want one error for that file", errs)
	}
}

func TestTwoDocumentIndex(t *testing.T) {
	f := adaptertest.Fixture{
		Name:    "pkg",
		Request: core.Inbound{Method: "GET", Path: "/pkg"},
		Doc:     adapter.RawDocument{Body: []byte("1.0\n1.1\n2.0\n")},
		Others: adaptertest.Source{"pkg.files": {Body: []byte(
			"pkg-1.0.tgz 1.0\npkg-1.0-py3.whl 1.0\npkg-1.1.tgz 1.1\npkg-2.0.tgz 2.0\n")}},
	}
	base := &url.URL{Scheme: "http", Host: "gateway.test", Path: "/test/"}
	adaptertest.Run(t, twoDocs{}, f, base, twoDocsLinks)
}
