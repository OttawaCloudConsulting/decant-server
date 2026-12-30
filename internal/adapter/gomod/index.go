// SPDX-License-Identifier: AGPL-3.0-or-later

package gomod

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

var goCmp, _ = vercmp.For(core.Go)

// Index reads upstream Go module proxy documents for list, latest, or zip requests.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	switch req.Variant {
	case variantList:
		return indexList(ctx, req, src)
	case variantLatest:
		return indexLatest(ctx, req, src)
	case variantZip:
		return indexZip(ctx, req, src)
	default:
		return nil, fmt.Errorf("gomod: unexpected variant %q", req.Variant)
	}
}

type infoDoc struct {
	Version string `json:"Version"`
}

// listIndex indexes /@v/list.
type listIndex struct {
	realMod    string
	escapedMod string
	versions   []core.VersionRef
	byVersion  map[string]struct{}
}

func indexList(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	escapedMod, ok := strings.CutSuffix(req.Upstream.Path, "/@v/list")
	if !ok {
		return nil, fmt.Errorf("gomod: invalid list upstream path %q", req.Upstream.Path)
	}
	realMod, err := UnescapeBang(escapedMod)
	if err != nil {
		return nil, err
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	vs := parseVersionList(doc.Body)
	idx := &listIndex{
		realMod:    realMod,
		escapedMod: escapedMod,
		versions:   make([]core.VersionRef, 0, len(vs)),
		byVersion:  make(map[string]struct{}, len(vs)),
	}
	for _, v := range vs {
		if _, dup := idx.byVersion[v]; dup {
			continue
		}
		idx.byVersion[v] = struct{}{}
		idx.versions = append(idx.versions, core.VersionRef{Version: v})
	}
	return idx, nil
}

func (l *listIndex) Versions() []core.VersionRef { return l.versions }

func (l *listIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	prefix := l.realMod + "/@v/"
	s := string(key)
	if !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, ".zip") {
		return adapter.Located{}, false
	}
	v := s[len(prefix) : len(s)-len(".zip")]
	if _, ok := l.byVersion[v]; !ok {
		return adapter.Located{}, false
	}
	return adapter.Located{
		Version:   core.VersionRef{Version: v},
		Source:    core.UpstreamRef{Path: l.escapedMod + "/@v/" + EscapeBang(v) + ".zip"},
		Integrity: core.Integrity{Algorithm: core.LocalSHA256},
	}, true
}

func (l *listIndex) Render(view adapter.View) (core.Response, error) {
	var buf bytes.Buffer
	for _, v := range l.versions {
		if view.Withheld(v) {
			continue
		}
		buf.WriteString(v.Version)
		buf.WriteByte('\n')
	}
	return core.Response{
		Status: 200,
		Header: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
		Body:   buf.Bytes(),
	}, nil
}

// latestIndex indexes /@latest. When /@v/list has versions, they are ordered by Go's @latest
// preference (releases before prereleases, newest first). When /@v/list is empty (no tags),
// upstream's /@latest document is read and passed through unchanged when its pseudo-version is
// allowed.
type latestIndex struct {
	versions []core.VersionRef
	// rawLatest is set only for no-tag modules whose /@v/list was empty, so Render passes
	// through upstream's /@latest JSON unchanged when allowed.
	rawLatest []byte
}

func indexLatest(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	escapedMod, ok := strings.CutSuffix(req.Upstream.Path, "/@latest")
	if !ok {
		return nil, fmt.Errorf("gomod: invalid latest upstream path %q", req.Upstream.Path)
	}
	listDoc, err := src.Read(ctx, core.UpstreamRef{Path: escapedMod + "/@v/list"})
	if err != nil {
		return nil, err
	}
	vs := parseVersionList(listDoc.Body)
	if len(vs) > 0 {
		sorted := sortLatestPreference(vs)
		refs := make([]core.VersionRef, len(sorted))
		for i, v := range sorted {
			refs[i] = core.VersionRef{Version: v}
		}
		return &latestIndex{versions: refs}, nil
	}

	// No tags in /@v/list: fall back to upstream /@latest (e.g., pseudo-version).
	latestDoc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	var info infoDoc
	if err := json.Unmarshal(latestDoc.Body, &info); err != nil || info.Version == "" {
		return nil, fmt.Errorf("gomod: invalid @latest document for %s", req.Package.Name)
	}
	return &latestIndex{
		versions:  []core.VersionRef{{Version: info.Version}},
		rawLatest: latestDoc.Body,
	}, nil
}

func (l *latestIndex) Versions() []core.VersionRef { return l.versions }

func (l *latestIndex) Locate(core.ArtifactKey) (adapter.Located, bool) {
	return adapter.Located{}, false
}

func (l *latestIndex) Render(view adapter.View) (core.Response, error) {
	for _, v := range l.versions {
		if view.Withheld(v) {
			continue
		}
		if l.rawLatest != nil {
			return core.Response{
				Status: 200,
				Header: map[string][]string{"Content-Type": {"application/json"}},
				Body:   slices.Clone(l.rawLatest),
			}, nil
		}
		b, err := json.Marshal(infoDoc{Version: v.Version})
		if err != nil {
			return core.Response{}, err
		}
		return core.Response{
			Status: 200,
			Header: map[string][]string{"Content-Type": {"application/json"}},
			Body:   b,
		}, nil
	}
	return core.Response{}, adapter.ErrAllWithheld
}

// zipIndex resolves a .zip artifact through its .info document (never through /@v/list),
// so pseudo-versions and +incompatible versions missing from the list are still decided and audited.
type zipIndex struct {
	key     core.ArtifactKey
	located adapter.Located
	version []core.VersionRef
}

func indexZip(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	var info infoDoc
	if err := json.Unmarshal(doc.Body, &info); err != nil || info.Version == "" {
		return nil, fmt.Errorf("gomod: invalid .info document at %q", req.Upstream.Path)
	}
	zipPath, ok := strings.CutSuffix(req.Upstream.Path, ".info")
	if !ok {
		return nil, fmt.Errorf("gomod: invalid .info path %q", req.Upstream.Path)
	}
	// Verify the .info document's version matches the requested artifact key.
	if _, verZip, ok := strings.Cut(string(req.Artifact), "/@v/"); ok {
		reqVer := strings.TrimSuffix(verZip, ".zip")
		if info.Version != reqVer {
			return nil, fmt.Errorf("gomod: .info version %q does not match requested %q", info.Version, reqVer)
		}
	}
	vref := core.VersionRef{Version: info.Version}
	return &zipIndex{
		key: req.Artifact,
		located: adapter.Located{
			Version:   vref,
			Source:    core.UpstreamRef{Path: zipPath + ".zip"},
			Integrity: core.Integrity{Algorithm: core.LocalSHA256},
		},
		version: []core.VersionRef{vref},
	}, nil
}

func (z *zipIndex) Versions() []core.VersionRef { return z.version }

func (z *zipIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	if key != z.key {
		return adapter.Located{}, false
	}
	return z.located, true
}

func (z *zipIndex) Render(adapter.View) (core.Response, error) {
	return core.Response{}, fmt.Errorf("gomod: Render called on artifact index")
}

func parseVersionList(body []byte) []string {
	var out []string
	for len(body) > 0 {
		var line []byte
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			line, body = body, nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			continue
		}
		out = append(out, string(line))
	}
	return out
}

// sortLatestPreference deduplicates and orders versions in Go's @latest order:
// valid releases before valid prereleases, newest semver first within each class,
// with any unparseable strings placed last and ties broken deterministically.
func sortLatestPreference(vs []string) []string {
	type entry struct {
		raw      string
		parsed   vercmp.Version
		valid    bool
		isPrerel bool
		incompat bool
	}
	seen := make(map[string]struct{}, len(vs))
	entries := make([]entry, 0, len(vs))
	for _, s := range vs {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		pv, err := goCmp.Parse(s)
		entries = append(entries, entry{
			raw:      s,
			parsed:   pv,
			valid:    err == nil,
			isPrerel: err == nil && hasPrerelease(s),
			incompat: strings.HasSuffix(s, "+incompatible"),
		})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		if a.valid != b.valid {
			if a.valid {
				return -1
			}
			return 1
		}
		if !a.valid {
			return cmp.Compare(b.raw, a.raw)
		}
		if a.isPrerel != b.isPrerel {
			if !a.isPrerel {
				return -1
			}
			return 1
		}
		if c, err := b.parsed.Compare(a.parsed); err == nil && c != 0 {
			return c
		}
		if a.incompat != b.incompat {
			if !a.incompat {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.raw, a.raw)
	})
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.raw
	}
	return out
}

func hasPrerelease(v string) bool {
	base, _, _ := strings.Cut(v, "+")
	return strings.IndexByte(base, '-') >= 0
}
