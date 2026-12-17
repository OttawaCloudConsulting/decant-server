// SPDX-License-Identifier: AGPL-3.0-or-later

// Package oci resolves registry manifest references using repository-scoped
// metadata. It never reads config or layer bytes.
package oci

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const (
	manifestType   = "application/vnd.oci.image.manifest.v1+json"
	indexType      = "application/vnd.oci.image.index.v1+json"
	dockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	dockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	accept         = manifestType + ", " + indexType + ", " + dockerManifest + ", " + dockerList
)

var (
	component = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$`)
	tag       = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$`)
)

// ParseReference takes the image name and reference from /v2/<name>/manifests/<reference>.
// The caller has already selected the Decant repository. The key includes the
// image name because a repository can proxy multiple images with the same tag.
func ParseReference(name, ref string) (adapter.Request, error) {
	if len(name) > 255 || !tag.MatchString(ref) && !core.ValidOCIDigest(ref) {
		return adapter.Request{}, fmt.Errorf("oci: invalid manifest reference %q/%q", name, ref)
	}
	for part := range strings.SplitSeq(name, "/") {
		if !component.MatchString(part) {
			return adapter.Request{}, fmt.Errorf("oci: invalid image name %q", name)
		}
	}
	return adapter.Request{
		Kind:     adapter.Artifact,
		Package:  core.PackageRef{Ecosystem: core.OCI, Name: name},
		Artifact: manifestKey(name, ref),
		Upstream: manifestRef(name, ref),
	}, nil
}

func manifestKey(name, ref string) core.ArtifactKey {
	return core.ArtifactKey(name + "/manifests/" + ref)
}

func manifestRef(name, ref string) core.UpstreamRef {
	return core.UpstreamRef{Path: "v2/" + string(manifestKey(name, ref)), Header: map[string][]string{"Accept": {accept}}}
}

// Index holds a verified image and the exact bytes identified by its root digest.
type Index struct {
	Companions map[string]Companion
	core.Image
	key  core.ArtifactKey
	body []byte
	// Documents retains the exact bytes verified for the scanner, including child manifests.
	Documents map[string][]byte
}

var _ adapter.Index = (*Index)(nil)

// Attestation is a digest-verified companion, never a runnable image. The
// gateway still needs an admitted index to bind it to a platform.
type Attestation struct {
	Manifest core.ImageManifest
	Body     []byte
	Subject  string
}

// Resolve reads the requested manifest and each distinct platform manifest once.
// src must be scoped to repo. No partial image is returned if any child fails.
func Resolve(ctx context.Context, repo core.RepoID, req adapter.Request, src adapter.MetadataSource) (*Index, error) {
	x, att, err := ResolvePull(ctx, repo, req, src)
	if att != nil {
		return nil, errors.New("oci: attestation is not an image")
	}
	return x, err
}

// ResolvePull returns exactly one of an image or an attestation on success.
func ResolvePull(ctx context.Context, repo core.RepoID, req adapter.Request, src adapter.MetadataSource) (*Index, *Attestation, error) {
	name := req.Package.Name
	ref := strings.TrimPrefix(string(req.Artifact), string(manifestKey(name, "")))
	want, err := ParseReference(name, ref)
	if err != nil || req.Package != want.Package || req.Artifact != want.Artifact || req.Kind != want.Kind || req.Upstream.Path != want.Upstream.Path {
		return nil, nil, fmt.Errorf("oci: invalid manifest request %q", req.Artifact)
	}
	doc, err := src.Read(ctx, want.Upstream)
	if err != nil {
		return nil, nil, fmt.Errorf("oci: read %s: %w", req.Artifact, err)
	}
	root, err := parse(doc, ref)
	if err != nil {
		return nil, nil, fmt.Errorf("oci: %s: %w", req.Artifact, err)
	}
	if root.attestation {
		if !core.ValidOCIDigest(ref) {
			return nil, nil, errors.New("oci: attestation requires a digest")
		}
		return nil, &Attestation{Manifest: root.manifest, Body: doc.Body, Subject: root.subject}, nil
	}
	x := &Index{Companions: root.companions, Image: core.Image{Repo: repo, Name: name, Descriptor: root.descriptor}, key: req.Artifact, body: doc.Body}
	x.Documents = map[string][]byte{root.descriptor.Digest: doc.Body}
	if root.children == nil {
		x.Manifests = []core.ImageManifest{root.manifest}
		return x, nil, nil
	}
	seen := make(map[string]core.ImageManifest)
	for _, child := range root.children {
		d := child.descriptor
		m, ok := seen[d.Digest]
		if !ok {
			doc, err := src.Read(ctx, manifestRef(name, d.Digest))
			if err != nil {
				return nil, nil, fmt.Errorf("oci: read child %s: %w", d.Digest, err)
			}
			childDoc, err := parse(doc, d.Digest)
			if err != nil {
				return nil, nil, fmt.Errorf("oci: child %s: %w", d.Digest, err)
			}
			if childDoc.attestation {
				return nil, nil, errors.New("oci: attestation cannot be a platform")
			}
			m = childDoc.manifest
			x.Documents[d.Digest] = doc.Body
			seen[d.Digest] = m
		}
		if m.Descriptor != d {
			return nil, nil, fmt.Errorf("oci: child %s does not match index descriptor", d.Digest)
		}
		m.Platform = child.platform
		x.Manifests = append(x.Manifests, m)
	}
	for digest, link := range x.Companions {
		if _, ok := seen[link.Subject]; !ok {
			return nil, nil, fmt.Errorf("oci: attestation %s has no platform in index", digest)
		}
		if _, ok := seen[digest]; ok {
			return nil, nil, fmt.Errorf("oci: attestation %s also listed as platform", digest)
		}
	}
	return x, nil, nil
}

// Versions lists the root followed by distinct children in index order. The
// mutable tag never participates in a findings key.
func (x *Index) Versions() []core.VersionRef {
	out := []core.VersionRef{{Digest: x.Descriptor.Digest}}
	seen := map[string]bool{x.Descriptor.Digest: true}
	for _, m := range x.Manifests {
		if d := m.Descriptor.Digest; !seen[d] {
			out = append(out, core.VersionRef{Digest: d})
			seen[d] = true
		}
	}
	return out
}

// Locate pins even a tag request to a digest. Shared blobs cannot be located
// as a version of this image without an admitted parent.
func (x *Index) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	for _, v := range x.Versions() {
		if key == manifestKey(x.Name, v.Digest) || key == x.key && v.Digest == x.Descriptor.Digest {
			sum, _ := hex.DecodeString(strings.TrimPrefix(v.Digest, "sha256:"))
			return adapter.Located{Version: v, Source: manifestRef(x.Name, v.Digest),
				Integrity: core.Integrity{Algorithm: core.SHA256, Digest: sum}}, true
		}
	}
	return adapter.Located{}, false
}

// Render withholds the whole document when any required digest is withheld.
// Editing a signed or pinned index would change its identity.
func (x *Index) Render(view adapter.View) (core.Response, error) {
	if view.Withheld == nil {
		return core.Response{}, errors.New("oci: render needs a Withheld function")
	}
	for _, v := range x.Versions() {
		if view.Withheld(v) {
			return core.Response{Status: 403}, nil
		}
	}
	return core.Response{Status: 200, Body: x.body, Header: map[string][]string{
		"Content-Type": {x.Descriptor.MediaType}, "Docker-Content-Digest": {x.Descriptor.Digest},
	}}, nil
}
