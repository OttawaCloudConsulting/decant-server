// SPDX-License-Identifier: AGPL-3.0-or-later

package oci

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const inToto = "application/vnd.in-toto+json"

type descriptor struct {
	Annotations map[string]string `json:"annotations"`
	Digest      string            `json:"digest"`
	Size        *int64            `json:"size"`
	MediaType   string            `json:"mediaType"`
	Platform    *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	} `json:"platform"`
}

func (d descriptor) validate() (core.ImageDescriptor, error) {
	if !core.ValidOCIDigest(d.Digest) || d.Size == nil || *d.Size < 0 || d.MediaType == "" {
		return core.ImageDescriptor{}, fmt.Errorf("invalid descriptor for %q", d.Digest)
	}
	return core.ImageDescriptor{Digest: d.Digest, Size: *d.Size, MediaType: d.MediaType}, nil
}

type child struct {
	descriptor core.ImageDescriptor
	platform   core.ImagePlatform
}

// Companion is a BuildKit manifest linked by an index to one of its platform images.
type Companion struct {
	Size    int64
	Subject string
}

type document struct {
	companions  map[string]Companion
	attestation bool
	subject     string
	descriptor  core.ImageDescriptor
	manifest    core.ImageManifest
	children    []child
}

func parse(doc adapter.RawDocument, ref string) (document, error) {
	sum := fmt.Sprintf("sha256:%x", sha256.Sum256(doc.Body))
	if core.ValidOCIDigest(ref) && ref != sum {
		return document{}, fmt.Errorf("manifest digest %s, want %s", sum, ref)
	}
	var wire struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		ArtifactType  string       `json:"artifactType"`
		Subject       *descriptor  `json:"subject"`
		Config        *descriptor  `json:"config"`
		Layers        []descriptor `json:"layers"`
		Manifests     []descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(doc.Body, &wire); err != nil {
		return document{}, err
	}
	if wire.SchemaVersion != 2 {
		return document{}, fmt.Errorf("unsupported schema version %d", wire.SchemaVersion)
	}
	for k, values := range doc.Header {
		switch {
		case strings.EqualFold(k, "Docker-Content-Digest"):
			if len(values) != 1 || strings.TrimSpace(values[0]) != sum {
				return document{}, fmt.Errorf("Docker-Content-Digest does not match %s", sum)
			}
		case strings.EqualFold(k, "Content-Type"):
			if len(values) != 1 {
				return document{}, errors.New("invalid manifest Content-Type")
			}
			t, _, _ := strings.Cut(values[0], ";")
			t = strings.ToLower(strings.TrimSpace(t))
			if wire.MediaType != "" && wire.MediaType != t {
				return document{}, errors.New("Content-Type differs from manifest mediaType")
			}
			wire.MediaType = t
		}
	}
	d := core.ImageDescriptor{Digest: sum, Size: int64(len(doc.Body)), MediaType: wire.MediaType}
	switch d.MediaType {
	case manifestType, dockerManifest:
		if wire.Config == nil || wire.Layers == nil || wire.Manifests != nil {
			return document{}, errors.New("expected image config and layers")
		}
		config, err := wire.Config.validate()
		if err != nil {
			return document{}, fmt.Errorf("config: %w", err)
		}
		attested := len(wire.Layers) > 0 && wire.Layers[0].MediaType == inToto
		var subject string
		if attested {
			if d.MediaType != manifestType {
				return document{}, errors.New("expected OCI attestation manifest")
			}
			if wire.Subject != nil {
				target, err := wire.Subject.validate()
				if err != nil || (target.MediaType != manifestType && target.MediaType != dockerManifest) {
					return document{}, errors.New("invalid attestation subject")
				}
				subject = target.Digest
			}
			switch wire.ArtifactType {
			case "":
				if config.MediaType != "application/vnd.oci.image.config.v1+json" {
					return document{}, errors.New("invalid BuildKit config")
				}
			case "application/vnd.docker.attestation.manifest.v1+json":
				if subject == "" || config.MediaType != "application/vnd.oci.empty.v1+json" || config.Size != 2 || config.Digest != "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
					return document{}, errors.New("invalid BuildKit artifact")
				}
			default:
				return document{}, errors.New("unsupported attestation artifact type")
			}
		} else if config.MediaType != "application/vnd.oci.image.config.v1+json" && config.MediaType != "application/vnd.docker.container.image.v1+json" {
			return document{}, fmt.Errorf("unsupported image config %q", config.MediaType)
		}
		m := core.ImageManifest{Descriptor: d, Config: config}
		for i, layer := range wire.Layers {
			l, err := layer.validate()
			if err != nil {
				return document{}, fmt.Errorf("layer %d: %w", i, err)
			}
			if attested && l.MediaType != inToto || !attested && !layerType(l.MediaType) {
				return document{}, fmt.Errorf("unsupported layer type %q", l.MediaType)
			}
			m.Layers = append(m.Layers, l)
		}
		return document{descriptor: d, manifest: m, attestation: attested, subject: subject}, nil
	case indexType, dockerList:
		if wire.Config != nil || wire.Layers != nil {
			return document{}, errors.New("expected an image index")
		}
		out := document{descriptor: d, companions: make(map[string]Companion)}
		for i, entry := range wire.Manifests {
			desc, err := entry.validate()
			if err != nil {
				return document{}, fmt.Errorf("child %d: %w", i, err)
			}
			if desc.MediaType != manifestType && desc.MediaType != dockerManifest {
				return document{}, fmt.Errorf("unsupported child type %q", desc.MediaType)
			}
			c := child{descriptor: desc}
			if p := entry.Platform; p != nil {
				if strings.TrimSpace(p.OS) == "" || strings.TrimSpace(p.Architecture) == "" {
					return document{}, fmt.Errorf("incomplete platform for child %d", i)
				}
				if desc.MediaType == manifestType && p.OS == "unknown" && p.Architecture == "unknown" &&
					entry.Annotations["vnd.docker.reference.type"] == "attestation-manifest" &&
					core.ValidOCIDigest(entry.Annotations["vnd.docker.reference.digest"]) {
					link := Companion{Size: desc.Size, Subject: entry.Annotations["vnd.docker.reference.digest"]}
					if old, ok := out.companions[desc.Digest]; ok && old != link {
						return document{}, errors.New("conflicting attestation descriptors")
					}
					out.companions[desc.Digest] = link
					continue
				}
				c.platform = core.ImagePlatform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant}
			}
			out.children = append(out.children, c)
		}
		if len(out.children) == 0 {
			return document{}, errors.New("image index has no platform manifests")
		}
		return out, nil
	default:
		return document{}, fmt.Errorf("unsupported manifest type %q", d.MediaType)
	}
}

func layerType(t string) bool {
	switch t {
	case "application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip", "application/vnd.oci.image.layer.v1.tar+zstd",
		"application/vnd.oci.image.layer.nondistributable.v1.tar", "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
		"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
		"application/vnd.docker.image.rootfs.diff.tar", "application/vnd.docker.image.rootfs.diff.tar.gzip",
		"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip":
		return true
	}
	return false
}
