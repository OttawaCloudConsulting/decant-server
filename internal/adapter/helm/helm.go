// SPDX-License-Identifier: AGPL-3.0-or-later

// Package helm identifies charts in repository indexes and OCI manifests.
package helm

import (
	"errors"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const (
	ConfigMediaType     = "application/vnd.cncf.helm.config.v1+json"
	ChartMediaType      = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	provenanceMediaType = "application/vnd.cncf.helm.chart.provenance.v1.prov"
)

type Manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
}

type Descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

func (d Descriptor) valid() bool {
	return d.Size > 0 && core.ValidOCIDigest(d.Digest)
}

// Chart requires exactly one chart and allows one optional provenance layer.
// The caller must verify the bytes against each descriptor before use.
func (m Manifest) Chart() (Descriptor, error) {
	if m.SchemaVersion != 2 || (m.MediaType != "" && m.MediaType != "application/vnd.oci.image.manifest.v1+json") ||
		m.Config.MediaType != ConfigMediaType || !m.Config.valid() {
		return Descriptor{}, errors.New("helm: invalid OCI chart manifest")
	}
	var chart Descriptor
	var provenance bool
	for _, layer := range m.Layers {
		if !layer.valid() {
			return Descriptor{}, errors.New("helm: invalid layer descriptor")
		}
		switch {
		case layer.MediaType == ChartMediaType && chart.MediaType == "":
			chart = layer
		case layer.MediaType == provenanceMediaType && !provenance:
			provenance = true
		default:
			return Descriptor{}, errors.New("helm: unexpected or duplicate layer")
		}
	}
	if chart.MediaType == "" {
		return Descriptor{}, errors.New("helm: missing chart layer")
	}
	return chart, nil
}

// Tag encodes an explicit chart version as a Helm OCI tag.
func Tag(version string) (string, error) {
	if len(version) > 128 {
		return "", errors.New("helm: OCI tag too long")
	}
	c, _ := vercmp.For(core.Helm)
	if _, err := c.Parse(version); err != nil {
		return "", err
	}
	return strings.Replace(version, "+", "_", 1), nil
}

// Version restores the build separator and rejects noncanonical tags.
func Version(tag string) (string, error) {
	version := strings.Replace(tag, "_", "+", 1)
	if encoded, err := Tag(version); err != nil || encoded != tag {
		return "", errors.New("helm: invalid chart tag")
	}
	return version, nil
}
