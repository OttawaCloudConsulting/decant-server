// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import "strings"

type Ecosystem string // "npm", "pypi", "maven", "nuget", "go", "rubygems", "cargo", "composer", "oci", "helm"

const (
	NPM      Ecosystem = "npm"
	PyPI     Ecosystem = "pypi"
	NuGet    Ecosystem = "nuget"
	Maven    Ecosystem = "maven"
	Go       Ecosystem = "go"
	RubyGems Ecosystem = "rubygems"
	Cargo    Ecosystem = "cargo"
	Composer Ecosystem = "composer"
	OCI      Ecosystem = "oci"
	Helm     Ecosystem = "helm"
)

// NameRule is how an ecosystem writes a package's identity.
type NameRule struct {
	// Normalize returns the form of a name that the ecosystem treats as the package's identity.
	// Nil keeps names as written.
	Normalize func(string) string
	// ASCII is set when every name in the ecosystem is ASCII.
	ASCII bool
}

// NameRules holds each ecosystem's NameRule. An ecosystem with no entry keeps names as written.
// npm names such as JSONStream are case-sensitive. A PyPI name's identity is its PEP 503 form.
// A NuGet id is case-insensitive and may hold non-ASCII letters, so rules can name the
// look-alike ids that malware publishes. A Maven name is group:artifact as written, and
// case-sensitive. A Go module path is lower-cased for rules, advisories and audit events, while
// its original spelling is kept for upstream requests and cached file keys. RubyGems names are
// kept as written: they are case-sensitive, and '-' and '_' differ. A Cargo crate name is
// lower-cased with '_' turned into '-' for rules, advisories and audit events, while upstream
// requests keep '-' and '_' as published and .crate downloads keep the index line's exact name.
// A Composer package name is vendor/name in lower-case ASCII. Helm chart names follow their lowercase OCI repository name.
var NameRules = map[Ecosystem]NameRule{
	NPM:      {},
	PyPI:     {Normalize: pep503, ASCII: true},
	NuGet:    {Normalize: strings.ToLower},
	Maven:    {},
	Go:       {Normalize: strings.ToLower, ASCII: true},
	RubyGems: {},
	Cargo:    {Normalize: cargoName, ASCII: true},
	Composer: {Normalize: strings.ToLower, ASCII: true},
	OCI:      {ASCII: true},
	Helm:     {ASCII: true},
}

// NormalizeName returns name in the form that the ecosystem's NameRule gives.
func (e Ecosystem) NormalizeName(name string) string {
	if n := NameRules[e].Normalize; n != nil {
		return n(name)
	}
	return name
}

// cargoName lowers name and turns each '_' into '-'.
func cargoName(name string) string {
	needsChange := false
	for i := range len(name) {
		c := name[i]
		if ('A' <= c && c <= 'Z') || c == '_' || c >= 0x80 {
			needsChange = true
			break
		}
	}
	if !needsChange {
		return name
	}
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// pep503 lowers name and turns each run of '-', '_' and '.' into one '-'.
func pep503(name string) string {
	b := make([]byte, 0, len(name))
	for _, c := range []byte(strings.ToLower(name)) {
		if c == '-' || c == '_' || c == '.' {
			if len(b) > 0 && b[len(b)-1] == '-' {
				continue
			}
			c = '-'
		}
		b = append(b, c)
	}
	return string(b)
}

type RepoID string // a configured repository: one ecosystem, one upstream

// PackageRef names a package in its ecosystem's normalized form
// (PEP 503 for PyPI, lower-case id for NuGet, "group:artifact" for Maven).
type PackageRef struct {
	Ecosystem Ecosystem
	Name      string
}

// VersionRef is one version as the ecosystem writes it. Digest is set when the
// identity of the content matters to findings (OCI manifests).
type VersionRef struct{ Version, Digest string }

// ImageDescriptor identifies the exact bytes of a manifest, index, config or layer.
// Digest includes the algorithm prefix ("sha256:") and Size is in bytes.
type ImageDescriptor struct {
	Digest    string
	Size      int64
	MediaType string
}

// ImageManifest describes one image. Layers retain their original order and
// multiplicity. Platform comes from the parent index, if present.
type ImageManifest struct {
	Descriptor ImageDescriptor
	Platform   ImagePlatform
	Config     ImageDescriptor
	Layers     []ImageDescriptor
}

type ImagePlatform struct {
	OS, Architecture, Variant string
}

// Image is a resolved registry reference. Name is the full image path within
// Repo. For a single manifest, Descriptor is Manifests[0].Descriptor. For an
// index it identifies the index and Manifests follows its platform order.
type Image struct {
	Repo       RepoID
	Name       string
	Descriptor ImageDescriptor
	Manifests  []ImageManifest
}

type ArtifactKey string // stable key of one file within a repo, chosen by the adapter

type (
	ConsumerID   string
	CredentialID string
	GroupID      string
	RuleID       string
	ActorID      string
	ReasonCode   string
)
