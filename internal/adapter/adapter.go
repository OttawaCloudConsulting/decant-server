// SPDX-License-Identifier: AGPL-3.0-or-later

package adapter

import (
	"context"
	"errors"
	"net/url"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type Kind uint8

const (
	Metadata      Kind = iota + 1 // a document listing versions of one package
	Artifact                      // one file of one version
	Plumbing                      // a repository document built from the gateway's base URL alone (NuGet service index)
	AdvisoryFeed                  // the versions decant warns this consumer about (NuGet VulnerabilityInfo)
	AdvisoryQuery                 // a client-supplied list of package versions (npm audit bulk)
	PassThrough                   // an upstream document passed through without version filtering or decision events
)

type Request struct {
	Kind       Kind
	Credential core.PresentedCredential // extracted the way this ecosystem's client sends it
	Package    core.PackageRef          // Metadata and Artifact only
	Artifact   core.ArtifactKey         // Artifact only
	Variant    string                   // adapter-private: abbreviated packument, ".sha1" sidecar, registration page
	Upstream   core.UpstreamRef         // where the raw metadata document for this request lives upstream
}

type Adapter interface {
	Ecosystem() core.Ecosystem
	// Parse classifies a request. Pure: no I/O, no state.
	Parse(in core.Inbound) (Request, error)
	// Index parses the raw upstream metadata behind req: a packument, a simple-index page,
	// a maven-metadata.xml, a NuGet registration index with its external pages, an OCI
	// tag resolution or image index. src is the adapter's only way to read upstream data.
	Index(ctx context.Context, req Request, src MetadataSource) (Index, error)
	// Refuse renders a withheld artifact in the client's protocol.
	Refuse(req Request, r Refusal) core.Response
	// Challenge is the 401 this ecosystem's client expects.
	Challenge(req Request) core.Response
}

// AdvisoryQuerier decodes a bounded request body after gateway has identified and
// rate-limited the caller. Results are in query order, including uncached versions.
type AdvisoryQuerier interface {
	ParseAdvisoryQuery(body []byte) ([]PackageQuery, error)
	RenderAdvisoryQuery(results []core.PackageDecisions) (core.Response, error)
}

type PackageQuery struct {
	Package  core.PackageRef
	Versions []core.VersionRef
}

var ErrQueryTooLarge = errors.New("too many packages or versions in advisory query")

// ErrAllWithheld is returned by Index.Render when a single-version metadata endpoint
// (such as Go's /@latest) has no allowed version to serve and must answer with Refuse
// without caching or an ETag.
var ErrAllWithheld = errors.New("adapter: all versions withheld")

// PassThroughRenderer is an optional interface for adapters whose Parse returns PassThrough
// requests and that control headers or transform the cached upstream document (for example,
// setting Content-Type for Go .info/.mod or rewriting Composer packages.json). upstream is
// the repository's configured upstream base URL. When an adapter does not implement it,
// gateway streams the cached bytes directly from the blob store.
type PassThroughRenderer interface {
	RenderPassThrough(req Request, base, upstream *url.URL, doc RawDocument) (core.Response, error)
}

// PassThroughStreamPolicy is an optional interface for adapters whose PassThrough documents
// should be streamed directly from the blob store with HEAD, conditional If-None-Match (304),
// Range (206/416), If-Range, and Repr-Digest support, without loading the full document into
// memory. When stream is false, gateway falls back to PassThroughRenderer.
type PassThroughStreamPolicy interface {
	PassThroughHeaders(req Request, upstreamHeader map[string][]string) (header map[string][]string, stream bool)
}

// Plumber is an adapter whose Parse returns Plumbing requests. gateway type-asserts it, and
// answers 404 to a Plumbing request when the adapter lacks it.
type Plumber interface {
	// RenderPlumbing builds the document from base, this repository's URL on the host the client
	// called. It reads nothing.
	RenderPlumbing(req Request, base *url.URL) core.Response
}

// AdvisoryFeeder is an adapter whose Parse returns AdvisoryFeed requests. gateway type-asserts
// it, and answers 404 to an AdvisoryFeed request when the adapter lacks it.
type AdvisoryFeeder interface {
	// FeedRequest maps a metadata document this repository has stored to the Metadata request
	// whose Index lists its package's versions. It reports false for a document that lists no
	// package's versions, and accepts at most one document per package.
	FeedRequest(ref core.UpstreamRef) (Request, bool)
	RenderFeed(req Request, feed Feed) (core.Response, error)
}

// Feed is every version that decant warns one consumer about, among the packages this
// repository has stored.
type Feed struct {
	Base      *url.URL
	RequestID string
	Entries   []FeedEntry // in the order of the stored documents, then of each Index's Versions
}

// FeedEntry is one version whose decision has effect Warn.
type FeedEntry struct {
	Package  core.PackageRef
	Version  core.VersionRef
	Severity core.Severity // the severity of the version's most severe finding
	Explain  *url.URL      // the public osv.dev page of that most severe finding
}

type Index interface {
	// Versions lists every version this document mentions.
	Versions() []core.VersionRef
	// Locate maps an artifact to its version, upstream location and expected checksum.
	Locate(key core.ArtifactKey) (Located, bool)
	// Render produces the client document. It must omit every version for which
	// view.Withheld reports true, repair anything that pointed at an omitted version,
	// and be deterministic: equal inputs give equal bytes.
	Render(view View) (core.Response, error)
}

type Located struct {
	Version   core.VersionRef
	Source    core.UpstreamRef // path and headers relative to the repository's upstream base, or an absolute URL under one of its artifact origins
	Integrity core.Integrity   // algorithm and expected digest; None when the ecosystem's metadata has none
}

// MetadataSource is a read-only, repository-scoped view of raw upstream metadata, implemented
// by cache. It serves only metadata documents (never artifact bytes), only under this
// repository's upstream, with a per-request document and size budget. It returns the raw
// document with its headers, because an OCI tag resolves to the Docker-Content-Digest header
// or, when that is absent, to the digest of the manifest bytes.
type MetadataSource interface {
	Read(ctx context.Context, ref core.UpstreamRef) (RawDocument, error)
}

// ArtifactSourceChecker is optionally implemented by MetadataSource values backed by cache,
// letting an adapter ask whether an archive URL is allowed under the repository's upstream or
// artifact_origins and obtain the normalized path for Located.Source.Path.
type ArtifactSourceChecker interface {
	ArtifactSource(raw string) (string, bool)
}

type RawDocument struct {
	Header map[string][]string
	Body   []byte
	Gen    uint64   // raw-cache generation; Locate results are valid for this generation
	Digest [32]byte // content-addressed SHA-256 digest of Body when supplied by cache
}

// Explain is the UI page for this request ID.
type Refusal struct {
	Decision  core.Decision
	RequestID string
	Explain   *url.URL
}

type View struct {
	Base           *url.URL
	Withheld       func(core.VersionRef) bool
	Warning        func(core.VersionRef) (text string, ok bool) // for channels such as npm "deprecated"
	ArtifactSource func(raw string) (string, bool)              // optional: checks whether an archive URL is under upstream or artifact_origins
}
