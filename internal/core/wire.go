// SPDX-License-Identifier: AGPL-3.0-or-later

package core

// Inbound and Response keep net/http out of adapters.
type Inbound struct {
	Method string
	Path   string // path below the repository prefix
	Query  map[string][]string
	Header map[string][]string
	Body   []byte // present only for small request bodies (npm audit); capped by gateway
}

type Response struct {
	Status int
	Header map[string][]string
	Body   []byte
}

// Scheme is "bearer", "basic", "apikey" or "none". For "basic", Secret is the password that the
// adapter decoded from the header, and the username is the adapter's to check.
type PresentedCredential struct{ Scheme, Secret string }

// UpstreamRef is a path and headers relative to the repository's upstream base. An artifact's path
// may instead be an absolute URL under one of the repository's artifact origins.
type UpstreamRef struct {
	Path   string
	Header map[string][]string
}

type HashAlgorithm uint8

const (
	HashNone HashAlgorithm = iota + 1 // the ecosystem's metadata publishes no checksum
	SHA1
	SHA256
	SHA512
	LocalSHA256 // no published checksum; cache computes and records SHA-256 of the first complete copy
)

// Integrity is an expected digest. Digest holds the raw digest bytes; nil when Algorithm is
// HashNone, or before cache.Fill computes it for LocalSHA256.
type Integrity struct {
	Algorithm HashAlgorithm
	Digest    []byte
}
