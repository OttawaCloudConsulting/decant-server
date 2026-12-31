// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cache owns raw upstream metadata and the artifact catalog. It fetches from each
// repository's upstream and artifact origins, verifies an artifact before anything of it becomes
// readable, and keeps the bytes in a blob.Store.
package cache

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

var (
	// ErrIntegrity means an artifact's bytes did not match the checksum its metadata published,
	// or the metadata published none. Nothing of the artifact was kept.
	ErrIntegrity        = errors.New("cache: artifact failed verification")
	ErrArtifactTooLarge = errors.New("cache: artifact exceeds the 4 GiB limit")
	ErrBudget           = errors.New("cache: over the request's metadata budget")
	// ErrNotFound means upstream answered 404 or 410, or, from Stored, that no copy is stored.
	ErrNotFound = errors.New("cache: upstream has no such document")
	// ErrUpstream means upstream could not be reached or failed, and no stored copy could stand in.
	ErrUpstream = errors.New("cache: upstream failed")
)

var schema = store.Schema{Owner: "cache", Migrations: []string{`
CREATE TABLE cache_metadata (
	repo       TEXT    NOT NULL,
	ref        TEXT    NOT NULL,
	gen        INTEGER NOT NULL,
	blob       TEXT    NOT NULL,
	size       INTEGER NOT NULL,
	etag       TEXT    NOT NULL,
	modified   TEXT    NOT NULL,
	header     TEXT    NOT NULL,
	checked_at INTEGER NOT NULL,
	PRIMARY KEY (repo, ref)
) STRICT, WITHOUT ROWID;
CREATE TABLE cache_artifact (
	repo           TEXT    NOT NULL,
	key            TEXT    NOT NULL,
	version        TEXT    NOT NULL,
	version_digest TEXT    NOT NULL,
	blob           TEXT    NOT NULL,
	size           INTEGER NOT NULL,
	integrity_alg  INTEGER NOT NULL,
	integrity      BLOB    NOT NULL,
	fetched_at     INTEGER NOT NULL,
	PRIMARY KEY (repo, key)
) STRICT, WITHOUT ROWID`,
	`
CREATE TABLE cache_image_parent (
	repo       TEXT    NOT NULL,
	image      TEXT    NOT NULL,
	kind       INTEGER NOT NULL,
	consumer   TEXT    NOT NULL,
	credential_or_source TEXT NOT NULL,
	blob       TEXT    NOT NULL,
	manifest   TEXT    NOT NULL,
	size       INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	PRIMARY KEY (repo, image, kind, consumer, credential_or_source, blob, manifest)
) STRICT;
CREATE INDEX cache_image_expiry ON cache_image_parent (expires_at)`,
	`
CREATE TABLE cache_catalog (
	id TEXT PRIMARY KEY
) STRICT;
INSERT INTO cache_catalog VALUES (lower(hex(randomblob(32))))`,
	`
ALTER TABLE cache_image_parent ADD COLUMN subject TEXT NOT NULL DEFAULT '';
ALTER TABLE cache_image_parent ADD COLUMN is_manifest INTEGER NOT NULL DEFAULT 0`,
}}

type Repo struct {
	ID core.RepoID
	// Upstream is the base URL that every metadata path of the repository is under, and every
	// artifact path that is not an absolute URL.
	Upstream *url.URL
	// ArtifactOrigins maps a URL prefix that metadata may list an artifact under, such as
	// https://files.pythonhosted.org/packages/, to the base URL the artifact is fetched from. A
	// prefix matches byte for byte, with "/" appended when it lacks one, and the longest match
	// wins.
	ArtifactOrigins map[string]*url.URL
	// AllowLocalHash opts this repository into computing and recording a local SHA-256 digest
	// when an adapter returns core.LocalSHA256 (for ecosystems whose metadata publishes no file
	// checksum, such as Go modules and Composer). Repositories without this opt-in refuse
	// core.LocalSHA256 with ErrIntegrity.
	AllowLocalHash bool
	// RedirectOrigins lists HTTPS URL prefixes that Fill may follow one redirect to, forwarding
	// no headers and redacting any query string from logs and errors. When a prefix here is also
	// mapped in ArtifactOrigins, the redirect target is rewritten to that mapped base URL.
	RedirectOrigins []string
}

type Config struct {
	Repos []Repo
	Blobs blob.Store
	// Client fetches from upstream. Its redirect policy is replaced: redirects are not followed. Nil means a client that keeps 16 idle connections per host
	// and waits at most 30 seconds for response headers.
	Client *http.Client
	// TTL is how long a stored metadata document is served before a read revalidates it with a
	// conditional GET. Zero revalidates on every read.
	TTL time.Duration
}

type Cache struct {
	traffic        traffic
	db             *store.DB
	blobs          blob.Store
	client         *http.Client
	ttl            time.Duration
	repos          map[core.RepoID]*url.URL
	repoBaseStr    map[core.RepoID]string
	origins        map[core.RepoID]map[string]*url.URL
	originList     map[core.RepoID][]string
	allowLocalHash map[core.RepoID]bool
	redirects      map[core.RepoID][]string
	docs           group[adapter.RawDocument]
	streams        group[MetadataStream]
	fills          group[Entry]
	metaBlobs      metaBlobCache
	metaRows       metaRowCache
	artifactRows   artifactRowCache
	catalogEpoch   atomic.Uint64
}

// New applies the cache's migrations to db.
func New(ctx context.Context, db *store.DB, cfg Config) (*Cache, error) {
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	c := &Cache{
		db: db, blobs: cfg.Blobs, client: cfg.Client, ttl: cfg.TTL,
		repos:          map[core.RepoID]*url.URL{},
		repoBaseStr:    map[core.RepoID]string{},
		origins:        map[core.RepoID]map[string]*url.URL{},
		originList:     map[core.RepoID][]string{},
		allowLocalHash: map[core.RepoID]bool{},
		redirects:      map[core.RepoID][]string{},
	}
	c.traffic.since = time.Now().UTC()
	if c.client == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.MaxIdleConnsPerHost = 16
		t.ResponseHeaderTimeout = 30 * time.Second
		c.client = &http.Client{Transport: t}
	}
	client := *c.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.client = &client
	for _, r := range cfg.Repos {
		base := dir(r.Upstream)
		c.repos[r.ID] = base
		if isCanonicalOriginPrefix(base.String()) {
			c.repoBaseStr[r.ID] = base.String()
		}
		c.origins[r.ID] = map[string]*url.URL{}
		var fastPfxs []string
		for _, prefix := range slices.Sorted(maps.Keys(r.ArtifactOrigins)) {
			norm := strings.TrimSuffix(prefix, "/") + "/"
			c.origins[r.ID][norm] = dir(r.ArtifactOrigins[prefix])
			if isCanonicalOriginPrefix(norm) {
				fastPfxs = append(fastPfxs, norm)
			}
		}
		// Sort longest prefix first so the fast path matches the same longest prefix as the loop.
		slices.SortFunc(fastPfxs, func(a, b string) int { return len(b) - len(a) })
		if len(fastPfxs) > 0 {
			c.originList[r.ID] = fastPfxs
		}
		if r.AllowLocalHash {
			c.allowLocalHash[r.ID] = true
		}
		if len(r.RedirectOrigins) > 0 {
			pfxs := make([]string, 0, len(r.RedirectOrigins))
			for _, p := range r.RedirectOrigins {
				pfxs = append(pfxs, strings.TrimSuffix(p, "/")+"/")
			}
			c.redirects[r.ID] = pfxs
		}
	}
	return c, nil
}

// CatalogID identifies this catalog across backup and restore.
func (c *Cache) CatalogID(ctx context.Context) (string, error) {
	var id string
	err := c.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow("SELECT id FROM cache_catalog").Scan(&id)
	})
	return id, err
}

func dir(u *url.URL) *url.URL {
	if !strings.HasSuffix(u.Path, "/") {
		return u.JoinPath("/")
	}
	d := *u
	return &d
}

// Entry is one cached artifact. Its bytes were verified before the entry was written.
type Entry struct {
	Repo      core.RepoID
	Key       core.ArtifactKey
	Version   core.VersionRef // as Locate returned it at the first fetch
	Blob      blob.Digest
	Size      int64
	Integrity core.Integrity // the checksum the bytes matched
	Fetched   time.Time
}

// Lookup finds a cached artifact and the version recorded for it when it was first fetched.
func (c *Cache) Lookup(ctx context.Context, repo core.RepoID, key core.ArtifactKey) (Entry, bool, error) {
	if err := ctx.Err(); err != nil {
		return Entry{}, false, err
	}
	if e, ok := c.artifactRows.get(c.db, repo, key); ok {
		return e, true, nil
	}
	epBefore := c.db.Epoch(artifactEpochKey)
	e := Entry{Repo: repo, Key: key}
	var found bool
	err := c.db.Read(ctx, func(tx store.Tx) error {
		var digest string
		var fetched int64
		err := tx.QueryRow(`SELECT version, version_digest, blob, size, integrity_alg, integrity, fetched_at
			FROM cache_artifact WHERE repo = ? AND key = ?`, repo, key).
			Scan(&e.Version.Version, &e.Version.Digest, &digest, &e.Size, &e.Integrity.Algorithm, &e.Integrity.Digest, &fetched)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		e.Fetched = time.Unix(0, fetched)
		e.Blob, err = blob.ParseDigest(digest)
		return err
	})
	if err != nil || !found {
		return Entry{}, false, err
	}
	c.artifactRows.putFromRead(c.db, epBefore, repo, key, e)
	return e, true, nil
}

// Open streams a cached artifact.
func (c *Cache) Open(ctx context.Context, e Entry) (io.ReadCloser, error) {
	return c.blobs.Open(ctx, e.Blob)
}

// Fill fetches an uncached artifact into staging while hashing it, compares the hash with
// at.Integrity, and only on a match commits the blob and then the catalog row. A mismatch, or a
// checksum of HashNone, commits nothing and returns an error wrapping ErrIntegrity. Concurrent
// calls for one key share one fetch, and a key already in the catalog is not fetched again.
func (c *Cache) Fill(ctx context.Context, repo core.RepoID, key core.ArtifactKey, at adapter.Located) (Entry, error) {
	return c.fillVerified(ctx, repo, key, at, fillOptions{size: unknownSize})
}

const (
	unknownSize            = -1
	maxArtifactBytes int64 = 4 << 30
)

type fillOptions struct {
	size  int64
	chart bool
}

type sha256Staged interface {
	Sum256() blob.Digest
}

func (c *Cache) fillVerified(ctx context.Context, repo core.RepoID, key core.ArtifactKey, at adapter.Located, opts fillOptions) (Entry, error) {
	var localHash bool
	if at.Integrity.Algorithm == core.LocalSHA256 {
		if !c.allowLocalHash[repo] || len(at.Integrity.Digest) != 0 {
			return Entry{}, fmt.Errorf("%w: %s %s: local checksum opt-in is not enabled", ErrIntegrity, repo, key)
		}
		localHash = true
	} else if err := checkIntegritySpec(at.Integrity); err != nil {
		return Entry{}, fmt.Errorf("%w: %s %s: %v", ErrIntegrity, repo, key, err)
	}
	u, err := c.resolveArtifact(repo, at.Source.Path)
	if err != nil {
		return Entry{}, err
	}
	return c.fills.do(ctx, string(repo)+"\x00"+string(key), func(ctx context.Context) (Entry, error) {
		if e, ok, err := c.Lookup(ctx, repo, key); err != nil || ok {
			return e, err
		}
		return c.fill(ctx, repo, key, at, u, localHash, opts)
	})
}

func (c *Cache) fill(ctx context.Context, repo core.RepoID, key core.ArtifactKey, at adapter.Located, u *url.URL, localHash bool, opts fillOptions) (Entry, error) {
	var resp *http.Response
	var err error
	if opts.size > maxArtifactBytes {
		return Entry{}, ErrArtifactTooLarge
	}
	limit := maxArtifactBytes
	if opts.size >= 0 {
		limit = opts.size
	}
	fetchURL := u
	if opts.chart {
		resp, err = c.getChart(ctx, u)
		limit = 16 << 20
	} else if len(c.redirects[repo]) > 0 {
		resp, fetchURL, err = c.getWithAllowedRedirect(ctx, repo, u, at.Source.Header)
	} else {
		resp, err = c.get(ctx, u, at.Source.Header, "", "")
	}
	if err != nil {
		return Entry{}, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	defer resp.Body.Close()
	if err := statusErr(resp, fetchURL); err != nil {
		return Entry{}, err
	}
	if limit == maxArtifactBytes && resp.ContentLength > limit {
		return Entry{}, ErrArtifactTooLarge
	}
	staged, err := c.blobs.Stage(ctx)
	if err != nil {
		return Entry{}, err
	}
	defer staged.Abort()
	// Reuse the blob store's SHA-256 digest when available so SHA-256 and LocalSHA256
	// artifacts are hashed once instead of twice, still verifying before Commit.
	ds, reuseSHA256 := staged.(sha256Staged)
	reuseSHA256 = reuseSHA256 && (localHash || at.Integrity.Algorithm == core.SHA256)
	var h hash.Hash
	var dst io.Writer = staged
	if !reuseSHA256 {
		if localHash {
			h = sha256.New()
		} else {
			h, err = hasher(at.Integrity)
			if err != nil {
				return Entry{}, fmt.Errorf("%w: %s %s: %v", ErrIntegrity, repo, key, err)
			}
		}
		dst = io.MultiWriter(staged, h)
	}
	n, err := copyArtifactSized(dst, resp.Body, limit, resp.ContentLength)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: GET %s: %v", ErrUpstream, safeURL(fetchURL), err)
	}
	if localHash && resp.ContentLength > 0 && n < resp.ContentLength {
		return Entry{}, fmt.Errorf("%w: GET %s: truncated response (%d of %d bytes)", ErrUpstream, safeURL(fetchURL), n, resp.ContentLength)
	}
	if n > maxArtifactBytes {
		return Entry{}, ErrArtifactTooLarge
	}
	if opts.size >= 0 && n != opts.size {
		return Entry{}, fmt.Errorf("%w: %s %s: expected %d bytes", ErrIntegrity, repo, key, opts.size)
	}
	if n > limit {
		return Entry{}, ErrBudget
	}
	var got []byte
	if reuseSHA256 {
		sum := ds.Sum256()
		got = sum[:]
	} else {
		got = h.Sum(nil)
	}
	integrity := at.Integrity
	if localHash {
		integrity = core.Integrity{Algorithm: core.LocalSHA256, Digest: slices.Clone(got)}
	} else if !bytes.Equal(got, at.Integrity.Digest) {
		return Entry{}, fmt.Errorf("%w: %s %s: got %x, want %x", ErrIntegrity, repo, key, got, at.Integrity.Digest)
	}
	d, err := staged.Commit(ctx)
	if err != nil {
		return Entry{}, err
	}
	catalogEpochBefore := c.catalogEpoch.Load()
	e := Entry{Repo: repo, Key: key, Version: at.Version, Blob: d, Size: n, Integrity: integrity, Fetched: time.Now()}
	var inserted bool
	err = c.db.Write(ctx, func(tx store.Tx) error {
		res, err := tx.Exec(`INSERT INTO cache_artifact
			(repo, key, version, version_digest, blob, size, integrity_alg, integrity, fetched_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (repo, key) DO NOTHING`,
			repo, key, e.Version.Version, e.Version.Digest, d.String(), n, e.Integrity.Algorithm, e.Integrity.Digest, e.Fetched.UnixNano())
		if err != nil {
			return err
		}
		if rows, _ := res.RowsAffected(); rows > 0 {
			inserted = true
		}
		return nil
	})
	if err != nil {
		return Entry{}, err
	}
	if inserted {
		c.artifactRows.putFromWrite(c.db, catalogEpochBefore, &c.catalogEpoch, repo, key, e)
	}
	return e, nil
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// getWithAllowedRedirect follows at most one HTTPS redirect whose Location is under an
// approved RedirectOrigins prefix for repo. No request headers are forwarded to the target,
// and any signed query string is kept out of errors. If the same prefix is mapped in
// ArtifactOrigins, the request is rewritten to the mapped base URL for offline replay.
func (c *Cache) getWithAllowedRedirect(ctx context.Context, repo core.RepoID, u *url.URL, h map[string][]string) (*http.Response, *url.URL, error) {
	resp, err := c.get(ctx, u, h, "", "")
	if err != nil || !isRedirect(resp.StatusCode) {
		return resp, u, err
	}
	loc := resp.Header.Get("Location")
	target, err := url.Parse(loc)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
		return resp, u, nil
	}
	for seg := range strings.SplitSeq(target.Path, "/") {
		if seg == "." || seg == ".." {
			return resp, u, nil
		}
	}
	basePath := target.Scheme + "://" + target.Host + target.EscapedPath()
	var matched string
	for _, pfx := range c.redirects[repo] {
		if strings.HasPrefix(basePath, pfx) && len(pfx) > len(matched) {
			matched = pfx
		}
	}
	if matched == "" {
		return resp, u, nil
	}
	fetchURL := target
	if mapped, ok := c.origins[repo][matched]; ok {
		rel := strings.TrimPrefix(basePath, matched)
		// Parse as a rooted path so a colon in the first segment (as proxy.golang.org's
		// GCS object names contain, e.g. "...-github.com:aws:aws-sdk-go-v1.55.8.zip") is
		// not rejected by url.Parse as a scheme separator.
		ref, err := url.Parse("/" + rel)
		if err != nil || rel == "" || strings.HasPrefix(rel, "/") || ref.RawQuery != "" || ref.ForceQuery || strings.Contains(rel, "#") {
			return resp, u, nil
		}
		for seg := range strings.SplitSeq(ref.Path, "/") {
			if seg == "." || seg == ".." {
				return resp, u, nil
			}
		}
		rewritten := mapped.JoinPath(strings.TrimPrefix(ref.EscapedPath(), "/"))
		rewritten.RawQuery = target.RawQuery
		fetchURL = rewritten
	}
	resp.Body.Close()
	resp, err = c.get(ctx, fetchURL, nil, "", "")
	if err != nil {
		// Never leak a signed query string from fetchURL.
		return nil, fetchURL, fmt.Errorf("GET %s: redirect fetch failed", safeURL(fetchURL))
	}
	return resp, fetchURL, nil
}

// safeURL returns u without credentials, query parameters, or fragments, so signed URLs
// never appear in logs or errors.
func safeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	cp := *u
	cp.RawQuery = ""
	cp.ForceQuery = false
	cp.Fragment = ""
	cp.RawFragment = ""
	return cp.Redacted()
}

func checkIntegritySpec(want core.Integrity) error {
	var size int
	switch want.Algorithm {
	case core.SHA1:
		size = sha1.Size
	case core.SHA256:
		size = sha256.Size
	case core.SHA512:
		size = sha512.Size
	case core.HashNone:
		return errors.New("the metadata publishes no checksum")
	default:
		return fmt.Errorf("unknown hash algorithm %d", want.Algorithm)
	}
	if len(want.Digest) != size {
		return fmt.Errorf("expected digest has %d bytes, not %d", len(want.Digest), size)
	}
	return nil
}

func hasher(want core.Integrity) (hash.Hash, error) {
	var h hash.Hash
	switch want.Algorithm {
	case core.SHA1:
		h = sha1.New()
	case core.SHA256:
		h = sha256.New()
	case core.SHA512:
		h = sha512.New()
	case core.HashNone:
		return nil, errors.New("the metadata publishes no checksum")
	default:
		return nil, fmt.Errorf("unknown hash algorithm %d", want.Algorithm)
	}
	if len(want.Digest) != h.Size() {
		return nil, fmt.Errorf("expected digest has %d bytes, not %d", len(want.Digest), h.Size())
	}
	return h, nil
}

// Upstream returns the configured upstream base URL for repo, or nil if unknown.
func (c *Cache) Upstream(repo core.RepoID) *url.URL {
	return c.repos[repo]
}

func isCanonicalOriginPrefix(pfx string) bool {
	u, err := url.Parse(pfx)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
		u.User != nil || u.Opaque != "" || u.ForceQuery || u.RawQuery != "" ||
		strings.Contains(pfx, "#") || u.String() != pfx || !strings.HasSuffix(u.Path, "/") {
		return false
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// fastValidArtifactRelPath reports whether rel is a clean non-empty relative path guaranteed
// to pass url.Parse, ResolveReference, and join without percent-escapes, dot segments,
// empty segments, queries, fragments, or schemes.
func fastValidArtifactRelPath(rel string) bool {
	if len(rel) == 0 || rel[0] == '/' {
		return false
	}
	segStart := 0
	for i := range len(rel) {
		c := rel[i]
		if c == '/' {
			seg := rel[segStart:i]
			if seg == "" || seg == "." || seg == ".." {
				return false
			}
			segStart = i + 1
			continue
		}
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '~' || c == '+') {
			return false
		}
	}
	seg := rel[segStart:]
	return seg != "" && seg != "." && seg != ".."
}

// ArtifactSource checks whether raw is an allowed archive URL for repo — either under one of
// repo's configured artifact_origins (returning the validated absolute URL) or under repo's
// upstream base URL (returning the validated path relative to upstream). It rejects query
// strings, fragments, user info, and dot segments.
func (c *Cache) ArtifactSource(repo core.RepoID, raw string) (string, bool) {
	base := c.repos[repo]
	if base == nil || raw == "" {
		return "", false
	}
	// Zero-allocation fast path for canonical URLs under a configured artifact origin or upstream.
	for _, pfx := range c.originList[repo] {
		if strings.HasPrefix(raw, pfx) {
			if fastValidArtifactRelPath(raw[len(pfx):]) {
				return raw, true
			}
			break
		}
	}
	if baseStr := c.repoBaseStr[repo]; baseStr != "" && strings.HasPrefix(raw, baseStr) {
		rel := raw[len(baseStr):]
		if fastValidArtifactRelPath(rel) {
			return rel, true
		}
	}

	ref, err := url.Parse(raw)
	if err != nil || ref.User != nil || ref.Opaque != "" || ref.ForceQuery || ref.RawQuery != "" ||
		strings.Contains(raw, "#") || ref.Path == "" {
		return "", false
	}
	for seg := range strings.SplitSeq(ref.Path, "/") {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	u := base.ResolveReference(ref)
	source := u.String()
	for i := strings.LastIndexByte(source, '/'); i >= 0; i = strings.LastIndexByte(source[:i], '/') {
		if _, ok := c.origins[repo][source[:i+1]]; ok {
			if _, err := c.resolveArtifact(repo, source); err == nil {
				return source, true
			}
			return "", false
		}
	}
	relative, ok := strings.CutPrefix(source, base.String())
	if !ok {
		return "", false
	}
	if _, err := c.resolve(repo, relative); err != nil {
		return "", false
	}
	return relative, true
}

func (c *Cache) resolve(repo core.RepoID, p string) (*url.URL, error) {
	base, ok := c.repos[repo]
	if !ok {
		return nil, fmt.Errorf("cache: unknown repository %q", repo)
	}
	return join(base, p, "the repository's upstream")
}

func (c *Cache) resolveOrigin(repo core.RepoID, p string) (*url.URL, bool, error) {
	for i := strings.LastIndexByte(p, '/'); i >= 0; i = strings.LastIndexByte(p[:i], '/') {
		if base, ok := c.origins[repo][p[:i+1]]; ok {
			u, err := join(base, p[i+1:], "the artifact origin "+p[:i+1])
			return u, true, err
		}
	}
	return nil, false, nil
}

func (c *Cache) resolveArtifact(repo core.RepoID, p string) (*url.URL, error) {
	if u, ok, err := c.resolveOrigin(repo, p); ok {
		return u, err
	}
	if base, ok := c.repos[repo]; ok && base.User == nil && base.RawQuery == "" && !base.ForceQuery && base.Fragment == "" {
		if rel, ok := strings.CutPrefix(p, base.String()); ok {
			return join(base, rel, "the repository's upstream")
		}
	}
	return c.resolve(repo, p)
}

// A dot segment is refused even when percent-encoded, because an upstream may decode %2e%2e
// before it resolves the path.
func join(base *url.URL, p, under string) (*url.URL, error) {
	ref, err := url.Parse(p)
	if err != nil {
		return nil, fmt.Errorf("cache: upstream path %q: %w", p, err)
	}
	if p == "" || ref.Scheme != "" || ref.Host != "" || ref.User != nil || ref.ForceQuery || ref.RawQuery != "" ||
		strings.Contains(p, "#") || strings.HasPrefix(ref.Path, "/") {
		return nil, fmt.Errorf("cache: upstream path %q is not a path relative to %s", p, under)
	}
	for seg := range strings.SplitSeq(ref.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, fmt.Errorf("cache: upstream path %q has a dot segment", p)
		}
	}
	return base.JoinPath(ref.EscapedPath()), nil
}

// get sends a GET with the adapter's headers, made conditional on whichever validators are set.
func (c *Cache) get(ctx context.Context, u *url.URL, h map[string][]string, etag, modified string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, vs := range h {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", "decant")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	return c.client.Do(req)
}

// statusErr maps every status but 200 to ErrNotFound or ErrUpstream. An upstream URL may hold
// credentials or signed query parameters, and errors are logged, so every error quotes safeURL(u).
func statusErr(resp *http.Response, u *url.URL) error {
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound, http.StatusGone:
		return fmt.Errorf("%w: GET %s: %s", ErrNotFound, safeURL(u), resp.Status)
	}
	return fmt.Errorf("%w: GET %s: %s", ErrUpstream, safeURL(u), resp.Status)
}

// copyArtifact stages at most limit bytes. Count one extra byte, if present,
// to distinguish an exact fit from a longer stream without staging the excess.
func copyArtifact(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	return copyArtifactSized(dst, src, limit, -1)
}

func copyArtifactSized(dst io.Writer, src io.Reader, limit, sizeHint int64) (int64, error) {
	n, err := copyBodySized(dst, io.LimitReader(src, limit), sizeHint)
	if err != nil || n < limit {
		return n, err
	}
	extra, err := io.CopyN(io.Discard, src, 1)
	if err == io.EOF {
		return n, nil
	}
	return n + extra, err
}

// copyBodySized copies an upstream body through a size-tiered pooled buffer so
// large tarballs keep 256 KiB throughput while concurrent small fetches avoid
// pinning 256 KiB buffers per goroutine.
const (
	copyBodySmallSize = 16 << 10
	copyBodyMedSize   = 64 << 10
	copyBodyBufSize   = 256 << 10
)

var (
	copySmallBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, copyBodySmallSize)
			return &b
		},
	}
	copyMedBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, copyBodyMedSize)
			return &b
		},
	}
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, copyBodyBufSize)
			return &b
		},
	}
)

func copyBodySized(dst io.Writer, src io.Reader, sizeHint int64) (int64, error) {
	pool := &copyBufPool
	switch {
	case sizeHint >= 0 && sizeHint <= copyBodySmallSize:
		pool = &copySmallBufPool
	case sizeHint > copyBodySmallSize && sizeHint <= copyBodyBufSize:
		pool = &copyMedBufPool
	}
	p := pool.Get().(*[]byte)
	defer pool.Put(p)
	return io.CopyBuffer(dst, src, *p)
}

// WaitIdle drains detached fetches after all callers have stopped.
func (c *Cache) WaitIdle() {
	c.docs.active.Wait()
	c.streams.active.Wait()
	c.fills.active.Wait()
}

// CatalogEpoch rises whenever ClearCatalog wipes stored metadata rows.
func (c *Cache) CatalogEpoch() uint64 {
	return c.catalogEpoch.Load()
}

// ClearCatalog removes references but keeps the catalog binding. The desktop
// gateway and scanner must be paused and all detached fetches drained.
func (c *Cache) ClearCatalog(ctx context.Context, clearScans func(store.Tx) error) error {
	err := c.db.Write(ctx, func(tx store.Tx) error {
		for _, query := range []string{"DELETE FROM cache_image_parent", "DELETE FROM cache_artifact", "DELETE FROM cache_metadata"} {
			if _, err := tx.Exec(query); err != nil {
				return err
			}
		}
		if clearScans != nil {
			return clearScans(tx)
		}
		return nil
	})
	if err == nil {
		c.catalogEpoch.Add(1)
		c.metaBlobs.clear()
		c.metaRows.invalidate(c.db)
		c.artifactRows.invalidate(c.db)
	}
	return err
}

const (
	artifactEpochKey        = "cache_artifact"
	maxArtifactCacheEntries = 4096
)

type artifactRowKey struct {
	repo core.RepoID
	key  core.ArtifactKey
}

type artifactRowCache struct {
	mu    sync.RWMutex
	epoch uint64
	items map[artifactRowKey]Entry
}

func (ac *artifactRowCache) get(db *store.DB, repo core.RepoID, key core.ArtifactKey) (Entry, bool) {
	if db.Closed() {
		return Entry{}, false
	}
	ep := db.Epoch(artifactEpochKey)
	ac.mu.RLock()
	if ac.epoch == ep {
		e, ok := ac.items[artifactRowKey{repo: repo, key: key}]
		ac.mu.RUnlock()
		return e, ok
	}
	ac.mu.RUnlock()
	return Entry{}, false
}

func (ac *artifactRowCache) putFromRead(db *store.DB, epBefore uint64, repo core.RepoID, key core.ArtifactKey, e Entry) {
	if db.Closed() || db.Epoch(artifactEpochKey) != epBefore {
		return
	}
	ac.mu.Lock()
	if db.Epoch(artifactEpochKey) == epBefore {
		if ac.items == nil || ac.epoch != epBefore {
			ac.items = make(map[artifactRowKey]Entry, 64)
			ac.epoch = epBefore
		} else if len(ac.items) >= maxArtifactCacheEntries {
			clear(ac.items)
		}
		ac.items[artifactRowKey{repo: repo, key: key}] = e
	}
	ac.mu.Unlock()
}

func (ac *artifactRowCache) putFromWrite(db *store.DB, catalogEpochBefore uint64, catalogEpoch *atomic.Uint64, repo core.RepoID, key core.ArtifactKey, e Entry) {
	ac.mu.Lock()
	newEp := db.BumpEpoch(artifactEpochKey)
	if catalogEpoch.Load() != catalogEpochBefore {
		clear(ac.items)
		ac.epoch = newEp
		ac.mu.Unlock()
		return
	}
	if ac.items == nil || ac.epoch+1 != newEp {
		ac.items = make(map[artifactRowKey]Entry, 64)
	} else if len(ac.items) >= maxArtifactCacheEntries {
		clear(ac.items)
	}
	ac.epoch = newEp
	k := artifactRowKey{repo: repo, key: key}
	if _, exists := ac.items[k]; !exists {
		ac.items[k] = e
	}
	ac.mu.Unlock()
}

func (ac *artifactRowCache) invalidate(db *store.DB) {
	ac.mu.Lock()
	newEp := db.BumpEpoch(artifactEpochKey)
	clear(ac.items)
	ac.epoch = newEp
	ac.mu.Unlock()
}
