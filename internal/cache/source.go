// SPDX-License-Identifier: AGPL-3.0-or-later

package cache

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// Budget bounds the raw metadata one request may read.
type Budget struct {
	Docs     int
	DocBytes int64
}

// DefaultBudget fits the full renovate packument, 77 MB in December 2026, under its byte cap.
var DefaultBudget = Budget{Docs: 4, DocBytes: 128 << 20}

// Source returns the MetadataSource handed to adapters for one request. Each Read returns the
// stored document, revalidated upstream once it is older than the TTL, and serves the stored copy
// when upstream fails. Concurrent reads of one document share one load. The returned Body and
// Header are shared between those readers and must not be modified.
func (c *Cache) Source(repo core.RepoID, b Budget) adapter.MetadataSource {
	return &source{c: c, repo: repo, budget: b, ttl: c.ttl}
}

// Revalidate is Source for a caller that knows the stored copy may be out of date, such as one
// that looked for a version the copy does not list. Each Read sends the conditional GET whatever
// the TTL, and still serves the stored copy when upstream fails.
func (c *Cache) Revalidate(repo core.RepoID, b Budget) adapter.MetadataSource {
	return &source{c: c, repo: repo, budget: b}
}

// Stored is Source for a caller that must not reach upstream, such as the advisory feed. Each
// Read serves the stored copy whatever its age, and a document that is not stored is ErrNotFound.
func (c *Cache) Stored(repo core.RepoID, b Budget) adapter.MetadataSource {
	return &stored{c: c, repo: repo, budget: b}
}

// StoredRefs lists the upstream refs of the metadata documents stored for repo, ordered by path
// and then headers.
func (c *Cache) StoredRefs(ctx context.Context, repo core.RepoID) ([]core.UpstreamRef, error) {
	var refs []core.UpstreamRef
	err := c.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT ref FROM cache_metadata WHERE repo = ? ORDER BY ref`, repo)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			if err := rows.Scan(&key); err != nil {
				return err
			}
			refs = append(refs, parseRefKey(key))
		}
		return rows.Err()
	})
	return refs, err
}

type source struct {
	c      *Cache
	repo   core.RepoID
	budget Budget
	// ttl is how old a stored copy may be and still be served without a conditional GET.
	ttl   time.Duration
	reads atomic.Int64
}

// ReadMetadata performs a single metadata Read under repo and budget without allocating a
// per-request MetadataSource wrapper. It enforces the same path validation, budget, TTL, and
// single-flight semantics as Cache.Source(repo, b).Read(ctx, ref).
func (c *Cache) ReadMetadata(ctx context.Context, repo core.RepoID, b Budget, ref core.UpstreamRef) (adapter.RawDocument, error) {
	if b.Docs < 1 {
		return adapter.RawDocument{}, fmt.Errorf("%w: read 1 of %d documents", ErrBudget, b.Docs)
	}
	return c.readOne(ctx, repo, ref, b.DocBytes, c.ttl)
}

func (s *source) ArtifactSource(raw string) (string, bool) {
	return s.c.ArtifactSource(s.repo, raw)
}

func (s *source) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	if n := s.reads.Add(1); n > int64(s.budget.Docs) {
		return adapter.RawDocument{}, fmt.Errorf("%w: read %d of %d documents", ErrBudget, n, s.budget.Docs)
	}
	return s.c.readOne(ctx, s.repo, ref, s.budget.DocBytes, s.ttl)
}

func (c *Cache) readOne(ctx context.Context, repo core.RepoID, ref core.UpstreamRef, limit int64, ttl time.Duration) (adapter.RawDocument, error) {
	var u *url.URL
	if fastValidRelPath(ref.Path) {
		if _, ok := c.repos[repo]; !ok {
			return adapter.RawDocument{}, fmt.Errorf("cache: unknown repository %q", repo)
		}
	} else {
		var err error
		if u, err = c.resolve(repo, ref.Path); err != nil {
			return adapter.RawDocument{}, err
		}
	}
	key := refKey(ref)
	if ttl > 0 {
		m, body, hasBody, stored, err := c.metadataWithBody(ctx, repo, key)
		if err != nil {
			return adapter.RawDocument{}, err
		}
		if stored && time.Since(m.checked) < ttl {
			if m.size > limit {
				return adapter.RawDocument{}, fmt.Errorf("%w: document of %d bytes, cap %d", ErrBudget, m.size, limit)
			}
			if hasBody {
				return adapter.RawDocument{Header: m.header, Body: body, Gen: m.gen, Digest: [32]byte(m.blob)}, nil
			}
			return c.docs.do(ctx, fmt.Sprintf("%s\x00%d\x00%d\x00%s", repo, limit, ttl, key), func(ctx context.Context) (adapter.RawDocument, error) {
				return c.load(ctx, m, limit)
			})
		}
		if u == nil {
			var err error
			if u, err = c.resolve(repo, ref.Path); err != nil {
				return adapter.RawDocument{}, err
			}
		}
		return c.docs.do(ctx, fmt.Sprintf("%s\x00%d\x00%d\x00%s", repo, limit, ttl, key), func(ctx context.Context) (adapter.RawDocument, error) {
			return c.fetchAndSave(ctx, repo, key, u, ref.Header, limit, m, stored)
		})
	}
	if u == nil {
		var err error
		if u, err = c.resolve(repo, ref.Path); err != nil {
			return adapter.RawDocument{}, err
		}
	}
	return c.docs.do(ctx, fmt.Sprintf("%s\x00%d\x00%d\x00%s", repo, limit, ttl, key), func(ctx context.Context) (adapter.RawDocument, error) {
		return c.read(ctx, repo, key, u, ref.Header, limit, ttl)
	})
}

// fastValidRelPath reports whether p is a plain relative URL path guaranteed to pass join's
// validation without calling url.Parse or base.JoinPath. Any path containing percent escapes,
// colons, queries, fragments, or non-standard bytes returns false so resolve validates it.
func fastValidRelPath(p string) bool {
	if len(p) == 0 || p[0] == '/' {
		return false
	}
	segStart := 0
	for i := range len(p) {
		c := p[i]
		if c == '/' {
			seg := p[segStart:i]
			if seg == "." || seg == ".." {
				return false
			}
			segStart = i + 1
			continue
		}
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '~' || c == '@' || c == '+' || c == '!') {
			return false
		}
	}
	seg := p[segStart:]
	return seg != "." && seg != ".."
}

// refKey names a document by its path and the request headers that select it, such as the
// Accept header that picks npm's abbreviated packument.
func refKey(ref core.UpstreamRef) string {
	if len(ref.Header) == 0 {
		return ref.Path
	}
	if len(ref.Header) == 1 {
		for k, vs := range ref.Header {
			if len(vs) == 1 {
				return ref.Path + "\n" + http.CanonicalHeaderKey(k) + ": " + vs[0]
			}
			return ref.Path + "\n" + http.CanonicalHeaderKey(k) + ": " + strings.Join(vs, ", ")
		}
	}
	lines := make([]string, 1, 1+len(ref.Header))
	lines[0] = ref.Path
	for k, vs := range ref.Header {
		lines = append(lines, http.CanonicalHeaderKey(k)+": "+strings.Join(vs, ", "))
	}
	slices.Sort(lines[1:])
	return strings.Join(lines, "\n")
}

// parseRefKey inverts refKey: refKey(parseRefKey(k)) == k. A header that refKey joined from
// several values comes back as one value.
func parseRefKey(key string) core.UpstreamRef {
	path, headers, _ := strings.Cut(key, "\n")
	ref := core.UpstreamRef{Path: path}
	if headers == "" {
		return ref
	}
	ref.Header = map[string][]string{}
	for line := range strings.SplitSeq(headers, "\n") {
		k, v, _ := strings.Cut(line, ": ")
		ref.Header[k] = []string{v}
	}
	return ref
}

type stored struct {
	c      *Cache
	repo   core.RepoID
	budget Budget
	reads  atomic.Int64
}

func (s *stored) ArtifactSource(raw string) (string, bool) {
	return s.c.ArtifactSource(s.repo, raw)
}

func (s *stored) Read(ctx context.Context, ref core.UpstreamRef) (adapter.RawDocument, error) {
	if n := s.reads.Add(1); n > int64(s.budget.Docs) {
		return adapter.RawDocument{}, fmt.Errorf("%w: read %d of %d documents", ErrBudget, n, s.budget.Docs)
	}
	m, ok, err := s.c.metadata(ctx, s.repo, refKey(ref))
	if err != nil {
		return adapter.RawDocument{}, err
	}
	if !ok {
		return adapter.RawDocument{}, fmt.Errorf("%w: %s is not stored", ErrNotFound, ref.Path)
	}
	return s.c.load(ctx, m, s.budget.DocBytes)
}

type metadataRow struct {
	gen            uint64
	blob           blob.Digest
	size           int64
	etag, modified string
	headerJSON     string
	header         map[string][]string
	checked        time.Time
}

func (c *Cache) read(ctx context.Context, repo core.RepoID, key string, u *url.URL, h map[string][]string, limit int64, ttl time.Duration) (adapter.RawDocument, error) {
	m, stored, err := c.metadata(ctx, repo, key)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	if stored && time.Since(m.checked) < ttl {
		return c.load(ctx, m, limit)
	}
	return c.fetchAndSave(ctx, repo, key, u, h, limit, m, stored)
}

func (c *Cache) fetchAndSave(ctx context.Context, repo core.RepoID, key string, u *url.URL, h map[string][]string, limit int64, m metadataRow, stored bool) (adapter.RawDocument, error) {
	resp, err := c.get(ctx, u, h, m.etag, m.modified)
	if err != nil {
		return c.stale(ctx, m, stored, limit, fmt.Errorf("%w: %v", ErrUpstream, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && stored {
		// With a zero TTL nothing reads the check time, so only a new ETag is worth a write.
		etag := resp.Header.Get("ETag")
		if c.ttl > 0 || (etag != "" && etag != m.etag) {
			if err := c.revalidated(ctx, repo, key, etag); err != nil {
				return adapter.RawDocument{}, err
			}
		}
		return c.load(ctx, m, limit)
	}
	if err := statusErr(resp, u); err != nil {
		if errors.Is(err, ErrNotFound) {
			return adapter.RawDocument{}, err
		}
		return c.stale(ctx, m, stored, limit, err)
	}
	doc, err := c.save(ctx, repo, key, resp, limit)
	if errors.Is(err, ErrUpstream) {
		return c.stale(ctx, m, stored, limit, err)
	}
	return doc, err
}

// stale serves the stored copy in place of an upstream failure.
func (c *Cache) stale(ctx context.Context, m metadataRow, stored bool, limit int64, failure error) (adapter.RawDocument, error) {
	if !stored {
		return adapter.RawDocument{}, failure
	}
	return c.load(ctx, m, limit)
}

func (c *Cache) metadata(ctx context.Context, repo core.RepoID, key string) (metadataRow, bool, error) {
	m, _, _, found, err := c.metadataWithBody(ctx, repo, key)
	return m, found, err
}

func (c *Cache) metadataWithBody(ctx context.Context, repo core.RepoID, key string) (metadataRow, []byte, bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return metadataRow{}, nil, false, false, err
	}
	if m, ok := c.metaRows.get(c.db, repo, key); ok {
		if m.size <= metaBlobCacheMaxEntry {
			body, hasBody := c.metaBlobs.get(m.blob)
			return m, body, hasBody, true, nil
		}
		return m, nil, false, true, nil
	}
	epBefore := c.db.Epoch(metaRowEpochKey)
	var m metadataRow
	var found bool
	var digest string
	err := c.db.Read(ctx, func(tx store.Tx) error {
		var checked int64
		err := tx.QueryRow(`SELECT gen, blob, size, etag, modified, header, checked_at
			FROM cache_metadata WHERE repo = ? AND ref = ?`, repo, key).
			Scan(&m.gen, &digest, &m.size, &m.etag, &m.modified, &m.headerJSON, &checked)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		m.checked = time.Unix(0, checked)
		return nil
	})
	if err != nil || !found {
		return metadataRow{}, nil, false, false, err
	}
	if m.blob, err = blob.ParseDigest(digest); err != nil {
		return metadataRow{}, nil, false, false, err
	}
	var body []byte
	var cachedHeader map[string][]string
	var hasBody bool
	if m.size <= metaBlobCacheMaxEntry {
		body, cachedHeader, hasBody = c.metaBlobs.getWithHeader(m.blob, m.headerJSON)
	}
	if cachedHeader != nil {
		m.header = cachedHeader
		c.metaRows.putFromRead(c.db, epBefore, repo, key, m)
		return m, body, hasBody, true, nil
	}
	if err := json.Unmarshal([]byte(m.headerJSON), &m.header); err != nil {
		return metadataRow{}, nil, false, false, err
	}
	if hasBody {
		c.metaBlobs.setHeader(m.blob, m.headerJSON, m.header)
	}
	c.metaRows.putFromRead(c.db, epBefore, repo, key, m)
	return m, body, hasBody, true, nil
}

func (c *Cache) load(ctx context.Context, m metadataRow, limit int64) (adapter.RawDocument, error) {
	if m.size > limit {
		return adapter.RawDocument{}, fmt.Errorf("%w: document of %d bytes, cap %d", ErrBudget, m.size, limit)
	}
	if body, ok := c.metaBlobs.get(m.blob); ok {
		return adapter.RawDocument{Header: m.header, Body: body, Gen: m.gen, Digest: [32]byte(m.blob)}, nil
	}
	r, err := c.blobs.Open(ctx, m.blob)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	defer r.Close()
	body := make([]byte, m.size)
	if _, err := io.ReadFull(r, body); err != nil {
		return adapter.RawDocument{}, fmt.Errorf("cache: metadata blob %s: %w", m.blob, err)
	}
	c.metaBlobs.put(m.blob, body, m.headerJSON, m.header)
	return adapter.RawDocument{Header: m.header, Body: body, Gen: m.gen, Digest: [32]byte(m.blob)}, nil
}

func (c *Cache) revalidated(ctx context.Context, repo core.RepoID, key, etag string) error {
	catalogEpochBefore := c.catalogEpoch.Load()
	now := time.Now()
	err := c.db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`UPDATE cache_metadata SET checked_at = ?, etag = iif(? = '', etag, ?)
			WHERE repo = ? AND ref = ?`, now.UnixNano(), etag, etag, repo, key)
		return err
	})
	if err == nil {
		c.metaRows.updateRevalidated(c.db, catalogEpochBefore, &c.catalogEpoch, repo, key, etag, now)
	}
	return err
}

// save keeps a 200 response as the document's new copy. The generation goes up only when the
// bytes differ from the copy it replaces.
func (c *Cache) save(ctx context.Context, repo core.RepoID, key string, resp *http.Response, limit int64) (adapter.RawDocument, error) {
	staged, err := c.blobs.Stage(ctx)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	defer staged.Abort()
	// Content-Length is the upstream's claim. Set aside at most 1 MiB on it, so an upstream that
	// sends a large one and then stalls holds no more; the buffer grows as the bytes arrive.
	var body bytes.Buffer
	if resp.ContentLength > 0 && resp.ContentLength <= limit {
		body.Grow(int(min(resp.ContentLength, 1<<20)))
	}
	n, err := copyBodySized(io.MultiWriter(staged, &body), io.LimitReader(resp.Body, limit+1), resp.ContentLength)
	if err != nil {
		return adapter.RawDocument{}, fmt.Errorf("%w: GET %s: %v", ErrUpstream, resp.Request.URL.Redacted(), err)
	}
	if n > limit {
		return adapter.RawDocument{}, fmt.Errorf("%w: %s is over the %d byte cap", ErrBudget, resp.Request.URL.Redacted(), limit)
	}
	d, err := staged.Commit(ctx)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	header, err := json.Marshal(resp.Header)
	if err != nil {
		return adapter.RawDocument{}, err
	}
	headerStr := string(header)
	catalogEpochBefore := c.catalogEpoch.Load()
	checked := time.Now()
	etag := resp.Header.Get("ETag")
	modified := resp.Header.Get("Last-Modified")
	var gen uint64
	digestStr := d.String()
	err = c.db.Write(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`INSERT INTO cache_metadata (repo, ref, gen, blob, size, etag, modified, header, checked_at)
			VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (repo, ref) DO UPDATE SET
				gen = iif(cache_metadata.blob = excluded.blob, cache_metadata.gen, cache_metadata.gen + 1),
				blob = excluded.blob, size = excluded.size,
				etag = excluded.etag, modified = excluded.modified, header = excluded.header, checked_at = excluded.checked_at
			RETURNING gen`,
			repo, key, digestStr, n, etag, modified, headerStr, checked.UnixNano()).Scan(&gen)
	})
	if err != nil {
		return adapter.RawDocument{}, err
	}
	b := body.Bytes()
	c.metaBlobs.put(d, b, headerStr, resp.Header)
	c.metaRows.putFromWrite(c.db, catalogEpochBefore, &c.catalogEpoch, repo, key, metadataRow{
		gen:        gen,
		blob:       d,
		size:       n,
		etag:       etag,
		modified:   modified,
		headerJSON: headerStr,
		header:     resp.Header,
		checked:    checked,
	})
	return adapter.RawDocument{Header: resp.Header, Body: b, Gen: gen, Digest: [32]byte(d)}, nil
}

// MetadataStream describes a cached raw metadata document whose bytes remain on disk in the
// blob store rather than being read into memory.
type MetadataStream struct {
	Header map[string][]string
	Size   int64
	Gen    uint64
	Digest [32]byte
	blob   blob.Digest
}

// FetchMetadataStream returns the cached metadata stream for ref, fetching or revalidating
// upstream when stale without buffering the response body in memory.
func (c *Cache) FetchMetadataStream(ctx context.Context, repo core.RepoID, ref core.UpstreamRef, b Budget) (MetadataStream, error) {
	var u *url.URL
	if fastValidRelPath(ref.Path) {
		if _, ok := c.repos[repo]; !ok {
			return MetadataStream{}, fmt.Errorf("cache: unknown repository %q", repo)
		}
	} else {
		var err error
		if u, err = c.resolve(repo, ref.Path); err != nil {
			return MetadataStream{}, err
		}
	}
	key := refKey(ref)
	limit := b.DocBytes
	m, stored, err := c.metadataHeaderOnly(ctx, repo, key)
	if err != nil {
		return MetadataStream{}, err
	}
	if stored && c.ttl > 0 && time.Since(m.checked) < c.ttl {
		if m.size > limit {
			return MetadataStream{}, fmt.Errorf("%w: document of %d bytes, cap %d", ErrBudget, m.size, limit)
		}
		return metadataStreamFromRow(m), nil
	}
	if u == nil {
		if u, err = c.resolve(repo, ref.Path); err != nil {
			return MetadataStream{}, err
		}
	}
	return c.streams.do(ctx, fmt.Sprintf("%s\x00%d\x00%d\x00%s", repo, limit, c.ttl, key), func(ctx context.Context) (MetadataStream, error) {
		cur, curStored, err := c.metadataHeaderOnly(ctx, repo, key)
		if err != nil {
			return MetadataStream{}, err
		}
		if curStored && c.ttl > 0 && time.Since(cur.checked) < c.ttl {
			if cur.size > limit {
				return MetadataStream{}, fmt.Errorf("%w: document of %d bytes, cap %d", ErrBudget, cur.size, limit)
			}
			return metadataStreamFromRow(cur), nil
		}
		return c.fetchAndSaveStream(ctx, repo, key, u, ref.Header, limit, cur, curStored)
	})
}

// OpenMetadataRange streams [offset, offset+length) of a MetadataStream directly from storage.
func (c *Cache) OpenMetadataRange(ctx context.Context, doc MetadataStream, offset, length int64) (io.ReadCloser, error) {
	if offset < 0 || length < 0 || offset > doc.Size || length > doc.Size-offset {
		return nil, fmt.Errorf("cache: invalid range [%d, %d) for size %d", offset, offset+length, doc.Size)
	}
	if length == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	if doc.Size <= metaBlobCacheMaxEntry {
		if body, ok := c.metaBlobs.get(doc.blob); ok && int64(len(body)) >= offset+length {
			return io.NopCloser(bytes.NewReader(body[offset : offset+length])), nil
		}
	}
	if rr, ok := c.blobs.(blob.RangeReader); ok {
		if offset+length == doc.Size {
			return rr.OpenRange(ctx, doc.blob, offset, -1)
		}
		return rr.OpenRange(ctx, doc.blob, offset, length)
	}
	rc, err := c.blobs.Open(ctx, doc.blob)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if rs, ok := rc.(io.ReadSeeker); ok {
			if _, err := rs.Seek(offset, io.SeekStart); err != nil {
				rc.Close()
				return nil, err
			}
		} else if _, err := io.CopyN(io.Discard, rc, offset); err != nil {
			rc.Close()
			return nil, err
		}
	}
	return &limitReadCloser{rc: rc, lr: io.LimitedReader{R: rc, N: length}}, nil
}

type limitReadCloser struct {
	rc io.ReadCloser
	lr io.LimitedReader
}

func (l *limitReadCloser) Read(p []byte) (int, error) { return l.lr.Read(p) }
func (l *limitReadCloser) Close() error               { return l.rc.Close() }

func metadataStreamFromRow(m metadataRow) MetadataStream {
	return MetadataStream{
		Header: m.header,
		Size:   m.size,
		Gen:    m.gen,
		Digest: [32]byte(m.blob),
		blob:   m.blob,
	}
}

func (c *Cache) metadataHeaderOnly(ctx context.Context, repo core.RepoID, key string) (metadataRow, bool, error) {
	if err := ctx.Err(); err != nil {
		return metadataRow{}, false, err
	}
	if m, ok := c.metaRows.get(c.db, repo, key); ok {
		return m, true, nil
	}
	m, _, _, found, err := c.metadataWithBody(ctx, repo, key)
	return m, found, err
}

func (c *Cache) fetchAndSaveStream(ctx context.Context, repo core.RepoID, key string, u *url.URL, h map[string][]string, limit int64, m metadataRow, stored bool) (MetadataStream, error) {
	resp, err := c.get(ctx, u, h, m.etag, m.modified)
	if err != nil {
		return c.staleStream(m, stored, limit, fmt.Errorf("%w: %v", ErrUpstream, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && stored {
		etag := resp.Header.Get("ETag")
		if c.ttl > 0 || (etag != "" && etag != m.etag) {
			if err := c.revalidated(ctx, repo, key, etag); err != nil {
				return MetadataStream{}, err
			}
		}
		if m.size > limit {
			return MetadataStream{}, fmt.Errorf("%w: document of %d bytes, cap %d", ErrBudget, m.size, limit)
		}
		return metadataStreamFromRow(m), nil
	}
	if err := statusErr(resp, u); err != nil {
		if errors.Is(err, ErrNotFound) {
			return MetadataStream{}, err
		}
		return c.staleStream(m, stored, limit, err)
	}
	doc, err := c.saveStream(ctx, repo, key, resp, limit)
	if errors.Is(err, ErrUpstream) {
		return c.staleStream(m, stored, limit, err)
	}
	return doc, err
}

func (c *Cache) staleStream(m metadataRow, stored bool, limit int64, failure error) (MetadataStream, error) {
	if !stored {
		return MetadataStream{}, failure
	}
	if m.size > limit {
		return MetadataStream{}, fmt.Errorf("%w: document of %d bytes, cap %d", ErrBudget, m.size, limit)
	}
	return metadataStreamFromRow(m), nil
}

// saveStream streams a 200 response directly into the blob store without buffering the body
// in memory, then updates cache_metadata.
func (c *Cache) saveStream(ctx context.Context, repo core.RepoID, key string, resp *http.Response, limit int64) (MetadataStream, error) {
	staged, err := c.blobs.Stage(ctx)
	if err != nil {
		return MetadataStream{}, err
	}
	defer staged.Abort()
	n, err := copyBodySized(staged, io.LimitReader(resp.Body, limit+1), resp.ContentLength)
	if err != nil {
		return MetadataStream{}, fmt.Errorf("%w: GET %s: %v", ErrUpstream, resp.Request.URL.Redacted(), err)
	}
	if n > limit {
		return MetadataStream{}, fmt.Errorf("%w: %s is over the %d byte cap", ErrBudget, resp.Request.URL.Redacted(), limit)
	}
	d, err := staged.Commit(ctx)
	if err != nil {
		return MetadataStream{}, err
	}
	header, err := json.Marshal(resp.Header)
	if err != nil {
		return MetadataStream{}, err
	}
	headerStr := string(header)
	catalogEpochBefore := c.catalogEpoch.Load()
	checked := time.Now()
	etag := resp.Header.Get("ETag")
	modified := resp.Header.Get("Last-Modified")
	var gen uint64
	digestStr := d.String()
	err = c.db.Write(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`INSERT INTO cache_metadata (repo, ref, gen, blob, size, etag, modified, header, checked_at)
			VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (repo, ref) DO UPDATE SET
				gen = iif(cache_metadata.blob = excluded.blob, cache_metadata.gen, cache_metadata.gen + 1),
				blob = excluded.blob, size = excluded.size,
				etag = excluded.etag, modified = excluded.modified, header = excluded.header, checked_at = excluded.checked_at
			RETURNING gen`,
			repo, key, digestStr, n, etag, modified, headerStr, checked.UnixNano()).Scan(&gen)
	})
	if err != nil {
		return MetadataStream{}, err
	}
	c.metaRows.putFromWrite(c.db, catalogEpochBefore, &c.catalogEpoch, repo, key, metadataRow{
		gen:        gen,
		blob:       d,
		size:       n,
		etag:       etag,
		modified:   modified,
		headerJSON: headerStr,
		header:     resp.Header,
		checked:    checked,
	})
	return MetadataStream{Header: resp.Header, Size: n, Gen: gen, Digest: [32]byte(d), blob: d}, nil
}

const (
	metaRowEpochKey        = "cache_metadata"
	maxMetaRowCacheEntries = 4096
)

type metaRowKey struct {
	repo core.RepoID
	key  string
}

type metaRowCache struct {
	mu    sync.RWMutex
	epoch uint64
	items map[metaRowKey]metadataRow
}

func (mc *metaRowCache) get(db *store.DB, repo core.RepoID, key string) (metadataRow, bool) {
	if db.Closed() {
		return metadataRow{}, false
	}
	ep := db.Epoch(metaRowEpochKey)
	mc.mu.RLock()
	if mc.epoch == ep {
		m, ok := mc.items[metaRowKey{repo: repo, key: key}]
		mc.mu.RUnlock()
		return m, ok
	}
	mc.mu.RUnlock()
	return metadataRow{}, false
}

func (mc *metaRowCache) putFromRead(db *store.DB, epBefore uint64, repo core.RepoID, key string, m metadataRow) {
	if db.Closed() || db.Epoch(metaRowEpochKey) != epBefore {
		return
	}
	mc.mu.Lock()
	if db.Epoch(metaRowEpochKey) == epBefore {
		if mc.items == nil || mc.epoch != epBefore {
			mc.items = make(map[metaRowKey]metadataRow, 64)
			mc.epoch = epBefore
		} else if len(mc.items) >= maxMetaRowCacheEntries {
			clear(mc.items)
		}
		mc.items[metaRowKey{repo: repo, key: key}] = m
	}
	mc.mu.Unlock()
}

func (mc *metaRowCache) putFromWrite(db *store.DB, catalogEpochBefore uint64, catalogEpoch *atomic.Uint64, repo core.RepoID, key string, m metadataRow) {
	mc.mu.Lock()
	newEp := db.BumpEpoch(metaRowEpochKey)
	if catalogEpoch.Load() != catalogEpochBefore {
		clear(mc.items)
		mc.epoch = newEp
		mc.mu.Unlock()
		return
	}
	if mc.items == nil || mc.epoch+1 != newEp {
		mc.items = make(map[metaRowKey]metadataRow, 64)
	} else if len(mc.items) >= maxMetaRowCacheEntries {
		clear(mc.items)
	}
	mc.epoch = newEp
	k := metaRowKey{repo: repo, key: key}
	if cur, exists := mc.items[k]; !exists || m.gen > cur.gen || (m.gen == cur.gen && !m.checked.Before(cur.checked)) {
		mc.items[k] = m
	}
	mc.mu.Unlock()
}

func (mc *metaRowCache) updateRevalidated(db *store.DB, catalogEpochBefore uint64, catalogEpoch *atomic.Uint64, repo core.RepoID, key, etag string, checked time.Time) {
	mc.mu.Lock()
	newEp := db.BumpEpoch(metaRowEpochKey)
	if catalogEpoch.Load() != catalogEpochBefore || mc.items == nil || mc.epoch+1 != newEp {
		clear(mc.items)
		mc.epoch = newEp
		mc.mu.Unlock()
		return
	}
	mc.epoch = newEp
	k := metaRowKey{repo: repo, key: key}
	if cur, exists := mc.items[k]; exists {
		cur.checked = checked
		if etag != "" {
			cur.etag = etag
		}
		mc.items[k] = cur
	}
	mc.mu.Unlock()
}

func (mc *metaRowCache) invalidateKey(db *store.DB, repo core.RepoID, key string) {
	mc.mu.Lock()
	newEp := db.BumpEpoch(metaRowEpochKey)
	if mc.items != nil && mc.epoch+1 == newEp {
		delete(mc.items, metaRowKey{repo: repo, key: key})
	} else {
		clear(mc.items)
	}
	mc.epoch = newEp
	mc.mu.Unlock()
}

func (mc *metaRowCache) invalidate(db *store.DB) {
	mc.mu.Lock()
	newEp := db.BumpEpoch(metaRowEpochKey)
	clear(mc.items)
	mc.epoch = newEp
	mc.mu.Unlock()
}

const (
	metaBlobCacheMaxBytes = 64 << 20
	metaBlobCacheMaxEntry = 16 << 20
)

type metaBlobEntry struct {
	key        blob.Digest
	body       []byte
	headerJSON string
	header     map[string][]string
	prev       *metaBlobEntry
	next       *metaBlobEntry
}

// metaBlobCache is a bounded LRU of immutable content-addressed metadata blobs.
// Returned slices and headers are read-only and shared across callers per MetadataSource's contract.
type metaBlobCache struct {
	mu    sync.Mutex
	items map[blob.Digest]*metaBlobEntry
	head  *metaBlobEntry
	tail  *metaBlobEntry
	size  int64
}

func (mc *metaBlobCache) get(d blob.Digest) ([]byte, bool) {
	mc.mu.Lock()
	e, ok := mc.items[d]
	if ok && e != mc.head {
		mc.unlink(e)
		mc.pushFront(e)
	}
	mc.mu.Unlock()
	if !ok {
		return nil, false
	}
	return e.body, true
}

func (mc *metaBlobCache) getWithHeader(d blob.Digest, headerJSON string) ([]byte, map[string][]string, bool) {
	mc.mu.Lock()
	e, ok := mc.items[d]
	if ok {
		if e != mc.head {
			mc.unlink(e)
			mc.pushFront(e)
		}
		var h map[string][]string
		if e.header != nil && e.headerJSON == headerJSON {
			h = e.header
		}
		body := e.body
		mc.mu.Unlock()
		return body, h, true
	}
	mc.mu.Unlock()
	return nil, nil, false
}

func (mc *metaBlobCache) setHeader(d blob.Digest, headerJSON string, header map[string][]string) {
	mc.mu.Lock()
	if e, ok := mc.items[d]; ok {
		e.headerJSON = headerJSON
		e.header = header
	}
	mc.mu.Unlock()
}

func (mc *metaBlobCache) put(d blob.Digest, body []byte, headerJSON string, header map[string][]string) {
	n := int64(len(body))
	if n > metaBlobCacheMaxEntry {
		return
	}
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.items == nil {
		mc.items = make(map[blob.Digest]*metaBlobEntry, 64)
	}
	if e, ok := mc.items[d]; ok {
		if e != mc.head {
			mc.unlink(e)
			mc.pushFront(e)
		}
		if header != nil && headerJSON != "" {
			e.headerJSON = headerJSON
			e.header = header
		}
		return
	}
	for mc.size+n > metaBlobCacheMaxBytes && mc.tail != nil {
		old := mc.tail
		mc.unlink(old)
		delete(mc.items, old.key)
		mc.size -= int64(len(old.body))
	}
	e := &metaBlobEntry{key: d, body: body, headerJSON: headerJSON, header: header}
	mc.items[d] = e
	mc.pushFront(e)
	mc.size += n
}

func (mc *metaBlobCache) unlink(e *metaBlobEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		mc.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		mc.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

func (mc *metaBlobCache) clear() {
	mc.mu.Lock()
	clear(mc.items)
	mc.head, mc.tail = nil, nil
	mc.size = 0
	mc.mu.Unlock()
}

func (mc *metaBlobCache) pushFront(e *metaBlobEntry) {
	e.prev = nil
	e.next = mc.head
	if mc.head != nil {
		mc.head.prev = e
	} else {
		mc.tail = e
	}
	mc.head = e
}
