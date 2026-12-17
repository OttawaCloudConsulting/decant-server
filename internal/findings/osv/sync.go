// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const (
	// chunk is the number of records per write transaction, so request-path writers interleave
	// with a long sync on the single SQLite writer.
	chunk = 250
	// maxRecord bounds one record's JSON. A larger record is defective.
	maxRecord = 8 << 20
	// maxPollFetch is the most changed records a poll fetches one by one. Past it, a bulk load
	// is cheaper.
	maxPollFetch = 5000
	// maxDownload bounds all.zip. npm's was about 224 MB on 2026-12-07, so this is over 18
	// times that. A larger body fails the sync rather than fill the temporary directory.
	maxDownload = 4 << 30
	// maxEntries bounds the files in all.zip, and maxListRows the rows a poll reads from
	// modified_id.csv. Each is many times the hundreds of thousands of records an export holds,
	// so only a hostile or broken feed reaches one, and the sync fails rather than run unbounded.
	maxEntries  = 5_000_000
	maxListRows = 5_000_000
	// stallTimeout ends a request whose response has sent no byte for that long. A whole request
	// has no deadline, because all.zip can take minutes to arrive.
	stallTimeout = time.Minute
)

// limits holds the bounds above, so that tests can shorten them.
type limits struct {
	download          int64
	entries, listRows int
	stall             time.Duration
}

var defaultLimits = limits{download: maxDownload, entries: maxEntries, listRows: maxListRows, stall: stallTimeout}

// SyncResult says what one Sync did.
type SyncResult struct {
	Bulk bool
	// Entries is the number of JSON entries in the central directory of all.zip, on a bulk load.
	Entries int
	// Fetched is the number of records a poll fetched one by one.
	Fetched int
	// Written counts the records stored by what they turned out to be: "advisory",
	// "withdrawn" and "defective". A bulk load also counts "swept": records in the
	// database that the export no longer holds, now deleted.
	Written map[string]int
	// Missing is the number of records that the poll's list names but that answered 404. The
	// cursor stays before them, so the next poll asks again.
	Missing int
	Commits int
}

// Sync runs one cycle: a bulk load of all.zip until one has completed, and afterwards a poll of
// modified_id.csv that fetches each record changed since the cursor. Every commit bumps the
// findings generation. Records already committed stay committed when Sync fails part way.
func (s *Source) Sync(ctx context.Context) (SyncResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// start bounds every feed time that the sync stores, so that no feed time later than the
	// clock can hold the cursor, or a record's revision, in the future.
	start := s.cfg.Now()
	st, err := s.state(ctx)
	var res SyncResult
	if err == nil {
		switch {
		case st.loaded && !st.cursor.After(start):
			res, err = s.poll(ctx, st, start)
		case st.loaded:
			// An older version stored a cursor later than the clock, and polls since may have
			// skipped records listed before it. Only a bulk load finds those.
			s.cfg.Log.Warn("osv cursor is later than the clock, loading the export again", "ecosystem", s.eco, "cursor", st.cursor)
			res, err = s.load(ctx, start)
		default:
			res, err = s.load(ctx, start)
		}
	}
	if err != nil {
		if ctx.Err() == nil {
			s.failedAttempts.Add(1)
		}
		return res, fmt.Errorf("osv: %s sync: %w", s.eco, err)
	}
	syncCycles.Add(string(s.eco), 1)
	return res, nil
}

// Run calls Sync at once and then every PollInterval until ctx ends. It logs a failed cycle and
// tries again at the next interval.
func (s *Source) Run(ctx context.Context) error {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
		start := time.Now()
		res, err := s.Sync(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.cfg.Log.Error("osv sync failed", "ecosystem", s.eco, "err", err)
		} else {
			s.cfg.Log.Info("osv sync", "ecosystem", s.eco, "bulk", res.Bulk, "fetched", res.Fetched,
				"written", res.Written, "missing", res.Missing, "commits", res.Commits, "took", time.Since(start))
		}
		t.Reset(s.cfg.PollInterval)
	}
}

func (s *Source) load(ctx context.Context, start time.Time) (SyncResult, error) {
	res := SyncResult{Bulk: true, Written: map[string]int{}}
	f, err := os.CreateTemp(s.cfg.TempDir, "osv-"+s.dir+"-*.zip")
	if err != nil {
		return res, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	lastModified, err := s.download(ctx, f)
	if err != nil {
		return res, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return res, err
	}
	z, err := zip.NewReader(f, size)
	if err != nil {
		return res, fmt.Errorf("all.zip: %w", err)
	}
	if len(z.File) > s.lim.entries {
		return res, fmt.Errorf("all.zip holds %d files, over the limit of %d", len(z.File), s.lim.entries)
	}
	seen := map[string]bool{}
	var cursor time.Time
	batch := make([]record, 0, chunk)
	for _, zf := range z.File {
		id, ok := strings.CutSuffix(zf.Name, ".json")
		if !ok || strings.Contains(id, "/") {
			continue
		}
		res.Entries++
		b, err := readEntry(zf)
		var r record
		if err != nil {
			r = record{id: id, defect: err.Error()}
		} else {
			r = parseRecord(b, id, s.dir)
		}
		seen[id] = true
		// A record dated after start is stored at start and does not move the cursor, which
		// would otherwise skip every record listed before that date.
		if r.modified.After(cursor) && !r.modified.After(start) {
			cursor = r.modified
		}
		batch = append(batch, r)
		if len(batch) == chunk {
			if err := s.write(ctx, batch, start, &res); err != nil {
				return res, err
			}
			batch = batch[:0]
		}
	}
	if err := s.write(ctx, batch, start, &res); err != nil {
		return res, err
	}
	if err := s.sweep(ctx, seen, start, &res); err != nil {
		return res, err
	}
	asOf := start
	if !lastModified.IsZero() && lastModified.Before(asOf) {
		asOf = lastModified
	}
	return res, s.finish(ctx, cursor, asOf, &res)
}

func readEntry(zf *zip.File) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxRecord+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxRecord {
		return nil, fmt.Errorf("record is over %d bytes", maxRecord)
	}
	return b, nil
}

// sweep deletes the records that the database holds and the export does not.
func (s *Source) sweep(ctx context.Context, seen map[string]bool, start time.Time, res *SyncResult) error {
	var gone []record
	err := s.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(allIDs, string(s.eco))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			if !seen[id] {
				gone = append(gone, record{id: id, gone: true})
			}
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for len(gone) > 0 {
		n := min(chunk, len(gone))
		if err := s.write(ctx, gone[:n], start, res); err != nil {
			return err
		}
		gone = gone[n:]
	}
	return nil
}

func (s *Source) download(ctx context.Context, w io.Writer) (lastModified time.Time, err error) {
	resp, err := s.get(ctx, "all.zip")
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("GET all.zip: %s", resp.Status)
	}
	if resp.ContentLength > s.lim.download {
		return time.Time{}, fmt.Errorf("GET all.zip: %d bytes, over the limit of %d", resp.ContentLength, s.lim.download)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, s.lim.download+1))
	if err != nil {
		return time.Time{}, fmt.Errorf("GET all.zip: %w", err)
	}
	if n > s.lim.download {
		return time.Time{}, fmt.Errorf("GET all.zip: over the limit of %d bytes", s.lim.download)
	}
	lastModified, _ = http.ParseTime(resp.Header.Get("Last-Modified"))
	return lastModified, nil
}

type change struct {
	id string
	at time.Time
}

func (s *Source) poll(ctx context.Context, st state, start time.Time) (SyncResult, error) {
	res := SyncResult{Written: map[string]int{}}
	changes, lastModified, err := s.changes(ctx, st.cursor)
	if err != nil {
		return res, err
	}
	if len(changes) > maxPollFetch {
		s.cfg.Log.Info("osv poll found too many changes, loading the export instead", "ecosystem", s.eco, "changes", len(changes))
		return s.load(ctx, start)
	}
	cursor := st.cursor
	for _, c := range changes {
		// A change listed after start is fetched and stored at start, but does not move the
		// cursor, so every poll lists it again until the clock passes it.
		if c.at.After(cursor) && !c.at.After(start) {
			cursor = c.at
		}
	}
	changes, err = s.unseen(ctx, changes)
	if err != nil {
		return res, err
	}
	var held time.Time
	hold := func(at time.Time) {
		if held.IsZero() || at.Before(held) {
			held = at
		}
	}
	// Every record is fetched before the first write, so a fetch error leaves the database as
	// it was and the writes that follow mark the data pending for milliseconds, not seconds.
	recs := make([]record, 0, len(changes))
	for _, c := range changes {
		b, found, err := s.fetch(ctx, c.id)
		if err != nil {
			return res, err
		}
		res.Fetched++
		if !found {
			res.Missing++
			hold(c.at)
			continue
		}
		r := record{id: c.id, defect: fmt.Sprintf("record is over %d bytes", maxRecord)}
		if len(b) <= maxRecord {
			r = parseRecord(b, c.id, s.dir)
		}
		if !r.modified.IsZero() && r.modified.Before(c.at) {
			hold(c.at)
		}
		recs = append(recs, r)
	}
	for len(recs) > 0 {
		n := min(chunk, len(recs))
		if err := s.write(ctx, recs[:n], start, &res); err != nil {
			return res, err
		}
		recs = recs[n:]
	}
	asOf := start
	if !lastModified.IsZero() && lastModified.Before(asOf) {
		asOf = lastModified
	}
	if !held.IsZero() {
		// A listed change is still missing, so the data is no more current than before. A
		// change held after start is listed again anyway, as it is after the cursor.
		asOf = st.asOf
		if held.Before(cursor) {
			cursor = held
		}
	}
	return res, s.finish(ctx, cursor, asOf, &res)
}

// changes reads modified_id.csv, which lists "<modified>,<id>" newest first, down to the first
// row older than cursor. An id listed twice keeps its newest time. It stops once it holds more
// than maxPollFetch changes, which poll answers with a bulk load.
func (s *Source) changes(ctx context.Context, cursor time.Time) ([]change, time.Time, error) {
	resp, err := s.get(ctx, "modified_id.csv")
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("GET modified_id.csv: %s", resp.Status)
	}
	lastModified, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	var out []change
	seen := map[string]bool{}
	sc := bufio.NewScanner(resp.Body)
	for line := 1; sc.Scan(); line++ {
		if line > s.lim.listRows {
			return nil, time.Time{}, fmt.Errorf("modified_id.csv: over the limit of %d rows", s.lim.listRows)
		}
		ts, id, ok := strings.Cut(sc.Text(), ",")
		if !ok || id == "" {
			return nil, time.Time{}, fmt.Errorf("modified_id.csv:%d: %q is not <modified>,<id>", line, sc.Text())
		}
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("modified_id.csv:%d: %w", line, err)
		}
		if at.Before(cursor) {
			break
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, change{id, at})
		}
		if len(out) > maxPollFetch {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, time.Time{}, fmt.Errorf("GET modified_id.csv: %w", err)
	}
	return out, lastModified, nil
}

// unseen drops the changes whose record the database already holds at that modified time.
func (s *Source) unseen(ctx context.Context, changes []change) ([]change, error) {
	var out []change
	err := s.db.Read(ctx, func(tx store.Tx) error {
		stmt, err := tx.Prepare(storedModified)
		if err != nil {
			return err
		}
		for _, c := range changes {
			var ns int64
			err := stmt.QueryRow(string(s.eco), c.id).Scan(&ns)
			if err == nil && ns == c.at.UnixNano() {
				continue
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			out = append(out, c)
		}
		return nil
	})
	return out, err
}

// fetch returns one record's JSON, cut off past maxRecord, or found false when the bucket
// answers 404.
func (s *Source) fetch(ctx context.Context, id string) (b []byte, found bool, err error) {
	resp, err := s.get(ctx, url.PathEscape(id)+".json")
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("GET %s.json: %s", id, resp.Status)
	}
	b, err = io.ReadAll(io.LimitReader(resp.Body, maxRecord+1))
	if err != nil {
		return nil, false, fmt.Errorf("GET %s.json: %w", id, err)
	}
	return b, true, nil
}

// get requests name and ends the request when its response sends no byte for s.lim.stall: no
// headers, or no body bytes since the last ones. The caller closes the body.
func (s *Source) get(ctx context.Context, name string) (*http.Response, error) {
	ctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.BaseURL+"/"+s.dir+"/"+name, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	b := &stallBody{stall: s.lim.stall, cancel: cancel}
	b.timer = time.AfterFunc(b.stall, func() {
		b.stalled.Store(true)
		cancel()
	})
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		b.timer.Stop()
		cancel()
		if b.stalled.Load() {
			return nil, fmt.Errorf("GET %s: no response for %v: %w", name, b.stall, err)
		}
		return nil, err
	}
	b.ReadCloser = resp.Body
	resp.Body = b
	return resp, nil
}

// stallBody fails a read once its response has sent no byte for stall.
type stallBody struct {
	io.ReadCloser
	stall   time.Duration
	timer   *time.Timer
	stalled atomic.Bool
	cancel  context.CancelFunc
}

func (b *stallBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 && !b.stalled.Load() {
		b.timer.Reset(b.stall)
	}
	if err != nil && err != io.EOF && b.stalled.Load() {
		err = fmt.Errorf("no data for %v: %w", b.stall, err)
	}
	return n, err
}

func (b *stallBody) Close() error {
	b.timer.Stop()
	b.cancel()
	return b.ReadCloser.Close()
}

// write stores one batch of records in one transaction that also bumps the generation. A
// record's modified time is stored no later than start, the sync's start.
func (s *Source) write(ctx context.Context, batch []record, start time.Time, res *SyncResult) error {
	if len(batch) == 0 {
		return nil
	}
	eco := string(s.eco)
	written := map[string]int{}
	s.syncing.Store(true)
	s.invalidateCache()
	defer func() {
		s.invalidateCache()
		s.syncing.Store(false)
	}()
	err := s.db.Write(ctx, func(tx store.Tx) error {
		stmts := map[string]*sql.Stmt{}
		for _, q := range []string{upsertAdvisory, insertAffected, upsertDefective, insertDefectPkg, copyDefectPkgs,
			storedNewest, deleteAdvisory, deleteAffected, deleteDefective, deleteDefectPkgs} {
			st, err := tx.Prepare(q)
			if err != nil {
				return err
			}
			stmts[q] = st
		}
		exec := func(q string, args ...any) error {
			_, err := stmts[q].Exec(args...)
			return err
		}
		for _, r := range batch {
			// A feed time after start is stored as start, so a later revision of the record,
			// dated honestly, still replaces it.
			if r.modified.After(start) {
				r.modified = start
			}
			if !r.gone && !r.modified.IsZero() {
				// A body older than the stored revision, such as a stale cached copy, never
				// replaces it. A poll holds its cursor for it and fetches it again. A stored
				// time after start, which only an older version wrote, is not trusted.
				var stored int64
				if err := stmts[storedNewest].QueryRow(eco, r.id).Scan(&stored); err != nil {
					return fmt.Errorf("record %s: %w", r.id, err)
				}
				if stored > r.modified.UnixNano() && stored <= start.UnixNano() {
					written["older"]++
					continue
				}
			}
			var err error
			switch {
			case r.gone:
				err = errors.Join(exec(deleteAdvisory, eco, r.id), exec(deleteAffected, eco, r.id),
					exec(deleteDefective, eco, r.id), exec(deleteDefectPkgs, eco, r.id))
				written["swept"]++
			case r.defect != "":
				err = errors.Join(exec(upsertDefective, eco, r.id, unixNano(r.modified), r.defect),
					exec(copyDefectPkgs, eco, r.id))
				for _, a := range r.affected {
					err = errors.Join(err, exec(insertDefectPkg, eco, a.pkg, r.id))
				}
				written["defective"]++
			default:
				err = s.writeAdvisory(exec, r)
				if r.withdrawn.IsZero() {
					written["advisory"]++
				} else {
					written["withdrawn"]++
				}
			}
			if err != nil {
				return fmt.Errorf("record %s: %w", r.id, err)
			}
		}
		if _, err := tx.Exec(bumpGen, eco); err != nil {
			return err
		}
		_, err := tx.Exec(markPending, eco)
		return err
	})
	if err != nil {
		return err
	}
	res.Commits++
	for k, n := range written {
		res.Written[k] += n
	}
	return nil
}

func (s *Source) writeAdvisory(exec func(string, ...any) error, r record) error {
	eco := string(s.eco)
	aliases := r.aliases
	if aliases == nil {
		aliases = []string{}
	}
	al, err := json.Marshal(aliases)
	if err != nil {
		return err
	}
	var withdrawn any
	if !r.withdrawn.IsZero() {
		withdrawn = r.withdrawn.UnixNano()
	}
	err = errors.Join(
		exec(upsertAdvisory, eco, r.id, r.modified.UnixNano(), withdrawn,
			classNames[r.class], severityNames[r.severity], r.summary, string(al)),
		exec(deleteAffected, eco, r.id),
		exec(deleteDefective, eco, r.id),
		exec(deleteDefectPkgs, eco, r.id))
	if err != nil {
		return err
	}
	for _, a := range r.affected {
		set, err := encodeSet(a.set)
		if err != nil {
			return err
		}
		if err := exec(insertAffected, eco, a.pkg, r.id, set); err != nil {
			return err
		}
	}
	return nil
}

// finish records a completed sync in its own commit.
func (s *Source) finish(ctx context.Context, cursor, asOf time.Time, res *SyncResult) error {
	s.syncing.Store(true)
	s.invalidateCache()
	defer func() {
		s.invalidateCache()
		s.syncing.Store(false)
	}()
	err := s.db.Write(ctx, func(tx store.Tx) error {
		if _, err := tx.Exec(bumpGen, string(s.eco)); err != nil {
			return err
		}
		_, err := tx.Exec(finishSync, string(s.eco), unixNano(cursor), unixNano(asOf), s.cfg.Now().UnixNano())
		return err
	})
	if err == nil {
		res.Commits++
	}
	return err
}
