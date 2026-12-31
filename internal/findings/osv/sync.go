// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bufio"
	"compress/flate"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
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

	multiInsertRows = 50
	maxScratchBuf   = 256 << 10
)

var (
	insertAdvisoryMulti = `INSERT INTO osv_advisory (ecosystem, id, modified, withdrawn, class, severity, summary, aliases) VALUES ` +
		strings.TrimSuffix(strings.Repeat("(?,?,?,?,?,?,?,?),", multiInsertRows), ",")
	insertAffectedMulti = `INSERT INTO osv_affected (ecosystem, package, advisory_id, versions) VALUES ` +
		strings.TrimSuffix(strings.Repeat("(?,?,?,?),", multiInsertRows), ",")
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

// bufReaderAt buffers ReadAt calls across a small set of pages so parallel zip workers
// reading disjoint contiguous ranges do not evict each other's window.
type bufReaderPage struct {
	buf []byte
	off int64
	n   int
	use uint64
}

type bufReaderAt struct {
	mu    sync.Mutex
	r     io.ReaderAt
	pages []bufReaderPage
	clock uint64
}

func newBufReaderAt(r io.ReaderAt, slots, pageSize int) *bufReaderAt {
	backing := make([]byte, slots*pageSize)
	pages := make([]bufReaderPage, slots)
	for i := range slots {
		pages[i].buf = backing[i*pageSize : (i+1)*pageSize]
	}
	return &bufReaderAt{r: r, pages: pages}
}

func (b *bufReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	pageSize := len(b.pages[0].buf)
	if len(p) >= pageSize {
		return b.r.ReadAt(p, off)
	}
	b.mu.Lock()
	b.clock++
	tick := b.clock
	victim := 0
	for i := range b.pages {
		pg := &b.pages[i]
		if pg.n > 0 && off >= pg.off && off+int64(len(p)) <= pg.off+int64(pg.n) {
			pg.use = tick
			n := copy(p, pg.buf[off-pg.off:off-pg.off+int64(len(p))])
			b.mu.Unlock()
			return n, nil
		}
		if pg.use < b.pages[victim].use {
			victim = i
		}
	}
	pg := &b.pages[victim]
	rn, err := b.r.ReadAt(pg.buf, off)
	pg.off = off
	pg.n = rn
	pg.use = tick
	copied := copy(p, pg.buf[:rn])
	b.mu.Unlock()
	if copied == len(p) {
		return copied, nil
	}
	if err != nil {
		return copied, err
	}
	return copied, io.EOF
}

type flateHolder struct {
	br *bufio.Reader
	fr io.ReadCloser
}

type pooledFlateReader struct {
	pool *sync.Pool
	h    *flateHolder
}

func (r *pooledFlateReader) Read(p []byte) (int, error) {
	return r.h.fr.Read(p)
}

func (r *pooledFlateReader) Close() error {
	if r.h == nil {
		return nil
	}
	err := r.h.fr.Close()
	r.pool.Put(r.h)
	r.h = nil
	return err
}

func registerPooledDeflate(z *zip.Reader) {
	var pool sync.Pool
	z.RegisterDecompressor(zip.Deflate, func(r io.Reader) io.ReadCloser {
		h, _ := pool.Get().(*flateHolder)
		if h == nil {
			br := bufio.NewReaderSize(r, 4096)
			h = &flateHolder{br: br, fr: flate.NewReader(br)}
		} else {
			h.br.Reset(r)
			_ = h.fr.(flate.Resetter).Reset(h.br, nil)
		}
		return &pooledFlateReader{pool: &pool, h: h}
	})
}

func (s *Source) ecoIsEmpty(ctx context.Context) (bool, error) {
	var hasAny bool
	err := s.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM osv_advisory WHERE ecosystem = ?1)
			OR EXISTS(SELECT 1 FROM osv_affected WHERE ecosystem = ?1)
			OR EXISTS(SELECT 1 FROM osv_defective WHERE ecosystem = ?1)
			OR EXISTS(SELECT 1 FROM osv_defective_package WHERE ecosystem = ?1)`, string(s.eco)).Scan(&hasAny)
	})
	return !hasAny, err
}

type zipEntry struct {
	id string
	zf *zip.File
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
	workers := min(6, runtime.GOMAXPROCS(0))
	bra := newBufReaderAt(f, max(workers, 2), 32<<10)
	z, err := zip.NewReader(bra, size)
	if err != nil {
		return res, fmt.Errorf("all.zip: %w", err)
	}
	if len(z.File) > s.lim.entries {
		return res, fmt.Errorf("all.zip holds %d files, over the limit of %d", len(z.File), s.lim.entries)
	}
	registerPooledDeflate(z)

	freshEco, err := s.ecoIsEmpty(ctx)
	if err != nil {
		return res, err
	}

	seen := make(map[string]struct{}, len(z.File))
	var cursor time.Time

	if len(z.File) < 64 {
		workers = 1
	}

	// Double-buffer at most two 250-record chunks so decompression/parsing overlaps SQLite
	// commits without increasing peak memory.
	loadCtx, cancelLoad := context.WithCancel(ctx)
	defer cancelLoad()

	type writeJob struct {
		recs   []record
		fresh  bool
		bufIdx int
	}
	numBufs := 2
	if workers <= 2 {
		numBufs = 1
	}
	var recsBufs [2][]record
	freeCh := make(chan int, numBufs)
	for i := range numBufs {
		recsBufs[i] = make([]record, chunk)
		freeCh <- i
	}
	workCh := make(chan writeJob, 1)

	var writeErr error
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for job := range workCh {
			if writeErr == nil {
				if err := s.writeBatch(loadCtx, job.recs, start, &res, job.fresh); err != nil {
					writeErr = err
					cancelLoad()
				}
			}
			clear(recsBufs[job.bufIdx][:len(job.recs)])
			freeCh <- job.bufIdx
		}
	}()

	type parseTask struct {
		entries []zipEntry
		out     []record
	}
	var parseTasks chan parseTask
	var parseDone sync.WaitGroup
	var workerWG sync.WaitGroup
	if workers > 1 {
		parseTasks = make(chan parseTask, workers)
		for range workers {
			workerWG.Add(1)
			go func() {
				defer workerWG.Done()
				parser := newRecordParser()
				buf := make([]byte, 0, 16<<10)
				for task := range parseTasks {
					for i, e := range task.entries {
						var err error
						buf, err = readEntryInto(e.zf, buf)
						if err != nil {
							task.out[i] = record{id: e.id, defect: err.Error()}
						} else {
							task.out[i] = parser.parse(buf, e.id, s.dir)
						}
						if cap(buf) > maxScratchBuf {
							buf = make([]byte, 0, 16<<10)
						}
					}
					parseDone.Done()
				}
			}()
		}
	}

	var singleParser *recordParser
	var singleBuf []byte
	if workers == 1 {
		singleParser = newRecordParser()
		singleBuf = make([]byte, 0, 16<<10)
	}

	batchEntries := make([]zipEntry, 0, chunk)
	flush := func() bool {
		if len(batchEntries) == 0 {
			return true
		}
		var bufIdx int
		select {
		case bufIdx = <-freeCh:
		case <-loadCtx.Done():
			return false
		}
		out := recsBufs[bufIdx][:len(batchEntries)]
		if workers == 1 {
			for i, e := range batchEntries {
				var err error
				singleBuf, err = readEntryInto(e.zf, singleBuf)
				if err != nil {
					out[i] = record{id: e.id, defect: err.Error()}
				} else {
					out[i] = singleParser.parse(singleBuf, e.id, s.dir)
				}
				if cap(singleBuf) > maxScratchBuf {
					singleBuf = make([]byte, 0, 64<<10)
				}
			}
		} else {
			n := len(batchEntries)
			w := min(workers, n)
			per := (n + w - 1) / w
			parseDone.Add(w)
			for wi := range w {
				lo := wi * per
				hi := min(lo+per, n)
				if lo >= hi {
					parseDone.Done()
					continue
				}
				parseTasks <- parseTask{entries: batchEntries[lo:hi], out: out[lo:hi]}
			}
			parseDone.Wait()
		}

		for i := range out {
			r := &out[i]
			if _, dup := seen[r.id]; dup {
				freshEco = false
			} else {
				seen[r.id] = struct{}{}
			}
			// A record dated after start is stored at start and does not move the cursor, which
			// would otherwise skip every record listed before that date.
			if r.modified.After(cursor) && !r.modified.After(start) {
				cursor = r.modified
			}
		}

		batchEntries = batchEntries[:0]
		select {
		case workCh <- writeJob{recs: out, fresh: freshEco, bufIdx: bufIdx}:
			return true
		case <-loadCtx.Done():
			clear(recsBufs[bufIdx][:len(out)])
			freeCh <- bufIdx
			return false
		}
	}

	for _, zf := range z.File {
		id, ok := strings.CutSuffix(zf.Name, ".json")
		if !ok || strings.Contains(id, "/") {
			continue
		}
		res.Entries++
		batchEntries = append(batchEntries, zipEntry{id: id, zf: zf})
		if len(batchEntries) == chunk {
			if !flush() {
				break
			}
		}
	}
	if loadCtx.Err() == nil {
		flush()
	}

	if parseTasks != nil {
		close(parseTasks)
		workerWG.Wait()
	}
	close(workCh)
	writerWG.Wait()

	if writeErr != nil {
		return res, writeErr
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	if !freshEco {
		if err := s.sweep(ctx, seen, start, &res); err != nil {
			return res, err
		}
	}
	asOf := start
	if !lastModified.IsZero() && lastModified.Before(asOf) {
		asOf = lastModified
	}
	return res, s.finish(ctx, cursor, asOf, &res)
}

func readEntryInto(zf *zip.File, buf []byte) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return buf[:0], err
	}
	defer rc.Close()
	if u := zf.UncompressedSize64; u > 0 && u <= maxRecord && int(u)+1 > cap(buf) {
		buf = make([]byte, 0, int(u)+1)
	} else {
		buf = buf[:0]
	}
	for {
		if len(buf) == cap(buf) {
			if len(buf) > maxRecord {
				return buf[:0], fmt.Errorf("record is over %d bytes", maxRecord)
			}
			nextCap := min(max(cap(buf)*2, 4096), maxRecord+1)
			nb := make([]byte, len(buf), nextCap)
			copy(nb, buf)
			buf = nb
		}
		n, err := rc.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if len(buf) > maxRecord {
			return buf[:0], fmt.Errorf("record is over %d bytes", maxRecord)
		}
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf[:0], err
		}
	}
}

// sweep deletes the records that the database holds and the export does not.
func (s *Source) sweep(ctx context.Context, seen map[string]struct{}, start time.Time, res *SyncResult) error {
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
			if _, ok := seen[id]; !ok {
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

var dlBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64<<10)
		return &b
	},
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
	p := dlBufPool.Get().(*[]byte)
	defer dlBufPool.Put(p)
	n, err := io.CopyBuffer(w, io.LimitReader(resp.Body, s.lim.download+1), *p)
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
	parser := newRecordParser()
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
			r = parser.parse(b, c.id, s.dir)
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
	return s.writeBatch(ctx, batch, start, res, false)
}

func (s *Source) writeBatch(ctx context.Context, batch []record, start time.Time, res *SyncResult, fresh bool) error {
	if len(batch) == 0 {
		return nil
	}
	eco := string(s.eco)
	var cntAdvisory, cntWithdrawn, cntDefective, cntSwept, cntOlder int
	s.syncing.Store(true)
	s.invalidateCache()
	defer func() {
		s.invalidateCache()
		s.syncing.Store(false)
	}()
	err := s.db.Write(ctx, func(tx store.Tx) error {
		cntAdvisory, cntWithdrawn, cntDefective, cntSwept, cntOlder = 0, 0, 0, 0, 0
		var encBuf [512]byte
		scratch := encBuf[:0]

		if fresh {
			var (
				stAdvMulti  *sql.Stmt
				stAdvSingle *sql.Stmt
				stAffMulti  *sql.Stmt
				stAffSingle *sql.Stmt
				stDef       *sql.Stmt
				stDefPkg    *sql.Stmt
			)
			advArgs := make([]any, 0, multiInsertRows*8)
			affArgs := make([]any, 0, multiInsertRows*4)
			flushAdv := func() error {
				if len(advArgs) == 0 {
					return nil
				}
				if len(advArgs) == multiInsertRows*8 {
					if stAdvMulti == nil {
						var err error
						if stAdvMulti, err = tx.Prepare(insertAdvisoryMulti); err != nil {
							return err
						}
					}
					if _, err := stAdvMulti.Exec(advArgs...); err != nil {
						return err
					}
					advArgs = advArgs[:0]
					return nil
				}
				if stAdvSingle == nil {
					var err error
					if stAdvSingle, err = tx.Prepare(upsertAdvisory); err != nil {
						return err
					}
				}
				for i := 0; i < len(advArgs); i += 8 {
					if _, err := stAdvSingle.Exec(advArgs[i : i+8]...); err != nil {
						return err
					}
				}
				advArgs = advArgs[:0]
				return nil
			}
			flushAff := func() error {
				if len(affArgs) == 0 {
					return nil
				}
				if len(affArgs) == multiInsertRows*4 {
					if stAffMulti == nil {
						var err error
						if stAffMulti, err = tx.Prepare(insertAffectedMulti); err != nil {
							return err
						}
					}
					if _, err := stAffMulti.Exec(affArgs...); err != nil {
						return err
					}
					affArgs = affArgs[:0]
					return nil
				}
				if stAffSingle == nil {
					var err error
					if stAffSingle, err = tx.Prepare(insertAffected); err != nil {
						return err
					}
				}
				for i := 0; i < len(affArgs); i += 4 {
					if _, err := stAffSingle.Exec(affArgs[i : i+4]...); err != nil {
						return err
					}
				}
				affArgs = affArgs[:0]
				return nil
			}

			for i := range batch {
				r := &batch[i]
				if r.modified.After(start) {
					r.modified = start
				}
				if r.defect != "" {
					if stDef == nil {
						var err error
						if stDef, err = tx.Prepare(upsertDefective); err != nil {
							return err
						}
					}
					if _, err := stDef.Exec(eco, r.id, unixNano(r.modified), r.defect); err != nil {
						return fmt.Errorf("record %s: %w", r.id, err)
					}
					if len(r.affected) > 0 {
						if stDefPkg == nil {
							var err error
							if stDefPkg, err = tx.Prepare(insertDefectPkg); err != nil {
								return err
							}
						}
						for _, a := range r.affected {
							if _, err := stDefPkg.Exec(eco, a.pkg, r.id); err != nil {
								return fmt.Errorf("record %s: %w", r.id, err)
							}
						}
					}
					cntDefective++
					continue
				}
				var alStr string
				if len(r.aliases) == 0 {
					alStr = "[]"
				} else {
					var err error
					scratch, err = appendEncodedAliases(scratch, r.aliases)
					if err != nil {
						return fmt.Errorf("record %s: %w", r.id, err)
					}
					alStr = string(scratch)
				}
				var withdrawn any
				if !r.withdrawn.IsZero() {
					withdrawn = r.withdrawn.UnixNano()
					cntWithdrawn++
				} else {
					cntAdvisory++
				}
				advArgs = append(advArgs, eco, r.id, r.modified.UnixNano(), withdrawn,
					classNames[r.class], severityNames[r.severity], r.summary, alStr)
				if len(advArgs) == multiInsertRows*8 {
					if err := flushAdv(); err != nil {
						return fmt.Errorf("record %s: %w", r.id, err)
					}
				}
				for _, a := range r.affected {
					var err error
					scratch, err = appendEncodedSet(scratch, a.set)
					if err != nil {
						return fmt.Errorf("record %s: %w", r.id, err)
					}
					affArgs = append(affArgs, eco, a.pkg, r.id, string(scratch))
					if len(affArgs) == multiInsertRows*4 {
						if err := flushAff(); err != nil {
							return fmt.Errorf("record %s: %w", r.id, err)
						}
					}
				}
			}
			if err := flushAdv(); err != nil {
				return err
			}
			if err := flushAff(); err != nil {
				return err
			}
			if _, err := tx.Exec(bumpGen, eco); err != nil {
				return err
			}
			_, err := tx.Exec(markPending, eco)
			return err
		}

		var (
			stUpsertAdv    *sql.Stmt
			stInsertAff    *sql.Stmt
			stUpsertDef    *sql.Stmt
			stInsertDefPkg *sql.Stmt
			stCopyDefPkgs  *sql.Stmt
			stStoredNewest *sql.Stmt
			stDelAdv       *sql.Stmt
			stDelAff       *sql.Stmt
			stDelDef       *sql.Stmt
			stDelDefPkgs   *sql.Stmt
		)
		prep := func(dst **sql.Stmt, q string) (*sql.Stmt, error) {
			if *dst != nil {
				return *dst, nil
			}
			st, err := tx.Prepare(q)
			if err != nil {
				return nil, err
			}
			*dst = st
			return st, nil
		}
		execLazy := func(dst **sql.Stmt, q string, args ...any) error {
			st, err := prep(dst, q)
			if err != nil {
				return err
			}
			_, err = st.Exec(args...)
			return err
		}

		for i := range batch {
			r := batch[i]
			// A feed time after start is stored as start, so a later revision of the record,
			// dated honestly, still replaces it.
			if r.modified.After(start) {
				r.modified = start
			}
			if !r.gone && !r.modified.IsZero() {
				// A body older than the stored revision, such as a stale cached copy, never
				// replaces it. A poll holds its cursor for it and fetches it again. A stored
				// time after start, which only an older version wrote, is not trusted.
				st, err := prep(&stStoredNewest, storedNewest)
				if err != nil {
					return err
				}
				var stored int64
				if err := st.QueryRow(eco, r.id).Scan(&stored); err != nil {
					return fmt.Errorf("record %s: %w", r.id, err)
				}
				if stored > r.modified.UnixNano() && stored <= start.UnixNano() {
					cntOlder++
					continue
				}
			}
			var err error
			switch {
			case r.gone:
				if err = execLazy(&stDelAdv, deleteAdvisory, eco, r.id); err == nil {
					if err = execLazy(&stDelAff, deleteAffected, eco, r.id); err == nil {
						if err = execLazy(&stDelDef, deleteDefective, eco, r.id); err == nil {
							err = execLazy(&stDelDefPkgs, deleteDefectPkgs, eco, r.id)
						}
					}
				}
				cntSwept++
			case r.defect != "":
				if err = execLazy(&stUpsertDef, upsertDefective, eco, r.id, unixNano(r.modified), r.defect); err == nil {
					err = execLazy(&stCopyDefPkgs, copyDefectPkgs, eco, r.id)
				}
				for _, a := range r.affected {
					if err != nil {
						break
					}
					err = execLazy(&stInsertDefPkg, insertDefectPkg, eco, a.pkg, r.id)
				}
				cntDefective++
			default:
				var alStr string
				if len(r.aliases) == 0 {
					alStr = "[]"
				} else {
					scratch, err = appendEncodedAliases(scratch, r.aliases)
					if err == nil {
						alStr = string(scratch)
					}
				}
				var withdrawn any
				if !r.withdrawn.IsZero() {
					withdrawn = r.withdrawn.UnixNano()
				}
				if err == nil {
					err = execLazy(&stUpsertAdv, upsertAdvisory, eco, r.id, r.modified.UnixNano(), withdrawn,
						classNames[r.class], severityNames[r.severity], r.summary, alStr)
				}
				if err == nil {
					err = execLazy(&stDelAff, deleteAffected, eco, r.id)
				}
				if err == nil {
					err = execLazy(&stDelDef, deleteDefective, eco, r.id)
				}
				if err == nil {
					err = execLazy(&stDelDefPkgs, deleteDefectPkgs, eco, r.id)
				}
				for _, a := range r.affected {
					if err != nil {
						break
					}
					scratch, err = appendEncodedSet(scratch, a.set)
					if err == nil {
						err = execLazy(&stInsertAff, insertAffected, eco, a.pkg, r.id, string(scratch))
					}
				}
				if r.withdrawn.IsZero() {
					cntAdvisory++
				} else {
					cntWithdrawn++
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
	if cntAdvisory > 0 {
		res.Written["advisory"] += cntAdvisory
	}
	if cntWithdrawn > 0 {
		res.Written["withdrawn"] += cntWithdrawn
	}
	if cntDefective > 0 {
		res.Written["defective"] += cntDefective
	}
	if cntSwept > 0 {
		res.Written["swept"] += cntSwept
	}
	if cntOlder > 0 {
		res.Written["older"] += cntOlder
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
