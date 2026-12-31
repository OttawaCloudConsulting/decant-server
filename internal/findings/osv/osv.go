// SPDX-License-Identifier: AGPL-3.0-or-later

// Package osv syncs one ecosystem's OSV export into the database and answers findings.Source
// lookups from it.
package osv

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"math/bits"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const (
	DefaultBaseURL      = "https://osv-vulnerabilities.storage.googleapis.com"
	DefaultPollInterval = 10 * time.Minute
	DefaultMaxDataAge   = 24 * time.Hour
)

// syncCycles counts completed Sync calls per ecosystem.
var syncCycles = expvar.NewMap("findings_osv_sync_cycles")

// dirs maps an ecosystem to its directory in the OSV bucket and its package.ecosystem value.
var dirs = map[core.Ecosystem]string{
	core.NPM:      "npm",
	core.PyPI:     "PyPI",
	core.Maven:    "Maven",
	core.NuGet:    "NuGet",
	core.Go:       "Go",
	core.RubyGems: "RubyGems",
	core.Cargo:    "crates.io",
	core.Composer: "Packagist",
}

type Config struct {
	Ecosystem core.Ecosystem
	// BaseURL holds <dir>/all.zip, <dir>/modified_id.csv and <dir>/<ID>.json. Default
	// DefaultBaseURL.
	BaseURL string
	// Client makes every request. Default: a client that bounds connecting, the TLS handshake
	// and the wait for response headers, but not a whole request, as an all.zip download takes
	// minutes. Sync ends any response that sends no byte for a minute, with any Client.
	Client *http.Client
	// PollInterval is the wait between Run's sync cycles. Default DefaultPollInterval.
	PollInterval time.Duration
	// MaxDataAge returns the age past which Lookup reports an ecosystem's data Stale. The Source
	// asks it for its own ecosystem on every Lookup, so the policy setting can change without a
	// new Source. Default DefaultMaxDataAge for every ecosystem.
	MaxDataAge func(core.Ecosystem) time.Duration
	Now        func() time.Time
	// TempDir receives the downloaded export during a bulk load. Default os.TempDir().
	TempDir string
	Log     *slog.Logger
}

// Source implements findings.Source for one ecosystem.
type Source struct {
	db            *store.DB
	cfg           Config
	eco           core.Ecosystem
	dir           string
	cmp           vercmp.Comparer
	lim           limits
	epochKey      string
	cachedEco     core.Ecosystem
	stateQuery    string
	advMultiSQL   string
	advSingleSQL  string
	affMultiSQL   string
	affMulti10SQL string
	affSingleSQL  string
	// mu keeps Sync calls one at a time.
	mu             sync.Mutex
	failedAttempts expvar.Int

	cacheMu  sync.RWMutex
	cacheEp  uint64
	cacheSt  state
	hasSt    bool
	cachePkg map[string]*packageData
	syncing  atomic.Bool
}

const maxCachedPackages = 4096

var emptyPackageData = &packageData{}

// New applies the osv migrations and returns the Source for cfg.Ecosystem.
func New(ctx context.Context, db *store.DB, cfg Config) (*Source, error) {
	dir, ok := dirs[cfg.Ecosystem]
	if !ok {
		return nil, fmt.Errorf("osv: no OSV export for ecosystem %q", cfg.Ecosystem)
	}
	c, ok := vercmp.For(cfg.Ecosystem)
	if !ok {
		return nil, fmt.Errorf("osv: no version comparer for ecosystem %q", cfg.Ecosystem)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.BaseURL = strings.TrimSuffix(cfg.BaseURL, "/")
	if cfg.Client == nil {
		cfg.Client = defaultClient()
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.MaxDataAge == nil {
		cfg.MaxDataAge = func(core.Ecosystem) time.Duration { return DefaultMaxDataAge }
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.TempDir == "" {
		cfg.TempDir = os.TempDir()
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	ecoStr := string(cfg.Ecosystem)
	return &Source{
		db:            db,
		cfg:           cfg,
		eco:           cfg.Ecosystem,
		dir:           dir,
		cmp:           c,
		lim:           defaultLimits,
		epochKey:      "osv:" + ecoStr,
		cachedEco:     cfg.Ecosystem,
		stateQuery:    "SELECT gen, loaded, as_of, pending FROM osv_state WHERE ecosystem = '" + ecoStr + "'",
		advMultiSQL:   insertAdvisoryMultiSQL(ecoStr, multiInsertRows),
		advSingleSQL:  insertAdvisoryMultiSQL(ecoStr, 1),
		affMultiSQL:   insertAffectedMultiSQL(ecoStr, multiInsertRows),
		affMulti10SQL: insertAffectedMultiSQL(ecoStr, multiInsertAff10),
		affSingleSQL:  insertAffectedMultiSQL(ecoStr, 1),
		cachePkg:      make(map[string]*packageData),
	}, nil
}

// defaultClient has http.DefaultTransport's settings and a timeout on the response headers. It
// sets no Client.Timeout, which would cut a large download that is still arriving.
func defaultClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: time.Minute,
		ExpectContinueTimeout: time.Second,
	}}
}

// matchSet is one distinct VersionSet among a package's advisories. Advisories with equal sets
// share one, so Lookup matches each version once per distinct set: the 591 advisories of
// openclaw hold 107.
type matchSet struct {
	set     core.VersionSet
	fixedIn []string
	// unbounded is set when a range has no bounds, so the set holds every version, even one
	// that does not parse.
	unbounded bool
	m         *vercmp.Matcher
}

type advisory struct {
	finding core.Finding
	single  []core.Finding
	set     int
}

func (s *Source) invalidateCache() {
	ep := s.db.BumpEpoch(s.epochKey)
	s.cacheMu.Lock()
	s.cacheEp = ep
	s.hasSt = false
	clear(s.cachePkg)
	s.cacheMu.Unlock()
}

func (a state) equal(b state) bool {
	return a.gen == b.gen && a.loaded == b.loaded && a.pending == b.pending && a.asOf.Equal(b.asOf)
}

func (s *Source) readPersistedState(ctx context.Context) (state, error) {
	var st state
	err := s.db.Read(ctx, func(tx store.Tx) error {
		var asOf int64
		var row *sql.Row
		if s.eco == s.cachedEco {
			row = tx.QueryRow(s.stateQuery)
		} else {
			row = tx.QueryRow(`SELECT gen, loaded, as_of, pending FROM osv_state WHERE ecosystem = ?`, string(s.eco))
		}
		err := row.Scan(&st.gen, &st.loaded, &asOf, &st.pending)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		st.asOf = unixTime(asOf)
		return nil
	})
	return st, err
}

func (s *Source) cachePeek(pkg string) (*packageData, state, uint64, bool) {
	if s.db.Closed() || s.syncing.Load() {
		return nil, state{}, 0, false
	}
	ep := s.db.Epoch(s.epochKey)
	s.cacheMu.RLock()
	if s.hasSt && s.cacheEp == ep {
		if data, ok := s.cachePkg[pkg]; ok {
			st := s.cacheSt
			s.cacheMu.RUnlock()
			return data, st, ep, true
		}
	}
	s.cacheMu.RUnlock()
	return nil, state{}, 0, false
}

func (s *Source) cachePut(epBefore uint64, st state, pkgs map[string]*packageData) {
	if s.db.Closed() || s.syncing.Load() || s.db.Epoch(s.epochKey) != epBefore {
		return
	}
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if s.db.Epoch(s.epochKey) != epBefore {
		return
	}
	if !s.hasSt || s.cacheEp != epBefore || !s.cacheSt.equal(st) {
		s.cacheEp = epBefore
		s.cacheSt = st
		s.hasSt = true
		clear(s.cachePkg)
	}
	if len(s.cachePkg)+len(pkgs) > maxCachedPackages {
		clear(s.cachePkg)
	}
	for name, d := range pkgs {
		if len(d.advs) == 0 && !d.defective {
			s.cachePkg[name] = emptyPackageData
		} else {
			s.cachePkg[name] = d
		}
	}
}

const (
	out uint8 = iota
	in
	open
)

// Lookup returns every advisory whose ranges or listed versions hold each version of p.
//
// Each version's State is the first that applies: Unavailable until a bulk load has completed,
// Stale when the data is older than its ecosystem's MaxDataAge or a sync stopped part way,
// Unparseable when the version or a range that may hold it cannot be compared, or when a
// defective record names p, and Complete otherwise.
// Findings holds every known match in every state. Versions with the same findings share one
// Findings slice, which callers must not modify.
func (s *Source) Lookup(ctx context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	if p.Ecosystem != s.eco {
		return core.FindingSet{}, fmt.Errorf("osv: %s source asked about a %s package", s.eco, p.Ecosystem)
	}
	if err := ctx.Err(); err != nil {
		return core.FindingSet{}, err
	}
	if data, cachedSt, ep, ok := s.cachePeek(p.Name); ok {
		curSt, err := s.readPersistedState(ctx)
		if err != nil {
			return core.FindingSet{}, err
		}
		if cachedSt.equal(curSt) && !s.syncing.Load() && !s.db.Closed() && s.db.Epoch(s.epochKey) == ep {
			return s.matchVersions(curSt, data, vs), nil
		}
	}
	epBefore := s.db.Epoch(s.epochKey)
	var st state
	data := &packageData{}
	err := s.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(lookup, string(s.eco), p.Name)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				kind                                         int
				gen                                          uint64
				loaded, pending                              bool
				asOf                                         int64
				id, summary, aliases, class, sev, versionSet string
			)
			if err := rows.Scan(&kind, &gen, &loaded, &asOf, &pending, &id, &summary, &aliases, &class, &sev, &versionSet); err != nil {
				return err
			}
			switch kind {
			case 0:
				st = state{gen: gen, loaded: loaded, pending: pending, asOf: unixTime(asOf)}
			case 1:
				if err := data.add(s, id, summary, aliases, class, sev, versionSet); err != nil {
					return fmt.Errorf("osv: advisory %s for %s: %w", id, p.Name, err)
				}
			case 2:
				data.defective = true
			}
		}
		return rows.Err()
	})
	if err != nil {
		return core.FindingSet{}, err
	}
	data.finalize(s.cmp)
	if !s.db.Closed() && !s.syncing.Load() && s.db.Epoch(s.epochKey) == epBefore {
		s.cacheMu.Lock()
		if s.db.Epoch(s.epochKey) == epBefore {
			if !s.hasSt || s.cacheEp != epBefore || !s.cacheSt.equal(st) {
				s.cacheEp = epBefore
				s.cacheSt = st
				s.hasSt = true
				clear(s.cachePkg)
			}
			if len(s.cachePkg) >= maxCachedPackages {
				clear(s.cachePkg)
			}
			if len(data.advs) == 0 && !data.defective {
				s.cachePkg[p.Name] = emptyPackageData
			} else {
				s.cachePkg[p.Name] = data
			}
		}
		s.cacheMu.Unlock()
	}
	return s.matchVersions(st, data, vs), nil
}

func (s *Source) LookupBatch(ctx context.Context, qs []findings.BatchQuery) ([]core.FindingSet, error) {
	if len(qs) == 0 {
		return nil, nil
	}
	for _, q := range qs {
		if q.Package.Ecosystem != s.eco {
			return nil, fmt.Errorf("osv: %s source asked about a %s package", s.eco, q.Package.Ecosystem)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]core.FindingSet, len(qs))

	// Check cache for all packages first.
	type pkgSnap struct {
		st   state
		data *packageData
	}
	var (
		cached   map[string]pkgSnap
		missing  []string
		missSeen map[string]struct{}
	)
	if !s.db.Closed() && !s.syncing.Load() {
		ep := s.db.Epoch(s.epochKey)
		s.cacheMu.RLock()
		hasAny := s.hasSt && s.cacheEp == ep && len(s.cachePkg) > 0
		s.cacheMu.RUnlock()
		if hasAny {
			curSt, err := s.readPersistedState(ctx)
			if err != nil {
				return nil, err
			}
			ep = s.db.Epoch(s.epochKey)
			s.cacheMu.RLock()
			if s.hasSt && s.cacheEp == ep && s.cacheSt.equal(curSt) {
				hits := make([]*packageData, len(qs))
				allHit := true
				for i, q := range qs {
					if data, ok := s.cachePkg[q.Package.Name]; ok {
						hits[i] = data
					} else {
						allHit = false
						if missSeen == nil {
							missSeen = make(map[string]struct{})
						}
						if _, seen := missSeen[q.Package.Name]; !seen {
							missSeen[q.Package.Name] = struct{}{}
							missing = append(missing, q.Package.Name)
						}
					}
				}
				s.cacheMu.RUnlock()
				if allHit {
					for i, q := range qs {
						out[i] = s.matchVersions(curSt, hits[i], q.Versions)
					}
					return out, nil
				}
				cached = make(map[string]pkgSnap, len(qs))
				for i, q := range qs {
					if hits[i] != nil {
						cached[q.Package.Name] = pkgSnap{st: curSt, data: hits[i]}
					}
				}
			} else {
				s.cacheMu.RUnlock()
			}
		}
	}

	if cached == nil {
		cached = make(map[string]pkgSnap, len(qs))
		missSeen = make(map[string]struct{}, len(qs))
		for _, q := range qs {
			if _, seen := missSeen[q.Package.Name]; !seen {
				missSeen[q.Package.Name] = struct{}{}
				missing = append(missing, q.Package.Name)
			}
		}
	}

	const batchSize = 200
	eco := string(s.eco)
	for start := 0; start < len(missing); start += batchSize {
		end := min(start+batchSize, len(missing))
		chunk := missing[start:end]
		epBefore := s.db.Epoch(s.epochKey)
		var chunkSt state
		packages := make(map[string]*packageData, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, eco)
		for _, name := range chunk {
			packages[name] = &packageData{}
			args = append(args, name)
		}
		placeholders := strings.Repeat("?,", len(chunk)-1) + "?"
		qAdv := `SELECT f.package, a.id, a.summary, a.aliases, a.class, a.severity, f.versions
			FROM osv_affected f JOIN osv_advisory a ON a.ecosystem = f.ecosystem AND a.id = f.advisory_id
			WHERE f.ecosystem = ? AND f.package IN (` + placeholders + `) ORDER BY f.package, a.id`
		qDef := `SELECT package FROM osv_defective_package WHERE ecosystem = ? AND package IN (` + placeholders + `)`

		err := s.db.Read(ctx, func(tx store.Tx) error {
			var asOf int64
			err := tx.QueryRow(`SELECT gen, loaded, as_of, pending FROM osv_state WHERE ecosystem = ?`, eco).
				Scan(&chunkSt.gen, &chunkSt.loaded, &asOf, &chunkSt.pending)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			chunkSt.asOf = unixTime(asOf)

			rows, err := tx.Query(qAdv, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var pkg, id, summary, aliases, class, sev, versionSet string
				if err := rows.Scan(&pkg, &id, &summary, &aliases, &class, &sev, &versionSet); err != nil {
					return err
				}
				if err := packages[pkg].add(s, id, summary, aliases, class, sev, versionSet); err != nil {
					return fmt.Errorf("osv: advisory %s for %s: %w", id, pkg, err)
				}
			}
			if err := rows.Err(); err != nil {
				return err
			}

			drows, err := tx.Query(qDef, args...)
			if err != nil {
				return err
			}
			defer drows.Close()
			for drows.Next() {
				var pkg string
				if err := drows.Scan(&pkg); err != nil {
					return err
				}
				packages[pkg].defective = true
			}
			return drows.Err()
		})
		if err != nil {
			return nil, err
		}
		for name, data := range packages {
			data.finalize(s.cmp)
			cached[name] = pkgSnap{st: chunkSt, data: data}
		}
		s.cachePut(epBefore, chunkSt, packages)
	}
	for i, q := range qs {
		snap := cached[q.Package.Name]
		out[i] = s.matchVersions(snap.st, snap.data, q.Versions)
	}
	return out, nil
}

type packageData struct {
	advs          []advisory
	sets          []matchSet
	bySet         map[string]int
	bySetFindings [][]core.Finding
	matcherSet    *vercmp.MatcherSet
	bounded       bool
	defective     bool
	maskMu        sync.RWMutex
	maskCache     map[uint64][]core.Finding
	mask4Cache    map[[4]uint64][]core.Finding
	wordsCache    map[string][]core.Finding
}

const maxCachedMasks = 512

func (d *packageData) findingsForWords(inWords []uint64) []core.Finding {
	if len(inWords) <= 4 {
		var key [4]uint64
		copy(key[:], inWords)
		d.maskMu.RLock()
		f, ok := d.mask4Cache[key]
		d.maskMu.RUnlock()
		if ok {
			return f
		}
		f = d.buildFindingsForWords(inWords)
		d.maskMu.Lock()
		if d.mask4Cache == nil {
			d.mask4Cache = make(map[[4]uint64][]core.Finding, 16)
		}
		if existing, exists := d.mask4Cache[key]; exists {
			d.maskMu.Unlock()
			return existing
		}
		if len(d.mask4Cache) < maxCachedMasks {
			d.mask4Cache[key] = f
		}
		d.maskMu.Unlock()
		return f
	}
	var stackKey [64]byte
	var keyBuf []byte
	if need := len(inWords) * 8; need <= len(stackKey) {
		keyBuf = stackKey[:need]
	} else {
		keyBuf = make([]byte, need)
	}
	for i, w := range inWords {
		binary.LittleEndian.PutUint64(keyBuf[i*8:], w)
	}
	d.maskMu.RLock()
	f, ok := d.wordsCache[string(keyBuf)]
	d.maskMu.RUnlock()
	if ok {
		return f
	}
	f = d.buildFindingsForWords(inWords)
	keyStr := string(keyBuf)
	d.maskMu.Lock()
	if d.wordsCache == nil {
		d.wordsCache = make(map[string][]core.Finding, 16)
	}
	if existing, exists := d.wordsCache[keyStr]; exists {
		d.maskMu.Unlock()
		return existing
	}
	if len(d.wordsCache) < maxCachedMasks {
		d.wordsCache[keyStr] = f
	}
	d.maskMu.Unlock()
	return f
}

func (d *packageData) buildFindingsForWords(inWords []uint64) []core.Finding {
	count := 0
	for _, a := range d.advs {
		if inWords[a.set>>6]&(uint64(1)<<(uint(a.set)&63)) != 0 {
			count++
		}
	}
	if count == 1 {
		for _, a := range d.advs {
			if inWords[a.set>>6]&(uint64(1)<<(uint(a.set)&63)) != 0 {
				return a.single
			}
		}
	}
	f := make([]core.Finding, 0, count)
	for _, a := range d.advs {
		if inWords[a.set>>6]&(uint64(1)<<(uint(a.set)&63)) != 0 {
			f = append(f, a.finding)
		}
	}
	return f
}

func (d *packageData) findingsForMask(mask uint64) []core.Finding {
	d.maskMu.RLock()
	f, ok := d.maskCache[mask]
	d.maskMu.RUnlock()
	if ok {
		return f
	}
	var count int
	for _, a := range d.advs {
		if mask&(uint64(1)<<a.set) != 0 {
			count++
		}
	}
	if count == 1 {
		for _, a := range d.advs {
			if mask&(uint64(1)<<a.set) != 0 {
				f = a.single
				break
			}
		}
	} else {
		f = make([]core.Finding, 0, count)
		for _, a := range d.advs {
			if mask&(uint64(1)<<a.set) != 0 {
				f = append(f, a.finding)
			}
		}
	}
	d.maskMu.Lock()
	if d.maskCache == nil {
		d.maskCache = make(map[uint64][]core.Finding, 16)
	}
	if existing, exists := d.maskCache[mask]; exists {
		d.maskMu.Unlock()
		return existing
	}
	if len(d.maskCache) < maxCachedMasks {
		d.maskCache[mask] = f
	}
	d.maskMu.Unlock()
	return f
}

func (d *packageData) finalize(c vercmp.Comparer) {
	d.bySet = nil
	if len(d.advs) == 0 {
		return
	}
	d.bySetFindings = make([][]core.Finding, len(d.sets))
	for i := range d.advs {
		g := d.advs[i].set
		cur := d.bySetFindings[g]
		switch len(cur) {
		case 0:
			d.bySetFindings[g] = d.advs[i].single
		case 1:
			d.bySetFindings[g] = []core.Finding{cur[0], d.advs[i].finding}
		default:
			d.bySetFindings[g] = append(cur, d.advs[i].finding)
		}
	}
	d.bounded = slices.ContainsFunc(d.sets, func(m matchSet) bool { return !m.unbounded })
	if d.bounded && len(d.sets) >= 4 {
		ms := make([]*vercmp.Matcher, len(d.sets))
		for i := range d.sets {
			if !d.sets[i].unbounded {
				ms[i] = d.sets[i].m
			}
		}
		d.matcherSet = vercmp.NewMatcherSet(c, ms)
	}
}

func (d *packageData) add(s *Source, id, summary, aliases, class, sev, versionSet string) error {
	g, ok := d.bySet[versionSet]
	if !ok {
		m, err := s.matchSet(versionSet)
		if err != nil {
			return err
		}
		g = len(d.sets)
		d.sets = append(d.sets, m)
		if d.bySet == nil {
			d.bySet = map[string]int{}
		}
		d.bySet[versionSet] = g
	}
	f, err := finding(id, summary, aliases, class, sev)
	if err != nil {
		return err
	}
	f.Affected, f.FixedIn = d.sets[g].set, d.sets[g].fixedIn
	d.advs = append(d.advs, advisory{finding: f, single: []core.Finding{f}, set: g})
	return nil
}

func (s *Source) matchVersions(st state, data *packageData, vs []core.VersionRef) core.FindingSet {
	advs, sets, defective := data.advs, data.sets, data.defective
	fs := core.FindingSet{Gen: st.gen, AsOf: st.asOf, ByVersion: make([]core.VersionFindings, len(vs))}
	base := core.Complete
	switch {
	case !st.loaded:
		base = core.Unavailable
	case st.pending, s.cfg.Now().Sub(st.asOf) > s.cfg.MaxDataAge(s.eco):
		base = core.Stale
	}
	unparseable := base
	if base == core.Complete {
		unparseable = core.Unparseable
	}
	if len(advs) == 0 {
		state := base
		if defective {
			state = unparseable
		}
		for i := range fs.ByVersion {
			fs.ByVersion[i].State = state
		}
		return fs
	}

	bounded := data.bounded
	ms := data.matcherSet
	if ms != nil && ms.SupportsMask() {
		if len(vs) == 1 {
			v := vs[0]
			inMask, openMask, parsed := ms.MatchStringMask(v.Version)
			if !parsed {
				for g, m := range sets {
					bit := uint64(1) << g
					if m.unbounded || slices.Contains(m.set.Exact, v.Version) {
						inMask |= bit
					} else {
						openMask |= bit
					}
				}
			}
			fs.ByVersion[0].State = base
			if defective || openMask != 0 {
				fs.ByVersion[0].State = unparseable
			}
			if inMask != 0 {
				if inMask&(inMask-1) == 0 {
					fs.ByVersion[0].Findings = data.bySetFindings[bits.TrailingZeros64(inMask)]
				} else {
					fs.ByVersion[0].Findings = data.findingsForMask(inMask)
				}
			}
			return fs
		}
		var lastMask uint64
		var lastFindings []core.Finding
		for i, v := range vs {
			inMask, openMask, parsed := ms.MatchStringMask(v.Version)
			if !parsed {
				for g, m := range sets {
					bit := uint64(1) << g
					if m.unbounded || slices.Contains(m.set.Exact, v.Version) {
						inMask |= bit
					} else {
						openMask |= bit
					}
				}
			}
			fs.ByVersion[i].State = base
			if defective || openMask != 0 {
				fs.ByVersion[i].State = unparseable
			}
			if inMask == 0 {
				continue
			}
			if inMask == lastMask {
				fs.ByVersion[i].Findings = lastFindings
				continue
			}
			var f []core.Finding
			if inMask&(inMask-1) == 0 {
				f = data.bySetFindings[bits.TrailingZeros64(inMask)]
			} else {
				f = data.findingsForMask(inMask)
			}
			lastMask, lastFindings = inMask, f
			fs.ByVersion[i].Findings = f
		}
		return fs
	}

	if ms != nil && ms.SupportsWords() {
		words := ms.WordCount()
		var inStack, openStack [4]uint64
		var inW, openW []uint64
		if words <= len(inStack) {
			inW = inStack[:words]
			openW = openStack[:words]
		} else {
			inW = make([]uint64, words)
			openW = make([]uint64, words)
		}
		if len(vs) == 1 {
			v := vs[0]
			if !ms.MatchStringWords(v.Version, inW, openW) {
				clear(inW)
				clear(openW)
				for g, m := range sets {
					wIdx := g >> 6
					bit := uint64(1) << (uint(g) & 63)
					if m.unbounded || slices.Contains(m.set.Exact, v.Version) {
						inW[wIdx] |= bit
					} else {
						openW[wIdx] |= bit
					}
				}
			}
			var anyIn, anyOpen uint64
			for w := range words {
				anyIn |= inW[w]
				anyOpen |= openW[w]
			}
			fs.ByVersion[0].State = base
			if defective || anyOpen != 0 {
				fs.ByVersion[0].State = unparseable
			}
			if anyIn != 0 {
				fs.ByVersion[0].Findings = data.findingsForWords(inW)
			}
			return fs
		}
		var lastStack [4]uint64
		var lastW []uint64
		if words <= len(lastStack) {
			lastW = lastStack[:words]
		} else {
			lastW = make([]uint64, words)
		}
		hasLast := false
		var lastFindings []core.Finding
		for i, v := range vs {
			if !ms.MatchStringWords(v.Version, inW, openW) {
				clear(inW)
				clear(openW)
				for g, m := range sets {
					wIdx := g >> 6
					bit := uint64(1) << (uint(g) & 63)
					if m.unbounded || slices.Contains(m.set.Exact, v.Version) {
						inW[wIdx] |= bit
					} else {
						openW[wIdx] |= bit
					}
				}
			}
			var anyIn, anyOpen uint64
			for w := range words {
				anyIn |= inW[w]
				anyOpen |= openW[w]
			}
			fs.ByVersion[i].State = base
			if defective || anyOpen != 0 {
				fs.ByVersion[i].State = unparseable
			}
			if anyIn == 0 {
				continue
			}
			if hasLast && slices.Equal(inW, lastW) {
				fs.ByVersion[i].Findings = lastFindings
				continue
			}
			f := data.findingsForWords(inW)
			copy(lastW, inW)
			hasLast = true
			lastFindings = f
			fs.ByVersion[i].Findings = f
		}
		return fs
	}

	var resultStack [8]uint8
	var result []uint8
	if len(sets) <= len(resultStack) {
		result = resultStack[:len(sets)]
	} else {
		result = make([]uint8, len(sets))
	}
	var shared map[string][]core.Finding
	var matched []int
	var key []byte
	for i, v := range vs {
		if ms != nil {
			if !ms.MatchString(v.Version, result) {
				for g, m := range sets {
					if m.unbounded || slices.Contains(m.set.Exact, v.Version) {
						result[g] = in
					} else {
						result[g] = open
					}
				}
			}
		} else {
			var pv vercmp.Version
			var perr error
			if bounded {
				pv, perr = s.cmp.Parse(v.Version)
			}
			for g, m := range sets {
				switch {
				case m.unbounded:
					result[g] = in
				case perr != nil:
					result[g] = open
					if slices.Contains(m.set.Exact, v.Version) {
						result[g] = in
					}
				default:
					ok, err := m.m.Contains(pv)
					switch {
					case ok:
						result[g] = in
					case err != nil:
						result[g] = open
					default:
						result[g] = out
					}
				}
			}
		}
		matched = matched[:0]
		isOpen := defective
		for j, a := range advs {
			switch result[a.set] {
			case in:
				matched = append(matched, j)
			case open:
				isOpen = true
			}
		}
		fs.ByVersion[i].State = base
		if isOpen {
			fs.ByVersion[i].State = unparseable
		}
		switch len(matched) {
		case 0:
			continue
		case 1:
			fs.ByVersion[i].Findings = advs[matched[0]].single
		default:
			key = key[:0]
			for _, j := range matched {
				key = append(key, byte(j>>24), byte(j>>16), byte(j>>8), byte(j))
			}
			f, ok := shared[string(key)]
			if !ok {
				if shared == nil {
					shared = map[string][]core.Finding{}
				}
				f = make([]core.Finding, len(matched))
				for k, j := range matched {
					f[k] = advs[j].finding
				}
				shared[string(key)] = f
			}
			fs.ByVersion[i].Findings = f
		}
	}
	return fs
}

func (s *Source) matchSet(versionSet string) (matchSet, error) {
	set, err := decodeSet(versionSet)
	if err != nil {
		return matchSet{}, err
	}
	m := matchSet{set: set}
	for _, r := range set.Ranges {
		if r.Fixed != "" {
			m.fixedIn = append(m.fixedIn, r.Fixed)
		}
		if r == (core.VersionRange{}) {
			m.unbounded = true
		}
	}
	if !m.unbounded {
		m.m = vercmp.NewMatcher(s.cmp, set)
	}
	return m, nil
}

func finding(id, summary, aliases, class, sev string) (core.Finding, error) {
	f := core.Finding{
		ID:      id,
		Summary: summary,
		URL:     "https://osv.dev/vulnerability/" + id,
		Source:  findings.OSVCredit(id),
	}
	if aliases == "[]" {
		f.Aliases = []string{}
	} else if err := json.Unmarshal([]byte(aliases), &f.Aliases); err != nil {
		return f, err
	}
	var ok bool
	if f.Class, ok = parseClass(class); !ok {
		return f, fmt.Errorf("class %q", class)
	}
	if f.Severity, ok = parseSeverity(sev); !ok {
		return f, fmt.Errorf("severity %q", sev)
	}
	return f, nil
}

type state struct {
	gen     uint64
	loaded  bool
	pending bool
	asOf    time.Time
	cursor  time.Time
}

func (s *Source) state(ctx context.Context) (state, error) {
	var st state
	err := s.db.Read(ctx, func(tx store.Tx) error {
		var asOf, cursor int64
		err := tx.QueryRow(readState, string(s.eco)).Scan(&st.gen, &st.loaded, &asOf, &cursor)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		st.asOf, st.cursor = unixTime(asOf), unixTime(cursor)
		return err
	})
	return st, err
}

func unixTime(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns).UTC()
}

func unixNano(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}
