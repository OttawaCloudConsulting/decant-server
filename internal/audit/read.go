// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// Each reader runs one read transaction under its caller's context, and no query here scans
// audit_event: every one is an index lookup or a read of a rollup. TestReadPlans checks the
// plan of each query in this file, so a new query goes in its table.

// DefaultPage and MaxPage bound the events of one page.
const (
	DefaultPage = 100
	MaxPage     = 1000
)

var (
	ErrBadCursor = errors.New("audit: the cursor does not belong to this filter")
	ErrBadLimit  = errors.New("audit: a page holds 1 to 1,000 events")
	ErrNoTotal   = errors.New("audit: only an account or a package has a count")
)

// Account names one consumer. A zero Kind matches the account's events of any consumer kind; a
// person's own events are those with ConsumerUser and their name.
type Account struct {
	ID   core.ConsumerID
	Kind core.ConsumerKind
}

// Window is the time range Since <= t < Until. A zero Since has no lower bound and a zero Until
// no upper bound, except on a page with neither an account nor a package, where a zero Until is
// the time of the read.
type Window struct{ Since, Until time.Time }

// Filter selects the events of a page or a count.
type Filter struct {
	Account Account         // zero for every account
	Package core.PackageRef // zero for every package
	Window
}

// Page is one page of events, newest first.
type Page struct {
	Events []Event
	// Next is the cursor of the following page, or empty on the last one.
	Next string
}

const (
	getEvent = `SELECT ` + columns + ` FROM audit_event WHERE id = ?1`

	// pageAccount and pagePackage take the window as at >= ?lo AND at <= ?hi. After a cursor, hi
	// is the cursor's at, and the cursor's id breaks the tie; tie is empty on a first page.
	pageAccount = `SELECT ` + columns + ` FROM audit_event
	WHERE consumer_id = ?1 AND (?2 = 0 OR consumer_kind = ?2) AND (?3 = '' OR ecosystem = ?3 AND package = ?4)
		AND at >= ?5 AND at <= ?6 AND (?7 = '' OR at < ?6 OR id < ?7)
	ORDER BY at DESC, id DESC LIMIT ?8`
	pagePackage = `SELECT ` + columns + ` FROM audit_event
	WHERE ecosystem = ?1 AND package = ?2 AND at >= ?3 AND at <= ?4 AND (?5 = '' OR at < ?4 OR id < ?5)
	ORDER BY at DESC, id DESC LIMIT ?6`
	// pageAll bounds id, a UUIDv7, so its window is the events' recording time.
	pageAll = `SELECT ` + columns + ` FROM audit_event WHERE id >= ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3`

	// countAccount reads audit_event_consumer_at alone.
	countAccount   = `SELECT count(*) FROM audit_event WHERE consumer_id = ?1 AND at >= ?2 AND at < ?3`
	countAccountOf = `SELECT count(*) FROM audit_event
	WHERE consumer_id = ?1 AND (?2 = 0 OR consumer_kind = ?2) AND (?3 = '' OR ecosystem = ?3 AND package = ?4)
		AND at >= ?5 AND at < ?6`
	countPackage = `SELECT count(*) FROM audit_event WHERE ecosystem = ?1 AND package = ?2 AND at >= ?3 AND at < ?4`

	requestEvents = `SELECT ` + columns + ` FROM audit_event
	WHERE request_id = ?1 AND (?2 = '' OR consumer_id = ?2 AND (?3 = 0 OR consumer_kind = ?3))
	ORDER BY at, id`

	// The partial indexes' predicates are literals here, as in the indexes. With a parameter in
	// their place, the planner picks another index.
	latestRefused = `SELECT ` + columns + ` FROM audit_event INDEXED BY audit_event_refused_at
	WHERE effect = 3 AND enforced = 1 AND kind IN ('artifact_served', 'artifact_refused')
		AND at >= ?1 AND at < ?2 ORDER BY at DESC, id DESC LIMIT ?3`
	latestFailOpen = `SELECT ` + columns + ` FROM audit_event INDEXED BY audit_event_fail_open_at
	WHERE basis = 4 AND effect <> 3 AND at >= ?1 AND at < ?2 ORDER BY at DESC, id DESC LIMIT ?3`

	// A chart version can resolve to different images on each pull. Prefer the last
	// serve. Dry-runs also include versions only refused within the window.
	chartCoverage = `coalesce(CASE WHEN ecosystem = 'helm' THEN (
		SELECT json_extract(detail, '$.coverage_digest') FROM audit_event
		WHERE ecosystem = p.ecosystem AND package = p.package AND version = p.version AND `
	chartServe    = `at = p.last_served_at AND kind = 'artifact_served'`
	chartConsumer = ` AND consumer_kind = p.consumer_kind AND consumer_id = p.consumer_id
		AND credential_id = p.credential_id AND repo = p.repo`
	latestCoverage = ` ORDER BY id DESC LIMIT 1) END, '')`
	pulledColumns  = `consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version,
	first_at, last_served_at, last_refused_at, served, refused, `
	pulledBy = `SELECT ` + pulledColumns + chartCoverage + chartServe + chartConsumer + latestCoverage + ` FROM audit_pulled AS p
	WHERE consumer_kind = ?1 AND consumer_id = ?2
		AND (credential_id, repo, ecosystem, package, version) > (?3, ?4, ?5, ?6, ?7)
	ORDER BY credential_id, repo, ecosystem, package, version LIMIT ?8`
	servedIn = `p.last_served_at >= ?1 AND p.last_served_at < ?2`
	chartIn  = `at = CASE WHEN ` + servedIn + ` THEN p.last_served_at ELSE p.last_refused_at END
		AND kind = CASE WHEN ` + servedIn + ` THEN 'artifact_served' ELSE 'artifact_refused' END`
	pulledIn = `SELECT ` + pulledColumns + chartCoverage + chartIn + chartConsumer + latestCoverage + ` FROM audit_pulled AS p
	WHERE last_served_at >= ?1 AND last_served_at < ?2 OR last_refused_at >= ?1 AND last_refused_at < ?2`
	servedVersions = `SELECT ecosystem, package, version, ` + chartCoverage + chartServe + latestCoverage + ` FROM audit_served_version AS p
	WHERE last_served_at >= ?1 AND last_served_at < ?2`

	dailyCounts = `SELECT day, ecosystem, effect, enforced, basis, reason, top_severity, events FROM audit_daily
	WHERE day >= ?1 AND day <= ?2 ORDER BY day, ecosystem, effect, enforced, basis, reason, top_severity`
)

// Get reads the event with id, or returns ErrNotFound.
func Get(ctx context.Context, db *store.DB, id EventID) (Event, error) {
	var ev Event
	err := db.Read(ctx, func(tx store.Tx) (err error) {
		ev, err = scanEvent(tx.QueryRow(getEvent, string(id)))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNotFound
	}
	if err != nil {
		return Event{}, readError(ctx, "get "+string(id), err)
	}
	return ev, nil
}

// Events reads one page of the events that f selects, newest first. A limit of 0 is DefaultPage.
// cursor is empty for the first page, and otherwise the Next of the page before, under the same
// filter. A page with an account or a package orders by event time, and a page with neither by
// recording time.
func Events(ctx context.Context, db *store.DB, f Filter, limit int, cursor string) (Page, error) {
	if limit == 0 {
		limit = DefaultPage
	}
	if limit < 1 || limit > MaxPage {
		return Page{}, ErrBadLimit
	}
	fp := f.fingerprint()
	after, err := parseCursor(cursor, fp)
	if err != nil {
		return Page{}, err
	}
	var query string
	var args []any
	if f.Account.ID == "" && f.Package == (core.PackageRef{}) {
		until := f.Until
		if until.IsZero() {
			until = time.Now().Add(time.Millisecond)
		}
		lo, hi := "", idBound(until)
		if !f.Since.IsZero() {
			lo = idBound(f.Since)
		}
		if after.id != "" {
			hi = min(hi, after.id)
		}
		query, args = pageAll, []any{lo, hi, limit + 1}
	} else {
		lo, hi := f.atBounds()
		hi-- // the page's bound is inclusive
		tie := ""
		if after.id != "" && after.at <= hi {
			hi, tie = after.at, after.id
		}
		if f.Account.ID != "" {
			query, args = pageAccount, []any{string(f.Account.ID), int64(f.Account.Kind),
				string(f.Package.Ecosystem), f.Package.Name, lo, hi, tie, limit + 1}
		} else {
			query, args = pagePackage, []any{string(f.Package.Ecosystem), f.Package.Name, lo, hi, tie, limit + 1}
		}
	}
	var page Page
	err = db.Read(ctx, func(tx store.Tx) (err error) {
		page.Events, err = queryEvents(tx, query, args...)
		return err
	})
	if err != nil {
		return Page{}, readError(ctx, "events", err)
	}
	if len(page.Events) > limit {
		page.Events = page.Events[:limit]
		last := page.Events[limit-1]
		page.Next = cursorOf(fp, last.At.UnixNano(), last.ID)
	}
	return page, nil
}

// Count counts the events that f selects. f must name an account or a package.
func Count(ctx context.Context, db *store.DB, f Filter) (int64, error) {
	lo, hi := f.atBounds()
	var query string
	var args []any
	switch {
	case f.Account.ID != "" && f.Account.Kind == 0 && f.Package == (core.PackageRef{}):
		query, args = countAccount, []any{string(f.Account.ID), lo, hi}
	case f.Account.ID != "":
		query, args = countAccountOf, []any{string(f.Account.ID), int64(f.Account.Kind),
			string(f.Package.Ecosystem), f.Package.Name, lo, hi}
	case f.Package != (core.PackageRef{}):
		query, args = countPackage, []any{string(f.Package.Ecosystem), f.Package.Name, lo, hi}
	default:
		return 0, ErrNoTotal
	}
	var n int64
	err := db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(query, args...).Scan(&n)
	})
	if err != nil {
		return 0, readError(ctx, "count", err)
	}
	return n, nil
}

// Request reads the events of one request ID, oldest first. With owner set, it reads only the
// events whose consumer is owner, so another account's request reads as no events.
func Request(ctx context.Context, db *store.DB, requestID string, owner Account) ([]Event, error) {
	var evs []Event
	err := db.Read(ctx, func(tx store.Tx) (err error) {
		evs, err = queryEvents(tx, requestEvents, requestID, string(owner.ID), int64(owner.Kind))
		return err
	})
	if err != nil {
		return nil, readError(ctx, "request "+requestID, err)
	}
	return evs, nil
}

// LatestRefused reads up to limit of the latest enforced blocks in w, newest first.
func LatestRefused(ctx context.Context, db *store.DB, w Window, limit int) ([]Event, error) {
	return latest(ctx, db, latestRefused, w, limit)
}

// LatestFailOpen reads up to limit of the latest fail-open events in w, newest first: those that
// stale or unavailable data let through.
func LatestFailOpen(ctx context.Context, db *store.DB, w Window, limit int) ([]Event, error) {
	return latest(ctx, db, latestFailOpen, w, limit)
}

func latest(ctx context.Context, db *store.DB, query string, w Window, limit int) ([]Event, error) {
	if limit < 1 || limit > MaxPage {
		return nil, ErrBadLimit
	}
	lo, hi := w.atBounds()
	var evs []Event
	err := db.Read(ctx, func(tx store.Tx) (err error) {
		evs, err = queryEvents(tx, query, lo, hi, limit)
		return err
	})
	if err != nil {
		return nil, readError(ctx, "latest events", err)
	}
	return evs, nil
}

// Pulled is one consumer's history with one version, through one credential: an audit_pulled row.
type Pulled struct {
	Consumer       Account
	Credential     core.CredentialID
	Repo           core.RepoID
	Package        core.PackageRef
	Version        string
	CoverageDigest string // Last served Helm coverage, or last refusal if only refused in the window.
	FirstAt        time.Time
	// LastServedAt and LastRefusedAt are zero when the version was never served, or never refused.
	LastServedAt, LastRefusedAt time.Time
	// Served and Refused count every artifact_served and artifact_refused event.
	Served, Refused int64
}

// PulledBy returns the versions served to a in w, releasing the read transaction between
// pages so a large account cannot hold up checkpoints. A zero kind includes every kind.
func PulledBy(ctx context.Context, db *store.DB, a Account, w Window) ([]Pulled, error) {
	kinds := []core.ConsumerKind{a.Kind}
	if a.Kind == 0 {
		kinds = []core.ConsumerKind{core.ConsumerService, core.ConsumerUser, core.ConsumerAnonymous}
	}
	lo, hi := w.atBounds()
	const pageSize = 2000
	var out []Pulled
	for _, kind := range kinds {
		var after Pulled
		for {
			page, err := queryPulled(ctx, db, pulledBy, kind, a.ID, after.Credential, after.Repo,
				after.Package.Ecosystem, after.Package.Name, after.Version, pageSize)
			if err != nil {
				return nil, err
			}
			for _, p := range page {
				if at := p.LastServedAt; !at.IsZero() && at.UnixNano() >= lo && at.UnixNano() < hi {
					out = append(out, p)
				}
			}
			if len(page) < pageSize {
				break
			}
			after = page[len(page)-1]
		}
	}
	return out, nil
}

type ServedVersion struct {
	Package        core.PackageRef
	Version        string
	CoverageDigest string // Helm coverage at the last serve across all consumers.
}

// ServedVersions returns versions whose latest serve across all consumers falls in w.
// It answers the current dashboard window. Earlier serves are not retained in this rollup.
func ServedVersions(ctx context.Context, db *store.DB, w Window) ([]ServedVersion, error) {
	lo, hi := w.atBounds()
	var out []ServedVersion
	err := db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(servedVersions, max(lo, 1), hi)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sv ServedVersion
			if err := rows.Scan(&sv.Package.Ecosystem, &sv.Package.Name, &sv.Version, &sv.CoverageDigest); err != nil {
				return err
			}
			out = append(out, sv)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, readError(ctx, "served versions", err)
	}
	return out, nil
}

// PulledIn reads every row whose version was served or refused in w, for any consumer.
func PulledIn(ctx context.Context, db *store.DB, w Window) ([]Pulled, error) {
	lo, hi := w.atBounds()
	return queryPulled(ctx, db, pulledIn, max(lo, 1), hi)
}

func queryPulled(ctx context.Context, db *store.DB, query string, args ...any) ([]Pulled, error) {
	var out []Pulled
	err := db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p Pulled
			var first, served, refused int64
			err := rows.Scan(&p.Consumer.Kind, &p.Consumer.ID, &p.Credential, &p.Repo, &p.Package.Ecosystem,
				&p.Package.Name, &p.Version, &first, &served, &refused, &p.Served, &p.Refused, &p.CoverageDigest)
			if err != nil {
				return err
			}
			p.FirstAt, p.LastServedAt, p.LastRefusedAt = time.Unix(0, first), unixOrZero(served), unixOrZero(refused)
			out = append(out, p)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, readError(ctx, "pulled", err)
	}
	return out, nil
}

// Daily is one audit_daily row: the artifact events of one UTC day with one decision.
type Daily struct {
	Day         time.Time // the day's start, in UTC
	Ecosystem   core.Ecosystem
	Effect      core.Effect
	Enforced    bool
	Basis       core.Basis
	Reason      core.ReasonCode
	TopSeverity core.Severity
	Events      int64
}

const nanosPerDay = int64(24 * time.Hour)

// DailyCounts reads the rows of every UTC day that w touches.
func DailyCounts(ctx context.Context, db *store.DB, w Window) ([]Daily, error) {
	lo, hi := w.atBounds()
	first, last := floorDiv(lo, nanosPerDay), floorDiv(hi-1, nanosPerDay)
	var out []Daily
	err := db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(dailyCounts, first, last)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d Daily
			var day int64
			err := rows.Scan(&day, &d.Ecosystem, &d.Effect, &d.Enforced, &d.Basis, &d.Reason, &d.TopSeverity, &d.Events)
			if err != nil {
				return err
			}
			d.Day = time.Unix(0, day*nanosPerDay).UTC()
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, readError(ctx, "daily counts", err)
	}
	return out, nil
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b < 0 {
		q--
	}
	return q
}

func unixOrZero(ns int64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// atBounds is the window in nanoseconds, lo <= at < hi.
func (w Window) atBounds() (lo, hi int64) {
	lo, hi = math.MinInt64, math.MaxInt64
	if !w.Since.IsZero() {
		lo = w.Since.UnixNano()
	}
	if !w.Until.IsZero() {
		hi = w.Until.UnixNano()
	}
	return lo, hi
}

// idBound is the shortest prefix of the UUIDv7s minted at t's millisecond: every ID minted then
// or later sorts at or after it, and every ID minted earlier before it.
func idBound(t time.Time) string {
	ms := fmt.Sprintf("%012x", t.UnixMilli())
	return ms[:8] + "-" + ms[8:]
}

func (f Filter) fingerprint() [8]byte {
	var since, until int64
	if !f.Since.IsZero() {
		since = f.Since.UnixNano()
	}
	if !f.Until.IsZero() {
		until = f.Until.UnixNano()
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %d %q %q %d %d", f.Account.ID, f.Account.Kind,
		f.Package.Ecosystem, f.Package.Name, since, until))
	return [8]byte(sum[:8])
}

type position struct {
	at int64
	id string
}

// A cursor is base64 of the filter's fingerprint, the last event's at and its ID.
func cursorOf(fp [8]byte, at int64, id EventID) string {
	b := binary.BigEndian.AppendUint64(fp[:], uint64(at))
	return base64.RawURLEncoding.EncodeToString(append(b, id...))
}

func parseCursor(cursor string, fp [8]byte) (position, error) {
	if cursor == "" {
		return position{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(b) <= 16 || !bytes.Equal(b[:8], fp[:]) {
		return position{}, ErrBadCursor
	}
	return position{at: int64(binary.BigEndian.Uint64(b[8:16])), id: string(b[16:])}, nil
}

// readError names what failed, and wraps ctx's error when ctx ended, so that a read past its
// deadline is errors.Is context.DeadlineExceeded whatever the driver returned.
func readError(ctx context.Context, what string, err error) error {
	if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
		err = fmt.Errorf("%w: %w", cerr, err)
	}
	return fmt.Errorf("audit: %s: %w", what, err)
}

func queryEvents(tx store.Tx, query string, args ...any) ([]Event, error) {
	rows, err := tx.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var evs []Event
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		evs = append(evs, ev)
	}
	return evs, rows.Err()
}

// scanEvent reads one row of columns.
func scanEvent(row interface{ Scan(...any) error }) (Event, error) {
	var (
		ev                         Event
		at                         int64
		source                     string
		groups, findingIDs, detail sql.NullString
	)
	d := &ev.Decision
	err := row.Scan(
		&ev.ID, &ev.RequestID, &at, &ev.Kind,
		&ev.Consumer.ID, &ev.Consumer.Kind, &ev.Consumer.Credential, &groups, &source,
		&ev.Actor, &ev.Repo, &ev.Package.Ecosystem, &ev.Package.Name, &ev.Version,
		&d.Effect, &d.Enforced, &d.Basis, &d.Reason, &d.Rule, &findingIDs,
		&d.TopSeverity, &d.PolicyGen, &d.FindingsGen, &detail,
	)
	if err != nil {
		return Event{}, err
	}
	ev.At = time.Unix(0, at)
	if source != "" {
		addr, err := netip.ParseAddr(source)
		if err != nil {
			return Event{}, err
		}
		if ev.Consumer.ID == "" {
			ev.Source = addr
		} else {
			ev.Consumer.Source = addr
		}
	}
	if groups.Valid {
		if err := json.Unmarshal([]byte(groups.String), &ev.Consumer.Groups); err != nil {
			return Event{}, err
		}
	}
	if findingIDs.Valid {
		if err := json.Unmarshal([]byte(findingIDs.String), &d.FindingIDs); err != nil {
			return Event{}, err
		}
	}
	if detail.Valid {
		ev.Detail = json.RawMessage(detail.String)
	}
	return ev, nil
}
