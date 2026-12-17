// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// idAt mints a UUIDv7 whose time is t, with n in its random part, so a test controls both the
// recording time and the order of IDs minted in one millisecond.
func idAt(t time.Time, n int) EventID {
	ms := uint64(t.UnixMilli())
	return EventID(fmt.Sprintf("%08x-%04x-7000-8000-%012x", ms>>16, ms&0xffff, n))
}

// record writes evs in one transaction through RecordTx.
func record(t *testing.T, db *store.DB, w *Writer, evs ...Event) {
	t.Helper()
	err := db.Write(context.Background(), func(tx store.Tx) error {
		for _, ev := range evs {
			if err := w.RecordTx(tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

var (
	alice     = core.Consumer{ID: "alice", Kind: core.ConsumerUser, Credential: "tok-alice"}
	ciA       = core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-ci"}
	anonymous = core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous}
	// aliceService shares alice's name with another consumer kind, which identity never allows,
	// to show that a person's filter reads the kind as well as the name.
	aliceService = core.Consumer{ID: "alice", Kind: core.ConsumerService, Credential: "tok-other"}
)

// t0 is in the past, because a page with neither an account nor a package ends at the time of
// the read.
var t0 = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)

// pagingEvents are 1,500 artifact events of four consumers and three packages over 10 days, with
// runs of equal at, plus control-plane events whose actor is alice. Each ID's time is a
// recording time up to an hour after at, so the two orders differ.
func pagingEvents(rng *rand.Rand) []Event {
	consumers := []core.Consumer{alice, ciA, anonymous, aliceService}
	pkgs := []string{"semver", "lodash", "left-pad"}
	var evs []Event
	for i := range 1500 {
		at := t0.Add(time.Duration(rng.Int64N(int64(10 * 24 * time.Hour))))
		if i%7 == 1 {
			at = evs[i-1].At // a tie on at, broken by id
		}
		evs = append(evs, Event{
			ID:        idAt(at.Add(time.Duration(rng.Int64N(int64(time.Hour)))), i),
			RequestID: fmt.Sprintf("req-%d", i/2),
			At:        at,
			Kind:      ArtifactServed,
			Consumer:  consumers[rng.IntN(len(consumers))],
			Repo:      "npm-remote",
			Package:   core.PackageRef{Ecosystem: core.NPM, Name: pkgs[rng.IntN(len(pkgs))]},
			Version:   "1.0.0",
			Decision:  DecisionFacts{Effect: core.EffectAllow, Basis: core.ByBaseline, Reason: "no_findings"},
		})
	}
	for i := range 20 {
		evs = append(evs, Event{ID: idAt(t0.Add(time.Duration(i)*time.Hour), 10_000+i), At: t0.Add(time.Duration(i) * time.Hour),
			Kind: RuleChanged, Actor: "alice"})
	}
	return evs
}

func pagingDB(t *testing.T) (*store.DB, []Event) {
	t.Helper()
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	evs := pagingEvents(rand.New(rand.NewPCG(seed, 1)))
	db := openDB(t)
	w := newStarted(t, db, Config{})
	record(t, db, w, evs...)
	return db, evs
}

// want selects the events that f should page, in the page's order.
func want(evs []Event, f Filter, byID bool) []EventID {
	var out []Event
	for _, ev := range evs {
		t := ev.At
		if byID {
			t = idTime(ev.ID)
		}
		switch {
		case f.Account.ID != "" && (ev.Consumer.ID != f.Account.ID || f.Account.Kind != 0 && ev.Consumer.Kind != f.Account.Kind):
		case f.Package != (core.PackageRef{}) && ev.Package != f.Package:
		case !f.Since.IsZero() && t.Before(f.Since), !f.Until.IsZero() && !t.Before(f.Until):
		default:
			out = append(out, ev)
		}
	}
	slices.SortFunc(out, func(a, b Event) int {
		if byID {
			return cmp.Compare(b.ID, a.ID)
		}
		return cmp.Or(b.At.Compare(a.At), cmp.Compare(b.ID, a.ID))
	})
	ids := make([]EventID, len(out))
	for i, ev := range out {
		ids[i] = ev.ID
	}
	return ids
}

func idTime(id EventID) time.Time {
	var hi, lo int64
	fmt.Sscanf(string(id), "%08x-%04x", &hi, &lo)
	return time.UnixMilli(hi<<16 | lo)
}

func pageAllOf(t *testing.T, db *store.DB, f Filter, size int) []EventID {
	t.Helper()
	var got []EventID
	cursor := ""
	for range 10_000 {
		page, err := Events(context.Background(), db, f, size, cursor)
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Events) > size {
			t.Fatalf("a page of %d events, want at most %d", len(page.Events), size)
		}
		for _, ev := range page.Events {
			got = append(got, ev.ID)
		}
		if page.Next == "" {
			return got
		}
		cursor = page.Next
	}
	t.Fatal("paging did not end")
	return nil
}

func TestEventsPaging(t *testing.T) {
	db, evs := pagingDB(t)
	day3, day6 := t0.Add(3*24*time.Hour), t0.Add(6*24*time.Hour)
	semver := core.PackageRef{Ecosystem: core.NPM, Name: "semver"}
	cases := []struct {
		name string
		f    Filter
	}{
		{"account", Filter{Account: Account{ID: "ci-a"}}},
		{"package", Filter{Package: semver}},
		{"account and package", Filter{Account: Account{ID: "alice"}, Package: semver}},
		{"account in a window", Filter{Account: Account{ID: "ci-a"}, Window: Window{Since: day3, Until: day6}}},
		{"package in a window", Filter{Package: semver, Window: Window{Since: day3, Until: day6}}},
		{"none", Filter{}},
		{"none in a window", Filter{Window: Window{Since: day3, Until: day6}}},
	}
	for _, c := range cases {
		byID := c.f.Account.ID == "" && c.f.Package == (core.PackageRef{})
		w := want(evs, c.f, byID)
		if len(w) < 50 {
			t.Fatalf("%s: only %d events match; the fixture is too small", c.name, len(w))
		}
		for _, size := range []int{1, 100, 1000} {
			if got := pageAllOf(t, db, c.f, size); !slices.Equal(got, w) {
				t.Errorf("%s, pages of %d: got %d events, want %d in order; first difference at %d", c.name, size,
					len(got), len(w), firstDiff(got, w))
			}
		}
	}
}

func firstDiff(a, b []EventID) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	return min(len(a), len(b))
}

// TestEventsWindows records events whose at and recording time differ by a day, and checks that
// a page with an account windows on at and a page with neither on the recording time.
func TestEventsWindows(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	early := servedEvent("r-early")
	early.At, early.ID = t0, idAt(t0.Add(48*time.Hour), 1) // happened on day 0, recorded on day 2
	late := servedEvent("r-late")
	late.At, late.ID = t0.Add(48*time.Hour), idAt(t0.Add(time.Hour), 2) // happened on day 2, recorded on day 0
	record(t, db, w, early, late)
	day1 := Window{Since: t0, Until: t0.Add(24 * time.Hour)}
	for _, c := range []struct {
		name string
		f    Filter
		want EventID
	}{
		{"account", Filter{Account: Account{ID: "ci"}, Window: day1}, early.ID},
		{"package", Filter{Package: early.Package, Window: day1}, early.ID},
		{"none", Filter{Window: day1}, late.ID},
	} {
		page, err := Events(context.Background(), db, c.f, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Events) != 1 || page.Events[0].ID != c.want {
			t.Errorf("%s: got %v, want only %s", c.name, page.Events, c.want)
		}
	}
}

func TestPersonFilter(t *testing.T) {
	db, evs := pagingDB(t)
	me := Account{ID: "alice", Kind: core.ConsumerUser}
	got := pageAllOf(t, db, Filter{Account: me}, 100)
	var mine int
	for _, ev := range evs {
		if ev.Consumer.ID == alice.ID && ev.Consumer.Kind == alice.Kind {
			mine++
		}
	}
	if len(got) != mine {
		t.Errorf("alice's own page: %d events, want %d", len(got), mine)
	}
	byID := map[EventID]Event{}
	for _, ev := range evs {
		byID[ev.ID] = ev
	}
	for _, id := range got {
		if c := byID[id].Consumer; c.ID != "alice" || c.Kind != core.ConsumerUser {
			t.Fatalf("alice's own page holds %s of %v", id, c)
		}
	}
	n, err := Count(context.Background(), db, Filter{Account: me})
	if err != nil || n != int64(mine) {
		t.Errorf("Count of alice's own: %d, %v, want %d", n, err, mine)
	}
	// A request of the service account named alice reads as nothing to the person alice.
	var other Event
	for _, ev := range evs {
		if ev.Consumer.ID == aliceService.ID && ev.Consumer.Kind == aliceService.Kind {
			other = ev
			break
		}
	}
	got2, err := Request(context.Background(), db, other.RequestID, me)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range got2 {
		if ev.Consumer.Kind != core.ConsumerUser {
			t.Errorf("Request as alice read %v", ev.Consumer)
		}
	}
}

func TestCount(t *testing.T) {
	db, evs := pagingDB(t)
	semver := core.PackageRef{Ecosystem: core.NPM, Name: "semver"}
	week := Window{Since: t0.Add(2 * 24 * time.Hour), Until: t0.Add(9 * 24 * time.Hour)}
	for _, f := range []Filter{
		{Account: Account{ID: "ci-a"}},
		{Account: Account{ID: "alice"}, Window: week},
		{Account: Account{ID: "alice", Kind: core.ConsumerUser}, Window: week},
		{Account: Account{ID: "alice"}, Package: semver},
		{Package: semver},
		{Package: semver, Window: week},
	} {
		n, err := Count(context.Background(), db, f)
		if err != nil {
			t.Fatal(err)
		}
		if w := len(want(evs, f, false)); n != int64(w) {
			t.Errorf("Count(%+v) = %d, want %d", f, n, w)
		}
	}
	if _, err := Count(context.Background(), db, Filter{Window: week}); !errors.Is(err, ErrNoTotal) {
		t.Errorf("Count with no account or package: %v, want ErrNoTotal", err)
	}
}

func TestEventsRefusals(t *testing.T) {
	db, _ := pagingDB(t)
	ctx := context.Background()
	f := Filter{Account: Account{ID: "ci-a"}}
	page, err := Events(ctx, db, f, 10, "")
	if err != nil || page.Next == "" {
		t.Fatalf("first page: %v, next %q", err, page.Next)
	}
	for _, other := range []Filter{
		{Account: Account{ID: "alice"}},
		{Account: Account{ID: "ci-a", Kind: core.ConsumerService}},
		{Account: Account{ID: "ci-a"}, Window: Window{Until: t0.Add(time.Hour)}},
		{},
	} {
		if _, err := Events(ctx, db, other, 10, page.Next); !errors.Is(err, ErrBadCursor) {
			t.Errorf("a cursor of %+v under %+v: %v, want ErrBadCursor", f, other, err)
		}
	}
	for _, bad := range []string{"not base64!", "AAAA", page.Next[:20]} {
		if _, err := Events(ctx, db, f, 10, bad); !errors.Is(err, ErrBadCursor) {
			t.Errorf("cursor %q: %v, want ErrBadCursor", bad, err)
		}
	}
	for _, limit := range []int{-1, MaxPage + 1} {
		if _, err := Events(ctx, db, f, limit, ""); !errors.Is(err, ErrBadLimit) {
			t.Errorf("limit %d: %v, want ErrBadLimit", limit, err)
		}
	}
	if page, err := Events(ctx, db, Filter{}, MaxPage, ""); err != nil || len(page.Events) != MaxPage {
		t.Errorf("limit %d: %d events, %v", MaxPage, len(page.Events), err)
	}
	if page, err := Events(ctx, db, f, 0, ""); err != nil || len(page.Events) != DefaultPage {
		t.Errorf("limit 0: %d events, %v, want %d", len(page.Events), err, DefaultPage)
	}
}

func TestReadDeadline(t *testing.T) {
	db := openDB(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	reads := map[string]func() error{
		"Events":   func() error { _, err := Events(ctx, db, Filter{}, 0, ""); return err },
		"Count":    func() error { _, err := Count(ctx, db, Filter{Account: Account{ID: "ci"}}); return err },
		"Request":  func() error { _, err := Request(ctx, db, "r", Account{}); return err },
		"Get":      func() error { _, err := Get(ctx, db, "id"); return err },
		"PulledBy": func() error { _, err := PulledBy(ctx, db, Account{ID: "ci"}, Window{}); return err },
		"PulledIn": func() error { _, err := PulledIn(ctx, db, Window{}); return err },
		"Daily":    func() error { _, err := DailyCounts(ctx, db, Window{}); return err },
		"Refused":  func() error { _, err := LatestRefused(ctx, db, Window{}, 10); return err },
		"FailOpen": func() error { _, err := LatestFailOpen(ctx, db, Window{}, 10); return err },
	}
	for name, read := range reads {
		if err := read(); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s past its deadline: %v, want context.DeadlineExceeded", name, err)
		}
	}
}

func TestRequest(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	first, second, other := servedEvent("r1"), servedEvent("r1"), servedEvent("r2")
	first.At, second.At, other.At = t0.Add(2*time.Second), t0.Add(time.Second), t0
	second.Kind = ArtifactRefused
	record(t, db, w, first, second, other)
	got, err := Request(context.Background(), db, "r1", Account{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Kind != ArtifactRefused || got[1].Kind != ArtifactServed {
		t.Errorf("Request(r1): %v, want the refusal and then the served event", got)
	}
	for _, owner := range []Account{{ID: "ci"}, {ID: "ci", Kind: core.ConsumerService}} {
		if got, err := Request(context.Background(), db, "r1", owner); err != nil || len(got) != 2 {
			t.Errorf("Request(r1) as %+v: %d events, %v", owner, len(got), err)
		}
	}
	for _, owner := range []Account{{ID: "alice"}, {ID: "ci", Kind: core.ConsumerUser}} {
		if got, err := Request(context.Background(), db, "r1", owner); err != nil || len(got) != 0 {
			t.Errorf("Request(r1) as %+v: %d events, %v, want none", owner, len(got), err)
		}
	}
}

// decided is an artifact event with the given decision at t0 plus offset.
func decided(kind Kind, offset time.Duration, effect core.Effect, enforced bool, basis core.Basis, reason core.ReasonCode) Event {
	ev := servedEvent("r-" + string(reason))
	ev.Kind, ev.At = kind, t0.Add(offset)
	ev.Decision = DecisionFacts{Effect: effect, Enforced: enforced, Basis: basis, Reason: reason, TopSeverity: core.SeverityHigh}
	return ev
}

func TestLatest(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	enforced := decided(ArtifactRefused, time.Hour, core.EffectBlock, true, core.ByBaseline, "severity_high")
	reportOnly := decided(ArtifactServed, 2*time.Hour, core.EffectBlock, false, core.ByBaseline, "severity_high")
	failOpen := decided(ArtifactServed, 3*time.Hour, core.EffectAllow, false, core.ByUnverified, "pass_through_stale")
	failClosed := decided(ArtifactRefused, 4*time.Hour, core.EffectBlock, true, core.ByUnverified, "unverified_stale")
	// A fill that failed after an allow is a refusal with the allow's effect, not a block.
	fillFailed := decided(ArtifactRefused, 5*time.Hour, core.EffectAllow, true, core.ByBaseline, "no_findings")
	early := decided(ArtifactRefused, -time.Hour, core.EffectBlock, true, core.ByBaseline, "severity_critical")
	record(t, db, w, enforced, reportOnly, failOpen, failClosed, fillFailed, early, filteredEvent(t))
	day := Window{Since: t0, Until: t0.Add(24 * time.Hour)}
	refused, err := LatestRefused(context.Background(), db, day, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := reasons(refused); !slices.Equal(got, []core.ReasonCode{"unverified_stale", "severity_high"}) {
		t.Errorf("LatestRefused: %v, want the fail-closed refusal and the enforced block, newest first", got)
	}
	open, err := LatestFailOpen(context.Background(), db, day, 10)
	if err != nil {
		t.Fatal(err)
	}
	if got := reasons(open); !slices.Equal(got, []core.ReasonCode{"pass_through_stale"}) {
		t.Errorf("LatestFailOpen: %v, want only the fail-open event", got)
	}
	if one, err := LatestRefused(context.Background(), db, day, 1); err != nil || len(one) != 1 {
		t.Errorf("LatestRefused with limit 1: %d, %v", len(one), err)
	}
}

func reasons(evs []Event) []core.ReasonCode {
	var out []core.ReasonCode
	for _, ev := range evs {
		out = append(out, ev.Decision.Reason)
	}
	return out
}

func TestPulled(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	now := t0.Add(60 * 24 * time.Hour)
	at := func(daysAgo int) time.Time { return now.Add(-time.Duration(daysAgo) * 24 * time.Hour) }
	ev := func(c core.Consumer, kind Kind, name string, when time.Time) Event {
		e := servedEvent("r")
		e.ID, e.Kind, e.Consumer, e.At = "", kind, c, when
		e.Package.Name = name
		return e
	}
	aliceOther := alice
	aliceOther.Credential = "tok-alice-2"
	record(t, db, w,
		ev(alice, ArtifactServed, "recent", at(2)),
		ev(alice, ArtifactServed, "recent", at(1)),
		ev(aliceOther, ArtifactServed, "recent", at(3)),
		ev(alice, ArtifactServed, "old-then-refused", at(40)),
		ev(alice, ArtifactRefused, "old-then-refused", at(1)),
		ev(alice, ArtifactRefused, "only-refused", at(5)),
		ev(ciA, ArtifactServed, "recent", at(4)),
		ev(aliceService, ArtifactServed, "service", at(4)),
	)
	month := Window{Since: at(30), Until: now}
	got, err := PulledBy(context.Background(), db, Account{ID: "alice", Kind: core.ConsumerUser}, month)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Package.Name != "recent" || got[1].Package.Name != "recent" {
		t.Fatalf("alice's pulled view: %+v, want her two credentials' rows of recent", got)
	}
	r := got[0]
	if r.Credential != "tok-alice" || r.Served != 2 || r.Refused != 0 || !r.FirstAt.Equal(at(2)) ||
		!r.LastServedAt.Equal(at(1)) || !r.LastRefusedAt.IsZero() {
		t.Errorf("alice's row: %+v", r)
	}
	anyKind, err := PulledBy(context.Background(), db, Account{ID: "alice"}, month)
	if err != nil || len(anyKind) != 3 {
		t.Errorf("alice of any kind: %d rows, %v, want 3", len(anyKind), err)
	}
	all, err := PulledIn(context.Background(), db, month)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range all {
		names = append(names, string(p.Consumer.ID)+"/"+p.Package.Name)
	}
	slices.Sort(names)
	want := []string{"alice/old-then-refused", "alice/only-refused", "alice/recent", "alice/recent", "alice/service", "ci-a/recent"}
	if !slices.Equal(names, want) {
		t.Errorf("PulledIn: %v, want %v", names, want)
	}
}

func TestDailyCounts(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	record(t, db, w,
		decided(ArtifactRefused, time.Hour, core.EffectBlock, true, core.ByBaseline, "severity_high"),
		decided(ArtifactRefused, 2*time.Hour, core.EffectBlock, true, core.ByBaseline, "severity_high"),
		decided(ArtifactServed, 25*time.Hour, core.EffectBlock, false, core.ByBaseline, "severity_high"),
		decided(ArtifactServed, 49*time.Hour, core.EffectAllow, false, core.ByUnverified, "pass_through_stale"),
		filteredEvent(t),
	)
	got, err := DailyCounts(context.Background(), db, Window{Since: t0.Add(time.Hour), Until: t0.Add(25*time.Hour + 1)})
	if err != nil {
		t.Fatal(err)
	}
	want := []Daily{
		{Day: t0, Ecosystem: core.NPM, Effect: core.EffectBlock, Enforced: true, Basis: core.ByBaseline, Reason: "severity_high", TopSeverity: core.SeverityHigh, Events: 2},
		{Day: t0.Add(24 * time.Hour), Ecosystem: core.NPM, Effect: core.EffectBlock, Basis: core.ByBaseline, Reason: "severity_high", TopSeverity: core.SeverityHigh, Events: 1},
	}
	if !slices.Equal(got, want) {
		t.Errorf("DailyCounts:\n got %+v\nwant %+v", got, want)
	}
}

func TestPulledBySpansFilteredPages(t *testing.T) {
	db := openDB(t)
	w := newStarted(t, db, Config{})
	evs := make([]Event, 4001)
	for i := range evs {
		e := servedEvent("r")
		e.ID, e.Consumer, e.At, e.Version = "", alice, t0, fmt.Sprintf("%04d", i)
		if i > 0 && i < 4000 {
			e.Kind = ArtifactRefused
		}
		evs[i] = e
	}
	record(t, db, w, evs...)
	got, err := PulledBy(t.Context(), db, Account{ID: alice.ID}, Window{Since: t0})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Version != "0000" || got[1].Version != "4000" {
		t.Fatalf("want first and last served versions, got %v", got)
	}
}
