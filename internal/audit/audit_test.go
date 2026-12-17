// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// testBudget is generous because a commit's fsync alone stalls for up to 0.7 s on a busy
// development Mac.
const testBudget = 30 * time.Second

func servedEvent(requestID string) Event {
	return Event{
		RequestID: requestID,
		Kind:      ArtifactServed,
		Consumer: core.Consumer{
			ID: "ci", Kind: core.ConsumerService, Credential: "tok-1",
			Source: netip.MustParseAddr("192.0.2.7"),
		},
		Repo:    "npm-remote",
		Package: core.PackageRef{Ecosystem: core.NPM, Name: "is-number"},
		Version: "7.0.0",
		Decision: DecisionFacts{
			Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings",
			PolicyGen: 3, FindingsGen: 41,
		},
	}
}

func filteredEvent(t *testing.T) Event {
	detail, err := json.Marshal(MetadataDetail{
		Listed: 9, Withheld: 2, PassedThrough: 1,
		Groups: []OutcomeGroup{
			{
				Facts: DecisionFacts{
					Effect: core.EffectBlock, Enforced: true, Basis: core.ByHardBlock, Reason: "malware",
					FindingIDs: []string{"MAL-2026-4519"}, TopSeverity: core.SeverityCritical,
				},
				Versions: []string{"1.0.1", "1.0.2"},
			},
			{
				Facts:    DecisionFacts{Effect: core.EffectAllow, Basis: core.ByUnverified, Reason: "pass_through_stale"},
				Versions: []string{"2.0.0"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Event{
		RequestID: "req-filtered",
		At:        time.Date(2026, 12, 7, 23, 59, 1, 123456789, time.UTC),
		Kind:      MetadataFiltered,
		Consumer: core.Consumer{
			ID: "ci", Kind: core.ConsumerService, Credential: "tok-1",
			Groups: []core.GroupID{"ops", "devs"}, Source: netip.MustParseAddr("2001:db8::1"),
		},
		Repo:    "npm-remote",
		Package: core.PackageRef{Ecosystem: core.NPM, Name: "left-pad"},
		Decision: DecisionFacts{
			Effect: core.EffectBlock, Enforced: true, Basis: core.ByHardBlock, Reason: "malware",
			FindingIDs: []string{"MAL-2026-4519", "GHSA-xxxx-yyyy-zzzz"}, TopSeverity: core.SeverityCritical,
			PolicyGen: 1<<63 - 1, FindingsGen: 7,
		},
		Detail: detail,
	}
}

func count(t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	err := db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM audit_event`).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func ids(t *testing.T, db *store.DB) map[EventID]bool {
	t.Helper()
	have := map[EventID]bool{}
	err := db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT id FROM audit_event`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id EventID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			have[id] = true
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return have
}

func newStarted(t *testing.T, db *store.DB, cfg Config) *Writer {
	t.Helper()
	w, err := New(context.Background(), db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	return w
}

// newStopped returns a writer whose goroutine has not started, so a test can queue events and
// know exactly which batch they form. start runs the writer.
func newStopped(t *testing.T, db *store.DB, cfg Config) (w *Writer, start func()) {
	t.Helper()
	if err := db.Migrate(context.Background(), schema); err != nil {
		t.Fatal(err)
	}
	w = newWriter(db, cfg)
	return w, func() {
		go w.run()
		t.Cleanup(w.Close)
	}
}

type outcome struct {
	receipt Receipt
	err     error
}

// submit calls Record for each event on its own goroutine and waits until all of them are
// queued. The returned channel delivers each outcome once the writer runs.
func submit(t *testing.T, w *Writer, events ...Event) <-chan outcome {
	t.Helper()
	out := make(chan outcome, len(events))
	for _, ev := range events {
		go func() {
			r, err := w.Record(context.Background(), ev)
			out <- outcome{r, err}
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for len(w.queue) < len(events) {
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d events queued after 10s", len(w.queue), len(events))
		}
		time.Sleep(time.Millisecond)
	}
	return out
}

func TestReceiptedEventIsReadOnAnotherConnection(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "audit.db")
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := newStarted(t, db, Config{})

	other, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	for _, want := range []Event{filteredEvent(t), servedEvent("req-served")} {
		r, err := w.Record(ctx, want)
		if err != nil {
			t.Fatal(err)
		}
		if r.EventID == "" {
			t.Fatal("receipt has no event id")
		}
		got, err := Get(ctx, other, r.EventID)
		if err != nil {
			t.Fatalf("Get(%s) on a second connection: %v", r.EventID, err)
		}
		if want.ID == "" {
			want.ID = r.EventID
		}
		if want.At.IsZero() {
			if d := time.Since(got.At); d < 0 || d > time.Minute {
				t.Errorf("unset At was stored as %v", got.At)
			}
			want.At = got.At
		}
		if !got.At.Equal(want.At) {
			t.Errorf("At = %v, want %v", got.At, want.At)
		}
		got.At = want.At
		if !reflect.DeepEqual(got, want) {
			t.Errorf("read back\n%+v\nwant\n%+v", got, want)
		}
	}
}

// A deferred foreign key violation makes every insert succeed and the COMMIT fail.
const poisonCommit = `
CREATE TABLE audit_test_parent (id TEXT PRIMARY KEY);
CREATE TABLE audit_test_child (parent TEXT REFERENCES audit_test_parent (id) DEFERRABLE INITIALLY DEFERRED);
CREATE TRIGGER audit_test_poison AFTER INSERT ON audit_event WHEN NEW.request_id = 'poison'
BEGIN INSERT INTO audit_test_child VALUES ('missing'); END;`

func TestFailedCommitFailsEveryCallerInTheBatch(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	w, start := newStopped(t, db, Config{})
	err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(poisonCommit)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	var events []Event
	for i := range 8 {
		events = append(events, servedEvent("innocent"))
		if i == 5 {
			events[i].RequestID = "poison"
		}
	}
	out := submit(t, w, events...)
	start()
	for range events {
		o := <-out
		if o.err == nil {
			t.Errorf("Record returned receipt %v from a batch whose commit failed", o.receipt)
		} else if !strings.Contains(o.err.Error(), "FOREIGN KEY constraint failed") {
			t.Errorf("Record: %v, want the commit's foreign key error", o.err)
		}
	}
	if n := count(t, db); n != 0 {
		t.Errorf("audit_event holds %d rows after the failed batch", n)
	}

	r, err := w.Record(ctx, servedEvent("after"))
	if err != nil {
		t.Fatalf("Record after a failed batch: %v", err)
	}
	if _, err := Get(ctx, db, r.EventID); err != nil {
		t.Fatal(err)
	}
}

func TestQueueFullFailsFast(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	const size = 4
	w, start := newStopped(t, db, Config{QueueSize: size})
	waitsBefore := commitWaitCount(t)

	var queued []Event
	for range size {
		queued = append(queued, servedEvent("queued"))
	}
	out := submit(t, w, queued...)
	if got := expvarAudit(t, "queue_depth"); got != "4" {
		t.Errorf("expvar audit.queue_depth = %s with a full queue of %d", got, size)
	}

	const calls = 1000
	took := make([]time.Duration, calls)
	for i := range calls {
		t0 := time.Now()
		_, err := w.Record(ctx, servedEvent("overflow"))
		took[i] = time.Since(t0)
		if !errors.Is(err, ErrQueueFull) {
			t.Fatalf("Record on a full queue: %v, want ErrQueueFull", err)
		}
	}
	slices.Sort(took)
	p99 := took[calls*99/100]
	t.Logf("ErrQueueFull in %v median, %v p99, %v max over %d calls", took[calls/2], p99, took[calls-1], calls)
	if p99 >= time.Millisecond {
		t.Errorf("p99 time to ErrQueueFull is %v, want under 1ms", p99)
	}

	start()
	for range size {
		if o := <-out; o.err != nil {
			t.Errorf("queued Record: %v", o.err)
		}
	}
	if n := count(t, db); n != size {
		t.Errorf("audit_event holds %d rows, want the %d queued events", n, size)
	}
	if got := expvarAudit(t, "queue_depth"); got != "0" {
		t.Errorf("expvar audit.queue_depth = %s after the batch", got)
	}
	if got := commitWaitCount(t) - waitsBefore; got != size {
		t.Errorf("commit_wait count rose by %d, want %d", got, size)
	}
}

func expvarAudit(t *testing.T, key string) string {
	t.Helper()
	m, ok := expvar.Get("audit").(*expvar.Map)
	if !ok {
		t.Fatal("expvar has no audit map")
	}
	v := m.Get(key)
	if v == nil {
		t.Fatalf("expvar audit map has no %s", key)
	}
	return v.String()
}

func commitWaitCount(t *testing.T) uint64 {
	t.Helper()
	var h struct {
		Count   uint64
		Buckets []struct {
			LE    string `json:"le_ms"`
			Count uint64
		}
	}
	if err := json.Unmarshal([]byte(expvarAudit(t, "commit_wait")), &h); err != nil {
		t.Fatalf("commit_wait is not JSON: %v", err)
	}
	if len(h.Buckets) != len(bounds)+1 || h.Buckets[len(bounds)].LE != "+Inf" {
		t.Fatalf("commit_wait buckets = %+v", h.Buckets)
	}
	return h.Count
}

func TestRecordTxCommitsAndRollsBackWithTheChange(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	w := newStarted(t, db, Config{})
	changed := Event{ID: NewEventID(), Kind: RuleChanged, Actor: "admin", RequestID: "req-rule"}

	errChange := errors.New("change refused")
	err := db.Write(ctx, func(tx store.Tx) error {
		if err := w.RecordTx(tx, changed); err != nil {
			return err
		}
		return errChange
	})
	if !errors.Is(err, errChange) {
		t.Fatalf("Write: %v", err)
	}
	if _, err := Get(ctx, db, changed.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after rollback: %v, want ErrNotFound", err)
	}

	err = db.Write(ctx, func(tx store.Tx) error { return w.RecordTx(tx, changed) })
	if err != nil {
		t.Fatal(err)
	}
	got, err := Get(ctx, db, changed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.At.IsZero() {
		t.Error("RecordTx stored no time")
	}
	got.At = time.Time{}
	if !reflect.DeepEqual(got, changed) {
		t.Errorf("read back\n%+v\nwant\n%+v", got, changed)
	}
}

// TestControlPlaneSource writes a control-plane event's Source to the source column and reads
// it back, while a decision event keeps its consumer's source (E4).
func TestControlPlaneSource(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	w := newStarted(t, db, Config{})
	signIn := Event{ID: NewEventID(), Kind: SignIn, Actor: "alice", Source: netip.MustParseAddr("2001:db8::7")}
	if err := db.Write(ctx, func(tx store.Tx) error { return w.RecordTx(tx, signIn) }); err != nil {
		t.Fatal(err)
	}
	served := Event{ID: NewEventID(), Kind: ArtifactServed, Consumer: core.Consumer{ID: "ci-a", Kind: core.ConsumerService,
		Source: netip.MustParseAddr("192.0.2.1")}}
	if _, err := w.Record(ctx, served); err != nil {
		t.Fatal(err)
	}
	for _, want := range []Event{signIn, served} {
		got, err := Get(ctx, db, want.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Source != want.Source || got.Consumer.Source != want.Consumer.Source {
			t.Errorf("%s read back with Source %v and consumer source %v, want %v and %v",
				want.Kind, got.Source, got.Consumer.Source, want.Source, want.Consumer.Source)
		}
	}
	var source string
	if err := db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT source FROM audit_event WHERE id = ?`, string(signIn.ID)).Scan(&source)
	}); err != nil || source != "2001:db8::7" {
		t.Errorf("source column %q, %v; want 2001:db8::7", source, err)
	}
}

func TestRetriedEventIDWritesOneRow(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	w, start := newStopped(t, db, Config{})
	ev := servedEvent("req-retried")
	ev.ID = NewEventID()

	out := submit(t, w, ev, ev)
	start()
	for range 2 {
		if o := <-out; o.err != nil || o.receipt.EventID != ev.ID {
			t.Errorf("Record in one batch = %v, %v, want a receipt for %s", o.receipt, o.err, ev.ID)
		}
	}
	if r, err := w.Record(ctx, ev); err != nil || r.EventID != ev.ID {
		t.Errorf("Record in a later batch = %v, %v, want a receipt for %s", r, err, ev.ID)
	}
	if err := db.Write(ctx, func(tx store.Tx) error { return w.RecordTx(tx, ev) }); err != nil {
		t.Errorf("RecordTx: %v", err)
	}
	if n := count(t, db); n != 1 {
		t.Errorf("audit_event holds %d rows for one event id recorded four times", n)
	}
}

func TestInvalidEventIsRefusedBeforeTheBatch(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	w := newStarted(t, db, Config{})
	unknown := servedEvent("req")
	unknown.Kind = "artifact_srved"
	badDetail := servedEvent("req")
	badDetail.Detail = json.RawMessage(`{"listed":`)
	for _, ev := range []Event{unknown, badDetail, {}} {
		if r, err := w.Record(ctx, ev); err == nil {
			t.Errorf("Record(%+v) = %v, want an error", ev, r)
		}
		if err := db.Write(ctx, func(tx store.Tx) error { return w.RecordTx(tx, ev) }); err == nil {
			t.Errorf("RecordTx(%+v) succeeded, want an error", ev)
		}
	}
	if n := count(t, db); n != 0 {
		t.Errorf("audit_event holds %d rows", n)
	}
}

func TestRecordAfterCloseFails(t *testing.T) {
	db := storetest.Open(t, testBudget)
	w, start := newStopped(t, db, Config{})
	out := submit(t, w, servedEvent("before-close"))
	start()
	w.Close()
	if o := <-out; o.err != nil {
		t.Errorf("event queued before Close: %v", o.err)
	}
	if _, err := w.Record(context.Background(), servedEvent("after-close")); !errors.Is(err, ErrClosed) {
		t.Errorf("Record after Close: %v, want ErrClosed", err)
	}
	if n := count(t, db); n != 1 {
		t.Errorf("audit_event holds %d rows, want the one queued before Close", n)
	}
}

func TestConcurrentRecordersShareCommits(t *testing.T) {
	ctx := context.Background()
	var commits atomic.Int64
	db, err := store.Open(ctx, store.Config{
		Path:    filepath.Join(t.TempDir(), "audit.db"),
		OnWrite: func(time.Duration) { commits.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w := newStarted(t, db, Config{})
	commits.Store(0)

	const recorders = 64
	deadline := time.Now().Add(2 * time.Second)
	var mu sync.Mutex
	var receipts []EventID
	var wg sync.WaitGroup
	for range recorders {
		wg.Go(func() {
			for time.Now().Before(deadline) {
				r, err := w.Record(ctx, servedEvent("req"))
				if err != nil {
					t.Errorf("Record: %v", err)
					return
				}
				mu.Lock()
				receipts = append(receipts, r.EventID)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	n := commits.Load()
	t.Logf("%d receipts from %d recorders in %d commits", len(receipts), recorders, n)
	have := ids(t, db)
	if len(have) != len(receipts) {
		t.Errorf("audit_event holds %d rows, %d receipts were issued", len(have), len(receipts))
	}
	for _, id := range receipts {
		if !have[id] {
			t.Fatalf("receipted event %s is not in audit_event", id)
		}
	}
	if n >= int64(len(receipts)) {
		t.Errorf("%d commits for %d events: no batch held more than one event", n, len(receipts))
	}
}
