// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type dailyKey struct {
	day                     int64
	ecosystem               string
	effect, enforced, basis int64
	reason                  string
	severity                int64
}

type pulledKey struct {
	kind                                          int64
	consumer, credential, repo, eco, pkg, version string
}

type pulledRow struct{ first, lastServed, lastRefused, served, refused int64 }

// recount computes both rollups in Go from every row of audit_event, as decision 7 defines them,
// without the backfill's SQL or insert's upserts.
func recount(t *testing.T, db *store.DB) (map[dailyKey]int64, map[pulledKey]pulledRow) {
	t.Helper()
	daily, pulled := map[dailyKey]int64{}, map[pulledKey]pulledRow{}
	err := db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT kind, at, ecosystem, effect, enforced, basis, reason, top_severity,
			consumer_kind, consumer_id, credential_id, repo, package, version FROM audit_event`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind string
			var d dailyKey
			var p pulledKey
			var at int64
			err := rows.Scan(&kind, &at, &d.ecosystem, &d.effect, &d.enforced, &d.basis, &d.reason, &d.severity,
				&p.kind, &p.consumer, &p.credential, &p.repo, &p.pkg, &p.version)
			if err != nil {
				return err
			}
			if Kind(kind) != ArtifactServed && Kind(kind) != ArtifactRefused {
				continue
			}
			d.day = at / int64(24*time.Hour)
			daily[d]++
			p.eco = d.ecosystem
			r, seen := pulled[p]
			if !seen || at < r.first {
				r.first = at
			}
			if Kind(kind) == ArtifactServed {
				r.served++
				r.lastServed = max(r.lastServed, at)
			} else {
				r.refused++
				r.lastRefused = max(r.lastRefused, at)
			}
			pulled[p] = r
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return daily, pulled
}

// rollups reads both rollup tables.
func rollups(t *testing.T, db *store.DB) (map[dailyKey]int64, map[pulledKey]pulledRow) {
	t.Helper()
	daily, pulled := map[dailyKey]int64{}, map[pulledKey]pulledRow{}
	err := db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT day, ecosystem, effect, enforced, basis, reason, top_severity, events FROM audit_daily`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var d dailyKey
			var n int64
			if err := rows.Scan(&d.day, &d.ecosystem, &d.effect, &d.enforced, &d.basis, &d.reason, &d.severity, &n); err != nil {
				rows.Close()
				return err
			}
			daily[d] = n
		}
		rows.Close()
		rows, err = tx.Query(`SELECT consumer_kind, consumer_id, credential_id, repo, ecosystem, package, version,
			first_at, last_served_at, last_refused_at, served, refused FROM audit_pulled`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p pulledKey
			var r pulledRow
			err := rows.Scan(&p.kind, &p.consumer, &p.credential, &p.repo, &p.eco, &p.pkg, &p.version,
				&r.first, &r.lastServed, &r.lastRefused, &r.served, &r.refused)
			if err != nil {
				return err
			}
			pulled[p] = r
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return daily, pulled
}

func checkRollups(t *testing.T, db *store.DB, when string) {
	t.Helper()
	wantDaily, wantPulled := recount(t, db)
	type version struct{ eco, pkg, ver string }
	want, got := map[version]int64{}, map[version]int64{}
	for k, v := range wantPulled {
		if v.served > 0 {
			key := version{k.eco, k.pkg, k.version}
			want[key] = max(want[key], v.lastServed)
		}
	}
	err := db.Read(t.Context(), func(tx store.Tx) error {
		rows, err := tx.Query("SELECT ecosystem, package, version, last_served_at FROM audit_served_version")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key version
			var at int64
			if err := rows.Scan(&key.eco, &key.pkg, &key.ver, &at); err != nil {
				return err
			}
			got[key] = at
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s: served versions differ from the last serve of each version in audit_event: got %v, want %v", when, got, want)
	}
	gotDaily, gotPulled := rollups(t, db)
	if len(wantDaily) == 0 || len(wantPulled) == 0 {
		t.Fatalf("%s: nothing to count", when)
	}
	if !maps.Equal(gotDaily, wantDaily) {
		t.Errorf("%s: audit_daily has %d rows, the recount %d, and they differ", when, len(gotDaily), len(wantDaily))
		for k, v := range wantDaily {
			if gotDaily[k] != v {
				t.Logf("  %+v: got %d, want %d", k, gotDaily[k], v)
			}
		}
	}
	if !maps.Equal(gotPulled, wantPulled) {
		t.Errorf("%s: audit_pulled has %d rows, the recount %d, and they differ", when, len(gotPulled), len(wantPulled))
		for k, v := range wantPulled {
			if gotPulled[k] != v {
				t.Logf("  %+v: got %+v, want %+v", k, gotPulled[k], v)
			}
		}
	}
}

// randomEvents makes n events of every kind the rollups must count or skip, at times out of
// order over five days, with IDs minted now, as Record mints them.
func randomEvents(rng *rand.Rand, n int) []Event {
	consumers := []core.Consumer{alice, ciA, anonymous, aliceService,
		{ID: "alice", Kind: core.ConsumerUser, Credential: "tok-alice-2"}}
	kinds := []Kind{ArtifactServed, ArtifactServed, ArtifactServed, ArtifactRefused, ArtifactRefused, MetadataFiltered, SignIn, RuleChanged}
	reasons := []core.ReasonCode{"no_findings", "severity_high", "pass_through_stale", "unverified_stale", "rule_block"}
	evs := make([]Event, n)
	for i := range evs {
		ev := Event{
			ID:        NewEventID(),
			RequestID: fmt.Sprintf("req-%d", i),
			At:        t0.Add(time.Duration(rng.Int64N(int64(5 * 24 * time.Hour)))),
			Kind:      kinds[rng.IntN(len(kinds))],
			Repo:      core.RepoID([]string{"npm-remote", "npm-other"}[rng.IntN(2)]),
			Package: core.PackageRef{Ecosystem: []core.Ecosystem{core.NPM, core.PyPI}[rng.IntN(2)],
				Name: fmt.Sprintf("pkg-%d", rng.IntN(5))},
			Version: fmt.Sprintf("1.0.%d", rng.IntN(3)),
			Decision: DecisionFacts{
				Effect: core.Effect(1 + rng.IntN(3)), Enforced: rng.IntN(2) == 0, Basis: core.Basis(1 + rng.IntN(4)),
				Reason: reasons[rng.IntN(len(reasons))], TopSeverity: core.Severity(rng.IntN(5)),
			},
		}
		if ev.Kind == SignIn || ev.Kind == RuleChanged {
			ev.Actor, ev.Repo, ev.Package, ev.Version, ev.Decision = "alice", "", core.PackageRef{}, "", DecisionFacts{}
		} else {
			ev.Consumer = consumers[rng.IntN(len(consumers))]
		}
		evs[i] = ev
	}
	return evs
}

// recordMixed records evs through the writer's batches and through RecordTx, and records about
// one in eight a second time, as a caller that retries does.
func recordMixed(t *testing.T, rng *rand.Rand, db *store.DB, w *Writer, evs []Event) {
	t.Helper()
	half := len(evs) / 2
	var retries []Event
	for _, ev := range evs {
		if rng.IntN(8) == 0 {
			retries = append(retries, ev)
		}
	}
	// The first half goes through Record from 16 goroutines, so batches hold several events.
	var wg sync.WaitGroup
	errs := make(chan error, half)
	for g := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := g; i < half; i += 16 {
				if _, err := w.Record(context.Background(), evs[i]); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	// The rest goes through RecordTx, in transactions of 1 to 40.
	for rest := evs[half:]; len(rest) > 0; {
		n := min(len(rest), 1+rng.IntN(40))
		record(t, db, w, rest[:n]...)
		rest = rest[n:]
	}
	// A transaction that rolls back leaves neither its events nor their rollups.
	rolledBack := randomEvents(rng, 30)
	err := db.Write(context.Background(), func(tx store.Tx) error {
		for _, ev := range rolledBack {
			if err := w.RecordTx(tx, ev); err != nil {
				return err
			}
		}
		return errors.New("roll back")
	})
	if err == nil {
		t.Fatal("the rolled-back write committed")
	}
	// Retries through both paths, one transaction holding some twice.
	for i, ev := range retries {
		if i%2 == 0 {
			if _, err := w.Record(context.Background(), ev); err != nil {
				t.Fatal(err)
			}
		} else {
			record(t, db, w, ev, ev)
		}
	}
}

func TestRollupsMatchEvents(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 2))
	db := openDB(t)
	w := newStarted(t, db, Config{QueueSize: 64})
	evs := randomEvents(rng, 3000)
	recordMixed(t, rng, db, w, evs)
	if n := count(t, db); n != len(evs) {
		t.Fatalf("audit_event holds %d rows, want %d", n, len(evs))
	}
	checkRollups(t, db, "after Record, RecordTx and retries")
}

func TestBackfill(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 3))
	db, err := store.Open(context.Background(), store.Config{Path: t.TempDir() + "/trunk.db"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	trunk := store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:1]}
	if err := db.Migrate(context.Background(), trunk); err != nil {
		t.Fatal(err)
	}
	before := randomEvents(rng, 2000)
	err = db.Write(context.Background(), func(tx store.Tx) error {
		for i, ev := range before {
			args, err := encode(&ev)
			if err != nil {
				return err
			}
			for range 1 + i%5/4 { // every fifth event twice
				if _, err := tx.Exec(insertEvent, args...); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(t.Context(), store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:2]}); err != nil {
		t.Fatal(err)
	}
	w := newStarted(t, db, Config{QueueSize: 64})
	checkRollups(t, db, "after backfill")
	after := randomEvents(rng, 1000)
	recordMixed(t, rng, db, w, append(after, before[:200]...))
	checkRollups(t, db, "after more events and retries of backfilled ones")
}
