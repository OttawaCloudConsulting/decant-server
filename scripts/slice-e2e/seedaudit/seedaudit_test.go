// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// TestPyRandom replays testdata/pyrandom.json, which CPython 3.12.0 wrote with
// random.Random(20261210), one call of each method that gen.py uses, three times over.
func TestPyRandom(t *testing.T) {
	raw, err := os.ReadFile("testdata/pyrandom.json")
	if err != nil {
		t.Fatal(err)
	}
	var calls [][]json.RawMessage
	if err := json.Unmarshal(raw, &calls); err != nil {
		t.Fatal(err)
	}
	r := newPyRandom(seed)
	ints := func(c []json.RawMessage) []int {
		out := make([]int, len(c)-1)
		for i := range out {
			if err := json.Unmarshal(c[i+1], &out[i]); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	for i, c := range calls {
		var method string
		if err := json.Unmarshal(c[0], &method); err != nil {
			t.Fatal(err)
		}
		var got, want any
		switch method {
		case "random":
			got, want = r.random(), mustFloat(t, c[1])
		case "uniform":
			got, want = r.uniform(mustFloat(t, c[1]), mustFloat(t, c[2])), mustFloat(t, c[3])
		case "getrandbits":
			a := ints(c)
			got, want = int(r.getrandbits(a[0])), a[1]
		case "randint":
			a := ints(c)
			got, want = r.randint(a[0], a[1]), a[2]
		case "randrange", "choice":
			a := ints(c)
			got, want = r.below(a[0]), a[1]
		case "choices":
			var w []int
			var idx int
			if err := json.Unmarshal(c[1], &w); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(c[2], &idx); err != nil {
				t.Fatal(err)
			}
			got, want = r.weighted(w), idx
		case "sample":
			var n, k int
			var picks []int
			for j, dst := range []any{&n, &k, &picks} {
				if err := json.Unmarshal(c[j+1], dst); err != nil {
					t.Fatal(err)
				}
			}
			got, want = r.sample(n, k), picks
		default:
			t.Fatalf("call %d: unknown method %q", i, method)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("call %d, %s: got %v, want %v", i, c, got, want)
		}
	}
}

func mustFloat(t *testing.T, m json.RawMessage) float64 {
	t.Helper()
	f, err := strconv.ParseFloat(string(m), 64)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func count(t *testing.T, scale float64) map[audit.Kind]int {
	t.Helper()
	in, err := loadInputs()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[audit.Kind]int{}
	err = newGenerator(in, scale, time.Now()).days(func(_ int, rows []row) error {
		for _, r := range rows {
			if r.signIn {
				kinds[audit.SignIn]++
			} else {
				kinds[r.ev.kind]++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return kinds
}

// TestPrototypeCounts checks the 1x table's events by kind against the prototype's gen.py, which
// wrote 2,933,966 events with the same seed and inputs.
func TestPrototypeCounts(t *testing.T) {
	got := count(t, 1)
	want := map[audit.Kind]int{
		audit.ArtifactServed:   2_866_690,
		audit.ArtifactRefused:  16_990,
		audit.MetadataFiltered: 48_986,
		audit.SignIn:           1_300,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("events by kind: got %v, want %v", got, want)
	}
}

// TestWrites seeds a small team into a database and reads back what the generator counted.
func TestWrites(t *testing.T) {
	const scale = 0.004
	path := filepath.Join(t.TempDir(), "decant.db")
	end := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := run(context.Background(), path, scale, end, 1000); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(context.Background(), store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got := map[audit.Kind]int{}
	var minAt, maxAt int64
	var badIDs int
	err = db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT kind, count(*), min(at), max(at) FROM audit_event GROUP BY kind`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k audit.Kind
			var n int
			var lo, hi int64
			if err := rows.Scan(&k, &n, &lo, &hi); err != nil {
				return err
			}
			got[k] = n
			if minAt == 0 || lo < minAt {
				minAt = lo
			}
			maxAt = max(maxAt, hi)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// Every ID is a UUIDv7 of its event's millisecond.
		return tx.QueryRow(`SELECT count(*) FROM audit_event
			WHERE substr(replace(id, '-', ''), 1, 12) <> printf('%012x', at / 1000000) OR substr(id, 15, 1) <> '7'`).Scan(&badIDs)
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := count(t, scale); !reflect.DeepEqual(got, want) {
		t.Errorf("events by kind in the database: got %v, want the generator's %v", got, want)
	}
	if badIDs != 0 {
		t.Errorf("%d event IDs are not UUIDv7s of their event's time", badIDs)
	}
	if lo, hi := time.Unix(0, minAt), time.Unix(0, maxAt); hi.After(end) || lo.Before(end.Add(-90*day)) {
		t.Errorf("events from %v to %v, want within the 90 days before %v", lo, hi, end)
	}
}

// TestNormalizedNames checks that a written event names its package as decant records it: the
// pip pins keep their names as written, such as typing_extensions.
func TestNormalizedNames(t *testing.T) {
	r := row{who: &account{id: "ci-data"}, ev: event{kind: audit.ArtifactServed, eco: core.PyPI, pkg: "typing_extensions", version: "4.15.0"}}
	ev, err := r.auditEvent()
	if err != nil {
		t.Fatal(err)
	}
	if ev.Package.Name != "typing-extensions" {
		t.Errorf("package %q, want typing-extensions", ev.Package.Name)
	}
}
