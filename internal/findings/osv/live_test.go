// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build live

package osv

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

func liveDB(t *testing.T) string {
	if p := os.Getenv("DECANT_OSV_DB"); p != "" {
		return p
	}
	p, err := filepath.Abs(filepath.Join("..", "..", "..", "data", "osv", "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLiveSync syncs the real npm export from the OSV bucket into a new database at
// DECANT_OSV_DB (default data/osv/live.db), which the policy live run reuses. Later slices add
// their own tables to that file, so the test replaces an existing file only when
// DECANT_OSV_RESYNC=1:
//
//	DECANT_OSV_RESYNC=1 go test -tags live -run TestLiveSync -timeout 30m -v ./internal/findings/osv/
func TestLiveSync(t *testing.T) {
	path := liveDB(t)
	if _, err := os.Stat(path); err == nil && os.Getenv("DECANT_OSV_RESYNC") != "1" {
		t.Fatalf("%s exists; set DECANT_OSV_RESYNC=1 to delete it and sync again", path)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var (
		mu   sync.Mutex
		held []time.Duration
	)
	db, err := store.Open(ctx, store.Config{Path: path, OnWrite: func(d time.Duration) {
		mu.Lock()
		held = append(held, d)
		mu.Unlock()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	src, err := New(ctx, db, Config{Ecosystem: core.NPM, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	held = nil
	mu.Unlock()

	start := time.Now()
	res, err := src.Sync(ctx)
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Bulk {
		t.Fatal("the first sync did not bulk-load")
	}
	t.Logf("bulk load from %s: %v, %d JSON entries in all.zip, written %v, %d commits",
		DefaultBaseURL, took.Round(time.Millisecond), res.Entries, res.Written, res.Commits)
	mu.Lock()
	h := slices.Clone(held[:len(held)-1])
	mu.Unlock()
	slices.Sort(h)
	t.Logf("load transactions: %d, held p50 %v, p95 %v, max %v", len(h), h[len(h)/2], h[len(h)*95/100], h[len(h)-1])

	count := func(q string) int {
		var n int
		if err := db.Read(ctx, func(tx store.Tx) error { return tx.QueryRow(q).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	advisories := count(`SELECT count(*) FROM osv_advisory WHERE ecosystem = 'npm'`)
	withdrawn := count(`SELECT count(*) FROM osv_advisory WHERE ecosystem = 'npm' AND withdrawn IS NOT NULL`)
	defective := count(`SELECT count(*) FROM osv_defective WHERE ecosystem = 'npm'`)
	affected := count(`SELECT count(*) FROM osv_affected WHERE ecosystem = 'npm'`)
	packages := count(`SELECT count(DISTINCT package) FROM osv_affected WHERE ecosystem = 'npm'`)
	t.Logf("osv_advisory %d rows (%d live, %d withdrawn), osv_defective %d, osv_affected %d rows over %d packages",
		advisories, advisories-withdrawn, withdrawn, defective, affected, packages)
	if advisories+defective != res.Entries {
		t.Errorf("%d advisory rows + %d defective = %d, want the %d JSON entries of all.zip",
			advisories, defective, advisories+defective, res.Entries)
	}
	t.Logf("database %s: %s", path, fileSizes(t, path))

	start = time.Now()
	poll, err := src.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if poll.Bulk {
		t.Fatal("the second sync bulk-loaded instead of polling")
	}
	t.Logf("poll: %v, fetched %d records, written %v, %d listed but missing, %d commits",
		time.Since(start).Round(time.Millisecond), poll.Fetched, poll.Written, poll.Missing, poll.Commits)

	var id, pkg string
	err = db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT a.id, f.package FROM osv_advisory a JOIN osv_affected f ON f.ecosystem = a.ecosystem AND f.advisory_id = a.id
			WHERE a.ecosystem = 'npm' AND a.id LIKE 'MAL-%' AND f.versions LIKE '%"ranges":[{}]%' ORDER BY a.modified DESC LIMIT 1`).Scan(&id, &pkg)
	})
	if err != nil {
		t.Fatal(err)
	}
	fs, err := src.Lookup(ctx, core.PackageRef{Ecosystem: core.NPM, Name: pkg}, []core.VersionRef{{Version: "1.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	vf := fs.ByVersion[0]
	found := slices.ContainsFunc(vf.Findings, func(f core.Finding) bool { return f.ID == id && f.Class == core.Malware })
	t.Logf("Lookup %s@1.0.0: generation %d, as of %v, state %d, findings %v", pkg, fs.Gen, fs.AsOf.Format(time.RFC3339), vf.State, ids(vf))
	if !found || vf.State != core.Complete {
		t.Errorf("Lookup on %s did not return the newest malware record %s as Complete", pkg, id)
	}
}

func fileSizes(t *testing.T, path string) string {
	var parts []string
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(path + suffix); err == nil {
			parts = append(parts, fmt.Sprintf("%s %d bytes", filepath.Base(path+suffix), st.Size()))
		}
	}
	return strings.Join(parts, ", ")
}

// TestLivePoll proves the single-record fetch against the real bucket. On a copy of the live
// database it deletes the 20 most recently modified records and moves the cursor back before
// them, so that the next poll must fetch each of them from npm/<ID>.json:
//
//	go test -tags live -run TestLivePoll -v ./internal/findings/osv/
func TestLivePoll(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, liveDB(t), path)
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	src, err := New(ctx, db, Config{Ecosystem: core.NPM})
	if err != nil {
		t.Fatal(err)
	}
	var removed []string
	affected := map[string]int{}
	err = db.Write(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT id, modified FROM osv_advisory WHERE ecosystem = 'npm' ORDER BY modified DESC LIMIT 20`)
		if err != nil {
			return err
		}
		var oldest int64
		for rows.Next() {
			var id string
			if err := rows.Scan(&id, &oldest); err != nil {
				return err
			}
			removed = append(removed, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range removed {
			var n int
			if err := tx.QueryRow(`SELECT count(*) FROM osv_affected WHERE ecosystem = 'npm' AND advisory_id = ?`, id).Scan(&n); err != nil {
				return err
			}
			affected[id] = n
			if _, err := tx.Exec(deleteAdvisory, "npm", id); err != nil {
				return err
			}
			if _, err := tx.Exec(deleteAffected, "npm", id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`UPDATE osv_state SET cursor = ? WHERE ecosystem = 'npm'`, oldest-1)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := src.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("poll of %s after removing %d records: fetched %d, written %v, missing %d, commits %d",
		DefaultBaseURL, len(removed), res.Fetched, res.Written, res.Missing, res.Commits)
	if res.Bulk || res.Fetched < len(removed) {
		t.Fatalf("poll fetched %d records, want at least the %d removed", res.Fetched, len(removed))
	}
	for _, id := range removed {
		var n int
		err := db.Read(ctx, func(tx store.Tx) error {
			return tx.QueryRow(`SELECT count(*) FROM osv_affected WHERE ecosystem = 'npm' AND advisory_id = ?`, id).Scan(&n)
		})
		if err != nil {
			t.Fatal(err)
		}
		if n != affected[id] {
			t.Errorf("%s: %d affected rows after the poll, want the %d it had", id, n, affected[id])
		}
	}
}

// TestLiveLookupAgreesWithContains checks Lookup on the live database against vercmp.Contains,
// called advisory by advisory, for every version of a few recorded packuments. It also lists
// the advisories that leave versions Unparseable:
//
//	go run ./scripts/record-npm-fixtures -abbreviated -out data/npm/abbreviated next openclaw total4 renovate
//	go test -tags live -run TestLiveLookupAgreesWithContains -v ./internal/findings/osv/
func TestLiveLookupAgreesWithContains(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "copy.db")
	copyFile(t, liveDB(t), path)
	db, err := store.Open(ctx, store.Config{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	src, err := New(ctx, db, Config{Ecosystem: core.NPM, MaxDataAge: func(core.Ecosystem) time.Duration { return 1 << 62 }})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"next", "openclaw", "total4", "renovate"} {
		vs := recordedVersions(t, name)
		type row struct {
			id  string
			set core.VersionSet
		}
		var rows []row
		err := db.Read(ctx, func(tx store.Tx) error {
			rs, err := tx.Query(`SELECT advisory_id, versions FROM osv_affected WHERE ecosystem = 'npm' AND package = ? ORDER BY advisory_id`, name)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				var r row
				var enc string
				if err := rs.Scan(&r.id, &enc); err != nil {
					return err
				}
				if r.set, err = decodeSet(enc); err != nil {
					return err
				}
				rows = append(rows, r)
			}
			return rs.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
		fs, err := src.Lookup(ctx, core.PackageRef{Ecosystem: core.NPM, Name: name}, vs)
		if err != nil {
			t.Fatal(err)
		}
		opens := map[string]int{}
		var unparseable, findings, wrong int
		for i, v := range vs {
			var want []string
			open := false
			_, perr := src.cmp.Parse(v.Version)
			for _, r := range rows {
				unbounded := slices.Contains(r.set.Ranges, core.VersionRange{})
				var in bool
				var err error
				switch {
				case unbounded:
					in = true
				case perr != nil:
					in, err = slices.Contains(r.set.Exact, v.Version), perr
				default:
					in, err = vercmp.Contains(src.cmp, r.set, v.Version)
				}
				if in {
					want = append(want, r.id)
				} else if err != nil {
					open = true
					opens[fmt.Sprintf("%s %+v", r.id, r.set)]++
				}
			}
			wantState := core.Complete
			if open {
				wantState = core.Unparseable
				unparseable++
			}
			got := fs.ByVersion[i]
			findings += len(got.Findings)
			if got.State != wantState || !slices.Equal(ids(got), want) {
				wrong++
				if wrong <= 5 {
					t.Errorf("%s@%s: Lookup state %d, findings %v; Contains gives state %d, findings %v", name, v.Version, got.State, ids(got), wantState, want)
				}
			}
		}
		t.Logf("%s: %d versions, %d advisories, %d findings, %d Unparseable, %d disagree with Contains", name, len(vs), len(rows), findings, unparseable, wrong)
		for k, n := range opens {
			t.Logf("  %5d versions left open by %s", n, k)
		}
	}
}

// TestLiveMirror builds scripts/osv-mirror from the real export, serves it, and polls a copy of
// the live database against it. The poll must take in the crafted MAL-DECANT-TEST-0001, and
// Lookup must then report it for left-pad:
//
//	go test -tags live -run TestLiveMirror -timeout 30m -v ./internal/findings/osv/
func TestLiveMirror(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	copyFile(t, liveDB(t), filepath.Join(tmp, "copy.db"))
	if _, err := os.Stat(liveDB(t) + "-wal"); err == nil {
		t.Fatal("the live database has a WAL file; close every process that holds it first")
	}

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(tmp, "osv-mirror")
	run(t, root, "go", "build", "-o", bin, "./scripts/osv-mirror")
	mirror := filepath.Join(tmp, "mirror")
	t.Log(run(t, root, bin, "build", "-out", mirror))

	serve := exec.Command(bin, "serve", "-dir", mirror, "-addr", "127.0.0.1:0")
	stdout, err := serve.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	serve.Stderr = &log
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	defer serve.Process.Kill()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	_, base, ok := strings.Cut(strings.TrimSpace(line), " at ")
	if !ok {
		t.Fatalf("serve printed %q", line)
	}

	db, err := store.Open(ctx, store.Config{Path: filepath.Join(tmp, "copy.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	src, err := New(ctx, db, Config{Ecosystem: core.NPM, BaseURL: base})
	if err != nil {
		t.Fatal(err)
	}
	res, err := src.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("poll against the mirror at %s: fetched %d, written %v, missing %d", base, res.Fetched, res.Written, res.Missing)
	if res.Bulk {
		t.Fatal("the sync bulk-loaded instead of polling")
	}
	serve.Process.Kill()
	serve.Wait()
	for l := range strings.Lines(log.String()) {
		if strings.Contains(l, "DECANT") {
			t.Logf("mirror served: %s", strings.TrimSpace(l))
		}
	}

	fs, err := src.Lookup(ctx, core.PackageRef{Ecosystem: core.NPM, Name: "left-pad"}, []core.VersionRef{{Version: "1.3.0"}})
	if err != nil {
		t.Fatal(err)
	}
	vf := fs.ByVersion[0]
	t.Logf("Lookup left-pad@1.3.0: state %d, findings %v", vf.State, ids(vf))
	if !slices.ContainsFunc(vf.Findings, func(f core.Finding) bool { return f.ID == "MAL-DECANT-TEST-0001" && f.Class == core.Malware }) {
		t.Error("left-pad@1.3.0 lacks MAL-DECANT-TEST-0001 after the poll")
	}
}

func copyFile(t *testing.T, from, to string) {
	in, err := os.Open(from)
	if err != nil {
		t.Skipf("no live database: %v. Run TestLiveSync first", err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, dir, name string, args ...string) string {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}
