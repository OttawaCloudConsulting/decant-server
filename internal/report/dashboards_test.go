// SPDX-License-Identifier: AGPL-3.0-or-later

package report_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// window is the dashboards' window at now: 2026-11-11 up to 2026-12-11, midnight UTC.
var window = report.DashboardWindow(now)

// artifact is one artifact event of a dashboard fixture.
type artifact struct {
	kind     audit.Kind
	at       time.Time
	effect   core.Effect
	enforced bool
	basis    core.Basis
	reason   core.ReasonCode
	sev      core.Severity
	eco      core.Ecosystem
	name     string
}

// write records events in one transaction, each with its own request ID, as dave's through tok-1
// in npm-a, or pypi-a for a PyPI package.
func (f fixture) write(t *testing.T, evs ...artifact) {
	t.Helper()
	err := f.db.Write(context.Background(), func(tx store.Tx) error {
		for i, e := range evs {
			eco, repo := cmpOr(e.eco, core.NPM), core.RepoID("npm-a")
			if eco == core.PyPI {
				repo = "pypi-a"
			}
			ev := audit.Event{RequestID: fmt.Sprintf("req-%d-%d", e.at.UnixNano(), i), At: e.at, Kind: e.kind, Repo: repo,
				Consumer: core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-1"},
				Package:  core.PackageRef{Ecosystem: eco, Name: cmpOr(e.name, "lodash")}, Version: "1.0.0",
				Decision: audit.DecisionFacts{Effect: e.effect, Enforced: e.enforced, Basis: e.basis, Reason: e.reason, TopSeverity: e.sev}}
			if e.kind == audit.MetadataFiltered {
				// As the gateway writes it: no decision on the row, and the withheld versions in
				// detail.
				ev.Version, ev.Decision = "", audit.DecisionFacts{PolicyGen: 1}
				ev.Detail = []byte(`{"listed":1,"withheld":1,"passed_through":0,"groups":[{"facts":{"effect":3,"enforced":true,"basis":3,"reason":"severity_high","top_severity":4},"versions":["1.0.0"]}]}`)
			}
			if err := f.rec.RecordTx(tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func cmpOr[T comparable](v, or T) T {
	var zero T
	if v == zero {
		return or
	}
	return v
}

// dashboardEvents holds every kind of decision that decision 7 of the sixth slice names, on
// several days of the window, and on either side of it.
func dashboardEvents() []artifact {
	served, refused, filtered := audit.ArtifactServed, audit.ArtifactRefused, audit.MetadataFiltered
	today, first := now, window.Since
	var evs []artifact
	for _, at := range []time.Time{today, today.Add(-3 * 24 * time.Hour), first, first.Add(-time.Nanosecond), window.Until} {
		evs = append(evs,
			// enforced blocks, one per ecosystem with the same reason and severity
			artifact{kind: refused, at: at, effect: core.EffectBlock, enforced: true, basis: core.ByBaseline, reason: "severity_high", sev: core.SeverityHigh},
			artifact{kind: refused, at: at, effect: core.EffectBlock, enforced: true, basis: core.ByBaseline, reason: "severity_high", sev: core.SeverityHigh, eco: core.PyPI, name: "six"},
			artifact{kind: refused, at: at, effect: core.EffectBlock, enforced: true, basis: core.ByHardBlock, reason: "malware", sev: core.SeverityUnrated, name: "left-pad"},
			artifact{kind: refused, at: at, effect: core.EffectBlock, enforced: true, basis: core.ByRule, reason: "rule_block", name: "is-number"},
			// a report-only would-block, served
			artifact{kind: served, at: at, effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_high", sev: core.SeverityHigh},
			artifact{kind: served, at: at, effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_critical", sev: core.SeverityCritical, name: "minimist"},
			// fail-closed: unverified, and blocked
			artifact{kind: refused, at: at, effect: core.EffectBlock, enforced: true, basis: core.ByUnverified, reason: "unverified_stale", sev: core.SeverityHigh},
			// fail-open: unverified, and served, warned or refused after an allow
			artifact{kind: served, at: at, effect: core.EffectAllow, enforced: true, basis: core.ByUnverified, reason: "pass_through_stale"},
			artifact{kind: served, at: at, effect: core.EffectWarn, enforced: true, basis: core.ByUnverified, reason: "pass_through_unavailable", sev: core.SeverityMedium},
			artifact{kind: refused, at: at, effect: core.EffectAllow, enforced: true, basis: core.ByUnverified, reason: "pass_through_stale"},
			// a fill failure after an allow, a warning and a pass
			artifact{kind: refused, at: at, effect: core.EffectAllow, enforced: true, basis: core.ByBaseline, reason: "no_findings"},
			artifact{kind: served, at: at, effect: core.EffectWarn, enforced: true, basis: core.ByBaseline, reason: "severity_medium", sev: core.SeverityMedium},
			artifact{kind: served, at: at, effect: core.EffectAllow, enforced: true, basis: core.ByBaseline, reason: "no_findings"},
			// a version hidden from a listing
			artifact{kind: filtered, at: at},
		)
	}
	// More enforced blocks today than the latest list holds.
	for i := range report.LatestEvents + 5 {
		evs = append(evs, artifact{kind: refused, at: today.Add(-time.Duration(i) * time.Second), effect: core.EffectBlock, enforced: true,
			basis: core.ByBaseline, reason: "severity_critical", sev: core.SeverityCritical, name: "minimist"})
	}
	return evs
}

// recount runs query, written from decision 7's definitions over audit_event and never over a
// rollup, with the window's bounds as ?1 and ?2, and returns each row's columns joined by
// spaces.
func (f fixture) recount(t *testing.T, query string) []string {
	t.Helper()
	var out []string
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(query, window.Since.UnixNano(), window.Until.UnixNano())
		if err != nil {
			return err
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			line := ""
			for i, v := range vals {
				if i > 0 {
					line += " "
				}
				line += fmt.Sprint(v)
			}
			out = append(out, line)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func day(t time.Time) int64 { return t.UnixNano() / int64(24*time.Hour) }

// TestBlocksRecount: the blocks dashboard's every count equals a recount from the events, by
// day, reason and top severity, and its latest list is the recount's latest 100 enforced blocks.
// A fill failure after an allow is no block, a report-only would-block is one, and a version
// hidden from a listing is not counted.
func TestBlocksRecount(t *testing.T) {
	f := newFixture(t)
	f.write(t, dashboardEvents()...)
	f.write(t, artifact{kind: audit.BlobDenied, at: now.Add(time.Second), eco: core.OCI,
		effect: core.EffectBlock, enforced: true, basis: core.ByRule, reason: "rule_block"})
	b, err := f.views.Blocks(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if b.Window != window || len(b.Days) != report.DashboardDays || !b.Days[0].Day.Equal(window.Since) ||
		!b.Days[report.DashboardDays-1].Day.Equal(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("window %v, %d days from %v", b.Window, len(b.Days), b.Days[0].Day)
	}
	var got []string
	for _, d := range b.Days {
		for _, c := range d.Counts {
			got = append(got, fmt.Sprintf("%d %s %d %d %d", day(d.Day), c.Reason, c.Severity, c.Enforced, c.ReportOnly))
		}
	}
	want := f.recount(t, `SELECT at / 86400000000000, reason, top_severity, sum(enforced = 1), sum(enforced = 0) FROM audit_event
		WHERE kind IN ('artifact_served', 'artifact_refused') AND effect = 3 AND at >= ?1 AND at < ?2
		GROUP BY 1, 2, 3 ORDER BY 1, 2, 3 DESC`)
	if !slices.Equal(got, want) {
		t.Errorf("blocks by day, reason and severity:\n got %q\nwant %q", got, want)
	}
	today := fmt.Sprint(day(now))
	for _, line := range []string{
		today + " malware 1 1 0",
		today + " severity_critical 5 105 1",
		today + " severity_high 4 2 1",
		today + " unverified_stale 4 1 0",
		fmt.Sprint(day(window.Since)) + " severity_high 4 2 1",
	} {
		if !slices.Contains(got, line) {
			t.Errorf("blocks lack %q: %q", line, got)
		}
	}
	for _, line := range got {
		if reason := strings.Fields(line)[1]; slices.Contains([]string{"no_findings", "pass_through_stale", "pass_through_unavailable", "severity_medium"}, reason) {
			t.Errorf("blocks count a decision that blocks nothing: %q", line)
		}
	}

	ids := f.recount(t, `SELECT id FROM audit_event WHERE kind IN ('artifact_served', 'artifact_refused')
		AND effect = 3 AND enforced = 1 AND at >= ?1 AND at < ?2 ORDER BY at DESC, id DESC LIMIT 100`)
	if len(b.Latest) != report.LatestEvents || len(ids) != report.LatestEvents {
		t.Fatalf("%d latest blocks, recount %d, want %d", len(b.Latest), len(ids), report.LatestEvents)
	}
	for i, ev := range b.Latest {
		if string(ev.ID) != ids[i] {
			t.Fatalf("latest block %d is %s, recount %s", i, ev.ID, ids[i])
		}
	}
}

// TestFailOpenRecount: the fail-open dashboard's every count equals a recount of the events on
// data that was not complete with an effect other than block, by day and reason, and its latest
// list is the recount's latest. It counts no fail-closed event, basis unverified with effect
// block.
func TestFailOpenRecount(t *testing.T) {
	f := newFixture(t)
	f.write(t, dashboardEvents()...)
	fo, err := f.views.FailOpen(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range fo.Days {
		for _, c := range d.Counts {
			got = append(got, fmt.Sprintf("%d %s %d", day(d.Day), c.Reason, c.Events))
		}
	}
	want := f.recount(t, `SELECT at / 86400000000000, reason, count(*) FROM audit_event
		WHERE kind IN ('artifact_served', 'artifact_refused') AND basis = 4 AND effect <> 3 AND at >= ?1 AND at < ?2
		GROUP BY 1, 2 ORDER BY 1, 2`)
	if !slices.Equal(got, want) {
		t.Errorf("fail-open by day and reason:\n got %q\nwant %q", got, want)
	}
	today := fmt.Sprint(day(now))
	if !slices.Equal(want[len(want)-2:], []string{today + " pass_through_stale 2", today + " pass_through_unavailable 1"}) {
		t.Errorf("the recount's last day: %q", want)
	}
	ids := f.recount(t, `SELECT id FROM audit_event WHERE kind IN ('artifact_served', 'artifact_refused')
		AND basis = 4 AND effect <> 3 AND at >= ?1 AND at < ?2 ORDER BY at DESC, id DESC LIMIT 100`)
	if len(fo.Latest) != len(ids) || len(ids) != 9 {
		t.Fatalf("%d latest fail-open events, recount %d, want 9: 3 on each of three days", len(fo.Latest), len(ids))
	}
	for i, ev := range fo.Latest {
		if string(ev.ID) != ids[i] || ev.Decision.Reason == "unverified_stale" {
			t.Errorf("latest fail-open event %d is %s %s, recount %s", i, ev.ID, ev.Decision.Reason, ids[i])
		}
	}
}

// severityFindings answers each version with the findings and state listed for it, Complete
// and none by default, and counts the lookups.
type severityFindings struct {
	mu      sync.Mutex
	found   map[string][]core.Finding // by name@version
	state   map[string]core.DataState
	lookups atomic.Int64
}

func (s *severityFindings) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	s.lookups.Add(1)
	s.mu.Lock()
	defer s.mu.Unlock()
	fs := core.FindingSet{Gen: 1, AsOf: now, ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		k := p.Name + "@" + v.Version
		fs.ByVersion[i] = core.VersionFindings{State: cmpOr(s.state[k], core.Complete), Findings: s.found[k]}
	}
	return fs, nil
}

// register makes src the findings source of npm and PyPI until the test ends, as cmd/decant
// registers the OSV sources.
func register(t *testing.T, src findings.Source) {
	for _, eco := range []core.Ecosystem{core.NPM, core.PyPI} {
		prev := findings.For(eco)
		findings.Register(eco, src)
		t.Cleanup(func() { findings.Register(eco, prev) })
	}
}

// TestImpactRecount: the advisory impact counts the distinct versions, by ecosystem, package and
// version, that anyone was served in the window, by the top severity of their findings now, as a
// recount of the served events and the source's findings gives. It looks each package up once a
// read, and a new advisory counts on the next read.
func TestImpactRecount(t *testing.T) {
	f := newFixture(t)
	src := &severityFindings{
		found: map[string][]core.Finding{
			"lodash@4.17.20":  {{ID: "GHSA-high", Class: core.Vulnerability, Severity: core.SeverityHigh}},
			"minimist@1.2.0":  {{ID: "GHSA-low", Severity: core.SeverityLow}, {ID: "GHSA-crit", Severity: core.SeverityCritical}},
			"left-pad@1.3.0":  {{ID: "MAL-1", Class: core.Malware, Severity: core.SeverityUnrated}},
			"six@1.16.0":      {{ID: "PYSEC-med", Severity: core.SeverityMedium}},
			"old@1.0.0":       {{ID: "GHSA-old", Severity: core.SeverityCritical}},
			"refused@1.0.0":   {{ID: "GHSA-ref", Severity: core.SeverityCritical}},
			"stale-pkg@1.0.0": {{ID: "GHSA-stale", Severity: core.SeverityCritical}},
		},
		state: map[string]core.DataState{"semver@7.6.0": core.Stale},
	}
	register(t, src)
	served, refused := audit.ArtifactServed, audit.ArtifactRefused
	dave := core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "tok-1"}
	ci := core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-ci"}
	anon := core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous}
	recent, early := now.Add(-time.Hour), window.Since.Add(-time.Nanosecond)
	err := f.db.Write(context.Background(), func(tx store.Tx) error {
		for i, e := range []struct {
			kind      audit.Kind
			c         core.Consumer
			repo      core.RepoID
			name, ver string
			at        time.Time
		}{
			{served, dave, "npm-a", "lodash", "4.17.20", recent},
			// The same version for another consumer, and through another repository: one version.
			{served, ci, "npm-a", "lodash", "4.17.20", recent},
			{served, anon, "npm-b", "lodash", "4.17.20", window.Since},
			{served, dave, "npm-a", "lodash", "4.17.21", recent},
			{served, ci, "npm-a", "minimist", "1.2.0", recent},
			{served, dave, "npm-a", "left-pad", "1.3.0", recent},
			{served, dave, "npm-a", "semver", "7.6.0", recent},
			{served, dave, "pypi-a", "six", "1.16.0", recent},
			// Not in use: served before the window, only refused, served before and refused since.
			{served, dave, "npm-a", "old", "1.0.0", early},
			{refused, dave, "npm-a", "refused", "1.0.0", recent},
			{served, ci, "npm-a", "stale-pkg", "1.0.0", early},
			{refused, ci, "npm-a", "stale-pkg", "1.0.0", recent},
		} {
			eco := core.NPM
			if e.repo == "pypi-a" {
				eco = core.PyPI
			}
			ev := audit.Event{RequestID: fmt.Sprint("r", i), At: e.at, Kind: e.kind, Consumer: e.c, Repo: e.repo,
				Package: core.PackageRef{Ecosystem: eco, Name: e.name}, Version: e.ver,
				Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"}}
			if err := f.rec.RecordTx(tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// recount reads the versions served in the window from the events, and counts them by the
	// top severity of the source's findings for each, and the incomplete ones.
	recount := func() (severities [core.SeverityCritical + 1]int, incomplete int) {
		for _, line := range f.recount(t, `SELECT DISTINCT ecosystem, package, version FROM audit_event
			WHERE kind = 'artifact_served' AND at >= ?1 AND at < ?2`) {
			var eco, name, ver string
			fmt.Sscan(line, &eco, &name, &ver)
			fs, _ := src.Lookup(context.Background(), core.PackageRef{Ecosystem: core.Ecosystem(eco), Name: name}, []core.VersionRef{{Version: ver}})
			var top core.Severity
			for _, x := range fs.ByVersion[0].Findings {
				top = max(top, x.Severity)
			}
			severities[top]++
			if fs.ByVersion[0].State != core.Complete {
				incomplete++
			}
		}
		return severities, incomplete
	}
	read := func(want [core.SeverityCritical + 1]int) {
		t.Helper()
		src.lookups.Store(0)
		got, err := f.views.Impact(context.Background(), now)
		if err != nil {
			t.Fatal(err)
		}
		lookups := src.lookups.Load()
		sevs, incomplete := recount()
		if got.Window != window || got.Versions != 6 || got.Severities != sevs || got.Incomplete != incomplete {
			t.Errorf("impact %+v, recount %v with %d incomplete", got, sevs, incomplete)
		}
		if got.Severities != want || got.Incomplete != 1 {
			t.Errorf("severities %v and %d incomplete, want %v and semver's 1", got.Severities, got.Incomplete, want)
		}
		if lookups != 5 {
			t.Errorf("%d lookups, want 5, one per package", lookups)
		}
	}
	// none: lodash 4.17.21 and semver; unrated: left-pad; low: none; medium: six; high: lodash
	// 4.17.20; critical: minimist.
	read([core.SeverityCritical + 1]int{2, 1, 0, 1, 1, 1})
	src.mu.Lock()
	src.found["lodash@4.17.21"] = []core.Finding{{ID: "GHSA-new", Severity: core.SeverityCritical}}
	src.mu.Unlock()
	read([core.SeverityCritical + 1]int{1, 1, 0, 1, 1, 2})
}

// TestExceptionTurnaround: the exception dashboard counts the exceptions requested in the
// window by their state now, expired included, gives the median and slowest time from request to
// decision, and counts every request that still waits, however old, with the longest wait.
func TestExceptionTurnaround(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// Each request names its own version, because a person holds one pending request for a
	// version, and two of these wait.
	asked := 0
	lodash := func(life time.Duration) policy.ExceptionRequest {
		asked++
		return policy.ExceptionRequest{Repo: "npm-a", Package: "lodash", Versions: []string{fmt.Sprintf("1.0.%d", asked)}, Reason: "test", ExpiresIn: life}
	}
	dave := core.Consumer{ID: "dave", Kind: core.ConsumerUser}
	an := identity.Actor{ID: "an"}
	// ask requests at at, and decides after the turnaround with decide, if any.
	ask := func(at time.Time, life, after time.Duration, decide func(policy.ExceptionID) error) policy.ExceptionID {
		t.Helper()
		*f.clock = at
		x, err := f.pol.RequestException(ctx, dave, lodash(life))
		if err != nil {
			t.Fatal(err)
		}
		if decide != nil {
			*f.clock = at.Add(after)
			if err := decide(x.ID); err != nil {
				t.Fatal(err)
			}
		}
		return x.ID
	}
	approve := func(id policy.ExceptionID) error { _, err := f.pol.ApproveException(ctx, an, id, 0, ""); return err }
	deny := func(id policy.ExceptionID) error { _, err := f.pol.DenyException(ctx, an, id, "no"); return err }
	ask(window.Since.Add(time.Hour), time.Minute, 2*time.Hour, approve) // expired by now
	ask(now.Add(-5*24*time.Hour), 0, 30*time.Minute, deny)              // denied
	revoked := ask(now.Add(-2*24*time.Hour), 0, 5*time.Hour, approve)   // revoked below
	ask(now.Add(-24*time.Hour), 0, time.Hour, approve)                  // approved
	ask(now.Add(-3*time.Hour), 0, 0, nil)                               // waiting
	ask(window.Since.Add(-time.Hour), 0, 0, nil)                        // waiting, before the window
	ask(window.Since.Add(-2*24*time.Hour), 0, time.Minute, approve)     // before the window
	*f.clock = now.Add(-time.Hour)
	if _, err := f.pol.RevokeException(ctx, an, revoked, ""); err != nil {
		t.Fatal(err)
	}
	*f.clock = now

	got, err := f.views.Exceptions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	want := report.Turnaround{Window: window,
		States: map[policy.ExceptionState]int{"requested": 1, "approved": 1, "denied": 1, "revoked": 1, "expired": 1},
		// 30m, 1h, 2h and 5h: the median is the mean of 1h and 2h.
		Decided: 4, Median: 90 * time.Minute, Slowest: 5 * time.Hour,
		Waiting: 2, LongestWait: now.Sub(window.Since.Add(-time.Hour))}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("turnaround\n got %+v\nwant %+v", got, want)
	}

	// A recount of the stored exceptions requested in the window, by their state at now.
	err = f.db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT iif(state = 'approved' AND expires_at <= ?3, 'expired', state), count(*) FROM policy_exception
			WHERE requested_at >= ?1 AND requested_at < ?2 GROUP BY 1`, window.Since.UnixNano(), window.Until.UnixNano(), now.UnixNano())
		if err != nil {
			return err
		}
		defer rows.Close()
		counted := map[policy.ExceptionState]int{}
		for rows.Next() {
			var st policy.ExceptionState
			var n int
			if err := rows.Scan(&st, &n); err != nil {
				return err
			}
			counted[st] = n
		}
		if fmt.Sprint(counted) != fmt.Sprint(got.States) {
			t.Errorf("states %v, recount %v", got.States, counted)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDashboardWindow: the window is 30 whole UTC days, the last of which holds now, whatever
// now's zone.
func TestDashboardWindow(t *testing.T) {
	ottawa := time.FixedZone("EST", -5*3600)
	for _, at := range []time.Time{
		time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 10, 23, 59, 59, 999999999, time.UTC),
		time.Date(2026, 12, 10, 18, 59, 0, 0, ottawa),
	} {
		w := report.DashboardWindow(at)
		if !w.Since.Equal(time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)) || !w.Until.Equal(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("at %v: %v to %v", at, w.Since, w.Until)
		}
	}
}
