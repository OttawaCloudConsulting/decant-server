// SPDX-License-Identifier: AGPL-3.0-or-later

package report_test

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"slices"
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
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

var (
	analyst = identity.Actor{ID: "an1"}
	dave    = core.Consumer{ID: "dave", Kind: core.ConsumerUser}
	erin    = core.Consumer{ID: "dex1:erin", Kind: core.ConsumerUser}
	ciA     = core.Consumer{ID: "ci-a", Kind: core.ConsumerService}
	anon    = core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous}
	ghost   = core.Consumer{ID: "ghost", Kind: core.ConsumerService}
)

// providerPerson signs username in through dex1 with groups, so that identity's Consumer gives
// them the groups dex1:<group>.
func (f fixture) providerPerson(t *testing.T, username string, groups ...string) {
	t.Helper()
	ctx := context.Background()
	authURL, browser, err := f.ids.StartSignIn(ctx, "dex1", "")
	if err != nil {
		t.Fatal(err)
	}
	back, err := url.Parse(f.dex.SignIn(t, authURL, map[string]any{"sub": "sub-" + username, "preferred_username": username, "groups": groups}))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.ids.FinishSignIn(ctx, netip.MustParseAddr("192.0.2.7"), "dex1",
		identity.Callback{State: back.Query().Get("state"), Code: back.Query().Get("code"), Browser: browser})
	if err != nil {
		t.Fatal(err)
	}
}

// pull records an artifact event of kind for c through cred, in repo, at at.
func (f fixture) pull(t *testing.T, kind audit.Kind, c core.Consumer, cred core.CredentialID, repo core.RepoID, name, version string, at time.Time) {
	t.Helper()
	c.Credential = cred
	ev := audit.Event{ID: audit.NewEventID(), At: at, Kind: kind, Repo: repo, Consumer: c,
		Package: core.PackageRef{Ecosystem: core.NPM, Name: name}, Version: version,
		Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"}}
	if kind == audit.ArtifactRefused {
		ev.Decision = audit.DecisionFacts{Effect: core.EffectBlock, Enforced: true, Basis: core.ByRule, Reason: "rule_block"}
	}
	if _, err := f.rec.Record(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
}

// traffic is the dry-run fixture's 30 days: dave through two tokens, erin of the group devs, the
// service account ci-a and the anonymous consumer each pulled lodash 4.17.20, and ghost, whose
// account does not exist, too. dave also pulled lodash 4.17.21 and, through a repository that is
// no longer configured, lodash 4.17.19, and ci-a semver 7.6.0. debug 4.3.7 was served before the
// window.
func (f fixture) traffic(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, err := f.ids.CreateAccount(ctx, identity.Actor{ID: "root"}, "ci-a"); err != nil {
		t.Fatal(err)
	}
	f.providerPerson(t, "erin", "devs")
	served := audit.ArtifactServed
	day := now.Add(-24 * time.Hour)
	f.pull(t, served, dave, "tok-1", "npm-a", "lodash", "4.17.20", day)
	f.pull(t, served, dave, "tok-1", "npm-a", "lodash", "4.17.21", day)
	f.pull(t, served, dave, "tok-2", "npm-a", "lodash", "4.17.20", day)
	f.pull(t, served, dave, "tok-1", "npm-gone", "lodash", "4.17.19", day)
	f.pull(t, served, dave, "tok-1", "npm-a", "debug", "4.3.7", now.Add(-report.DryRunWindow-time.Hour))
	f.pull(t, served, erin, "tok-e", "npm-a", "lodash", "4.17.20", day)
	f.pull(t, served, ciA, "tok-a", "npm-a", "lodash", "4.17.20", day)
	f.pull(t, served, ciA, "tok-a", "npm-a", "semver", "7.6.0", day)
	f.pull(t, served, anon, "", "npm-a", "lodash", "4.17.20", day)
	f.pull(t, served, ghost, "tok-g", "npm-a", "lodash", "4.17.20", day)
}

// changes lists a dry-run's changes as "consumer credential version before>after".
func changes(run report.DryRun) []string {
	var out []string
	for _, c := range run.Changes {
		out = append(out, string(c.Consumer.ID)+" "+string(c.Consumer.Credential)+" "+c.Before.Version.Version+" "+
			string(c.Before.Reason)+">"+string(c.After.Reason))
	}
	return out
}

// written is what a dry-run must leave as it was.
type written struct {
	snap          *policy.Snapshot
	gen           uint64
	rules, events int
}

func (f fixture) written(t *testing.T) written {
	t.Helper()
	var rules, events int
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		if err := tx.QueryRow(`SELECT count(*) FROM policy_rule`).Scan(&rules); err != nil {
			return err
		}
		return tx.QueryRow(`SELECT count(*) FROM audit_event`).Scan(&events)
	})
	if err != nil {
		t.Fatal(err)
	}
	return written{f.pol.Current(), f.pol.Current().Gen(), rules, events}
}

// propose builds a proposal to add a block rule for lodash's every version with scope.
func (f fixture) propose(t *testing.T, scope core.Scope) policy.Proposal {
	t.Helper()
	r := core.Rule{Target: core.Target{Ecosystem: core.NPM, Name: core.NameMatch{Kind: core.NameExact, Value: "lodash"},
		Versions: core.VersionSet{All: true}}, Scope: scope, Action: core.Block}
	p, err := f.pol.Propose(analyst, &r, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDryRunScopes: a block rule for lodash decides only the consumer-packages that its scope
// keeps, as Decide matches the scope: an unscoped rule every consumer's, a consumer-scoped rule
// that account's, a credential-scoped rule that token's, a group-scoped rule the members' that
// identity names, and an anonymous one the anonymous consumer's. Each lists exactly the lodash
// versions of the consumers it keeps. A consumer whose account does not exist and a repository
// that is no longer configured are skipped once each. Nothing is written, and the live snapshot
// and its generation stay as they were.
func TestDryRunScopes(t *testing.T) {
	f := newFixture(t)
	f.traffic(t)
	before := f.written(t)
	const blocked = "no_findings>rule_block"
	ghostSkipped := report.Skipped{Entry: "ghost", Reason: `account "ghost" does not exist; consumer-packages not decided: 1`}
	goneSkipped := report.Skipped{Entry: "npm-gone", Reason: "repository npm-gone is no longer configured; consumer-packages not decided: 1"}
	for _, tc := range []struct {
		name    string
		scope   core.Scope
		total   int
		changes []string
		skipped []report.Skipped
	}{
		{"everyone", core.Scope{Kind: core.ScopeEveryone}, 6, []string{
			"ci-a tok-a 4.17.20 " + blocked,
			"dave tok-1 4.17.20 " + blocked, "dave tok-1 4.17.21 " + blocked, "dave tok-2 4.17.20 " + blocked,
			"dex1:erin tok-e 4.17.20 " + blocked,
			"anonymous  4.17.20 " + blocked,
		}, []report.Skipped{ghostSkipped, goneSkipped}},
		{"the consumer dave", core.Scope{Kind: core.ScopeConsumer, ID: "dave"}, 2, []string{
			"dave tok-1 4.17.20 " + blocked, "dave tok-1 4.17.21 " + blocked, "dave tok-2 4.17.20 " + blocked,
		}, []report.Skipped{goneSkipped}},
		{"the credential tok-2", core.Scope{Kind: core.ScopeCredential, ID: "tok-2"}, 1, []string{"dave tok-2 4.17.20 " + blocked}, nil},
		{"the group dex1:devs", core.Scope{Kind: core.ScopeGroup, ID: "dex1:devs"}, 1, []string{"dex1:erin tok-e 4.17.20 " + blocked},
			[]report.Skipped{ghostSkipped}},
		{"anonymous consumers", core.Scope{Kind: core.ScopeAnonymous}, 1, []string{"anonymous  4.17.20 " + blocked}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, err := f.views.DryRun(context.Background(), f.propose(t, tc.scope), now)
			if err != nil {
				t.Fatal(err)
			}
			if got := changes(run); !slices.Equal(got, tc.changes) {
				t.Errorf("changes %q\nwant %q", got, tc.changes)
			}
			want := map[report.EffectChange]int{{Before: core.EffectAllow, After: core.EffectBlock}: len(tc.changes)}
			if !run.Complete || run.Total != tc.total || run.Decided != tc.total || len(run.Changed) != 1 ||
				run.Changed[report.EffectChange{Before: core.EffectAllow, After: core.EffectBlock}] != len(tc.changes) {
				t.Errorf("complete %v, %d of %d decided, changed %v; want complete, %d of %d, %v",
					run.Complete, run.Decided, run.Total, run.Changed, tc.total, tc.total, want)
			}
			if !slices.Equal(run.Skipped, tc.skipped) {
				t.Errorf("skipped %q\nwant %q", run.Skipped, tc.skipped)
			}
			if !run.Since.Equal(now.Add(-report.DryRunWindow)) {
				t.Errorf("since %v, want %v", run.Since, now.Add(-report.DryRunWindow))
			}
		})
	}
	if after := f.written(t); after != before {
		t.Errorf("the dry-runs changed %+v to %+v", before, after)
	}
}

// TestDryRunBesideCredentialRule: an unscoped proposal beside an existing allow rule scoped to
// dave's tok-1 for lodash 4.17.20. The credential-scoped rule names exact versions, so it keeps
// winning for tok-1 under the default precedence, and the dry-run lists that version for tok-2
// and every other consumer only. Deciding without each row's credential would list it for tok-1
// too.
func TestDryRunBesideCredentialRule(t *testing.T) {
	f := newFixture(t)
	f.traffic(t)
	ctx := context.Background()
	_, err := f.pol.PutRule(ctx, identity.Actor{ID: "root"}, core.Rule{Target: core.Target{Ecosystem: core.NPM,
		Name: core.NameMatch{Kind: core.NameExact, Value: "lodash"}, Versions: core.VersionSet{Exact: []string{"4.17.20"}}},
		Scope: core.Scope{Kind: core.ScopeCredential, ID: "tok-1"}, Action: core.Allow})
	if err != nil {
		t.Fatal(err)
	}
	run, err := f.views.DryRun(ctx, f.propose(t, core.Scope{Kind: core.ScopeEveryone}), now)
	if err != nil {
		t.Fatal(err)
	}
	const blocked = "no_findings>rule_block"
	want := []string{
		"ci-a tok-a 4.17.20 " + blocked,
		"dave tok-1 4.17.21 " + blocked, "dave tok-2 4.17.20 " + blocked,
		"dex1:erin tok-e 4.17.20 " + blocked,
		"anonymous  4.17.20 " + blocked,
	}
	if got := changes(run); !slices.Equal(got, want) {
		t.Errorf("changes %q\nwant %q", got, want)
	}
}

// TestDryRunDeleteBlockRule: deleting a block rule lists the versions that it refused, including
// one that was refused and never served and one served before the window and refused in it. A
// version served and refused before the window is not decided.
func TestDryRunDeleteBlockRule(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.ids.CreateAccount(ctx, identity.Actor{ID: "root"}, "ci-a"); err != nil {
		t.Fatal(err)
	}
	block, err := f.pol.PutRule(ctx, identity.Actor{ID: "root"}, core.Rule{Target: core.Target{Ecosystem: core.NPM,
		Name: core.NameMatch{Kind: core.NameExact, Value: "lodash"}, Versions: core.VersionSet{Exact: []string{"4.17.20"}}},
		Scope: core.Scope{Kind: core.ScopeEveryone}, Action: core.Block})
	if err != nil {
		t.Fatal(err)
	}
	old := now.Add(-report.DryRunWindow - time.Hour)
	f.pull(t, audit.ArtifactRefused, dave, "tok-1", "npm-a", "lodash", "4.17.20", now.Add(-time.Hour))
	f.pull(t, audit.ArtifactServed, ciA, "tok-a", "npm-a", "lodash", "4.17.20", old)
	f.pull(t, audit.ArtifactRefused, ciA, "tok-a", "npm-a", "lodash", "4.17.20", now.Add(-2*time.Hour))
	f.pull(t, audit.ArtifactServed, dave, "tok-1", "npm-a", "lodash", "4.17.21", now.Add(-time.Hour))
	f.pull(t, audit.ArtifactServed, dave, "tok-2", "npm-a", "lodash", "4.17.20", old)
	f.pull(t, audit.ArtifactRefused, dave, "tok-2", "npm-a", "lodash", "4.17.20", old)
	p, err := f.pol.Propose(analyst, nil, block.ID)
	if err != nil {
		t.Fatal(err)
	}
	run, err := f.views.DryRun(ctx, p, now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ci-a tok-a 4.17.20 rule_block>no_findings", "dave tok-1 4.17.20 rule_block>no_findings"}
	if got := changes(run); !slices.Equal(got, want) || run.Total != 2 || run.Versions != 3 {
		t.Errorf("changes %q of %d consumer-packages and %d versions\nwant %q of 2 and 3", got, run.Total, run.Versions, want)
	}
	if n := run.Changed[report.EffectChange{Before: core.EffectBlock, After: core.EffectAllow}]; n != 2 || len(run.Changed) != 1 {
		t.Errorf("changed %v, want 2 from block to allow", run.Changed)
	}
}

// deadline is a context whose deadline passes when pass is called, in the middle of a walk, as
// a real deadline would, with no wait on the clock.
type deadline struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newDeadline() *deadline {
	return &deadline{Context: context.Background(), done: make(chan struct{})}
}

func (d *deadline) Done() <-chan struct{} { return d.done }

func (d *deadline) Err() error {
	select {
	case <-d.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (d *deadline) pass() { d.once.Do(func() { close(d.done) }) }

// TestDryRunDeadline: the deadline passes during the second chunk's findings lookup. The
// answer is not complete, and covers the consumer-packages decided before the deadline, with
// their changes only.
func TestDryRunDeadline(t *testing.T) {
	f := newFixture(t)
	f.traffic(t)
	day := now.Add(-24 * time.Hour)
	// Add enough distinct packages for dave so the walk spans two lookup chunks.
	for i := range 70 {
		f.pull(t, audit.ArtifactServed, dave, "tok-1", "npm-a", "pkg-"+string(rune('a'+i/26))+string(rune('a'+i%26)), "1.0.0", day)
	}
	ctx := newDeadline()
	// Stall during the second chunk's lookups (first chunk has <= 64 unique packages).
	f.src.stallAt, f.src.stall = f.src.lookups.Load()+65, ctx.pass
	run, err := f.views.DryRun(ctx, f.propose(t, core.Scope{Kind: core.ScopeEveryone}), now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ci-a tok-a 4.17.20 no_findings>rule_block",
		"dave tok-1 4.17.20 no_findings>rule_block",
		"dave tok-1 4.17.21 no_findings>rule_block",
	}
	if got := changes(run); run.Complete || run.Decided != 64 || run.Total != 76 || !slices.Equal(got, want) {
		t.Errorf("complete %v, %d of %d consumer-packages, changes %q; want incomplete, 64 of 76, %q",
			run.Complete, run.Decided, run.Total, got, want)
	}
}

// TestDryRunDecidesTheProposalsSnapshots: a rule that commits after the proposal was built, a
// block for everyone, shows up in neither side of the dry-run, so only dave's versions change.
func TestDryRunDecidesTheProposalsSnapshots(t *testing.T) {
	f := newFixture(t)
	f.traffic(t)
	p := f.propose(t, core.Scope{Kind: core.ScopeConsumer, ID: "dave"})
	if _, err := f.pol.PutRule(context.Background(), identity.Actor{ID: "root"}, core.Rule{Target: core.Target{Ecosystem: core.NPM,
		Name: core.NameMatch{Kind: core.NameAny}, Versions: core.VersionSet{All: true}}, Scope: core.Scope{Kind: core.ScopeEveryone}, Action: core.Block}); err != nil {
		t.Fatal(err)
	}
	run, err := f.views.DryRun(context.Background(), p, now)
	if err != nil {
		t.Fatal(err)
	}
	const blocked = "no_findings>rule_block"
	want := []string{"dave tok-1 4.17.20 " + blocked, "dave tok-1 4.17.21 " + blocked, "dave tok-2 4.17.20 " + blocked}
	if got := changes(run); !slices.Equal(got, want) {
		t.Errorf("changes %q\nwant %q", got, want)
	}
}

// TestDryRunCanceledReturnsError verifies that context cancellation after findings are fetched
// returns context.Canceled rather than a complete result.
func TestDryRunCanceledReturnsError(t *testing.T) {
	f := newFixture(t)
	f.traffic(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.src.hook = func(_ context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error, bool) {
		cancel()
		fs := core.FindingSet{Gen: 1, AsOf: now, ByVersion: make([]core.VersionFindings, len(vs))}
		for i := range vs {
			fs.ByVersion[i] = core.VersionFindings{State: core.Complete}
		}
		return fs, nil, true
	}
	_, err := f.views.DryRun(ctx, f.propose(t, core.Scope{Kind: core.ScopeEveryone}), now)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("DryRun after cancel = %v, want context.Canceled", err)
	}
}

// TestDryRunGenerationChangeRefetchesPackage verifies that when a package's findings generation
// advances between chunks, a consumer in the later chunk does not mix versions from old and new
// generations.
func TestDryRunGenerationChangeRefetchesPackage(t *testing.T) {
	f := newFixture(t)
	day := now.Add(-24 * time.Hour)
	// First chunk: dave tok-1 pulls shared@1.0.0, plus 65 filler packages so tok-2 falls in chunk 2.
	f.pull(t, audit.ArtifactServed, dave, "tok-1", "npm-a", "shared", "1.0.0", day)
	for i := range 65 {
		f.pull(t, audit.ArtifactServed, dave, "tok-1", "npm-a", "zpkg-"+string(rune('a'+i/26))+string(rune('a'+i%26)), "1.0.0", day)
	}
	// Second chunk: dave tok-2 pulls both shared@1.0.0 (cached from chunk 1) and shared@2.0.0 (new).
	f.pull(t, audit.ArtifactServed, dave, "tok-2", "npm-a", "shared", "1.0.0", day)
	f.pull(t, audit.ArtifactServed, dave, "tok-2", "npm-a", "shared", "2.0.0", day)

	var sharedCalls atomic.Int32
	f.src.hook = func(_ context.Context, pkg core.PackageRef, vs []core.VersionRef) (core.FindingSet, error, bool) {
		if pkg.Name != "shared" {
			return core.FindingSet{}, nil, false
		}
		n := sharedCalls.Add(1)
		if n == 1 {
			// Chunk 1: gen 1, clean.
			fs := core.FindingSet{Gen: 1, AsOf: now, ByVersion: make([]core.VersionFindings, len(vs))}
			for i := range vs {
				fs.ByVersion[i] = core.VersionFindings{State: core.Complete}
			}
			return fs, nil, true
		}
		// Chunk 2+: gen 2, shared@1.0.0 now has a critical vulnerability.
		fs := core.FindingSet{Gen: 2, AsOf: now.Add(time.Minute), ByVersion: make([]core.VersionFindings, len(vs))}
		for i, v := range vs {
			vf := core.VersionFindings{State: core.Complete}
			if v.Version == "1.0.0" {
				vf.Findings = []core.Finding{{ID: "GHSA-crit", Class: core.Vulnerability, Severity: core.SeverityCritical}}
			}
			fs.ByVersion[i] = vf
		}
		return fs, nil, true
	}
	// Propose allowing shared (would waive a critical block on shared@1.0.0 if gen 2 is seen!).
	rule := core.Rule{
		Target: core.Target{Ecosystem: core.NPM, Name: core.NameMatch{Kind: core.NameExact, Value: "shared"}, Versions: core.VersionSet{All: true}},
		Scope:  core.Scope{Kind: core.ScopeConsumer, ID: "dave"},
		Action: core.Allow,
	}
	p, err := f.pol.Propose(analyst, &rule, "")
	if err != nil {
		t.Fatal(err)
	}
	run, err := f.views.DryRun(context.Background(), p, now)
	if err != nil {
		t.Fatal(err)
	}
	// dave tok-2's shared@1.0.0 must be decided using gen 2 (severity_critical -> rule_allow), not stale gen 1 (no_findings).
	want := []string{"dave tok-2 1.0.0 severity_critical>rule_allow"}
	if got := changes(run); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q (shared calls: %d)", got, want, sharedCalls.Load())
	}
}

// TestDryRunHelmDoesNotShareStaleAsOfAcrossCredentials verifies that for scan-backed ecosystems
// (OCI and Helm), one credential's stale scan AsOf does not contaminate another credential's
// clean versions in DryRun.
func TestDryRunHelmDoesNotShareStaleAsOfAcrossCredentials(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, 30*time.Second)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	repos := map[core.RepoID]core.Ecosystem{"charts": core.Helm}
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"charts"}, PublicURL: "https://decant.example"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ids.CreateUser(ctx, identity.Actor{ID: "root"}, "dave", ""); err != nil {
		t.Fatal(err)
	}
	// Simulate scan.Source.Lookup: AsOf is the oldest revision across the requested digests.
	src := &countingFindings{hook: func(_ context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error, bool) {
		fs := core.FindingSet{Gen: 1, ByVersion: make([]core.VersionFindings, len(vs))}
		for i, v := range vs {
			at := now
			if v.Version == "2.0.0" {
				at = now.Add(-48 * time.Hour)
			}
			if fs.AsOf.IsZero() || at.Before(fs.AsOf) {
				fs.AsOf = at
			}
			fs.ByVersion[i] = core.VersionFindings{State: core.Complete}
		}
		return fs, nil, true
	}}
	pol, err := policy.New(ctx, db, rec, policy.Config{
		Repos:    repos,
		Findings: func(core.Ecosystem) findings.Source { return src },
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Fail-closed with 24h max data age so a 48h-old AsOf causes decideFindings to block as stale.
	st := policy.Defaults()
	st.FailureMode[core.Helm] = core.FailClosed
	st.MaxDataAge[core.Helm] = 24 * time.Hour
	if err := pol.PutSettings(ctx, analyst, pol.Current().Gen(), st); err != nil {
		t.Fatal(err)
	}
	views := report.New(db, ids, pol, repos)
	day := now.Add(-time.Hour)
	record := func(cred core.CredentialID, ver string) {
		ev := audit.Event{
			ID: audit.NewEventID(), At: day, Kind: audit.ArtifactServed, Repo: "charts",
			Consumer: core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: cred},
			Package:  core.PackageRef{Ecosystem: core.Helm, Name: "demo"}, Version: ver,
			Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"},
		}
		if _, err := rec.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	record("tok-1", "1.0.0") // clean, fresh scan
	record("tok-2", "2.0.0") // 48h-old scan

	rule := core.Rule{
		Target: core.Target{Ecosystem: core.Helm, Name: core.NameMatch{Kind: core.NameExact, Value: "demo"}, Versions: core.VersionSet{All: true}},
		Scope:  core.Scope{Kind: core.ScopeEveryone},
		Action: core.Block,
	}
	p, err := pol.Propose(analyst, &rule, "")
	if err != nil {
		t.Fatal(err)
	}
	run, err := views.DryRun(ctx, p, now)
	if err != nil {
		t.Fatal(err)
	}
	// tok-1 (fresh 1.0.0) must transition from allow -> block; tok-2 (stale 2.0.0) stays blocked.
	want := []string{"dave tok-1 1.0.0 no_findings>rule_block"}
	if got := changes(run); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
}
