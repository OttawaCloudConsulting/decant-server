// SPDX-License-Identifier: AGPL-3.0-or-later

package report_test

import (
	"context"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidctest"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// now is the clock of every test here, and of policy.
var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// countingFindings answers every version with no finding, Complete, and counts the lookups.
// When stallAt is set, lookup number stallAt and every later one call stall, then wait for their
// context to end.
type countingFindings struct {
	lookups atomic.Int64
	stallAt int64
	stall   func()
	hook    func(ctx context.Context, pkg core.PackageRef, vs []core.VersionRef) (core.FindingSet, error, bool)
}

func (f *countingFindings) Lookup(ctx context.Context, pkg core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	if f.hook != nil {
		if fs, err, ok := f.hook(ctx, pkg, vs); ok {
			return fs, err
		}
	}
	if n := f.lookups.Add(1); f.stallAt > 0 && n >= f.stallAt {
		f.stall()
		<-ctx.Done()
		return core.FindingSet{}, ctx.Err()
	}
	fs := core.FindingSet{Gen: 1, AsOf: now, ByVersion: make([]core.VersionFindings, len(vs))}
	for i := range vs {
		fs.ByVersion[i] = core.VersionFindings{State: core.Complete}
	}
	return fs, nil
}

type fixture struct {
	views *report.Service
	rec   *audit.Writer
	src   *countingFindings
	db    *store.DB
	pol   *policy.Service
	ids   *identity.Service
	// dex is the provider dex1, which identity has discovered.
	dex *oidctest.Provider
	// clock is policy's clock, now until a test moves it.
	clock *time.Time
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	db := storetest.Open(t, 30*time.Second)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	repos := map[core.RepoID]core.Ecosystem{"npm-a": core.NPM, "pypi-a": core.PyPI}
	dex := oidctest.New(t, time.Now)
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: []core.RepoID{"npm-a", "pypi-a"}, PublicURL: "https://decant.example",
		Providers: []identity.ProviderConfig{{ID: "dex1", Issuer: dex.Issuer, ClientID: oidctest.ClientID, ClientSecret: dex.Secret,
			UsernameClaim: "preferred_username", GroupsClaim: "groups", MaxSignInAge: time.Hour}}})
	if err != nil {
		t.Fatal(err)
	}
	ids.RunDiscovery(ctx)
	if _, err := ids.CreateUser(ctx, identity.Actor{ID: "root"}, "dave", ""); err != nil {
		t.Fatal(err)
	}
	src := &countingFindings{}
	clock := now
	pol, err := policy.New(ctx, db, rec, policy.Config{Repos: repos, Findings: func(core.Ecosystem) findings.Source { return src }, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	return fixture{report.New(db, ids, pol, repos), rec, src, db, pol, ids, dex, &clock}
}

func (f fixture) served(t *testing.T, cred core.CredentialID, name, version string, at time.Time) {
	t.Helper()
	ev := audit.Event{ID: audit.NewEventID(), At: at, Kind: audit.ArtifactServed, Repo: "npm-a",
		Consumer: core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: cred},
		Package:  core.PackageRef{Ecosystem: core.NPM, Name: name}, Version: version,
		Decision: audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"}}
	if _, err := f.rec.Record(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
}

// TestPulledWindow: the view holds a version last served at the window's start, and not one
// served a nanosecond before it. It decides each package once for each credential.
func TestPulledWindow(t *testing.T) {
	f := newFixture(t)
	start := now.Add(-report.PulledWindow)
	f.served(t, "tok-1", "lodash", "4.17.20", start)
	f.served(t, "tok-1", "lodash", "4.17.21", now)
	f.served(t, "tok-2", "lodash", "4.17.21", now)
	f.served(t, "tok-1", "semver", "7.6.0", now.Add(-time.Hour))
	f.served(t, "tok-1", "debug", "4.3.7", start.Add(-time.Nanosecond))
	rep, err := f.views.Pulled(context.Background(), "dave", now)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, v := range rep.Versions {
		got = append(got, string(v.Credential)+" "+v.Package.Name+" "+v.Decision.Version.Version)
	}
	want := []string{"tok-1 lodash 4.17.20", "tok-1 lodash 4.17.21", "tok-2 lodash 4.17.21", "tok-1 semver 7.6.0"}
	if !slices.Equal(got, want) {
		t.Errorf("versions %v, want %v", got, want)
	}
	if n := f.src.lookups.Load(); n != 3 {
		t.Errorf("%d lookups, want 3: lodash for each token and semver", n)
	}
}

func TestHelmReportsUseLastServedCoverage(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	digest := func(n int) string { return fmt.Sprintf("sha256:%064x", n) }
	clean, affected, image := digest(1), digest(2), digest(3)
	scanner := &severityFindings{found: map[string][]core.Finding{
		"demo@" + image: {{ID: "CVE-2026-1234", Severity: core.SeverityHigh}},
	}}
	coverage, err := findings.NewCoverage(ctx, f.db, scanner)
	if err != nil {
		t.Fatal(err)
	}
	if err := coverage.Track(ctx, clean, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := coverage.Track(ctx, affected, []string{image}, false); err != nil {
		t.Fatal(err)
	}
	prev := findings.For(core.Helm)
	findings.Register(core.Helm, coverage)
	t.Cleanup(func() { findings.Register(core.Helm, prev) })
	repos := map[core.RepoID]core.Ecosystem{"charts": core.Helm}
	pol, err := policy.New(ctx, f.db, f.rec, policy.Config{Repos: repos, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	views := report.New(f.db, f.ids, pol, repos)
	record := func(cred core.CredentialID, kind audit.Kind, at time.Time, digest string) {
		t.Helper()
		ev := audit.Event{At: at, Kind: kind, Repo: "charts",
			Consumer: core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: cred},
			Package:  core.PackageRef{Ecosystem: core.Helm, Name: "demo"}, Version: "1.0.0",
			Detail: []byte(fmt.Sprintf(`{"coverage_digest":%q}`, digest))}
		if _, err := f.rec.Record(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	at := now.Add(-time.Hour)
	record("tok-2", audit.ArtifactServed, at.Add(-time.Hour), clean)
	record("tok-1", audit.ArtifactServed, at, clean)
	record("tok-2", audit.ArtifactServed, at, affected)
	record("tok-2", audit.ArtifactRefused, at, clean)

	rep, err := views.Pulled(ctx, "dave", now)
	if err != nil {
		t.Fatal(err)
	}
	byToken := map[core.CredentialID]report.Version{}
	for _, v := range rep.Versions {
		byToken[v.Credential] = v
	}
	if len(rep.Versions) != 2 || byToken["tok-1"].Decision.Version.Digest != clean ||
		byToken["tok-2"].Decision.Version.Digest != affected || byToken["tok-2"].Severity() != core.SeverityHigh {
		t.Errorf("pulled versions = %+v, want clean tok-1 and affected tok-2", rep.Versions)
	}
	impact, err := views.Impact(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if impact.Versions != 1 || impact.Incomplete != 0 || impact.Severities[core.SeverityHigh] != 1 {
		t.Errorf("impact = %+v, want one affected chart", impact)
	}

	record("tok-3", audit.ArtifactRefused, at, clean)
	record("tok-4", audit.ArtifactServed, now.Add(-31*24*time.Hour), affected)
	record("tok-4", audit.ArtifactRefused, at, clean)
	settings := policy.Defaults()
	settings.FailureMode[core.Helm] = core.FailClosed
	if err := pol.PutSettings(ctx, analyst, pol.Current().Gen(), settings); err != nil {
		t.Fatal(err)
	}
	proposal, err := pol.Propose(analyst, &core.Rule{
		Target: core.Target{Ecosystem: core.Helm, Name: core.NameMatch{Kind: core.NameExact, Value: "demo"},
			Versions: core.VersionSet{All: true}},
		Scope: core.Scope{Kind: core.ScopeEveryone}, Action: core.Block,
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	run, err := views.DryRun(ctx, proposal, now)
	if err != nil {
		t.Fatal(err)
	}
	var changed []core.CredentialID
	for _, change := range run.Changes {
		changed = append(changed, change.Consumer.Credential)
	}
	if run.Changed[report.EffectChange{Before: core.EffectAllow, After: core.EffectBlock}] != 3 ||
		!slices.Equal(changed, []core.CredentialID{"tok-1", "tok-3", "tok-4"}) {
		t.Errorf("dry-run changes = %v for %v, want allow to block for each clean chart", run.Changed, changed)
	}
}

// TestCheckDecidesEachPackageOnce: the versions of one package, however many entries name them,
// take one Decide.
func TestCheckDecidesEachPackageOnce(t *testing.T) {
	f := newFixture(t)
	file := lockfile.File{Entries: []lockfile.Entry{
		{Where: "a", Ecosystem: core.NPM, Name: "lodash", Version: "4.17.20"},
		{Where: "b", Ecosystem: core.NPM, Name: "lodash", Version: "4.17.21"},
		{Where: "c", Ecosystem: core.NPM, Name: "lodash", Version: "4.17.20"},
		{Where: "d", Ecosystem: core.PyPI, Name: "Six", Version: "1.16.0"},
	}}
	rep, err := f.views.Check(context.Background(), "dave", file, []core.RepoID{"npm-a", "pypi-a"})
	if err != nil {
		t.Fatal(err)
	}
	if n := f.src.lookups.Load(); n != 2 {
		t.Errorf("%d lookups, want 2", n)
	}
	if len(rep.Versions) != 3 || !slices.Equal(rep.Versions[0].Entries, []string{"a", "c"}) || rep.Versions[2].Package.Name != "six" {
		t.Errorf("versions %+v", rep.Versions)
	}
	if rep.Consumer.ID != "dave" || rep.Consumer.Kind != core.ConsumerUser || rep.Consumer.Credential != "" {
		t.Errorf("consumer %+v, want dave with no credential", rep.Consumer)
	}
}
