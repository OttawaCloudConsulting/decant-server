// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// testBudget is generous because one commit's fsync has stalled for up to 5 s on the shared
// development Mac.
const testBudget = 30 * time.Second

var (
	admin = identity.Actor{ID: identity.AdminActor}
	start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ciA   = core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: "tok-a"}
	ciB   = core.Consumer{ID: "ci-b", Kind: core.ConsumerService, Credential: "tok-b"}
	pkg   = core.PackageRef{Ecosystem: core.NPM, Name: "left-pad"}

	malware = core.Finding{ID: "MAL-1", Class: core.Malware, Severity: core.SeverityUnrated}
	high    = core.Finding{ID: "GHSA-high", Class: core.Vulnerability, Severity: core.SeverityHigh}
	medium  = core.Finding{ID: "GHSA-medium", Class: core.Vulnerability, Severity: core.SeverityMedium}
	low     = core.Finding{ID: "GHSA-low", Class: core.Vulnerability, Severity: core.SeverityLow}
	unrated = core.Finding{ID: "GHSA-unrated", Class: core.Vulnerability, Severity: core.SeverityUnrated}
)

// fakeFindings answers every version with state and the findings listed for it.
type fakeFindings struct {
	state     core.DataState
	asOf      time.Time
	byVersion map[string][]core.Finding
}

func (f fakeFindings) Lookup(_ context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{Gen: 7, AsOf: f.asOf, ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i] = core.VersionFindings{State: cmpOr(f.state, core.Complete), Findings: f.byVersion[v.Version]}
	}
	return fs, nil
}

func cmpOr[T comparable](v, fallback T) T {
	var zero T
	if v == zero {
		return fallback
	}
	return v
}

// clock is the service's Now. Each call returns the time and then moves it on a second, so
// rules put one after another are created in order.
type clock struct{ t time.Time }

func (c *clock) now() time.Time {
	t := c.t
	c.t = c.t.Add(time.Second)
	return t
}

func newService(t testing.TB, src findings.Source) (*Service, *store.DB, *clock) {
	t.Helper()
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	c := &clock{start}
	s, err := New(ctx, db, rec, Config{
		Repos:    map[core.RepoID]core.Ecosystem{"npm-a": core.NPM, "npm-b": core.NPM, "pypi-a": core.PyPI},
		Findings: func(core.Ecosystem) findings.Source { return src },
		Now:      c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, db, c
}

func exact(name string) core.NameMatch { return core.NameMatch{Kind: core.NameExact, Value: name} }

var (
	allVersions = core.VersionSet{All: true}
	everyone    = core.Scope{Kind: core.ScopeEveryone}
)

func versions(vs ...string) core.VersionSet { return core.VersionSet{Exact: vs} }

func consumer(id string) core.Scope { return core.Scope{Kind: core.ScopeConsumer, ID: id} }

func rule(a core.Action, name core.NameMatch, vs core.VersionSet, scope core.Scope) core.Rule {
	return core.Rule{Target: core.Target{Ecosystem: core.NPM, Name: name, Versions: vs}, Scope: scope, Action: a}
}

// decide calls Decide, and DecideWith with the snapshot that Decide reads, and fails the test
// unless they answer alike: DecideWith is Decide against the snapshot that it is given (extension
// E11). Every test of Decide's steps decides through it.
func decide(t testing.TB, s *Service, q Query) (core.PackageDecisions, error) {
	t.Helper()
	ctx := context.Background()
	snap := s.Current()
	pd, err := s.Decide(ctx, q)
	with, errWith := s.DecideWith(ctx, snap, q)
	if !reflect.DeepEqual(pd, with) || fmt.Sprint(err) != fmt.Sprint(errWith) {
		t.Errorf("DecideWith with the current snapshot answered %+v, %v; Decide answered %+v, %v", with, errWith, pd, err)
	}
	return pd, err
}

// match is a RuleMatch with the rule named by its index in the case's rules.
type match struct {
	rule    int
	outcome core.MatchOutcome
	lostOn  core.Criterion
}

type want struct {
	effect   core.Effect
	basis    core.Basis
	reason   core.ReasonCode
	rule     int // index of the deciding rule, or -1
	data     core.DataState
	findings []string
	matched  []match
	// reportOnly expects Enforced to be false.
	reportOnly bool
}

func TestDecideSteps(t *testing.T) {
	failClosed := func(s *core.Settings) { s.FailureMode[""] = core.FailClosed }
	expiring := rule(core.Block, exact("left-pad"), allVersions, everyone)
	expiring.Expires = start.Add(time.Hour)
	rangeRule := rule(core.Block, exact("left-pad"), core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "2.0.0"}}}, everyone)
	hardRange := rule(core.BlockHard, exact("left-pad"), core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0-0", Fixed: "1.0.0-rc"}}}, everyone)
	six := core.PackageRef{Ecosystem: core.PyPI, Name: "six"}
	hardPyPI := rule(core.BlockHard, exact(six.Name), core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0", Fixed: "2.0"}}}, everyone)
	hardPyPI.Target.Ecosystem = core.PyPI

	tests := []struct {
		name     string
		settings func(*core.Settings)
		rules    []core.Rule
		findings fakeFindings
		consumer core.Consumer
		repo     core.RepoID
		pkg      core.PackageRef
		version  string
		at       time.Time
		want     want
	}{
		{
			name:     "a malware finding beats a narrower allow rule, which the trace shows as overridden",
			rules:    []core.Rule{rule(core.Allow, exact("left-pad"), versions("1.0.0"), consumer("ci-a"))},
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {malware}}},
			want: want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "malware", rule: -1, findings: []string{"MAL-1"},
				matched: []match{{0, core.Overridden, 0}}},
		},
		{
			name: "a block_hard rule beats a narrower allow rule",
			rules: []core.Rule{
				rule(core.BlockHard, exact("left-pad"), allVersions, everyone),
				rule(core.Allow, exact("left-pad"), versions("1.0.0"), consumer("ci-a")),
			},
			want: want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "rule_block_hard", rule: 0,
				matched: []match{{0, core.Won, 0}, {1, core.Overridden, 0}}},
		},
		{
			name:     "a vulnerability is a hard block when its class is in the hard-block set",
			settings: func(s *core.Settings) { s.HardBlockClasses = []core.FindingClass{core.Malware, core.Vulnerability} },
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {low}}},
			want:     want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "vulnerability", rule: -1, findings: []string{"GHSA-low"}},
		},
		{
			name:     "malware outside the hard-block set is judged by its severity",
			settings: func(s *core.Settings) { s.HardBlockClasses = nil },
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {malware}}},
			want:     want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "below_threshold", rule: -1, findings: []string{"MAL-1"}},
		},
		{
			name: "under the default precedence a more specific allow rule beats a broader block rule",
			rules: []core.Rule{
				rule(core.Block, exact("left-pad"), allVersions, everyone),
				rule(core.Allow, exact("left-pad"), versions("1.0.0"), everyone),
			},
			want: want{effect: core.EffectAllow, basis: core.ByRule, reason: "rule_allow", rule: 1,
				matched: []match{{1, core.Won, 0}, {0, core.Lost, core.MoreSpecificTarget}}},
		},
		{
			name: "with equal targets a rule scoped to the consumer beats one for everyone",
			rules: []core.Rule{
				rule(core.Block, exact("left-pad"), allVersions, everyone),
				rule(core.Allow, exact("left-pad"), allVersions, consumer("ci-a")),
			},
			want: want{effect: core.EffectAllow, basis: core.ByRule, reason: "rule_allow", rule: 1,
				matched: []match{{1, core.Won, 0}, {0, core.Lost, core.NarrowerScope}}},
		},
		{
			name: "with equal targets and scopes a block rule beats an allow rule",
			rules: []core.Rule{
				rule(core.Block, exact("left-pad"), allVersions, everyone),
				rule(core.Allow, exact("left-pad"), allVersions, everyone),
			},
			want: want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0,
				matched: []match{{0, core.Won, 0}, {1, core.Lost, core.BlockOverAllow}}},
		},
		{
			name:     "findings are filled in when an allow rule decides",
			rules:    []core.Rule{rule(core.Allow, exact("left-pad"), allVersions, everyone)},
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {high, medium}}},
			want: want{effect: core.EffectAllow, basis: core.ByRule, reason: "rule_allow", rule: 0, findings: []string{"GHSA-high", "GHSA-medium"},
				matched: []match{{0, core.Won, 0}}},
		},
		{
			name:     "under fail-closed an allow rule does not waive stale data",
			settings: failClosed,
			rules:    []core.Rule{rule(core.Allow, exact("left-pad"), allVersions, everyone)},
			findings: fakeFindings{state: core.Stale},
			want: want{effect: core.EffectBlock, basis: core.ByUnverified, reason: "unverified_stale", rule: -1, data: core.Stale,
				matched: []match{{0, core.Overridden, 0}}},
		},
		{
			name:     "under fail-open an allow rule on stale data passes through",
			rules:    []core.Rule{rule(core.Allow, exact("left-pad"), allVersions, everyone)},
			findings: fakeFindings{state: core.Stale},
			want: want{effect: core.EffectAllow, basis: core.ByUnverified, reason: "pass_through_stale", rule: 0, data: core.Stale,
				matched: []match{{0, core.Won, 0}}},
		},
		{
			name:     "a known block keeps its reason when the data is stale",
			findings: fakeFindings{state: core.Stale, byVersion: map[string][]core.Finding{"1.0.0": {high}}},
			want:     want{effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_high", rule: -1, data: core.Stale, findings: []string{"GHSA-high"}},
		},
		{
			name:     "a known block keeps its reason when the data is stale under fail-closed",
			settings: failClosed,
			findings: fakeFindings{state: core.Stale, byVersion: map[string][]core.Finding{"1.0.0": {high}}},
			want:     want{effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_high", rule: -1, data: core.Stale, findings: []string{"GHSA-high"}},
		},
		{
			name:     "under fail-closed data older than npm's own limit is refused",
			settings: func(s *core.Settings) { failClosed(s); s.MaxDataAge[core.NPM] = time.Hour },
			findings: fakeFindings{asOf: start.Add(-2 * time.Hour)},
			want:     want{effect: core.EffectBlock, basis: core.ByUnverified, reason: "unverified_stale", rule: -1, data: core.Stale},
		},
		{
			name: "under fail-closed npm's data within npm's limit is not stale under a shorter default or PyPI limit",
			settings: func(s *core.Settings) {
				failClosed(s)
				s.MaxDataAge[""], s.MaxDataAge[core.NPM], s.MaxDataAge[core.PyPI] = time.Hour, 3*time.Hour, time.Hour
			},
			findings: fakeFindings{asOf: start.Add(-2 * time.Hour)},
			want:     want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:     "a block rule keeps its reason when the source has never synced",
			rules:    []core.Rule{rule(core.Block, exact("left-pad"), allVersions, everyone)},
			findings: fakeFindings{state: core.Unavailable},
			want: want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0, data: core.Unavailable,
				matched: []match{{0, core.Won, 0}}},
		},
		{
			name:     "a medium finding warns on data that has never synced, as a pass-through",
			findings: fakeFindings{state: core.Unavailable, byVersion: map[string][]core.Finding{"1.0.0": {medium}}},
			want:     want{effect: core.EffectWarn, basis: core.ByUnverified, reason: "pass_through_unavailable", rule: -1, data: core.Unavailable, findings: []string{"GHSA-medium"}},
		},
		{
			name:     "with report-only on, a hard block is not enforced",
			settings: func(s *core.Settings) { s.ReportOnly = map[core.RepoID]bool{"npm-a": true} },
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {malware}}},
			want:     want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "malware", rule: -1, findings: []string{"MAL-1"}, reportOnly: true},
		},
		{
			name:  "a rule past Expires at Query.At does not match",
			rules: []core.Rule{expiring},
			at:    start.Add(time.Hour),
			want:  want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:  "a rule before Expires at Query.At matches",
			rules: []core.Rule{expiring},
			at:    start.Add(time.Hour - time.Nanosecond),
			want:  want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:     "a high finding blocks under the default thresholds",
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {low, high, medium}}},
			want:     want{effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_high", rule: -1, findings: []string{"GHSA-low", "GHSA-high", "GHSA-medium"}},
		},
		{
			name:     "a medium finding warns under the default thresholds",
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {medium, low}}},
			want:     want{effect: core.EffectWarn, basis: core.ByBaseline, reason: "severity_medium", rule: -1, findings: []string{"GHSA-medium", "GHSA-low"}},
		},
		{
			name:     "a medium finding blocks once block_at is medium",
			settings: func(s *core.Settings) { s.Thresholds[""] = core.Thresholds{BlockAt: core.SeverityMedium} },
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {medium}}},
			want:     want{effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_medium", rule: -1, findings: []string{"GHSA-medium"}},
		},
		{
			name: "an ecosystem's own thresholds replace the default entry",
			settings: func(s *core.Settings) {
				s.Thresholds[core.NPM] = core.Thresholds{BlockAt: core.SeverityLow}
			},
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {low}}},
			want:     want{effect: core.EffectBlock, basis: core.ByBaseline, reason: "severity_low", rule: -1, findings: []string{"GHSA-low"}},
		},
		{
			name:     "a low finding is below the default thresholds",
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {low}}},
			want:     want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "below_threshold", rule: -1, findings: []string{"GHSA-low"}},
		},
		{
			name:     "an unrated finding reaches no threshold by default",
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {unrated}}},
			want:     want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "below_threshold", rule: -1, findings: []string{"GHSA-unrated"}},
		},
		{
			name: "an unrated finding counts as unrated_as",
			settings: func(s *core.Settings) {
				s.Thresholds[""] = core.Thresholds{BlockAt: core.SeverityHigh, WarnAt: core.SeverityMedium, UnratedAs: core.SeverityMedium}
			},
			findings: fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {low, unrated}}},
			want:     want{effect: core.EffectWarn, basis: core.ByBaseline, reason: "severity_unrated", rule: -1, findings: []string{"GHSA-low", "GHSA-unrated"}},
		},
		{
			name:  "a rule scoped to ci-b does not match ci-a",
			rules: []core.Rule{rule(core.Block, exact("left-pad"), allVersions, consumer("ci-b"))},
			want:  want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:     "a rule scoped to ci-b matches ci-b",
			rules:    []core.Rule{rule(core.Block, exact("left-pad"), allVersions, consumer("ci-b"))},
			consumer: ciB,
			want:     want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:  "a rule scoped to a credential matches the token",
			rules: []core.Rule{rule(core.Block, exact("left-pad"), allVersions, core.Scope{Kind: core.ScopeCredential, ID: "tok-a"})},
			want:  want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name: "a rule for another repository does not match",
			rules: []core.Rule{func() core.Rule {
				r := rule(core.Block, exact("left-pad"), allVersions, everyone)
				r.Target.Repo = "npm-b"
				return r
			}()},
			want: want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:  "a prefix rule matches the names under it",
			rules: []core.Rule{rule(core.Block, core.NameMatch{Kind: core.NamePrefix, Value: "left-"}, allVersions, everyone)},
			want:  want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:    "a hard range blocks a hyphenated npm prerelease under fail-open",
			rules:   []core.Rule{hardRange},
			version: "1.0.0-alpha.-1",
			want:    want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "rule_block_hard", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:    "a hard range blocks a large numeric npm prerelease under fail-open",
			rules:   []core.Rule{hardRange},
			version: "1.0.0-9223372036854775808",
			want:    want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "rule_block_hard", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:    "a hard range allows a valid npm prerelease past its fixed bound",
			rules:   []core.Rule{hardRange},
			version: "1.0.0-rc.-1",
			want:    want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:    "a hard range blocks a PyPI release number above 2^64-1 under fail-open",
			rules:   []core.Rule{hardPyPI},
			repo:    "pypi-a",
			pkg:     six,
			version: "1.99999999999999999999",
			want:    want{effect: core.EffectBlock, basis: core.ByHardBlock, reason: "rule_block_hard", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:    "a hard range allows a PyPI release number above 2^64-1 past its fixed bound",
			rules:   []core.Rule{hardPyPI},
			repo:    "pypi-a",
			pkg:     six,
			version: "18446744073709551616.0",
			want:    want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:    "a hard range that cannot be compared with a malformed PyPI version makes it unparseable",
			rules:   []core.Rule{hardPyPI},
			repo:    "pypi-a",
			pkg:     six,
			version: "1.0-",
			want:    want{effect: core.EffectAllow, basis: core.ByUnverified, reason: "pass_through_unparseable", rule: -1, data: core.Unparseable},
		},
		{
			name:    "a range rule matches a version inside it",
			rules:   []core.Rule{rangeRule},
			version: "1.5.0",
			want:    want{effect: core.EffectBlock, basis: core.ByRule, reason: "rule_block", rule: 0, matched: []match{{0, core.Won, 0}}},
		},
		{
			name:    "a range rule does not match its fixed version",
			rules:   []core.Rule{rangeRule},
			version: "2.0.0",
			want:    want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
		{
			name:    "a range rule that cannot be compared with the version makes it unparseable",
			rules:   []core.Rule{rangeRule},
			version: "not-a-version",
			want:    want{effect: core.EffectAllow, basis: core.ByUnverified, reason: "pass_through_unparseable", rule: -1, data: core.Unparseable},
		},
		{
			name:     "under fail-closed a version that a range rule cannot be compared with is refused",
			settings: failClosed,
			rules:    []core.Rule{rangeRule},
			version:  "not-a-version",
			want:     want{effect: core.EffectBlock, basis: core.ByUnverified, reason: "unverified_unparseable", rule: -1, data: core.Unparseable},
		},
		{
			name:    "with no advisories and no rules for the package, a garbage version is complete: the fast path parses nothing",
			rules:   []core.Rule{func() core.Rule { r := rangeRule; r.Target.Name = exact("right-pad"); return r }()},
			version: "not-a-version",
			want:    want{effect: core.EffectAllow, basis: core.ByBaseline, reason: "no_findings", rule: -1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s, _, _ := newService(t, tt.findings)
			if tt.settings != nil {
				st := Defaults()
				tt.settings(&st)
				if err := s.PutSettings(ctx, admin, s.Current().Gen(), st); err != nil {
					t.Fatal(err)
				}
			}
			var ids []core.RuleID
			for _, r := range tt.rules {
				stored, err := s.PutRule(ctx, admin, r)
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, stored.ID)
			}
			version := cmpOr(tt.version, "1.0.0")
			c := tt.consumer
			if c.ID == "" {
				c = ciA
			}
			q := Query{Consumer: c, Repo: cmpOr(tt.repo, "npm-a"), Package: cmpOr(tt.pkg, pkg), Versions: []core.VersionRef{{Version: version}}, At: cmpOr(tt.at, start.Add(time.Minute))}
			pd, err := decide(t, s, q)
			if err != nil {
				t.Fatal(err)
			}
			if len(pd.Decisions) != 1 {
				t.Fatalf("got %d decisions, want 1", len(pd.Decisions))
			}
			d := pd.Decisions[0]
			w := tt.want
			wantRule := core.RuleID("")
			if w.rule >= 0 {
				wantRule = ids[w.rule]
			}
			if d.Version.Version != version || d.Effect != w.effect || d.Basis != w.basis || d.Reason != w.reason || d.Rule != wantRule ||
				d.Data != cmpOr(w.data, core.Complete) || d.Enforced == w.reportOnly {
				t.Errorf("decision %+v\nwant effect %v basis %v reason %q rule %q data %v enforced %v",
					d, w.effect, w.basis, w.reason, wantRule, cmpOr(w.data, core.Complete), !w.reportOnly)
			}
			var got []string
			for _, f := range d.Findings {
				got = append(got, f.ID)
			}
			if !slices.Equal(got, w.findings) {
				t.Errorf("findings %v, want %v", got, w.findings)
			}
			var wantMatched []core.RuleMatch
			for _, m := range w.matched {
				wantMatched = append(wantMatched, core.RuleMatch{Rule: ids[m.rule], Action: tt.rules[m.rule].Action, Outcome: m.outcome, LostOn: m.lostOn})
			}
			if !slices.Equal(d.Matched, wantMatched) {
				t.Errorf("matched %+v, want %+v", d.Matched, wantMatched)
			}
		})
	}
}

// TestPrecedencePermutations decides one fixed pair under every order of the four criteria. The
// allow rule names the package exactly and the block rule by prefix, so a more specific target
// picks the allow rule and block over allow picks the block rule. Both rules have the same scope
// and creation time, so the other two criteria tie and the decision falls through them.
func TestPrecedencePermutations(t *testing.T) {
	ctx := context.Background()
	s, _, c := newService(t, fakeFindings{})
	frozen := c.t
	allow, err := s.PutRule(ctx, admin, rule(core.Allow, exact("left-pad"), allVersions, everyone))
	if err != nil {
		t.Fatal(err)
	}
	c.t = frozen
	block, err := s.PutRule(ctx, admin, rule(core.Block, core.NameMatch{Kind: core.NamePrefix, Value: "left-"}, allVersions, everyone))
	if err != nil {
		t.Fatal(err)
	}
	if !allow.Created.Equal(block.Created) {
		t.Fatalf("the rules were created at %v and %v, want the same time", allow.Created, block.Created)
	}
	picks := map[core.Criterion]*core.Rule{core.MoreSpecificTarget: &allow, core.BlockOverAllow: &block}

	n := 0
	for p := range permutations(core.MoreSpecificTarget, core.NarrowerScope, core.BlockOverAllow, core.NewerRule) {
		n++
		var winner, loser *core.Rule
		var decisive core.Criterion
		for _, crit := range p {
			if w := picks[crit]; w != nil {
				winner, decisive = w, crit
				break
			}
		}
		loser = &allow
		if winner == &allow {
			loser = &block
		}
		st := Defaults()
		st.Precedence = core.Precedence(p)
		if err := s.PutSettings(ctx, admin, s.Current().Gen(), st); err != nil {
			t.Fatal(err)
		}
		pd, err := decide(t, s, Query{Consumer: ciA, Repo: "npm-a", Package: pkg, Versions: []core.VersionRef{{Version: "1.0.0"}}})
		if err != nil {
			t.Fatal(err)
		}
		d := pd.Decisions[0]
		want := []core.RuleMatch{
			{Rule: winner.ID, Action: winner.Action, Outcome: core.Won},
			{Rule: loser.ID, Action: loser.Action, Outcome: core.Lost, LostOn: decisive},
		}
		if d.Rule != winner.ID || d.Basis != core.ByRule || !slices.Equal(d.Matched, want) {
			t.Errorf("precedence %v: rule %s, basis %v, matched %+v; want %s winning on %v", p, d.Rule, d.Basis, d.Matched, winner.ID, decisive)
		}
	}
	if n != 24 {
		t.Errorf("tried %d orders, want 24", n)
	}
}

func permutations[T any](cs ...T) func(yield func([4]T) bool) {
	return func(yield func([4]T) bool) {
		var p [4]T
		var rec func(i int, rest []T) bool
		rec = func(i int, rest []T) bool {
			if len(rest) == 0 {
				return yield(p)
			}
			for j, c := range rest {
				p[i] = c
				if !rec(i+1, slices.Concat(rest[:j], rest[j+1:])) {
					return false
				}
			}
			return true
		}
		rec(0, cs)
	}
}

// TestDecideShares checks that versions with the same inputs share one decision's slices, and
// that every decision names its own version.
func TestDecideShares(t *testing.T) {
	ctx := context.Background()
	src := fakeFindings{byVersion: map[string][]core.Finding{}}
	shared := []core.Finding{medium}
	for _, v := range []string{"1.0.0", "1.0.1", "1.0.2"} {
		src.byVersion[v] = shared
	}
	s, _, _ := newService(t, src)
	if _, err := s.PutRule(ctx, admin, rule(core.Allow, exact("left-pad"), versions("1.0.0", "1.0.1"), everyone)); err != nil {
		t.Fatal(err)
	}
	var vs []core.VersionRef
	for _, v := range []string{"1.0.0", "1.0.1", "1.0.2", "2.0.0"} {
		vs = append(vs, core.VersionRef{Version: v})
	}
	pd, err := decide(t, s, Query{Consumer: ciA, Repo: "npm-a", Package: pkg, Versions: vs})
	if err != nil {
		t.Fatal(err)
	}
	var effects []core.Effect
	for i, d := range pd.Decisions {
		if d.Version != vs[i] {
			t.Errorf("decision %d names %v, want %v", i, d.Version, vs[i])
		}
		effects = append(effects, d.Effect)
	}
	if want := []core.Effect{core.EffectAllow, core.EffectAllow, core.EffectWarn, core.EffectAllow}; !slices.Equal(effects, want) {
		t.Errorf("effects %v, want %v", effects, want)
	}
	d0, d1 := pd.Decisions[0], pd.Decisions[1]
	if &d0.Matched[0] != &d1.Matched[0] || &d0.Findings[0] != &d1.Findings[0] {
		t.Error("1.0.0 and 1.0.1 have the same findings and rules but do not share their slices")
	}
	if pd.PolicyGen != s.Current().Gen() || pd.FindingsGen != 7 {
		t.Errorf("generations %d and %d, want %d and 7", pd.PolicyGen, pd.FindingsGen, s.Current().Gen())
	}
}

// TestDecideTellsPrefixSlicesApart gives two versions findings slices that start at the same
// element and differ in length.
func TestDecideTellsPrefixSlicesApart(t *testing.T) {
	all := []core.Finding{low, malware}
	s, _, _ := newService(t, fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": all[:1], "1.0.1": all}})
	pd, err := decide(t, s, Query{Consumer: ciA, Repo: "npm-a", Package: pkg,
		Versions: []core.VersionRef{{Version: "1.0.0"}, {Version: "1.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if a, b := pd.Decisions[0], pd.Decisions[1]; a.Reason != "below_threshold" || b.Reason != "malware" || len(b.Findings) != 2 {
		t.Errorf("decisions %+v and %+v, want below_threshold with one finding and malware with two", a, b)
	}
}

// A source that judged freshness with a longer MaxDataAge than the snapshot Decide uses, as
// when PutSettings shortens it between the two, still gets Stale from this snapshot's limit.
func TestDecideJudgesAgeWithItsOwnSnapshot(t *testing.T) {
	src := fakeFindings{asOf: start.Add(-2 * time.Hour), byVersion: map[string][]core.Finding{"1.0.0": {medium}}}
	s, _, _ := newService(t, src)
	st := Defaults()
	st.FailureMode[""] = core.FailClosed
	st.MaxDataAge[core.NPM] = time.Hour
	if err := s.PutSettings(context.Background(), admin, s.Current().Gen(), st); err != nil {
		t.Fatal(err)
	}
	pd, err := decide(t, s, Query{Consumer: ciA, Repo: "npm-a", Package: pkg, Versions: []core.VersionRef{{Version: "1.0.0"}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := pd.Decisions[0]; d.Data != core.Stale || !d.Withhold() {
		t.Errorf("decision %+v, want Stale and withheld under fail-closed", d)
	}
}

// byEcosystem answers each ecosystem's lookups from that ecosystem's source.
type byEcosystem map[core.Ecosystem]fakeFindings

func (b byEcosystem) Lookup(ctx context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	return b[p.Ecosystem].Lookup(ctx, p, vs)
}

// Each ecosystem's data is judged against that ecosystem's own max_data_age. npm's data is 3
// days old under a 4-day limit, and PyPI's is 1 hour old under a 30-minute limit, so no single
// limit gives both their answers.
func TestDecideJudgesEachEcosystemAgainstItsOwnDataAge(t *testing.T) {
	s, _, _ := newService(t, byEcosystem{
		core.NPM:  {asOf: start.Add(-72 * time.Hour)},
		core.PyPI: {asOf: start.Add(-time.Hour)},
	})
	var st SettingsJSON
	doc := `{"hard_block_classes":["malware"],"thresholds":{"":{"block_at":"high","warn_at":"medium"}},` +
		`"precedence":["more_specific_target","narrower_scope","block_over_allow","newer_rule"],` +
		`"failure_mode":{"":"fail_open"},"max_data_age":{"":"24h","npm":"96h","pypi":"30m"},"report_only":{}}`
	// A refused document leaves the default settings, so the decisions below still show which
	// limit judged each ecosystem.
	if err := json.Unmarshal([]byte(doc), &st); err != nil {
		t.Errorf("settings with an age per ecosystem: %v", err)
	} else if err := s.PutSettings(context.Background(), admin, s.Current().Gen(), core.Settings(st)); err != nil {
		t.Fatal(err)
	}
	if d := decideOne(t, s, "npm-a", pkg, "1.0.0"); d.Data != core.Complete || d.Reason != "no_findings" {
		t.Errorf("npm data 3 days old under a 4-day limit: %s data, %s; want complete data, no_findings", stateNames[d.Data], d.Reason)
	}
	six := core.PackageRef{Ecosystem: core.PyPI, Name: "six"}
	if d := decideOne(t, s, "pypi-a", six, "1.16.0"); d.Data != core.Stale || d.Reason != "pass_through_stale" {
		t.Errorf("PyPI data 1 hour old under a 30-minute limit: %s data, %s; want stale data, pass_through_stale", stateNames[d.Data], d.Reason)
	}
}

func TestDecideRejectsAnUnknownRepository(t *testing.T) {
	s, _, _ := newService(t, fakeFindings{})
	for _, q := range []Query{
		{Repo: "npm-c", Package: pkg},
		{Repo: "npm-a", Package: core.PackageRef{Ecosystem: "pypi", Name: "requests"}},
	} {
		if _, err := decide(t, s, q); err == nil {
			t.Errorf("Decide(%+v) succeeded, want an error", q)
		}
	}
}

func decideOne(t *testing.T, s *Service, repo core.RepoID, p core.PackageRef, version string) core.Decision {
	t.Helper()
	pd, err := decide(t, s, Query{Consumer: ciA, Repo: repo, Package: p, Versions: []core.VersionRef{{Version: version}}})
	if err != nil {
		t.Fatal(err)
	}
	return pd.Decisions[0]
}

func TestExactVersions(t *testing.T) {
	six := core.PackageRef{Ecosystem: core.PyPI, Name: "six"}
	tests := []struct {
		name    string
		repo    core.RepoID
		pkg     core.PackageRef
		exact   []string
		version string
		block   bool
	}{
		{"PEP 440 calls 1.16 and 1.16.0 equal", "pypi-a", six, []string{"1.16"}, "1.16.0", true},
		{"1.16 does not hold 1.16.1", "pypi-a", six, []string{"1.16"}, "1.16.1", false},
		{"an equal version is found in a list given out of order", "pypi-a", six, []string{"2.0", "3.0", "1.16"}, "1.16.0.0", true},
		{"node-semver calls v1.0.0 and 1.0.0 equal", "npm-a", pkg, []string{"v1.0.0"}, "1.0.0", true},
		{"a version that does not parse is held only by its own string", "npm-a", pkg, []string{"1.0.0"}, "not-a-version", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _, _ := newService(t, fakeFindings{})
			r := rule(core.Block, exact(tt.pkg.Name), versions(tt.exact...), everyone)
			r.Target.Ecosystem = tt.pkg.Ecosystem
			stored, err := s.PutRule(context.Background(), admin, r)
			if err != nil {
				t.Fatal(err)
			}
			d := decideOne(t, s, tt.repo, tt.pkg, tt.version)
			want := core.EffectAllow
			if tt.block {
				want = core.EffectBlock
			}
			if d.Effect != want || (d.Rule == stored.ID) != tt.block || d.Data != core.Complete {
				t.Errorf("a block rule for %s %v decides %s as %s by %s with %s data, want %s with complete data",
					tt.pkg.Name, tt.exact, tt.version, effectNames[d.Effect], basisNames[d.Basis], stateNames[d.Data], effectNames[want])
			}
		})
	}
}

// cycleComparer orders a < b < c < a, a cycle that no sort can honour, as Maven's
// ComparableVersion 3.10.2 orders 2.2.1.0-RC1 < 2.2.1 < 2.2.1.QA-10278 < 2.2.1.0-RC1. It calls a2
// equal to a, and orders d above the other three.
type cycleComparer struct{}

type cycleVersion string

var cycleRanks = map[cycleVersion]int{"a": 0, "a2": 0, "b": 1, "c": 2, "d": 3}

func (cycleComparer) Parse(s string) (vercmp.Version, error) {
	if _, ok := cycleRanks[cycleVersion(s)]; !ok {
		return nil, vercmp.ErrInvalid
	}
	return cycleVersion(s), nil
}

func (v cycleVersion) String() string { return string(v) }

func (v cycleVersion) Compare(other vercmp.Version) (int, error) {
	w, ok := other.(cycleVersion)
	if !ok {
		return 0, vercmp.ErrIncomparable
	}
	x, y := cycleRanks[v], cycleRanks[w]
	switch {
	case x == y:
		return 0, nil
	case x == 3 || y == 3:
		return cmp.Compare(x, y), nil
	case (x+1)%3 == y:
		return -1, nil
	}
	return 1, nil
}

// TestExactVersionsUnderACycle lists a, b, c and d in every order. The rule must block a2,
// which the comparer calls equal to a, whatever the order.
func TestExactVersionsUnderACycle(t *testing.T) {
	const eco core.Ecosystem = "cycle"
	comparerFor = func(e core.Ecosystem) (vercmp.Comparer, bool) {
		if e == eco {
			return cycleComparer{}, true
		}
		return vercmp.For(e)
	}
	t.Cleanup(func() { comparerFor = vercmp.For })

	p := core.PackageRef{Ecosystem: eco, Name: "p"}
	fs := core.FindingSet{ByVersion: []core.VersionFindings{{State: core.Complete}}}
	var missed []string
	n := 0
	for order := range permutations("a", "b", "c", "d") {
		n++
		r := core.Rule{ID: "block-cycle", Target: core.Target{Ecosystem: eco, Name: exact(p.Name), Versions: versions(order[:]...)},
			Scope: everyone, Action: core.Block}
		snap, err := newSnapshot(1, Defaults(), []core.Rule{r})
		if err != nil {
			t.Fatal(err)
		}
		pd := snap.decide(Query{Consumer: ciA, Repo: "cycle-a", Package: p, Versions: []core.VersionRef{{Version: "a2"}}}, fs)
		if d := pd.Decisions[0]; d.Effect != core.EffectBlock || d.Rule != r.ID {
			missed = append(missed, strings.Join(order[:], " "))
		}
	}
	if n != 24 {
		t.Errorf("tried %d orders, want 24", n)
	}
	if len(missed) > 0 {
		t.Errorf("a block rule missed a2 in %d of 24 orders: %s", len(missed), strings.Join(missed, "; "))
	}
}

func TestDecideManyMatchesDecide(t *testing.T) {
	s, _, _ := newService(t, fakeFindings{asOf: start.Add(-30 * 24 * time.Hour), byVersion: map[string][]core.Finding{"1.0.0": {high}}})
	qs := []Query{
		{Repo: "npm-a", Consumer: ciA, Package: pkg, Versions: []core.VersionRef{{Version: "1.0.0"}}},
		{Repo: "pypi-a", Consumer: ciB, Package: core.PackageRef{Ecosystem: core.PyPI, Name: "pip"}, Versions: []core.VersionRef{{Version: "2.0.0"}}},
		{Repo: "npm-b", Consumer: ciB, Package: pkg, Versions: []core.VersionRef{{Version: "2.0.0"}, {Version: "1.0.0"}}, At: start},
	}
	got, err := s.DecideMany(t.Context(), qs)
	if err != nil {
		t.Fatal(err)
	}
	if !qs[0].At.IsZero() || len(got) != len(qs) {
		t.Fatal("DecideMany changed its input or returned the wrong number of answers")
	}
	for i, q := range qs {
		want, err := s.Decide(t.Context(), q)
		if err != nil || !reflect.DeepEqual(got[i], want) {
			t.Fatalf("query %d: got %+v, want %+v, %v", i, got[i], want, err)
		}
	}
}

func TestAnonymousConsumerScopedExactRuleMatches(t *testing.T) {
	r := core.Rule{
		ID:     "r-anon",
		Target: core.Target{Ecosystem: core.NPM, Name: core.NameMatch{Kind: core.NameExact, Value: pkg.Name}, Versions: core.VersionSet{All: true}},
		Scope:  core.Scope{Kind: core.ScopeConsumer, ID: string(core.AnonymousID)},
		Action: core.Block,
	}
	snap, err := newSnapshot(1, Defaults(), []core.Rule{r})
	if err != nil {
		t.Fatal(err)
	}
	anon := core.Consumer{Kind: core.ConsumerAnonymous, ID: core.AnonymousID}
	fs := core.FindingSet{ByVersion: []core.VersionFindings{{State: core.Complete}}}
	pd := snap.decide(Query{Consumer: anon, Repo: "npm-a", Package: pkg, Versions: []core.VersionRef{{Version: "4.17.21"}}}, fs)
	if d := pd.Decisions[0]; d.Effect != core.EffectBlock || d.Rule != r.ID {
		t.Errorf("anonymous consumer got %+v, want block by %s", d, r.ID)
	}
}
