// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func count(t *testing.T, db *store.DB, query string, args ...any) int {
	t.Helper()
	var n int
	err := db.Read(context.Background(), func(tx store.Tx) error { return tx.QueryRow(query, args...).Scan(&n) })
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPutRuleRejects(t *testing.T) {
	s, db, _ := newService(t, fakeFindings{})
	ok := rule(core.Block, exact("left-pad"), allVersions, everyone)
	tests := []struct {
		name string
		edit func(*core.Rule)
	}{
		{"a zero scope kind", func(r *core.Rule) { r.Scope.Kind = 0 }},
		{"a zero action", func(r *core.Rule) { r.Action = 0 }},
		{"a zero name kind", func(r *core.Rule) { r.Target.Name.Kind = 0 }},
		{"an unknown action", func(r *core.Rule) { r.Action = 9 }},
		{"a consumer scope with no id", func(r *core.Rule) { r.Scope = core.Scope{Kind: core.ScopeConsumer} }},
		{"an everyone scope with an id", func(r *core.Rule) { r.Scope.ID = "ci-a" }},
		{"an exact name with no value", func(r *core.Rule) { r.Target.Name.Value = "" }},
		{"an any name with a value", func(r *core.Rule) { r.Target.Name.Kind = core.NameAny }},
		{"an unknown repository", func(r *core.Rule) { r.Target.Repo = "npm-c" }},
		{"an ecosystem with no repository", func(r *core.Rule) { r.Target.Ecosystem = "maven" }},
		{"no versions", func(r *core.Rule) { r.Target.Versions = core.VersionSet{} }},
		{"all and a list", func(r *core.Rule) { r.Target.Versions.Exact = []string{"1.0.0"} }},
		{"a version that does not parse", func(r *core.Rule) { r.Target.Versions = versions("1.0") }},
		{"a range bound that does not parse", func(r *core.Rule) {
			r.Target.Versions = core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0.0", Fixed: "13.0"}}}
		}},
		{"a range with fixed and last_affected", func(r *core.Rule) {
			r.Target.Versions = core.VersionSet{Ranges: []core.VersionRange{{Fixed: "2.0.0", LastAffected: "1.9.0"}}}
		}},
		{"a range with no bound", func(r *core.Rule) { r.Target.Versions = core.VersionSet{Ranges: []core.VersionRange{{}}} }},
		{"a version list with no ecosystem", func(r *core.Rule) { r.Target.Ecosystem = ""; r.Target.Versions = versions("1.0.0") }},
		{"an expiry in the past", func(r *core.Rule) { r.Expires = start.Add(-time.Hour) }},
		{"an id", func(r *core.Rule) { r.ID = "mine" }},
		{"an author", func(r *core.Rule) { r.Author = "someone" }},
	}
	for _, tt := range tests {
		r := ok
		tt.edit(&r)
		if _, err := s.PutRule(context.Background(), admin, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutRule with %s: %v, want ErrInvalid", tt.name, err)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM policy_rule`); n != 0 || s.Current().Gen() != 0 {
		t.Errorf("after only rejected rules: %d rows at generation %d, want none at 0", n, s.Current().Gen())
	}
	if _, err := s.PutRule(context.Background(), admin, ok); err != nil {
		t.Errorf("PutRule with the unedited rule: %v", err)
	}
}

func prefix(v string) core.NameMatch { return core.NameMatch{Kind: core.NamePrefix, Value: v} }

func blockRule(eco core.Ecosystem, repo core.RepoID, name core.NameMatch) core.Rule {
	r := rule(core.Block, name, allVersions, everyone)
	r.Target.Ecosystem, r.Target.Repo = eco, repo
	return r
}

func TestPyPIRuleNames(t *testing.T) {
	tests := []struct {
		rule    core.Rule
		wantErr string
		meant   string
	}{
		{blockRule(core.PyPI, "", exact("PyYAML")), `use "pyyaml"`, "pyyaml"},
		{blockRule("", "pypi-a", exact("PyYAML")), `use "pyyaml"`, "pyyaml"},
		{blockRule(core.PyPI, "", exact("oslo.concurrency")), `use "oslo-concurrency"`, "oslo-concurrency"},
		{blockRule(core.PyPI, "", prefix("Django-")), `use "django-"`, "django-filter"},
		{blockRule(core.PyPI, "", exact("\u212aeras")), "not ASCII", "keras"},
	}
	for _, tt := range tests {
		s, _, _ := newService(t, fakeFindings{})
		if _, err := s.PutRule(context.Background(), admin, tt.rule); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.wantErr) {
			d := decideOne(t, s, "pypi-a", core.PackageRef{Ecosystem: core.PyPI, Name: tt.meant}, "6.0.2")
			t.Errorf("PutRule for %q on PyPI: %v, and Decide for %s 6.0.2 then gives %s by %s; want ErrInvalid containing %s",
				tt.rule.Target.Name.Value, err, tt.meant, effectNames[d.Effect], basisNames[d.Basis], tt.wantErr)
		}
	}
}

func TestRuleNamesAsWritten(t *testing.T) {
	tests := []struct {
		name           string
		rule           core.Rule
		repo           core.RepoID
		blocks, passes string
	}{
		{"pyyaml for PyPI", blockRule(core.PyPI, "", exact("pyyaml")), "pypi-a", "pyyaml", ""},
		{"the prefix django- for PyPI", blockRule(core.PyPI, "", prefix("django-")), "pypi-a", "django-filter", "django"},
		{"PyYAML with no ecosystem matches no PyPI package", blockRule("", "", exact("PyYAML")), "pypi-a", "", "pyyaml"},
		{"JSONStream for npm", blockRule(core.NPM, "", exact("JSONStream")), "npm-a", "JSONStream", "jsonstream"},
		{"JSONStream with no ecosystem", blockRule("", "", exact("JSONStream")), "npm-a", "JSONStream", "jsonstream"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _, _ := newService(t, fakeFindings{})
			stored, err := s.PutRule(context.Background(), admin, tt.rule)
			if err != nil {
				t.Fatal(err)
			}
			for name, block := range map[string]bool{tt.blocks: true, tt.passes: false} {
				if name == "" {
					continue
				}
				d := decideOne(t, s, tt.repo, core.PackageRef{Ecosystem: s.cfg.Repos[tt.repo], Name: name}, "1.0.0")
				if (d.Effect == core.EffectBlock && d.Rule == stored.ID) != block {
					t.Errorf("Decide for %s: %s by rule %q, want blocked by the rule %v", name, effectNames[d.Effect], d.Rule, block)
				}
			}
		})
	}
}

// TestCheckNameReadsTheNameRule registers an ecosystem whose names are lower case, as a new
// ecosystem registers its name rule, and expects CheckName to hold names to that rule.
func TestCheckNameReadsTheNameRule(t *testing.T) {
	const eco core.Ecosystem = "lowercase-test"
	core.NameRules[eco] = core.NameRule{Normalize: strings.ToLower}
	t.Cleanup(func() { delete(core.NameRules, eco) })
	if err := CheckName(eco, "Mixed.Case"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), `use "mixed.case"`) {
		t.Errorf("CheckName(%q): %v, want ErrInvalid containing %s", "Mixed.Case", err, `use "mixed.case"`)
	}
	for _, name := range []string{"mixed.case", "ünïcode"} {
		if err := CheckName(eco, name); err != nil {
			t.Errorf("CheckName(%q): %v, want nil", name, err)
		}
	}
}

func TestPutSettingsRejects(t *testing.T) {
	s, _, _ := newService(t, fakeFindings{})
	tests := []struct {
		name string
		edit func(*core.Settings)
	}{
		{"a precedence that repeats a criterion", func(st *core.Settings) {
			st.Precedence = core.Precedence{core.NarrowerScope, core.NarrowerScope, core.BlockOverAllow, core.NewerRule}
		}},
		{"a precedence with a zero criterion", func(st *core.Settings) { st.Precedence[3] = 0 }},
		{"a zero failure mode", func(st *core.Settings) { st.FailureMode[core.NPM] = 0 }},
		{"no default failure mode", func(st *core.Settings) { delete(st.FailureMode, "") }},
		{"a zero hard-block class", func(st *core.Settings) { st.HardBlockClasses = append(st.HardBlockClasses, 0) }},
		{"no default thresholds", func(st *core.Settings) { delete(st.Thresholds, "") }},
		{"an unrated threshold", func(st *core.Settings) { st.Thresholds[""] = core.Thresholds{BlockAt: core.SeverityUnrated} }},
		{"an unknown ecosystem", func(st *core.Settings) { st.FailureMode["maven"] = core.FailOpen }},
		{"no default max data age", func(st *core.Settings) { delete(st.MaxDataAge, "") }},
		{"a zero max data age", func(st *core.Settings) { st.MaxDataAge[core.PyPI] = 0 }},
		{"a negative max data age", func(st *core.Settings) { st.MaxDataAge[""] = -time.Hour }},
		{"a max data age for an unknown ecosystem", func(st *core.Settings) { st.MaxDataAge["helm"] = time.Hour }},
		{"an unknown report-only repository", func(st *core.Settings) { st.ReportOnly["npm-c"] = true }},
	}
	for _, tt := range tests {
		st := Defaults()
		tt.edit(&st)
		if err := s.PutSettings(context.Background(), admin, s.Current().Gen(), st); !errors.Is(err, ErrInvalid) {
			t.Errorf("PutSettings with %s: %v, want ErrInvalid", tt.name, err)
		}
	}
	if s.Current().Gen() != 0 {
		t.Errorf("generation %d after only rejected settings, want 0", s.Current().Gen())
	}
}

// TestChangesAreAudited checks that each change bumps the generation once, records its event
// with the whole rule or settings, and is visible to the next Decide.
func TestChangesAreAudited(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, fakeFindings{byVersion: map[string][]core.Finding{"1.0.0": {medium}}})
	decide := func() core.Decision {
		t.Helper()
		pd, err := s.Decide(ctx, Query{Consumer: ciA, Repo: "npm-a", Package: pkg, Versions: []core.VersionRef{{Version: "1.0.0"}}})
		if err != nil {
			t.Fatal(err)
		}
		return pd.Decisions[0]
	}
	if d := decide(); d.Effect != core.EffectWarn {
		t.Fatalf("before any change: %v, want warn", d.Effect)
	}

	st := Defaults()
	st.Thresholds[""] = core.Thresholds{BlockAt: core.SeverityMedium}
	if err := s.PutSettings(ctx, admin, s.Current().Gen(), st); err != nil {
		t.Fatal(err)
	}
	if d := decide(); d.Effect != core.EffectBlock || d.Basis != core.ByBaseline {
		t.Errorf("after block_at medium: %v by %v, want block by baseline", d.Effect, d.Basis)
	}
	r, err := s.PutRule(ctx, admin, rule(core.Allow, exact("left-pad"), versions("1.0.0"), everyone))
	if err != nil {
		t.Fatal(err)
	}
	if d := decide(); d.Effect != core.EffectAllow || d.Rule != r.ID {
		t.Errorf("after the allow rule: %v by rule %q, want allow by %s", d.Effect, d.Rule, r.ID)
	}
	if err := s.DeleteRule(ctx, admin, r.ID); err != nil {
		t.Fatal(err)
	}
	if d := decide(); d.Effect != core.EffectBlock {
		t.Errorf("after deleting the rule: %v, want block", d.Effect)
	}
	if err := s.DeleteRule(ctx, admin, r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting it again: %v, want ErrNotFound", err)
	}
	if g := s.Current().Gen(); g != 3 {
		t.Errorf("generation %d after three changes and one failed delete, want 3", g)
	}

	var details []string
	err = db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT kind, actor, detail FROM audit_event ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind, actor, detail string
			if err := rows.Scan(&kind, &actor, &detail); err != nil {
				return err
			}
			if actor != string(admin.ID) {
				t.Errorf("event %s has actor %q, want admin", kind, actor)
			}
			details = append(details, kind+" "+detail)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 3 {
		t.Fatalf("audit events %q, want 3", details)
	}
	for i, want := range []string{
		`settings_changed {"generation":1,"settings":{"hard_block_classes":["malware"],"thresholds":{"":{"block_at":"medium"}}`,
		`rule_changed {"action":"created","generation":2,"rule":{"id":"` + string(r.ID) + `"`,
		`rule_changed {"action":"deleted","generation":3,"rule":{"id":"` + string(r.ID) + `"`,
	} {
		if !strings.HasPrefix(details[i], want) {
			t.Errorf("event %d is %s\nwant it to start %s", i, details[i], want)
		}
	}
}

// TestAuditFailureBlocksChanges uses the P4 fault switch: a trigger that fails every insert into
// audit_event. A change whose event cannot be written must leave no row, no generation bump and
// the same snapshot.
func TestAuditFailureBlocksChanges(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, fakeFindings{})
	kept, err := s.PutRule(ctx, admin, rule(core.Block, exact("left-pad"), allVersions, everyone))
	if err != nil {
		t.Fatal(err)
	}
	before := s.Current()
	exec := func(sql string) {
		t.Helper()
		if err := db.Write(ctx, func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)

	st := Defaults()
	st.HardBlockClasses = nil
	for name, change := range map[string]func() error{
		"PutRule": func() error {
			_, err := s.PutRule(ctx, admin, rule(core.Allow, exact("left-pad"), allVersions, everyone))
			return err
		},
		"DeleteRule":  func() error { return s.DeleteRule(ctx, admin, kept.ID) },
		"PutSettings": func() error { return s.PutSettings(ctx, admin, s.Current().Gen(), st) },
	} {
		if err := change(); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Errorf("%s with audit failing: %v, want the injected error", name, err)
		}
	}
	if s.Current() != before {
		t.Error("a change whose audit event failed swapped the snapshot")
	}
	if n := count(t, db, `SELECT count(*) FROM policy_rule`); n != 1 {
		t.Errorf("policy_rule holds %d rows, want the 1 made before the fault", n)
	}
	if g := count(t, db, `SELECT gen FROM policy_state`); g != 1 {
		t.Errorf("stored generation %d, want 1", g)
	}
	if n := count(t, db, `SELECT count(*) FROM policy_state WHERE settings IS NOT NULL`); n != 0 {
		t.Errorf("the failed PutSettings stored settings")
	}

	exec(`DROP TRIGGER audit_fail`)
	if err := s.DeleteRule(ctx, admin, kept.ID); err != nil {
		t.Errorf("DeleteRule after the fault is removed: %v", err)
	}
	if g := s.Current().Gen(); g != 2 {
		t.Errorf("generation %d after the fault is removed, want 2", g)
	}
}

// TestRestart checks that a new Service on the same database loads the same rules, settings
// and generation.
func TestRestart(t *testing.T) {
	ctx := context.Background()
	s, db, c := newService(t, fakeFindings{})
	expiring := rule(core.Block, exact("left-pad"), core.VersionSet{Exact: []string{"1.0.0"}, Ranges: []core.VersionRange{{Introduced: "2.0.0", LastAffected: "2.1.0"}}}, consumer("ci-b"))
	expiring.Expires = start.Add(48 * time.Hour)
	expiring.Reason = "pending review"
	expiring.Target.Repo = "npm-a"
	if _, err := s.PutRule(ctx, admin, expiring); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRule(ctx, admin, rule(core.Allow, core.NameMatch{Kind: core.NameAny}, allVersions, core.Scope{Kind: core.ScopeGroup, ID: "ops"})); err != nil {
		t.Fatal(err)
	}
	st := Defaults()
	st.ReportOnly["npm-b"] = true
	st.FailureMode[core.NPM] = core.FailClosed
	st.Thresholds[core.NPM] = core.Thresholds{BlockAt: core.SeverityCritical, UnratedAs: core.SeverityLow}
	st.MaxDataAge[core.NPM] = 90 * time.Minute
	st.Precedence = core.Precedence{core.NewerRule, core.BlockOverAllow, core.NarrowerScope, core.MoreSpecificTarget}
	if err := s.PutSettings(ctx, admin, s.Current().Gen(), st); err != nil {
		t.Fatal(err)
	}

	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	again, err := New(ctx, db, rec, Config{Repos: map[core.RepoID]core.Ecosystem{"npm-a": core.NPM, "npm-b": core.NPM}, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	a, b := again.Current(), s.Current()
	if a.Gen() != 3 || a.Gen() != b.Gen() {
		t.Errorf("generation %d after restart, want %d", a.Gen(), b.Gen())
	}
	if !equalJSON(t, a.Settings(), b.Settings()) {
		t.Errorf("settings after restart differ")
	}
	if len(a.Rules()) != 2 || !equalJSON(t, a.Rules(), b.Rules()) {
		t.Errorf("rules after restart %+v, want %+v", a.Rules(), b.Rules())
	}
	if again.MaxDataAge(core.NPM) != 90*time.Minute || again.MaxDataAge(core.PyPI) != 24*time.Hour {
		t.Errorf("MaxDataAge %v for npm and %v for PyPI after restart, want 90m and the default 24h", again.MaxDataAge(core.NPM), again.MaxDataAge(core.PyPI))
	}
}

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	conv := func(v any) string {
		switch v := v.(type) {
		case core.Settings:
			v2 := SettingsJSON(v)
			b, err := json.Marshal(v2)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		case []core.Rule:
			var out []string
			for _, r := range v {
				b, err := json.Marshal(RuleJSON(r))
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, string(b))
			}
			return strings.Join(out, "\n")
		}
		t.Fatalf("equalJSON: %T", v)
		return ""
	}
	return conv(a) == conv(b)
}

func TestSettingsJSON(t *testing.T) {
	b, err := json.Marshal(SettingsJSON(Defaults()))
	if err != nil {
		t.Fatal(err)
	}
	const (
		ages = `{"":"24h0m0s","maven":"168h0m0s","nuget":"264h0m0s"}`
		want = `{"hard_block_classes":["malware"],"thresholds":{"":{"block_at":"high","warn_at":"medium"}},` +
			`"precedence":["more_specific_target","narrower_scope","block_over_allow","newer_rule"],` +
			`"failure_mode":{"":"fail_open"},"max_data_age":` + ages + `,"report_only":{}}`
	)
	if string(b) != want {
		t.Errorf("defaults encode as\n%s\nwant\n%s", b, want)
	}
	var back SettingsJSON
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !equalJSON(t, core.Settings(back), Defaults()) {
		t.Errorf("defaults do not survive a round trip: %+v", back)
	}
	for _, bad := range []string{
		`{"thresholds":{"":{}},"precedence":["more_specific_target","narrower_scope","block_over_allow","newer_rule"],"failure_mode":{"":"fail_open"},"max_data_age":"1h","report_only":{}}`,
		strings.Replace(want, `"malware"`, `"spyware"`, 1),
		strings.Replace(want, `"newer_rule"]`, `"newer_rule","newer_rule"]`, 1),
		strings.Replace(want, `"24h0m0s"`, `"a day"`, 1),
		strings.Replace(want, ages, `"a day"`, 1),
		strings.Replace(want, `"168h0m0s"`, `168`, 1),
		strings.Replace(want, `"report_only"`, `"reportonly"`, 1),
	} {
		if err := json.Unmarshal([]byte(bad), &back); err == nil {
			t.Errorf("decoded %s, want an error", bad)
		}
	}

	// One duration for every ecosystem is the default entry.
	if err := json.Unmarshal([]byte(strings.Replace(want, ages, `"36h"`, 1)), &back); err != nil {
		t.Fatal(err)
	}
	if got := back.MaxDataAge; !maps.Equal(got, map[core.Ecosystem]time.Duration{"": 36 * time.Hour}) {
		t.Errorf("max_data_age \"36h\" decodes as %v, want only the default entry, 36h", got)
	}
}

// A database written before data ages were per ecosystem holds one max_data_age. It loads as
// the default entry, and every ecosystem then judges its data against it.
func TestStoredSingleDataAgeIsTheDefault(t *testing.T) {
	ctx := context.Background()
	_, db, _ := newService(t, fakeFindings{})
	const row = `{"hard_block_classes":["malware"],"thresholds":{"":{"block_at":"high","warn_at":"medium"}},` +
		`"precedence":["more_specific_target","narrower_scope","block_over_allow","newer_rule"],` +
		`"failure_mode":{"":"fail_open"},"max_data_age":"24h","report_only":{}}`
	err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO policy_state (id, gen, settings) VALUES (1, 4, ?)`, row)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	s, err := New(ctx, db, rec, Config{Repos: map[core.RepoID]core.Ecosystem{"npm-a": core.NPM, "pypi-a": core.PyPI}})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Current().Settings().MaxDataAge; !maps.Equal(got, map[core.Ecosystem]time.Duration{"": 24 * time.Hour}) {
		t.Errorf("stored max_data_age \"24h\" loads as %v, want only the default entry, 24h", got)
	}
	if npm, pypi := s.MaxDataAge(core.NPM), s.MaxDataAge(core.PyPI); npm != 24*time.Hour || pypi != 24*time.Hour {
		t.Errorf("MaxDataAge %v for npm and %v for PyPI, want the stored 24h for both", npm, pypi)
	}
}

func TestRuleJSON(t *testing.T) {
	r := rule(core.Block, exact("left-pad"), core.VersionSet{Exact: []string{"1.0.0"}, Ranges: []core.VersionRange{{Introduced: "2.0.0", Fixed: "2.1.0"}}}, consumer("ci-b"))
	r.ID, r.Author, r.Origin, r.Created, r.Expires, r.Reason = "r1", "admin", "manual", start, start.Add(time.Hour), "why"
	b, err := json.Marshal(RuleJSON(r))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"id":"r1","target":{"ecosystem":"npm","name":{"kind":"exact","value":"left-pad"},` +
		`"versions":{"exact":["1.0.0"],"ranges":[{"introduced":"2.0.0","fixed":"2.1.0"}]}},` +
		`"scope":{"kind":"consumer","id":"ci-b"},"action":"block","reason":"why","author":"admin","origin":"manual",` +
		`"created":"2026-12-01T00:00:00Z","expires":"2026-12-01T01:00:00Z"}`
	if string(b) != want {
		t.Errorf("rule encodes as\n%s\nwant\n%s", b, want)
	}
	var back RuleJSON
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !equalJSON(t, []core.Rule{core.Rule(back)}, []core.Rule{r}) || !back.Created.Equal(r.Created) {
		t.Errorf("rule does not survive a round trip: %+v", back)
	}
	for _, bad := range []string{
		strings.Replace(want, `"block"`, `"deny"`, 1),
		strings.Replace(want, `"reason"`, `"why"`, 1),
	} {
		if err := json.Unmarshal([]byte(bad), &back); err == nil {
			t.Errorf("decoded %s, want an error", bad)
		}
	}
}

// TestPutSettingsStaleGeneration runs two replicas on one database. Replica A reads the settings,
// replica B then changes failure_mode, and A's write of the generation it read gets ErrConflict
// and changes nothing. A write that names the current generation then succeeds (E7).
func TestPutSettingsStaleGeneration(t *testing.T) {
	ctx := context.Background()
	a, db, c := newService(t, fakeFindings{})
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	b, err := New(ctx, db, rec, Config{Repos: map[core.RepoID]core.Ecosystem{"npm-a": core.NPM, "npm-b": core.NPM, "pypi-a": core.PyPI}, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	read := a.Current()

	closed := Defaults()
	closed.FailureMode[""] = core.FailClosed
	if err := b.PutSettings(ctx, admin, b.Current().Gen(), closed); err != nil {
		t.Fatal(err)
	}
	thresholds := Defaults()
	thresholds.Thresholds[""] = core.Thresholds{BlockAt: core.SeverityMedium, WarnAt: core.SeverityLow}
	if err := a.PutSettings(ctx, admin, read.Gen(), thresholds); !errors.Is(err, ErrConflict) {
		t.Fatalf("PutSettings at generation %d after another replica moved it: %v, want ErrConflict", read.Gen(), err)
	}
	if a.Current() != read {
		t.Error("the refused write swapped the snapshot")
	}
	if g := count(t, db, `SELECT gen FROM policy_state`); g != 1 {
		t.Errorf("stored generation %d after the refused write, want 1", g)
	}
	if n := count(t, db, `SELECT count(*) FROM policy_state WHERE settings ->> '$.failure_mode.""' = 'fail_closed'`); n != 1 {
		t.Error("the refused write replaced replica B's failure_mode")
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'settings_changed'`); n != 1 {
		t.Errorf("%d settings_changed events, want only replica B's", n)
	}

	closed.Thresholds = thresholds.Thresholds
	if err := a.PutSettings(ctx, admin, 1, closed); err != nil {
		t.Fatalf("PutSettings at the current generation: %v", err)
	}
	if got := a.Current(); got.Gen() != 2 || got.Settings().FailureMode[""] != core.FailClosed || got.Settings().Thresholds[""].BlockAt != core.SeverityMedium {
		t.Errorf("after the retry: generation %d, settings %+v", got.Gen(), got.Settings())
	}
}
