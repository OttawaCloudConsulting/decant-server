// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

var (
	lodash = core.PackageRef{Ecosystem: core.NPM, Name: "lodash"}
	dave   = core.Consumer{ID: "dave", Kind: core.ConsumerUser}
	sam    = identity.Actor{ID: "sam"}
	// blocked has lodash 4.17.20 blocked by severity_high under the default thresholds.
	blocked = fakeFindings{byVersion: map[string][]core.Finding{"4.17.20": {high}}}
)

func askFor(versions ...string) ExceptionRequest {
	return ExceptionRequest{Repo: "npm-a", Package: "lodash", Versions: versions, Reason: "the fix is not released yet", ExpiresIn: time.Minute}
}

// decideFor decides lodash 4.17.20 in npm-a for c.
func decideFor(t *testing.T, s *Service, c core.Consumer) core.Decision {
	t.Helper()
	pd, err := s.Decide(context.Background(), Query{Consumer: c, Repo: "npm-a", Package: lodash, Versions: []core.VersionRef{{Version: "4.17.20"}}})
	if err != nil {
		t.Fatal(err)
	}
	return pd.Decisions[0]
}

// footprint is what a refused change must leave as it was.
type footprint struct {
	gen                     uint64
	rules, events, requests int
	state                   string
}

func footprintOf(t *testing.T, s *Service, db *store.DB, id ExceptionID) footprint {
	t.Helper()
	var state string
	err := db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT coalesce((SELECT state FROM policy_exception WHERE id = ?), '')`, string(id)).Scan(&state)
	})
	if err != nil {
		t.Fatal(err)
	}
	return footprint{
		gen: s.Current().Gen(), rules: count(t, db, `SELECT count(*) FROM policy_rule`), events: count(t, db, `SELECT count(*) FROM audit_event`),
		requests: count(t, db, `SELECT count(*) FROM policy_exception`), state: state,
	}
}

// TestExceptionLifecycle walks each transition on the test clock. After each step, the
// exception's read state and the requester's decision agree: allowed by the exception's rule only
// while it is approved. A refused step changes nothing, and expiry moves no generation.
func TestExceptionLifecycle(t *testing.T) {
	type step struct {
		do   string // approve, deny, revoke, or expire, which moves the clock to the rule's expiry
		want ExceptionState
		err  error
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{"requested, approved, then expired on the first decision at its expiry", []step{{"approve", ExceptionApproved, nil}, {"expire", ExceptionExpired, nil}}},
		{"requested, then denied", []step{{"deny", ExceptionDenied, nil}}},
		{"approved, then revoked", []step{{"approve", ExceptionApproved, nil}, {"revoke", ExceptionRevoked, nil}}},
		{"approved twice", []step{{"approve", ExceptionApproved, nil}, {"approve", ExceptionApproved, ErrConflict}}},
		{"a requested one revoked", []step{{"revoke", ExceptionRequested, ErrConflict}}},
		{"a denied one approved", []step{{"deny", ExceptionDenied, nil}, {"approve", ExceptionDenied, ErrConflict}}},
		{"a denied one revoked", []step{{"deny", ExceptionDenied, nil}, {"revoke", ExceptionDenied, ErrConflict}}},
		{"an approved one denied", []step{{"approve", ExceptionApproved, nil}, {"deny", ExceptionApproved, ErrConflict}}},
		{"a revoked one approved", []step{{"approve", ExceptionApproved, nil}, {"revoke", ExceptionRevoked, nil}, {"approve", ExceptionRevoked, ErrConflict}}},
		{"an expired one approved again", []step{{"approve", ExceptionApproved, nil}, {"expire", ExceptionExpired, nil}, {"approve", ExceptionExpired, ErrConflict}}},
		{"an expired one revoked, which deletes its rule", []step{{"approve", ExceptionApproved, nil}, {"expire", ExceptionExpired, nil}, {"revoke", ExceptionRevoked, nil}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s, db, clock := newService(t, blocked)
			x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
			if err != nil {
				t.Fatal(err)
			}
			if x.State != ExceptionRequested || footprintOf(t, s, db, x.ID).gen != 0 {
				t.Fatalf("after the request: %s at generation %d, want requested at 0", x.State, s.Current().Gen())
			}
			for i, st := range tt.steps {
				before := footprintOf(t, s, db, x.ID)
				var err error
				switch st.do {
				case "approve":
					_, err = s.ApproveException(ctx, sam, x.ID, 0, "")
				case "deny":
					_, err = s.DenyException(ctx, sam, x.ID, "use 4.17.21")
				case "revoke":
					_, err = s.RevokeException(ctx, sam, x.ID, "")
				case "expire":
					got, _ := s.Exception(ctx, x.ID)
					clock.t = got.Expires
				}
				if !errors.Is(err, st.err) || (err == nil) != (st.err == nil) {
					t.Fatalf("step %d, %s: %v, want %v", i, st.do, err, st.err)
				}
				after := footprintOf(t, s, db, x.ID)
				if err != nil && after != before {
					t.Errorf("step %d, the refused %s changed %+v to %+v", i, st.do, before, after)
				}
				if st.do == "expire" && after.gen != before.gen {
					t.Errorf("expiry moved the generation from %d to %d", before.gen, after.gen)
				}
				got, err := s.Exception(ctx, x.ID)
				if err != nil {
					t.Fatal(err)
				}
				if got.State != st.want {
					t.Errorf("step %d, %s: state %s, want %s", i, st.do, got.State, st.want)
				}
				d := decideFor(t, s, dave)
				allowed := d.Effect == core.EffectAllow && d.Reason == "rule_allow" && d.Rule == got.Rule
				if wantAllowed := st.want == ExceptionApproved; allowed != wantAllowed || !allowed && d.Reason != "severity_high" {
					t.Errorf("step %d, %s, %s: dave gets %s %s by rule %q, want the exception's rule %s to decide: %v",
						i, st.do, got.State, effectNames[d.Effect], d.Reason, d.Rule, got.Rule, wantAllowed)
				}
			}
		})
	}
}

// TestExceptionWrites checks what each transition writes: approval writes the exception's rule
// and an event that holds it, and moves the generation by one, a request and a denial write only
// their row and event, and a revocation deletes the rule.
func TestExceptionWrites(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'exception_requested' AND actor = 'dave'
		AND detail ->> 'exception' = ? AND detail ->> 'package' = 'lodash' AND detail ->> 'expires_in' = '1m0s'`, string(x.ID)); n != 1 || s.Current().Gen() != 0 {
		t.Errorf("a request wrote %d exception_requested events at generation %d, want 1 at 0", n, s.Current().Gen())
	}
	x, err = s.ApproveException(ctx, sam, x.ID, 0, "looks fine")
	if err != nil {
		t.Fatal(err)
	}
	rules := s.Current().Rules()
	if len(rules) != 1 || s.Current().Gen() != 1 {
		t.Fatalf("after approval: %d rules at generation %d, want 1 at 1", len(rules), s.Current().Gen())
	}
	r := rules[0]
	want := core.Rule{
		ID: x.Rule, Target: core.Target{Ecosystem: core.NPM, Repo: "npm-a", Name: exact("lodash"), Versions: versions("4.17.20")},
		Scope: consumer("dave"), Action: core.Allow, Reason: "the fix is not released yet", Author: "sam",
		Origin: "exception:" + string(x.ID), Created: x.DecidedAt, Expires: x.DecidedAt.Add(time.Minute),
	}
	if !ruleEqual(r, want) || !x.Expires.Equal(want.Expires) {
		t.Errorf("the exception's rule is %+v, want %+v", r, want)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'exception_approved' AND actor = 'sam'
		AND detail ->> 'generation' = 1 AND detail ->> '$.rule.id' = ? AND detail ->> '$.rule.origin' = ?`, string(x.Rule), want.Origin); n != 1 {
		t.Errorf("approval wrote %d exception_approved events holding the rule, want 1", n)
	}
	if _, err := s.RevokeException(ctx, sam, x.ID, "patched"); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Current().Rules()); n != 0 || s.Current().Gen() != 2 {
		t.Errorf("after revocation: %d rules at generation %d, want 0 at 2", n, s.Current().Gen())
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'exception_revoked' AND actor = 'sam'
		AND detail ->> 'generation' = 2 AND detail ->> '$.rule.id' = ? AND detail ->> 'reason' = 'patched'`, string(x.Rule)); n != 1 {
		t.Errorf("revocation wrote %d exception_revoked events holding the rule, want 1", n)
	}
	y, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DenyException(ctx, sam, y.ID, "use 4.17.21"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'exception_denied' AND actor = 'sam'
		AND detail ->> 'reason' = 'use 4.17.21'`); n != 1 || s.Current().Gen() != 2 {
		t.Errorf("a denial wrote %d exception_denied events at generation %d, want 1 at 2", n, s.Current().Gen())
	}
}

func ruleEqual(a, b core.Rule) bool {
	return a.ID == b.ID && a.Target.Ecosystem == b.Target.Ecosystem && a.Target.Repo == b.Target.Repo && a.Target.Name == b.Target.Name &&
		a.Target.Versions.All == b.Target.Versions.All && strings.Join(a.Target.Versions.Exact, ",") == strings.Join(b.Target.Versions.Exact, ",") &&
		len(a.Target.Versions.Ranges) == 0 && a.Scope == b.Scope && a.Action == b.Action && a.Reason == b.Reason && a.Author == b.Author &&
		a.Origin == b.Origin && a.Created.Equal(b.Created) && a.Expires.Equal(b.Expires)
}

// TestNoSelfDecision: the requester's own approval or denial is forbidden and changes nothing.
// The requester may revoke their own approved exception.
func TestNoSelfDecision(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	daveActor := identity.Actor{ID: "dave", Roles: []identity.Role{identity.RoleAdmin}}
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	before := footprintOf(t, s, db, x.ID)
	if _, err := s.ApproveException(ctx, daveActor, x.ID, 0, ""); !errors.Is(err, identity.ErrForbidden) {
		t.Errorf("the requester's own approval: %v, want ErrForbidden", err)
	}
	if _, err := s.DenyException(ctx, daveActor, x.ID, "no"); !errors.Is(err, identity.ErrForbidden) {
		t.Errorf("the requester's own denial: %v, want ErrForbidden", err)
	}
	if after := footprintOf(t, s, db, x.ID); after != before {
		t.Errorf("the refused self-decisions changed %+v to %+v", before, after)
	}
	if _, err := s.ApproveException(ctx, sam, x.ID, 0, ""); err != nil {
		t.Fatal(err)
	}
	if x, err := s.RevokeException(ctx, daveActor, x.ID, "not needed"); err != nil || x.State != ExceptionRevoked {
		t.Errorf("the requester's own revocation: %s, %v, want revoked", x.State, err)
	}
}

// TestNeverApplicable: decant refuses at once a request that an exception could not change, with
// a message that names the version and the reason, and writes nothing. A severity block over
// complete data is accepted, and so is stale data under fail-open.
func TestNeverApplicable(t *testing.T) {
	failClosed := func(st *core.Settings) { st.FailureMode = map[core.Ecosystem]core.FailureMode{"": core.FailClosed} }
	tests := []struct {
		name     string
		findings fakeFindings
		settings func(*core.Settings)
		rule     bool // a block_hard rule for lodash
		want     string
	}{
		{"the crafted malware version", fakeFindings{byVersion: map[string][]core.Finding{"4.17.20": {malware}}}, nil, false, "lodash 4.17.20 cannot have an exception: malware (MAL-1)"},
		{"malware with malware removed from HardBlockClasses", fakeFindings{byVersion: map[string][]core.Finding{"4.17.20": {malware}}},
			func(st *core.Settings) { st.HardBlockClasses = nil }, false, "lodash 4.17.20 cannot have an exception: malware (MAL-1)"},
		{"a hard-block class other than malware", blocked, func(st *core.Settings) { st.HardBlockClasses = []core.FindingClass{core.Vulnerability} },
			false, "lodash 4.17.20 cannot have an exception: vulnerability, a hard-block class"},
		{"a block_hard rule", fakeFindings{}, nil, true, "lodash 4.17.20 cannot have an exception: rule_block_hard (rule "},
		{"stale data under fail-closed", fakeFindings{state: core.Stale}, failClosed, false, "lodash 4.17.20 cannot have an exception: unverified_stale"},
		{"a severity block over stale data under fail-closed", fakeFindings{state: core.Stale, byVersion: blocked.byVersion}, failClosed, false,
			"lodash 4.17.20 cannot have an exception: unverified_stale"},
		{"unavailable data under fail-closed for npm only", fakeFindings{state: core.Unavailable},
			func(st *core.Settings) {
				st.FailureMode = map[core.Ecosystem]core.FailureMode{"": core.FailOpen, core.NPM: core.FailClosed}
			},
			false, "lodash 4.17.20 cannot have an exception: unverified_unavailable"},
		{"a severity block over complete data", blocked, nil, false, ""},
		{"a severity block over stale data under fail-open", fakeFindings{state: core.Stale, byVersion: blocked.byVersion}, nil, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			s, db, _ := newService(t, tt.findings)
			if tt.settings != nil {
				st := Defaults()
				tt.settings(&st)
				if err := s.PutSettings(ctx, admin, s.Current().Gen(), st); err != nil {
					t.Fatal(err)
				}
			}
			if tt.rule {
				r := rule(core.BlockHard, exact("lodash"), versions("4.17.20"), everyone)
				if _, err := s.PutRule(ctx, admin, r); err != nil {
					t.Fatal(err)
				}
			}
			before := footprintOf(t, s, db, "")
			// Every version shares the fake's data state, so only one is asked for then.
			ask := askFor("4.17.21", "4.17.20")
			if tt.findings.state != 0 {
				ask = askFor("4.17.20")
			}
			x, err := s.RequestException(ctx, dave, ask)
			if tt.want == "" {
				if err != nil || x.State != ExceptionRequested {
					t.Errorf("RequestException: %s, %v, want it requested", x.State, err)
				}
				return
			}
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("RequestException: %v, want ErrInvalid containing %q", err, tt.want)
			}
			if after := footprintOf(t, s, db, ""); after != before {
				t.Errorf("the refused request changed %+v to %+v", before, after)
			}
		})
	}
}

// TestRequestChecks: a request names a configured repository, a normalized name, one or more exact
// versions that parse, none twice, a reason and a lifetime from 1 minute to 90 days, and comes
// from a person.
func TestRequestChecks(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, fakeFindings{})
	tests := []struct {
		name     string
		consumer core.Consumer
		edit     func(*ExceptionRequest)
		want     string
	}{
		{"an unknown repository", dave, func(r *ExceptionRequest) { r.Repo = "npm-c" }, `repository "npm-c" is not configured`},
		{"no package", dave, func(r *ExceptionRequest) { r.Package = "" }, "package is required"},
		{"a name not in normalized form", dave, func(r *ExceptionRequest) { r.Repo, r.Package = "pypi-a", "PyYAML" }, `use "pyyaml"`},
		{"no versions", dave, func(r *ExceptionRequest) { r.Versions = nil }, "at least one exact version"},
		{"a version that does not parse", dave, func(r *ExceptionRequest) { r.Versions = []string{"1.0"} }, "versions:"},
		{"a version twice", dave, func(r *ExceptionRequest) { r.Versions = []string{"1.0.0", "1.0.0"} }, `lists "1.0.0" twice`},
		{"no reason", dave, func(r *ExceptionRequest) { r.Reason = " " }, "reason is required"},
		{"a lifetime under a minute", dave, func(r *ExceptionRequest) { r.ExpiresIn = time.Minute - time.Second }, "expires_in must be from 1m0s to 2160h0m0s"},
		{"a lifetime over 90 days", dave, func(r *ExceptionRequest) { r.ExpiresIn = MaxExceptionLife + time.Second }, "expires_in must be from"},
		{"a service account", ciA, func(*ExceptionRequest) {}, "only a person"},
	}
	for _, tt := range tests {
		r := askFor("1.0.0")
		tt.edit(&r)
		if _, err := s.RequestException(ctx, tt.consumer, r); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("a request with %s: %v, want ErrInvalid containing %q", tt.name, err, tt.want)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM policy_exception`); n != 0 {
		t.Errorf("the refused requests wrote %d rows", n)
	}
	for i, life := range []time.Duration{0, MinExceptionLife, MaxExceptionLife} {
		r := askFor(fmt.Sprintf("1.0.%d", i+1))
		r.ExpiresIn = life
		x, err := s.RequestException(ctx, dave, r)
		if want := max(life, 0); err != nil || x.ExpiresIn != cmpOr(want, DefaultExceptionLife) {
			t.Errorf("a request for %v: %v lifetime, %v; want %v", life, x.ExpiresIn, err, cmpOr(want, DefaultExceptionLife))
		}
	}
	x, err := s.RequestException(ctx, dave, askFor("1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	for _, life := range []time.Duration{time.Second, 2 * time.Minute} {
		if _, err := s.ApproveException(ctx, sam, x.ID, life, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("an approval for %v of a 1-minute request: %v, want ErrInvalid", life, err)
		}
	}
}

// TestApprovalAuditFailure uses the P4 fault switch: with the audit write failing, an approval
// fails, no rule exists, and the exception is still requested.
func TestApprovalAuditFailure(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	snap := s.Current()
	exec := func(sql string) {
		t.Helper()
		if err := db.Write(ctx, func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if _, err := s.ApproveException(ctx, sam, x.ID, 0, ""); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("approval with audit failing: %v, want the injected error", err)
	}
	if _, err := s.DenyException(ctx, sam, x.ID, "no"); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("denial with audit failing: %v, want the injected error", err)
	}
	if _, err := s.RequestException(ctx, dave, askFor("1.0.0")); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("a request with audit failing: %v, want the injected error", err)
	}
	got, err := s.Exception(ctx, x.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM policy_rule`); n != 0 || s.Current() != snap || got.State != ExceptionRequested ||
		count(t, db, `SELECT count(*) FROM policy_exception`) != 1 {
		t.Errorf("after the failed writes: %d rules, snapshot swapped %v, state %s; want no rule, the same snapshot, and only the request, requested",
			n, s.Current() != snap, got.State)
	}
	if d := decideFor(t, s, dave); d.Effect != core.EffectBlock {
		t.Errorf("dave after the failed approval: %s, want block", effectNames[d.Effect])
	}
	exec(`DROP TRIGGER audit_fail`)
	if _, err := s.ApproveException(ctx, sam, x.ID, 0, ""); err != nil {
		t.Errorf("approval after the fault is removed: %v", err)
	}
}

// TestExceptionScope: an approved exception allows the version for each of the requester's
// tokens, and still blocks it for another person, a service account and the anonymous consumer.
func TestExceptionScope(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newService(t, blocked)
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ApproveException(ctx, sam, x.ID, 0, ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		c     core.Consumer
		allow bool
	}{
		{core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "dave-pull-1"}, true},
		{core.Consumer{ID: "dave", Kind: core.ConsumerUser, Credential: "dave-pull-2", Groups: []core.GroupID{"dex1:devs"}}, true},
		{core.Consumer{ID: "erin", Kind: core.ConsumerUser, Credential: "erin-pull"}, false},
		{ciA, false},
		{core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous}, false},
	} {
		if d := decideFor(t, s, tc.c); (d.Effect == core.EffectAllow) != tc.allow {
			t.Errorf("%s with credential %q: %s %s, want allowed %v", tc.c.ID, tc.c.Credential, effectNames[d.Effect], d.Reason, tc.allow)
		}
	}
}

// TestDeleteExceptionRule: DeleteRule refuses an exception's rule with a conflict that names the
// exception, and keeps the rule. Revocation still deletes it.
func TestDeleteExceptionRule(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	if x, err = s.ApproveException(ctx, sam, x.ID, 0, ""); err != nil {
		t.Fatal(err)
	}
	before := footprintOf(t, s, db, x.ID)
	err = s.DeleteRule(ctx, admin, x.Rule)
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "exception "+string(x.ID)) {
		t.Errorf("DeleteRule of the exception's rule: %v, want ErrConflict naming exception %s", err, x.ID)
	}
	if after := footprintOf(t, s, db, x.ID); after != before {
		t.Errorf("the refused delete changed %+v to %+v", before, after)
	}
	if _, err := s.RevokeException(ctx, sam, x.ID, ""); err != nil || len(s.Current().Rules()) != 0 {
		t.Errorf("revocation: %v, %d rules left; want none", err, len(s.Current().Rules()))
	}
}

// TestExceptionsList: the list is newest first, the requester's own when one is named, and the
// state filter matches the derived state.
func TestExceptionsList(t *testing.T) {
	ctx := context.Background()
	s, _, clock := newService(t, blocked)
	erin := core.Consumer{ID: "erin", Kind: core.ConsumerUser}
	var ids []ExceptionID
	for i, c := range []core.Consumer{dave, erin, dave} {
		x, err := s.RequestException(ctx, c, askFor([]string{"4.17.20", "4.17.20", "1.0.0"}[i]))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, x.ID)
	}
	approved, err := s.ApproveException(ctx, sam, ids[0], 0, "")
	if err != nil {
		t.Fatal(err)
	}
	list := func(requester core.ConsumerID, state ExceptionState) string {
		t.Helper()
		xs, err := s.Exceptions(ctx, requester, state)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range xs {
			out = append(out, string(x.ID)[len(x.ID)-4:]+"="+string(x.State))
		}
		return strings.Join(out, " ")
	}
	short := func(i int, st ExceptionState) string { return string(ids[i])[len(ids[i])-4:] + "=" + string(st) }
	for _, tc := range []struct {
		requester core.ConsumerID
		state     ExceptionState
		want      string
	}{
		{"", "", short(2, ExceptionRequested) + " " + short(1, ExceptionRequested) + " " + short(0, ExceptionApproved)},
		{"dave", "", short(2, ExceptionRequested) + " " + short(0, ExceptionApproved)},
		{"erin", "", short(1, ExceptionRequested)},
		{"", ExceptionApproved, short(0, ExceptionApproved)},
		{"", ExceptionExpired, ""},
	} {
		if got := list(tc.requester, tc.state); got != tc.want {
			t.Errorf("Exceptions(%q, %q) = %s, want %s", tc.requester, tc.state, got, tc.want)
		}
	}
	clock.t = approved.Expires
	if got, want := list("", ExceptionExpired), short(0, ExceptionExpired); got != want {
		t.Errorf("expired at its expiry: %s, want %s", got, want)
	}
	if got := list("", ExceptionApproved); got != "" {
		t.Errorf("approved at its expiry: %s, want none", got)
	}
	if _, err := s.Exceptions(ctx, "", "pending"); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown state: %v, want ErrInvalid", err)
	}
	if _, err := s.Exception(ctx, "no-such-exception"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown exception: %v, want ErrNotFound", err)
	}
	for name, decide := range map[string]func() error{
		"approve": func() error { _, err := s.ApproveException(ctx, sam, "no-such-exception", 0, ""); return err },
		"deny":    func() error { _, err := s.DenyException(ctx, sam, "no-such-exception", "no"); return err },
		"revoke":  func() error { _, err := s.RevokeException(ctx, sam, "no-such-exception", ""); return err },
	} {
		if err := decide(); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s of an unknown exception: %v, want ErrNotFound", name, err)
		}
	}
}

// TestExceptionsRestart: a new Service on the same database reads the exceptions and loads the
// approved exception's rule.
func TestExceptionsRestart(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, blocked)
	x, err := s.RequestException(ctx, dave, askFor("4.17.20"))
	if err != nil {
		t.Fatal(err)
	}
	if x, err = s.ApproveException(ctx, sam, x.ID, 0, "ok"); err != nil {
		t.Fatal(err)
	}
	again, err := New(ctx, db, s.rec, s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.Exception(ctx, x.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != x.State || got.Rule != x.Rule || !got.Expires.Equal(x.Expires) || got.DecidedBy != "sam" || got.DecisionReason != "ok" ||
		strings.Join(got.Versions, ",") != "4.17.20" || got.ExpiresIn != time.Minute || !got.RequestedAt.Equal(x.RequestedAt) {
		t.Errorf("after restart %+v, want %+v", got, x)
	}
	if d := decideFor(t, again, dave); d.Rule != x.Rule {
		t.Errorf("after restart dave is decided by %q, want the exception's rule %s", d.Rule, x.Rule)
	}
}

// TestRequestLimits: a person holds at most one pending request for a version of a package in a
// repository and at most MaxPendingExceptions pending requests, names at most
// MaxExceptionVersions versions, and gives a reason of at most MaxExceptionReason characters. A
// decided request no longer counts, and each refusal writes nothing.
func TestRequestLimits(t *testing.T) {
	ctx := context.Background()
	s, db, _ := newService(t, fakeFindings{})
	erin := core.Consumer{ID: "erin", Kind: core.ConsumerUser}
	rows := func() [2]int {
		return [2]int{count(t, db, `SELECT count(*) FROM policy_exception`), count(t, db, `SELECT count(*) FROM audit_event`)}
	}
	first, err := s.RequestException(ctx, dave, askFor("1.0.0", "1.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	was := rows()
	for _, vs := range [][]string{{"1.0.0"}, {"1.0.2", "1.0.1"}} {
		if _, err := s.RequestException(ctx, dave, askFor(vs...)); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), string(first.ID)) {
			t.Errorf("dave asks again for %v while %s is pending: %v, want ErrConflict naming it", vs, first.ID, err)
		}
	}
	other := askFor("1.0.0")
	other.Repo = "npm-b"
	if _, err := s.RequestException(ctx, dave, other); err != nil {
		t.Errorf("dave asks for 1.0.0 in another repository: %v", err)
	}
	if _, err := s.RequestException(ctx, erin, askFor("1.0.0")); err != nil {
		t.Errorf("erin asks for the version that dave's request is pending for: %v", err)
	}
	if got := rows(); got != [2]int{was[0] + 2, was[1] + 2} {
		t.Errorf("rows and events %v after the refusals and two requests, want %v plus 2 each", got, was)
	}
	if _, err := s.DenyException(ctx, sam, first.ID, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RequestException(ctx, dave, askFor("1.0.0")); err != nil {
		t.Errorf("dave asks again once their request is denied: %v", err)
	}

	for i := 3; ; i++ {
		_, err := s.RequestException(ctx, dave, askFor(fmt.Sprintf("2.0.%d", i)))
		pending := count(t, db, `SELECT count(*) FROM policy_exception WHERE requester = 'dave' AND state = 'requested'`)
		if err != nil {
			if !errors.Is(err, ErrConflict) || pending != MaxPendingExceptions || !strings.Contains(err.Error(), "50 pending") {
				t.Errorf("a request with %d pending: %v, want ErrConflict at %d", pending, err, MaxPendingExceptions)
			}
			break
		}
		if pending > MaxPendingExceptions {
			t.Fatalf("dave holds %d pending requests, over %d", pending, MaxPendingExceptions)
		}
	}
	if _, err := s.RequestException(ctx, erin, askFor("2.0.0")); err != nil {
		t.Errorf("erin's request while dave is at the cap: %v", err)
	}

	tooMany := make([]string, MaxExceptionVersions+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("3.0.%d", i)
	}
	for name, r := range map[string]ExceptionRequest{
		"101 versions":        askFor(tooMany...),
		"a 2,001-char reason": {Repo: "npm-a", Package: "lodash", Versions: []string{"4.0.0"}, Reason: strings.Repeat("é", MaxExceptionReason+1)},
	} {
		if _, err := s.RequestException(ctx, erin, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("a request with %s: %v, want ErrInvalid", name, err)
		}
	}
	r := askFor(tooMany[:MaxExceptionVersions]...)
	r.Reason = strings.Repeat("é", MaxExceptionReason)
	if _, err := s.RequestException(ctx, erin, r); err != nil {
		t.Errorf("a request with %d versions and a %d-char reason: %v", MaxExceptionVersions, MaxExceptionReason, err)
	}
}
