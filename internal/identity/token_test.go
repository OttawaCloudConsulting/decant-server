// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// TestPersonalTokenExpiry: a token with no expiry lasts 90 days, one may last exactly 365 days
// and no longer, and each purpose works until the instant it expires, on the test clock.
func TestPersonalTokenExpiry(t *testing.T) {
	ctx := context.Background()
	s, _, clock, _ := newSignInService(t)
	mustPerson(t, s, "alice", RoleDeveloper)
	alice := Actor{ID: "alice"}
	now := clock.now()

	def, _, err := s.CreatePersonalToken(ctx, alice, PurposeAPI, nil, time.Time{})
	if err != nil || !def.ExpiresAt.Equal(now.Add(90*24*time.Hour)) || !def.CreatedAt.Equal(now) {
		t.Errorf("a token with no expiry = %+v, %v; want created now and expiring in 90 days", def, err)
	}
	for _, tc := range []struct {
		name    string
		expires time.Time
		ok      bool
	}{
		{"now", now, false},
		{"before now", now.Add(-time.Second), false},
		{"in a nanosecond", now.Add(1), true},
		{"in exactly 365 days", now.Add(365 * 24 * time.Hour), true},
		{"a nanosecond past 365 days", now.Add(365*24*time.Hour + 1), false},
	} {
		_, _, err := s.CreatePersonalToken(ctx, alice, PurposeAPI, nil, tc.expires)
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("expiry %s: %v, want ok %v or ErrInvalid", tc.name, err, tc.ok)
		}
	}

	hour := now.Add(time.Hour)
	_, pull, err := s.CreatePersonalToken(ctx, alice, PurposePull, []core.RepoID{"npm-a"}, hour)
	if err != nil {
		t.Fatal(err)
	}
	_, api, err := s.CreatePersonalToken(ctx, alice, PurposeAPI, nil, hour)
	if err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Hour - 1)
	if _, err := s.Identify(ctx, bearer(pull), peer, nil, "npm-a"); err != nil {
		t.Errorf("Identify a nanosecond before the pull token expires: %v", err)
	}
	if _, err := s.APIToken(ctx, bearer(api)); err != nil {
		t.Errorf("APIToken a nanosecond before the api token expires: %v", err)
	}
	clock.advance(1)
	if _, err := s.Identify(ctx, bearer(pull), peer, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify when the pull token expires: %v, want ErrUnauthenticated", err)
	}
	if _, err := s.APIToken(ctx, bearer(api)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("APIToken when the api token expires: %v, want ErrUnauthenticated", err)
	}
}

// TestPersonalTokenPurposes: a pull token works only on the gateway and an api token only on the
// management API. A refused state answers ErrUnauthenticated before the repository check, so a
// disabled person's token or an api token never gets ErrForbidden, which the gateway answers
// with 403 instead of the challenge.
func TestPersonalTokenPurposes(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateUser(ctx, admin, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, admin, "alice", UserChange{Roles: roles(RoleDeveloper)}); err != nil {
		t.Fatal(err)
	}
	alice := Actor{ID: "alice"}
	pullTok, pull, err := s.CreatePersonalToken(ctx, alice, PurposePull, []core.RepoID{"npm-a"}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	_, api, err := s.CreatePersonalToken(ctx, alice, PurposeAPI, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}

	c, err := s.Identify(ctx, core.PresentedCredential{Scheme: "basic", Secret: pull}, peer, nil, "npm-a")
	if err != nil || c.ID != "alice" || c.Kind != core.ConsumerUser || c.Credential != pullTok.ID || c.Groups != nil || c.Source != peer.Addr() {
		t.Errorf("Identify with alice's pull token = %+v, %v; want the user consumer alice with no groups", c, err)
	}
	if _, err := s.Identify(ctx, bearer(pull), peer, nil, "npm-b"); !errors.Is(err, ErrForbidden) {
		t.Errorf("Identify with alice's pull token on a repository it lacks: %v, want ErrForbidden", err)
	}
	for _, repo := range []core.RepoID{"npm-a", "npm-b"} {
		if c, err := s.Identify(ctx, bearer(api), peer, nil, repo); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Identify with alice's api token on %s = %+v, %v; want ErrUnauthenticated", repo, c, err)
		}
	}
	if a, err := s.APIToken(ctx, bearer(api)); err != nil || a.ID != "alice" || !slices.Equal(a.Roles, []Role{RoleDeveloper}) {
		t.Errorf("APIToken with alice's api token = %+v, %v; want alice, a developer", a, err)
	}
	for name, cred := range map[string]core.PresentedCredential{
		"her pull token": bearer(pull), "her api token as basic": {Scheme: "basic", Secret: api}, "an unknown token": bearer(newSecret()),
	} {
		if a, err := s.APIToken(ctx, cred); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("APIToken with %s = %+v, %v; want ErrUnauthenticated", name, a, err)
		}
	}

	if _, err := s.UpdateUser(ctx, admin, "alice", UserChange{Disabled: flag(true)}); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []core.RepoID{"npm-a", "npm-b"} {
		if _, err := s.Identify(ctx, bearer(pull), peer, nil, repo); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Identify with a disabled person's pull token on %s: %v, want ErrUnauthenticated", repo, err)
		}
	}
	if _, err := s.APIToken(ctx, bearer(api)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("APIToken with a disabled person's api token: %v, want ErrUnauthenticated", err)
	}
	if ts, err := s.PersonalTokens(ctx, alice); err != nil || len(ts) != 2 || ts[0].Purpose != PurposePull || ts[1].Purpose != PurposeAPI {
		t.Errorf("PersonalTokens(alice) = %+v, %v; want her pull token, then her api token", ts, err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'token_changed' AND actor = 'alice' AND detail ->> 'account' = 'alice'`); n != 2 {
		t.Errorf("%d token_changed events with alice as actor and account, want 2", n)
	}
}

// TestPersonalTokensOnlyForPeople: the admin token, and a service account acting under its name,
// get ErrForbidden and no token, and hold no personal tokens.
func TestPersonalTokensOnlyForPeople(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	mustToken(t, s, "ci-a", "npm-a")
	before := count(t, db, `SELECT (SELECT count(*) FROM identity_token) + (SELECT count(*) FROM audit_event)`)
	for _, by := range []Actor{admin, {ID: "ci-a"}, {ID: "nobody"}} {
		if _, _, err := s.CreatePersonalToken(ctx, by, PurposePull, []core.RepoID{"npm-a"}, time.Time{}); !errors.Is(err, ErrForbidden) {
			t.Errorf("CreatePersonalToken by %s: %v, want ErrForbidden", by.ID, err)
		}
		if ts, err := s.PersonalTokens(ctx, by); err != nil || len(ts) != 0 {
			t.Errorf("PersonalTokens(%s) = %+v, %v; want none", by.ID, ts, err)
		}
	}
	if n := count(t, db, `SELECT (SELECT count(*) FROM identity_token) + (SELECT count(*) FROM audit_event)`); n != before {
		t.Errorf("refused creations added %d tokens and events", n-before)
	}
}

// TestPersonalTokenAuditFailure: a personal token whose event cannot be written is not created.
func TestPersonalTokenAuditFailure(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateUser(ctx, admin, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreatePersonalToken(ctx, Actor{ID: "alice"}, PurposeAPI, nil, time.Time{}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("CreatePersonalToken with audit failing: %v, want the injected error", err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_token`); n != 0 {
		t.Errorf("the failed creation left %d tokens", n)
	}
}

// TestUpgradeFromP41Database runs migration 5 over a database with a service token and a person
// that the previous migrations wrote. The service token becomes a pull token with no expiry and
// keeps identifying its service account, and the person creates a personal token.
func TestUpgradeFromP41Database(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	if err := db.Migrate(ctx, store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:4]}); err != nil {
		t.Fatal(err)
	}
	secret := newSecret()
	hash := sha256.Sum256([]byte(secret))
	if err := db.Write(ctx, func(tx store.Tx) error {
		for _, q := range []string{
			`INSERT INTO identity_account (id, kind, created_at) VALUES ('ci-a', 'service', 1), ('alice', 'user', 1)`,
			`INSERT INTO identity_token (id, account_id, hash, repos, created_at) VALUES ('t-ci-a', 'ci-a', ?, '["npm-a"]', 1)`,
		} {
			if _, err := tx.Exec(q, hash[:]); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, db, rec, Config{Repos: []core.RepoID{"npm-a"}})
	if err != nil {
		t.Fatal(err)
	}
	if v := count(t, db, `SELECT version FROM schema_version WHERE owner = 'identity'`); v != len(schema.Migrations) {
		t.Errorf("identity schema version %d, want %d", v, len(schema.Migrations))
	}
	if n := count(t, db, `SELECT count(*) FROM identity_token WHERE id = 't-ci-a' AND purpose = 'pull' AND expires_at IS NULL`); n != 1 {
		t.Error("ci-a's token is not a pull token with no expiry after the upgrade")
	}
	c, err := s.Identify(ctx, bearer(secret), peer, nil, "npm-a")
	if err != nil || c.ID != "ci-a" || c.Kind != core.ConsumerService || c.Credential != "t-ci-a" {
		t.Errorf("Identify with ci-a's token after the upgrade = %+v, %v; want the service consumer ci-a", c, err)
	}
	if _, _, err := s.CreatePersonalToken(ctx, Actor{ID: "alice"}, PurposePull, []core.RepoID{"npm-a"}, time.Time{}); err != nil {
		t.Errorf("CreatePersonalToken for alice after the upgrade: %v", err)
	}
}
