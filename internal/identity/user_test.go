// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

func roles(rs ...Role) *[]Role { return &rs }
func flag(b bool) *bool        { return &b }

// events returns the kind and detail of every audit event of the given kinds, oldest first.
func events(t *testing.T, db *store.DB, kinds ...audit.Kind) []string {
	t.Helper()
	var out []string
	err := db.Read(context.Background(), func(tx store.Tx) error {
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
			if slices.Contains(kinds, audit.Kind(kind)) {
				out = append(out, kind+" "+actor+" "+detail)
			}
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReservedAndInvalidNames(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	for _, name := range []core.ConsumerID{"admin", "anonymous", "", "Alice", "alice@example.com", "dex:alice"} {
		if _, err := s.CreateUser(ctx, admin, name, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("CreateUser(%q): %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.CreateAccount(ctx, admin, "admin"); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "reserved") {
		t.Errorf("CreateAccount(admin): %v, want ErrInvalid naming the reservation", err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_account`) + count(t, db, `SELECT count(*) FROM audit_event`); n != 0 {
		t.Errorf("refused creations left %d accounts and events, want 0", n)
	}
}

// TestServiceTokenOnlyForServiceAccounts: the service-token path never mints a token for a
// person, and Identify refuses a person's token with no expiry, inserted as only a corrupt
// database could hold one, because only a service token may never expire.
func TestServiceTokenOnlyForServiceAccounts(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateUser(ctx, admin, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateToken(ctx, admin, "alice", []core.RepoID{"npm-a"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("CreateToken for person alice: %v, want ErrNotFound", err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_token`); n != 0 {
		t.Errorf("%d token rows, want 0", n)
	}
	if got := events(t, db, audit.TokenChanged); len(got) != 0 {
		t.Errorf("token events %v, want none", got)
	}

	secret := newSecret()
	hash := sha256.Sum256([]byte(secret))
	if err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, created_at) VALUES ('t', 'alice', ?, '["npm-a"]', 0)`, hash[:])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if c, err := s.Identify(ctx, bearer(secret), peer, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify with a person's token that never expires = %+v, %v; want ErrUnauthenticated", c, err)
	}
}

// TestUpgradeFromTrunkDatabase runs migration 3 over the two migrations that trunk wrote, with a
// service account named admin and its token, as trunk allowed. The token keeps identifying the
// service consumer admin, and the name stays closed to people.
func TestUpgradeFromTrunkDatabase(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	if err := db.Migrate(ctx, store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:2]}); err != nil {
		t.Fatal(err)
	}
	secret := newSecret()
	hash := sha256.Sum256([]byte(secret))
	if err := db.Write(ctx, func(tx store.Tx) error {
		if _, err := tx.Exec(`INSERT INTO identity_account (id, created_at) VALUES ('admin', 1)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, created_at) VALUES ('t-admin', 'admin', ?, '["npm-a"]', 1)`, hash[:])
		return err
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
	c, err := s.Identify(ctx, bearer(secret), peer, nil, "npm-a")
	if err != nil || c.ID != "admin" || c.Kind != core.ConsumerService || c.Credential != "t-admin" {
		t.Errorf("Identify with trunk's admin token = %+v, %v; want the service consumer admin", c, err)
	}
	if _, err := s.CreateUser(ctx, admin, "admin", "Admin"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateUser(admin) after the upgrade: %v, want ErrInvalid", err)
	}
	if us, err := s.Users(ctx); err != nil || len(us) != 0 {
		t.Errorf("Users after the upgrade = %+v, %v; want none", us, err)
	}
}

func TestUserChanges(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	by := Actor{ID: "operator"}
	created, err := s.CreateUser(ctx, by, "alice", "Alice Example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAccount(ctx, by, "ci-a"); err != nil {
		t.Fatal(err)
	}

	steps := []struct {
		change    UserChange
		roles     []Role
		disabled  bool
		newEvents []string
	}{
		{UserChange{Roles: roles(RoleViewer, RoleDeveloper, RoleViewer)}, []Role{RoleDeveloper, RoleViewer}, false,
			[]string{`user_roles_changed operator {"account":"alice","added":["developer","viewer"],"removed":[]}`}},
		{UserChange{Roles: roles(RoleViewer, RoleDeveloper)}, []Role{RoleDeveloper, RoleViewer}, false, nil},
		{UserChange{Roles: roles(RoleDeveloper, RolePolicyAdmin)}, []Role{RoleDeveloper, RolePolicyAdmin}, false,
			[]string{`user_roles_changed operator {"account":"alice","added":["policy_admin"],"removed":["viewer"]}`}},
		{UserChange{Disabled: flag(true)}, []Role{RoleDeveloper, RolePolicyAdmin}, true,
			[]string{`user_disabled operator {"account":"alice","disabled":true}`}},
		{UserChange{Disabled: flag(true), Roles: roles(RolePolicyAdmin, RoleDeveloper)}, []Role{RoleDeveloper, RolePolicyAdmin}, true, nil},
		{UserChange{Disabled: flag(false), Roles: roles()}, []Role{}, false, []string{
			`user_roles_changed operator {"account":"alice","added":[],"removed":["developer","policy_admin"]}`,
			`user_disabled operator {"account":"alice","disabled":false}`,
		}},
		{UserChange{}, []Role{}, false, nil},
	}
	kinds := []audit.Kind{audit.UserRolesChanged, audit.UserDisabled}
	for i, step := range steps {
		before := events(t, db, kinds...)
		u, err := s.UpdateUser(ctx, by, "alice", step.change)
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if !slices.Equal(u.Roles, step.roles) || u.DisabledAt.IsZero() == step.disabled || u.Name != "alice" ||
			u.DisplayName != "Alice Example" || !u.CreatedAt.Equal(created.CreatedAt) {
			t.Errorf("step %d: UpdateUser = %+v, want roles %v and disabled %v", i, u, step.roles, step.disabled)
		}
		listed, err := s.Users(ctx)
		if err != nil || len(listed) != 1 || !slices.Equal(listed[0].Roles, u.Roles) || !listed[0].DisabledAt.Equal(u.DisabledAt) {
			t.Errorf("step %d: Users = %+v, %v; want only %+v", i, listed, err, u)
		}
		if got := events(t, db, kinds...)[len(before):]; !slices.Equal(got, step.newEvents) {
			t.Errorf("step %d wrote events %q, want %q", i, got, step.newEvents)
		}
	}
	if got := events(t, db, audit.UserCreated); !slices.Equal(got, []string{`user_created operator {"account":"alice"}`}) {
		t.Errorf("user_created events %q", got)
	}

	before := count(t, db, `SELECT count(*) FROM audit_event`)
	for _, tc := range []struct {
		account core.ConsumerID
		change  UserChange
		want    error
	}{
		{"alice", UserChange{Roles: roles(RoleViewer, "superuser")}, ErrInvalid},
		{"alice", UserChange{Roles: roles("")}, ErrInvalid},
		{"bob", UserChange{Disabled: flag(true)}, ErrNotFound},
		{"ci-a", UserChange{Roles: roles(RoleAdmin)}, ErrNotFound},
		{"ci-a", UserChange{Disabled: flag(true)}, ErrNotFound},
	} {
		if _, err := s.UpdateUser(ctx, by, tc.account, tc.change); !errors.Is(err, tc.want) {
			t.Errorf("UpdateUser(%s): %v, want %v", tc.account, err, tc.want)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event`); n != before {
		t.Errorf("refused changes wrote %d events", n-before)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_role`) + count(t, db, `SELECT count(*) FROM identity_account WHERE disabled_at IS NOT NULL`); n != 0 {
		t.Errorf("refused changes left %d roles or disabled accounts", n)
	}
}

// TestAuditFailureBlocksUserChanges uses the P4 fault switch: a trigger that fails every insert
// into audit_event. A change to a person whose event cannot be written must not happen.
func TestAuditFailureBlocksUserChanges(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateUser(ctx, admin, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, admin, "alice", UserChange{Roles: roles(RoleViewer)}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, admin, "bob", ""); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("CreateUser with audit failing: %v, want the injected error", err)
	}
	for _, c := range []UserChange{{Roles: roles(RoleAdmin)}, {Roles: roles()}, {Disabled: flag(true)}} {
		if _, err := s.UpdateUser(ctx, admin, "alice", c); err == nil || !strings.Contains(err.Error(), "injected") {
			t.Errorf("UpdateUser(%+v) with audit failing: %v, want the injected error", c, err)
		}
	}
	us, err := s.Users(ctx)
	if err != nil || len(us) != 1 || !slices.Equal(us[0].Roles, []Role{RoleViewer}) || !us[0].DisabledAt.IsZero() {
		t.Errorf("Users after the failed changes = %+v, %v; want alice alone, enabled, with viewer", us, err)
	}
}

// TestDisableEndsSessions: disabling a person deletes their sessions in the same write, so
// enabling them again within the idle window does not bring back a session that may have been
// stolen. Another person's session stays.
func TestDisableEndsSessions(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	alicePassword, bobPassword := mustPerson(t, s, "alice"), mustPerson(t, s, "bob")
	_, alice, err := s.SignIn(ctx, client, "alice", alicePassword)
	if err != nil {
		t.Fatal(err)
	}
	_, bob, err := s.SignIn(ctx, client, "bob", bobPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, admin, "alice", UserChange{Disabled: flag(true)}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_session WHERE account_id = 'alice'`); n != 0 {
		t.Errorf("%d sessions of alice after she was disabled, want 0", n)
	}
	if _, err := s.UpdateUser(ctx, admin, "alice", UserChange{Disabled: flag(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, alice); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("alice's session from before she was disabled, once enabled again: %v, want ErrUnauthenticated", err)
	}
	if by, err := s.Session(ctx, bob); err != nil || by.ID != "bob" {
		t.Errorf("bob's session: %v %v, want bob", by, err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", alicePassword); err != nil {
		t.Errorf("alice signs in again: %v", err)
	}
}
