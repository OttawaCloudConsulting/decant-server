// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// TestBootstrap: the bootstrap token creates one local Admin with one event, and then never works
// again, also for a new service on the same database that still has the token.
func TestBootstrap(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	password := rand.Text()

	for _, tc := range []struct {
		name     string
		token    string
		account  core.ConsumerID
		password string
		want     error
	}{
		{"wrong token", "x" + bootstrapToken[1:], "root", password, ErrUnauthenticated},
		{"empty token", "", "root", password, ErrUnauthenticated},
		{"reserved name", bootstrapToken, "admin", password, ErrInvalid},
		{"provider-style name", bootstrapToken, "dex1:root", password, ErrInvalid},
		{"short password", bootstrapToken, "root", "fourteen chars", ErrInvalid},
	} {
		if _, err := s.Bootstrap(ctx, client, tc.token, tc.account, tc.password); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event`) + count(t, db, `SELECT count(*) FROM identity_account`); n != 0 {
		t.Errorf("refused bootstraps wrote %d events and accounts", n)
	}

	u, err := s.Bootstrap(ctx, client, bootstrapToken, "root", password)
	if err != nil || u.Name != "root" || !slices.Equal(u.Roles, []Role{RoleAdmin}) {
		t.Fatalf("Bootstrap = %+v, %v; want the Admin root", u, err)
	}
	if got := events(t, db, audit.BootstrapCompleted); !slices.Equal(got, []string{`bootstrap_completed root {"account":"root"}`}) ||
		count(t, db, `SELECT count(*) FROM audit_event`) != 1 {
		t.Errorf("bootstrap_completed events %q, want it to be the only event", got)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE source = ?`, client.String()); n != 1 {
		t.Errorf("bootstrap_completed does not name the source %s", client)
	}
	if done, err := s.Bootstrapped(ctx); err != nil || !done {
		t.Errorf("Bootstrapped = %v, %v; want true", done, err)
	}
	if by, _, err := s.SignIn(ctx, client, "root", password); err != nil || !slices.Equal(by.Roles, []Role{RoleAdmin}) {
		t.Errorf("root signs in = %+v, %v; want an Admin", by, err)
	}

	before := dump(t, db)
	if _, err := s.Bootstrap(ctx, client, bootstrapToken, "second", password); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a second bootstrap: %v, want ErrUnauthenticated", err)
	}
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	restarted, err := New(ctx, db, rec, Config{BootstrapToken: bootstrapToken})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Bootstrap(ctx, client, bootstrapToken, "second", password); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a bootstrap after a restart with the token still set: %v, want ErrUnauthenticated", err)
	}
	if after := dump(t, db); after != before {
		t.Errorf("refused bootstraps changed the database:\n%s\nwant\n%s", after, before)
	}
}

// TestBootstrapTakesNoShortToken: a service whose bootstrap token is too short takes no token.
func TestBootstrapTakesNoShortToken(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	short := strings.Repeat("x", MinBootstrapToken-1)
	s, err := New(ctx, db, rec, Config{BootstrapToken: short})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{short, ""} {
		if _, err := s.Bootstrap(ctx, client, token, "root", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Bootstrap with a %d-character token: %v, want ErrUnauthenticated", len(token), err)
		}
	}
}

// TestBootstrapNameTaken: a bootstrap for a name that an account holds creates nothing and leaves
// bootstrap open.
func TestBootstrapNameTaken(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateAccount(ctx, admin, "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Bootstrap(ctx, client, bootstrapToken, "ci", rand.Text()); !errors.Is(err, ErrExists) {
		t.Errorf("Bootstrap of the service account's name: %v, want ErrExists", err)
	}
	if done, err := s.Bootstrapped(ctx); err != nil || done {
		t.Errorf("Bootstrapped = %v, %v; want false", done, err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_role`); n != 0 {
		t.Errorf("%d roles after the refused bootstrap", n)
	}
}

// TestReopenBootstrap: reopening deletes the bootstrap row with one bootstrap_reopened event and
// sets local sign-in to all, so that a new bootstrap creates a local Admin who can sign in.
func TestReopenBootstrap(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	if reopened, err := s.ReopenBootstrap(ctx); err != nil || reopened {
		t.Errorf("ReopenBootstrap before bootstrap = %v, %v; want false", reopened, err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event`); n != 0 {
		t.Errorf("ReopenBootstrap before bootstrap wrote %d events", n)
	}
	mustBreakGlass(t, s, "root")
	if _, err := s.SetLocalSignIn(ctx, admin, LocalSignInBreakGlassOnly); err != nil {
		t.Fatal(err)
	}

	mark := count(t, db, `SELECT count(*) FROM audit_event`)
	if reopened, err := s.ReopenBootstrap(ctx); err != nil || !reopened {
		t.Fatalf("ReopenBootstrap = %v, %v; want true", reopened, err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event`) - mark; n != 2 {
		t.Errorf("ReopenBootstrap wrote %d events, want 2", n)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'bootstrap_reopened' AND actor = ''`); n != 1 {
		t.Errorf("%d bootstrap_reopened events with no actor, want 1", n)
	}
	if got := events(t, db, audit.LocalSignInChanged); len(got) != 2 || got[1] != `local_sign_in_changed  {"mode":"all"}` {
		t.Errorf("local_sign_in_changed events %q, want the last to set all with no actor", got)
	}
	if done, err := s.Bootstrapped(ctx); err != nil || done {
		t.Errorf("Bootstrapped after reopening = %v, %v; want false", done, err)
	}
	password := rand.Text()
	if _, err := s.Bootstrap(ctx, client, bootstrapToken, "second", password); err != nil {
		t.Fatalf("Bootstrap after reopening: %v", err)
	}
	if by, _, err := s.SignIn(ctx, client, "second", password); err != nil || !slices.Equal(by.Roles, []Role{RoleAdmin}) {
		t.Errorf("the new Admin signs in = %+v, %v; want an Admin", by, err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'bootstrap_reopened'`); n != 1 {
		t.Errorf("%d bootstrap_reopened events, want 1", n)
	}
}

// TestLastWayIn: the last enabled local Admin cannot be disabled or demoted, and the last enabled
// break-glass Admin cannot be cleared or disabled. A provider Admin does not count. With a second
// local Admin, each change succeeds. Only a local Admin may be break-glass.
func TestLastWayIn(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	mustBootstrap(t, s, "root")
	mustPerson(t, s, "bob", RoleAdmin)
	if err := db.Write(ctx, func(tx store.Tx) error {
		_, err := tx.Exec(`INSERT INTO identity_provider_link (issuer, subject, account_id, signed_in_at, groups, claim_roles)
			VALUES ('https://dex1.example', 'bob', 'bob', 1, '[]', '[]')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mustPerson(t, s, "dave", RoleDeveloper)

	refuse := func(what string, account core.ConsumerID, c UserChange, msg string) {
		t.Helper()
		before := dump(t, db)
		if _, err := s.UpdateUser(ctx, admin, account, c); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want ErrInvalid containing %q", what, err, msg)
		}
		if after := dump(t, db); after != before {
			t.Errorf("%s changed the database", what)
		}
	}
	allow := func(what string, account core.ConsumerID, c UserChange) {
		t.Helper()
		if _, err := s.UpdateUser(ctx, admin, account, c); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	const lastAdmin, lastBreakGlass, notAdmin = "is the last enabled local Admin", "is the last enabled break-glass Admin", "only a local Admin may be break-glass"

	refuse("disable the last local Admin beside a provider Admin", "root", UserChange{Disabled: flag(true)}, lastAdmin)
	refuse("demote the last local Admin", "root", UserChange{Roles: roles(RoleDeveloper)}, lastAdmin)
	refuse("break-glass for a developer", "dave", UserChange{BreakGlass: flag(true)}, notAdmin)
	refuse("break-glass for a provider Admin", "bob", UserChange{BreakGlass: flag(true)}, "signs in through a provider")
	allow("break-glass for root", "root", UserChange{BreakGlass: flag(true)})
	refuse("clear break-glass on the last break-glass Admin", "root", UserChange{BreakGlass: flag(false)}, lastBreakGlass)
	refuse("demote a break-glass Admin", "root", UserChange{Roles: roles(RoleDeveloper)}, notAdmin)

	allow("a second local Admin", "dave", UserChange{Roles: roles(RoleAdmin)})
	refuse("disable the last break-glass Admin", "root", UserChange{Disabled: flag(true)}, lastBreakGlass)
	allow("break-glass for the second local Admin", "dave", UserChange{BreakGlass: flag(true)})
	allow("clear break-glass on root", "root", UserChange{BreakGlass: flag(false)})
	allow("disable root", "root", UserChange{Disabled: flag(true)})
	allow("enable root", "root", UserChange{Disabled: flag(false)})
	allow("demote root", "root", UserChange{Roles: roles()})
	refuse("disable the last local Admin", "dave", UserChange{Disabled: flag(true)}, lastAdmin)
	allow("promote root and mark break-glass at once", "root", UserChange{Roles: roles(RoleAdmin), BreakGlass: flag(true)})
	allow("demote dave and clear break-glass at once", "dave", UserChange{Roles: roles(RoleDeveloper), BreakGlass: flag(false)})

	if got := events(t, db, audit.BreakGlassChanged); !slices.Equal(got, []string{
		`break_glass_changed admin {"account":"root","break_glass":true}`,
		`break_glass_changed admin {"account":"dave","break_glass":true}`,
		`break_glass_changed admin {"account":"root","break_glass":false}`,
		`break_glass_changed admin {"account":"root","break_glass":true}`,
		`break_glass_changed admin {"account":"dave","break_glass":false}`,
	}) {
		t.Errorf("break_glass_changed events %q", got)
	}
	us, err := s.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		if u.BreakGlass != (u.Name == "root") {
			t.Errorf("%s has break_glass %v at the end, want only root", u.Name, u.BreakGlass)
		}
	}
}

// TestLastWayInNeedsAPassword: a local Admin with no password cannot sign in, so they are no way
// in. They do not count as the second local Admin or the second break-glass Admin, and
// break_glass_only needs a break-glass Admin with a password. Once they have a password, they count.
func TestLastWayInNeedsAPassword(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	mustBootstrap(t, s, "root")
	if _, err := s.CreateUser(ctx, admin, "nopw", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, admin, "nopw", UserChange{Roles: roles(RoleAdmin), BreakGlass: flag(true)}); err != nil {
		t.Fatal(err)
	}
	refuse := func(what string, err error, msg string) {
		t.Helper()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v, want ErrInvalid containing %q", what, err, msg)
		}
	}
	const lastAdmin, lastBreakGlass, noBreakGlass = "is the last enabled local Admin", "is the last enabled break-glass Admin", "no enabled local Admin with a password is break-glass"

	before := dump(t, db)
	_, err := s.SetLocalSignIn(ctx, admin, LocalSignInBreakGlassOnly)
	refuse("break_glass_only with only a break-glass Admin who has no password", err, noBreakGlass)
	_, err = s.UpdateUser(ctx, admin, "root", UserChange{Disabled: flag(true)})
	refuse("disable root beside an Admin with no password", err, lastAdmin)
	_, err = s.UpdateUser(ctx, admin, "root", UserChange{Roles: roles(RoleDeveloper)})
	refuse("demote root beside an Admin with no password", err, lastAdmin)
	if after := dump(t, db); after != before {
		t.Error("a refused change changed the database")
	}

	if _, err := s.UpdateUser(ctx, admin, "root", UserChange{BreakGlass: flag(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateUser(ctx, admin, "root", UserChange{BreakGlass: flag(false)})
	refuse("clear break-glass on root beside a break-glass Admin with no password", err, lastBreakGlass)

	if err := s.SetPassword(ctx, admin, "nopw", "", rand.Text()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, admin, "root", UserChange{BreakGlass: flag(false)}); err != nil {
		t.Errorf("clear break-glass on root once nopw has a password: %v", err)
	}
	if _, err := s.UpdateUser(ctx, admin, "root", UserChange{Disabled: flag(true)}); err != nil {
		t.Errorf("disable root once nopw has a password: %v", err)
	}
}

// TestLocalSignInSwitch: break_glass_only needs a break-glass Admin. Under it, a break-glass Admin
// signs in, and another Admin's right password gets ErrForbidden while a wrong one still gets
// ErrUnauthenticated, so the switch tells nothing to someone without the password.
func TestLocalSignInSwitch(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	rootPassword := mustBootstrap(t, s, "root")
	alicePassword := mustPerson(t, s, "alice", RoleAdmin)

	if _, err := s.SetLocalSignIn(ctx, admin, LocalSignInBreakGlassOnly); !errors.Is(err, ErrInvalid) {
		t.Errorf("break_glass_only with no break-glass Admin: %v, want ErrInvalid", err)
	}
	if _, err := s.SetLocalSignIn(ctx, admin, "none"); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown mode: %v, want ErrInvalid", err)
	}
	mustBreakGlass(t, s, "root")
	for range 2 {
		if mode, err := s.SetLocalSignIn(ctx, admin, LocalSignInBreakGlassOnly); err != nil || mode != LocalSignInBreakGlassOnly {
			t.Fatalf("SetLocalSignIn = %q, %v", mode, err)
		}
	}
	if got := events(t, db, audit.LocalSignInChanged); !slices.Equal(got, []string{`local_sign_in_changed admin {"mode":"break_glass_only"}`}) {
		t.Errorf("local_sign_in_changed events %q, want one", got)
	}
	if mode, err := s.LocalSignIn(ctx); err != nil || mode != LocalSignInBreakGlassOnly {
		t.Errorf("LocalSignIn = %q, %v", mode, err)
	}

	if _, _, err := s.SignIn(ctx, client, "root", rootPassword); err != nil {
		t.Errorf("the break-glass Admin under break_glass_only: %v", err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", alicePassword); !errors.Is(err, ErrForbidden) {
		t.Errorf("another Admin's right password under break_glass_only: %v, want ErrForbidden", err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("another Admin's wrong password under break_glass_only: %v, want ErrUnauthenticated", err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed' AND detail ->> 'reason' = 'break_glass_only' AND detail ->> 'account' = 'alice'`); n != 1 {
		t.Errorf("%d sign_in_failed events with the reason break_glass_only, want 1", n)
	}
	if n := count(t, db, `SELECT sign_in_failures FROM identity_account WHERE id = 'alice'`); n != 1 {
		t.Errorf("alice has %d failures, want 1: the wrong password, and not the refusal", n)
	}
	if _, err := s.SetLocalSignIn(ctx, admin, LocalSignInAll); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", alicePassword); err != nil {
		t.Errorf("alice after local sign-in is all again: %v", err)
	}
}

// mustBootstrap bootstraps the local Admin name and returns their password.
func mustBootstrap(t *testing.T, s *Service, name core.ConsumerID) string {
	t.Helper()
	password := rand.Text()
	if _, err := s.Bootstrap(context.Background(), client, bootstrapToken, name, password); err != nil {
		t.Fatal(err)
	}
	return password
}

// mustBreakGlass marks the local Admin name as break-glass, bootstrapping them first when no
// account has the name.
func mustBreakGlass(t *testing.T, s *Service, name core.ConsumerID) {
	t.Helper()
	ctx := context.Background()
	if us, err := s.Users(ctx); err != nil || !slices.ContainsFunc(us, func(u User) bool { return u.Name == name }) {
		mustBootstrap(t, s, name)
	}
	if _, err := s.UpdateUser(ctx, admin, name, UserChange{BreakGlass: flag(true)}); err != nil {
		t.Fatal(err)
	}
}
