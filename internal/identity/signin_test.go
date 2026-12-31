// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// recordingHasher is argon2id with tiny parameters that counts its calls.
type recordingHasher struct {
	argon2id
	calls atomic.Int64
}

func (h *recordingHasher) hash(password string) string {
	h.calls.Add(1)
	return h.argon2id.hash(password)
}

func (h *recordingHasher) check(encoded, password string) bool {
	h.calls.Add(1)
	return h.argon2id.check(encoded, password)
}

// testClock is the clock of sign-ins and sessions in tests.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

var (
	client = netip.MustParseAddr("203.0.113.9")
	// mallory sends the failures in tests that do not want client limited.
	mallory = netip.MustParseAddr("198.51.100.66")
)

// newSignInService returns a service on a test clock with a recording hasher, which has made no
// call yet.
func newSignInService(t *testing.T) (*Service, *store.DB, *testClock, *recordingHasher) {
	t.Helper()
	s, db := newService(t)
	clock := &testClock{t: time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)}
	h := &recordingHasher{argon2id: argon2id{memory: 8, passes: 1}}
	s.now, s.hasher, s.dummy = clock.now, h, h.argon2id.hash(rand.Text())
	return s, db, clock, h
}

// mustPerson creates the local person name with the given roles and a random password, which it
// returns.
func mustPerson(t *testing.T, s *Service, name core.ConsumerID, rs ...Role) string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.CreateUser(ctx, admin, name, ""); err != nil {
		t.Fatal(err)
	}
	if len(rs) > 0 {
		if _, err := s.UpdateUser(ctx, admin, name, UserChange{Roles: &rs}); err != nil {
			t.Fatal(err)
		}
	}
	password := rand.Text()
	if err := s.SetPassword(ctx, Actor{ID: AdminActor, Roles: []Role{RoleAdmin}}, name, "", password); err != nil {
		t.Fatal(err)
	}
	return password
}

// signInEvents returns each sign-in event as "kind actor source detail", oldest first.
func signInEvents(t *testing.T, db *store.DB) []string {
	t.Helper()
	var out []string
	err := db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT kind, actor, source, detail FROM audit_event
			WHERE kind IN ('sign_in', 'sign_in_failed', 'account_locked') ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind, actor, source, detail string
			if err := rows.Scan(&kind, &actor, &source, &detail); err != nil {
				return err
			}
			out = append(out, strings.Join([]string{kind, actor, source, detail}, " "))
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// dump returns every row of the identity_ tables and audit_event, to show that a call wrote
// nothing.
func dump(t *testing.T, db *store.DB) string {
	t.Helper()
	var b strings.Builder
	err := db.Read(context.Background(), func(tx store.Tx) error {
		for _, table := range []string{"identity_account", "identity_token", "identity_role", "identity_session",
			"identity_sign_in_source", "identity_anonymous", "identity_provider_link", "identity_bootstrap", "identity_local_sign_in",
			"identity_sign_in_key", "identity_retired_name", "audit_event"} {
			rows, err := tx.Query(`SELECT * FROM ` + table + ` ORDER BY 1`)
			if err != nil {
				return err
			}
			cols, _ := rows.Columns()
			for rows.Next() {
				vals := make([]any, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					rows.Close()
					return err
				}
				fmt.Fprintln(&b, table, vals)
			}
			rows.Close()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestSignIn(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	password := mustPerson(t, s, "alice", RoleDeveloper)

	by, secret, err := s.SignIn(ctx, client, "alice", password)
	if err != nil || by.ID != "alice" || len(by.Roles) != 1 || by.Roles[0] != RoleDeveloper || secret == "" {
		t.Fatalf("SignIn with the right password = %+v, %q, %v; want alice, a developer, and a secret", by, secret, err)
	}
	got, err := s.Session(ctx, secret)
	if err != nil || got.ID != "alice" || len(got.Roles) != 1 {
		t.Errorf("Session = %+v, %v; want alice", got, err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_session`); n != 1 {
		t.Errorf("%d sessions stored, want 1", n)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_session WHERE hash = ?`, []byte(secret)); n != 0 {
		t.Error("the session's secret is stored")
	}

	if _, _, err := s.SignIn(ctx, client, "alice", password+"x"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("SignIn with a wrong password: %v, want ErrUnauthenticated", err)
	}
	want := []string{
		`sign_in alice 203.0.113.9 {"account":"alice"}`,
		`sign_in_failed  203.0.113.9 {"account":"alice","reason":"bad_password"}`,
	}
	if got := signInEvents(t, db); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestLockout locks alice with 5 failures. The right password then gets ErrUnauthenticated with
// no hash until the lock ends.
func TestLockout(t *testing.T) {
	ctx := context.Background()
	s, db, clock, h := newSignInService(t)
	password := mustPerson(t, s, "alice")

	for i := range accountLimit {
		if _, _, err := s.SignIn(ctx, mallory, "alice", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("failure %d: %v, want ErrUnauthenticated", i+1, err)
		}
		clock.advance(time.Minute)
	}
	lockedAt := clock.now().Add(-time.Minute)
	want := []string{}
	for range accountLimit {
		want = append(want, `sign_in_failed  198.51.100.66 {"account":"alice","reason":"bad_password"}`)
	}
	want = append(want, fmt.Sprintf(`account_locked  198.51.100.66 {"account":"alice","locked_until":"%s"}`,
		lockedAt.Add(lockFor).Format(time.RFC3339Nano)))
	if got := signInEvents(t, db); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	calls := h.calls.Load()
	if _, _, err := s.SignIn(ctx, client, "alice", password); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the right password while locked: %v, want ErrUnauthenticated", err)
	}
	if n := h.calls.Load() - calls; n != 0 {
		t.Errorf("a locked sign-in made %d hash calls, want 0", n)
	}
	got := signInEvents(t, db)
	if last := got[len(got)-1]; last != `sign_in_failed  203.0.113.9 {"account":"alice","reason":"locked"}` {
		t.Errorf("last event %q, want sign_in_failed with the reason locked", last)
	}

	clock.advance(lockedAt.Add(lockFor).Sub(clock.now()) - time.Second)
	if _, _, err := s.SignIn(ctx, client, "alice", password); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a second before the lock ends: %v, want ErrUnauthenticated", err)
	}
	clock.advance(time.Second)
	if _, _, err := s.SignIn(ctx, client, "alice", password); err != nil {
		t.Errorf("when the lock ends: %v, want a session", err)
	}
}

// TestSourceLimit sends 20 failures from one source, which ends the source's window, and then
// a 21st, which is refused before any hash, write or event.
func TestSourceLimit(t *testing.T) {
	ctx := context.Background()
	s, db, clock, h := newSignInService(t)
	password := mustPerson(t, s, "alice")
	mustPerson(t, s, "bob")

	for i := range sourceLimit {
		name := "nobody"
		if i%2 == 0 {
			name = "bob"
		}
		if _, _, err := s.SignIn(ctx, mallory, name, rand.Text()); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("failure %d: %v, want ErrUnauthenticated", i+1, err)
		}
		clock.advance(10 * time.Second)
	}
	before, calls, limited := dump(t, db), h.calls.Load(), signInLimited.Value()
	_, _, err := s.SignIn(ctx, mallory, "alice", password)
	var lim *LimitedError
	if !errors.As(err, &lim) || lim.RetryAfter != failureWindow-sourceLimit*10*time.Second {
		t.Fatalf("21st sign-in: %v, want a LimitedError for the rest of the window, %v", err, failureWindow-sourceLimit*10*time.Second)
	}
	if n := h.calls.Load() - calls; n != 0 {
		t.Errorf("the 21st sign-in made %d hash calls, want 0", n)
	}
	if after := dump(t, db); after != before {
		t.Errorf("the 21st sign-in wrote rows:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if n := signInLimited.Value() - limited; n != 1 {
		t.Errorf("sign_in_limited moved by %d, want 1", n)
	}

	if _, _, err := s.SignIn(ctx, client, "alice", password); err != nil {
		t.Errorf("another source: %v, want a session", err)
	}
	clock.advance(failureWindow)
	if _, _, err := s.SignIn(ctx, mallory, "alice", password); err != nil {
		t.Errorf("once the window ends: %v, want a session", err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_sign_in_source WHERE source = ?`, mallory.String()); n != 0 {
		t.Errorf("the next failure left the row of a source whose window ended")
	}
}

// A successful check still holds its slot until the session is written. With two slots,
// another name from the same source must leave the second slot for another source.
func TestSignInCapacityBySource(t *testing.T) {
	ctx := context.Background()
	s, db, _, h := newSignInService(t)
	s.slots = make(chan struct{}, 2)
	alice := mustPerson(t, s, "alice")
	bob := mustPerson(t, s, "bob")
	s.hasher = &hookHasher{recordingHasher: h, hook: func() {
		before, calls := dump(t, db), h.calls.Load()
		_, _, err := s.SignIn(ctx, netip.MustParseAddr("::ffff:203.0.113.9"), "bob", bob)
		var limited *LimitedError
		if !errors.As(err, &limited) || limited.RetryAfter != time.Second {
			t.Fatalf("second sign-in from one source: %v, want a one-second retry", err)
		}
		if h.calls.Load() != calls || dump(t, db) != before {
			t.Fatal("refused sign-in hashed or wrote to the database")
		}
		if _, _, err := s.SignIn(ctx, mallory, "bob", bob); err != nil {
			t.Fatalf("other source: %v", err)
		}
	}}
	if _, _, err := s.SignIn(ctx, client, "alice", alice); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SignIn(ctx, client, "bob", bob); err != nil {
		t.Fatalf("retry after slot release: %v", err)
	}
}

// TestBurstFromOneSource sends 3 times the limit at once from one source. Attempts that queued for
// a hash slot read the failures that finished meanwhile, so the hashes stay within the bound that
// section 3.7 gives, and only the first 20 failures write an event.
func TestBurstFromOneSource(t *testing.T) {
	ctx := context.Background()
	s, db, _, h := newSignInService(t)
	// Allow a full failure window to enter at once, even on a single-core host.
	s.slots = make(chan struct{}, 2*sourceLimit)
	mustPerson(t, s, "alice")
	calls := h.calls.Load()
	var wg sync.WaitGroup
	var refused, failed atomic.Int64
	for range 3 * sourceLimit {
		wg.Go(func() {
			_, _, err := s.SignIn(ctx, mallory, "nobody", rand.Text())
			var lim *LimitedError
			switch {
			case errors.As(err, &lim):
				refused.Add(1)
			case errors.Is(err, ErrUnauthenticated):
				failed.Add(1)
			default:
				t.Errorf("SignIn: %v", err)
			}
		})
	}
	wg.Wait()
	if failed.Load() != sourceLimit || refused.Load() != 2*sourceLimit {
		t.Errorf("%d failed and %d refused, want %d and %d", failed.Load(), refused.Load(), sourceLimit, 2*sourceLimit)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'sign_in_failed'`); n != sourceLimit {
		t.Errorf("%d sign_in_failed events, want %d", n, sourceLimit)
	}
	if n, most := h.calls.Load()-calls, int64(sourceLimit+cap(s.slots)-1); n > most {
		t.Errorf("%d hashes, want at most %d", n, most)
	}
}

// TestEveryNameCostsOneHash signs in as a name with no person, a service account and a person
// with no password. Each costs exactly one hash, and the event of a name with no person holds
// neither the typed name nor the password.
func TestEveryNameCostsOneHash(t *testing.T) {
	ctx := context.Background()
	s, db, _, h := newSignInService(t)
	if _, err := s.CreateAccount(ctx, admin, "ci-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, admin, "carol", ""); err != nil {
		t.Fatal(err)
	}
	disabled := mustPerson(t, s, "dave")
	if _, err := s.UpdateUser(ctx, admin, "dave", UserChange{Disabled: flag(true)}); err != nil {
		t.Fatal(err)
	}
	pasted := rand.Text()
	for _, tc := range []struct{ name, password, event string }{
		{pasted, rand.Text(), `{"reason":"unknown_account"}`},
		{"ci-a", rand.Text(), `{"reason":"unknown_account"}`},
		{"carol", rand.Text(), `{"account":"carol","reason":"no_password"}`},
		{"dave", disabled, `{"account":"dave","reason":"disabled"}`},
	} {
		calls := h.calls.Load()
		if _, _, err := s.SignIn(ctx, client, tc.name, tc.password); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("SignIn(%s): %v, want ErrUnauthenticated", tc.name, err)
		}
		if n := h.calls.Load() - calls; n != 1 {
			t.Errorf("SignIn(%s) made %d hash calls, want 1", tc.name, n)
		}
		got := signInEvents(t, db)
		if last := got[len(got)-1]; last != "sign_in_failed  203.0.113.9 "+tc.event {
			t.Errorf("SignIn(%s) recorded %q, want %s", tc.name, last, tc.event)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE instr(detail, ?) > 0`, pasted); n != 0 {
		t.Errorf("%d events hold the typed name", n)
	}
}

func TestSessionLifetime(t *testing.T) {
	ctx := context.Background()
	s, db, clock, _ := newSignInService(t)
	password := mustPerson(t, s, "alice")
	signIn := func() string {
		t.Helper()
		_, secret, err := s.SignIn(ctx, client, "alice", password)
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}

	idle := signIn()
	clock.advance(sessionIdle - time.Second)
	if _, err := s.Session(ctx, idle); err != nil {
		t.Errorf("a second before the idle limit: %v", err)
	}
	clock.advance(sessionIdle - time.Second)
	if _, err := s.Session(ctx, idle); err != nil {
		t.Errorf("used again within an hour: %v", err)
	}
	clock.advance(sessionIdle)
	if _, err := s.Session(ctx, idle); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after an hour idle: %v, want ErrUnauthenticated", err)
	}

	busy := signIn()
	for range MaxSessionAge/(sessionIdle/2) - 1 {
		clock.advance(sessionIdle / 2)
		if _, err := s.Session(ctx, busy); err != nil {
			t.Fatalf("at %v: %v", clock.now(), err)
		}
	}
	clock.advance(sessionIdle / 2)
	if _, err := s.Session(ctx, busy); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after 12 hours of use: %v, want ErrUnauthenticated", err)
	}

	signIn()
	if n := count(t, db, `SELECT count(*) FROM identity_session`); n != 1 {
		t.Errorf("%d sessions after a sign-in, want 1: the ended ones are deleted", n)
	}

	disabled := signIn()
	if _, err := s.UpdateUser(ctx, admin, "alice", UserChange{Disabled: flag(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, disabled); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a disabled person's session: %v, want ErrUnauthenticated", err)
	}
	if _, err := s.Session(ctx, rand.Text()); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("an unknown secret: %v, want ErrUnauthenticated", err)
	}
}

func TestSignOut(t *testing.T) {
	ctx := context.Background()
	s, _, _, _ := newSignInService(t)
	password := mustPerson(t, s, "alice")
	_, secret, err := s.SignIn(ctx, client, "alice", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SignOut(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, secret); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("after sign-out: %v, want ErrUnauthenticated", err)
	}
}

func TestSetPassword(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	password := mustPerson(t, s, "alice")
	mustPerson(t, s, "bob")
	alice := Actor{ID: "alice", Roles: []Role{RolePolicyAdmin}, Source: client}
	_, secret, err := s.SignIn(ctx, client, "alice", password)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.SetPassword(ctx, alice, "bob", password, rand.Text()); !errors.Is(err, ErrForbidden) {
		t.Errorf("alice sets bob's password: %v, want ErrForbidden", err)
	}
	if err := s.SetPassword(ctx, alice, "alice", rand.Text(), rand.Text()); !errors.Is(err, ErrForbidden) {
		t.Errorf("alice with a wrong current password: %v, want ErrForbidden", err)
	}
	if got := signInEvents(t, db); got[len(got)-1] != `sign_in_failed  203.0.113.9 {"account":"alice","reason":"bad_password"}` {
		t.Errorf("a wrong current password recorded %q, want sign_in_failed", got[len(got)-1])
	}
	if err := s.SetPassword(ctx, alice, "alice", password, "too short"); !errors.Is(err, ErrInvalid) {
		t.Errorf("a short password: %v, want ErrInvalid", err)
	}
	next := rand.Text()
	if err := s.SetPassword(ctx, alice, "alice", password, next); err != nil {
		t.Fatalf("alice sets her own: %v", err)
	}
	if _, err := s.Session(ctx, secret); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a session from before the change: %v, want ErrUnauthenticated", err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", password); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the old password: %v, want ErrUnauthenticated", err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", next); err != nil {
		t.Errorf("the new password: %v", err)
	}

	root := Actor{ID: "root", Roles: []Role{RoleAdmin}, Source: client}
	if err := s.SetPassword(ctx, root, "bob", "", rand.Text()); err != nil {
		t.Errorf("an Admin sets bob's: %v", err)
	}
	if err := s.SetPassword(ctx, root, "ci-x", "", rand.Text()); !errors.Is(err, ErrNotFound) {
		t.Errorf("an Admin sets a password for no person: %v, want ErrNotFound", err)
	}
	details := events(t, db, audit.PasswordChanged)
	want := []string{
		`password_changed admin {"account":"alice"}`, `password_changed admin {"account":"bob"}`,
		`password_changed alice {"account":"alice"}`, `password_changed root {"account":"bob"}`,
	}
	if strings.Join(details, "\n") != strings.Join(want, "\n") {
		t.Errorf("events:\n%s\nwant:\n%s", strings.Join(details, "\n"), strings.Join(want, "\n"))
	}
}

// pausingHasher stops in hash when it hashes pause, until release is closed.
type pausingHasher struct {
	*recordingHasher
	pause            string
	reached, release chan struct{}
}

func (h *pausingHasher) hash(password string) string {
	if password == h.pause {
		close(h.reached)
		<-h.release
	}
	return h.recordingHasher.hash(password)
}

// TestOwnChangeLosesToAdminReset resets alice's password while her own change, whose current
// password was already checked, hashes the new one. Her change is refused, and the reset stands.
func TestOwnChangeLosesToAdminReset(t *testing.T) {
	ctx := context.Background()
	s, _, _, rec := newSignInService(t)
	password := mustPerson(t, s, "alice")
	mine, reset := rand.Text(), rand.Text()
	h := &pausingHasher{recordingHasher: rec, pause: mine, reached: make(chan struct{}), release: make(chan struct{})}
	s.hasher, s.slots = h, make(chan struct{}, 2)
	done := make(chan error)
	go func() { done <- s.SetPassword(ctx, Actor{ID: "alice", Source: client}, "alice", password, mine) }()
	<-h.reached
	if err := s.SetPassword(ctx, Actor{ID: "root", Roles: []Role{RoleAdmin}}, "alice", "", reset); err != nil {
		t.Fatal(err)
	}
	close(h.release)
	if err := <-done; !errors.Is(err, ErrForbidden) {
		t.Errorf("her own change after the reset: %v, want ErrForbidden", err)
	}
	if _, _, err := s.SignIn(ctx, client, "alice", reset); err != nil {
		t.Errorf("the reset password: %v, want a session", err)
	}
}

// TestPasswordHash checks the stored format and parameters of a real hash.
func TestPasswordHash(t *testing.T) {
	password := rand.Text()
	encoded := passwordHasher.hash(password)
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("hash %q does not name argon2id with memory 19456 KiB, 2 passes and 1 lane", encoded)
	}
	if !passwordHasher.check(encoded, password) {
		t.Error("the right password does not match")
	}
	if passwordHasher.check(encoded, password+"x") {
		t.Error("a wrong password matches")
	}
	for _, bad := range []string{"", "plain", strings.Replace(encoded, "argon2id", "argon2i", 1), strings.Replace(encoded, "p=1", "p=0", 1)} {
		if passwordHasher.check(bad, password) {
			t.Errorf("check(%q) matched", bad)
		}
	}
}

// TestDummyHash checks that the startup dummy PHC string has the same argon2id parameters and
// salt/key lengths as a real hash, so checking a nonexistent user runs the full derivation.
func TestDummyHash(t *testing.T) {
	dummy := dummyHash()
	parts := strings.Split(dummy, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" || parts[3] != "m=19456,t=2,p=1" {
		t.Fatalf("dummyHash %q does not match expected PHC prefix", dummy)
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		t.Fatalf("dummyHash salt: len=%d err=%v, want 16", len(salt), err)
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) != 32 {
		t.Fatalf("dummyHash key: len=%d err=%v, want 32", len(key), err)
	}
	if passwordHasher.check(dummy, rand.Text()) {
		t.Fatal("dummyHash unexpectedly matched a random password")
	}
}

// TestUpgradeFromP39Database runs migration 4 over a database with a person that the previous
// migrations wrote. The person keeps their roles, is not locked, and signs in once an
// administrator sets a password.
func TestUpgradeFromP39Database(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	if err := db.Migrate(ctx, store.Schema{Owner: schema.Owner, Migrations: schema.Migrations[:3]}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx store.Tx) error {
		if _, err := tx.Exec(`INSERT INTO identity_account (id, kind, created_at) VALUES ('alice', 'user', 1)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO identity_role (account_id, role) VALUES ('alice', 'developer')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, db, rec, Config{})
	if err != nil {
		t.Fatal(err)
	}
	password := rand.Text()
	if err := s.SetPassword(ctx, Actor{ID: AdminActor, Roles: []Role{RoleAdmin}}, "alice", "", password); err != nil {
		t.Fatal(err)
	}
	by, _, err := s.SignIn(ctx, client, "alice", password)
	if err != nil || len(by.Roles) != 1 || by.Roles[0] != RoleDeveloper {
		t.Errorf("SignIn after the upgrade = %+v, %v; want alice, a developer", by, err)
	}
}

// TestCanceledWaitForASlot gives up while every hash slot is taken, and hashes nothing.
func TestCanceledWaitForASlot(t *testing.T) {
	s, _, _, h := newSignInService(t)
	password := mustPerson(t, s, "alice")
	for range cap(s.slots) {
		s.slots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	calls := h.calls.Load()
	if _, _, err := s.SignIn(ctx, client, "alice", password); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("SignIn while every slot is taken: %v, want the context's error", err)
	}
	if n := h.calls.Load() - calls; n != 0 {
		t.Errorf("%d hash calls, want 0", n)
	}
	if len(s.waiting) != 0 {
		t.Error("cancelled sign-in still holds source capacity")
	}
	if runtime.GOMAXPROCS(0) != cap(s.slots) {
		t.Errorf("%d slots, want GOMAXPROCS, %d", cap(s.slots), runtime.GOMAXPROCS(0))
	}
}

// TestIPv6SourceLimitPerPrefix: a client that holds one IPv6 /64 can use every address in it, so
// the source limit counts the /64. Failures from 20 addresses in one /64 limit a 21st address in
// it, an address in the next /64 and an IPv4 address are not limited, and each event keeps the
// full address.
func TestIPv6SourceLimitPerPrefix(t *testing.T) {
	ctx := context.Background()
	s, db, _, _ := newSignInService(t)
	password := mustPerson(t, s, "alice")
	for i := range sourceLimit {
		source := netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2:%x::1", i+1))
		if i == 0 {
			source = source.WithZone("eth0")
		}
		if _, _, err := s.SignIn(ctx, source, "nobody", rand.Text()); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("failure %d from %s: %v, want ErrUnauthenticated", i+1, source, err)
		}
	}
	var le *LimitedError
	for _, source := range []string{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::"} {
		if _, _, err := s.SignIn(ctx, netip.MustParseAddr(source), "alice", password); !errors.As(err, &le) {
			t.Errorf("another address in the /64, %s: %v, want a *LimitedError", source, err)
		}
	}
	for _, source := range []string{"2001:db8:1:3::1", "203.0.113.200", "::ffff:203.0.113.201"} {
		if _, _, err := s.SignIn(ctx, netip.MustParseAddr(source), "alice", password); err != nil {
			t.Errorf("%s, outside the /64: %v, want a session", source, err)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM identity_sign_in_source`); n != 1 {
		t.Errorf("%d source rows, want 1 for the /64", n)
	}
	if n := count(t, db, `SELECT count(DISTINCT source) FROM audit_event WHERE kind = 'sign_in_failed' AND source LIKE '2001:db8:1:2:%'`); n != sourceLimit {
		t.Errorf("sign_in_failed events name %d addresses, want each of the %d full addresses", n, sourceLimit)
	}
}
