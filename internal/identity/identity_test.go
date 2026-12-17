// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// testBudget is generous because one commit's fsync has stalled for up to 5 s on the shared
// development Mac.
const testBudget = 30 * time.Second

var (
	peer  = netip.MustParseAddrPort("192.0.2.7:51234")
	admin = Actor{ID: AdminActor, Roles: []Role{RoleAdmin}}
)

// bootstrapToken is the bootstrap token of every service that newService returns.
var bootstrapToken = rand.Text() + rand.Text()

func newService(t *testing.T, trusted ...netip.Prefix) (*Service, *store.DB) {
	t.Helper()
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	s, err := New(ctx, db, rec, Config{BootstrapToken: bootstrapToken, Repos: []core.RepoID{"npm-a", "npm-b"}, TrustedProxies: trusted})
	if err != nil {
		t.Fatal(err)
	}
	return s, db
}

// mustAdminToken bootstraps the local Admin root and returns an api token of theirs, in place of
// the admin token that the fifth slice removed.
func mustAdminToken(t *testing.T, s *Service) string {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Bootstrap(ctx, netip.Addr{}, bootstrapToken, "root", rand.Text()); err != nil {
		t.Fatal(err)
	}
	_, secret, err := s.CreatePersonalToken(ctx, Actor{ID: "root"}, PurposeAPI, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func bearer(secret string) core.PresentedCredential {
	return core.PresentedCredential{Scheme: "bearer", Secret: secret}
}

func mustToken(t *testing.T, s *Service, account core.ConsumerID, repos ...core.RepoID) (Token, string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.CreateAccount(ctx, admin, account); err != nil && !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	tok, secret, err := s.CreateToken(ctx, admin, account, repos)
	if err != nil {
		t.Fatal(err)
	}
	return tok, secret
}

func count(t *testing.T, db *store.DB, query string, args ...any) int {
	t.Helper()
	var n int
	err := db.Read(context.Background(), func(tx store.Tx) error { return tx.QueryRow(query, args...).Scan(&n) })
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIdentify(t *testing.T) {
	ctx := context.Background()
	s, _ := newService(t)
	adminToken := mustAdminToken(t, s)
	tok, secret := mustToken(t, s, "ci-a", "npm-a")
	revoked, revokedSecret := mustToken(t, s, "ci-a", "npm-a")
	if err := s.RevokeToken(ctx, admin, revoked.ID); err != nil {
		t.Fatal(err)
	}

	for _, scheme := range []string{"bearer", "basic"} {
		t.Run(scheme, func(t *testing.T) {
			cred := func(secret string) core.PresentedCredential {
				return core.PresentedCredential{Scheme: scheme, Secret: secret}
			}
			got, err := s.Identify(ctx, cred(secret), peer, nil, "npm-a")
			if err != nil {
				t.Fatalf("Identify(%s, valid token) = %v, want ci-a", scheme, err)
			}
			want := core.Consumer{ID: "ci-a", Kind: core.ConsumerService, Credential: tok.ID, Source: peer.Addr()}
			if got.ID != want.ID || got.Kind != want.Kind || got.Credential != want.Credential || got.Source != want.Source || got.Groups != nil {
				t.Errorf("Identify = %+v, want %+v", got, want)
			}

			for _, tc := range []struct {
				name string
				cred core.PresentedCredential
				repo core.RepoID
				want error
			}{
				{"unknown token", cred(newSecret()), "npm-a", ErrUnauthenticated},
				{"revoked token", cred(revokedSecret), "npm-a", ErrUnauthenticated},
				{"empty secret", cred(""), "npm-a", ErrUnauthenticated},
				{"admin token", cred(adminToken), "npm-a", ErrUnauthenticated},
				{"repository not granted", cred(secret), "npm-b", ErrForbidden},
				{"repository not configured", cred(secret), "npm-z", ErrForbidden},
			} {
				t.Run(tc.name, func(t *testing.T) {
					c, err := s.Identify(ctx, tc.cred, peer, nil, tc.repo)
					if !errors.Is(err, tc.want) {
						t.Errorf("Identify = %+v, %v; want %v", c, err, tc.want)
					}
				})
			}
		})
	}

	for _, cred := range []core.PresentedCredential{{Scheme: "none"}, {Scheme: "none", Secret: secret}, {Scheme: "apikey", Secret: secret}} {
		if c, err := s.Identify(ctx, cred, peer, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("Identify(%s, %d chars) = %+v, %v; want ErrUnauthenticated", cred.Scheme, len(cred.Secret), c, err)
		}
	}
}

func TestRevokeTakesEffectAtOnce(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	tok, secret := mustToken(t, s, "ci-a", "npm-a")
	if _, err := s.Identify(ctx, bearer(secret), peer, nil, "npm-a"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.RevokeToken(ctx, admin, tok.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Identify(ctx, bearer(secret), peer, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify after revoke: %v, want ErrUnauthenticated", err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event WHERE kind = 'token_changed' AND detail ->> 'action' = 'revoked'`); n != 1 {
		t.Errorf("revoking twice wrote %d revoke events, want 1", n)
	}
	if err := s.RevokeToken(ctx, admin, "no-such-token"); !errors.Is(err, ErrNotFound) {
		t.Errorf("RevokeToken of an unknown id: %v, want ErrNotFound", err)
	}
}

func TestTokenChangesAreAudited(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	tok, secret := mustToken(t, s, "ci-a", "npm-b", "npm-a", "npm-b")
	if want := []core.RepoID{"npm-a", "npm-b"}; !slices.Equal(tok.Repos, want) {
		t.Errorf("token repos = %v, want %v", tok.Repos, want)
	}
	if err := s.RevokeToken(ctx, admin, tok.ID); err != nil {
		t.Fatal(err)
	}
	var details []tokenChange
	err := db.Read(ctx, func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT actor, detail FROM audit_event WHERE kind = 'token_changed' ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var actor, detail string
			if err := rows.Scan(&actor, &detail); err != nil {
				return err
			}
			if actor != string(AdminActor) {
				t.Errorf("event actor = %q, want %q", actor, AdminActor)
			}
			hash := sha256.Sum256([]byte(secret))
			if strings.Contains(detail, secret) || strings.Contains(detail, string(hash[:])) {
				t.Errorf("event detail %s holds the secret", detail)
			}
			var d tokenChange
			if err := json.Unmarshal([]byte(detail), &d); err != nil {
				return err
			}
			details = append(details, d)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 2 || details[0].Action != "created" || details[1].Action != "revoked" ||
		details[0].Token != tok.ID || details[0].Account != "ci-a" || len(details[0].Repositories) != 2 {
		t.Errorf("token_changed events = %+v, want created then revoked for %s", details, tok.ID)
	}
}

func TestTokenStoredAsHashOnly(t *testing.T) {
	s, db := newService(t)
	tok, secret := mustToken(t, s, "ci-a", "npm-a")
	var hash []byte
	var repos string
	err := db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT hash, repos FROM identity_token WHERE id = ?`, string(tok.ID)).Scan(&hash, &repos)
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256([]byte(secret)); string(hash) != string(want[:]) {
		t.Errorf("stored hash %x, want SHA-256 of the secret %x", hash, want)
	}
	if !strings.HasPrefix(secret, secretPrefix) || len(secret) != len(secretPrefix)+43 {
		t.Errorf("secret %q is not the prefix and 32 bytes of base64", secret[:len(secretPrefix)])
	}
	if n := count(t, db, `SELECT count(*) FROM identity_token WHERE instr(id || account_id || repos, ?) > 0`, secret); n != 0 {
		t.Errorf("%d token rows hold the secret in a text column", n)
	}
}

func TestCreateValidation(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateAccount(ctx, admin, "ci-a"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []core.ConsumerID{"", "CI-A", "-ci", "ci-", "ci_a", "ci/a", core.ConsumerID(strings.Repeat("a", 64))} {
		if _, err := s.CreateAccount(ctx, admin, name); !errors.Is(err, ErrInvalid) {
			t.Errorf("CreateAccount(%q): %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.CreateAccount(ctx, admin, "ci-a"); !errors.Is(err, ErrExists) {
		t.Errorf("CreateAccount of an existing name: %v, want ErrExists", err)
	}
	for _, tc := range []struct {
		account core.ConsumerID
		repos   []core.RepoID
		want    error
	}{
		{"ci-a", nil, ErrInvalid},
		{"ci-a", []core.RepoID{"npm-a", "npm-z"}, ErrInvalid},
		{"ci-b", []core.RepoID{"npm-a"}, ErrNotFound},
	} {
		if _, _, err := s.CreateToken(ctx, admin, tc.account, tc.repos); !errors.Is(err, tc.want) {
			t.Errorf("CreateToken(%q, %v): %v, want %v", tc.account, tc.repos, err, tc.want)
		}
	}
	if n := count(t, db, `SELECT count(*) FROM identity_token`); n != 0 {
		t.Errorf("failed creates left %d token rows", n)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event`); n != 1 {
		t.Errorf("failed creates left %d audit events, want only the initial account creation", n)
	}
}

func TestCreateAccountActor(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	by := Actor{ID: "operator"}
	a, err := s.CreateAccount(ctx, by, "ci-a")
	if err != nil {
		t.Fatal(err)
	}
	var actor core.ActorID
	var account core.ConsumerID
	var at int64
	if err := db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT actor, detail ->> 'account', at FROM audit_event WHERE kind = 'service_account_created'`).Scan(&actor, &account, &at)
	}); err != nil {
		t.Fatal(err)
	}
	if actor != by.ID || account != a.Name || at != a.CreatedAt.UnixNano() {
		t.Errorf("creation event = %s %s %d, want %s %s %d", actor, account, at, by.ID, a.Name, a.CreatedAt.UnixNano())
	}
}

// TestOneNamespace: a person and a service account never share a name, in either order of
// creation, so consumer-scoped rules, rate-limit buckets and audit rows cannot mix them.
func TestOneNamespace(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateAccount(ctx, admin, "ci"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, admin, "ci", "CI"); !errors.Is(err, ErrExists) {
		t.Errorf("CreateUser(ci) after service account ci: %v, want ErrExists", err)
	}
	if _, err := s.CreateUser(ctx, admin, "alice", "Alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAccount(ctx, admin, "alice"); !errors.Is(err, ErrExists) {
		t.Errorf("CreateAccount(alice) after person alice: %v, want ErrExists", err)
	}
	if n := count(t, db, `SELECT count(*) FROM audit_event`); n != 2 {
		t.Errorf("%d audit events, want 2: the refused creations write none", n)
	}
}

// TestAnonymousNameReserved: every anonymous consumer has the ID anonymous, so an account with
// that name would share its rules and its audit identity with every anonymous client.
func TestAnonymousNameReserved(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	if _, err := s.CreateAccount(ctx, admin, "anonymous"); !errors.Is(err, ErrInvalid) {
		t.Errorf("CreateAccount(anonymous): %v, want ErrInvalid", err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_account WHERE id = 'anonymous'`); n != 0 {
		t.Errorf("%d accounts named anonymous, want 0", n)
	}
	if _, err := s.CreateAccount(ctx, admin, "anonymous-ci"); err != nil {
		t.Errorf("CreateAccount(anonymous-ci): %v", err)
	}
}

// TestAnonymousAccountTokenRefused inserts accounts and tokens with SQL, as a database written
// before the name anonymous was reserved could hold them. The token of the account anonymous is
// refused, and the token of anonymous-ci, inserted the same way, still identifies its account.
func TestAnonymousAccountTokenRefused(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	secrets := map[core.ConsumerID]string{"anonymous": newSecret(), "anonymous-ci": newSecret()}
	err := db.Write(ctx, func(tx store.Tx) error {
		for account, secret := range secrets {
			hash := sha256.Sum256([]byte(secret))
			if _, err := tx.Exec(`INSERT INTO identity_account (id, created_at) VALUES (?, 0)`, string(account)); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, created_at) VALUES (?, ?, ?, '["npm-a"]', 0)`,
				"token-"+string(account), string(account), hash[:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.Identify(ctx, bearer(secrets["anonymous"]), peer, nil, "npm-a"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("Identify with the token of the account anonymous = %+v, %v; want ErrUnauthenticated", c, err)
	}
	if c, err := s.Identify(ctx, bearer(secrets["anonymous-ci"]), peer, nil, "npm-a"); err != nil || c.ID != "anonymous-ci" || c.Kind != core.ConsumerService {
		t.Errorf("Identify with the token of the account anonymous-ci = %+v, %v; want the service consumer anonymous-ci", c, err)
	}
}

// TestAuditFailureBlocksTokenChanges uses the P4 fault switch: a trigger that fails every insert
// into audit_event. A token change whose event cannot be written must not happen.
func TestAuditFailureBlocksTokenChanges(t *testing.T) {
	ctx := context.Background()
	s, db := newService(t)
	live, secret := mustToken(t, s, "ci-a", "npm-a")
	exec := func(sql string) {
		t.Helper()
		if err := db.Write(ctx, func(tx store.Tx) error { _, err := tx.Exec(sql); return err }); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)

	if _, _, err := s.CreateToken(ctx, admin, "ci-a", []core.RepoID{"npm-a"}); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("CreateToken with audit failing: %v, want the injected error", err)
	}
	if n := count(t, db, `SELECT count(*) FROM identity_token`); n != 1 {
		t.Errorf("identity_token holds %d rows after the failed create, want only the 1 made before", n)
	}
	if err := s.RevokeToken(ctx, admin, live.ID); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Errorf("RevokeToken with audit failing: %v, want the injected error", err)
	}
	if _, err := s.Identify(ctx, bearer(secret), peer, nil, "npm-a"); err != nil {
		t.Errorf("the token whose revoke failed no longer works: %v", err)
	}

	exec(`DROP TRIGGER audit_fail`)
	if _, _, err := s.CreateToken(ctx, admin, "ci-a", []core.RepoID{"npm-a"}); err != nil {
		t.Errorf("CreateToken after the fault is removed: %v", err)
	}
}
