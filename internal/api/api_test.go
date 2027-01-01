// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
)

// testBudget is generous because one commit's fsync has stalled for up to 5 s on the shared
// development Mac.
const testBudget = 30 * time.Second

type fixture struct {
	t     *testing.T
	srv   *httptest.Server
	ids   *identity.Service
	pol   *policy.Service
	cache *cache.Cache
	rec   *audit.Writer
	db    *store.DB
	repos map[core.RepoID]core.Ecosystem
	admin string
	// findings answers every Lookup that explain makes.
	findings *fakeFindings
}

// dataAsOf dates every FindingSet that fakeFindings returns. The policy clock reads one minute
// later, so the data is never stale however long ago the test was written.
var dataAsOf = time.Date(2026, 12, 8, 0, 48, 0, 0, time.UTC)

// fakeFindings answers each version with the findings listed for it, and Complete. byPackage,
// keyed by name@version, answers one package's version and comes before byVersion. lookups
// counts the calls. While slow is set, each call waits for its context to end.
type fakeFindings struct {
	byVersion map[string][]core.Finding
	byPackage map[string][]core.Finding
	lookups   atomic.Int64
	slow      atomic.Bool
}

func (f *fakeFindings) Lookup(ctx context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	f.lookups.Add(1)
	if f.slow.Load() {
		<-ctx.Done()
		return core.FindingSet{}, ctx.Err()
	}
	fs := core.FindingSet{Gen: 42, AsOf: dataAsOf, ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		found, ok := f.byPackage[p.Name+"@"+v.Version]
		if !ok {
			found = f.byVersion[v.Version]
		}
		fs.ByVersion[i] = core.VersionFindings{State: core.Complete, Findings: found}
	}
	return fs, nil
}

// newMux registers every route behind the gate, and returns the mux with the patterns that it
// registered. Each read runs under deadline, and each dry-run under dryRun.
func newMux(db *store.DB, ids *identity.Service, pol *policy.Service, cache CacheReader, repos map[core.RepoID]core.Ecosystem, gatewayURL string, helmIndexes map[core.RepoID]bool, deadline, dryRun time.Duration, feed *kevFeed) (*http.ServeMux, []string) {
	return routes(db, ids, pol, cache, repos, gatewayURL, helmIndexes, deadline, dryRun, feed, nil, BugReports{Version: "1.2.3"}, nil)
}

// newFixture serves the API with no person and no rule. trusted are the trusted proxies.
func newFixture(t *testing.T, trusted ...netip.Prefix) *fixture {
	return newFixtureWith(t, identity.Config{TrustedProxies: trusted})
}

// newFixtureWith serves the API with identity configured by cfg, given the fixture's bootstrap
// token and repositories.
func newFixtureWith(t *testing.T, cfg identity.Config) *fixture {
	ctx := context.Background()
	db := storetest.Open(t, testBudget)
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rec.Close)
	cfg.BootstrapToken, cfg.Repos = bootstrapToken, []core.RepoID{"npm-a", "npm-b", "pypi-a", "maven-a"}
	ids, err := identity.New(ctx, db, rec, cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin := adminToken(t, ids)
	src := &fakeFindings{byVersion: map[string][]core.Finding{}}
	repos := map[core.RepoID]core.Ecosystem{"npm-a": core.NPM, "npm-b": core.NPM, "pypi-a": core.PyPI, "maven-a": core.Maven}
	pol, err := policy.New(ctx, db, rec, policy.Config{Repos: repos, Findings: func(core.Ecosystem) findings.Source { return src }, Now: func() time.Time { return dataAsOf.Add(time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	c, err := cache.New(ctx, db, cache.Config{})
	if err != nil {
		t.Fatal(err)
	}
	feed := &kevFeed{next: time.Now().Add(time.Hour)}
	mux, _ := newMux(db, ids, pol, c, repos, "https://packages.example", nil, readDeadline, dryRunDeadline, feed)
	srv := httptest.NewServer(protect(mux))
	t.Cleanup(srv.Close)
	return &fixture{t: t, srv: srv, ids: ids, pol: pol, cache: c, rec: rec, db: db, repos: repos, admin: admin, findings: src}
}

// bootstrapToken is the bootstrap token of every fixture.
var bootstrapToken = rand.Text() + rand.Text()

// adminName is the local Admin that adminToken bootstraps.
const adminName = "root"

// adminToken bootstraps the local Admin root and returns an api token of theirs, in place of the
// admin token that the fifth slice removed.
func adminToken(t *testing.T, ids *identity.Service) string {
	t.Helper()
	ctx := context.Background()
	if _, err := ids.Bootstrap(ctx, netip.Addr{}, bootstrapToken, adminName, rand.Text()); err != nil {
		t.Fatal(err)
	}
	_, secret, err := ids.CreatePersonalToken(ctx, identity.Actor{ID: adminName}, identity.PurposeAPI, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// call sends body with the Authorization header auth: the admin token when auth is empty, and
// no header when it is "-". It decodes a JSON answer into a map.
func (f *fixture) call(method, path, body, auth string) (int, http.Header, map[string]any) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	switch auth {
	case "":
		req.Header.Set("Authorization", "Bearer "+f.admin)
	case "-":
	default:
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	var m map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			f.t.Fatalf("%s %s: body %q is not a JSON object: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, resp.Header, m
}

func TestCreateAndRevokeToken(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	status, h, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, "")
	if status != http.StatusCreated || body["name"] != "ci-a" || h.Get("Content-Type") != "application/json" {
		t.Fatalf("create account: %d %v", status, body)
	}
	if _, err := time.Parse(time.RFC3339Nano, body["created_at"].(string)); err != nil {
		t.Errorf("created_at: %v", err)
	}

	status, _, body = f.call("POST", "/api/v1/service-accounts/ci-a/tokens", `{"repositories":["npm-a"]}`, "")
	if status != http.StatusCreated {
		t.Fatalf("create token: %d %v", status, body)
	}
	id, _ := body["id"].(string)
	secret, _ := body["secret"].(string)
	if id == "" || !strings.HasPrefix(secret, "decant_") || body["account"] != "ci-a" {
		t.Fatalf("create token body: %v", body)
	}
	if repos, _ := body["repositories"].([]any); len(repos) != 1 || repos[0] != "npm-a" {
		t.Errorf("repositories = %v, want [npm-a]", body["repositories"])
	}

	c, err := f.ids.Identify(ctx, core.PresentedCredential{Scheme: "bearer", Secret: secret}, netip.MustParseAddrPort("192.0.2.7:1"), nil, "npm-a")
	if err != nil || c.ID != "ci-a" || c.Credential != core.CredentialID(id) {
		t.Fatalf("Identify with the new secret = %+v, %v", c, err)
	}
	if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-x"}`, "Bearer "+secret); status != http.StatusUnauthorized {
		t.Errorf("service token on the management API: %d %v, want 401", status, body)
	}

	for range 2 {
		if status, _, body := f.call("DELETE", "/api/v1/tokens/"+id, "", ""); status != http.StatusNoContent || body != nil {
			t.Errorf("revoke: %d %v, want 204 and no body", status, body)
		}
	}
	if _, err := f.ids.Identify(ctx, core.PresentedCredential{Scheme: "bearer", Secret: secret}, netip.MustParseAddrPort("192.0.2.7:1"), nil, "npm-a"); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("Identify after revoke: %v, want ErrUnauthenticated", err)
	}
}

func TestServiceAccountCreationAudited(t *testing.T) {
	t.Run("creation and duplicate", func(t *testing.T) {
		f := newFixture(t)
		before := f.count(`SELECT count(*) FROM audit_event`)
		if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, ""); status != http.StatusCreated {
			t.Fatalf("create account: %d %v", status, body)
		}
		if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'service_account_created' AND actor = 'root' AND detail ->> 'account' = 'ci-a'`); n != 1 {
			t.Errorf("created %d service_account_created events naming actor admin and account ci-a, want 1", n)
		}
		if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, ""); status != http.StatusConflict {
			t.Errorf("duplicate account: %d %v, want 409", status, body)
		}
		if n := f.count(`SELECT count(*) FROM audit_event`) - before; n != 1 {
			t.Errorf("creation and duplicate wrote %d audit events, want exactly 1", n)
		}
	})
	t.Run("audit failure rolls back", func(t *testing.T) {
		f := newFixture(t)
		accounts, events := f.count(`SELECT count(*) FROM identity_account`), f.count(`SELECT count(*) FROM audit_event`)
		if err := f.db.Write(context.Background(), func(tx store.Tx) error {
			_, err := tx.Exec(`CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, ""); status != http.StatusInternalServerError {
			t.Errorf("create account with audit failing: %d %v, want 500", status, body)
		}
		if n := f.count(`SELECT count(*) FROM identity_account`) - accounts; n != 0 {
			t.Errorf("audit failure left %d accounts, want 0", n)
		}
		if n := f.count(`SELECT count(*) FROM audit_event`) - events; n != 0 {
			t.Errorf("audit failure left %d audit events, want 0", n)
		}
	})
}

func TestErrors(t *testing.T) {
	f := newFixture(t)
	if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, ""); status != http.StatusCreated {
		t.Fatalf("create account: %d %v", status, body)
	}
	before := f.count(`SELECT (SELECT count(*) FROM identity_account) + (SELECT count(*) FROM identity_token)`)
	for _, tc := range []struct {
		name, method, path, body, auth string
		status                         int
		error                          string
	}{
		{"no token", "POST", "/api/v1/service-accounts", `{"name":"ci-b"}`, "-", 401, "a valid api token is required"},
		{"wrong token", "POST", "/api/v1/service-accounts", `{"name":"ci-b"}`, "Bearer " + rand.Text() + rand.Text(), 401, "a valid api token is required"},
		{"empty bearer", "DELETE", "/api/v1/tokens/x", "", "Bearer ", 401, "a valid api token is required"},
		{"basic scheme", "POST", "/api/v1/service-accounts", `{"name":"ci-b"}`, "Basic " + f.admin, 401, "a valid api token is required"},
		{"duplicate account", "POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, "", 409, `service account "ci-a" already exists`},
		{"bad account name", "POST", "/api/v1/service-accounts", `{"name":"CI A"}`, "", 400, "invalid request: account name"},
		{"missing name", "POST", "/api/v1/service-accounts", `{}`, "", 400, "invalid request: account name"},
		{"unknown field", "POST", "/api/v1/service-accounts", `{"name":"ci-b","admin":true}`, "", 400, `unknown field "admin"`},
		{"trailing data", "POST", "/api/v1/service-accounts", `{"name":"ci-b"}{}`, "", 400, "unexpected data after the JSON object"},
		{"not JSON", "POST", "/api/v1/service-accounts", `name=ci-b`, "", 400, "invalid request body"},
		{"body too large", "POST", "/api/v1/service-accounts", `{"name":"` + strings.Repeat("a", maxBody) + `"}`, "", 400, "request body too large"},
		{"unknown account", "POST", "/api/v1/service-accounts/ci-z/tokens", `{"repositories":["npm-a"]}`, "", 404, `service account "ci-z" not found`},
		{"no repositories", "POST", "/api/v1/service-accounts/ci-a/tokens", `{"repositories":[]}`, "", 400, "at least one repository"},
		{"missing repositories", "POST", "/api/v1/service-accounts/ci-a/tokens", `{}`, "", 400, "at least one repository"},
		{"unknown repository", "POST", "/api/v1/service-accounts/ci-a/tokens", `{"repositories":["npm-z"]}`, "", 400, `repository "npm-z" is not configured`},
		{"unknown token", "DELETE", "/api/v1/tokens/no-such-token", "", "", 404, `token "no-such-token" not found`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, h, body := f.call(tc.method, tc.path, tc.body, tc.auth)
			msg, _ := body["error"].(string)
			if status != tc.status || !strings.Contains(msg, tc.error) {
				t.Errorf("%d %q, want %d and an error containing %q", status, msg, tc.status, tc.error)
			}
			if wantChallenge := status == http.StatusUnauthorized; (h.Get("WWW-Authenticate") != "") != wantChallenge {
				t.Errorf("WWW-Authenticate = %q on a %d", h.Get("WWW-Authenticate"), status)
			}
		})
	}
	var n int
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT (SELECT count(*) FROM identity_account) + (SELECT count(*) FROM identity_token)`).Scan(&n)
	})
	if err != nil || n != before {
		t.Errorf("after the failed calls, accounts plus tokens = %d, %v; want %d, root, root's token and ci-a", n, err, before)
	}
}

func TestAnonymousAccountRefused(t *testing.T) {
	f := newFixture(t)
	status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"anonymous"}`, "")
	if msg, _ := body["error"].(string); status != http.StatusBadRequest || !strings.Contains(msg, `"anonymous" is reserved`) {
		t.Errorf("create account anonymous: %d %v, want 400 naming the reserved ID", status, body)
	}
	if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"anonymous-ci"}`, ""); status != http.StatusCreated {
		t.Errorf("create account anonymous-ci: %d %v, want 201", status, body)
	}
}

func TestDebugVarsNotServed(t *testing.T) {
	f := newFixture(t)
	resp, err := http.Get(f.srv.URL + "/debug/vars")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /debug/vars = %d, want 404", resp.StatusCode)
	}
}

func TestUsers(t *testing.T) {
	f := newFixture(t)
	if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"ci-a"}`, ""); status != http.StatusCreated {
		t.Fatalf("create account: %d %v", status, body)
	}
	status, _, body := f.call("POST", "/api/v1/users", `{"name":"alice","display_name":"Alice Example"}`, "")
	if status != http.StatusCreated || body["name"] != "alice" || body["display_name"] != "Alice Example" {
		t.Fatalf("create person: %d %v", status, body)
	}
	if roles, ok := body["roles"].([]any); !ok || len(roles) != 0 {
		t.Errorf("a new person's roles = %v, want []", body["roles"])
	}
	if _, ok := body["disabled_at"]; ok {
		t.Errorf("a new person has disabled_at %v", body["disabled_at"])
	}

	status, _, body = f.call("PATCH", "/api/v1/users/alice", `{"roles":["policy_admin","viewer"],"disabled":true}`, "")
	if status != http.StatusOK || fmt.Sprint(body["roles"]) != "[policy_admin viewer]" || body["disabled_at"] == nil {
		t.Errorf("grant and disable: %d %v", status, body)
	}
	status, _, body = f.call("PATCH", "/api/v1/users/alice", `{"roles":["viewer"],"disabled":false}`, "")
	if _, disabled := body["disabled_at"]; status != http.StatusOK || fmt.Sprint(body["roles"]) != "[viewer]" || disabled {
		t.Errorf("remove a role and enable: %d %v", status, body)
	}
	status, _, body = f.call("GET", "/api/v1/users", "", "")
	if users, _ := body["users"].([]any); status != http.StatusOK || len(users) != 2 || users[0].(map[string]any)["name"] != "alice" {
		t.Errorf("list people: %d %v, want alice and root", status, body)
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE actor = 'root' AND kind IN ('user_created', 'user_roles_changed', 'user_disabled')`); n != 5 {
		t.Errorf("%d events for the person, want 5: one creation, two role changes and two disabled changes", n)
	}

	before := f.count(`SELECT count(*) FROM audit_event`)
	for _, tc := range []struct {
		name, method, path, body, auth string
		status                         int
		error                          string
	}{
		{"no token", "GET", "/api/v1/users", "", "-", 401, "a valid api token is required"},
		{"no token to create", "POST", "/api/v1/users", `{"name":"bob"}`, "-", 401, "a valid api token is required"},
		{"no token to change", "PATCH", "/api/v1/users/alice", `{"disabled":true}`, "-", 401, "a valid api token is required"},
		{"name of a service account", "POST", "/api/v1/users", `{"name":"ci-a"}`, "", 409, `service account "ci-a" already exists`},
		{"existing person", "POST", "/api/v1/users", `{"name":"alice"}`, "", 409, `person "alice" already exists`},
		{"service account named after a person", "POST", "/api/v1/service-accounts", `{"name":"alice"}`, "", 409, `person "alice" already exists`},
		{"person named admin", "POST", "/api/v1/users", `{"name":"admin"}`, "", 400, `"admin" is reserved`},
		{"person named anonymous", "POST", "/api/v1/users", `{"name":"anonymous"}`, "", 400, `"anonymous" is reserved`},
		{"provider-style name", "POST", "/api/v1/users", `{"name":"dex:alice"}`, "", 400, "invalid request: account name"},
		{"unknown field", "POST", "/api/v1/users", `{"name":"bob","extra":true}`, "", 400, `unknown field "extra"`},
		{"roles without password", "POST", "/api/v1/users", `{"name":"bob","roles":["admin"]}`, "", 400, "provide a password"},
		{"unknown role", "PATCH", "/api/v1/users/alice", `{"roles":["root"]}`, "", 400, `role "root" is not one of`},
		{"unknown person", "PATCH", "/api/v1/users/bob", `{"disabled":true}`, "", 404, `person "bob" not found`},
		{"service account as a person", "PATCH", "/api/v1/users/ci-a", `{"roles":["admin"]}`, "", 404, `person "ci-a" not found`},
		{"service token for a person", "POST", "/api/v1/service-accounts/alice/tokens", `{"repositories":["npm-a"]}`, "", 404, `service account "alice" not found`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _, body := f.call(tc.method, tc.path, tc.body, tc.auth)
			if msg, _ := body["error"].(string); status != tc.status || !strings.Contains(msg, tc.error) {
				t.Errorf("%d %q, want %d and an error containing %q", status, msg, tc.status, tc.error)
			}
		})
	}
	if n := f.count(`SELECT count(*) FROM audit_event`); n != before {
		t.Errorf("refused calls wrote %d events", n-before)
	}
	if n := f.count(`SELECT count(*) FROM identity_token WHERE account_id <> 'root'`); n != 0 {
		t.Errorf("refused calls left %d tokens", n)
	}
	if n := f.count(`SELECT count(*) FROM identity_role WHERE role <> 'viewer' AND account_id <> 'root'`); n != 0 {
		t.Errorf("refused calls left %d roles other than viewer", n)
	}
}

type feedSource struct {
	state core.DataState
	asOf  time.Time
}

func (s feedSource) Lookup(_ context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	set := core.FindingSet{AsOf: s.asOf, ByVersion: make([]core.VersionFindings, len(vs))}
	for i := range vs {
		set.ByVersion[i] = core.VersionFindings{State: s.state, Findings: []core.Finding{{ID: "secret-advisory"}}}
	}
	return set, nil
}

func TestPublicHealth(t *testing.T) {
	f := newFixture(t)
	for eco, feed := range map[core.Ecosystem]feedSource{
		core.NPM:   {core.Complete, dataAsOf},
		core.Maven: {core.Unavailable, time.Time{}},
		core.PyPI:  {core.Stale, dataAsOf},
	} {
		old := findings.For(eco)
		t.Cleanup(func() { findings.Register(eco, old) })
		findings.Register(eco, feed)
	}
	status, _, body := f.call("GET", "/api/v1/health", "", "-")
	if status != 200 || body["status"] != "ok" || len(body) != 2 {
		t.Fatalf("health: %d %v", status, body)
	}
	feeds := body["ecosystems"].(map[string]any)
	if len(feeds) != 3 {
		t.Fatal(feeds)
	}
	for eco, state := range map[string]string{"npm": "complete", "maven": "unavailable", "pypi": "stale"} {
		v := feeds[eco].(map[string]any)
		if v["state"] != state {
			t.Errorf("%s: %v", eco, v)
		}
		if state == "unavailable" {
			if len(v) != 1 {
				t.Errorf("unavailable: %v", v)
			}
		} else if _, err := time.ParseDuration(fmt.Sprint(v["age"])); err != nil || len(v) != 3 || v["as_of"] != dataAsOf.Format(time.RFC3339) {
			t.Errorf("%s: %v", eco, v)
		}
	}
}

func TestLocalUserLifecycle(t *testing.T) {
	f := newFixture(t)
	const users = "/api/v1/users"
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		status, _, got := f.call(method, users+path, body, "")
		if status != want {
			t.Fatalf("%s %s: %d %v, want %d", method, path, status, got, want)
		}
		return got
	}
	password := rand.Text()
	call("POST", "", `{"name":"sam","password":"short"}`, 400)
	call("POST", "", `{"name":"sam","password":"`+password+`","roles":["unknown"]}`, 400)
	got := call("POST", "", `{"name":"sam","password":"`+password+`","roles":["developer","developer"]}`, 201)
	if fmt.Sprint(got["roles"]) != "[developer]" || strings.Contains(fmt.Sprint(got), password) {
		t.Fatalf("created user: %v", got)
	}
	session := f.signIn("sam", password, nil)
	_, secret := f.personalToken("sam", identity.PurposeAPI)
	got = call("PATCH", "/sam", `{"display_name":"Sam","roles":["admin"],"break_glass":true}`, 200)
	if got["display_name"] != "Sam" {
		t.Fatalf("updated user: %v", got)
	}
	call("DELETE", "/sam", "", 400) // Last break-glass admin.
	call("PATCH", "/root", `{"break_glass":true}`, 200)
	call("DELETE", "/sam", "", 204)
	call("DELETE", "/root", "", 400) // Last admin.
	call("DELETE", "/sam", "", 404)
	call("PATCH", "/sam", `{"disabled":false}`, 404)
	call("POST", "", `{"name":"sam"}`, 409)
	if status, _, _ := f.call("POST", "/api/v1/service-accounts", `{"name":"sam"}`, ""); status != 409 {
		t.Errorf("reused deleted name as service account: %d", status)
	}
	for _, header := range []http.Header{session, {"Authorization": {"Bearer " + secret}}} {
		if resp, _ := f.send("GET", "/api/v1/me", "", header); resp.StatusCode != 401 {
			t.Errorf("deleted user's credential: %d", resp.StatusCode)
		}
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind = 'user_deleted' AND actor = 'root' AND detail ->> 'account' = 'sam'`); n != 1 {
		t.Errorf("got %d delete events, want 1", n)
	}
}
