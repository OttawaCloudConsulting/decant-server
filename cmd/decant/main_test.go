// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/store/storetest"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// servable returns why serve cannot run a repository of ecosystem e with adapter a: the adapter
// serves another ecosystem, findings/osv has no export directory for e, or vercmp no comparer.
func servable(t *testing.T, e core.Ecosystem, a adapter.Adapter) error {
	if got := a.Ecosystem(); got != e {
		return fmt.Errorf("the adapter for %q serves %q", e, got)
	}
	if _, err := osv.New(context.Background(), storetest.Open(t, 2*time.Second), osv.Config{Ecosystem: e}); err != nil {
		return err
	}
	if _, ok := vercmp.For(e); !ok {
		return fmt.Errorf("vercmp has no comparer for %q", e)
	}
	return nil
}

type stubAdapter struct {
	adapter.Adapter
	eco core.Ecosystem
}

func (s stubAdapter) Ecosystem() core.Ecosystem { return s.eco }

func TestEveryAdapterIsServable(t *testing.T) {
	for e, a := range adapters {
		if err := servable(t, e, a); err != nil {
			t.Error(err)
		}
	}
}

func TestServableRefuses(t *testing.T) {
	if err := servable(t, "example", stubAdapter{eco: "example"}); err == nil || !strings.Contains(err.Error(), "no OSV export") {
		t.Errorf("an ecosystem without an OSV export directory: %v, want an error naming the missing export", err)
	}
	if err := servable(t, core.NPM, stubAdapter{eco: "example"}); err == nil {
		t.Error("an adapter for another ecosystem is servable")
	}
}

func syncCycles(e core.Ecosystem) int64 {
	if v, ok := expvar.Get("findings_osv_sync_cycles").(*expvar.Map).Get(string(e)).(*expvar.Int); ok {
		return v.Value()
	}
	return 0
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestServeStartsOneOSVSourcePerEcosystem(t *testing.T) {
	var empty bytes.Buffer
	if err := zip.NewWriter(&empty).Close(); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int64
	bucket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/npm/all.zip":
			w.Write(empty.Bytes())
		case "/npm/modified_id.csv":
		default:
			http.NotFound(w, r)
		}
	}))
	defer bucket.Close()
	dir := t.TempDir()
	apiAddr, debugAddr := freeAddr(t), freeAddr(t)
	cfg := fmt.Sprintf(`{
  "listen": {"api": %q, "gateway": %q, "debug": %q},
  "database": %q,
  "blob_dir": %q,
  "repositories": [
    {"id": "npm-public", "ecosystem": "npm", "upstream": "http://127.0.0.1:9"},
    {"id": "npm-mirror", "ecosystem": "npm", "upstream": "http://127.0.0.1:9"}
  ],
  "osv": {"base_url": %q, "poll_interval": "1h"}
}`, apiAddr, freeAddr(t), debugAddr, filepath.Join(dir, "decant.db"), filepath.Join(dir, "blobs"), bucket.URL)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	bootstrapToken := rand.Text() + rand.Text()
	var adminToken string
	up := func() bool {
		if adminToken == "" {
			adminToken, _ = newAdminToken(apiAddr, bootstrapToken)
		}
		req, _ := http.NewRequest(http.MethodGet, "http://"+apiAddr+"/api/v1/settings", nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	before := syncCycles(core.NPM)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, path, bootstrapToken) }()
	deadline := time.After(10 * time.Second)
	for syncCycles(core.NPM) == before || !up() {
		select {
		case err := <-done:
			t.Fatalf("serve returned before it was up and had synced: %v", err)
		case <-deadline:
			t.Fatal("serve was not up and synced within 10 s")
		case <-time.After(5 * time.Millisecond):
		}
	}
	resp, err := http.Get("http://" + debugAddr + "/debug/vars")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sample struct {
		Findings map[string]struct{ Available bool }
	}
	if err := json.NewDecoder(resp.Body).Decode(&sample); err != nil {
		t.Fatal(err)
	}
	if len(sample.Findings) != 1 || !sample.Findings["npm"].Available {
		t.Errorf("two npm repositories without a registry: %v", sample.Findings)
	}
	for waitForSecondSync := time.Now().Add(500 * time.Millisecond); syncCycles(core.NPM) < before+2 && time.Now().Before(waitForSecondSync); {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
	if got := syncCycles(core.NPM) - before; got != 1 {
		t.Errorf("findings_osv_sync_cycles counted %d npm syncs, want 1", got)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("the OSV bucket got %d requests, want 1", got)
	}
}

// apiCall sends body as JSON to the management API at addr, with cookie when it is not nil, and
// returns the status, the JSON answer and the session cookie that it set, if any.
func apiCall(method, addr, path string, body any, cookie *http.Cookie) (int, map[string]any, *http.Cookie, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequest(method, "http://"+addr+"/api/v1"+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, nil, err
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	var m map[string]any
	json.NewDecoder(resp.Body).Decode(&m)
	var session *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-decant_session" {
			session = c
		}
	}
	return resp.StatusCode, m, session, nil
}

// bootstrap sends a bootstrap for the local Admin name to the API at addr, and returns the status.
func bootstrap(addr, token, name, password string) (int, error) {
	status, _, _, err := apiCall("POST", addr, "/bootstrap", map[string]string{"token": token, "name": name, "password": password}, nil)
	return status, err
}

// newAdminToken bootstraps the local Admin root through the API at addr, signs them in, and
// returns an api token of theirs, in place of the admin token that the fifth slice removed.
func newAdminToken(addr, bootstrapToken string) (string, error) {
	password := rand.Text()
	if status, err := bootstrap(addr, bootstrapToken, "root", password); err != nil || status != http.StatusCreated {
		return "", fmt.Errorf("bootstrap: %d, %v", status, err)
	}
	status, _, session, err := apiCall("POST", addr, "/sign-in", map[string]string{"name": "root", "password": password}, nil)
	if err != nil || session == nil {
		return "", fmt.Errorf("sign in: %d, %v", status, err)
	}
	status, body, _, err := apiCall("POST", addr, "/me/tokens", map[string]string{"purpose": "api"}, session)
	secret, _ := body["secret"].(string)
	if err != nil || secret == "" {
		return "", fmt.Errorf("api token: %d, %v", status, err)
	}
	return secret, nil
}

// syncBuffer is a bytes.Buffer that the log handler and the test may share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// TestBootstrapLifecycle runs decant serve on one database: refused without a bootstrap token,
// bootstrapped once, restarted with the token still set, and reopened with reopen-bootstrap.
func TestBootstrapLifecycle(t *testing.T) {
	logs := &syncBuffer{}
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	bucket := httptest.NewServer(http.NotFoundHandler())
	defer bucket.Close()
	dir := t.TempDir()
	apiAddr := freeAddr(t)
	database := filepath.Join(dir, "decant.db")
	cfg := fmt.Sprintf(`{
  "listen": {"api": %q, "gateway": %q},
  "database": %q,
  "blob_dir": %q,
  "repositories": [{"id": "npm-public", "ecosystem": "npm", "upstream": "http://127.0.0.1:9"}],
  "osv": {"base_url": %q, "poll_interval": "1h"}
}`, apiAddr, freeAddr(t), database, filepath.Join(dir, "blobs"), bucket.URL)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	// start runs serve with token until the returned function stops it.
	start := func(token string) func() {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- serve(ctx, path, token) }()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if status, _, _, err := apiCall("GET", apiAddr, "/me", nil, nil); err == nil && status == http.StatusUnauthorized {
				break
			}
			select {
			case err := <-done:
				t.Fatalf("serve returned before the API answered: %v", err)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("the API did not answer within 10 s")
			}
		}
		return func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("serve: %v", err)
			}
		}
	}
	refused := func(when string) {
		t.Helper()
		short := strings.Repeat("x", identity.MinBootstrapToken-1)
		for _, token := range []string{"", short} {
			err := serve(context.Background(), path, token)
			if err == nil || !strings.Contains(err.Error(), "DECANT_BOOTSTRAP_TOKEN") {
				t.Errorf("serve %s with a %d-character token: %v, want an error naming DECANT_BOOTSTRAP_TOKEN", when, len(token), err)
			}
		}
	}
	check := func(what string, got int, err error, want int) {
		t.Helper()
		if err != nil || got != want {
			t.Errorf("%s: %d, %v; want %d", what, got, err, want)
		}
	}
	password := rand.Text()

	refused("before bootstrap")
	token := rand.Text() + rand.Text()
	stop := start(token)
	status, err := bootstrap(apiAddr, "x"+token[1:], "root", password)
	check("bootstrap with a wrong token", status, err, http.StatusUnauthorized)
	status, err = bootstrap(apiAddr, token, "root", password)
	check("bootstrap", status, err, http.StatusCreated)
	status, err = bootstrap(apiAddr, token, "second", password)
	check("a second bootstrap", status, err, http.StatusUnauthorized)
	stop()
	if strings.Contains(logs.String(), "DECANT_BOOTSTRAP_TOKEN is set") {
		t.Error("serve warned about the token before bootstrap was done")
	}

	stop = start(token)
	if !strings.Contains(logs.String(), "level=WARN msg=\"DECANT_BOOTSTRAP_TOKEN is set, and bootstrap is done") {
		t.Errorf("no warning about the token after a restart with it set; logs:\n%s", logs)
	}
	status, err = bootstrap(apiAddr, token, "second", password)
	check("bootstrap after the restart", status, err, http.StatusUnauthorized)
	stop()

	var out bytes.Buffer
	if err := reopenBootstrap(context.Background(), path, &out); err != nil || !strings.Contains(out.String(), "bootstrap reopened") {
		t.Errorf("reopen-bootstrap: %v, %q", err, out.String())
	}
	refused("after reopen-bootstrap")
	token = rand.Text() + rand.Text()
	stop = start(token)
	status, err = bootstrap(apiAddr, token, "second", password)
	check("bootstrap after reopen-bootstrap", status, err, http.StatusCreated)
	stop()
	out.Reset()
	if err := reopenBootstrap(context.Background(), path, &out); err != nil || !strings.Contains(out.String(), "bootstrap reopened") {
		t.Errorf("a second reopen-bootstrap: %v, %q", err, out.String())
	}

	db, err := store.Open(context.Background(), store.Config{Path: database})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got string
	err = db.Read(context.Background(), func(tx store.Tx) error {
		return tx.QueryRow(`SELECT (SELECT group_concat(kind || ' ' || coalesce(detail ->> 'account', '-'), ', ') FROM
			(SELECT kind, detail FROM audit_event WHERE kind LIKE 'bootstrap_%' ORDER BY id)) || '; admins ' ||
			(SELECT group_concat(account_id, ' ') FROM (SELECT account_id FROM identity_role WHERE role = 'admin' ORDER BY 1))`).Scan(&got)
	})
	if want := "bootstrap_completed root, bootstrap_reopened -, bootstrap_completed second, bootstrap_reopened -; admins root second"; err != nil || got != want {
		t.Errorf("events and admins: %q, %v; want %q", got, err, want)
	}
}

// TestServeWithProviderDown: serve refuses to start while a provider's secret variable is empty,
// and starts while the provider cannot be reached. Then a sign-in through the provider gets 503
// naming it, provider_unavailable counts it, and bootstrap and a local sign-in work.
func TestServeWithProviderDown(t *testing.T) {
	bucket := httptest.NewServer(http.NotFoundHandler())
	defer bucket.Close()
	dir := t.TempDir()
	apiAddr := freeAddr(t)
	cfg := fmt.Sprintf(`{
  "listen": {"api": %q, "gateway": %q},
  "database": %q,
  "blob_dir": %q,
  "repositories": [{"id": "npm-public", "ecosystem": "npm", "upstream": "http://127.0.0.1:9"}],
  "osv": {"base_url": %q, "poll_interval": "1h"},
  "public_url": "http://%s",
  "oidc_providers": [{"id": "dex1", "issuer": "http://%s/dex", "client_id": "decant", "client_secret_env": "DECANT_TEST_DEX1_SECRET"}]
}`, apiAddr, freeAddr(t), filepath.Join(dir, "decant.db"), filepath.Join(dir, "blobs"), bucket.URL, apiAddr, freeAddr(t))
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	token := rand.Text() + rand.Text()
	t.Setenv("DECANT_TEST_DEX1_SECRET", "")
	if err := serve(context.Background(), path, token); err == nil || !strings.Contains(err.Error(), "DECANT_TEST_DEX1_SECRET") {
		t.Errorf("serve with the secret variable empty: %v, want an error naming DECANT_TEST_DEX1_SECRET", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "decant.db")); !os.IsNotExist(err) {
		t.Errorf("serve opened the database before it refused: %v", err)
	}

	t.Setenv("DECANT_TEST_DEX1_SECRET", rand.Text())
	unavailable := expvar.Get("identity").(*expvar.Map).Get("provider_unavailable").(*expvar.Int).Value()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, path, token) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if status, _, _, err := apiCall("GET", apiAddr, "/me", nil, nil); err == nil && status == http.StatusUnauthorized {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned while its provider was down: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the API did not answer within 10 s")
		}
	}
	status, body, _, err := apiCall("GET", apiAddr, "/auth/dex1/start", nil, nil)
	if err != nil || status != http.StatusServiceUnavailable || !strings.Contains(fmt.Sprint(body["error"]), `provider "dex1" is unavailable`) {
		t.Errorf("start through dex1 while it is down: %d %v %v, want 503 naming dex1", status, body, err)
	}
	if got := expvar.Get("identity").(*expvar.Map).Get("provider_unavailable").(*expvar.Int).Value() - unavailable; got != 1 {
		t.Errorf("provider_unavailable rose by %d, want 1", got)
	}
	if _, err := newAdminToken(apiAddr, token); err != nil {
		t.Errorf("bootstrap and a local sign-in while dex1 is down: %v", err)
	}
}

func TestServeMountsUIBesideAPI(t *testing.T) {
	bucket := httptest.NewServer(http.NotFoundHandler())
	defer bucket.Close()
	dir := t.TempDir()
	apiAddr, gatewayAddr := freeAddr(t), freeAddr(t)
	cfg := fmt.Sprintf(`{
  "listen": {"api": %q, "gateway": %q},
  "database": %q,
  "blob_dir": %q,
  "repositories": [{"id": "npm-public", "ecosystem": "npm", "upstream": "http://127.0.0.1:9"}],
  "osv": {"base_url": %q, "poll_interval": "1h"}
}`, apiAddr, gatewayAddr, filepath.Join(dir, "decant.db"), filepath.Join(dir, "blobs"), bucket.URL)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- serve(ctx, path, rand.Text()+rand.Text())
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	get := func(path string) (int, http.Header, string) {
		resp, err := http.Get("http://" + apiAddr + path)
		if err != nil {
			return 0, nil, err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if status, _, _ := get("/api/v1/me"); status == http.StatusUnauthorized {
			if c, err := net.Dial("tcp", gatewayAddr); err == nil {
				c.Close()
				break
			}
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned before the API answered: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the API did not answer within 10 s")
		}
	}

	t.Run("no desktop agent check on either serve listener", func(t *testing.T) {
		for addr, want := range map[string]int{gatewayAddr: 404, apiAddr: 405} {
			resp, err := http.Post("http://"+addr+"/-/decant/v1/check", "application/json", strings.NewReader(`{"versions":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("POST on %s: %d, want %d", addr, resp.StatusCode, want)
			}
		}
	})

	for _, path := range []string{"/api/v1/nope", "/api/v1/", "/api/nope"} {
		status, header, body := get(path)
		if status != http.StatusNotFound || strings.Contains(body, "<!doctype html>") || header.Get("Content-Security-Policy") != "" {
			t.Errorf("GET %s: %d %v %.40q, want the API mux's 404, never the UI's page", path, status, header, body)
		}
	}
	if status, header, body := get("/api/v1/me"); status != http.StatusUnauthorized || !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		t.Errorf("GET /api/v1/me signed out: %d %v %q, want the API's 401 in JSON", status, header, body)
	}
	for _, path := range []string{"/", "/requests/abc"} {
		status, header, body := get(path)
		if status != http.StatusOK || !strings.HasPrefix(body, "<!doctype html>") ||
			!strings.HasPrefix(header.Get("Content-Security-Policy"), "default-src 'none';") {
			t.Errorf("GET %s: %d %v %.40q, want the UI's page under its Content-Security-Policy", path, status, header, body)
		}
	}
}

// TestServerTimeouts checks that an idle keep-alive connection is closed, and that no whole-request
// read or write deadline cuts off a long artifact stream or a sign-in that waits in its handler.
func TestServerTimeouts(t *testing.T) {
	srv := newServer(http.NotFoundHandler())
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Errorf("ReadHeaderTimeout = %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Errorf("IdleTimeout = %v, want 120s", srv.IdleTimeout)
	}
	if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Errorf("ReadTimeout = %v and WriteTimeout = %v, want both 0", srv.ReadTimeout, srv.WriteTimeout)
	}
}
