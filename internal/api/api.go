// SPDX-License-Identifier: AGPL-3.0-or-later

// Package api is the management REST API. Every route needs the permission that permissions
// names for it, and identity grants each role its permissions.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/update"
)

// maxBody bounds every JSON body. POST /api/v1/check reads up to maxCheckBody instead (decision 9
// of the sixth slice).
const (
	maxBody      = 64 << 10
	maxCheckBody = 8 << 20
)

// readDeadline bounds each audit read on top of its request's context (decision 6 of the sixth
// slice). A read past it gets 503.
const readDeadline = 5 * time.Second

// A request body must arrive within bodyReadTimeout, and a check's upload within
// checkReadTimeout. They are variables so that tests can shorten them.
var (
	bodyReadTimeout  = 30 * time.Second
	checkReadTimeout = 5 * time.Minute
)

// maxExplainVersions bounds the version= values of one explain. The console explains an
// exception's versions in one call, so it is the most that an exception request may name.
const maxExplainVersions = policy.MaxExceptionVersions

// dryRunDeadline bounds a dry-run of a rule change (decision 11 of the sixth slice). A walk that
// it stops answers what it decided, with complete false.
const dryRunDeadline = 10 * time.Second

// sessionCookie holds a session's secret. The __Host- prefix makes browsers keep it only when it
// is Secure, has Path=/ and names no domain.
const sessionCookie = "__Host-decant_session"

// signInCookie holds a provider sign-in's state, which identity seals, from its start to its
// callback, so that only the browser that started a sign-in can finish it.
const signInCookie = "__Host-decant_signin"

// open is the entry of a route that needs no session or token. No role grants it.
const open identity.Permission = "open"

// permissions is the role table of decision 4 of the fifth slice, extended by decision 5 of the
// sixth: the permission that each route needs. A registered route with no entry refuses every
// caller.
var permissions = map[string]identity.Permission{
	"GET /api/v1/sign-in-options":                 open,
	"GET /api/v1/health":                          open,
	"POST /api/v1/sign-in":                        open,
	"POST /api/v1/bootstrap":                      open,
	"GET /api/v1/auth/{provider}/start":           open,
	"GET /api/v1/auth/{provider}/callback":        open,
	"POST /api/v1/sign-out":                       identity.PermSignedIn,
	"GET /api/v1/me":                              identity.PermSignedIn,
	"GET /api/v1/bug-report":                      identity.PermSignedIn,
	"PUT /api/v1/users/{name}/password":           identity.PermSignedIn,
	"GET /api/v1/dashboards/osv":                  identity.PermReadDashboards,
	"GET /api/v1/dashboards/kev":                  identity.PermReadDashboards,
	"GET /api/v1/dashboards/blocks":               identity.PermReadDashboards,
	"GET /api/v1/dashboards/fail-open":            identity.PermReadDashboards,
	"GET /api/v1/dashboards/impact":               identity.PermReadDashboards,
	"GET /api/v1/dashboards/exceptions":           identity.PermReadDashboards,
	"GET /api/v1/dashboards/cache":                identity.PermReadDashboards,
	"GET /api/v1/me/tokens":                       identity.PermOwnTokens,
	"POST /api/v1/me/tokens":                      identity.PermOwnTokens,
	"DELETE /api/v1/tokens/{id}":                  identity.PermOwnTokens,
	"GET /api/v1/repositories":                    identity.PermExplainOwn,
	"GET /api/v1/explain":                         identity.PermExplainOwn,
	"POST /api/v1/audit/export":                   identity.PermExplainOwn,
	"GET /api/v1/audit":                           identity.PermExplainOwn,
	"GET /api/v1/requests/{id}":                   identity.PermExplainOwn,
	"GET /api/v1/pulled":                          identity.PermExplainOwn,
	"POST /api/v1/check":                          identity.PermExplainOwn,
	"POST /api/v1/exceptions":                     identity.PermRequestException,
	"GET /api/v1/exceptions":                      identity.PermExplainOwn,
	"GET /api/v1/exceptions/{id}":                 identity.PermExplainOwn,
	"POST /api/v1/exceptions/{id}/approve":        identity.PermDecideException,
	"POST /api/v1/exceptions/{id}/deny":           identity.PermDecideException,
	"POST /api/v1/exceptions/{id}/revoke":         identity.PermDecideException,
	"GET /api/v1/rules":                           identity.PermReadPolicy,
	"GET /api/v1/settings":                        identity.PermReadPolicy,
	"GET /api/v1/repositories/{id}/anonymous":     identity.PermReadPolicy,
	"POST /api/v1/rules":                          identity.PermWritePolicy,
	"DELETE /api/v1/rules/{id}":                   identity.PermWritePolicy,
	"POST /api/v1/rules/dry-run":                  identity.PermReadPolicy,
	"PUT /api/v1/settings":                        identity.PermWritePolicy,
	"PUT /api/v1/repositories/{id}/anonymous":     identity.PermAdminister,
	"POST /api/v1/service-accounts":               identity.PermAdminister,
	"POST /api/v1/service-accounts/{name}/tokens": identity.PermAdminister,
	"GET /api/v1/users":                           identity.PermReadUsers,
	"DELETE /api/v1/users/{name}":                 identity.PermAdminister,
	"POST /api/v1/users":                          identity.PermAdminister,
	"PATCH /api/v1/users/{name}":                  identity.PermAdminister,
	"GET /api/v1/local-sign-in":                   identity.PermAdminister,
	"PUT /api/v1/local-sign-in":                   identity.PermAdminister,
	"GET /api/v1/providers":                       identity.PermAdminister,
}

// New returns the handler for /api/v1/. db is the database that the audit routes read, and repos
// maps each configured repository to its ecosystem. It uses its own mux, so nothing registered on
// http.DefaultServeMux, such as expvar's /debug/vars, is served here. Cross-origin protection
// refuses a forged cross-site request before it reaches the mux. When set, retentionCutoff
// gives the earliest time a new audit export may include.
func New(db *store.DB, ids *identity.Service, pol *policy.Service, cache CacheReader, repos map[core.RepoID]core.Ecosystem, gatewayURL string, helmIndexes map[core.RepoID]bool, retentionCutoff func(time.Time) time.Time, bugs BugReports) http.Handler {
	mux, _ := routes(db, ids, pol, cache, repos, gatewayURL, helmIndexes, readDeadline, dryRunDeadline, &kevFeed{url: kevURL}, retentionCutoff, bugs, nil)
	return protect(mux)
}

func protect(mux *http.ServeMux) http.Handler {
	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusForbidden, "cross-origin request refused")
	}))
	return guard(cop.Handler(mux))
}

// guard sends every answer with nosniff and no-store, which a route may replace with another
// Cache-Control. After the route returns, the server reads what is left of a body that it did not
// read, up to 256 KiB, before it reuses the connection: guard bounds that read by bodyReadTimeout.
func guard(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
		readBy(w, time.Now().Add(bodyReadTimeout))
	})
}

// readBy sets the deadline for reading the rest of the request that w answers; the zero time
// removes it. A ResponseWriter that has no connection, such as a test's recorder, has no
// deadline to set.
func readBy(w http.ResponseWriter, t time.Time) {
	if err := http.NewResponseController(w).SetReadDeadline(t); err != nil && !errors.Is(err, http.ErrNotSupported) {
		slog.Debug("api: setting the read deadline", "err", err)
	}
}

var ErrCacheBusy = errors.New("another pull, scan or purge is in progress")

type DesktopOptions struct {
	CacheUsage func(context.Context) (int64, error)
	Purge      func(context.Context) (blob.PurgeResult, error)
	ScanStatus func() string
	// Updates serves the Settings page's update section. Without it the routes are absent.
	Updates *update.Manager
	Bugs    BugReports
}

// NewDesktop is only for the in-process desktop webview. It must never be
// mounted on an HTTP listener. Only explicitly selected routes are installed.
func NewDesktop(db *store.DB, ids *identity.Service, pol *policy.Service, cache CacheReader, repos map[core.RepoID]core.Ecosystem, gatewayURL string, options DesktopOptions) http.Handler {
	mux, _ := routes(db, ids, pol, cache, repos, gatewayURL, nil, readDeadline, dryRunDeadline, &kevFeed{url: kevURL}, nil, options.Bugs, &options)
	mux.HandleFunc("GET /api/v1/cache/usage", func(w http.ResponseWriter, r *http.Request) {
		size, err := options.CacheUsage(r.Context())
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			SizeBytes int64 `json:"size_bytes"`
		}{size})
	})
	mux.HandleFunc("POST /api/v1/cache/purge", func(w http.ResponseWriter, r *http.Request) {
		result, err := options.Purge(r.Context())
		switch {
		case errors.Is(err, ErrCacheBusy):
			writeError(w, http.StatusConflict, err.Error())
		case err != nil:
			fail(w, r, err)
		default:
			writeJSON(w, http.StatusOK, result)
		}
	})
	if up := options.Updates; up != nil {
		mux.HandleFunc("GET /api/v1/update", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, up.Check(r.Context(), false))
		})
		mux.HandleFunc("POST /api/v1/update/check", func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, up.Check(r.Context(), true))
		})
		step := func(do func() error) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				switch err := do(); {
				case errors.Is(err, update.ErrBusy), errors.Is(err, update.ErrNotAvailable), errors.Is(err, update.ErrNotReady):
					writeError(w, http.StatusConflict, err.Error())
				case err != nil:
					// The message is written for the person, and the status says what went wrong.
					writeError(w, http.StatusUnprocessableEntity, err.Error())
				default:
					writeJSON(w, http.StatusAccepted, up.Status())
				}
			}
		}
		mux.HandleFunc("POST /api/v1/update/download", step(up.Download))
		mux.HandleFunc("POST /api/v1/update/install", step(up.Install))
	}
	return protect(mux)
}

func desktopRoute(pattern string) bool {
	switch pattern {
	case "GET /api/v1/health", "GET /api/v1/me", "GET /api/v1/bug-report", "GET /api/v1/repositories",
		"GET /api/v1/explain", "GET /api/v1/requests/{id}", "GET /api/v1/audit",
		"GET /api/v1/pulled", "POST /api/v1/check",
		"GET /api/v1/dashboards/osv", "GET /api/v1/dashboards/kev", "GET /api/v1/dashboards/blocks",
		"GET /api/v1/dashboards/fail-open", "GET /api/v1/dashboards/impact", "GET /api/v1/dashboards/cache",
		"GET /api/v1/rules", "POST /api/v1/rules", "DELETE /api/v1/rules/{id}", "POST /api/v1/rules/dry-run",
		"GET /api/v1/settings", "PUT /api/v1/settings":
		return true
	}
	return false
}

func routes(db *store.DB, ids *identity.Service, pol *policy.Service, cache CacheReader, repos map[core.RepoID]core.Ecosystem, gatewayURL string, helmIndexes map[core.RepoID]bool, deadline, dryRun time.Duration, feed *kevFeed, retentionCutoff func(time.Time) time.Time, bugs BugReports, local *DesktopOptions) (*http.ServeMux, []string) {
	desktop := local != nil
	mux := http.NewServeMux()
	views := report.New(db, ids, pol, repos)
	var patterns []string
	// clientAddr is the address of the client that sent r, which every event the request
	// causes records (E4).
	clientAddr := func(r *http.Request) netip.Addr {
		if desktop {
			return netip.MustParseAddr("127.0.0.1")
		}
		peer, _ := netip.ParseAddrPort(r.RemoteAddr)
		return ids.ClientAddr(peer, r.Header.Values("X-Forwarded-For"))
	}
	// caller is who sent r. A request that sends an Authorization header is decided by it, a
	// person's api token, and its cookie is ignored.
	caller := func(r *http.Request) (identity.Actor, error) {
		if desktop {
			return identity.Actor{ID: "desktop", Roles: []identity.Role{identity.RoleAdmin}}, nil
		}
		if r.Header.Get("Authorization") != "" {
			return ids.APIToken(r.Context(), bearer(r))
		}
		if c, err := r.Cookie(sessionCookie); err == nil {
			return ids.Session(r.Context(), c.Value)
		}
		return identity.Actor{}, identity.ErrUnauthenticated
	}
	// handle registers h for pattern behind the gate. A route that permissions marks open runs h
	// with no actor. Any other route needs a valid caller, or answers 401, and then the route's
	// permission, or answers 403. A route with no entry in permissions answers 403 to everyone.
	handle := func(pattern string, h func(http.ResponseWriter, *http.Request, identity.Actor)) {
		if desktop && !desktopRoute(pattern) {
			return
		}
		patterns = append(patterns, pattern)
		need, listed := permissions[pattern]
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if listed && need == open {
				h(w, r, identity.Actor{})
				return
			}
			by, err := caller(r)
			if errors.Is(err, identity.ErrUnauthenticated) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="decant"`)
				writeError(w, http.StatusUnauthorized, "a session or a valid api token is required")
				return
			}
			if err != nil {
				fail(w, r, err)
				return
			}
			switch {
			case !listed:
				fail(w, r, fmt.Errorf("%w: no role may use %s", identity.ErrForbidden, pattern))
				return
			case !by.Can(need):
				fail(w, r, fmt.Errorf("%w: %s needs the %s permission, which none of your roles grants", identity.ErrForbidden, pattern, need))
				return
			}
			by.Source = clientAddr(r)
			h(w, r, by)
		})
	}

	var options sharedRead[signInOptions]
	handle("GET /api/v1/sign-in-options", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		options.serve(w, r, func(ctx context.Context) (signInOptions, error) {
			done, err := ids.Bootstrapped(ctx)
			if err != nil {
				return signInOptions{}, err
			}
			mode, err := ids.LocalSignIn(ctx)
			if err != nil {
				return signInOptions{}, err
			}
			out := signInOptions{Local: mode, BootstrapOpen: !done, Providers: []publicProvider{}}
			for _, p := range ids.Providers() {
				out.Providers = append(out.Providers, publicProvider{p.ID, p.Available})
			}
			return out, nil
		})
	})

	readHealth := func(ctx context.Context) (healthJSON, error) {
		out := healthJSON{Status: "ok", Ecosystems: map[core.Ecosystem]feedHealth{}}
		for _, eco := range repos {
			if _, ok := out.Ecosystems[eco]; ok {
				continue
			}
			if eco == core.OCI || eco == core.Helm {
				state := "per_manifest"
				if desktop && eco == core.OCI {
					state = local.scannerState()
				}
				out.Ecosystems[eco] = feedHealth{State: state}
				continue
			}
			h, err := packageHealth(ctx, eco)
			if err != nil {
				return healthJSON{}, err
			}
			out.Ecosystems[eco] = h
		}
		return out, nil
	}
	var health sharedRead[healthJSON]
	handle("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		health.serve(w, r, readHealth)
	})

	if bugs.enabled() {
		handle("GET /api/v1/bug-report", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
			ctx, cancel := context.WithTimeout(r.Context(), deadline)
			defer cancel()
			h, err := readHealth(ctx)
			if err != nil {
				fail(w, r, err)
				return
			}
			out, err := bugs.report(ctx, by, desktop, h, ids, pol.Current().Settings())
			if err != nil {
				fail(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}

	handle("POST /api/v1/sign-in", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		var req struct {
			Name     string `json:"name"`
			Password string `json:"password"`
		}
		if !decode(w, r, &req) {
			return
		}
		by, secret, err := ids.SignIn(r.Context(), clientAddr(r), req.Name, req.Password)
		if err != nil {
			fail(w, r, err)
			return
		}
		setSession(w, secret)
		writeJSON(w, http.StatusOK, me{Name: by.ID, Roles: by.Roles, Groups: []core.GroupID{}})
	})

	// start begins a sign-in through a provider: it sets the sign-in cookie and redirects to the
	// provider.
	handle("GET /api/v1/auth/{provider}/start", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(q["next"]) > 1 {
			writeError(w, http.StatusBadRequest, "invalid request")
			return
		}
		to, sealed, err := ids.StartSignIn(r.Context(), r.PathValue("provider"), q.Get("next"))
		if err != nil {
			fail(w, r, err)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: signInCookie, Value: sealed, Path: "/", MaxAge: 600, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, to, http.StatusFound)
	})

	// callback is where the provider sends the browser back. It finishes the sign-in, sets the
	// session cookie, and redirects to the public URL.
	handle("GET /api/v1/auth/{provider}/callback", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		q := r.URL.Query()
		cb := identity.Callback{State: q.Get("state"), Code: q.Get("code"), Error: q.Get("error")}
		if c, err := r.Cookie(signInCookie); err == nil {
			cb.Browser = c.Value
		}
		base := strings.TrimSuffix(ids.PublicURL(), "/")
		session, err := ids.FinishSignIn(r.Context(), clientAddr(r), r.PathValue("provider"), cb)
		if err != nil {
			code := identity.SignInErrorCode(err)
			// The browser gets only the code, and no event records an internal error, so the log is
			// the only place that says why.
			if code == "internal_error" && r.Context().Err() != context.Canceled {
				slog.Error("api: provider sign-in failed", "provider", r.PathValue("provider"), "err", err)
			}
			http.Redirect(w, r, base+"/sign-in?error="+code, http.StatusFound)
			return
		}
		setSession(w, session.Secret)
		http.SetCookie(w, &http.Cookie{Name: signInCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, base+session.Next, http.StatusFound)
	})

	handle("GET /api/v1/providers", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		out := []providerJSON{}
		for _, p := range ids.Providers() {
			roleMap := p.RoleMap
			if roleMap == nil {
				roleMap = map[string]identity.Role{}
			}
			out = append(out, providerJSON{ID: p.ID, Issuer: p.Issuer, ClientID: p.ClientID, Scopes: nonNil(p.Scopes),
				UsernameClaim: p.UsernameClaim, GroupsClaim: p.GroupsClaim, RolesClaim: p.RolesClaim, RoleMap: roleMap,
				DefaultRole: p.DefaultRole, MaxSignInAge: p.MaxSignInAge.String(), Available: p.Available})
		}
		writeJSON(w, http.StatusOK, struct {
			Providers []providerJSON `json:"providers"`
		}{out})
	})

	// POST creates the first Admin with the bootstrap token, once.
	handle("POST /api/v1/bootstrap", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		var req struct {
			Token    string          `json:"token"`
			Name     core.ConsumerID `json:"name"`
			Password string          `json:"password"`
		}
		if !decode(w, r, &req) {
			return
		}
		u, err := ids.Bootstrap(r.Context(), clientAddr(r), req.Token, req.Name, req.Password)
		if err != nil {
			fail(w, r, err)
			return
		}
		options.invalidate()
		writeJSON(w, http.StatusCreated, u)
	})

	handle("POST /api/v1/sign-out", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		if c, err := r.Cookie(sessionCookie); err == nil {
			if err := ids.SignOut(r.Context(), c.Value); err != nil {
				fail(w, r, err)
				return
			}
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		w.WriteHeader(http.StatusNoContent)
	})

	handle("GET /api/v1/me", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		if desktop {
			writeJSON(w, http.StatusOK, me{Desktop: true, Platform: runtime.GOOS, BugReports: bugs.enabled(), Name: by.ID, Roles: by.Roles, Groups: []core.GroupID{},
				Permissions: []identity.Permission{identity.PermReadDashboards, identity.PermExplainOwn, identity.PermExplainAny,
					identity.PermReadPolicy, identity.PermWritePolicy, identity.PermAdminister}})
			return
		}
		c, err := ids.Consumer(r.Context(), core.ConsumerID(by.ID))
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, me{Name: by.ID, Roles: nonNil(by.Roles), Groups: nonNil(c.Groups), Permissions: by.Permissions(), BugReports: bugs.enabled()})
	})

	// PUT sets a person's password. An administrator gives no current_password.
	handle("PUT /api/v1/users/{name}/password", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Password        string `json:"password"`
			CurrentPassword string `json:"current_password"`
		}
		if !decode(w, r, &req) {
			return
		}
		if err := ids.SetPassword(r.Context(), by, core.ConsumerID(r.PathValue("name")), req.CurrentPassword, req.Password); err != nil {
			fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	handle("POST /api/v1/service-accounts", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Name core.ConsumerID `json:"name"`
		}
		if !decode(w, r, &req) {
			return
		}
		a, err := ids.CreateAccount(r.Context(), by, req.Name)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, account{Name: a.Name, CreatedAt: a.CreatedAt})
	})

	handle("POST /api/v1/service-accounts/{name}/tokens", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Repositories []core.RepoID `json:"repositories"`
		}
		if !decode(w, r, &req) {
			return
		}
		t, secret, err := ids.CreateToken(r.Context(), by, core.ConsumerID(r.PathValue("name")), req.Repositories)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, tokenJSON(t, secret))
	})

	handle("GET /api/v1/me/tokens", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		ts, err := ids.PersonalTokens(r.Context(), by)
		if err != nil {
			fail(w, r, err)
			return
		}
		out := []token{}
		for _, t := range ts {
			out = append(out, tokenJSON(t, ""))
		}
		writeJSON(w, http.StatusOK, struct {
			Tokens []token `json:"tokens"`
		}{out})
	})

	// POST creates a personal token for the caller. A pull token needs repositories, and an api
	// token takes none. expires_at left out is 90 days from now.
	handle("POST /api/v1/me/tokens", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Purpose      identity.Purpose `json:"purpose"`
			Repositories []core.RepoID    `json:"repositories"`
			ExpiresAt    time.Time        `json:"expires_at"`
		}
		if !decode(w, r, &req) {
			return
		}
		t, secret, err := ids.CreatePersonalToken(r.Context(), by, req.Purpose, req.Repositories, req.ExpiresAt)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, tokenJSON(t, secret))
	})

	handle("GET /api/v1/users", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		list := ids.LocalUsers
		if by.Can(identity.PermAdminister) && r.URL.Query().Get("local") != "true" {
			list = ids.Users
		}
		users, err := list(r.Context())
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Users []identity.User `json:"users"`
		}{users})
	})

	handle("POST /api/v1/users", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Name        core.ConsumerID `json:"name"`
			DisplayName string          `json:"display_name"`
			Password    *string         `json:"password"`
			Roles       []identity.Role `json:"roles"`
		}
		if !decode(w, r, &req) {
			return
		}
		var u identity.User
		var err error
		if req.Password != nil {
			u, err = ids.ProvisionUser(r.Context(), by, req.Name, req.DisplayName, *req.Password, req.Roles)
		} else if req.Roles != nil {
			err = fmt.Errorf("%w: provide a password with initial roles", identity.ErrInvalid)
		} else {
			u, err = ids.CreateUser(r.Context(), by, req.Name, req.DisplayName)
		}
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, u)
	})

	// PATCH grants or removes roles, disables or enables a person, or sets or clears break-glass
	// on a local Admin. A field left out is left as it is, and roles replaces the granted roles.
	handle("PATCH /api/v1/users/{name}", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			DisplayName *string          `json:"display_name"`
			Roles       *[]identity.Role `json:"roles"`
			Disabled    *bool            `json:"disabled"`
			BreakGlass  *bool            `json:"break_glass"`
		}
		if !decode(w, r, &req) {
			return
		}
		u, err := ids.UpdateUser(r.Context(), by, core.ConsumerID(r.PathValue("name")),
			identity.UserChange{DisplayName: req.DisplayName, Roles: req.Roles, Disabled: req.Disabled, BreakGlass: req.BreakGlass})
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, u)
	})

	handle("DELETE /api/v1/users/{name}", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		if err := ids.DeleteUser(r.Context(), by, core.ConsumerID(r.PathValue("name"))); err != nil {
			fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	handle("GET /api/v1/local-sign-in", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		mode, err := ids.LocalSignIn(r.Context())
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, localSignIn{mode})
	})

	// PUT sets the local sign-in switch to all or break_glass_only.
	handle("PUT /api/v1/local-sign-in", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req localSignIn
		if !decode(w, r, &req) {
			return
		}
		mode, err := ids.SetLocalSignIn(r.Context(), by, req.Mode)
		if err != nil {
			fail(w, r, err)
			return
		}
		options.invalidate()
		writeJSON(w, http.StatusOK, localSignIn{mode})
	})

	handle("DELETE /api/v1/tokens/{id}", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		if err := ids.RevokeToken(r.Context(), by, core.CredentialID(r.PathValue("id"))); err != nil {
			fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	handle("GET /api/v1/repositories", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		type repository struct {
			ID        core.RepoID    `json:"id"`
			Ecosystem core.Ecosystem `json:"ecosystem"`
			HelmMode  string         `json:"helm_mode,omitempty"`
		}
		list := make([]repository, 0, len(repos))
		for _, id := range slices.Sorted(maps.Keys(repos)) {
			repo := repository{ID: id, Ecosystem: repos[id]}
			if helmIndexes[id] {
				repo.HelmMode = "index"
			}
			list = append(list, repo)
		}
		writeJSON(w, http.StatusOK, struct {
			Repositories []repository `json:"repositories"`
			GatewayURL   string       `json:"gateway_url"`
		}{list, gatewayURL})
	})

	handle("GET /api/v1/repositories/{id}/anonymous", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		a, err := ids.AnonymousAccess(r.Context(), core.RepoID(r.PathValue("id")))
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, a)
	})

	// PUT replaces a repository's anonymous access. enabled is required, and ranges left out are
	// the RFC 1918 ranges.
	handle("PUT /api/v1/repositories/{id}/anonymous", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Enabled *bool          `json:"enabled"`
			Ranges  []netip.Prefix `json:"ranges"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.Enabled == nil {
			writeError(w, http.StatusBadRequest, "enabled is required")
			return
		}
		a, err := ids.SetAnonymousAccess(r.Context(), by, core.RepoID(r.PathValue("id")),
			identity.AnonymousAccess{Enabled: *req.Enabled, Ranges: req.Ranges})
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, a)
	})

	handle("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		snap := pol.Current()
		rules := []policy.RuleJSON{}
		for _, rule := range snap.Rules() {
			rules = append(rules, policy.RuleJSON(rule))
		}
		writeJSON(w, http.StatusOK, struct {
			Generation uint64            `json:"generation"`
			Rules      []policy.RuleJSON `json:"rules"`
		}{snap.Gen(), rules})
	})

	// POST adds a rule. A block_hard rule needs administer.
	handle("POST /api/v1/rules", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req policy.RuleJSON
		if !decode(w, r, &req) {
			return
		}
		if req.Action == core.BlockHard && !by.Can(identity.PermAdminister) {
			fail(w, r, fmt.Errorf("%w: only an administrator adds a block_hard rule", identity.ErrForbidden))
			return
		}
		rule, err := pol.PutRule(r.Context(), by, core.Rule(req))
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, policy.RuleJSON(rule))
	})

	// DELETE removes a rule. A block_hard rule needs administer. A rule is never edited in
	// place, so the action read from the snapshot is the action that the delete removes. A
	// caller without administer who names a rule that the snapshot lacks gets 404, because its
	// action cannot be checked.
	handle("DELETE /api/v1/rules/{id}", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		id := core.RuleID(r.PathValue("id"))
		if !by.Can(identity.PermAdminister) {
			rules := pol.Current().Rules()
			i := slices.IndexFunc(rules, func(rule core.Rule) bool { return rule.ID == id })
			switch {
			case i < 0:
				fail(w, r, fmt.Errorf("rule %q %w", id, policy.ErrNotFound))
				return
			case rules[i].Action == core.BlockHard:
				fail(w, r, fmt.Errorf("%w: only an administrator deletes a block_hard rule", identity.ErrForbidden))
				return
			}
		}
		if err := pol.DeleteRule(r.Context(), by, id); err != nil {
			fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	// dry-run shows what one rule change would change in the traffic of the last 30 days
	// (decision 11 of the sixth slice): {"add": rule}, a rule as POST takes it, or {"delete": id}.
	// policy refuses a proposal as the write that it models, and report decides it under the
	// dry-run's deadline. A walk that the deadline stops answers 200 with complete false. Nothing
	// is written, and the live snapshot never changes.
	handle("POST /api/v1/rules/dry-run", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Add    *policy.RuleJSON `json:"add"`
			Delete core.RuleID      `json:"delete"`
		}
		if !decode(w, r, &req) {
			return
		}
		p, err := pol.Propose(by, (*core.Rule)(req.Add), req.Delete)
		if err != nil {
			fail(w, r, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), dryRun)
		defer cancel()
		run, err := views.DryRun(ctx, p, time.Now())
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("the dry-run did not read its traffic within its %v deadline", dryRun))
			return
		}
		if err != nil {
			fail(w, r, err)
			return
		}
		out, err := dryRunOf(p, run)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	// GET answers the settings with their policy generation in ETag.
	handle("GET /api/v1/settings", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		snap := pol.Current()
		w.Header().Set("ETag", etag(snap.Gen()))
		writeJSON(w, http.StatusOK, policy.SettingsJSON(snap.Settings()))
	})

	// PUT replaces the settings that it reads from one snapshot. An If-Match other than that
	// snapshot's ETag gets 409. A caller without administer may change only thresholds. The
	// write names the snapshot's generation, so policy refuses it with 409 when another change
	// landed after the read (E7).
	handle("PUT /api/v1/settings", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req policy.SettingsJSON
		if !decode(w, r, &req) {
			return
		}
		snap := pol.Current()
		if m, ok := r.Header["If-Match"]; ok && (len(m) != 1 || strings.TrimSpace(m[0]) != etag(snap.Gen())) {
			fail(w, r, fmt.Errorf("%w: If-Match does not name the settings' current generation, %s; read them again", policy.ErrConflict, etag(snap.Gen())))
			return
		}
		if !by.Can(identity.PermAdminister) && !onlyThresholds(snap.Settings(), core.Settings(req)) {
			fail(w, r, fmt.Errorf("%w: only an administrator changes settings other than thresholds", identity.ErrForbidden))
			return
		}
		if err := pol.PutSettings(r.Context(), by, snap.Gen(), core.Settings(req)); err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, req)
	})

	readFail := func(w http.ResponseWriter, r *http.Request, err error) {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("the read did not finish within its %v deadline", deadline))
		case errors.Is(err, audit.ErrBadCursor):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			fail(w, r, err)
		}
	}

	// explain is a what-if tool: it decides for the consumer that identity resolves for account,
	// with any group= values added to the account's own groups (E6). A caller without
	// explain_any gets their own account and its groups, whatever account and group= say. Rules
	// scoped to a credential do not apply, because no token is named.
	handle("GET /api/v1/explain", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid explain query")
			return
		}
		account, name, versions, groups := q.Get("account"), q.Get("package"), q["version"], q["group"]
		if desktop {
			account, groups = string(core.AnonymousID), nil
		} else if !by.Can(identity.PermExplainAny) {
			account, groups = string(by.ID), nil
		}
		repo := core.RepoID(q.Get("repository"))
		if repo == "" && len(repos) == 1 {
			repo = slices.Collect(maps.Keys(repos))[0]
		}
		eco, ok := repos[repo]
		switch {
		case account == "" || name == "" || len(versions) == 0 || slices.Contains(versions, ""):
			writeError(w, http.StatusBadRequest, "account, package and at least one version are required")
			return
		case len(versions) > maxExplainVersions:
			writeError(w, http.StatusBadRequest, fmt.Sprintf("explain decides at most %d versions at once", maxExplainVersions))
			return
		case repo == "":
			writeError(w, http.StatusBadRequest, "repository is required when more than one is configured")
			return
		case !ok:
			writeError(w, http.StatusBadRequest, "repository "+string(repo)+" is not configured")
			return
		}
		for i, v := range versions {
			if slices.Contains(versions[:i], v) {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("version lists %q twice", v))
				return
			}
		}
		if err := policy.CheckName(eco, name); err != nil {
			fail(w, r, err)
			return
		}
		requestID, err := chartRequest(q, eco)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		consumer, err := ids.Consumer(r.Context(), core.ConsumerID(account))
		if err != nil {
			fail(w, r, err)
			return
		}
		for _, g := range groups {
			consumer.Groups = append(consumer.Groups, core.GroupID(g))
		}
		query := policy.Query{
			Consumer: consumer,
			Repo:     repo,
			Package:  core.PackageRef{Ecosystem: eco, Name: name},
		}
		var out explanation
		if requestID != "" {
			ctx, cancel := context.WithTimeout(r.Context(), deadline)
			defer cancel()
			owner := audit.Account{ID: consumer.ID, Kind: consumer.Kind}
			pull, err := audit.LookupChartPull(ctx, db, requestID, owner, repo, name, versions[0])
			if errors.Is(err, audit.ErrNotFound) {
				writeError(w, http.StatusNotFound, "chart request not found")
				return
			}
			if err != nil {
				readFail(w, r, err)
				return
			}
			query.Consumer = pull.Event.Consumer
			query.Versions = []core.VersionRef{pull.Version}
			ev := eventToJSON(pull.Event)
			out.Recorded = &ev
		} else {
			for _, v := range versions {
				query.Versions = append(query.Versions, core.VersionRef{Version: v})
			}
		}
		snap := pol.Current()
		pd, err := pol.DecideWith(r.Context(), snap, query)
		if err != nil {
			fail(w, r, err)
			return
		}
		out.ExplainJSON = snap.ExplainJSON(pd)
		writeJSON(w, http.StatusOK, out)
	})

	handle("POST /api/v1/audit/export", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		if err := exportAudit(w, r, by, db, deadline, retentionCutoff); err != nil {
			readFail(w, r, err)
		}
	})

	// audit answers one page of events, newest first, with decision 6's filters. A caller without
	// explain_any reads only their own events, whatever account says.
	handle("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		q := r.URL.Query()
		f, err := auditFilter(q, by)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		limit := 0
		if s := q.Get("limit"); s != "" {
			if limit, err = strconv.Atoi(s); err != nil || limit < 1 || limit > audit.MaxPage {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be a whole number from 1 to %d", audit.MaxPage))
				return
			}
		}
		count := false
		if s := q.Get("count"); s != "" {
			if count, err = strconv.ParseBool(s); err != nil {
				writeError(w, http.StatusBadRequest, "count must be true or false")
				return
			}
		}
		if count && f.Account.ID == "" && f.Package == (core.PackageRef{}) {
			writeError(w, http.StatusBadRequest, "count needs an account or a package")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		page, err := audit.Events(ctx, db, f, limit, q.Get("cursor"))
		if err != nil {
			readFail(w, r, err)
			return
		}
		out := auditPage{Events: eventsJSON(page.Events), Next: page.Next}
		out.PrunedBefore, err = audit.PrunedBefore(ctx, db)
		if err != nil {
			readFail(w, r, err)
			return
		}
		if count {
			n, err := audit.Count(ctx, db, f)
			if err != nil {
				readFail(w, r, err)
				return
			}
			out.Count = &n
		}
		writeJSON(w, http.StatusOK, out)
	})

	// requests answers the events of one request ID, oldest first. Another person's request gets
	// the 404 of an unknown one, so a caller without explain_any cannot learn that it exists.
	handle("GET /api/v1/requests/{id}", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		id := r.PathValue("id")
		var owner audit.Account
		if !by.Can(identity.PermExplainAny) {
			owner = ownEvents(by)
		}
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		evs, err := audit.Request(ctx, db, id, owner)
		if err != nil {
			readFail(w, r, err)
			return
		}
		if len(evs) == 0 {
			writeError(w, http.StatusNotFound, fmt.Sprintf("request %q not found", id))
			return
		}
		writeJSON(w, http.StatusOK, struct {
			RequestID string      `json:"request_id"`
			Events    []eventJSON `json:"events"`
		}{id, eventsJSON(evs)})
	})

	// viewAccount is the account whose view by reads: the one that account names, or by's own when
	// it names none, with explain_any, and by's own whatever it names without it.
	viewAccount := func(r *http.Request, by identity.Actor) core.ConsumerID {
		if desktop {
			return core.AnonymousID
		}
		if a := r.URL.Query().Get("account"); a != "" && by.Can(identity.PermExplainAny) {
			return core.ConsumerID(a)
		}
		return core.ConsumerID(by.ID)
	}

	// pulled answers every version that the account was served in the last 30 days, decided now,
	// highest severity first.
	handle("GET /api/v1/pulled", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		now := time.Now()
		rep, err := views.Pulled(ctx, viewAccount(r, by), now)
		if err != nil {
			readFail(w, r, err)
			return
		}
		out, err := viewOf(rep)
		if err != nil {
			fail(w, r, err)
			return
		}
		out.Since = now.Add(-report.PulledWindow)
		out.PrunedBefore, err = audit.PrunedBefore(ctx, db)
		if err != nil {
			readFail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	// check decides every entry of an uploaded lockfile or SBOM, of the format that format names,
	// in the repository that a repository= names for its ecosystem. It writes no event.
	handle("POST /api/v1/check", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		q := r.URL.Query()
		format := lockfile.Format(q.Get("format"))
		if !lockfile.Known(format) {
			writeError(w, http.StatusUnsupportedMediaType, "format must be one of "+lockfile.FormatList())
			return
		}
		var named []core.RepoID
		for _, id := range q["repository"] {
			if _, ok := repos[core.RepoID(id)]; !ok {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("repository %q is not configured", id))
				return
			}
			named = append(named, core.RepoID(id))
		}
		body, ok := readCheckBody(w, r)
		if !ok {
			return
		}
		f, err := lockfile.Parse(format, body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		rep, err := views.Check(ctx, viewAccount(r, by), f, named)
		if err != nil {
			readFail(w, r, err)
			return
		}
		out, err := viewOf(rep)
		if err != nil {
			fail(w, r, err)
			return
		}
		out.SkippedOmitted += f.SkippedOmitted
		writeJSON(w, http.StatusOK, out)
	})

	handle("GET /api/v1/dashboards/kev", func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
		writeJSON(w, http.StatusOK, feed.read())
	})

	// Each local dashboard takes no parameters and runs under the read deadline.
	dashboard := func(pattern string, read func(context.Context, time.Time) (any, error)) {
		handle(pattern, func(w http.ResponseWriter, r *http.Request, _ identity.Actor) {
			ctx, cancel := context.WithTimeout(r.Context(), deadline)
			defer cancel()
			out, err := read(ctx, time.Now())
			if err != nil {
				readFail(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}
	dashboard("GET /api/v1/dashboards/osv", func(ctx context.Context, _ time.Time) (any, error) {
		return packageWatchlist(ctx, repos)
	})
	dashboard("GET /api/v1/dashboards/blocks", func(ctx context.Context, now time.Time) (any, error) {
		b, err := views.Blocks(ctx, now)
		return blocksOf(b), err
	})
	dashboard("GET /api/v1/dashboards/fail-open", func(ctx context.Context, now time.Time) (any, error) {
		f, err := views.FailOpen(ctx, now)
		return failOpenOf(f), err
	})
	dashboard("GET /api/v1/dashboards/impact", func(ctx context.Context, now time.Time) (any, error) {
		i, err := views.Impact(ctx, now)
		return impactOf(i), err
	})
	dashboard("GET /api/v1/dashboards/exceptions", func(ctx context.Context, now time.Time) (any, error) {
		t, err := views.Exceptions(ctx, now)
		return turnaroundOf(t), err
	})
	dashboard("GET /api/v1/dashboards/cache", func(ctx context.Context, _ time.Time) (any, error) {
		s, err := cache.Stats(ctx)
		return cacheOf(s), err
	})

	// POST asks for an exception for the caller's own account (decision 4 of the sixth slice).
	// policy decides each version for the caller's consumer first, and refuses with 400 a
	// request that no exception could change.
	handle("POST /api/v1/exceptions", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Repository core.RepoID    `json:"repository"`
			Package    string         `json:"package"`
			Versions   []string       `json:"versions"`
			RequestID  chartRequestID `json:"request_id"`
			Reason     string         `json:"reason"`
			ExpiresIn  string         `json:"expires_in"`
		}
		if !decode(w, r, &req) {
			return
		}
		life, ok := lifetime(w, req.ExpiresIn)
		if !ok {
			return
		}
		requester, err := ids.Consumer(r.Context(), core.ConsumerID(by.ID))
		if err != nil {
			fail(w, r, err)
			return
		}
		x, err := pol.RequestException(r.Context(), requester, policy.ExceptionRequest{
			Repo: req.Repository, Package: req.Package, Versions: req.Versions, RequestID: string(req.RequestID),
			Reason: req.Reason, ExpiresIn: life,
		})
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, policy.ExceptionJSON(x))
	})

	// mine reports whether by reads exception x: any with explain_any, and otherwise their own.
	mine := func(by identity.Actor, x policy.Exception) bool {
		return by.Can(identity.PermExplainAny) || x.Requester == core.ConsumerID(by.ID)
	}

	// GET lists exceptions newest first, with an optional state. A caller without explain_any
	// lists only their own.
	handle("GET /api/v1/exceptions", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var requester core.ConsumerID
		if !by.Can(identity.PermExplainAny) {
			requester = core.ConsumerID(by.ID)
		}
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		xs, err := pol.Exceptions(ctx, requester, policy.ExceptionState(r.URL.Query().Get("state")))
		if err != nil {
			readFail(w, r, err)
			return
		}
		out := make([]policy.ExceptionJSON, len(xs))
		for i, x := range xs {
			out[i] = policy.ExceptionJSON(x)
		}
		writeJSON(w, http.StatusOK, struct {
			Exceptions []policy.ExceptionJSON `json:"exceptions"`
		}{out})
	})

	// GET answers one exception. Another person's gets the 404 of an unknown one, word for word,
	// for a caller without explain_any.
	handle("GET /api/v1/exceptions/{id}", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		id := policy.ExceptionID(r.PathValue("id"))
		ctx, cancel := context.WithTimeout(r.Context(), deadline)
		defer cancel()
		x, err := pol.Exception(ctx, id)
		if errors.Is(err, policy.ErrNotFound) || err == nil && !mine(by, x) {
			writeError(w, http.StatusNotFound, fmt.Sprintf("exception %q not found", id))
			return
		}
		if err != nil {
			readFail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, policy.ExceptionJSON(x))
	})

	// approve takes an optional body, whose expires_in may only shorten the lifetime asked for.
	// policy refuses the requester's own approval with 403, an Admin's included.
	handle("POST /api/v1/exceptions/{id}/approve", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			ExpiresIn string `json:"expires_in"`
			Reason    string `json:"reason"`
		}
		if r.ContentLength != 0 && !decode(w, r, &req) {
			return
		}
		life, ok := lifetime(w, req.ExpiresIn)
		if !ok {
			return
		}
		x, err := pol.ApproveException(r.Context(), by, policy.ExceptionID(r.PathValue("id")), life, req.Reason)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, policy.ExceptionJSON(x))
	})

	// deny needs a reason. policy refuses the requester's own denial with 403.
	handle("POST /api/v1/exceptions/{id}/deny", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Reason string `json:"reason"`
		}
		if !decode(w, r, &req) {
			return
		}
		x, err := pol.DenyException(r.Context(), by, policy.ExceptionID(r.PathValue("id")), req.Reason)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, policy.ExceptionJSON(x))
	})

	// revoke takes an optional body with a reason, and revokes any approved exception, expired
	// or not, the caller's own included.
	handle("POST /api/v1/exceptions/{id}/revoke", func(w http.ResponseWriter, r *http.Request, by identity.Actor) {
		var req struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 && !decode(w, r, &req) {
			return
		}
		x, err := pol.RevokeException(r.Context(), by, policy.ExceptionID(r.PathValue("id")), req.Reason)
		if err != nil {
			fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, policy.ExceptionJSON(x))
	})
	return mux, patterns
}

func readCheckBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.ContentLength > maxCheckBody {
		writeError(w, http.StatusRequestEntityTooLarge, tooLarge)
		return nil, false
	}
	// A slow upload has checkReadTimeout to arrive. The deadline stays after a failed read,
	// so that the server's discard of the rest is bounded too.
	readBy(w, time.Now().Add(checkReadTimeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCheckBody))
	if err == nil {
		readBy(w, time.Time{})
	}
	if tooBig := (*http.MaxBytesError)(nil); errors.As(err, &tooBig) {
		writeError(w, http.StatusRequestEntityTooLarge, tooLarge)
		return nil, false
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "cannot read check body")
		return nil, false
	}
	return body, true
}

// tooLarge is the error of a check whose body is over maxCheckBody.
var tooLarge = fmt.Sprintf("the body is over %d MiB, the most that a check reads", maxCheckBody>>20)

// severityNames names each core.Severity as explain's findings do, and 0, a version with no
// finding, as none.
var severityNames = [...]string{0: "none", core.SeverityUnrated: "unrated", core.SeverityLow: "low",
	core.SeverityMedium: "medium", core.SeverityHigh: "high", core.SeverityCritical: "critical"}

// viewJSON is the pulled view or a check: one account's versions, highest severity first, with
// the count of versions at each severity and the entries that it could not decide.
type viewJSON struct {
	PrunedBefore time.Time       `json:"pruned_before,omitzero"`
	Account      core.ConsumerID `json:"account"`
	Since        time.Time       `json:"since,omitzero"`
	Severities   map[string]int  `json:"severities"`
	Versions     []versionJSON   `json:"versions"`
	Skipped      []skippedJSON   `json:"skipped"`
	// SkippedOmitted counts the skipped entries that Skipped leaves out, after its first
	// lockfile.MaxSkipped.
	SkippedOmitted int `json:"skipped_omitted,omitzero"`
}

// versionJSON is one version of a view. Decision is explain's decision for the version, in the
// same form. Credential and the times are the pulled view's, and Entries a check's.
type versionJSON struct {
	Repo         core.RepoID       `json:"repository"`
	Package      packageJSON       `json:"package"`
	Version      string            `json:"version"`
	Severity     string            `json:"severity"`
	Credential   core.CredentialID `json:"credential,omitzero"`
	FirstAt      time.Time         `json:"first_at,omitzero"`
	LastServedAt time.Time         `json:"last_served_at,omitzero"`
	Served       int64             `json:"served,omitzero"`
	Entries      []string          `json:"entries,omitzero"`
	Decision     json.RawMessage   `json:"decision"`
}

type skippedJSON struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

func viewOf(rep report.Report) (viewJSON, error) {
	out := viewJSON{Account: rep.Consumer.ID, Severities: map[string]int{}, Versions: []versionJSON{}, Skipped: []skippedJSON{}}
	for _, name := range severityNames {
		out.Severities[name] = 0
	}
	for _, v := range rep.Versions {
		d, err := decisionJSON(v.Decision)
		if err != nil {
			return viewJSON{}, err
		}
		sev := severityNames[v.Severity()]
		out.Severities[sev]++
		out.Versions = append(out.Versions, versionJSON{Repo: v.Repo, Package: packageJSON(v.Package), Version: v.Decision.Version.Version,
			Severity: sev, Credential: v.Credential, FirstAt: v.FirstAt, LastServedAt: v.LastServedAt, Served: v.Served,
			Entries: v.Entries, Decision: d})
	}
	for _, s := range rep.Skipped {
		if len(out.Skipped) == lockfile.MaxSkipped {
			out.SkippedOmitted++
			continue
		}
		out.Skipped = append(out.Skipped, skippedJSON(s))
	}
	return out, nil
}

// decisionJSON is d as explain answers it: the one decision of a policy.DecisionsJSON, the
// codec that owns the decision's JSON form.
func decisionJSON(d core.Decision) (json.RawMessage, error) {
	b, err := json.Marshal(policy.DecisionsJSON{Decisions: []core.Decision{d}})
	if err != nil {
		return nil, err
	}
	var doc struct {
		Decisions []json.RawMessage `json:"decisions"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return doc.Decisions[0], nil
}

// lifetime parses an exception's expires_in, a Go duration, and answers 400 for anything else.
// Left out is zero, which policy reads as the lifetime that it defaults to, or that the request
// asked for. policy checks the range of any other value.
func lifetime(w http.ResponseWriter, s string) (time.Duration, bool) {
	if s == "" {
		return 0, true
	}
	d, err := time.ParseDuration(s)
	if err != nil || d == 0 {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("expires_in must be a Go duration from %v to %v, such as 720h",
			policy.MinExceptionLife, policy.MaxExceptionLife))
		return 0, false
	}
	return d, true
}

// ownEvents is the account of the events that a caller without explain_any reads: those whose
// consumer is the caller, a person.
func ownEvents(by identity.Actor) audit.Account {
	return audit.Account{ID: core.ConsumerID(by.ID), Kind: core.ConsumerUser}
}

// auditFilter reads decision 6's filters from q. Without explain_any, the account is the caller's
// own, whatever account says. With it, account names an account of any consumer kind.
func auditFilter(q url.Values, by identity.Actor) (audit.Filter, error) {
	var f audit.Filter
	if by.Can(identity.PermExplainAny) {
		f.Account.ID = core.ConsumerID(q.Get("account"))
	} else {
		f.Account = ownEvents(by)
	}
	eco, name := core.Ecosystem(q.Get("ecosystem")), q.Get("package")
	if (eco == "") != (name == "") {
		return f, errors.New("ecosystem and package name one package together; give both or neither")
	}
	if eco != "" {
		if _, ok := core.NameRules[eco]; !ok {
			var known []string
			for e := range core.NameRules {
				known = append(known, string(e))
			}
			slices.Sort(known)
			return f, fmt.Errorf("ecosystem %q is not one of %s", eco, strings.Join(known, ", "))
		}
		f.Package = core.PackageRef{Ecosystem: eco, Name: eco.NormalizeName(name)}
	}
	for _, t := range []struct {
		param string
		to    *time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if s := q.Get(t.param); s != "" {
			v, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				return f, fmt.Errorf("%s must be an RFC 3339 time, such as 2026-12-10T15:04:05Z", t.param)
			}
			*t.to = v
		}
	}
	return f, nil
}

// auditPage is a page of GET /api/v1/audit. Next is left out on the last page, and Count unless
// count=true asked for it.
type auditPage struct {
	PrunedBefore time.Time   `json:"pruned_before,omitzero"`
	Events       []eventJSON `json:"events"`
	Next         string      `json:"next,omitzero"`
	Count        *int64      `json:"count,omitempty"`
}

// eventJSON is an audit event as audit.Get reads it. Decision is DecisionFacts in its stored JSON
// form, the form of each group's facts in a metadata_filtered event's detail, so its enums are
// numbers. A field with no value is left out.
type eventJSON struct {
	ID        audit.EventID       `json:"id"`
	RequestID string              `json:"request_id,omitzero"`
	At        time.Time           `json:"at"`
	Kind      audit.Kind          `json:"kind"`
	Consumer  consumerJSON        `json:"consumer,omitzero"`
	Actor     core.ActorID        `json:"actor,omitzero"`
	Source    netip.Addr          `json:"source,omitzero"`
	Repo      core.RepoID         `json:"repository,omitzero"`
	Package   packageJSON         `json:"package,omitzero"`
	Version   string              `json:"version,omitzero"`
	Decision  audit.DecisionFacts `json:"decision,omitzero"`
	Detail    json.RawMessage     `json:"detail,omitzero"`
}

type consumerJSON struct {
	ID         core.ConsumerID   `json:"id"`
	Kind       core.ConsumerKind `json:"kind"`
	Credential core.CredentialID `json:"credential,omitzero"`
	Groups     []core.GroupID    `json:"groups,omitzero"`
	Source     netip.Addr        `json:"source,omitzero"`
}

type packageJSON struct {
	Ecosystem core.Ecosystem `json:"ecosystem"`
	Name      string         `json:"name"`
}

func eventsJSON(evs []audit.Event) []eventJSON {
	out := make([]eventJSON, len(evs))
	for i, ev := range evs {
		out[i] = eventToJSON(ev)
	}
	return out
}

func eventToJSON(ev audit.Event) eventJSON {
	c := ev.Consumer
	return eventJSON{
		ID: ev.ID, RequestID: ev.RequestID, At: ev.At, Kind: ev.Kind,
		Consumer: consumerJSON{c.ID, c.Kind, c.Credential, c.Groups, c.Source},
		Actor:    ev.Actor, Source: ev.Source, Repo: ev.Repo,
		Package: packageJSON(ev.Package), Version: ev.Version, Decision: ev.Decision, Detail: ev.Detail,
	}
}

// etag is the ETag of the settings at policy generation gen.
func etag(gen uint64) string { return `"` + strconv.FormatUint(gen, 10) + `"` }

// onlyThresholds reports whether next differs from cur in nothing but thresholds, the one
// settings field that write_policy may change. It compares the JSON form, so a field added to
// the settings later is protected with no change here.
func onlyThresholds(cur, next core.Settings) bool {
	cur.Thresholds, next.Thresholds = nil, nil
	a, err := json.Marshal(policy.SettingsJSON(cur))
	if err != nil {
		return false
	}
	b, err := json.Marshal(policy.SettingsJSON(next))
	return err == nil && bytes.Equal(a, b)
}

type publicProvider struct {
	ID        string `json:"id"`
	Available bool   `json:"available"`
}

type signInOptions struct {
	Providers     []publicProvider     `json:"providers"`
	Local         identity.LocalSignIn `json:"local"`
	BootstrapOpen bool                 `json:"bootstrap_open"`
}

type feedHealth struct {
	State string `json:"state"`
	AsOf  string `json:"as_of,omitempty"`
	Age   string `json:"age,omitempty"`
}

func (o DesktopOptions) scannerState() string {
	if o.ScanStatus == nil {
		return "disabled"
	}
	return o.ScanStatus()
}

func packageHealth(ctx context.Context, eco core.Ecosystem) (feedHealth, error) {
	// An empty package key has no advisory. Lookup still reports the feed's state.
	set, err := findings.For(eco).Lookup(ctx, core.PackageRef{Ecosystem: eco}, []core.VersionRef{{Version: "0.0.0"}})
	if err != nil {
		return feedHealth{}, err
	}
	h := feedHealth{State: "unavailable"}
	switch set.ByVersion[0].State {
	case core.Complete:
		h.State = "complete"
	case core.Stale:
		h.State = "stale"
	}
	if !set.AsOf.IsZero() {
		h.AsOf = set.AsOf.UTC().Format(time.RFC3339)
		h.Age = max(time.Duration(0), time.Since(set.AsOf)).Truncate(time.Second).String()
	}
	return h, nil
}

type healthJSON struct {
	Status     string                        `json:"status"`
	Ecosystems map[core.Ecosystem]feedHealth `json:"ecosystems"`
}

const publicReadTTL = time.Second

type sharedRead[T any] struct {
	mu    sync.Mutex
	until time.Time
	value T
}

func (p *sharedRead[T]) invalidate() {
	p.mu.Lock()
	p.until = time.Time{}
	p.mu.Unlock()
}

func (p *sharedRead[T]) serve(w http.ResponseWriter, r *http.Request, read func(context.Context) (T, error)) {
	p.mu.Lock()
	if !time.Now().Before(p.until) {
		ctx, cancel := context.WithTimeout(r.Context(), readDeadline)
		v, err := read(ctx)
		cancel()
		if err != nil {
			p.mu.Unlock()
			fail(w, r, err)
			return
		}
		p.value = v
		p.until = time.Now().Add(publicReadTTL)
	}
	v := p.value
	p.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}

// me is who a signed-in caller is. Roles are the granted and the claim-mapped ones, and Groups
// are the groups from a person's last provider sign-in.
type me struct {
	Desktop     bool                  `json:"desktop,omitempty"`
	Platform    string                `json:"platform,omitempty"` // desktop only: runtime.GOOS, for shortcuts and wording
	BugReports  bool                  `json:"bug_reports,omitzero"`
	Permissions []identity.Permission `json:"permissions,omitzero"`
	Name        core.ActorID          `json:"name"`
	Roles       []identity.Role       `json:"roles"`
	Groups      []core.GroupID        `json:"groups"`
}

// providerJSON is a configured provider, without its client secret.
type providerJSON struct {
	ID            string                   `json:"id"`
	Issuer        string                   `json:"issuer"`
	ClientID      string                   `json:"client_id"`
	Scopes        []string                 `json:"scopes"`
	UsernameClaim string                   `json:"username_claim"`
	GroupsClaim   string                   `json:"groups_claim"`
	RolesClaim    string                   `json:"roles_claim"`
	RoleMap       map[string]identity.Role `json:"role_map"`
	DefaultRole   identity.Role            `json:"default_role"`
	MaxSignInAge  string                   `json:"max_sign_in_age"`
	// Available reports whether decant has read the provider's discovery document.
	Available bool `json:"available"`
}

// nonNil returns s, or an empty slice when s is nil, so that JSON shows [] and not null.
func nonNil[S ~[]E, E any](s S) S {
	if s == nil {
		return S{}
	}
	return s
}

// setSession sets the session cookie to secret.
func setSession(w http.ResponseWriter, secret string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: secret, Path: "/", MaxAge: int(identity.MaxSessionAge / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

type localSignIn struct {
	Mode identity.LocalSignIn `json:"mode"`
}

type account struct {
	Name      core.ConsumerID `json:"name"`
	CreatedAt time.Time       `json:"created_at"`
}

type token struct {
	ID           core.CredentialID `json:"id"`
	Account      core.ConsumerID   `json:"account"`
	Purpose      identity.Purpose  `json:"purpose"`
	Repositories []core.RepoID     `json:"repositories"`
	CreatedAt    time.Time         `json:"created_at"`
	ExpiresAt    time.Time         `json:"expires_at,omitzero"`
	RevokedAt    time.Time         `json:"revoked_at,omitzero"`
	// Secret is returned once, when the token is created.
	Secret string `json:"secret,omitempty"`
}

func tokenJSON(t identity.Token, secret string) token {
	return token{ID: t.ID, Account: t.Account, Purpose: t.Purpose, Repositories: t.Repos, CreatedAt: t.CreatedAt,
		ExpiresAt: t.ExpiresAt, RevokedAt: t.RevokedAt, Secret: secret}
}

func bearer(r *http.Request) core.PresentedCredential {
	scheme, secret, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "bearer") {
		return core.PresentedCredential{Scheme: "none"}
	}
	return core.PresentedCredential{Scheme: "bearer", Secret: strings.TrimSpace(secret)}
}

// decode reads one JSON object into v and answers 400 for anything else: unknown fields,
// trailing data, a body over maxBody, or one that does not arrive within bodyReadTimeout.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	// The body has bodyReadTimeout to arrive. The deadline is removed once the body is read,
	// because a route such as sign-in may run longer, and stays after a failed read, so that
	// the server's discard of the rest is bounded too.
	readBy(w, time.Now().Add(bodyReadTimeout))
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		if rest := dec.Decode(&struct{}{}); rest != io.EOF {
			err = errors.New("unexpected data after the JSON object")
		} else {
			readBy(w, time.Time{})
		}
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return false
	}
	return true
}

func fail(w http.ResponseWriter, r *http.Request, err error) {
	var limited *identity.LimitedError
	switch {
	case errors.Is(err, context.Canceled) && r.Context().Err() == context.Canceled:
		writeError(w, http.StatusServiceUnavailable, "request cancelled")
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int((limited.RetryAfter+time.Second-1)/time.Second))))
		writeError(w, http.StatusTooManyRequests, limited.Error()+"; retry later")
	case errors.Is(err, identity.ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", `Bearer realm="decant"`)
		writeError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, identity.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, identity.ErrInvalid), errors.Is(err, policy.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, identity.ErrNotFound), errors.Is(err, policy.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, identity.ErrExists), errors.Is(err, policy.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, identity.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		slog.Error("api: request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
