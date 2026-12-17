// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"cmp"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidc"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// ProviderConfig is one OpenID Connect provider that people sign in through (decision 10 of the
// fifth slice). cmd/decant checks it.
type ProviderConfig struct {
	// ID names the provider in the account-name grammar. The names and groups of the people who
	// sign in through it start with it and a colon.
	ID string
	// Issuer is exactly as the provider's discovery document names it. No two providers share one.
	Issuer       string
	ClientID     string
	ClientSecret string
	// Scopes are requested beside openid.
	Scopes []string
	// UsernameClaim names the claim that names a new person, after ID and a colon.
	UsernameClaim string
	// GroupsClaim names the claim whose values are the person's groups, after ID and a colon.
	// Empty means the provider gives no groups.
	GroupsClaim string
	// RolesClaim names the claim whose values RoleMap maps to roles. Empty means none.
	RolesClaim string
	RoleMap    map[string]Role
	// DefaultRole is the role of a person none of whose RolesClaim values RoleMap maps. Empty
	// means none.
	DefaultRole Role
	// MaxSignInAge is how long a person's sessions and tokens work after their last sign-in through
	// the provider (decision 7).
	MaxSignInAge time.Duration
}

// signInStateLife is how long a browser has to come back from the provider.
const signInStateLife = 10 * time.Minute

// signInState is what a provider sign-in's cookie holds, sealed under the sign-in key, from its
// start to its callback.
type signInState struct {
	Next     string `json:"next,omitempty"`
	State    string `json:"state"`
	Provider string `json:"provider"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"` // the PKCE code verifier
	Expires  int64  `json:"expires"`  // Unix time in nanoseconds
}

// maxProviderError is the most of a callback's error parameter that decant keeps.
const maxProviderError = 64

// maxExchanges is how many callbacks through one provider may redeem a code at once. Each one is a
// request to the provider's token endpoint with decant's client credentials, and holds its slot
// until its outcome is written, so one source sends at most the source limit plus maxExchanges
// minus 1 of them per window on one replica. The slots are the provider's own, not the hash slots:
// a code's redemption can take the token request's 10 s timeout while a provider is down, and must
// not hold up a password sign-in, a break-glass one included, or another provider's.
const maxExchanges = 4

// Why a provider sign-in failed, as the sign_in_failed event records it.
const (
	reasonUnknownState   = "unknown_state" // no cookie, one that does not open, or one of another state
	reasonExpiredState   = "expired_state"
	reasonWrongProvider  = "wrong_provider"
	reasonProviderError  = "provider_error"
	reasonExchangeFailed = "exchange_failed" // the provider refused the code, a used one included, or its answer did not verify
	reasonInvalidClaims  = "invalid_claims"
	reasonNameTaken      = "name_taken"
)

type provider struct {
	cfg ProviderConfig
	oc  oidc.Config
	// exchanges holds one token per callback that redeems a code. See maxExchanges.
	exchanges chan struct{}
	// discovered is nil until decant has read the provider's discovery document and keys.
	discovered atomic.Pointer[oidc.Provider]
}

func newProvider(c ProviderConfig, publicURL string) *provider {
	return &provider{cfg: c, exchanges: make(chan struct{}, maxExchanges),
		oc: oidc.Config{Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: c.ClientSecret,
			RedirectURL: strings.TrimSuffix(publicURL, "/") + "/api/v1/auth/" + c.ID + "/callback", Scopes: c.Scopes}}
}

// RunDiscovery reads the discovery document and keys of each provider that has not read them, and
// returns once every provider has, or when ctx ends. A provider whose document cannot be read is
// tried again after a wait that doubles from 1 second up to 1 minute. Until then, a sign-in
// through it gets ErrUnavailable, and the identity map in expvar counts it in
// provider_unavailable.
func (s *Service) RunDiscovery(ctx context.Context) {
	var wg sync.WaitGroup
	for _, p := range s.providers {
		wg.Go(func() {
			for wait := time.Second; p.discovered.Load() == nil; wait = min(2*wait, time.Minute) {
				d, err := oidc.Discover(ctx, p.oc, s.now())
				if err == nil {
					if p.discovered.CompareAndSwap(nil, d) {
						providerUnavailable.Add(-1)
						slog.Info("identity: provider discovered", "provider", p.cfg.ID, "issuer", p.cfg.Issuer)
					}
					return
				}
				slog.Warn("identity: provider unavailable", "provider", p.cfg.ID, "issuer", p.cfg.Issuer, "err", err, "retry_in", wait)
				if s.sleep(ctx, wait) != nil {
					return
				}
			}
		})
	}
	wg.Wait()
}

// provider returns the provider id with what discovery read, ErrNotFound when no provider has
// the id, or ErrUnavailable before discovery.
func (s *Service) provider(id string) (*provider, *oidc.Provider, error) {
	p := s.providers[id]
	if p == nil {
		return nil, nil, fmt.Errorf("provider %q %w", id, ErrNotFound)
	}
	d := p.discovered.Load()
	if d == nil {
		return nil, nil, fmt.Errorf("%w: provider %q is unavailable, because decant has not read its discovery document yet; retry later, or sign in another way", ErrUnavailable, id)
	}
	return p, d, nil
}

// PublicURL is where a provider sign-in sends the browser once it has a session.
func (s *Service) PublicURL() string { return s.publicURL }

// ProviderStatus is a configured provider, without its client secret, and whether decant has read
// its discovery document.
type ProviderStatus struct {
	ProviderConfig
	Available bool
}

// Providers returns every configured provider, sorted by id, with no client secret.
func (s *Service) Providers() []ProviderStatus {
	out := []ProviderStatus{}
	for _, id := range slices.Sorted(maps.Keys(s.providers)) {
		p := s.providers[id]
		c := p.cfg
		c.ClientSecret = ""
		out = append(out, ProviderStatus{ProviderConfig: c, Available: p.discovered.Load() != nil})
	}
	return out
}

// fresh reports whether a person may still use their sessions and tokens, given the issuer of
// their provider link and the time of their last sign-in through it (decision 7). A person with
// no link is local and always fresh. One whose issuer no provider has is never fresh.
func (s *Service) fresh(issuer sql.NullString, signedIn int64, now time.Time) bool {
	if !issuer.Valid {
		return true
	}
	p := s.byIssuer[issuer.String]
	return p != nil && now.Sub(time.Unix(0, signedIn)) < p.cfg.MaxSignInAge
}

// StartSignIn starts a sign-in through the provider id. It returns the provider's authorization
// URL, where the browser goes next, and the value of the browser's sign-in cookie, which seals the
// state, the nonce, the PKCE verifier, the provider and an expiry 10 minutes away under the sign-in
// key, so any replica can finish the sign-in. It writes nothing, so a flood of starts never waits
// for the writer. An unknown provider gets ErrNotFound, and one that decant has not discovered
// ErrUnavailable. A nonempty next must be a local path or StartSignIn returns ErrInvalid.
func (s *Service) StartSignIn(_ context.Context, id, next string) (authURL, cookie string, err error) {
	if next != "" && (len(next) > 512 || !utf8.ValidString(next) || !strings.HasPrefix(next, "/") ||
		strings.HasPrefix(next, "//") || strings.Contains(next, `\`) || strings.IndexFunc(next, unicode.IsControl) >= 0) {
		return "", "", fmt.Errorf("%w: next must be a local path of at most 512 bytes", ErrInvalid)
	}
	_, d, err := s.provider(id)
	if err != nil {
		return "", "", err
	}
	st := signInState{Next: next, State: randomSecret(), Provider: id, Nonce: randomSecret(), Verifier: oidc.NewVerifier(),
		Expires: s.now().Add(signInStateLife).UnixNano()}
	plain, err := json.Marshal(st)
	if err != nil {
		return "", "", err
	}
	return d.AuthCodeURL(st.State, st.Nonce, st.Verifier), base64.RawURLEncoding.EncodeToString(s.sealer.Seal(nil, nil, plain, nil)), nil
}

// Callback is what the provider's redirect brings to decant's callback.
type Callback struct {
	State, Code string
	// Error is the provider's error code, such as access_denied, when it did not sign the person in.
	Error string
	// Browser is the value of the browser's sign-in cookie, which StartSignIn sealed, empty when it
	// has none.
	Browser string
}

// refusal is why a provider sign-in fails: the reason that sign_in_failed records, the person
// when the sign-in got that far, what the provider or the ID token's check said, and the error
// that the caller gets.
type refusal struct {
	reason, account, detail string
	err                     error
	// unbound is a callback whose cookie is missing or does not open, which any page can make a
	// browser send. FinishSignIn records and counts nothing for it.
	unbound bool
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

// SignInErrorCode returns a public code without any text supplied by a provider.
func SignInErrorCode(err error) string {
	var r *refusal
	var limited *LimitedError
	switch {
	case errors.As(err, &r):
		switch r.reason {
		case reasonUnknownState, reasonExpiredState, reasonWrongProvider, reasonProviderError, reasonExchangeFailed, reasonInvalidClaims, reasonNameTaken, reasonDisabled:
			return r.reason
		}
	case errors.Is(err, ErrUnavailable):
		return "provider_unavailable"
	case errors.Is(err, ErrNotFound):
		return "unknown_provider"
	case errors.As(err, &limited):
		return "rate_limited"
	}
	return "internal_error"
}

type ProviderSession struct {
	Actor  Actor
	Secret string
	Next   string
}

// FinishSignIn finishes, for a client at source, a sign-in through the provider id that
// StartSignIn started. A source that has passed its limit gets a *LimitedError from a read, before
// anything else. It then opens the browser's cookie, which must hold the callback's state, for the
// provider id, unexpired, so a callback works only in the browser that started it. Only then does
// it redeem the code, which the provider redeems once, so a callback works once. It verifies the ID
// token, and finds the person by issuer and sub. A first sign-in creates them as <id>:<username
// claim> and records user_created. It stores the groups and the claim-mapped roles, records the
// sign-in time, starts a session and records sign_in.
//
// Only maxExchanges callbacks through one provider redeem a code at once. A callback waits for a
// slot after its cookie opens, then reads the source limit again, and holds the slot until its
// outcome is written.
//
// The local sign-in switch and a password lock do not apply. A refused callback records
// sign_in_failed with its reason, and counts a failure for its source, which shares the source
// limit of a password sign-in. A callback with no cookie, or one that does not open, records and
// counts nothing, because any web page can make a browser send one, so it could spend the browser's
// source limit, and its events would be a write per request with no limit at all. A missing
// cookie, one that does not open or holds another state, another provider's, an expired one, an
// error from the provider, a code that the provider refuses, an ID token that does not verify and
// unusable claims get ErrUnauthenticated, a disabled person ErrForbidden, and a new person whose
// name another person holds ErrExists.
func (s *Service) FinishSignIn(ctx context.Context, source netip.Addr, id string, cb Callback) (ProviderSession, error) {
	p, d, err := s.provider(id)
	if err != nil {
		return ProviderSession{}, err
	}
	var src window
	if err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		src, err = readSource(tx, source)
		return err
	}); err != nil {
		return ProviderSession{}, fmt.Errorf("identity: sign-in: %w", err)
	}
	if err := src.limited(s.now()); err != nil {
		return ProviderSession{}, err
	}
	st, r := s.openSignIn(cb, id)
	if r != nil && r.unbound {
		return ProviderSession{}, r
	}
	if r != nil {
		return ProviderSession{}, s.writeOrRefuse(ctx, source, id, func(store.Tx, time.Time) (*refusal, error) { return r, nil })
	}

	select {
	case p.exchanges <- struct{}{}:
	case <-ctx.Done():
		return ProviderSession{}, ctx.Err()
	}
	defer func() { <-p.exchanges }()
	// Callbacks that waited for the slot read the failures that finished meanwhile.
	if err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		src, err = readSource(tx, source)
		return err
	}); err != nil {
		return ProviderSession{}, fmt.Errorf("identity: sign-in: %w", err)
	}
	if err := src.limited(s.now()); err != nil {
		return ProviderSession{}, err
	}
	claims, err := d.Exchange(ctx, cb.Code, st.Verifier, st.Nonce, s.now())
	if err != nil {
		return ProviderSession{}, s.writeOrRefuse(ctx, source, id, func(store.Tx, time.Time) (*refusal, error) {
			r := refused(reasonExchangeFailed, "the provider refused the sign-in's code, or its answer did not verify; start again")
			r.detail = err.Error()
			return r, nil
		})
	}
	groups, claimRoles, r := p.claims(claims)
	if r != nil {
		return ProviderSession{}, s.writeOrRefuse(ctx, source, id, func(store.Tx, time.Time) (*refusal, error) { return r, nil })
	}
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		return ProviderSession{}, err
	}
	rolesJSON, err := json.Marshal(claimRoles)
	if err != nil {
		return ProviderSession{}, err
	}
	var by Actor
	var secret string
	err = s.writeOrRefuse(ctx, source, id, func(tx store.Tx, now time.Time) (*refusal, error) {
		var account string
		var disabled bool
		err := tx.QueryRow(`SELECT l.account_id, a.disabled_at IS NOT NULL FROM identity_provider_link l
			JOIN identity_account a ON a.id = l.account_id WHERE l.issuer = ? AND l.subject = ?`,
			p.cfg.Issuer, claims.Subject).Scan(&account, &disabled)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			name, r := p.name(claims)
			if r != nil {
				return r, nil
			}
			account = string(name)
			err := insertAccount(tx, kindUser, name, "", "", now.UTC())
			if errors.Is(err, ErrExists) {
				return &refusal{reason: reasonNameTaken, account: account, err: fmt.Errorf("%w: %s names you %q, which another person from %s holds already; ask an administrator",
					ErrExists, p.cfg.UsernameClaim, account, id)}, nil
			}
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(`INSERT INTO identity_provider_link (issuer, subject, account_id, signed_in_at, groups, claim_roles)
				VALUES (?, ?, ?, ?, ?, ?)`, p.cfg.Issuer, claims.Subject, account, now.UnixNano(), string(groupsJSON), string(rolesJSON)); err != nil {
				return nil, err
			}
			if err := s.record(tx, Actor{ID: core.ActorID(account), Source: source}, audit.UserCreated, now,
				signInDetail{Account: account, Provider: id}); err != nil {
				return nil, err
			}
		case err != nil:
			return nil, err
		case disabled:
			return &refusal{reason: reasonDisabled, account: account, err: fmt.Errorf("%w: %q is disabled", ErrForbidden, account)}, nil
		default:
			if _, err := tx.Exec(`UPDATE identity_provider_link SET signed_in_at = ?, groups = ?, claim_roles = ? WHERE issuer = ? AND subject = ?`,
				now.UnixNano(), string(groupsJSON), string(rolesJSON), p.cfg.Issuer, claims.Subject); err != nil {
				return nil, err
			}
		}
		if secret, err = newSession(tx, account, now); err != nil {
			return nil, err
		}
		roles, err := heldRoles(tx, account)
		if err != nil {
			return nil, err
		}
		by = Actor{ID: core.ActorID(account), Roles: roles, Source: source}
		return nil, s.record(tx, by, audit.SignIn, now, signInDetail{Account: account, Provider: id})
	})
	if err != nil {
		return ProviderSession{}, err
	}
	return ProviderSession{Actor: by, Secret: secret, Next: cmp.Or(st.Next, "/")}, nil
}

// openSignIn returns the state that a callback of the provider id brings in its cookie, or the
// refusal of a cookie that is missing, does not open, holds another state or another provider, or
// has expired, and of a callback that brings the provider's error or no code. The refusal of a
// cookie that is missing or does not open is unbound.
func (s *Service) openSignIn(cb Callback, id string) (signInState, *refusal) {
	var st signInState
	sealed, err := base64.RawURLEncoding.DecodeString(cb.Browser)
	if err == nil {
		var plain []byte
		if plain, err = s.sealer.Open(nil, nil, sealed, nil); err == nil {
			err = json.Unmarshal(plain, &st)
		}
	}
	switch {
	case err != nil:
		r := refused(reasonUnknownState, "the sign-in is unknown, or was started in another browser; start again")
		r.unbound = true
		return st, r
	case subtle.ConstantTimeCompare([]byte(st.State), []byte(cb.State)) != 1:
		return st, refused(reasonUnknownState, "the sign-in is unknown, or was started in another browser; start again")
	case st.Provider != id:
		return st, refused(reasonWrongProvider, "the sign-in was started at another provider; start again")
	case s.now().UnixNano() >= st.Expires:
		return st, refused(reasonExpiredState, "the sign-in took longer than 10 minutes; start again")
	case cb.Error != "" || cb.Code == "":
		// The error comes from the browser's URL, so only a short prefix reaches the event and
		// the answer. OAuth error codes are short, such as access_denied.
		why := cmp.Or(cb.Error, "no code")
		why = strings.ToValidUTF8(why[:min(len(why), maxProviderError)], "")
		r := refused(reasonProviderError, "the provider did not sign you in: "+why)
		r.detail = why
		return st, r
	}
	return st, nil
}

// refused is a refusal with reason that gets ErrUnauthenticated with msg.
func refused(reason, msg string) *refusal {
	return &refusal{reason: reason, err: fmt.Errorf("%w: %s", ErrUnauthenticated, msg)}
}

// writeOrRefuse runs fn in one write transaction of a sign-in through the provider id from source.
// A source that has passed its limit gets a *LimitedError before the write, which reads the
// source again, and nothing is written. When fn returns a refusal, writeOrRefuse counts a failure
// for the source and records sign_in_failed in the same transaction, and returns the refusal's
// error.
func (s *Service) writeOrRefuse(ctx context.Context, source netip.Addr, id string, fn func(store.Tx, time.Time) (*refusal, error)) error {
	var src window
	err := s.db.Read(ctx, func(tx store.Tx) (err error) {
		src, err = readSource(tx, source)
		return err
	})
	if err != nil {
		return fmt.Errorf("identity: sign-in: %w", err)
	}
	if err := src.limited(s.now()); err != nil {
		return err
	}
	var r *refusal
	err = s.db.Write(ctx, func(tx store.Tx) error {
		now := s.now()
		src, err := readSource(tx, source)
		if err != nil {
			return err
		}
		if err := src.limited(now); err != nil {
			return err
		}
		if r, err = fn(tx, now); err != nil || r == nil {
			return err
		}
		if err := countSourceFailure(tx, source, src, now); err != nil {
			return err
		}
		return s.record(tx, Actor{Source: source}, audit.SignInFailed, now,
			signInDetail{Account: r.account, Provider: id, Reason: r.reason, Error: r.detail})
	})
	if err == nil && r != nil {
		err = r
	}
	return err
}

// invalidClaims is a refusal of claims that a provider's configuration names and decant cannot
// read.
func invalidClaims(format string, args ...any) *refusal {
	r := refused(reasonInvalidClaims, fmt.Sprintf(format, args...))
	r.detail = r.err.Error()
	return r
}

// name returns the name that a verified ID token's claims give a new person from the provider,
// <id>:<username claim>, or a refusal when the claim cannot name a person. A person who has signed
// in before keeps their name, so only a first sign-in needs the claim.
func (p *provider) name(c oidc.Claims) (core.ConsumerID, *refusal) {
	var username string
	if raw, ok := c.All[p.cfg.UsernameClaim]; !ok || json.Unmarshal(raw, &username) != nil || !usableName(username) {
		return "", invalidClaims("the provider's ID token has no %s claim that can name a person, a string of 1 to 255 bytes with no space, slash or control character; an administrator should check the provider's username_claim and scopes",
			p.cfg.UsernameClaim)
	}
	return core.ConsumerID(p.cfg.ID + ":" + username), nil
}

// claims returns the groups and the claim-mapped roles that a verified ID token's claims give a
// person from the provider, or a refusal when a claim that its configuration names cannot be read.
// Both are sorted and without duplicates.
func (p *provider) claims(c oidc.Claims) ([]core.GroupID, []Role, *refusal) {
	values, ok := claimStrings(c.All, p.cfg.GroupsClaim)
	if !ok {
		return nil, nil, invalidClaims("the provider's %s claim is not a string or a list of strings", p.cfg.GroupsClaim)
	}
	groups := []core.GroupID{}
	for _, v := range values {
		if v != "" {
			groups = append(groups, core.GroupID(p.cfg.ID+":"+v))
		}
	}
	if values, ok = claimStrings(c.All, p.cfg.RolesClaim); !ok {
		return nil, nil, invalidClaims("the provider's %s claim is not a string or a list of strings", p.cfg.RolesClaim)
	}
	roles := []Role{}
	for _, v := range values {
		if r, ok := p.cfg.RoleMap[v]; ok {
			roles = append(roles, r)
		}
	}
	if len(roles) == 0 && p.cfg.DefaultRole != "" {
		roles = append(roles, p.cfg.DefaultRole)
	}
	slices.Sort(groups)
	slices.Sort(roles)
	return slices.Compact(groups), slices.Compact(roles), nil
}

// usableName reports whether a username claim's value can follow a provider's id in a person's
// name, which is a ConsumerID, a URL path segment and a rule scope.
func usableName(v string) bool {
	return v != "" && len(v) <= 255 && utf8.ValidString(v) &&
		!strings.ContainsFunc(v, func(r rune) bool { return r == '/' || unicode.IsSpace(r) || unicode.IsControl(r) })
}

// claimStrings reads the claim name as strings: a string is one, and a claim that is absent or null,
// or an empty name, is none. ok is false for any other value.
func claimStrings(all map[string]json.RawMessage, name string) (values []string, ok bool) {
	raw, present := all[name]
	if name == "" || !present || string(raw) == "null" {
		return nil, true
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}
	return values, json.Unmarshal(raw, &values) == nil
}
