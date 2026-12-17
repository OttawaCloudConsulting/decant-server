// SPDX-License-Identifier: AGPL-3.0-or-later

// Package oidc signs a person in through one OpenID Connect provider. It verifies only ID tokens
// that decant fetched itself from the provider's token endpoint, and only RS256 ones. It imports
// only the standard library.
package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config names one provider and decant's client at it.
type Config struct {
	Issuer       string // exactly as the provider's discovery document names it
	ClientID     string
	ClientSecret string
	RedirectURL  string   // decant's callback
	Scopes       []string // requested beside openid
}

// Claims is a verified ID token's claim set.
type Claims struct {
	Subject string                     // sub: a string of 1 to 255 bytes
	All     map[string]json.RawMessage // every claim, for the ones that a provider's configuration names
}

// Provider is a provider whose discovery document and JWKS decant has read.
type Provider struct {
	c        Config
	scopes   string
	authURL  *url.URL
	tokenURL string
	jwksURL  string
	client   *http.Client

	keys    atomic.Pointer[map[string]*rsa.PublicKey] // by kid
	refetch sync.Mutex                                // held while the JWKS is fetched again
	fetched time.Time                                 // guarded by refetch: the last fetch or attempt
}

const (
	discoveryLimit = 64 << 10
	bodyLimit      = 256 << 10 // the JWKS and the token response
	minKeyBits     = 2048
	maxKeyBits     = 8192
	maxSubject     = 255
	skew           = 60 * time.Second
	refetchEvery   = time.Minute
)

// Discover reads the provider's discovery document and JWKS. It does nothing else, so a caller
// whose provider is down can call it again later.
func Discover(ctx context.Context, c Config, now time.Time) (*Provider, error) {
	if c.ClientID == "" {
		return nil, errors.New("oidc: no client ID")
	}
	if err := CheckURL(c.Issuer); err != nil {
		return nil, err
	}
	p := &Provider{c: c, client: &http.Client{
		Timeout: 10 * time.Second,
		// A redirect is answered as it is, so a 3xx fails as any other status does.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	var d struct {
		Issuer   string `json:"issuer"`
		AuthURL  string `json:"authorization_endpoint"`
		TokenURL string `json:"token_endpoint"`
		JWKSURL  string `json:"jwks_uri"`
	}
	if err := p.getJSON(ctx, strings.TrimSuffix(c.Issuer, "/")+"/.well-known/openid-configuration", discoveryLimit, &d); err != nil {
		return nil, err
	}
	if d.Issuer != c.Issuer {
		return nil, fmt.Errorf("oidc: discovery names issuer %q, want %q", d.Issuer, c.Issuer)
	}
	// An https issuer's endpoints must be https too: only an http loopback issuer, which only
	// tests use, may name http loopback endpoints.
	iss, _ := url.Parse(c.Issuer)
	for _, u := range []string{d.AuthURL, d.TokenURL, d.JWKSURL} {
		if err := CheckURL(u); err != nil {
			return nil, err
		}
		if parsed, _ := url.Parse(u); iss.Scheme == "https" && parsed.Scheme != "https" {
			return nil, fmt.Errorf("oidc: %q is not https, as the issuer %q is", u, c.Issuer)
		}
	}
	auth, err := url.Parse(d.AuthURL)
	if err != nil {
		return nil, err
	}
	p.authURL, p.tokenURL, p.jwksURL = auth, d.TokenURL, d.JWKSURL
	scopes := []string{"openid"}
	for _, s := range c.Scopes {
		if s != "openid" {
			scopes = append(scopes, s)
		}
	}
	p.scopes = strings.Join(scopes, " ")
	keys, err := p.fetchKeys(ctx)
	if err != nil {
		return nil, err
	}
	p.keys.Store(&keys)
	p.fetched = now
	return p, nil
}

// CheckURL accepts https, and http to a loopback IP address, which only tests use. Every URL that
// decant fetches from a provider must pass it. Discover also refuses an endpoint that is not https
// when the issuer is.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	if u.Scheme == "https" && u.Host != "" {
		return nil
	}
	if a, err := netip.ParseAddr(u.Hostname()); u.Scheme == "http" && err == nil && a.IsLoopback() {
		return nil
	}
	return fmt.Errorf("oidc: %q is neither https nor http to a loopback address", raw)
}

// getJSON decodes the JSON body of a GET of u that answers 200 and holds at most limit bytes.
func (p *Provider) getJSON(ctx context.Context, u string, limit int64, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	return p.do(req, limit, v)
}

func (p *Provider) do(req *http.Request, limit int64, v any) error {
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("oidc: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("oidc: %s %s: %w", req.Method, req.URL, err)
	}
	if int64(len(body)) > limit {
		return fmt.Errorf("oidc: %s %s: body over %d bytes", req.Method, req.URL, limit)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil && e.Error != "" {
			return fmt.Errorf("oidc: %s %s: %s, error %q", req.Method, req.URL, resp.Status, e.Error)
		}
		return fmt.Errorf("oidc: %s %s: %s", req.Method, req.URL, resp.Status)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("oidc: %s %s: %w", req.Method, req.URL, err)
	}
	return nil
}

// fetchKeys reads the JWKS and returns its usable keys, or an error when it holds none.
func (p *Provider) fetchKeys(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := p.getJSON(ctx, p.jwksURL, bodyLimit, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if bits := pub.N.BitLen(); bits < minKeyBits || bits > maxKeyBits {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("oidc: the JWKS at %s holds no RS256 key of %d to %d bits", p.jwksURL, minKeyBits, maxKeyBits)
	}
	return keys, nil
}

// key returns the key for kid. A kid that is not cached fetches the JWKS again, at most once a
// minute.
func (p *Provider) key(ctx context.Context, kid string, now time.Time) (*rsa.PublicKey, error) {
	if k, ok := (*p.keys.Load())[kid]; ok {
		return k, nil
	}
	p.refetch.Lock()
	defer p.refetch.Unlock()
	if k, ok := (*p.keys.Load())[kid]; ok {
		return k, nil
	}
	if now.Sub(p.fetched) < refetchEvery {
		return nil, fmt.Errorf("oidc: no usable RS256 key %q in the JWKS", kid)
	}
	p.fetched = now
	keys, err := p.fetchKeys(ctx)
	if err != nil {
		return nil, err
	}
	p.keys.Store(&keys)
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("oidc: no usable RS256 key %q in the JWKS", kid)
}

// NewVerifier returns a PKCE code verifier: 32 random bytes, base64url (RFC 7636 section 4.1).
func NewVerifier() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// AuthCodeURL returns the authorization endpoint's URL for one sign-in, with the S256 challenge
// of verifier.
func (p *Provider) AuthCodeURL(state, nonce, verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	u := *p.authURL
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.c.ClientID)
	q.Set("redirect_uri", p.c.RedirectURL)
	q.Set("scope", p.scopes)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String()
}

// Exchange redeems code at the token endpoint with the PKCE verifier, and returns the claims of
// the ID token that it answers once Verify passes them.
func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string, now time.Time) (Claims, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.c.RedirectURL},
		"code_verifier": {verifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, fmt.Errorf("oidc: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// RFC 6749 section 2.3.1: the client ID and secret are form-encoded before Basic encodes them.
	req.SetBasicAuth(url.QueryEscape(p.c.ClientID), url.QueryEscape(p.c.ClientSecret))
	var resp struct {
		IDToken string `json:"id_token"`
	}
	if err := p.do(req, bodyLimit, &resp); err != nil {
		return Claims{}, err
	}
	if resp.IDToken == "" {
		return Claims{}, errors.New("oidc: the token response holds no id_token")
	}
	return p.Verify(ctx, resp.IDToken, nonce, now)
}

// Verify checks raw, a compact RS256 JWS, against the provider's keys, issuer and client, the
// time now and the sign-in's nonce, and returns its claims.
func (p *Provider) Verify(ctx context.Context, raw, nonce string, now time.Time) (Claims, error) {
	if nonce == "" {
		return Claims{}, errors.New("oidc: no nonce to check")
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("oidc: not a compact JWS")
	}
	var h struct {
		Alg  string          `json:"alg"`
		Kid  string          `json:"kid"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := decodeSegment(parts[0], &h); err != nil {
		return Claims{}, fmt.Errorf("oidc: header: %w", err)
	}
	if h.Alg != "RS256" {
		return Claims{}, fmt.Errorf("oidc: alg %q, want RS256", h.Alg)
	}
	if h.Crit != nil {
		return Claims{}, errors.New("oidc: crit header")
	}
	key, err := p.key(ctx, h.Kid, now)
	if err != nil {
		return Claims{}, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Claims{}, fmt.Errorf("oidc: signature: %w", err)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return Claims{}, errors.New("oidc: bad signature")
	}
	var all map[string]json.RawMessage
	if err := decodeSegment(parts[1], &all); err != nil {
		return Claims{}, fmt.Errorf("oidc: payload: %w", err)
	}
	return p.checkClaims(all, nonce, now)
}

func (p *Provider) checkClaims(all map[string]json.RawMessage, nonce string, now time.Time) (Claims, error) {
	if iss, _ := claim[string](all, "iss"); iss != p.c.Issuer {
		return Claims{}, fmt.Errorf("oidc: iss %q, want %q", iss, p.c.Issuer)
	}
	auds, ok := claim[[]string](all, "aud")
	if one, isString := claim[string](all, "aud"); isString {
		auds, ok = []string{one}, true
	}
	if !ok || !slices.Contains(auds, p.c.ClientID) {
		return Claims{}, fmt.Errorf("oidc: aud does not name client %q", p.c.ClientID)
	}
	if _, present := all["azp"]; len(auds) > 1 || present {
		if azp, _ := claim[string](all, "azp"); azp != p.c.ClientID {
			return Claims{}, fmt.Errorf("oidc: azp %q, want %q", azp, p.c.ClientID)
		}
	}
	exp, okExp := numericDate(all, "exp")
	iat, okIat := numericDate(all, "iat")
	if !okExp || !okIat {
		return Claims{}, errors.New("oidc: exp and iat must be numeric dates")
	}
	if now.After(exp.Add(skew)) {
		return Claims{}, fmt.Errorf("oidc: expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if iat.After(now.Add(skew)) {
		return Claims{}, fmt.Errorf("oidc: issued in the future, at %s", iat.UTC().Format(time.RFC3339))
	}
	if got, _ := claim[string](all, "nonce"); got != nonce {
		return Claims{}, errors.New("oidc: nonce does not match the sign-in's")
	}
	sub, _ := claim[string](all, "sub")
	if sub == "" || len(sub) > maxSubject {
		return Claims{}, fmt.Errorf("oidc: sub must be a string of 1 to %d bytes", maxSubject)
	}
	return Claims{Subject: sub, All: all}, nil
}

// claim decodes the claim name as a T, and reports whether it is present, not null and a T.
func claim[T any](all map[string]json.RawMessage, name string) (T, bool) {
	var v T
	raw, ok := all[name]
	if !ok || string(raw) == "null" || json.Unmarshal(raw, &v) != nil {
		var zero T
		return zero, false
	}
	return v, true
}

// numericDate decodes the claim name as seconds since the epoch, which may have a fraction.
func numericDate(all map[string]json.RawMessage, name string) (time.Time, bool) {
	s, ok := claim[float64](all, name)
	if !ok || s < 0 || s > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(int64(s), 0), true
}

func decodeSegment(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
