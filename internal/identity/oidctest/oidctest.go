// SPDX-License-Identifier: AGPL-3.0-or-later

// Package oidctest runs an OpenID Connect provider on a loopback address for tests. It signs ID
// tokens with an RSA key made at run time, and it imports only the standard library.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ClientID is the client that every Provider knows.
const ClientID = "decant"

var b64 = base64.RawURLEncoding

// key signs every Provider's tokens. It is made once per test binary, because -race makes RSA key
// generation slow.
var key = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

// Provider is a provider whose issuer is its server's URL. Its authorization endpoint is played by
// SignIn, and its token endpoint redeems each code once, for the client ClientID with Secret,
// the redirect URI and the PKCE verifier of the authorization request.
type Provider struct {
	Issuer string
	Secret string
	now    func() time.Time
	down   atomic.Bool
	tokens atomic.Int64
	hold   atomic.Pointer[chan struct{}]
	mu     sync.Mutex
	grants map[string]grant // by code
}

type grant struct {
	claims    map[string]any
	redirect  string
	challenge string
}

// New starts a provider that dates its tokens with now, and stops it when the test ends.
func New(t testing.TB, now func() time.Time) *Provider {
	t.Helper()
	key()
	p := &Provider{Secret: rand.Text(), now: now, grants: map[string]grant{}}
	mux := http.NewServeMux()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	p.Issuer = srv.URL
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/auth",
			"token_endpoint": p.Issuer + "/token", "jwks_uri": p.Issuer + "/keys"})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		pub := key().PublicKey
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
			"n": b64.EncodeToString(pub.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes())}}})
	})
	mux.HandleFunc("POST /token", p.token)
	return p
}

// SetDown makes every request get 503 while down is true, as a provider that is down does.
func (p *Provider) SetDown(down bool) { p.down.Store(down) }

// TokenRequests is the number of requests that the token endpoint has received.
func (p *Provider) TokenRequests() int64 { return p.tokens.Load() }

// HoldTokens makes each token request wait, once counted, until release is closed.
func (p *Provider) HoldTokens(release chan struct{}) { p.hold.Store(&release) }

// SignIn plays the authorization endpoint for a person who signs in with claims. It checks
// authURL, where decant sent the browser, and returns the URL that the provider sends the browser
// back to, decant's callback with a new code and authURL's state. claims must hold sub. The ID
// token that the code redeems also holds iss, aud, exp, iat and authURL's nonce, unless claims
// sets them.
func (p *Provider) SignIn(t testing.TB, authURL string, claims map[string]any) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if got := u.Scheme + "://" + u.Host + u.Path; got != p.Issuer+"/auth" {
		t.Fatalf("decant sent the browser to %s, want %s/auth", got, p.Issuer)
	}
	for k, want := range map[string]string{"response_type": "code", "client_id": ClientID, "code_challenge_method": "S256"} {
		if q.Get(k) != want {
			t.Fatalf("the authorization request's %s is %q, want %q", k, q.Get(k), want)
		}
	}
	if !strings.HasPrefix(q.Get("scope"), "openid") || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatalf("the authorization request %s lacks the openid scope, state, nonce or code challenge", authURL)
	}
	all := map[string]any{"iss": p.Issuer, "aud": ClientID, "nonce": q.Get("nonce"), "iat": p.now().Unix(), "exp": p.now().Add(time.Hour).Unix()}
	for k, v := range claims {
		all[k] = v
	}
	code := rand.Text()
	p.mu.Lock()
	p.grants[code] = grant{claims: all, redirect: q.Get("redirect_uri"), challenge: q.Get("code_challenge")}
	p.mu.Unlock()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		t.Fatal(err)
	}
	back.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	return back.String()
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	p.tokens.Add(1)
	if release := p.hold.Load(); release != nil {
		<-*release
	}
	id, secret, _ := r.BasicAuth()
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	if id != ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.Secret)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	p.mu.Lock()
	g, ok := p.grants[r.PostFormValue("code")]
	delete(p.grants, r.PostFormValue("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || r.PostFormValue("grant_type") != "authorization_code" || r.PostFormValue("redirect_uri") != g.redirect ||
		b64.EncodeToString(sum[:]) != g.challenge {
		writeError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	json.NewEncoder(w).Encode(map[string]string{"access_token": rand.Text(), "token_type": "Bearer", "id_token": sign(g.claims)})
}

// sign returns claims as a compact RS256 JWS with the key k1.
func sign(claims map[string]any) string {
	segment := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			panic(err)
		}
		return b64.EncodeToString(b)
	}
	input := segment(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"}) + "." + segment(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, key(), crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return input + "." + b64.EncodeToString(sig)
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}
