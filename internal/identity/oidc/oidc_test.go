// SPDX-License-Identifier: AGPL-3.0-or-later

package oidc_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidc"
)

var b64 = base64.RawURLEncoding

// t0 is the test clock's start. Every token's times are relative to it.
var t0 = time.Unix(1_800_000_000, 0)

type testKeys struct {
	rsa, rotated, small *rsa.PrivateKey
	ec                  *ecdsa.PrivateKey
}

// keys are generated once per run, because -race makes RSA key generation slow.
var keys = sync.OnceValue(func() testKeys {
	gen := func(bits int) *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			panic(err)
		}
		return k
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return testKeys{rsa: gen(2048), rotated: gen(2048), small: gen(1024), ec: ec}
})

func rsaJWK(kid string, k *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
}

// issuer is a provider on a loopback address. Its JWKS starts with the RSA key r1, the 1,024-bit
// key small, the EC key e1 and the 8,193-bit modulus huge, which no private key matches.
type issuer struct {
	srv       *httptest.Server
	url       string
	discovery map[string]any
	jwks      atomic.Pointer[[]byte]
	jwksHits  atomic.Int32
	// token answers the token endpoint. The default answers 404.
	token func(w http.ResponseWriter, r *http.Request)
}

func newIssuer(t testing.TB) *issuer {
	t.Helper()
	is := &issuer{}
	mux := http.NewServeMux()
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	is.url = is.srv.URL + "/dex"
	is.discovery = map[string]any{"issuer": is.url, "authorization_endpoint": is.url + "/auth?prompt=login",
		"token_endpoint": is.url + "/token", "jwks_uri": is.url + "/keys"}
	k := keys()
	huge := new(big.Int).Lsh(big.NewInt(1), 8192)
	huge.Add(huge, big.NewInt(1))
	ex, ey := k.ec.X.FillBytes(make([]byte, 32)), k.ec.Y.FillBytes(make([]byte, 32))
	is.setKeys(rsaJWK("r1", &k.rsa.PublicKey), rsaJWK("small", &k.small.PublicKey),
		map[string]any{"kty": "EC", "kid": "e1", "use": "sig", "alg": "ES256", "crv": "P-256",
			"x": b64.EncodeToString(ex), "y": b64.EncodeToString(ey)},
		rsaJWK("huge", &rsa.PublicKey{N: huge, E: 65537}))
	mux.HandleFunc("GET /dex/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(is.discovery)
	})
	mux.HandleFunc("GET /dex/keys", func(w http.ResponseWriter, r *http.Request) {
		is.jwksHits.Add(1)
		w.Write(*is.jwks.Load())
	})
	mux.HandleFunc("POST /dex/token", func(w http.ResponseWriter, r *http.Request) {
		if is.token == nil {
			http.NotFound(w, r)
			return
		}
		is.token(w, r)
	})
	return is
}

func (is *issuer) setKeys(jwks ...map[string]any) {
	b, err := json.Marshal(map[string]any{"keys": jwks})
	if err != nil {
		panic(err)
	}
	is.jwks.Store(&b)
}

func (is *issuer) config() oidc.Config {
	return oidc.Config{Issuer: is.url, ClientID: "decant", ClientSecret: "s3cr:t", RedirectURL: "http://127.0.0.1:5590/callback",
		Scopes: []string{"groups", "openid"}}
}

func (is *issuer) discover(t testing.TB) *oidc.Provider {
	t.Helper()
	p, err := oidc.Discover(context.Background(), is.config(), t0)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// claims are a valid token's claims at t0.
func (is *issuer) claims() map[string]any {
	return map[string]any{"iss": is.url, "sub": "u1", "aud": "decant", "exp": t0.Add(time.Hour).Unix(),
		"iat": t0.Unix(), "nonce": "n1", "groups": []string{"devs"}}
}

func segment(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b64.EncodeToString(b)
}

// sign returns a compact JWS of claims with the header alg and kid, signed by key with RS256.
func sign(alg, kid string, claims map[string]any, key *rsa.PrivateKey) string {
	in := segment(map[string]any{"alg": alg, "kid": kid, "typ": "JWT"}) + "." + segment(claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func with(c map[string]any, k string, v any) map[string]any {
	c[k] = v
	return c
}

func without(c map[string]any, k string) map[string]any {
	delete(c, k)
	return c
}

func TestVerify(t *testing.T) {
	is := newIssuer(t)
	k := keys()
	valid := sign("RS256", "r1", is.claims(), k.rsa)
	parts := strings.Split(valid, ".")
	flipped, _ := b64.DecodeString(parts[2])
	flipped[10] ^= 1
	header := func(h map[string]any) string { return segment(h) + "." + parts[1] }
	der, _ := x509.MarshalPKIXPublicKey(&k.rsa.PublicKey)
	mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	mac.Write([]byte(header(map[string]any{"alg": "HS256", "kid": "r1"})))

	cases := []struct {
		name, token, nonce string
		want               string // a substring of the error, or "" when the token passes
	}{
		{"valid", valid, "n1", ""},
		{"payload changed after signing", parts[0] + "." + segment(with(is.claims(), "groups", []string{"admins"})) + "." + parts[2], "n1", "bad signature"},
		{"one signature bit flipped", parts[0] + "." + parts[1] + "." + b64.EncodeToString(flipped), "n1", "bad signature"},
		{"wrong aud", sign("RS256", "r1", with(is.claims(), "aud", "other"), k.rsa), "n1", "aud"},
		{"wrong iss", sign("RS256", "r1", with(is.claims(), "iss", "https://evil.example"), k.rsa), "n1", "iss"},
		{"expired 2 hours ago", sign("RS256", "r1", with(is.claims(), "exp", t0.Add(-2*time.Hour).Unix()), k.rsa), "n1", "expired"},
		{"wrong nonce", valid, "n2", "nonce"},
		{"alg none", header(map[string]any{"alg": "none", "kid": "r1"}) + ".", "n1", "alg"},
		{"HS256 keyed with the public key", header(map[string]any{"alg": "HS256", "kid": "r1"}) + "." + b64.EncodeToString(mac.Sum(nil)), "n1", "alg"},
		{"unknown kid", sign("RS256", "zz", is.claims(), k.rsa), "n1", `no usable RS256 key "zz"`},
		{"RS256 header on the EC key", sign("RS256", "e1", is.claims(), k.rsa), "n1", `no usable RS256 key "e1"`},
		{"1,024-bit key", sign("RS256", "small", is.claims(), k.small), "n1", `no usable RS256 key "small"`},
		{"8,193-bit modulus", sign("RS256", "huge", is.claims(), k.rsa), "n1", `no usable RS256 key "huge"`},
		{"crit header", header(map[string]any{"alg": "RS256", "kid": "r1", "crit": []string{"exp"}}) + "." + parts[2], "n1", "crit"},
		{"aud with two entries and no azp", sign("RS256", "r1", with(is.claims(), "aud", []string{"decant", "other"}), k.rsa), "n1", "azp"},
		{"aud with two entries and azp decant", sign("RS256", "r1", with(with(is.claims(), "aud", []string{"decant", "other"}), "azp", "decant"), k.rsa), "n1", ""},
		{"one aud and azp other", sign("RS256", "r1", with(is.claims(), "azp", "other"), k.rsa), "n1", "azp"},
		{"sub missing", sign("RS256", "r1", without(is.claims(), "sub"), k.rsa), "n1", "sub"},
		{"sub empty", sign("RS256", "r1", with(is.claims(), "sub", ""), k.rsa), "n1", "sub"},
		{"sub a number", sign("RS256", "r1", with(is.claims(), "sub", 42), k.rsa), "n1", "sub"},
		{"sub of 256 bytes", sign("RS256", "r1", with(is.claims(), "sub", strings.Repeat("a", 256)), k.rsa), "n1", "sub"},
		{"sub of 255 bytes", sign("RS256", "r1", with(is.claims(), "sub", strings.Repeat("a", 255)), k.rsa), "n1", ""},
		{"exp 59 s ago", sign("RS256", "r1", with(is.claims(), "exp", t0.Add(-59*time.Second).Unix()), k.rsa), "n1", ""},
		{"exp 61 s ago", sign("RS256", "r1", with(is.claims(), "exp", t0.Add(-61*time.Second).Unix()), k.rsa), "n1", "expired"},
		{"iat 59 s ahead", sign("RS256", "r1", with(is.claims(), "iat", t0.Add(59*time.Second).Unix()), k.rsa), "n1", ""},
		{"iat 61 s ahead", sign("RS256", "r1", with(is.claims(), "iat", t0.Add(61*time.Second).Unix()), k.rsa), "n1", "future"},
		{"exp missing", sign("RS256", "r1", without(is.claims(), "exp"), k.rsa), "n1", "exp"},
		{"exp a string", sign("RS256", "r1", with(is.claims(), "exp", "never"), k.rsa), "n1", "exp"},
		{"exp with a fraction", sign("RS256", "r1", with(is.claims(), "exp", float64(t0.Unix())+0.5), k.rsa), "n1", ""},
		{"nonce null", sign("RS256", "r1", with(is.claims(), "nonce", nil), k.rsa), "n1", "nonce"},
		{"no nonce to check", valid, "", "nonce"},
		{"two segments", parts[0] + "." + parts[1], "n1", "compact"},
	}
	p := is.discover(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := p.Verify(context.Background(), c.token, c.nonce, t0)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want != "" && err == nil:
				t.Fatalf("accepted, want an error with %q", c.want)
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Fatalf("refused with %v, want an error with %q", err, c.want)
			}
			if c.want == "" && (got.Subject == "" || string(got.All["sub"]) != `"`+got.Subject+`"`) {
				t.Errorf("claims %+v do not carry the subject", got)
			}
		})
	}
	got, _ := p.Verify(context.Background(), valid, "n1", t0)
	if got.Subject != "u1" || string(got.All["groups"]) != `["devs"]` {
		t.Errorf("valid token gave subject %q and groups %s, want u1 and [\"devs\"]", got.Subject, got.All["groups"])
	}
}

func TestDiscover(t *testing.T) {
	pad := map[string]any{"pad": strings.Repeat("x", 256<<10)}
	cases := []struct {
		name  string
		setup func(is *issuer, c *oidc.Config)
		want  string
	}{
		{"oversized JWKS", func(is *issuer, _ *oidc.Config) { is.setKeys(rsaJWK("r1", &keys().rsa.PublicKey), pad) }, "over 262144 bytes"},
		{"oversized discovery", func(is *issuer, _ *oidc.Config) { is.discovery["pad"] = strings.Repeat("x", 64<<10) }, "over 65536 bytes"},
		{"JWKS with no usable key", func(is *issuer, _ *oidc.Config) { is.setKeys(rsaJWK("small", &keys().small.PublicKey)) }, "no RS256 key"},
		{"issuer differs from the document's", func(is *issuer, c *oidc.Config) { c.Issuer += "/" }, "names issuer"},
		{"http issuer that is not loopback", func(is *issuer, c *oidc.Config) { c.Issuer = "http://example.com/dex" }, "neither https"},
		{"http token endpoint that is not loopback", func(is *issuer, _ *oidc.Config) { is.discovery["token_endpoint"] = "http://example.com/token" }, "neither https"},
		{"no client ID", func(is *issuer, c *oidc.Config) { c.ClientID = "" }, "client ID"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			is := newIssuer(t)
			cfg := is.config()
			c.setup(is, &cfg)
			_, err := oidc.Discover(context.Background(), cfg, t0)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Discover: %v, want an error with %q", err, c.want)
			}
		})
	}
}

func TestDiscoverDoesNotFollowRedirects(t *testing.T) {
	is := newIssuer(t)
	target := newIssuer(t)
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, target.url+"/keys", http.StatusFound)
	})
	moved := httptest.NewServer(mux)
	t.Cleanup(moved.Close)
	is.discovery["jwks_uri"] = moved.URL + "/keys"
	_, err := oidc.Discover(context.Background(), is.config(), t0)
	if err == nil || !strings.Contains(err.Error(), "302") || target.jwksHits.Load() != 0 || hits.Load() != 1 {
		t.Fatalf("Discover: %v with %d redirect hits and %d target hits, want a 302 error, 1 and 0", err, hits.Load(), target.jwksHits.Load())
	}
}

// TestRefetch shows that an unknown kid fetches the JWKS again at most once a minute, counted
// from the last fetch, and that a rotated key then verifies.
func TestRefetch(t *testing.T) {
	is := newIssuer(t)
	k := keys()
	p := is.discover(t)
	verify := func(kid string, key *rsa.PrivateKey, at time.Duration) error {
		claims := is.claims()
		claims["iat"] = t0.Add(at).Unix()
		_, err := p.Verify(context.Background(), sign("RS256", kid, claims, key), "n1", t0.Add(at))
		return err
	}
	steps := []struct {
		rotate bool // the provider replaces r1 with r2 before this step
		kid    string
		key    *rsa.PrivateKey
		at     time.Duration
		ok     bool
		hits   int32
	}{
		{false, "zz", k.rsa, 30 * time.Second, false, 1},     // within a minute of Discover's fetch
		{false, "zz", k.rsa, 61 * time.Second, false, 2},     // refetches once
		{false, "yy", k.rsa, 90 * time.Second, false, 2},     // a second unknown kid within the minute does not
		{true, "r2", k.rotated, 100 * time.Second, false, 2}, // the provider has rotated, but the minute holds
		{false, "r2", k.rotated, 122 * time.Second, true, 3}, // the next refetch finds the rotated key
		{false, "r1", k.rsa, 123 * time.Second, false, 3},    // the new set replaced the old one
	}
	for i, s := range steps {
		if s.rotate {
			is.setKeys(rsaJWK("r2", &k.rotated.PublicKey))
		}
		err := verify(s.kid, s.key, s.at)
		if (err == nil) != s.ok || is.jwksHits.Load() != s.hits {
			t.Fatalf("step %d, kid %s at +%v: err %v and %d JWKS fetches, want ok %v and %d", i, s.kid, s.at, err, is.jwksHits.Load(), s.ok, s.hits)
		}
	}
}

func TestRefetchOnceUnderConcurrency(t *testing.T) {
	is := newIssuer(t)
	p := is.discover(t)
	token := sign("RS256", "zz", is.claims(), keys().rsa)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := p.Verify(context.Background(), token, "n1", t0.Add(2*time.Minute)); err == nil {
				t.Error("an unknown kid verified")
			}
		})
	}
	wg.Wait()
	if got := is.jwksHits.Load(); got != 2 {
		t.Fatalf("%d JWKS fetches, want 2: Discover's and one refetch", got)
	}
}

func TestRefetchFailureIsThrottledAndKeepsKeys(t *testing.T) {
	is := newIssuer(t)
	p := is.discover(t)
	empty := []byte(`{"keys":[]}`)
	is.jwks.Store(&empty)
	unknown := sign("RS256", "zz", is.claims(), keys().rsa)
	if _, err := p.Verify(context.Background(), unknown, "n1", t0.Add(2*time.Minute)); err == nil || !strings.Contains(err.Error(), "no RS256 key") {
		t.Fatalf("refetch of an empty set: %v, want its error", err)
	}
	if _, err := p.Verify(context.Background(), unknown, "n1", t0.Add(2*time.Minute+30*time.Second)); err == nil || is.jwksHits.Load() != 2 {
		t.Fatalf("second unknown kid: %v after %d fetches, want a refusal after 2", err, is.jwksHits.Load())
	}
	if _, err := p.Verify(context.Background(), sign("RS256", "r1", is.claims(), keys().rsa), "n1", t0); err != nil {
		t.Fatalf("the cached key stopped working after a failed refetch: %v", err)
	}
}

// TestSignIn runs AuthCodeURL and Exchange against a token endpoint that checks the code, the
// client's Basic credentials and the PKCE verifier against the challenge that AuthCodeURL sent.
func TestSignIn(t *testing.T) {
	is := newIssuer(t)
	p := is.discover(t)
	verifier := oidc.NewVerifier()
	if len(verifier) != 43 || verifier == oidc.NewVerifier() {
		t.Fatalf("verifier %q: want 43 characters, new each time", verifier)
	}
	u, err := url.Parse(p.AuthCodeURL("st1", "n1", verifier))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	want := map[string]string{"response_type": "code", "client_id": "decant", "redirect_uri": "http://127.0.0.1:5590/callback",
		"scope": "openid groups", "state": "st1", "nonce": "n1", "code_challenge_method": "S256", "prompt": "login"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("auth URL %s = %q, want %q", k, q.Get(k), v)
		}
	}
	if !strings.HasPrefix(u.String(), is.url+"/auth?") {
		t.Errorf("auth URL %s is not the authorization endpoint's", u)
	}
	challenge := q.Get("code_challenge")
	var body []byte
	is.token = func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		if user != "decant" || pass != url.QueryEscape("s3cr:t") || r.PostFormValue("grant_type") != "authorization_code" ||
			r.PostFormValue("code") != "c1" || r.PostFormValue("redirect_uri") != "http://127.0.0.1:5590/callback" ||
			b64.EncodeToString(sum[:]) != challenge {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Write(body)
	}
	body, _ = json.Marshal(map[string]string{"id_token": sign("RS256", "r1", is.claims(), keys().rsa), "token_type": "bearer"})
	claims, err := p.Exchange(context.Background(), "c1", verifier, "n1", t0)
	if err != nil || claims.Subject != "u1" {
		t.Fatalf("Exchange: %+v, %v; want subject u1", claims, err)
	}
	if _, err := p.Exchange(context.Background(), "c1", oidc.NewVerifier(), "n1", t0); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Errorf("Exchange with another verifier: %v, want invalid_grant", err)
	}
	if _, err := p.Exchange(context.Background(), "c1", verifier, "n2", t0); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("Exchange with another nonce: %v, want a nonce error", err)
	}
	body, _ = json.Marshal(map[string]string{"id_token": sign("RS256", "r1", is.claims(), keys().rsa), "pad": strings.Repeat("x", 256<<10)})
	if _, err := p.Exchange(context.Background(), "c1", verifier, "n1", t0); err == nil || !strings.Contains(err.Error(), "over 262144 bytes") {
		t.Errorf("Exchange with an oversized response: %v, want the cap's error", err)
	}
	body = []byte(`{"access_token":"a"}`)
	if _, err := p.Exchange(context.Background(), "c1", verifier, "n1", t0); err == nil || !strings.Contains(err.Error(), "no id_token") {
		t.Errorf("Exchange with no id_token: %v, want an error", err)
	}
}

// TestDiscoverHTTPSIssuerKeepsHTTPS: an https issuer's discovery document may not send decant to
// an http endpoint, a loopback one included, so the client secret, codes and keys travel only over
// TLS. Only an http loopback issuer, which only tests use, may name http loopback endpoints.
func TestDiscoverHTTPSIssuerKeepsHTTPS(t *testing.T) {
	plain := newIssuer(t)
	mux := http.NewServeMux()
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	// Discover uses the default transport, which must trust the test server's certificate.
	old := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = old })
	iss := srv.URL + "/dex"
	if !strings.HasPrefix(iss, "https://127.0.0.1:") {
		t.Fatalf("the TLS issuer is %s, want https on loopback", iss)
	}
	var discovery atomic.Pointer[map[string]any]
	mux.HandleFunc("GET /dex/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(*discovery.Load())
	})
	mux.HandleFunc("GET /dex/keys", func(w http.ResponseWriter, r *http.Request) { w.Write(*plain.jwks.Load()) })
	cfg := plain.config()
	cfg.Issuer = iss

	https := map[string]any{"issuer": iss, "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token", "jwks_uri": iss + "/keys"}
	discovery.Store(&https)
	if _, err := oidc.Discover(context.Background(), cfg, t0); err != nil {
		t.Fatalf("an https issuer with https endpoints: %v", err)
	}
	for _, endpoint := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		d := map[string]any{}
		for k, v := range https {
			d[k] = v
		}
		d[endpoint] = plain.discovery[endpoint]
		discovery.Store(&d)
		if _, err := oidc.Discover(context.Background(), cfg, t0); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("an https issuer whose %s is %s: %v, want an error", endpoint, d[endpoint], err)
		}
	}
	if _, err := oidc.Discover(context.Background(), plain.config(), t0); err != nil {
		t.Errorf("an http loopback issuer with http loopback endpoints: %v", err)
	}
	if err := oidc.CheckURL("http://127.0.0.1:5556/dex"); err != nil {
		t.Errorf("CheckURL of an http loopback issuer: %v", err)
	}
}
