// SPDX-License-Identifier: AGPL-3.0-or-later

// Command oidc-diff checks decant's ID-token verifier, internal/identity/oidc, against
// github.com/coreos/go-oidc/v3. It is a separate module, so go-oidc never enters decant's go.mod.
//
//	go run .                    run both verifiers over every case and fail on an unexpected answer
//	go run . -live -issuer URL -secret-file FILE -listen ADDR
//	                            a relying party on ADDR that signs a person in through a real
//	                            provider with decant's verifier: /login starts, /callback answers
//	                            the verified claims as JSON
//
// In the first form, each case gets its own provider on a loopback address with keys generated at
// run time, and both verifiers read its discovery document and JWKS and use one clock. A case
// names the answer it expects from each verifier, so an expected disagreement is checked in its
// direction too.
package main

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
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"

	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidc"
)

func main() {
	live := flag.Bool("live", false, "run a relying party against a real provider")
	issuer := flag.String("issuer", "", "the provider's issuer, with -live")
	secretFile := flag.String("secret-file", "", "a file that holds the client secret, with -live")
	listen := flag.String("listen", "127.0.0.1:5590", "the relying party's address, with -live")
	flag.Parse()
	if *live {
		serve(*issuer, *secretFile, *listen)
		return
	}
	if !runCases() {
		os.Exit(1)
	}
}

var b64 = base64.RawURLEncoding

// t0 is both verifiers' clock. Every token's times are relative to it.
var t0 = time.Unix(1_800_000_000, 0)

const clientID = "decant"

type keySet struct {
	rsa, small *rsa.PrivateKey
	ec         *ecdsa.PrivateKey
}

// tcase is one token. jwks builds the provider's key set; nil gives the default set. pad adds a
// member of that many bytes to the JWKS, which both verifiers ignore apart from its size.
type tcase struct {
	name   string
	jwks   func(k keySet) []any
	pad    int
	token  func(iss string, k keySet) string
	nonce  string
	decant bool // whether decant accepts
	gooidc bool // whether go-oidc accepts
	why    string
}

func rsaJWK(kid string, k *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
}

func defaultJWKS(k keySet) []any {
	ex, ey := k.ec.X.FillBytes(make([]byte, 32)), k.ec.Y.FillBytes(make([]byte, 32))
	return []any{rsaJWK("r1", &k.rsa.PublicKey), map[string]any{"kty": "EC", "kid": "e1", "use": "sig", "alg": "ES256",
		"crv": "P-256", "x": b64.EncodeToString(ex), "y": b64.EncodeToString(ey)}}
}

func claims(iss string) map[string]any {
	return map[string]any{"iss": iss, "sub": "u1", "aud": clientID, "exp": t0.Add(time.Hour).Unix(),
		"iat": t0.Unix(), "nonce": "n1", "groups": []string{"devs"}}
}

func with(c map[string]any, kv ...any) map[string]any {
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return c
}

func segment(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b64.EncodeToString(b)
}

func sign(kid string, c map[string]any, key *rsa.PrivateKey) string {
	in := segment(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"}) + "." + segment(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func signed(c func(iss string) map[string]any) func(string, keySet) string {
	return func(iss string, k keySet) string { return sign("r1", c(iss), k.rsa) }
}

func cases() []tcase {
	valid := func(iss string) map[string]any { return claims(iss) }
	return []tcase{
		{name: "valid", token: signed(valid), decant: true, gooidc: true},
		{name: "payload changed after signing", token: func(iss string, k keySet) string {
			p := strings.Split(sign("r1", claims(iss), k.rsa), ".")
			return p[0] + "." + segment(with(claims(iss), "groups", []string{"admins"})) + "." + p[2]
		}},
		{name: "one signature bit flipped", token: func(iss string, k keySet) string {
			p := strings.Split(sign("r1", claims(iss), k.rsa), ".")
			s, _ := b64.DecodeString(p[2])
			s[10] ^= 1
			return p[0] + "." + p[1] + "." + b64.EncodeToString(s)
		}},
		{name: "wrong aud", token: signed(func(iss string) map[string]any { return with(claims(iss), "aud", "other") })},
		{name: "wrong iss", token: signed(func(iss string) map[string]any { return with(claims(iss), "iss", "https://evil.example") })},
		{name: "expired 2 hours ago", token: signed(func(iss string) map[string]any {
			return with(claims(iss), "exp", t0.Add(-2*time.Hour).Unix())
		})},
		{name: "wrong nonce", token: signed(valid), nonce: "n2"},
		{name: "alg none", token: func(iss string, _ keySet) string {
			return segment(map[string]any{"alg": "none", "kid": "r1"}) + "." + segment(claims(iss)) + "."
		}},
		{name: "HS256 keyed with the public key", token: func(iss string, k keySet) string {
			in := segment(map[string]any{"alg": "HS256", "kid": "r1"}) + "." + segment(claims(iss))
			der, _ := x509.MarshalPKIXPublicKey(&k.rsa.PublicKey)
			mac := hmac.New(sha256.New, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			mac.Write([]byte(in))
			return in + "." + b64.EncodeToString(mac.Sum(nil))
		}},
		{name: "unknown kid", token: func(iss string, k keySet) string { return sign("zz", claims(iss), k.rsa) }},
		{name: "RS256 header on the EC key", token: func(iss string, k keySet) string { return sign("e1", claims(iss), k.rsa) }},
		{name: "aud with two entries and no azp", token: signed(func(iss string) map[string]any {
			return with(claims(iss), "aud", []string{clientID, "other"})
		}), gooidc: true, why: "plan: go-oidc does not check azp"},
		{name: "sub missing", token: signed(func(iss string) map[string]any { return with(claims(iss), "sub", nil) }),
			gooidc: true, why: "plan: sub cases may differ"},
		{name: "sub empty", token: signed(func(iss string) map[string]any { return with(claims(iss), "sub", "") }),
			gooidc: true, why: "plan: sub cases may differ"},
		{name: "sub a number", token: signed(func(iss string) map[string]any { return with(claims(iss), "sub", 42) })},
		{name: "sub of 256 bytes", token: signed(func(iss string) map[string]any {
			return with(claims(iss), "sub", strings.Repeat("a", 256))
		}), gooidc: true, why: "plan: sub cases may differ"},
		{name: "1,024-bit key",
			jwks:   func(k keySet) []any { return append(defaultJWKS(k), rsaJWK("small", &k.small.PublicKey)) },
			token:  func(iss string, k keySet) string { return sign("small", claims(iss), k.small) },
			gooidc: true, why: "NOT in the plan's list: decant's 2,048-bit floor; go-oidc has none"},
		{name: "oversized JWKS", pad: 256 << 10, token: signed(valid),
			gooidc: true, why: "NOT in the plan's list: decant's 256 KiB cap; go-oidc reads any size"},
	}
}

// provider serves one discovery document and JWKS on a loopback address, as JSON.
func provider(jwks []any, pad int) *httptest.Server {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	iss := srv.URL + "/dex"
	reply := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		}
	}
	mux.HandleFunc("GET /dex/.well-known/openid-configuration", reply(map[string]any{"issuer": iss,
		"authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token", "jwks_uri": iss + "/keys",
		"id_token_signing_alg_values_supported": []string{"RS256"}}))
	mux.HandleFunc("GET /dex/keys", reply(map[string]any{"keys": jwks, "pad": strings.Repeat("x", pad)}))
	return srv
}

func decantVerify(ctx context.Context, iss, token, nonce string) error {
	p, err := oidc.Discover(ctx, oidc.Config{Issuer: iss, ClientID: clientID}, t0)
	if err != nil {
		return err
	}
	_, err = p.Verify(ctx, token, nonce, t0)
	return err
}

func goOIDCVerify(ctx context.Context, iss, token, nonce string) error {
	p, err := gooidc.NewProvider(ctx, iss)
	if err != nil {
		return err
	}
	id, err := p.Verifier(&gooidc.Config{ClientID: clientID, Now: func() time.Time { return t0 }}).Verify(ctx, token)
	if err != nil {
		return err
	}
	if id.Nonce != nonce { // go-oidc leaves the nonce to the caller
		return errors.New("nonce mismatch")
	}
	return nil
}

func runCases() bool {
	gen := func(bits int) *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			log.Fatal(err)
		}
		return k
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	k := keySet{rsa: gen(2048), small: gen(1024), ec: ec}
	ctx := context.Background()
	answer := func(err error) string {
		if err == nil {
			return "accept"
		}
		return "refuse"
	}
	unexpected := 0
	fmt.Printf("%-34s %-7s %-7s %-10s %s\n", "case", "decant", "go-oidc", "result", "expected difference")
	for _, c := range cases() {
		jwks := defaultJWKS(k)
		if c.jwks != nil {
			jwks = c.jwks(k)
		}
		srv := provider(jwks, c.pad)
		iss := srv.URL + "/dex"
		token, nonce := c.token(iss, k), c.nonce
		if nonce == "" {
			nonce = "n1"
		}
		derr, gerr := decantVerify(ctx, iss, token, nonce), goOIDCVerify(ctx, iss, token, nonce)
		srv.Close()
		result := "ok"
		if (derr == nil) != c.decant || (gerr == nil) != c.gooidc {
			result = "UNEXPECTED"
			unexpected++
		}
		fmt.Printf("%-34s %-7s %-7s %-10s %s\n", c.name, answer(derr), answer(gerr), result, c.why)
		if result != "ok" {
			fmt.Printf("    decant: %v\n    go-oidc: %v\n", derr, gerr)
		}
	}
	fmt.Printf("%d cases, %d unexpected\n", len(cases()), unexpected)
	return unexpected == 0
}

// serve runs a relying party that signs people in through issuer with decant's verifier. It never
// prints a token.
func serve(issuer, secretFile, listen string) {
	secret, err := os.ReadFile(secretFile)
	if err != nil {
		log.Fatal(err)
	}
	p, err := oidc.Discover(context.Background(), oidc.Config{Issuer: issuer, ClientID: clientID,
		ClientSecret: strings.TrimSpace(string(secret)), RedirectURL: "http://" + listen + "/callback",
		Scopes: []string{"profile", "email", "groups"}}, time.Now())
	if err != nil {
		log.Fatal(err)
	}
	type pending struct{ nonce, verifier string }
	var mu sync.Mutex
	states := map[string]pending{}
	http.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		state, st := rand.Text(), pending{nonce: rand.Text(), verifier: oidc.NewVerifier()}
		mu.Lock()
		states[state] = st
		mu.Unlock()
		http.Redirect(w, r, p.AuthCodeURL(state, st.nonce, st.verifier), http.StatusFound)
	})
	http.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		state := r.URL.Query().Get("state")
		mu.Lock()
		st, ok := states[state]
		delete(states, state)
		mu.Unlock()
		if !ok {
			http.Error(w, "unknown state", http.StatusBadRequest)
			return
		}
		c, err := p.Exchange(r.Context(), r.URL.Query().Get("code"), st.verifier, st.nonce, time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		out := map[string]any{"subject": c.Subject}
		for _, name := range []string{"iss", "aud", "name", "preferred_username", "email", "groups"} {
			out[name] = c.All[name]
		}
		json.NewEncoder(w).Encode(out)
	})
	log.Printf("relying party on http://%s, issuer %s", listen, issuer)
	log.Fatal(http.ListenAndServe(listen, nil))
}
