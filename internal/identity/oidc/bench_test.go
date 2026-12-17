// SPDX-License-Identifier: AGPL-3.0-or-later

package oidc_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// BenchmarkVerify measures one caller's Verify latency for one RS256 token with the JWKS cached.
// impl=rsa is the floor: rsa.VerifyPKCS1v15 over the same token's signing input and signature,
// which Verify runs too. impl=verify is Verify. Run it with a fixed -benchtime=Nx and one
// sub-benchmark per process, alternating, so every side does the same work.
func BenchmarkVerify(b *testing.B) {
	for _, bits := range []int{2048, 4096} {
		b.Run(fmt.Sprintf("bits=%d", bits), func(b *testing.B) {
			key := keys().rsa
			if bits != key.N.BitLen() {
				var err error
				if key, err = rsa.GenerateKey(rand.Reader, bits); err != nil {
					b.Fatal(err)
				}
			}
			is := newIssuer(b)
			is.setKeys(rsaJWK("r1", &key.PublicKey))
			p := is.discover(b)
			token := sign("RS256", "r1", is.claims(), key)
			cut := strings.LastIndexByte(token, '.')
			sig, err := b64.DecodeString(token[cut+1:])
			if err != nil {
				b.Fatal(err)
			}
			b.Run("impl=rsa", func(b *testing.B) {
				benchLatency(b, func() error {
					sum := sha256.Sum256([]byte(token[:cut]))
					return rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig)
				})
			})
			b.Run("impl=verify", func(b *testing.B) {
				benchLatency(b, func() error {
					_, err := p.Verify(context.Background(), token, "n1", t0)
					return err
				})
			})
		})
	}
}

func benchLatency(b *testing.B, op func() error) {
	took := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		if err := op(); err != nil {
			b.Fatal(err)
		}
		took[i] = time.Since(start)
	}
	b.StopTimer()
	slices.Sort(took)
	us := func(d time.Duration) float64 { return float64(d) / float64(time.Microsecond) }
	b.ReportMetric(us(took[len(took)/2]), "p50-µs")
	b.ReportMetric(us(took[len(took)*95/100]), "p95-µs")
	b.ReportMetric(us(took[len(took)*99/100]), "p99-µs")
	b.ReportMetric(us(took[len(took)-1]), "max-µs")
}
