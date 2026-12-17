// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const benchTokens = 10_000

// BenchmarkIdentify measures one caller's Identify latency with 10,000 tokens in identity_token.
// impl=pk is the baseline: a primary-key SELECT of the same columns through db.Read.
// impl=identify is Identify, which hashes the secret, selects by the unique hash index and
// decodes the grants. All visit every token in one shuffled order. impl=identify-person is
// Identify over 10,000 more tokens, pull tokens of 100 people that each have a provider link
// with three stored groups, so it also reads the person's expiry and decodes their groups.
// impl=anonymous is Identify
// with no credential on a repository that admits the peer's range, which selects the
// repository's identity_anonymous row by its primary key and decodes its ranges. Run it with a
// fixed -benchtime=Nx and one sub-benchmark per process, alternating, so every side does the
// same work.
func BenchmarkIdentify(b *testing.B) {
	ctx := context.Background()
	s, db, ids, secrets := seedTokens(b)
	people := seedPersonTokens(b, db)
	anonymous := AnonymousAccess{Enabled: true, Ranges: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	if _, err := s.SetAnonymousAccess(ctx, Actor{ID: AdminActor}, "npm-a", anonymous); err != nil {
		b.Fatal(err)
	}
	b.Run("impl=pk", func(b *testing.B) {
		benchLatency(b, func(i int) error {
			var account, repos string
			return db.Read(ctx, func(tx store.Tx) error {
				return tx.QueryRow(`SELECT account_id, repos FROM identity_token WHERE id = ?`, ids[i]).Scan(&account, &repos)
			})
		})
	})
	b.Run("impl=identify", func(b *testing.B) {
		benchLatency(b, func(i int) error {
			_, err := s.Identify(ctx, bearer(secrets[i]), peer, nil, "npm-a")
			return err
		})
	})
	b.Run("impl=identify-person", func(b *testing.B) {
		benchLatency(b, func(i int) error {
			c, err := s.Identify(ctx, bearer(people[i]), peer, nil, "npm-a")
			if err == nil && len(c.Groups) != 3 {
				err = fmt.Errorf("person consumer %+v, want three groups", c)
			}
			return err
		})
	})
	b.Run("impl=identify-basic", func(b *testing.B) {
		benchLatency(b, func(i int) error {
			_, err := s.Identify(ctx, core.PresentedCredential{Scheme: "basic", Secret: secrets[i]}, peer, nil, "npm-a")
			return err
		})
	})
	b.Run("impl=anonymous", func(b *testing.B) {
		benchLatency(b, func(int) error {
			_, err := s.Identify(ctx, core.PresentedCredential{Scheme: "none"}, peer, nil, "npm-a")
			return err
		})
	})
}

func benchLatency(b *testing.B, op func(i int) error) {
	took := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		t0 := time.Now()
		if err := op(i % benchTokens); err != nil {
			b.Fatal(err)
		}
		took[i] = time.Since(t0)
	}
	b.StopTimer()
	slices.Sort(took)
	us := func(d time.Duration) float64 { return float64(d) / float64(time.Microsecond) }
	b.ReportMetric(us(took[len(took)/2]), "p50-µs")
	b.ReportMetric(us(took[len(took)*95/100]), "p95-µs")
	b.ReportMetric(us(took[len(took)*99/100]), "p99-µs")
	b.ReportMetric(us(took[len(took)-1]), "max-µs")
}

// seedTokens writes 100 accounts and 10,000 tokens straight into the tables, in 4 transactions,
// and returns the token ids and secrets in one shuffled order.
func seedTokens(b *testing.B) (*Service, *store.DB, []string, []string) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: filepath.Join(b.TempDir(), "bench.db")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(rec.Close)
	s, err := New(ctx, db, rec, Config{Repos: []core.RepoID{"npm-a", "npm-b"}})
	if err != nil {
		b.Fatal(err)
	}
	ids := make([]string, benchTokens)
	secrets := make([]string, benchTokens)
	for i := range benchTokens {
		ids[i] = fmt.Sprintf("tok-%05d", i)
		secrets[i] = newSecret()
	}
	now := time.Now().UnixNano()
	const chunk = benchTokens / 4
	for start := 0; start < benchTokens; start += chunk {
		err := db.Write(ctx, func(tx store.Tx) error {
			for i := start; i < start+chunk; i++ {
				account := fmt.Sprintf("ci-%02d", i%100)
				if _, err := tx.Exec(`INSERT INTO identity_account (id, created_at) VALUES (?, ?) ON CONFLICT DO NOTHING`, account, now); err != nil {
					return err
				}
				hash := sha256.Sum256([]byte(secrets[i]))
				if _, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, created_at) VALUES (?, ?, ?, ?, ?)`,
					ids[i], account, hash[:], `["npm-a","npm-b"]`, now); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			b.Fatal(err)
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	r.Shuffle(benchTokens, func(i, j int) {
		ids[i], ids[j] = ids[j], ids[i]
		secrets[i], secrets[j] = secrets[j], secrets[i]
	})
	return s, db, ids, secrets
}

// seedPersonTokens writes 100 people, each with a provider link holding three groups, and
// 10,000 pull tokens of theirs that expire in a day, and returns the secrets in one shuffled
// order.
func seedPersonTokens(b *testing.B, db *store.DB) []string {
	ctx := context.Background()
	secrets := make([]string, benchTokens)
	now := time.Now()
	err := db.Write(ctx, func(tx store.Tx) error {
		for i := range benchTokens {
			person := fmt.Sprintf("dex1:p-%02d", i%100)
			if i < 100 {
				if _, err := tx.Exec(`INSERT INTO identity_account (id, kind, created_at) VALUES (?, 'user', ?)`, person, now.UnixNano()); err != nil {
					return err
				}
				if _, err := tx.Exec(`INSERT INTO identity_provider_link (issuer, subject, account_id, signed_in_at, groups, claim_roles)
					VALUES ('http://127.0.0.1:5556/dex', ?, ?, ?, '["dex1:devs","dex1:ops","dex1:all"]', '[]')`, person, person, now.UnixNano()); err != nil {
					return err
				}
			}
			secrets[i] = newSecret()
			hash := sha256.Sum256([]byte(secrets[i]))
			if _, err := tx.Exec(`INSERT INTO identity_token (id, account_id, hash, repos, purpose, created_at, expires_at) VALUES (?, ?, ?, ?, 'pull', ?, ?)`,
				fmt.Sprintf("ptok-%05d", i), person, hash[:], `["npm-a","npm-b"]`, now.UnixNano(), now.Add(24*time.Hour).UnixNano()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	r := rand.New(rand.NewPCG(3, 4))
	r.Shuffle(benchTokens, func(i, j int) { secrets[i], secrets[j] = secrets[j], secrets[i] })
	return secrets
}
