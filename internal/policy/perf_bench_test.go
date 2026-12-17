// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func BenchmarkPerfPolicy(b *testing.B) {
	ctx := context.Background()
	vs := make([]core.VersionRef, 0, 1000)
	for maj := 0; maj < 40; maj++ {
		for min := 0; min < 5; min++ {
			for pat := 0; pat < 5; pat++ {
				vs = append(vs, core.VersionRef{Version: fmt.Sprintf("%d.%d.%d", maj, min, pat)})
			}
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "vercmp", "testdata", "renovate-ranges.json"))
	if err != nil {
		b.Fatal(err)
	}
	var sets []core.VersionSet
	if err := json.Unmarshal(raw, &sets); err != nil {
		b.Fatal(err)
	}
	fifty := make([]string, 50)
	for i := range 50 {
		fifty[i] = vs[i*len(vs)/50].Version
	}

	b.Run("Decide/none_1000v", func(b *testing.B) {
		s, _, _ := newService(b, fakeFindings{})
		q := Query{Consumer: ciA, Repo: "npm-a", Package: core.PackageRef{Ecosystem: core.NPM, Name: "clean"}, Versions: vs}
		for b.Loop() {
			if _, err := s.Decide(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Decide/exact50_1000v", func(b *testing.B) {
		s, _, _ := newService(b, fakeFindings{})
		if _, err := s.PutRule(ctx, admin, rule(core.Block, exact("pkg-exact"), core.VersionSet{Exact: fifty}, everyone)); err != nil {
			b.Fatal(err)
		}
		q := Query{Consumer: ciA, Repo: "npm-a", Package: core.PackageRef{Ecosystem: core.NPM, Name: "pkg-exact"}, Versions: vs}
		for b.Loop() {
			if _, err := s.Decide(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Decide/ranges50_1000v", func(b *testing.B) {
		s, _, _ := newService(b, fakeFindings{})
		var allRanges []core.VersionRange
		for _, set := range sets {
			allRanges = append(allRanges, set.Ranges...)
		}
		if _, err := s.PutRule(ctx, admin, rule(core.Block, exact("pkg-ranges"), core.VersionSet{Ranges: allRanges}, everyone)); err != nil {
			b.Fatal(err)
		}
		q := Query{Consumer: ciA, Repo: "npm-a", Package: core.PackageRef{Ecosystem: core.NPM, Name: "pkg-ranges"}, Versions: vs}
		for b.Loop() {
			if _, err := s.Decide(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("Decide/exceptions333_1000v", func(b *testing.B) {
		s, _, _ := newService(b, fakeFindings{})
		for i := range 333 {
			person := core.Consumer{ID: core.ConsumerID(fmt.Sprintf("bench-%04d", i)), Kind: core.ConsumerUser}
			x, err := s.RequestException(ctx, person, ExceptionRequest{Repo: "npm-a", Package: "renovate",
				Versions: []string{fmt.Sprintf("0.0.%d", i)}, Reason: "bench", ExpiresIn: MaxExceptionLife})
			if err != nil {
				b.Fatal(err)
			}
			if _, err := s.ApproveException(ctx, admin, x.ID, 0, ""); err != nil {
				b.Fatal(err)
			}
		}
		q := Query{Consumer: ciA, Repo: "npm-a", Package: core.PackageRef{Ecosystem: core.NPM, Name: "renovate"}, Versions: vs}
		for b.Loop() {
			if _, err := s.Decide(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
	})
}
