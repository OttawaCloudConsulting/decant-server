// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"os"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: seedhistory NEW_DATABASE")
	}
	f, err := os.OpenFile(os.Args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(err)
	check(f.Close())
	ctx := context.Background()
	db, err := store.Open(ctx, store.Config{Path: os.Args[1]})
	check(err)
	defer db.Close()
	w, err := audit.New(ctx, db, audit.Config{})
	check(err)
	defer w.Close()
	noon := time.Now().UTC().Truncate(24 * time.Hour).Add(12*time.Hour + 123456788*time.Nanosecond)
	for _, r := range []struct {
		days         int
		user         core.ConsumerID
		pkg, request string
		kind         audit.Kind
	}{
		{46, "developer2", "former", "old-only", audit.ArtifactServed},
		{40, "developer", "lodash", "old-serve", audit.ArtifactServed},
		{20, "developer", "lodash", "refusal", audit.ArtifactRefused},
		{12, "developer", "lodash", "recent-serve", audit.ArtifactServed},
		{8, "developer", "debug", "another-serve", audit.ArtifactServed},
		{4, "security-analyst", "lodash", "foreign-serve", audit.ArtifactServed},
	} {
		facts := audit.DecisionFacts{Effect: core.EffectAllow, Enforced: true, Basis: core.ByBaseline, Reason: "no_findings"}
		if r.kind == audit.ArtifactRefused {
			facts = audit.DecisionFacts{Effect: core.EffectBlock, Enforced: true, Basis: core.ByRule, Reason: "rule_block", Rule: "example"}
		}
		_, err := w.Record(ctx, audit.Event{
			At: noon.AddDate(0, 0, -r.days), Kind: r.kind, RequestID: r.request, Repo: "npm-public",
			Consumer: core.Consumer{ID: r.user, Kind: core.ConsumerUser, Credential: "test-" + core.CredentialID(r.user)},
			Package:  core.PackageRef{Ecosystem: core.NPM, Name: r.pkg}, Version: "4.17.21", Decision: facts,
		})
		check(err)
	}
}
