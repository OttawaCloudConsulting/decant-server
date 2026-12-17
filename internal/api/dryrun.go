// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
)

// dryRunJSON is POST /api/v1/rules/dry-run's answer. Add or Delete is the proposed rule, an
// added one as PutRule would store it, with the proposal's own ID. Generation is that of the
// snapshot that the proposal read, and Since, in UTC, the start of the window.
type dryRunJSON struct {
	Add        *policy.RuleJSON `json:"add,omitempty"`
	Delete     *policy.RuleJSON `json:"delete,omitempty"`
	Generation uint64           `json:"generation"`
	Since      time.Time        `json:"since"`
	Complete   bool             `json:"complete"`
	Coverage   coverageJSON     `json:"coverage"`
	Versions   int              `json:"versions"`
	Changed    []changedJSON    `json:"changed"`
	Changes    []changeJSON     `json:"changes"`
	Skipped    []skippedJSON    `json:"skipped"`
}

// coverageJSON counts consumer-packages: those decided under both snapshots, of those that the
// rule's scope keeps.
type coverageJSON struct {
	Decided int `json:"decided"`
	Total   int `json:"total"`
}

// changedJSON counts the changes from one effect to another.
type changedJSON struct {
	Before   string `json:"before"`
	After    string `json:"after"`
	Versions int    `json:"versions"`
}

// changeJSON is one changed version, for one consumer through one credential. Before and After
// are explain's decisions for it.
type changeJSON struct {
	Consumer consumerJSON    `json:"consumer"`
	Repo     core.RepoID     `json:"repository"`
	Package  packageJSON     `json:"package"`
	Version  string          `json:"version"`
	Before   json.RawMessage `json:"before"`
	After    json.RawMessage `json:"after"`
}

// effectNames names each core.Effect as explain's decisions do.
var effectNames = [...]string{core.EffectAllow: "allow", core.EffectWarn: "warn", core.EffectBlock: "block"}

func dryRunOf(p policy.Proposal, run report.DryRun) (dryRunJSON, error) {
	rule := policy.RuleJSON(p.Rule)
	out := dryRunJSON{Generation: p.Current.Gen(), Since: run.Since.UTC(), Complete: run.Complete,
		Coverage: coverageJSON{run.Decided, run.Total}, Versions: run.Versions,
		Changed: []changedJSON{}, Changes: []changeJSON{}, Skipped: []skippedJSON{}}
	if p.Delete {
		out.Delete = &rule
	} else {
		out.Add = &rule
	}
	for _, c := range slices.SortedFunc(maps.Keys(run.Changed), func(a, b report.EffectChange) int {
		return cmp.Or(cmp.Compare(a.Before, b.Before), cmp.Compare(a.After, b.After))
	}) {
		out.Changed = append(out.Changed, changedJSON{effectNames[c.Before], effectNames[c.After], run.Changed[c]})
	}
	for _, c := range run.Changes {
		before, err := decisionJSON(c.Before)
		if err != nil {
			return dryRunJSON{}, err
		}
		after, err := decisionJSON(c.After)
		if err != nil {
			return dryRunJSON{}, err
		}
		out.Changes = append(out.Changes, changeJSON{
			Consumer: consumerJSON{ID: c.Consumer.ID, Kind: c.Consumer.Kind, Credential: c.Consumer.Credential, Groups: c.Consumer.Groups},
			Repo:     c.Repo, Package: packageJSON(c.Package), Version: c.Before.Version.Version, Before: before, After: after,
		})
	}
	for _, s := range run.Skipped {
		out.Skipped = append(out.Skipped, skippedJSON(s))
	}
	return out, nil
}
