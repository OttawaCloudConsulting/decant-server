// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import "time"

type Effect uint8 // EffectAllow | EffectWarn | EffectBlock

const (
	EffectAllow Effect = iota + 1
	EffectWarn
	EffectBlock
)

type Basis uint8

const (
	ByHardBlock  Basis = iota + 1 // finding in a hard-block class, or a BlockHard rule
	ByRule                        // an Allow or Block rule won under Precedence
	ByBaseline                    // severity against thresholds, or no findings at all
	ByUnverified                  // data was not Complete; the failure mode decided
)

// MatchOutcome is what happened to one matching rule. Overridden: an Allow rule beaten by the hard floor (3.4 step 1).
type MatchOutcome uint8 // Won | Lost | Overridden

const (
	Won MatchOutcome = iota + 1
	Lost
	Overridden
)

type RuleMatch struct {
	Rule    RuleID
	Action  Action
	Outcome MatchOutcome
	LostOn  Criterion // the Precedence criterion that ranked the winner above this rule; set only when Lost
}

type Decision struct {
	Version  VersionRef
	Effect   Effect
	Enforced bool // false in report-only mode: recorded, not applied
	Basis    Basis
	Reason   ReasonCode // stable code: "malware", "severity_high", "rule_block", "pass_through_stale", ...
	Rule     RuleID     // the deciding rule, when Basis is ByRule or a BlockHard rule
	Data     DataState
	Findings []Finding   // everything known about this version, whatever the effect
	Matched  []RuleMatch // trace: every rule that matched, and why each loser lost
}

// Withhold is the only question the pipeline and the adapters ask.
// An unset or unknown Effect is withheld, whatever Enforced says: it is not a decision.
func (d Decision) Withhold() bool {
	switch d.Effect {
	case EffectAllow, EffectWarn:
		return false
	case EffectBlock:
		return d.Enforced
	}
	return true
}

type PackageDecisions struct {
	Package     PackageRef
	PolicyGen   uint64
	FindingsGen uint64
	DataAsOf    time.Time
	Decisions   []Decision // parallel to the versions asked about
}
