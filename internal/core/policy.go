// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import "time"

// Block can lose to a rule that ranks higher under Precedence. BlockHard cannot lose to anything.
type Action uint8 // Allow | Block | BlockHard

const (
	Allow Action = iota + 1
	Block
	BlockHard
)

type NameMatchKind uint8

const (
	NameAny NameMatchKind = iota + 1
	NameExact
	NamePrefix
)

type NameMatch struct {
	Kind  NameMatchKind
	Value string // empty for NameAny
}

type Target struct {
	Ecosystem Ecosystem  // empty: all
	Repo      RepoID     // empty: all
	Name      NameMatch  // Any | Exact("lodash") | Prefix("@acme/")
	Versions  VersionSet // All, or exact versions, or ranges
}

type Rule struct {
	ID               RuleID
	Target           Target
	Scope            Scope
	Action           Action
	Reason           string
	Author           ActorID
	Origin           string    // "manual" or "exception:<id>"
	Created, Expires time.Time // zero Expires: never. Checked against the request clock, so expiry needs no job
}

// Criterion orders ordinary rules against each other. There is no "hard block"
// criterion: hard blocks are decided before rules are ordered (see 3.4).
type Criterion uint8 // MoreSpecificTarget | NarrowerScope | BlockOverAllow | NewerRule

const (
	MoreSpecificTarget Criterion = iota + 1
	NarrowerScope
	BlockOverAllow
	NewerRule
)

type Precedence [4]Criterion // must be a permutation; validated on write

type Thresholds struct {
	BlockAt Severity // lowest severity that blocks; zero: none does
	WarnAt  Severity // lowest severity that warns; zero: none does
	// UnratedAs is the severity an Unrated finding counts as when compared with BlockAt
	// and WarnAt. Its zero value means unrated findings never reach a threshold.
	UnratedAs Severity
}

type FailureMode uint8

const (
	FailOpen FailureMode = iota + 1
	FailClosed
)

type Settings struct {
	HardBlockClasses []FindingClass           // default {Malware}
	Thresholds       map[Ecosystem]Thresholds // BlockAt, WarnAt, and how Unrated is treated
	Precedence       Precedence
	FailureMode      map[Ecosystem]FailureMode   // FailOpen | FailClosed; empty key is the default
	MaxDataAge       map[Ecosystem]time.Duration // past this age a source's data is stale; empty key is the default
	ReportOnly       map[RepoID]bool
}
