// SPDX-License-Identifier: AGPL-3.0-or-later

package core

import "time"

type FindingClass uint8 // Malware | Vulnerability

const (
	Malware FindingClass = iota + 1
	Vulnerability
)

type Severity uint8 // Unrated | Low | Medium | High | Critical

const (
	SeverityUnrated Severity = iota + 1
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

type Finding struct {
	ID, Summary, URL string // ID: "MAL-2026-4519", "GHSA-...", or a scanner finding id
	Aliases, FixedIn []string
	Class            FindingClass
	Severity         Severity
	Source           string     // origin and license of the record, for attribution
	Affected         VersionSet // the advisory's ranges (npm audit needs vulnerable_versions); empty for scan findings
}

// DataState says how much the findings for one version can be trusted to be complete.
type DataState uint8

const (
	Complete    DataState = iota + 1 // every enabled source answered from data within its allowed age
	Pending                          // an asynchronous source has not finished (image scan)
	Stale                            // source data is older than the configured maximum age
	Unavailable                      // source has never synced successfully
	Unparseable                      // this version, or a range that may cover it, could not be compared
)

// Findings holds what is known, even when State != Complete.
type VersionFindings struct {
	State    DataState
	Findings []Finding
}

type FindingSet struct {
	Gen       uint64            // findings generation the answer was read at
	AsOf      time.Time         // last successful sync of the source
	ByVersion []VersionFindings // parallel to the versions asked about
}

// VersionSet is the single representation of "these versions", used by advisories and by rules.
type VersionSet struct {
	All    bool
	Exact  []string
	Ranges []VersionRange // half-open [Introduced, Fixed) or closed [Introduced, LastAffected]
}

// VersionRange sets at most one of Fixed and LastAffected. Fixed means half-open
// [Introduced, Fixed); LastAffected means closed [Introduced, LastAffected].
// An empty Introduced means from the lowest version.
type VersionRange struct{ Introduced, Fixed, LastAffected string }

// Advisory is one range-level record as synced, keyed by package. Finding.Affected holds its ranges.
type Advisory struct {
	Package PackageRef
	Finding Finding
}
