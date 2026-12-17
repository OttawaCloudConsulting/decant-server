// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
)

// The dashboards' JSON. Every role from Viewer up reads them, so no field names a consumer, a
// credential or an address. Audit dashboards cover 30 UTC days from since up to until.

type CacheReader interface {
	Stats(context.Context) (cache.Stats, error)
}

// HitRate is the fraction of completed downloads served from cache, null before the first.
type cacheJSON struct {
	cache.Stats
	HitRate *float64 `json:"hit_rate"`
}

func cacheOf(s cache.Stats) cacheJSON {
	out := cacheJSON{Stats: s}
	if total := s.Hits + s.Misses; total > 0 {
		rate := float64(s.Hits) / float64(total)
		out.HitRate = &rate
	}
	return out
}

type windowJSON struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
}

func windowOf(w audit.Window) windowJSON { return windowJSON{w.Since, w.Until} }

// dayFormat writes a dashboard's day, a UTC date.
const dayFormat = "2006-01-02"

// blocksJSON is GET /api/v1/dashboards/blocks. Enforced and ReportOnly total the days.
type blocksJSON struct {
	windowJSON
	Enforced   int64          `json:"enforced"`
	ReportOnly int64          `json:"report_only"`
	Days       []blockDayJSON `json:"days"`
	Latest     []latestJSON   `json:"latest"`
}

type blockDayJSON struct {
	Day        string           `json:"day"`
	Enforced   int64            `json:"enforced"`
	ReportOnly int64            `json:"report_only"`
	By         []blockCountJSON `json:"by"`
}

type blockCountJSON struct {
	Reason     core.ReasonCode `json:"reason"`
	Severity   string          `json:"severity"`
	Enforced   int64           `json:"enforced"`
	ReportOnly int64           `json:"report_only"`
}

// failOpenJSON is GET /api/v1/dashboards/fail-open. Events totals the days.
type failOpenJSON struct {
	windowJSON
	Events int64             `json:"events"`
	Days   []failOpenDayJSON `json:"days"`
	Latest []latestJSON      `json:"latest"`
}

type failOpenDayJSON struct {
	Day    string            `json:"day"`
	Events int64             `json:"events"`
	By     []reasonCountJSON `json:"by"`
}

type reasonCountJSON struct {
	Reason core.ReasonCode `json:"reason"`
	Events int64           `json:"events"`
}

// latestJSON is one of a dashboard's latest events: the time in UTC, repository, package,
// version, reason, top severity and request ID, and never the consumer.
type latestJSON struct {
	At        time.Time       `json:"at"`
	Repo      core.RepoID     `json:"repository"`
	Package   packageJSON     `json:"package"`
	Version   string          `json:"version"`
	Reason    core.ReasonCode `json:"reason"`
	Severity  string          `json:"severity"`
	RequestID string          `json:"request_id"`
}

// impactJSON is GET /api/v1/dashboards/impact. Severities counts the versions in use at each of
// the six severities of a view, zeros included, so they add up to Versions.
type impactJSON struct {
	windowJSON
	Versions   int            `json:"versions"`
	Severities map[string]int `json:"severities"`
	Incomplete int            `json:"incomplete"`
}

// turnaroundJSON is GET /api/v1/dashboards/exceptions. The durations are Go durations, as an
// exception's expires_in is, and each is left out when it counts nothing.
type turnaroundJSON struct {
	windowJSON
	Total   int                `json:"total"`
	States  exceptionStateJSON `json:"states"`
	Decided int                `json:"decided"`
	Median  string             `json:"median_turnaround,omitzero"`
	Slowest string             `json:"slowest_turnaround,omitzero"`
	Waiting int                `json:"waiting"`
	Longest string             `json:"longest_wait,omitzero"`
}

type exceptionStateJSON struct {
	Requested int `json:"requested"`
	Approved  int `json:"approved"`
	Denied    int `json:"denied"`
	Revoked   int `json:"revoked"`
	Expired   int `json:"expired"`
}

func blocksOf(b report.Blocks) blocksJSON {
	out := blocksJSON{windowJSON: windowOf(b.Window), Days: make([]blockDayJSON, len(b.Days)), Latest: latestOf(b.Latest)}
	for i, d := range b.Days {
		day := blockDayJSON{Day: d.Day.Format(dayFormat), By: make([]blockCountJSON, len(d.Counts))}
		for j, c := range d.Counts {
			day.By[j] = blockCountJSON{c.Reason, severityNames[c.Severity], c.Enforced, c.ReportOnly}
			day.Enforced += c.Enforced
			day.ReportOnly += c.ReportOnly
		}
		out.Enforced += day.Enforced
		out.ReportOnly += day.ReportOnly
		out.Days[i] = day
	}
	return out
}

func failOpenOf(f report.FailOpen) failOpenJSON {
	out := failOpenJSON{windowJSON: windowOf(f.Window), Days: make([]failOpenDayJSON, len(f.Days)), Latest: latestOf(f.Latest)}
	for i, d := range f.Days {
		day := failOpenDayJSON{Day: d.Day.Format(dayFormat), By: make([]reasonCountJSON, len(d.Counts))}
		for j, c := range d.Counts {
			day.By[j] = reasonCountJSON(c)
			day.Events += c.Events
		}
		out.Events += day.Events
		out.Days[i] = day
	}
	return out
}

func latestOf(evs []audit.Event) []latestJSON {
	out := make([]latestJSON, len(evs))
	for i, ev := range evs {
		out[i] = latestJSON{At: ev.At.UTC(), Repo: ev.Repo, Package: packageJSON(ev.Package), Version: ev.Version,
			Reason: ev.Decision.Reason, Severity: severityNames[ev.Decision.TopSeverity], RequestID: ev.RequestID}
	}
	return out
}

func impactOf(i report.Impact) impactJSON {
	out := impactJSON{windowJSON: windowOf(i.Window), Versions: i.Versions, Severities: map[string]int{}, Incomplete: i.Incomplete}
	for sev, name := range severityNames {
		out.Severities[name] = i.Severities[sev]
	}
	return out
}

func turnaroundOf(t report.Turnaround) turnaroundJSON {
	s := t.States
	out := turnaroundJSON{windowJSON: windowOf(t.Window), Decided: t.Decided, Waiting: t.Waiting,
		States: exceptionStateJSON{s[policy.ExceptionRequested], s[policy.ExceptionApproved], s[policy.ExceptionDenied],
			s[policy.ExceptionRevoked], s[policy.ExceptionExpired]}}
	for _, n := range s {
		out.Total += n
	}
	if t.Decided > 0 {
		out.Median, out.Slowest = t.Median.String(), t.Slowest.String()
	}
	if t.Waiting > 0 {
		out.Longest = t.LongestWait.String()
	}
	return out
}
