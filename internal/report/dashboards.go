// SPDX-License-Identifier: AGPL-3.0-or-later

package report

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// The dashboards (decision 10 of the sixth slice) are computed on every read, and nothing is
// cached. Blocks and fail-open events come from audit's daily rollup and its two partial indexes,
// the advisory impact from audit's pulled rollup and each package's findings now, and exception
// turnaround from policy's exception list.

// DashboardDays is how many UTC days each dashboard covers: the day that holds now, and the days
// before it.
const DashboardDays = 30

// LatestEvents is how many of the latest enforced blocks, or fail-open events, a dashboard lists.
const LatestEvents = 100

// DashboardWindow is the DashboardDays whole UTC days whose last one holds now: from midnight
// UTC 29 days before now's day, up to the midnight after it. Whole days keep the daily counts,
// the latest events and every recount on one window.
func DashboardWindow(now time.Time) audit.Window {
	until := now.UTC().Truncate(24 * time.Hour).Add(24 * time.Hour)
	return audit.Window{Since: until.AddDate(0, 0, -DashboardDays), Until: until}
}

// BlockCount is one day's blocks with one reason and one top severity.
type BlockCount struct {
	Reason core.ReasonCode
	// Severity is the top severity of the version's findings, or 0 when it had none.
	Severity core.Severity
	// Enforced counts enforced blocks, effect block and enforced. ReportOnly counts report-only
	// would-blocks, effect block and not enforced, which were served.
	Enforced, ReportOnly int64
}

// ReasonCount is one day's fail-open events with one reason.
type ReasonCount struct {
	Reason core.ReasonCode
	Events int64
}

// Day is one UTC day of a dashboard, with its counts.
type Day[C any] struct {
	Day    time.Time // midnight UTC
	Counts []C
}

// Blocks is the blocks dashboard.
type Blocks struct {
	audit.Window
	// Days are the window's DashboardDays, oldest first. Each day's counts sort by reason, then
	// by severity, highest first.
	Days []Day[BlockCount]
	// Latest are the window's latest enforced blocks, newest first, at most LatestEvents.
	Latest []audit.Event
}

// FailOpen is the fail-open dashboard: the events that stale or unavailable data let through.
type FailOpen struct {
	audit.Window
	// Days are the window's DashboardDays, oldest first, each day's counts by reason.
	Days []Day[ReasonCount]
	// Latest are the window's latest fail-open events, newest first, at most LatestEvents.
	Latest []audit.Event
}

// Blocks counts, for each day of the window that holds now, the enforced blocks and report-only
// would-blocks by reason and top severity, from audit's daily rollup, and lists the latest
// enforced blocks. A block is a decision's effect and enforcement, never an event kind: an
// artifact_refused event after an allow, a fill failure, is not a block, and a report-only
// would-block is an artifact_served event. A version hidden from metadata is not counted.
func (s *Service) Blocks(ctx context.Context, now time.Time) (Blocks, error) {
	w := DashboardWindow(now)
	rows, err := audit.DailyCounts(ctx, s.db, w)
	if err != nil {
		return Blocks{}, err
	}
	out := Blocks{Window: w, Days: days[BlockCount](w)}
	for _, r := range rows {
		if r.Effect != core.EffectBlock {
			continue
		}
		d := &out.Days[dayOf(w, r.Day)]
		i := slices.IndexFunc(d.Counts, func(c BlockCount) bool { return c.Reason == r.Reason && c.Severity == r.TopSeverity })
		if i < 0 {
			i = len(d.Counts)
			d.Counts = append(d.Counts, BlockCount{Reason: r.Reason, Severity: r.TopSeverity})
		}
		if r.Enforced {
			d.Counts[i].Enforced += r.Events
		} else {
			d.Counts[i].ReportOnly += r.Events
		}
	}
	for _, d := range out.Days {
		slices.SortFunc(d.Counts, func(a, b BlockCount) int {
			return cmp.Or(cmp.Compare(a.Reason, b.Reason), cmp.Compare(b.Severity, a.Severity))
		})
	}
	if out.Latest, err = audit.LatestRefused(ctx, s.db, w, LatestEvents); err != nil {
		return Blocks{}, err
	}
	return out, nil
}

// FailOpen counts, for each day of the window that holds now, the fail-open events by reason,
// from audit's daily rollup, and lists the latest ones. A fail-open event is a decision on data
// that was not complete, basis unverified, with an effect other than block. One with effect
// block failed closed, and the blocks dashboard counts it.
func (s *Service) FailOpen(ctx context.Context, now time.Time) (FailOpen, error) {
	w := DashboardWindow(now)
	rows, err := audit.DailyCounts(ctx, s.db, w)
	if err != nil {
		return FailOpen{}, err
	}
	out := FailOpen{Window: w, Days: days[ReasonCount](w)}
	for _, r := range rows {
		if r.Basis != core.ByUnverified || r.Effect == core.EffectBlock {
			continue
		}
		d := &out.Days[dayOf(w, r.Day)]
		i := slices.IndexFunc(d.Counts, func(c ReasonCount) bool { return c.Reason == r.Reason })
		if i < 0 {
			i = len(d.Counts)
			d.Counts = append(d.Counts, ReasonCount{Reason: r.Reason})
		}
		d.Counts[i].Events += r.Events
	}
	for _, d := range out.Days {
		slices.SortFunc(d.Counts, func(a, b ReasonCount) int { return cmp.Compare(a.Reason, b.Reason) })
	}
	if out.Latest, err = audit.LatestFailOpen(ctx, s.db, w, LatestEvents); err != nil {
		return FailOpen{}, err
	}
	return out, nil
}

// days returns the window's days, oldest first, with no counts.
func days[C any](w audit.Window) []Day[C] {
	out := make([]Day[C], DashboardDays)
	for i := range out {
		out[i].Day = w.Since.AddDate(0, 0, i)
	}
	return out
}

// dayOf is the index in the window's days of day, a midnight UTC that DailyCounts read for w.
func dayOf(w audit.Window, day time.Time) int {
	return int(day.Sub(w.Since) / (24 * time.Hour))
}

// Impact is the advisory impact: the versions in use, by the top severity of their findings now.
type Impact struct {
	audit.Window
	// Versions counts the distinct versions, by ecosystem, package and version, that any
	// consumer was served in the window, through any repository.
	Versions int
	// Severities counts those versions by the top severity of their findings now, at the index
	// of the severity, and at 0 those with no finding.
	Severities [core.SeverityCritical + 1]int
	// Incomplete counts those versions whose findings data is not complete now, so that their
	// findings may be missing some.
	Incomplete int
}

// Impact counts each version served in the window once, using the latest findings.
func (s *Service) Impact(ctx context.Context, now time.Time) (Impact, error) {
	w := DashboardWindow(now)
	rows, err := audit.ServedVersions(ctx, s.db, w)
	if err != nil {
		return Impact{}, err
	}
	versions := map[core.PackageRef][]core.VersionRef{}
	for _, r := range rows {
		versions[r.Package] = append(versions[r.Package], core.VersionRef{Version: r.Version, Digest: r.CoverageDigest})
	}
	out := Impact{Window: w, Versions: len(rows)}
	byEco := map[core.Ecosystem][]findings.BatchQuery{}
	for _, pkg := range slices.SortedFunc(maps.Keys(versions), func(a, b core.PackageRef) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name))
	}) {
		byEco[pkg.Ecosystem] = append(byEco[pkg.Ecosystem], findings.BatchQuery{Package: pkg, Versions: versions[pkg]})
	}
	for _, eco := range slices.Sorted(maps.Keys(byEco)) {
		fss, err := findings.LookupBatch(ctx, findings.For(eco), byEco[eco])
		if err != nil {
			return Impact{}, ended(ctx, fmt.Errorf("report: findings of %s: %w", eco, err))
		}
		for _, fs := range fss {
			for _, vf := range fs.ByVersion {
				var top core.Severity
				for _, f := range vf.Findings {
					top = max(top, f.Severity)
				}
				out.Severities[top]++
				if vf.State != core.Complete {
					out.Incomplete++
				}
			}
		}
	}
	return out, nil
}

// Turnaround is the exception dashboard.
type Turnaround struct {
	audit.Window
	// States counts the exceptions requested in the window by their state now.
	States map[policy.ExceptionState]int
	// Decided counts those of them that someone approved or denied. Median and Slowest are their
	// times from request to decision, and zero when none was decided. With an even count, the
	// median is the mean of the two middle times.
	Decided         int
	Median, Slowest time.Duration
	// Waiting counts every request that nobody has decided, however long ago it was made, and
	// LongestWait is how long the oldest of them has waited at now.
	Waiting     int
	LongestWait time.Duration
}

// Exceptions reads policy's exception list and counts the exceptions requested in the window
// that holds now, with their turnaround, and every request that still waits for a decision.
func (s *Service) Exceptions(ctx context.Context, now time.Time) (Turnaround, error) {
	w := DashboardWindow(now)
	xs, err := s.pol.Exceptions(ctx, "", "")
	if err != nil {
		return Turnaround{}, ended(ctx, err)
	}
	out := Turnaround{Window: w, States: map[policy.ExceptionState]int{}}
	var times []time.Duration
	for _, x := range xs {
		if x.State == policy.ExceptionRequested {
			out.Waiting++
			out.LongestWait = max(out.LongestWait, now.Sub(x.RequestedAt))
		}
		if x.RequestedAt.Before(w.Since) || !x.RequestedAt.Before(w.Until) {
			continue
		}
		out.States[x.State]++
		if !x.DecidedAt.IsZero() {
			times = append(times, x.DecidedAt.Sub(x.RequestedAt))
		}
	}
	if out.Decided = len(times); out.Decided > 0 {
		slices.Sort(times)
		n := len(times)
		out.Median, out.Slowest = times[n/2], times[n-1]
		if n%2 == 0 {
			out.Median = (times[n/2-1] + times[n/2]) / 2
		}
	}
	return out, nil
}

// ended wraps err with ctx's error when ctx has ended, so that a read past its deadline is
// errors.Is context.DeadlineExceeded whatever the source returned.
func ended(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil && !errors.Is(err, cerr) {
		return fmt.Errorf("%w: %w", cerr, err)
	}
	return err
}
