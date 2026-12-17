// SPDX-License-Identifier: AGPL-3.0-or-later

package report

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// DryRunWindow is how far back a dry-run looks (decision 11 of the sixth slice).
const DryRunWindow = 30 * 24 * time.Hour

// DryRunChanges is how many changes a dry-run lists.
const DryRunChanges = 100

// EffectChange is a version's effect before and after a proposed rule change.
type EffectChange struct{ Before, After core.Effect }

// Change is one version whose effect a proposed rule change changes, for one consumer through
// one credential.
type Change struct {
	Consumer      core.Consumer // Credential is the one that the version was pulled through
	Repo          core.RepoID
	Package       core.PackageRef
	Before, After core.Decision // each Decision.Version names the version
}

// DryRun is what one proposed rule change would change in the traffic of the DryRunWindow
// before the run.
type DryRun struct {
	Since time.Time
	// Total counts the consumer-packages that the proposed rule's scope keeps: a consumer-package
	// is one consumer's versions of one package in one repository, through one credential. Decided
	// counts those decided under both snapshots, and Versions their versions.
	Total, Decided, Versions int
	// Complete is false when the deadline stopped the walk before it decided every kept
	// consumer-package.
	Complete bool
	// Changed counts the decided versions whose effect differs, by effect before and after.
	Changed map[EffectChange]int
	// Changes are the first DryRunChanges of them, in the walk's order.
	Changes []Change
	// Skipped gives each reason that kept consumer-packages could not be decided, once, with how
	// many.
	Skipped []Skipped
}

// consumerPackage is what one DecideWith decides in a dry-run: one consumer's versions of one
// package in one repository, through one credential.
type consumerPackage struct {
	account audit.Account
	group
}

// DryRun decides p's rule change against the traffic of the DryRunWindow before now (decision
// 11 of the sixth slice): every version of audit's pulled rollup that was served or refused in
// the window, so deleting a block rule shows the versions that it refused. It keeps the
// consumer-packages whose consumer p's rule's scope matches, as Decide matches it, with
// identity's Consumer for each account and the row's credential, because an existing
// credential-scoped rule can make two tokens of one person decide differently. It decides each
// one with one DecideWith under the snapshot that p read and one under the snapshot that it
// proposes, at now, in the order of consumer kind, consumer, credential, repository and package.
// A consumer-package whose repository is no longer configured, or whose account does not exist,
// is skipped.
//
// When ctx's deadline passes during the walk, DryRun answers what it decided, with Complete
// false. When the rows or the accounts cannot be read, it answers the error, because no total
// exists yet. It writes nothing.
func (s *Service) DryRun(ctx context.Context, p policy.Proposal, now time.Time) (DryRun, error) {
	run := DryRun{Since: now.Add(-DryRunWindow), Changed: map[EffectChange]int{}}
	rows, err := audit.PulledIn(ctx, s.db, audit.Window{Since: run.Since})
	if err != nil {
		return DryRun{}, err
	}
	scope := p.Rule.Scope
	groups := map[consumerPackage][]core.VersionRef{}
	for _, r := range rows {
		// Only a group scope needs identity's answer to say no.
		if scope.Kind != core.ScopeGroup && !scope.Matches(core.Consumer{ID: r.Consumer.ID, Kind: r.Consumer.Kind, Credential: r.Credential}) {
			continue
		}
		k := consumerPackage{r.Consumer, group{r.Repo, r.Package, r.Credential}}
		groups[k] = append(groups[k], core.VersionRef{Version: r.Version, Digest: r.CoverageDigest})
	}

	consumers := map[audit.Account]core.Consumer{}
	missing := map[audit.Account]bool{}
	type skip struct{ entry, reason string }
	skipped := map[skip]int{}
	var kept []consumerPackage
	for _, k := range slices.SortedFunc(maps.Keys(groups), compareConsumerPackages) {
		c, ok := consumers[k.account]
		if !ok && !missing[k.account] {
			c, err = s.ids.Consumer(ctx, k.account.ID)
			switch {
			case errors.Is(err, identity.ErrNotFound):
				missing[k.account] = true
			case err != nil:
				return DryRun{}, ended(ctx, err)
			default:
				consumers[k.account] = c
			}
		}
		if missing[k.account] {
			skipped[skip{string(k.account.ID), fmt.Sprintf("account %q does not exist", k.account.ID)}]++
			continue
		}
		c.Credential = k.credential
		if !scope.Matches(c) {
			continue
		}
		if reason := s.unconfigured(k.repo, k.pkg.Ecosystem); reason != "" {
			skipped[skip{string(k.repo), reason}]++
			continue
		}
		kept = append(kept, k)
	}
	for _, sk := range slices.SortedFunc(maps.Keys(skipped), func(a, b skip) int {
		return cmp.Or(cmp.Compare(a.entry, b.entry), cmp.Compare(a.reason, b.reason))
	}) {
		run.Skipped = append(run.Skipped, Skipped{sk.entry, fmt.Sprintf("%s; consumer-packages not decided: %d", sk.reason, skipped[sk])})
	}

	run.Total, run.Complete = len(kept), true
	type cachedPkg struct {
		gen   uint64
		asOf  time.Time
		byVer map[core.VersionRef]core.VersionFindings
	}
	pkgCache := make(map[core.PackageRef]*cachedPkg)
	const dryRunChunk = 64
	for start := 0; start < len(kept); start += dryRunChunk {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				run.Complete = false
				break
			}
			return DryRun{}, err
		}
		chunk := kept[start:min(start+dryRunChunk, len(kept))]
		// Sort each consumer-package's versions and collect any (pkg, version) not yet fetched.
		chunkPkgs := map[core.PackageRef][]core.VersionRef{}
		chunkSeen := map[core.PackageRef]map[core.VersionRef]struct{}{}
		missing := map[core.PackageRef][]core.VersionRef{}
		missSeen := map[core.PackageRef]map[core.VersionRef]struct{}{}
		for _, k := range chunk {
			vs := groups[k]
			slices.SortFunc(vs, func(a, b core.VersionRef) int { return cmp.Compare(a.Version, b.Version) })
			// OCI and Helm findings derive AsOf from the oldest scan across the requested
			// digests, so sharing one lookup across credentials can mark clean credentials stale.
			if k.pkg.Ecosystem == core.OCI || k.pkg.Ecosystem == core.Helm {
				continue
			}
			pc := pkgCache[k.pkg]
			cseen := chunkSeen[k.pkg]
			if cseen == nil {
				cseen = map[core.VersionRef]struct{}{}
				chunkSeen[k.pkg] = cseen
			}
			for _, v := range vs {
				if _, ok := cseen[v]; !ok {
					cseen[v] = struct{}{}
					chunkPkgs[k.pkg] = append(chunkPkgs[k.pkg], v)
				}
				if pc != nil {
					if _, ok := pc.byVer[v]; ok {
						continue
					}
				}
				seen := missSeen[k.pkg]
				if seen == nil {
					seen = map[core.VersionRef]struct{}{}
					missSeen[k.pkg] = seen
				}
				if _, ok := seen[v]; !ok {
					seen[v] = struct{}{}
					missing[k.pkg] = append(missing[k.pkg], v)
				}
			}
		}
		if len(missing) > 0 {
			byEco := map[core.Ecosystem][]findings.BatchQuery{}
			for _, pkg := range slices.SortedFunc(maps.Keys(missing), func(a, b core.PackageRef) int {
				return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name))
			}) {
				byEco[pkg.Ecosystem] = append(byEco[pkg.Ecosystem], findings.BatchQuery{Package: pkg, Versions: missing[pkg]})
			}
			deadlineHit := false
			var refetchByEco map[core.Ecosystem][]findings.BatchQuery
			for _, eco := range slices.Sorted(maps.Keys(byEco)) {
				bqs := byEco[eco]
				fss, err := s.pol.LookupFindings(ctx, eco, bqs)
				if err != nil {
					if errors.Is(ctx.Err(), context.DeadlineExceeded) {
						run.Complete = false
						deadlineHit = true
						break
					}
					return DryRun{}, fmt.Errorf("policy: findings for %s: %w", eco, err)
				}
				for i, bq := range bqs {
					fs := fss[i]
					if len(fs.ByVersion) != len(bq.Versions) {
						return DryRun{}, fmt.Errorf("policy: findings for %s answered %d versions of %d", bq.Package.Name, len(fs.ByVersion), len(bq.Versions))
					}
					pc := pkgCache[bq.Package]
					if pc == nil {
						pc = &cachedPkg{gen: fs.Gen, asOf: fs.AsOf, byVer: make(map[core.VersionRef]core.VersionFindings, len(bq.Versions))}
						pkgCache[bq.Package] = pc
						for j, v := range bq.Versions {
							pc.byVer[v] = fs.ByVersion[j]
						}
					} else if pc.gen != fs.Gen || !pc.asOf.Equal(fs.AsOf) {
						// Findings generation changed between chunks; never mix old and new versions.
						allVs := chunkPkgs[bq.Package]
						if len(allVs) == len(bq.Versions) {
							pc = &cachedPkg{gen: fs.Gen, asOf: fs.AsOf, byVer: make(map[core.VersionRef]core.VersionFindings, len(bq.Versions))}
							pkgCache[bq.Package] = pc
							for j, v := range bq.Versions {
								pc.byVer[v] = fs.ByVersion[j]
							}
						} else {
							delete(pkgCache, bq.Package)
							if refetchByEco == nil {
								refetchByEco = map[core.Ecosystem][]findings.BatchQuery{}
							}
							refetchByEco[eco] = append(refetchByEco[eco], findings.BatchQuery{Package: bq.Package, Versions: allVs})
						}
					} else {
						for j, v := range bq.Versions {
							pc.byVer[v] = fs.ByVersion[j]
						}
					}
				}
			}
			if !deadlineHit && len(refetchByEco) > 0 {
				for _, eco := range slices.Sorted(maps.Keys(refetchByEco)) {
					bqs := refetchByEco[eco]
					fss, err := s.pol.LookupFindings(ctx, eco, bqs)
					if err != nil {
						if errors.Is(ctx.Err(), context.DeadlineExceeded) {
							run.Complete = false
							deadlineHit = true
							break
						}
						return DryRun{}, fmt.Errorf("policy: findings for %s: %w", eco, err)
					}
					for i, bq := range bqs {
						fs := fss[i]
						if len(fs.ByVersion) != len(bq.Versions) {
							return DryRun{}, fmt.Errorf("policy: findings for %s answered %d versions of %d", bq.Package.Name, len(fs.ByVersion), len(bq.Versions))
						}
						pc := &cachedPkg{gen: fs.Gen, asOf: fs.AsOf, byVer: make(map[core.VersionRef]core.VersionFindings, len(bq.Versions))}
						pkgCache[bq.Package] = pc
						for j, v := range bq.Versions {
							pc.byVer[v] = fs.ByVersion[j]
						}
					}
				}
			}
			if deadlineHit {
				break
			}
		}
		var byVer []core.VersionFindings
		for _, k := range chunk {
			if err := ctx.Err(); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					run.Complete = false
					return run, nil
				}
				return DryRun{}, err
			}
			c := consumers[k.account]
			c.Credential = k.credential
			vs := groups[k]
			var fs core.FindingSet
			if k.pkg.Ecosystem == core.OCI || k.pkg.Ecosystem == core.Helm {
				fss, err := s.pol.LookupFindings(ctx, k.pkg.Ecosystem, []findings.BatchQuery{{Package: k.pkg, Versions: vs}})
				if err != nil {
					if errors.Is(ctx.Err(), context.DeadlineExceeded) {
						run.Complete = false
						return run, nil
					}
					return DryRun{}, fmt.Errorf("policy: findings for %s: %w", k.pkg.Name, err)
				}
				fs = fss[0]
			} else {
				pc := pkgCache[k.pkg]
				byVer = byVer[:0]
				for _, v := range vs {
					byVer = append(byVer, pc.byVer[v])
				}
				fs = core.FindingSet{Gen: pc.gen, AsOf: pc.asOf, ByVersion: byVer}
			}
			q := policy.Query{Consumer: c, Repo: k.repo, Package: k.pkg, Versions: vs, At: now}
			before, err := s.pol.DecideWithFindings(p.Current, q, fs)
			if err != nil {
				return DryRun{}, err
			}
			if ruleMatchesTarget(p.Rule.Target, k.repo, k.pkg) {
				after, err := s.pol.DecideWithFindings(p.Next, q, fs)
				if err != nil {
					return DryRun{}, err
				}
				for i, b := range before.Decisions {
					a := after.Decisions[i]
					if a.Effect == b.Effect {
						continue
					}
					run.Changed[EffectChange{b.Effect, a.Effect}]++
					if len(run.Changes) < DryRunChanges {
						run.Changes = append(run.Changes, Change{Consumer: c, Repo: k.repo, Package: k.pkg, Before: b, After: a})
					}
				}
			}
			run.Decided++
			run.Versions += len(vs)
		}
	}
	return run, nil
}

func ruleMatchesTarget(t core.Target, repo core.RepoID, pkg core.PackageRef) bool {
	if t.Ecosystem != "" && t.Ecosystem != pkg.Ecosystem {
		return false
	}
	if t.Repo != "" && t.Repo != repo {
		return false
	}
	switch t.Name.Kind {
	case core.NameExact:
		return pkg.Name == t.Name.Value
	case core.NamePrefix:
		return strings.HasPrefix(pkg.Name, t.Name.Value)
	default:
		return true
	}
}

func compareConsumerPackages(a, b consumerPackage) int {
	return cmp.Or(cmp.Compare(a.account.Kind, b.account.Kind), cmp.Compare(a.account.ID, b.account.ID),
		cmp.Compare(a.credential, b.credential), cmp.Compare(a.repo, b.repo),
		cmp.Compare(a.pkg.Ecosystem, b.pkg.Ecosystem), cmp.Compare(a.pkg.Name, b.pkg.Name))
}
