// SPDX-License-Identifier: AGPL-3.0-or-later

// Package report answers phase 3's views on read (decision 12 of the sixth slice): a person's
// pulled versions, the check of an uploaded lockfile or SBOM, the dashboards, and the dry-run of
// a rule change. It stores nothing.
package report

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// PulledWindow is how far back the pulled view looks (decision 7 of the sixth slice).
const PulledWindow = 30 * 24 * time.Hour

// Service answers the views. It holds no state of its own.
type Service struct {
	db    *store.DB
	ids   *identity.Service
	pol   *policy.Service
	repos map[core.RepoID]core.Ecosystem
}

// New returns the views over db, deciding with pol for the consumers that ids resolves. repos
// maps each configured repository to its ecosystem.
func New(db *store.DB, ids *identity.Service, pol *policy.Service, repos map[core.RepoID]core.Ecosystem) *Service {
	return &Service{db: db, ids: ids, pol: pol, repos: repos}
}

// Version is one package version, decided now for the report's consumer.
type Version struct {
	Repo     core.RepoID
	Package  core.PackageRef
	Decision core.Decision // Decision.Version names the version
	// Credential is the token that pulled the version, in the pulled view. It is empty in a
	// check, and for the anonymous consumer.
	Credential core.CredentialID
	// FirstAt, LastServedAt and Served are the pulled view's history of the version through
	// Credential, and zero in a check.
	FirstAt, LastServedAt time.Time
	Served                int64
	// Entries is where a checked file names the version, in the file's order.
	Entries []string
}

// Severity is the highest severity of v's findings, or 0 when it has none, as an audit event's
// top severity is.
func (v Version) Severity() core.Severity {
	var top core.Severity
	for _, f := range v.Decision.Findings {
		top = max(top, f.Severity)
	}
	return top
}

// Skipped is an entry that the report could not decide, and why.
type Skipped struct {
	Entry, Reason string
}

// Report is one consumer's versions, highest severity first, and the entries that it skipped.
type Report struct {
	Consumer core.Consumer
	Versions []Version
	Skipped  []Skipped
}

// group is the versions that one Decide decides: one package in one repository, for one
// credential.
type group struct {
	repo       core.RepoID
	pkg        core.PackageRef
	credential core.CredentialID
}

// Pulled reports every version that account's own credentials were served in the PulledWindow
// before now, from audit_pulled through audit.PulledBy, decided together against one policy
// snapshot. The consumer is identity's Consumer for account, with the groups of a
// person's last provider sign-in, and with each row's credential, because a credential-scoped
// rule can make two tokens of one person decide differently. A row whose repository is no longer
// configured, or no longer of its ecosystem, is skipped.
func (s *Service) Pulled(ctx context.Context, account core.ConsumerID, now time.Time) (Report, error) {
	c, err := s.ids.Consumer(ctx, account)
	if err != nil {
		return Report{}, err
	}
	rows, err := audit.PulledBy(ctx, s.db, audit.Account{ID: c.ID, Kind: c.Kind}, audit.Window{Since: now.Add(-PulledWindow)})
	if err != nil {
		return Report{}, err
	}
	rep := Report{Consumer: c}
	groups := map[group][]audit.Pulled{}
	for _, p := range rows {
		if reason := s.unconfigured(p.Repo, p.Package.Ecosystem); reason != "" {
			rep.Skipped = append(rep.Skipped, Skipped{fmt.Sprintf("%s %s %s", p.Repo, p.Package.Name, p.Version), reason})
			continue
		}
		g := group{p.Repo, p.Package, p.Credential}
		groups[g] = append(groups[g], p)
	}
	ordered := sortedGroups(groups)
	queries := make([]policy.Query, len(ordered))
	for i, g := range ordered {
		ps := groups[g]
		vs := make([]core.VersionRef, len(ps))
		for j, p := range ps {
			vs[j] = core.VersionRef{Version: p.Version, Digest: p.CoverageDigest}
		}
		consumer := c
		consumer.Credential = g.credential
		queries[i] = policy.Query{Consumer: consumer, Repo: g.repo, Package: g.pkg, Versions: vs}
	}
	pds, err := s.pol.DecideMany(ctx, queries)
	if err != nil {
		return Report{}, err
	}
	for i, g := range ordered {
		ps := groups[g]
		ds := pds[i].Decisions
		for j, p := range ps {
			rep.Versions = append(rep.Versions, Version{Repo: g.repo, Package: g.pkg, Decision: ds[j], Credential: g.credential,
				FirstAt: p.FirstAt, LastServedAt: p.LastServedAt, Served: p.Served})
		}
	}
	sortVersions(rep.Versions)
	return rep, nil
}

// Check decides every entry of f for account, as explain does: identity's Consumer with no
// credential. repos are the repositories that the request names, each configured, and each
// entry is decided in the one of its ecosystem. An entry whose ecosystem has none of them, or
// more than one, is skipped, and so is a name that no package of its ecosystem can have. Names
// are put in their ecosystem's normalized form, and each package's versions are decided with one
// Decide. The check writes nothing.
func (s *Service) Check(ctx context.Context, account core.ConsumerID, f lockfile.File, repos []core.RepoID) (Report, error) {
	c, err := s.ids.Consumer(ctx, account)
	if err != nil {
		return Report{}, err
	}
	named := map[core.Ecosystem][]core.RepoID{}
	for _, r := range repos {
		eco := s.repos[r]
		if !slices.Contains(named[eco], r) {
			named[eco] = append(named[eco], r)
		}
	}
	rep := Report{Consumer: c}
	for _, sk := range f.Skipped {
		rep.Skipped = append(rep.Skipped, Skipped{sk.Where, sk.Reason})
	}
	type version struct {
		g group
		v string
	}
	entries := map[version][]string{}
	groups := map[group][]string{}
	for _, e := range f.Entries {
		in := named[e.Ecosystem]
		switch len(in) {
		case 0:
			rep.Skipped = append(rep.Skipped, Skipped{e.Where, fmt.Sprintf("no repository= names a %s repository", e.Ecosystem)})
			continue
		case 1:
		default:
			rep.Skipped = append(rep.Skipped, Skipped{e.Where, fmt.Sprintf("repository= names %d %s repositories, %v; name one", len(in), e.Ecosystem, in)})
			continue
		}
		name := e.Ecosystem.NormalizeName(e.Name)
		if err := policy.CheckName(e.Ecosystem, name); err != nil {
			rep.Skipped = append(rep.Skipped, Skipped{e.Where, strings.TrimPrefix(err.Error(), policy.ErrInvalid.Error()+": ")})
			continue
		}
		g := group{repo: in[0], pkg: core.PackageRef{Ecosystem: e.Ecosystem, Name: name}}
		k := version{g, e.Version}
		if _, seen := entries[k]; !seen {
			groups[g] = append(groups[g], e.Version)
		}
		entries[k] = append(entries[k], e.Where)
	}
	ordered := sortedGroups(groups)
	queries := make([]policy.Query, len(ordered))
	for i, g := range ordered {
		vs := groups[g]
		refs := make([]core.VersionRef, len(vs))
		for j, v := range vs {
			refs[j] = core.VersionRef{Version: v}
		}
		queries[i] = policy.Query{Consumer: c, Repo: g.repo, Package: g.pkg, Versions: refs}
	}
	pds, err := s.pol.DecideMany(ctx, queries)
	if err != nil {
		return Report{}, err
	}
	rep.Versions = make([]Version, 0, len(entries))
	for i, g := range ordered {
		for _, d := range pds[i].Decisions {
			rep.Versions = append(rep.Versions, Version{Repo: g.repo, Package: g.pkg, Decision: d, Entries: entries[version{g, d.Version.Version}]})
		}
	}
	sortVersions(rep.Versions)
	return rep, nil
}

// unconfigured says why repo cannot decide a package of eco, or is empty when it can.
func (s *Service) unconfigured(repo core.RepoID, eco core.Ecosystem) string {
	switch got, ok := s.repos[repo]; {
	case !ok:
		return fmt.Sprintf("repository %s is no longer configured", repo)
	case got != eco:
		return fmt.Sprintf("repository %s is now a %s repository, not %s", repo, got, eco)
	}
	return ""
}

func sortedGroups[V any](m map[group]V) []group {
	return slices.SortedFunc(maps.Keys(m), func(a, b group) int {
		return cmp.Or(cmp.Compare(a.repo, b.repo), cmp.Compare(a.pkg.Ecosystem, b.pkg.Ecosystem),
			cmp.Compare(a.pkg.Name, b.pkg.Name), cmp.Compare(a.credential, b.credential))
	})
}

// sortVersions orders vs by severity, highest first, then by repository, package, version and
// credential.
func sortVersions(vs []Version) {
	slices.SortStableFunc(vs, func(a, b Version) int {
		return cmp.Or(cmp.Compare(b.Severity(), a.Severity()), cmp.Compare(a.Repo, b.Repo),
			cmp.Compare(a.Package.Ecosystem, b.Package.Ecosystem), cmp.Compare(a.Package.Name, b.Package.Name),
			cmp.Compare(a.Decision.Version.Version, b.Decision.Version.Version), cmp.Compare(a.Credential, b.Credential))
	})
}
