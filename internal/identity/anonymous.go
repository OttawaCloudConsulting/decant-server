// SPDX-License-Identifier: AGPL-3.0-or-later

package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// AnonymousAccess is whether a repository admits clients that send no credential, and the
// source ranges it admits them from. A repository that does not admit them has no ranges.
type AnonymousAccess struct {
	Enabled bool           `json:"enabled"`
	Ranges  []netip.Prefix `json:"ranges"`
}

// defaultRanges are the private IPv4 ranges of RFC 1918, which a repository admits when anonymous
// access is enabled with no ranges named. Loopback and IPv6 ranges are never defaults.
var defaultRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// stored validates a and returns it as it is stored: with the RFC 1918 ranges when it is
// enabled with none named, and otherwise with its ranges masked, sorted and without duplicates.
func (a AnonymousAccess) stored() (AnonymousAccess, error) {
	switch {
	case !a.Enabled && len(a.Ranges) > 0:
		return AnonymousAccess{}, fmt.Errorf("%w: ranges apply only when anonymous access is enabled", ErrInvalid)
	case !a.Enabled:
		return AnonymousAccess{Ranges: []netip.Prefix{}}, nil
	case a.Ranges == nil:
		return AnonymousAccess{Enabled: true, Ranges: slices.Clone(defaultRanges)}, nil
	case len(a.Ranges) == 0:
		return AnonymousAccess{}, fmt.Errorf("%w: anonymous access needs at least one range; leave ranges out for the RFC 1918 ranges", ErrInvalid)
	}
	ranges := make([]netip.Prefix, len(a.Ranges))
	for i, p := range a.Ranges {
		if !p.IsValid() {
			return AnonymousAccess{}, fmt.Errorf("%w: ranges[%d] is not an address prefix", ErrInvalid, i)
		}
		ranges[i] = p.Masked()
	}
	slices.SortFunc(ranges, netip.Prefix.Compare)
	return AnonymousAccess{Enabled: true, Ranges: slices.Compact(ranges)}, nil
}

// AnonymousAccess returns repo's anonymous access.
func (s *Service) AnonymousAccess(ctx context.Context, repo core.RepoID) (AnonymousAccess, error) {
	if !slices.Contains(s.repos, repo) {
		return AnonymousAccess{}, fmt.Errorf("repository %q %w", repo, ErrNotFound)
	}
	ranges, err := s.anonymousRanges(ctx, repo)
	if err != nil {
		return AnonymousAccess{}, err
	}
	if ranges == nil {
		return AnonymousAccess{Ranges: []netip.Prefix{}}, nil
	}
	return AnonymousAccess{Enabled: true, Ranges: ranges}, nil
}

// SetAnonymousAccess sets repo's anonymous access and returns it as stored. Disabling deletes
// the repository's row. A change writes one AnonymousAccessChanged event inside its
// transaction, and a change that leaves the access as it was writes nothing.
func (s *Service) SetAnonymousAccess(ctx context.Context, by Actor, repo core.RepoID, a AnonymousAccess) (AnonymousAccess, error) {
	if !slices.Contains(s.repos, repo) {
		return AnonymousAccess{}, fmt.Errorf("repository %q %w", repo, ErrNotFound)
	}
	a, err := a.stored()
	if err != nil {
		return AnonymousAccess{}, err
	}
	ranges, err := json.Marshal(a.Ranges)
	if err != nil {
		return AnonymousAccess{}, err
	}
	detail, err := json.Marshal(a)
	if err != nil {
		return AnonymousAccess{}, err
	}
	now := time.Now().UTC()
	err = s.db.Write(ctx, func(tx store.Tx) error {
		var res sql.Result
		var err error
		if a.Enabled {
			res, err = tx.Exec(`INSERT INTO identity_anonymous (repo, ranges, changed_at) VALUES (?, ?, ?)
				ON CONFLICT (repo) DO UPDATE SET ranges = excluded.ranges, changed_at = excluded.changed_at
				WHERE identity_anonymous.ranges <> excluded.ranges`, string(repo), string(ranges), now.UnixNano())
		} else {
			res, err = tx.Exec(`DELETE FROM identity_anonymous WHERE repo = ?`, string(repo))
		}
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return s.rec.RecordTx(tx, audit.Event{Kind: audit.AnonymousAccessChanged, Actor: by.ID, Source: by.Source, Repo: repo, At: now, Detail: detail})
	})
	if err != nil {
		return AnonymousAccess{}, err
	}
	return a, nil
}

// anonymous identifies a request that sent no credential. It is the anonymous consumer only
// when repo admits anonymous consumers and the request's source is in one of repo's ranges.
// An unresolved source, the zero Addr, is in no range. A request whose X-Forwarded-For was
// ignored is never admitted, because the peer that sent it is a proxy missing from the trusted
// proxies, and every client behind it would share its address.
func (s *Service) anonymous(ctx context.Context, repo core.RepoID, source netip.Addr, ignored bool) (core.Consumer, error) {
	if ignored {
		return core.Consumer{}, ErrUnauthenticated
	}
	ranges, err := s.anonymousRanges(ctx, repo)
	if err != nil {
		return core.Consumer{}, err
	}
	if !slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(source) }) {
		return core.Consumer{}, ErrUnauthenticated
	}
	return core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous, Source: source}, nil
}

// anonymousRanges returns the ranges that repo admits anonymous consumers from, or nil when it
// admits none.
func (s *Service) anonymousRanges(ctx context.Context, repo core.RepoID) ([]netip.Prefix, error) {
	var doc string
	err := s.db.Read(ctx, func(tx store.Tx) error {
		return tx.QueryRow(`SELECT ranges FROM identity_anonymous WHERE repo = ?`, string(repo)).Scan(&doc)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("identity: anonymous access of %s: %w", repo, err)
	}
	var ranges []netip.Prefix
	if err := json.Unmarshal([]byte(doc), &ranges); err != nil {
		return nil, fmt.Errorf("identity: anonymous access of %s: %w", repo, err)
	}
	return ranges, nil
}
