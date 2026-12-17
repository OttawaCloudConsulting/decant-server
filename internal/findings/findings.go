// SPDX-License-Identifier: AGPL-3.0-or-later

// Package findings holds the Source interface that policy reads findings through, and the
// registry of one Source per ecosystem.
package findings

import (
	"context"
	"sync"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type Source interface {
	// Lookup answers from local state only: no network I/O, no scanning. ByVersion is parallel
	// to vs, and every entry's Findings holds what is known whatever its State.
	Lookup(ctx context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error)
}

type BatchQuery struct {
	Package  core.PackageRef
	Versions []core.VersionRef
}

// BatchSource returns one result per query, in order, even for repeated package names.
type BatchSource interface {
	LookupBatch(ctx context.Context, qs []BatchQuery) ([]core.FindingSet, error)
}

// LookupBatch answers qs from s, using BatchSource when implemented.
func LookupBatch(ctx context.Context, s Source, qs []BatchQuery) ([]core.FindingSet, error) {
	if bs, ok := s.(BatchSource); ok {
		return bs.LookupBatch(ctx, qs)
	}
	out := make([]core.FindingSet, len(qs))
	for i, q := range qs {
		fs, err := s.Lookup(ctx, q.Package, q.Versions)
		if err != nil {
			return nil, err
		}
		out[i] = fs
	}
	return out, nil
}

var (
	mu      sync.RWMutex
	sources = map[core.Ecosystem]Source{}
)

// Register makes s the source for e, replacing any earlier one. cmd/decant calls it at wiring.
func Register(e core.Ecosystem, s Source) {
	mu.Lock()
	defer mu.Unlock()
	sources[e] = s
}

// For returns the source registered for e. An ecosystem with no source gets one that answers
// Complete and empty for every version.
func For(e core.Ecosystem) Source {
	mu.RLock()
	defer mu.RUnlock()
	if s, ok := sources[e]; ok {
		return s
	}
	return none{}
}

type none struct{}

func (none) Lookup(_ context.Context, _ core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	for i := range fs.ByVersion {
		fs.ByVersion[i].State = core.Complete
	}
	return fs, nil
}
