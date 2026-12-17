// SPDX-License-Identifier: AGPL-3.0-or-later

package findings

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

type scanResults map[string]core.VersionFindings

func (r scanResults) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	out := core.FindingSet{Gen: 7, AsOf: time.Unix(100, 0)}
	seen := map[string]bool{}
	for _, v := range vs {
		if p.Ecosystem != "oci" || v.Digest == "" || v.Version != v.Digest || seen[v.Digest] {
			return core.FindingSet{}, fmt.Errorf("unexpected scanner request %v %v", p, vs)
		}
		seen[v.Digest] = true
		vf, ok := r[v.Digest]
		if !ok {
			vf.State = core.Pending
		}
		out.ByVersion = append(out.ByVersion, vf)
	}
	return out, nil
}

func TestCoverage(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "coverage.db")
	writes := 0
	scans := scanResults{}
	open := func() (*Coverage, *store.DB) {
		db, err := store.Open(ctx, store.Config{Path: path, OnWrite: func(time.Duration) { writes++ }})
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewCoverage(ctx, db, scans)
		if err != nil {
			t.Fatal(err)
		}
		return c, db
	}
	c, db := open()
	digest := func(d string) string { return "sha256:" + strings.Repeat(d, 64) }
	index, a, b, chart, empty := digest("a"), digest("1"), digest("2"), digest("b"), digest("c")
	if err := c.Track(ctx, index, []string{b, a, a}, false); err != nil {
		t.Fatal(err)
	}
	before := writes
	if err := c.Track(ctx, index, []string{a, b}, false); err != nil || writes != before {
		t.Fatalf("tracking the same set made %d writes: %v", writes-before, err)
	}
	if err := c.Track(ctx, index, []string{a}, false); err == nil {
		t.Fatal("replaced the children of an immutable index")
	}
	if err := c.Track(ctx, chart, []string{a, b}, true); err != nil {
		t.Fatal(err)
	}
	if err := c.Track(ctx, empty, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	c, db = open()
	defer db.Close()

	low := core.Finding{ID: "V-1", Class: core.Vulnerability, Severity: core.SeverityLow}
	high := core.Finding{ID: low.ID, Class: low.Class, Severity: core.SeverityHigh}
	bad := core.Finding{ID: "MAL-1", Class: core.Malware}
	scans[a] = core.VersionFindings{State: core.Complete, Findings: []core.Finding{low}}
	lookup := func(eco core.Ecosystem, vs ...core.VersionRef) []core.VersionFindings {
		t.Helper()
		got, err := c.Lookup(ctx, core.PackageRef{Ecosystem: eco, Name: "example"}, vs)
		if err != nil || len(got.ByVersion) != len(vs) || got.Gen != 7 || got.AsOf.Unix() != 100 {
			t.Fatalf("lookup %+v: %+v, %v", vs, got, err)
		}
		return got.ByVersion
	}
	check := func(got core.VersionFindings, state core.DataState, want ...core.Finding) {
		t.Helper()
		if got.State != state || !slices.EqualFunc(got.Findings, want, func(a, b core.Finding) bool {
			return a.ID == b.ID && a.Class == b.Class && a.Severity == b.Severity
		}) {
			t.Errorf("got %+v, want state %v and %+v", got, state, want)
		}
	}
	img := core.VersionRef{Version: index}
	out := lookup("oci", img, core.VersionRef{Version: a}, core.VersionRef{Digest: b}, img)
	check(out[0], core.Pending, low)
	check(out[1], core.Complete, low)
	check(out[2], core.Pending)
	check(out[3], core.Pending, low)
	scans[b] = core.VersionFindings{State: core.Stale, Findings: []core.Finding{high, bad}}
	check(lookup("oci", img)[0], core.Stale, high, bad)
	out = lookup("helm", core.VersionRef{Version: "1.2.3", Digest: chart}, core.VersionRef{Version: "1.2.3"}, core.VersionRef{Digest: empty})
	check(out[0], core.Unavailable, high, bad)
	check(out[1], core.Unavailable)
	check(out[2], core.Complete)
	scans[b] = core.VersionFindings{State: core.Complete}
	check(lookup("oci", img)[0], core.Complete, low)
}
