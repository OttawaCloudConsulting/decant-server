// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestOCIDigestRules(t *testing.T) {
	ctx := t.Context()
	s, db, _ := newService(t, fakeFindings{})
	s.cfg.Repos["images"] = core.OCI
	a, b := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	image := core.PackageRef{Ecosystem: core.OCI, Name: "team/app"}
	r := blockRule(core.OCI, "images", exact(image.Name))
	for _, v := range []string{"latest", strings.ToUpper(a), a[:70], a + "0", "sha256:" + strings.Repeat("G", 64), "sha256:" + strings.Repeat("A", 64)} {
		r.Target.Versions = versions(b, v)
		if _, err := s.PutRule(ctx, admin, r); !errors.Is(err, ErrInvalid) {
			t.Errorf("rule for %q: %v, want ErrInvalid", v, err)
		}
		if _, err := s.RequestException(ctx, dave, ExceptionRequest{Repo: "images", Package: image.Name, Versions: []string{v}, Reason: "test"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("exception for %q: %v, want ErrInvalid", v, err)
		}
	}
	r.Target.Versions = core.VersionSet{Ranges: []core.VersionRange{{Introduced: a, Fixed: b}}}
	if _, err := s.PutRule(ctx, admin, r); !errors.Is(err, ErrInvalid) {
		t.Errorf("digest range: %v, want ErrInvalid", err)
	}
	r.Target.Versions = versions(a)
	stored, err := s.PutRule(ctx, admin, r)
	if err != nil {
		t.Fatal(err)
	}
	s, err = New(ctx, db, s.rec, s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	q := Query{Repo: "images", Package: image, Consumer: dave, Versions: []core.VersionRef{{Version: a, Digest: a}, {Version: a}, {Version: b}}}
	for _, v := range []core.VersionRef{{Version: "latest"}, {Version: b, Digest: a}} {
		bad := q
		bad.Versions = []core.VersionRef{v}
		if _, err := decide(t, s, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("decision for %+v: %v, want ErrInvalid", v, err)
		}
		if _, err := s.DecideMany(ctx, []Query{q, bad}); !errors.Is(err, ErrInvalid) {
			t.Errorf("batched decision for %+v: %v, want ErrInvalid", v, err)
		}
	}
	pd, err := decide(t, s, q)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range pd.Decisions[:2] {
		if !d.Withhold() || d.Rule != stored.ID {
			t.Errorf("digest %s: %+v, want block by %s", a, d, stored.ID)
		}
	}
	if pd.Decisions[2].Withhold() {
		t.Errorf("unrelated digest blocked: %+v", pd.Decisions[2])
	}
	x, err := s.RequestException(ctx, dave, ExceptionRequest{Repo: "images", Package: image.Name, Versions: []string{a}, Reason: "rollback"})
	if err != nil {
		t.Fatal(err)
	}
	x, err = s.ApproveException(ctx, sam, x.ID, 0, "approved")
	if err != nil {
		t.Fatal(err)
	}
	q2 := q
	q2.Consumer = ciA
	pds, err := s.DecideMany(ctx, []Query{q, q2})
	if err != nil {
		t.Fatal(err)
	}
	if got := pds[0].Decisions[0]; got.Withhold() || got.Rule != x.Rule || !pds[1].Decisions[0].Withhold() {
		t.Errorf("wrong exception scope: %+v", pds)
	}
}

func TestOCIScanDecisions(t *testing.T) {
	src := &fakeFindings{}
	s, _, _ := newService(t, src)
	s.cfg.Repos["images"] = core.OCI
	digest := "sha256:" + strings.Repeat("c", 64)
	image := core.PackageRef{Ecosystem: core.OCI, Name: "team/app"}
	for _, tc := range []struct {
		state      core.DataState
		findings   []core.Finding
		mode       core.FailureMode
		reportOnly bool
		reason     core.ReasonCode
		withhold   bool
	}{
		{core.Pending, nil, core.FailOpen, false, "pass_through_pending", false},
		{core.Pending, nil, core.FailClosed, false, "unverified_pending", true},
		{core.Unavailable, nil, core.FailClosed, false, "unverified_unavailable", true},
		{core.Complete, nil, core.FailClosed, false, "no_findings", false},
		{core.Complete, []core.Finding{high}, core.FailOpen, false, "severity_high", true},
		{core.Stale, []core.Finding{high}, core.FailOpen, false, "severity_high", true},
		{core.Stale, []core.Finding{high}, core.FailClosed, true, "severity_high", false},
	} {
		src.state, src.byVersion = tc.state, map[string][]core.Finding{digest: tc.findings}
		st := Defaults()
		st.FailureMode[core.OCI] = tc.mode
		st.ReportOnly["images"] = tc.reportOnly
		if err := s.PutSettings(t.Context(), admin, s.Current().Gen(), st); err != nil {
			t.Fatal(err)
		}
		d := decideOne(t, s, "images", image, digest)
		if d.Reason != tc.reason || d.Withhold() != tc.withhold || d.Data != tc.state || d.Enforced == tc.reportOnly {
			t.Errorf("scan %+v: decision %+v", tc, d)
		}
	}
}
