// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"encoding/json"
	"expvar"
	"reflect"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestDecisionCounters(t *testing.T) {
	snapshot := func() map[string]map[string]int64 {
		t.Helper()
		var gw struct{ Decisions map[string]map[string]int64 }
		if err := json.Unmarshal([]byte(expvar.Get("gateway").String()), &gw); err != nil {
			t.Fatal(err)
		}
		return gw.Decisions
	}
	want := snapshot()
	for _, tc := range []struct {
		kind      audit.Kind
		effect    core.Effect
		enforced  bool
		reason    core.ReasonCode
		mode, key string
	}{
		{audit.ArtifactServed, core.EffectAllow, true, "pass_through_pending", "enforced", "allow.pass_through_pending"},
		{audit.ArtifactServed, core.EffectWarn, false, "pass_through_stale", "report_only", "warn.pass_through_stale"},
		{audit.ArtifactServed, core.EffectBlock, false, "rule_block", "report_only", "block.rule_block"},
		{audit.ArtifactRefused, core.EffectBlock, true, "rule_block", "enforced", "block.rule_block"},
		{audit.ArtifactRefused, core.EffectBlock, true, "unverified_pending", "enforced", "block.unverified_pending"},
		{audit.ArtifactServed, core.EffectAllow, true, "pass_through_private", "enforced", "allow.other"},
		{audit.ArtifactServed, core.EffectAllow, true, "secret", "enforced", "allow.other"},
		{audit.ArtifactRefused, core.EffectAllow, true, "cache_failed", "", ""},
		{audit.ArtifactRefused, core.EffectBlock, false, "integrity_mismatch", "", ""},
		{audit.BlobDenied, core.EffectBlock, true, "no_admitted_manifest", "", ""},
		{audit.AdvisoryFeedServed, core.EffectWarn, true, "severity_high", "", ""},
		{audit.MetadataFiltered, core.EffectBlock, true, "rule_block", "", ""},
	} {
		countDecision(audit.Event{Kind: tc.kind, Decision: audit.DecisionFacts{
			Effect: tc.effect, Enforced: tc.enforced, Reason: tc.reason, Rule: "private-rule",
		}})
		if tc.key != "" {
			want[tc.mode][tc.key]++
		}
		if got := snapshot(); !reflect.DeepEqual(got, want) {
			t.Fatalf("after %+v: got %v, want %v", tc, got, want)
		}
	}
}
