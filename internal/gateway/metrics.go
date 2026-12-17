// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"context"
	"encoding/json"
	"expvar"
	"net/http"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// The gateway map in expvar counts requests and the Decide calls they made, per process.
// Together with store's reads and cmd/decant's upstream_fetches, the change in each across one
// request is that request's cost. integrity_mismatches counts upstream files that failed
// verification, which an operator alerts on. limited_consumer and limited_source count the
// package requests that each rate-limit bucket refused, and a request that both refused counts
// in both.
var requests, decideCalls, integrityMismatches, limitedConsumer, limitedSource expvar.Int
var enforced, reportOnly expvar.Map

func init() {
	m := expvar.NewMap("gateway")
	m.Set("requests", &requests)
	m.Set("decide_calls", &decideCalls)
	m.Set("integrity_mismatches", &integrityMismatches)
	m.Set("limited_consumer", &limitedConsumer)
	m.Set("limited_source", &limitedSource)
	decisions := new(expvar.Map)
	decisions.Set("enforced", &enforced)
	decisions.Set("report_only", &reportOnly)
	m.Set("decisions", decisions)
}

func countDecision(ev audit.Event) {
	d := ev.Decision
	expectedKind := audit.ArtifactServed
	var effect string
	switch d.Effect {
	case core.EffectAllow:
		effect = "allow"
	case core.EffectWarn:
		effect = "warn"
	case core.EffectBlock:
		effect = "block"
		if d.Enforced {
			expectedKind = audit.ArtifactRefused
		}
	default:
		return
	}
	if ev.Kind != expectedKind {
		return
	}
	counts := &enforced
	if !d.Enforced {
		counts = &reportOnly
	}
	counts.Add(effect+"."+decisionReason(d.Reason), 1)
}

func decisionReason(reason core.ReasonCode) string {
	switch reason {
	case "no_findings", "below_threshold", "malware", "vulnerability",
		"rule_allow", "rule_block", "rule_block_hard",
		"severity_unrated", "severity_low", "severity_medium", "severity_high", "severity_critical",
		"pass_through_pending", "pass_through_stale", "pass_through_unavailable", "pass_through_unparseable",
		"unverified_pending", "unverified_stale", "unverified_unavailable", "unverified_unparseable":
		return string(reason)
	}
	return "other"
}

// CacheMetrics keeps the catalog scan off /debug/vars, which probes use to measure SQL reads.
func CacheMetrics(c *cache.Cache) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		stats, err := c.Stats(ctx)
		if err != nil {
			http.Error(w, "cache statistics unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(stats)
	}
}
