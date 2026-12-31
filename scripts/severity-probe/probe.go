// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Row describes one severity acceptance fixture and its expected outcomes.
type Row struct {
	Label              string   // "low", "medium", "high", "critical", "unrated", "malware"
	Package            string   // real spelling for client commands
	NormPackage        string   // normalized spelling used by Decant rules/audit
	Version            string   // vulnerable version
	CleanVersion       string   // clean counterpart version (empty for malware)
	Advisories         []string // advisory IDs that must be present (including Unrated twins)
	TopSeverity        string   // "low", "medium", "high", "critical", "unrated" (or "" for malware)
	Effect             string   // "allow", "warn", "block"
	Reason             string   // "no_findings", "severity_medium", "severity_high", "severity_critical", "malware", etc.
	Withheld           bool     // true if blocked/withheld from listings and direct download
	WithheldAtMetadata bool     // true when client resolves from metadata and fails at metadata_filtered before requesting the artifact
	Unrated            bool
	Malware            bool
}

type labeledRunner interface {
	ClientLabel() string
}

// EcosystemRunner abstracts package-client operations so Go, Cargo, RubyGems, and Composer
// share the exact same probe engine.
type EcosystemRunner interface {
	Name() string
	Rows() []Row
	// PullVersion runs the real client against an empty cache to download pkg@version.
	PullVersion(ctx context.Context, cfg ProbeConfig, pkg, version string) (stdoutStderr string, exitCode int, err error)
	// ListVersions runs the real client to list available versions of pkg through Decant.
	ListVersions(ctx context.Context, cfg ProbeConfig, pkg string) (versions []string, raw string, err error)
	// DirectURL returns the direct artifact URL under cfg.GatewayURL + "/" + cfg.Repo.
	DirectURL(cfg ProbeConfig, pkg, version string) string
}

// AuthApplier is optionally implemented by an EcosystemRunner whose direct HTTP requests
// do not use HTTP Basic authentication (e.g. Cargo sends a raw Authorization token).
type AuthApplier interface {
	ApplyDirectAuth(req *http.Request, token string)
}

// ListingResolver is optionally implemented by an EcosystemRunner whose real client resolves
// versions from a filtered metadata listing, so pulling a withheld version fails on metadata
// (producing metadata_filtered rather than artifact_refused) while Step 5 proves the 403.
type ListingResolver interface {
	WithheldPullChecksMetadata() bool
}

// ProbeConfig holds connection and execution settings for a probe run.
type ProbeConfig struct {
	GatewayURL  string
	Repo        string
	PullToken   string
	SkipUnrated bool
	SkipMalware bool
	SkipDrupal  bool
	ComposerBin string
	Rows        map[string]bool
	Timeout     time.Duration
	HTTPClient  *http.Client
}

// DecisionInfo summarizes Decant's live decision for a single package version.
type DecisionInfo struct {
	Version    string
	Effect     string
	Enforced   bool
	Withhold   bool
	Reason     string
	Data       string
	FindingIDs []string
	TopSev     string
	HasMalware bool
}

// AuditEventRecord holds the fields checked from Decant's audit trail.
type AuditEventRecord struct {
	Seq         int64  // monotonic order (SQLite rowid or event index)
	ID          string // UUIDv7 event ID
	RequestID   string
	Kind        string
	Repo        string
	Ecosystem   string
	Package     string
	Version     string
	Effect      string // "allow", "warn", "block"
	Enforced    bool
	Reason      string
	FindingIDs  []string
	TopSeverity string
	Detail      json.RawMessage
}

// MetadataDetail matches internal/audit.MetadataDetail JSON shape.
type MetadataDetail struct {
	Listed        int `json:"listed"`
	Withheld      int `json:"withheld"`
	PassedThrough int `json:"passed_through"`
	Groups        []struct {
		Facts struct {
			Effect     int      `json:"effect"`
			Enforced   bool     `json:"enforced"`
			Reason     string   `json:"reason"`
			FindingIDs []string `json:"finding_ids"`
		} `json:"facts"`
		Versions []string `json:"versions"`
	} `json:"groups"`
}

// Inspector reads live decisions and past audit events from Desktop or Server.
type Inspector interface {
	LastAuditMark(ctx context.Context) (string, error)
	EventsSince(ctx context.Context, mark string) ([]AuditEventRecord, error)
	LookupRequest(ctx context.Context, requestID string) ([]AuditEventRecord, error)
	CheckDecision(ctx context.Context, repo, ecosystem, pkg, version string) (DecisionInfo, error)
}

// RowResult holds the outcome of probing one severity row.
type RowResult struct {
	Row     Row
	OK      bool
	Summary string
	Errors  []string
}

var runners = map[string]EcosystemRunner{}

func registerRunner(r EcosystemRunner) {
	runners[r.Name()] = r
}

func runnerFor(name string) (EcosystemRunner, error) {
	r, ok := runners[strings.ToLower(name)]
	if !ok {
		return nil, fmt.Errorf("unsupported ecosystem %q", name)
	}
	return r, nil
}

func runnersFor(name, client string) ([]EcosystemRunner, error) {
	switch strings.ToLower(name) {
	case "rubygems":
		switch strings.ToLower(strings.TrimSpace(client)) {
		case "", "both":
			return []EcosystemRunner{rubyGemsRunner{client: "bundle"}, rubyGemsRunner{client: "gem"}}, nil
		case "bundle":
			return []EcosystemRunner{rubyGemsRunner{client: "bundle"}}, nil
		case "gem":
			return []EcosystemRunner{rubyGemsRunner{client: "gem"}}, nil
		default:
			return nil, fmt.Errorf("unsupported rubygems -client %q (want both, bundle, or gem)", client)
		}
	default:
		r, err := runnerFor(name)
		if err != nil {
			return nil, err
		}
		return []EcosystemRunner{r}, nil
	}
}

// RunProbe executes all selected rows of eco against ins and returns one result per row.
func RunProbe(ctx context.Context, eco EcosystemRunner, ins Inspector, cfg ProbeConfig) []RowResult {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Minute
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: cfg.Timeout}
	}
	var results []RowResult
	for _, row := range eco.Rows() {
		if cfg.SkipUnrated && row.Unrated {
			continue
		}
		if cfg.SkipMalware && row.Malware {
			continue
		}
		if cfg.SkipDrupal && row.NormPackage == "drupal/core" {
			continue
		}
		if len(cfg.Rows) > 0 && !cfg.Rows[strings.ToLower(row.Label)] {
			continue
		}
		results = append(results, probeRow(ctx, eco, ins, cfg, row))
	}
	return results
}

func probeRow(ctx context.Context, eco EcosystemRunner, ins Inspector, cfg ProbeConfig, row Row) RowResult {
	res := RowResult{Row: row}
	fail := func(format string, args ...any) {
		res.Errors = append(res.Errors, fmt.Sprintf(format, args...))
	}

	stepCtx := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, cfg.Timeout)
	}

	// 1. Clean counterpart version (proves failure is Decant's decision, not broken setup).
	if row.CleanVersion != "" {
		mark, err := ins.LastAuditMark(ctx)
		if err != nil {
			fail("clean mark: %v", err)
		} else {
			sctx, cancel := stepCtx()
			out, code, err := eco.PullVersion(sctx, cfg, row.Package, row.CleanVersion)
			cancel()
			if err != nil || code != 0 {
				fail("clean pull %s@%s failed (exit %d, err %v): %s", row.Package, row.CleanVersion, code, err, trimSnippet(out))
			} else {
				evs, err := ins.EventsSince(ctx, mark)
				if err != nil {
					fail("clean audit read: %v", err)
				} else if ev, ok := findArtifactEvent(evs, cfg.Repo, row.NormPackage, row.CleanVersion, "artifact_served"); !ok {
					fail("clean pull %s@%s missing artifact_served event", row.NormPackage, row.CleanVersion)
				} else if len(ev.FindingIDs) != 0 || ev.Effect != "allow" {
					fail("clean pull %s@%s unexpected decision: effect=%s findings=%v", row.NormPackage, row.CleanVersion, ev.Effect, ev.FindingIDs)
				}
			}
		}
	}

	// 2. Check live decision via Desktop check route or Server explain API.
	dec, err := ins.CheckDecision(ctx, cfg.Repo, eco.Name(), row.NormPackage, row.Version)
	if err != nil {
		fail("decision check: %v", err)
	} else {
		if dec.Data != "complete" {
			fail("decision data=%q, want complete", dec.Data)
		}
		if dec.Effect != row.Effect {
			fail("decision effect=%q, want %q", dec.Effect, row.Effect)
		}
		if !dec.Enforced {
			fail("decision enforced=false, want true")
		}
		if dec.Withhold != row.Withheld {
			fail("decision withhold=%v, want %v", dec.Withhold, row.Withheld)
		}
		for _, wantID := range row.Advisories {
			if !slices.Contains(dec.FindingIDs, wantID) {
				fail("decision findings %v missing %q", dec.FindingIDs, wantID)
			}
		}
		if row.Malware && !dec.HasMalware {
			fail("decision missing malware finding class")
		}
		if !row.Malware && row.TopSeverity != "" && dec.TopSev != row.TopSeverity {
			fail("decision top severity=%q, want %q", dec.TopSev, row.TopSeverity)
		}
	}

	// 3. Version listing check + metadata_filtered audit event for withheld versions.
	listMark, err := ins.LastAuditMark(ctx)
	if err != nil {
		fail("list mark: %v", err)
	} else {
		sctx, cancel := stepCtx()
		versions, raw, err := eco.ListVersions(sctx, cfg, row.Package)
		cancel()
		if err != nil {
			fail("list versions %s: %v (%s)", row.Package, err, trimSnippet(raw))
		} else {
			listed := slices.Contains(versions, row.Version)
			if row.Withheld && listed {
				fail("version %s still listed in version list", row.Version)
			}
			if !row.Withheld && !listed {
				fail("allowed version %s missing from version list", row.Version)
			}
			if row.Withheld {
				evs, err := ins.EventsSince(ctx, listMark)
				if err != nil {
					fail("list audit read: %v", err)
				} else if !hasMetadataFiltered(evs, cfg.Repo, row.NormPackage, row.Version, row.Reason) {
					fail("missing metadata_filtered audit event naming %s with reason %s", row.Version, row.Reason)
				}
			}
		}
	}

	// 4. Real-client pull of vulnerable version with empty cache.
	pullMark, err := ins.LastAuditMark(ctx)
	if err != nil {
		fail("pull mark: %v", err)
	} else {
		sctx, cancel := stepCtx()
		out, code, err := eco.PullVersion(sctx, cfg, row.Package, row.Version)
		cancel()
		if row.Withheld {
			if code == 0 && err == nil {
				fail("client pull of withheld %s@%s succeeded unexpectedly", row.Package, row.Version)
			}
		} else {
			if err != nil || code != 0 {
				fail("client pull of allowed %s@%s failed (exit %d, err %v): %s", row.Package, row.Version, code, err, trimSnippet(out))
			}
		}
		evs, err := ins.EventsSince(ctx, pullMark)
		if err != nil {
			fail("pull audit read: %v", err)
		} else if row.Withheld && row.WithheldAtMetadata {
			if _, served := findArtifactEvent(evs, cfg.Repo, row.NormPackage, row.Version, "artifact_served"); served {
				fail("client pull unexpectedly served withheld %s@%s", row.NormPackage, row.Version)
			}
			if !hasMetadataFiltered(evs, cfg.Repo, row.NormPackage, row.Version, row.Reason) {
				fail("client pull of withheld %s@%s missing metadata_filtered event with reason %s", row.NormPackage, row.Version, row.Reason)
			}
		} else {
			wantKind := "artifact_served"
			if row.Withheld {
				wantKind = "artifact_refused"
			}
			ev, ok := findArtifactEvent(evs, cfg.Repo, row.NormPackage, row.Version, wantKind)
			if ok {
				checkArtifactEvent(fail, "client pull", ev, row)
			} else if lr, isLR := eco.(ListingResolver); row.Withheld && isLR && lr.WithheldPullChecksMetadata() {
				if !hasMetadataFilteredMatch(evs, cfg.Repo, row.NormPackage, row.Version, row.Reason, row.Advisories) {
					fail("client pull missing metadata_filtered audit event for %s@%s (reason=%s advisories=%v)",
						row.NormPackage, row.Version, row.Reason, row.Advisories)
				}
			} else {
				fail("client pull missing %s audit event for %s@%s", wantKind, row.NormPackage, row.Version)
			}
		}
	}

	// 5. Direct request for the artifact file + Request lookup verification.
	directMark, err := ins.LastAuditMark(ctx)
	var directReqID string
	if err != nil {
		fail("direct mark: %v", err)
	} else {
		directURL := eco.DirectURL(cfg, row.Package, row.Version)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, directURL, nil)
		if err != nil {
			fail("direct request build: %v", err)
		} else {
			if cfg.PullToken != "" {
				if applier, ok := eco.(AuthApplier); ok {
					applier.ApplyDirectAuth(req, cfg.PullToken)
				} else {
					req.SetBasicAuth("__token__", cfg.PullToken)
				}
			}
			resp, err := cfg.HTTPClient.Do(req)
			if err != nil {
				fail("direct GET %s: %v", directURL, err)
			} else {
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
				resp.Body.Close()
				directReqID = resp.Header.Get("X-Request-Id")
				wantStatus := http.StatusOK
				if row.Withheld {
					wantStatus = http.StatusForbidden
				}
				if resp.StatusCode != wantStatus {
					fail("direct GET %s status=%d, want %d (body: %q)", directURL, resp.StatusCode, wantStatus, trimSnippet(string(bodyBytes)))
				}
				if row.Withheld && resp.StatusCode == http.StatusForbidden {
					body := string(bodyBytes)
					for _, needle := range []string{row.NormPackage, row.Version, row.Reason, directReqID} {
						if needle != "" && !strings.Contains(body, needle) {
							fail("403 body %q missing %q", trimSnippet(body), needle)
						}
					}
				}
				if directReqID == "" {
					fail("direct GET response missing X-Request-Id header")
				} else {
					looked, err := ins.LookupRequest(ctx, directReqID)
					if err != nil {
						fail("request lookup %s: %v", directReqID, err)
					} else {
						wantKind := "artifact_served"
						if row.Withheld {
							wantKind = "artifact_refused"
						}
						ev, ok := findArtifactEvent(looked, cfg.Repo, row.NormPackage, row.Version, wantKind)
						if !ok {
							fail("request lookup %s missing %s event", directReqID, wantKind)
						} else {
							checkArtifactEvent(fail, "request lookup", ev, row)
						}
					}
				}
				// Also confirm the direct request appeared after directMark.
				if evs, err := ins.EventsSince(ctx, directMark); err == nil && directReqID != "" {
					found := false
					for _, ev := range evs {
						if ev.RequestID == directReqID {
							found = true
							break
						}
					}
					if !found {
						fail("direct request %s not seen in audit events since mark", directReqID)
					}
				}
			}
		}
	}

	res.OK = len(res.Errors) == 0
	if res.OK {
		res.Summary = fmt.Sprintf("effect=%s reason=%s advisories=%s req=%s", row.Effect, row.Reason, strings.Join(row.Advisories, ","), directReqID)
	} else {
		res.Summary = fmt.Sprintf("%d check(s) failed", len(res.Errors))
	}
	return res
}

func checkArtifactEvent(fail func(string, ...any), label string, ev AuditEventRecord, row Row) {
	if ev.Effect != row.Effect {
		fail("%s audit effect=%q, want %q", label, ev.Effect, row.Effect)
	}
	if !ev.Enforced {
		fail("%s audit enforced=false, want true", label)
	}
	if row.Reason != "" && ev.Reason != row.Reason {
		fail("%s audit reason=%q, want %q", label, ev.Reason, row.Reason)
	}
	for _, id := range row.Advisories {
		if !slices.Contains(ev.FindingIDs, id) {
			fail("%s audit finding_ids=%v missing %q", label, ev.FindingIDs, id)
		}
	}
	if !row.Malware && row.TopSeverity != "" && ev.TopSeverity != row.TopSeverity {
		fail("%s audit top_severity=%q, want %q", label, ev.TopSeverity, row.TopSeverity)
	}
}

func findArtifactEvent(evs []AuditEventRecord, repo, pkg, ver, kind string) (AuditEventRecord, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Kind == kind && ev.Repo == repo && ev.Package == pkg && ev.Version == ver {
			return ev, true
		}
	}
	return AuditEventRecord{}, false
}

func hasMetadataFiltered(evs []AuditEventRecord, repo, pkg, ver, reason string) bool {
	return hasMetadataFilteredMatch(evs, repo, pkg, ver, reason, nil)
}

func hasMetadataFilteredMatch(evs []AuditEventRecord, repo, pkg, ver, reason string, advisories []string) bool {
	for _, ev := range evs {
		if ev.Kind != "metadata_filtered" || ev.Repo != repo || ev.Package != pkg || len(ev.Detail) == 0 {
			continue
		}
		var d MetadataDetail
		if json.Unmarshal(ev.Detail, &d) != nil {
			continue
		}
		for _, g := range d.Groups {
			if !slices.Contains(g.Versions, ver) {
				continue
			}
			if reason != "" && g.Facts.Reason != reason {
				continue
			}
			allAdv := true
			for _, id := range advisories {
				if !slices.Contains(g.Facts.FindingIDs, id) {
					allAdv = false
					break
				}
			}
			if allAdv {
				return true
			}
		}
	}
	return false
}

func trimSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}
