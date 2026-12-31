// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var effectNames = []string{"unknown", "allow", "warn", "block"}
var severityNames = []string{"none", "unrated", "low", "medium", "high", "critical"}

func effectName(n int) string {
	if n >= 0 && n < len(effectNames) {
		return effectNames[n]
	}
	return strconv.Itoa(n)
}

func severityName(n int) string {
	if n >= 0 && n < len(severityNames) {
		return severityNames[n]
	}
	return strconv.Itoa(n)
}

// desktopInspector reads live decisions from POST /-/decant/v1/check and past audit
// events from a read-only SQLite connection to Desktop's database.
type desktopInspector struct {
	gatewayURL string
	db         *sql.DB
	client     *http.Client
}

func newDesktopInspector(gatewayURL, dbPath string) (*desktopInspector, error) {
	u := "file:" + dbPath + "?mode=ro&_busy_timeout=5000"
	db, err := sql.Open("sqlite", u)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &desktopInspector{
		gatewayURL: strings.TrimRight(gatewayURL, "/"),
		db:         db,
		client:     &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (d *desktopInspector) Close() error { return d.db.Close() }

func (d *desktopInspector) LastAuditMark(ctx context.Context) (string, error) {
	var maxRow int64
	if err := d.db.QueryRowContext(ctx, `SELECT coalesce(max(rowid), 0) FROM audit_event`).Scan(&maxRow); err != nil {
		return "", err
	}
	return strconv.FormatInt(maxRow, 10), nil
}

func (d *desktopInspector) EventsSince(ctx context.Context, mark string) ([]AuditEventRecord, error) {
	since, err := strconv.ParseInt(mark, 10, 64)
	if err != nil {
		return nil, err
	}
	return d.queryEvents(ctx, `SELECT rowid, id, request_id, kind, repo, ecosystem, package, version, effect, enforced, reason, coalesce(finding_ids, '[]'), top_severity, coalesce(detail, '') FROM audit_event WHERE rowid > ? ORDER BY rowid ASC`, since)
}

func (d *desktopInspector) LookupRequest(ctx context.Context, requestID string) ([]AuditEventRecord, error) {
	return d.queryEvents(ctx, `SELECT rowid, id, request_id, kind, repo, ecosystem, package, version, effect, enforced, reason, coalesce(finding_ids, '[]'), top_severity, coalesce(detail, '') FROM audit_event WHERE request_id = ? ORDER BY rowid ASC`, requestID)
}

func (d *desktopInspector) queryEvents(ctx context.Context, q string, arg any) ([]AuditEventRecord, error) {
	rows, err := d.db.QueryContext(ctx, q, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEventRecord
	for rows.Next() {
		var (
			rec        AuditEventRecord
			eff, sev   int
			enforced   int
			findingRaw string
			detailRaw  string
		)
		if err := rows.Scan(&rec.Seq, &rec.ID, &rec.RequestID, &rec.Kind, &rec.Repo, &rec.Ecosystem,
			&rec.Package, &rec.Version, &eff, &enforced, &rec.Reason, &findingRaw, &sev, &detailRaw); err != nil {
			return nil, err
		}
		rec.Effect = effectName(eff)
		rec.Enforced = enforced != 0
		rec.TopSeverity = severityName(sev)
		if findingRaw != "" && findingRaw != "null" {
			_ = json.Unmarshal([]byte(findingRaw), &rec.FindingIDs)
		}
		if detailRaw != "" {
			rec.Detail = json.RawMessage(detailRaw)
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (d *desktopInspector) CheckDecision(ctx context.Context, _, ecosystem, pkg, version string) (DecisionInfo, error) {
	body, _ := json.Marshal(map[string]any{
		"versions": []map[string]string{{"ecosystem": ecosystem, "name": pkg, "version": version}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.gatewayURL+"/-/decant/v1/check", bytes.NewReader(body))
	if err != nil {
		return DecisionInfo{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return DecisionInfo{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return DecisionInfo{}, fmt.Errorf("POST /-/decant/v1/check: %d %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		Versions []struct {
			Decision decisionPayload `json:"decision"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Versions) != 1 {
		return DecisionInfo{}, fmt.Errorf("check response unexpected: %s (err %v)", string(raw), err)
	}
	return toDecisionInfo(parsed.Versions[0].Decision), nil
}

// serverInspector reads live decisions from GET /api/v1/explain and audit events from
// GET /api/v1/audit and GET /api/v1/requests/{id}.
type serverInspector struct {
	apiURL  string
	token   string
	account string
	client  *http.Client
}

func newServerInspector(apiURL, apiToken, account string) *serverInspector {
	return &serverInspector{
		apiURL:  strings.TrimRight(apiURL, "/"),
		token:   apiToken,
		account: account,
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (s *serverInspector) apiGet(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.apiURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %d %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func (s *serverInspector) LastAuditMark(ctx context.Context) (string, error) {
	b, err := s.apiGet(ctx, "/api/v1/audit?limit=1")
	if err != nil {
		return "", err
	}
	var page struct {
		Events []apiAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(b, &page); err != nil {
		return "", err
	}
	if len(page.Events) == 0 {
		return "", nil
	}
	return page.Events[0].ID, nil
}

func (s *serverInspector) EventsSince(ctx context.Context, mark string) ([]AuditEventRecord, error) {
	var collected []AuditEventRecord
	cursor := ""
	for range 10 {
		p := "/api/v1/audit?limit=200"
		if cursor != "" {
			p += "&cursor=" + url.QueryEscape(cursor)
		}
		b, err := s.apiGet(ctx, p)
		if err != nil {
			return nil, err
		}
		var page struct {
			Events []apiAuditEvent `json:"events"`
			Next   string          `json:"next"`
		}
		if err := json.Unmarshal(b, &page); err != nil {
			return nil, err
		}
		hitMark := false
		for _, ev := range page.Events {
			if mark != "" && ev.ID == mark {
				hitMark = true
				break
			}
			collected = append(collected, ev.toRecord())
		}
		if hitMark || page.Next == "" {
			break
		}
		cursor = page.Next
	}
	// API returns newest first; reverse to chronological order.
	for i, j := 0, len(collected)-1; i < j; i, j = i+1, j-1 {
		collected[i], collected[j] = collected[j], collected[i]
	}
	return collected, nil
}

func (s *serverInspector) LookupRequest(ctx context.Context, requestID string) ([]AuditEventRecord, error) {
	b, err := s.apiGet(ctx, "/api/v1/requests/"+url.PathEscape(requestID))
	if err != nil {
		return nil, err
	}
	var resp struct {
		Events []apiAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return nil, err
	}
	out := make([]AuditEventRecord, len(resp.Events))
	for i, ev := range resp.Events {
		out[i] = ev.toRecord()
	}
	return out, nil
}

func (s *serverInspector) resolveAccount(ctx context.Context) (string, error) {
	if s.account != "" {
		return s.account, nil
	}
	b, err := s.apiGet(ctx, "/api/v1/me")
	if err != nil {
		return "", err
	}
	var me struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(b, &me); err != nil || me.Name == "" {
		return "", fmt.Errorf("GET /api/v1/me: could not determine account name")
	}
	s.account = me.Name
	return s.account, nil
}

func (s *serverInspector) CheckDecision(ctx context.Context, repo, _, pkg, version string) (DecisionInfo, error) {
	acct, err := s.resolveAccount(ctx)
	if err != nil {
		return DecisionInfo{}, err
	}
	q := url.Values{
		"repository": {repo},
		"account":    {acct},
		"package":    {pkg},
		"version":    {version},
	}
	b, err := s.apiGet(ctx, "/api/v1/explain?"+q.Encode())
	if err != nil {
		return DecisionInfo{}, err
	}
	var resp struct {
		Decisions []decisionPayload `json:"decisions"`
	}
	if err := json.Unmarshal(b, &resp); err != nil || len(resp.Decisions) != 1 {
		return DecisionInfo{}, fmt.Errorf("explain response unexpected: %s (err %v)", string(b), err)
	}
	return toDecisionInfo(resp.Decisions[0]), nil
}

type apiAuditEvent struct {
	ID        string `json:"id"`
	RequestID string `json:"request_id"`
	Kind      string `json:"kind"`
	Repo      string `json:"repository"`
	Package   *struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version  string `json:"version"`
	Decision *struct {
		Effect      int      `json:"effect"`
		Enforced    bool     `json:"enforced"`
		Reason      string   `json:"reason"`
		FindingIDs  []string `json:"finding_ids"`
		TopSeverity int      `json:"top_severity"`
	} `json:"decision"`
	Detail json.RawMessage `json:"detail"`
}

func (e apiAuditEvent) toRecord() AuditEventRecord {
	rec := AuditEventRecord{
		ID:        e.ID,
		RequestID: e.RequestID,
		Kind:      e.Kind,
		Repo:      e.Repo,
		Version:   e.Version,
		Detail:    e.Detail,
	}
	if e.Package != nil {
		rec.Ecosystem = e.Package.Ecosystem
		rec.Package = e.Package.Name
	}
	if e.Decision != nil {
		rec.Effect = effectName(e.Decision.Effect)
		rec.Enforced = e.Decision.Enforced
		rec.Reason = e.Decision.Reason
		rec.FindingIDs = e.Decision.FindingIDs
		rec.TopSeverity = severityName(e.Decision.TopSeverity)
	}
	return rec
}

type decisionPayload struct {
	Version  string `json:"version"`
	Effect   string `json:"effect"`
	Enforced bool   `json:"enforced"`
	Withhold bool   `json:"withhold"`
	Reason   string `json:"reason"`
	Data     string `json:"data"`
	Findings []struct {
		ID       string `json:"id"`
		Class    string `json:"class"`
		Severity string `json:"severity"`
	} `json:"findings"`
}

func toDecisionInfo(p decisionPayload) DecisionInfo {
	sevRank := map[string]int{"": 0, "none": 0, "unrated": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	info := DecisionInfo{
		Version:  p.Version,
		Effect:   p.Effect,
		Enforced: p.Enforced,
		Withhold: p.Withhold,
		Reason:   p.Reason,
		Data:     p.Data,
	}
	bestRank := 0
	for _, f := range p.Findings {
		info.FindingIDs = append(info.FindingIDs, f.ID)
		if f.Class == "malware" {
			info.HasMalware = true
		}
		if r := sevRank[strings.ToLower(f.Severity)]; r > bestRank {
			bestRank = r
			info.TopSev = strings.ToLower(f.Severity)
		}
	}
	return info
}
