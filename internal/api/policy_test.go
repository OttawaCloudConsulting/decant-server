// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

const (
	defaultAges     = `{"":"24h0m0s","maven":"168h0m0s","nuget":"264h0m0s"}`
	defaultSettings = `{"hard_block_classes":["malware"],"thresholds":{"":{"block_at":"high","warn_at":"medium"}},` +
		`"precedence":["more_specific_target","narrower_scope","block_over_allow","newer_rule"],` +
		`"failure_mode":{"":"fail_open"},"max_data_age":` + defaultAges + `,"report_only":{}}`
)

// explain calls explain and returns the first decision.
func (f *fixture) explain(query string) map[string]any {
	f.t.Helper()
	status, _, body := f.call("GET", "/api/v1/explain?"+query, "", "")
	if status != http.StatusOK {
		f.t.Fatalf("explain %s: %d %v", query, status, body)
	}
	ds, _ := body["decisions"].([]any)
	if len(ds) != 1 {
		f.t.Fatalf("explain %s: decisions %v, want one", query, body["decisions"])
	}
	return ds[0].(map[string]any)
}

// accounts creates the service accounts names with the admin token.
func (f *fixture) accounts(names ...string) {
	f.t.Helper()
	for _, name := range names {
		if status, _, body := f.call("POST", "/api/v1/service-accounts", `{"name":"`+name+`"}`, ""); status != http.StatusCreated {
			f.t.Fatalf("create account %s: %d %v", name, status, body)
		}
	}
}

func get(m map[string]any, keys ...string) string {
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+"="+toString(m[k]))
	}
	return strings.Join(parts, " ")
}

func toString(v any) string {
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}

func TestExplainGroupRules(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a")
	status, _, body := f.call("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},`+
		`"versions":{"all":true}},"scope":{"kind":"group","id":"g"},"action":"block"}`, "")
	id, _ := body["id"].(string)
	if status != http.StatusCreated || id == "" {
		t.Fatalf("POST group rule: %d %v", status, body)
	}
	for _, tc := range []struct{ groups, want string }{
		{"", "effect=allow basis=baseline rule=null"},
		{"&group=other", "effect=allow basis=baseline rule=null"},
		{"&group=g", "effect=block basis=rule rule=" + id},
		{"&group=other&group=g", "effect=block basis=rule rule=" + id},
		{"&group=g&group=other", "effect=block basis=rule rule=" + id},
	} {
		if got := get(f.explain("account=ci-a&package=is-number&version=7.0.0&repository=npm-a"+tc.groups), "effect", "basis", "rule"); got != tc.want {
			t.Errorf("explain %q: %s, want %s", tc.groups, got, tc.want)
		}
	}
}

// TestExplainFollowsPolicyChanges walks the P7 live scenario against a fake findings source: a
// medium finding warns, block_at medium blocks, and a rule scoped to ci-b splits the accounts.
func TestExplainFollowsPolicyChanges(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a", "ci-b")
	f.findings.byVersion["4.17.20"] = []core.Finding{{ID: "GHSA-medium", Class: core.Vulnerability, Severity: core.SeverityMedium}}
	f.findings.byVersion["1.0.0"] = []core.Finding{{ID: "MAL-1", Class: core.Malware, Severity: core.SeverityUnrated}}
	const fields = "effect enforced withhold basis reason data"
	decision := func(query string) string { return get(f.explain(query), strings.Fields(fields)...) }

	if got, want := decision("account=ci-a&package=evil&version=1.0.0&repository=npm-a"),
		"effect=block enforced=true withhold=true basis=hard_block reason=malware data=complete"; got != want {
		t.Errorf("malware: %s, want %s", got, want)
	}
	const lodash = "account=ci-a&package=lodash&version=4.17.20&repository=npm-a"
	if got, want := decision(lodash), "effect=warn enforced=true withhold=false basis=baseline reason=severity_medium data=complete"; got != want {
		t.Errorf("medium: %s, want %s", got, want)
	}

	status, _, body := f.call("PUT", "/api/v1/settings", strings.Replace(defaultSettings, `"block_at":"high"`, `"block_at":"medium"`, 1), "")
	if status != http.StatusOK || toString(body["thresholds"]) != `{"":{"block_at":"medium","warn_at":"medium"}}` {
		t.Fatalf("PUT settings: %d %v", status, body)
	}
	if got, want := decision(lodash), "effect=block enforced=true withhold=true basis=baseline reason=severity_medium data=complete"; got != want {
		t.Errorf("after block_at medium: %s, want %s", got, want)
	}
	if status, _, body := f.call("PUT", "/api/v1/settings", defaultSettings, ""); status != http.StatusOK {
		t.Fatalf("PUT default settings: %d %v", status, body)
	}

	status, _, body = f.call("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},`+
		`"versions":{"exact":["4.17.20"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"block","reason":"pinned for ci-b"}`, "")
	id, _ := body["id"].(string)
	if status != http.StatusCreated || id == "" || body["author"] != "root" || body["origin"] != "manual" || body["created"] == nil {
		t.Fatalf("POST rule: %d %v", status, body)
	}
	if got, want := decision(lodash), "effect=warn enforced=true withhold=false basis=baseline reason=severity_medium data=complete"; got != want {
		t.Errorf("ci-a after the ci-b rule: %s, want %s", got, want)
	}
	ciB := f.explain(strings.Replace(lodash, "ci-a", "ci-b", 1))
	if got, want := get(ciB, append(strings.Fields(fields), "rule", "matched", "findings")...),
		"effect=block enforced=true withhold=true basis=rule reason=rule_block data=complete rule="+id+
			` matched=[{"action":"block","outcome":"won","rule":"`+id+`"}]`+
			` findings=[{"affected":{},"class":"vulnerability","id":"GHSA-medium","severity":"medium"}]`; got != want {
		t.Errorf("ci-b after the ci-b rule:\n%s\nwant\n%s", got, want)
	}

	status, _, body = f.call("GET", "/api/v1/rules", "", "")
	rules, _ := body["rules"].([]any)
	if status != http.StatusOK || len(rules) != 1 || rules[0].(map[string]any)["id"] != id || body["generation"] != float64(3) {
		t.Errorf("GET rules: %d %v", status, body)
	}
	if status, _, _ := f.call("DELETE", "/api/v1/rules/"+id, "", ""); status != http.StatusNoContent {
		t.Errorf("DELETE rule: %d, want 204", status)
	}
	if got := get(f.explain(strings.Replace(lodash, "ci-a", "ci-b", 1)), "effect"); got != "effect=warn" {
		t.Errorf("ci-b after the delete: %s, want warn", got)
	}
	var want map[string]any
	if err := json.Unmarshal([]byte(defaultSettings), &want); err != nil {
		t.Fatal(err)
	}
	if status, _, body := f.call("GET", "/api/v1/settings", "", ""); status != http.StatusOK || toString(body) != toString(want) {
		t.Errorf("GET settings: %d %s", status, toString(body))
	}

	var kinds []string
	err := f.db.Read(context.Background(), func(tx store.Tx) error {
		rows, err := tx.Query(`SELECT kind FROM audit_event WHERE actor = 'root' AND kind IN ('settings_changed', 'rule_changed') ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				return err
			}
			kinds = append(kinds, k)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(kinds, " "), "settings_changed settings_changed rule_changed rule_changed"; got != want {
		t.Errorf("audit events %s, want %s", got, want)
	}
}

// TestExplainAnonymous: account=anonymous decides for the anonymous consumer, so a rule scoped
// to anonymous blocks it and leaves a service account alone.
func TestExplainAnonymous(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a")
	status, _, body := f.call("POST", "/api/v1/rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},`+
		`"versions":{"all":true}},"scope":{"kind":"anonymous"},"action":"block"}`, "")
	id, _ := body["id"].(string)
	if status != http.StatusCreated || id == "" {
		t.Fatalf("POST rule: %d %v", status, body)
	}
	for _, tc := range []struct{ account, want string }{
		{"anonymous", "effect=block basis=rule reason=rule_block rule=" + id},
		{"ci-a", "effect=allow basis=baseline reason=no_findings rule=null"},
	} {
		d := f.explain("account=" + tc.account + "&package=lodash&version=4.17.21&repository=npm-a")
		if got := get(d, "effect", "basis", "reason", "rule"); got != tc.want {
			t.Errorf("explain for %s: %s, want %s", tc.account, got, tc.want)
		}
	}
}

func TestExplainManyVersions(t *testing.T) {
	f := newFixture(t)
	f.accounts("ci-a")
	status, _, body := f.call("GET", "/api/v1/explain?account=ci-a&package=left-pad&version=1.0.0&version=not-a-version&repository=npm-b", "", "")
	ds, _ := body["decisions"].([]any)
	if status != http.StatusOK || len(ds) != 2 || toString(body["package"]) != `{"ecosystem":"npm","name":"left-pad"}` ||
		body["findings_generation"] != float64(42) || body["data_as_of"] != "2026-12-08T00:48:00Z" {
		t.Fatalf("explain: %d %v", status, body)
	}
	for i, v := range []string{"1.0.0", "not-a-version"} {
		d := ds[i].(map[string]any)
		if got, want := get(d, "version", "effect", "reason", "findings", "matched"), "version="+v+" effect=allow reason=no_findings findings=[] matched=[]"; got != want {
			t.Errorf("decision %d: %s, want %s", i, got, want)
		}
	}
}

// GET shows max_data_age per ecosystem. A single duration, as a client written for one age
// sends, is stored as the default entry.
func TestSettingsDataAge(t *testing.T) {
	f := newFixture(t)
	status, _, body := f.call("GET", "/api/v1/settings", "", "")
	if got := toString(body["max_data_age"]); status != http.StatusOK || got != defaultAges {
		t.Errorf("GET settings: %d, max_data_age %s; want %s", status, got, defaultAges)
	}
	if status, _, body := f.call("PUT", "/api/v1/settings", strings.Replace(defaultSettings, defaultAges, `"36h"`, 1), ""); status != http.StatusOK {
		t.Fatalf("PUT one max_data_age: %d %v", status, body)
	}
	status, _, body = f.call("GET", "/api/v1/settings", "", "")
	if got, want := toString(body["max_data_age"]), `{"":"36h0m0s"}`; status != http.StatusOK || got != want {
		t.Errorf("GET settings after PUT of one age: %d, max_data_age %s; want %s", status, got, want)
	}
}

func TestPolicyErrors(t *testing.T) {
	f := newFixture(t)
	rule := `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},"versions":{"all":true}},"scope":{"kind":"everyone"},"action":"block"}`
	for _, tc := range []struct {
		name, method, path, body, auth string
		status                         int
		error                          string
	}{
		{"rules without a token", "GET", "/api/v1/rules", "", "-", 401, "a valid api token is required"},
		{"explain without a token", "GET", "/api/v1/explain?account=ci-a&package=lodash&version=1.0.0&repository=npm-a", "", "-", 401, "a valid api token is required"},
		{"settings with a wrong token", "PUT", "/api/v1/settings", defaultSettings, "Bearer decant_x", 401, "a valid api token is required"},
		{"unknown rule field", "POST", "/api/v1/rules", strings.Replace(rule, `"action"`, `"verdict"`, 1), "", 400, `unknown field "verdict"`},
		{"unknown action", "POST", "/api/v1/rules", strings.Replace(rule, `"block"`, `"deny"`, 1), "", 400, `"deny" is not one of allow, block, block_hard`},
		{"missing action", "POST", "/api/v1/rules", strings.Replace(rule, `,"action":"block"`, ``, 1), "", 400, "action must be one of allow, block, block_hard"},
		{"rule with an id", "POST", "/api/v1/rules", strings.Replace(rule, `{"target"`, `{"id":"mine","target"`, 1), "", 400, "set by the server"},
		{"rule range that does not parse", "POST", "/api/v1/rules", strings.Replace(rule, `{"all":true}`, `{"ranges":[{"fixed":"13.0"}]}`, 1), "", 400, `invalid version: npm: "13.0"`},
		{"PyPI rule name not in PEP 503 form", "POST", "/api/v1/rules", strings.NewReplacer(`"npm"`, `"pypi"`, `"lodash"`, `"PyYAML"`).Replace(rule), "", 400, `use "pyyaml"`},
		{"unknown rule", "DELETE", "/api/v1/rules/no-such-rule", "", "", 404, `rule "no-such-rule" not found`},
		{"settings missing a field", "PUT", "/api/v1/settings", strings.Replace(defaultSettings, `"hard_block_classes":["malware"],`, ``, 1), "", 400, "missing hard_block_classes"},
		{"settings precedence repeated", "PUT", "/api/v1/settings", strings.Replace(defaultSettings, `"newer_rule"`, `"narrower_scope"`, 1), "", 400, "precedence must list each of"},
		{"settings without a default failure mode", "PUT", "/api/v1/settings", strings.Replace(defaultSettings, `{"":"fail_open"}`, `{"npm":"fail_open"}`, 1), "", 400, `failure_mode needs a default entry`},
		{"settings with a bad duration", "PUT", "/api/v1/settings", strings.Replace(defaultSettings, `"24h0m0s"`, `"1 day"`, 1), "", 400, "invalid request body"},
		{"settings without a default data age", "PUT", "/api/v1/settings", strings.Replace(defaultSettings, `"":"24h0m0s",`, ``, 1), "", 400, `max_data_age needs a default entry`},
		{"settings with a data age for an unknown ecosystem", "PUT", "/api/v1/settings", strings.Replace(defaultSettings, `"maven":`, `"helm":`, 1), "", 400, `max_data_age: ecosystem "helm"`},
		{"explain without a version", "GET", "/api/v1/explain?account=ci-a&package=lodash&repository=npm-a", "", "", 400, "at least one version"},
		{"explain without an account", "GET", "/api/v1/explain?package=lodash&version=1.0.0&repository=npm-a", "", "", 400, "account, package"},
		{"explain with two repositories and none named", "GET", "/api/v1/explain?account=ci-a&package=lodash&version=1.0.0", "", "", 400, "repository is required"},
		{"explain for an unknown repository", "GET", "/api/v1/explain?account=ci-a&package=lodash&version=1.0.0&repository=npm-z", "", "", 400, "repository npm-z is not configured"},
		{"explain for a PyPI name not in PEP 503 form", "GET", "/api/v1/explain?account=ci-a&package=PyYAML&version=6.0.2&repository=pypi-a", "", "", 400, `use "pyyaml"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, h, body := f.call(tc.method, tc.path, tc.body, tc.auth)
			msg, _ := body["error"].(string)
			if status != tc.status || !strings.Contains(msg, tc.error) {
				t.Errorf("%d %q, want %d and an error containing %q", status, msg, tc.status, tc.error)
			}
			if wantChallenge := status == http.StatusUnauthorized; (h.Get("WWW-Authenticate") != "") != wantChallenge {
				t.Errorf("WWW-Authenticate = %q on a %d", h.Get("WWW-Authenticate"), status)
			}
		})
	}
	status, _, body := f.call("GET", "/api/v1/rules", "", "")
	if status != http.StatusOK || toString(body) != `{"generation":0,"rules":[]}` {
		t.Errorf("after the failed calls, GET rules = %d %s; want no rules at generation 0", status, toString(body))
	}
}
