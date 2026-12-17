// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// exceptionRequest asks for lodash 1.0.0 in npm-a, which the fixture's findings leave allowed, so
// policy accepts it.
const exceptionRequest = `{"repository":"npm-a","package":"lodash","versions":["1.0.0"],"reason":"matrix"}`

// freshRequest is exceptionRequest for a version of lodash that no request has named yet, because
// a person may hold only one pending request for a version.
func (f *fixture) freshRequest() string {
	f.t.Helper()
	return strings.Replace(exceptionRequest, `"1.0.0"`, `"`+f.freshVersion()+`"`, 1)
}

// freshVersion is a version of lodash, from 1.0.0, that no request has named yet.
func (f *fixture) freshVersion() string {
	return fmt.Sprintf("1.0.%d", f.count(`SELECT count(*) FROM policy_exception`))
}

// requested asks for a version of lodash that freshVersion gives for person through policy, and
// returns the exception's ID.
func (f *fixture) requested(person string) string {
	f.t.Helper()
	x, err := f.pol.RequestException(context.Background(), core.Consumer{ID: core.ConsumerID(person), Kind: core.ConsumerUser},
		policy.ExceptionRequest{Repo: "npm-a", Package: "lodash", Versions: []string{f.freshVersion()}, Reason: "matrix"})
	if err != nil {
		f.t.Fatal(err)
	}
	return string(x.ID)
}

// approved is requested, approved by spare.
func (f *fixture) approved(person string) string {
	f.t.Helper()
	id := f.requested(person)
	if _, err := f.pol.ApproveException(context.Background(), identity.Actor{ID: "spare"}, policy.ExceptionID(id), 0, ""); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func errorOf(body map[string]any) string { msg, _ := body["error"].(string); return msg }

// TestExceptionRoutes walks decision 4 through the API: a Developer asks, nobody decides their
// own request, an Admin included, an analyst approves another person's, the exception's rule
// allows only the requester, a Developer reads only their own exceptions, the rule cannot be
// deleted as a rule, and a revocation ends it.
func TestExceptionRoutes(t *testing.T) {
	f := newFixture(t)
	f.findings.byVersion["4.17.20"] = []core.Finding{{ID: "GHSA-high", Class: core.Vulnerability, Severity: core.SeverityHigh}}
	f.findings.byVersion["1.3.0"] = []core.Finding{{ID: "MAL-DECANT-TEST-0001", Class: core.Malware, Severity: core.SeverityUnrated}}
	dave := f.signIn("dave", f.person("dave", "developer"), nil)
	erin := f.signIn("erin", f.person("erin", "developer"), nil)
	sam := f.signIn("sam", f.person("sam", "security_analyst"), nil)
	root := http.Header{"Authorization": {"Bearer " + f.admin}}
	verdict := func(account string) string {
		t.Helper()
		return get(f.explain("account="+account+"&package=lodash&version=4.17.20&repository=npm-a"), "effect", "reason")
	}
	ask := func(h http.Header, body string) (int, map[string]any) {
		t.Helper()
		resp, m := f.send("POST", "/api/v1/exceptions", body, h)
		return resp.StatusCode, m
	}
	const lodash = `{"repository":"npm-a","package":"lodash","versions":["4.17.20"],"reason":"needs the old API","expires_in":"1h"}`

	status, x := ask(dave, lodash)
	id, _ := x["id"].(string)
	if got := get(x, "requester", "repository", "ecosystem", "package", "versions", "state", "expires_in"); status != http.StatusCreated ||
		got != `requester=dave repository=npm-a ecosystem=npm package=lodash versions=["4.17.20"] state=requested expires_in=1h0m0s` {
		t.Fatalf("dave's request: %d %v", status, x)
	}
	if got := verdict("dave"); got != "effect=block reason=severity_high" {
		t.Fatalf("dave before approval: %s", got)
	}

	for _, who := range []struct {
		name   string
		header http.Header
	}{{"a Security analyst", sam}, {"an Admin", root}} {
		_, own := ask(who.header, lodash)
		ownID, _ := own["id"].(string)
		for _, verb := range []string{"approve", "deny"} {
			resp, body := f.send("POST", "/api/v1/exceptions/"+ownID+"/"+verb, `{"reason":"mine"}`, who.header)
			if msg, _ := body["error"].(string); resp.StatusCode != http.StatusForbidden || !strings.Contains(msg, "their own exception request") {
				t.Errorf("%s's %s of their own request: %d %v, want 403", who.name, verb, resp.StatusCode, body)
			}
		}
	}
	if n := f.count(`SELECT count(*) FROM policy_rule`); n != 0 {
		t.Errorf("the refused self-decisions left %d rules", n)
	}

	resp, x := f.send("POST", "/api/v1/exceptions/"+id+"/approve", `{"reason":"until 4.17.21 is tested"}`, sam)
	rule, _ := x["rule"].(string)
	if got := get(x, "state", "decided_by", "decision_reason"); resp.StatusCode != http.StatusOK || rule == "" || x["expires_at"] == nil ||
		got != "state=approved decided_by=sam decision_reason=until 4.17.21 is tested" {
		t.Fatalf("sam approves dave's request: %d %v", resp.StatusCode, x)
	}
	if got := verdict("dave"); got != "effect=allow reason=rule_allow" {
		t.Errorf("dave after approval: %s, want the exception's allow", got)
	}
	if got := verdict("erin"); got != "effect=block reason=severity_high" {
		t.Errorf("erin after dave's approval: %s, want still blocked", got)
	}
	if resp, body := f.send("POST", "/api/v1/exceptions/"+id+"/approve", "", root); resp.StatusCode != http.StatusConflict {
		t.Errorf("approving twice: %d %v, want 409", resp.StatusCode, body)
	}

	listed := func(h http.Header, query string) []string {
		t.Helper()
		resp, body := f.send("GET", "/api/v1/exceptions"+query, "", h)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET exceptions%s: %d %v", query, resp.StatusCode, body)
		}
		var out []string
		for _, x := range body["exceptions"].([]any) {
			m := x.(map[string]any)
			out = append(out, toString(m["requester"])+"="+toString(m["state"]))
		}
		slices.Sort(out)
		return out
	}
	for _, tc := range []struct {
		who    string
		header http.Header
		query  string
		want   string
	}{
		{"dave", dave, "", "dave=approved"},
		{"erin", erin, "", ""},
		{"sam", sam, "", "dave=approved root=requested sam=requested"},
		{"sam, approved only", sam, "?state=approved", "dave=approved"},
		{"sam, requested only", sam, "?state=requested", "root=requested sam=requested"},
		{"root", root, "?state=expired", ""},
	} {
		if got := strings.Join(listed(tc.header, tc.query), " "); got != tc.want {
			t.Errorf("%s's list: %s, want %s", tc.who, got, tc.want)
		}
	}
	if resp, body := f.send("GET", "/api/v1/exceptions?state=pending", "", sam); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("an unknown state: %d %v, want 400", resp.StatusCode, body)
	}
	resp, unknown := f.send("GET", "/api/v1/exceptions/no-such-exception", "", erin)
	resp2, others := f.send("GET", "/api/v1/exceptions/"+id, "", erin)
	if resp.StatusCode != http.StatusNotFound || resp2.StatusCode != http.StatusNotFound ||
		strings.Replace(errorOf(others), id, "no-such-exception", 1) != errorOf(unknown) {
		t.Errorf("erin reads dave's exception: %v, want the 404 of an unknown one, %v", others, unknown)
	}
	for _, h := range []http.Header{dave, sam} {
		if resp, body := f.send("GET", "/api/v1/exceptions/"+id, "", h); resp.StatusCode != http.StatusOK || body["rule"] != rule {
			t.Errorf("GET dave's exception: %d %v, want it with its rule", resp.StatusCode, body)
		}
	}

	resp, body := f.send("DELETE", "/api/v1/rules/"+rule, "", root)
	if msg, _ := body["error"].(string); resp.StatusCode != http.StatusConflict || !strings.Contains(msg, "exception "+id) {
		t.Errorf("an Admin's DELETE of the exception's rule: %d %v, want 409 naming exception %s", resp.StatusCode, body, id)
	}
	if got := verdict("dave"); got != "effect=allow reason=rule_allow" {
		t.Errorf("dave after the refused delete: %s, want the exception still allowing", got)
	}
	withOrigin := `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"lodash"},"versions":{"all":true}},` +
		`"scope":{"kind":"consumer","id":"erin"},"action":"allow","origin":"exception:` + id + `"}`
	if resp, body := f.send("POST", "/api/v1/rules", withOrigin, root); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("POST rules with origin: %d %v, want 400", resp.StatusCode, body)
	}

	resp, x = f.send("POST", "/api/v1/exceptions/"+id+"/revoke", "", sam)
	if got := get(x, "state", "revoked_by"); resp.StatusCode != http.StatusOK || got != "state=revoked revoked_by=sam" {
		t.Errorf("sam revokes it: %d %v", resp.StatusCode, x)
	}
	if got := verdict("dave"); got != "effect=block reason=severity_high" {
		t.Errorf("dave after revocation: %s, want blocked again", got)
	}

	for _, tc := range []struct{ name, body, want string }{
		{"a lifetime under a minute", strings.Replace(lodash, `"1h"`, `"59s"`, 1), "expires_in must be from 1m0s to 2160h0m0s"},
		{"a lifetime over 90 days", strings.Replace(lodash, `"1h"`, `"2160h1s"`, 1), "expires_in must be from 1m0s to 2160h0m0s"},
		{"a zero lifetime", strings.Replace(lodash, `"1h"`, `"0s"`, 1), "expires_in must be a Go duration from 1m0s to 2160h0m0s"},
		{"a lifetime that is not a duration", strings.Replace(lodash, `"1h"`, `"30 days"`, 1), "expires_in must be a Go duration"},
		{"the crafted malware version", `{"repository":"npm-a","package":"left-pad","versions":["1.3.0"],"reason":"x"}`,
			"left-pad 1.3.0 cannot have an exception: malware (MAL-DECANT-TEST-0001)"},
		{"a name not in normalized form", `{"repository":"pypi-a","package":"PyYAML","versions":["6.0"],"reason":"x"}`, `use "pyyaml"`},
	} {
		if status, body := ask(dave, tc.body); status != http.StatusBadRequest || !strings.Contains(errorOf(body), tc.want) {
			t.Errorf("%s: %d %v, want 400 containing %q", tc.name, status, body, tc.want)
		}
	}
	_, x = ask(dave, lodash)
	next, _ := x["id"].(string)
	for _, tc := range []struct{ name, verb, body, want string }{
		{"an approval that lengthens the lifetime", "approve", `{"expires_in":"2h"}`, "may only shorten the 1h0m0s"},
		{"an approval under a minute", "approve", `{"expires_in":"30s"}`, "expires_in must be from"},
		{"a denial with no reason", "deny", `{}`, "reason is required"},
		{"a denial with no body", "deny", ``, "invalid request body"},
	} {
		resp, body := f.send("POST", "/api/v1/exceptions/"+next+"/"+tc.verb, tc.body, sam)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(errorOf(body), tc.want) {
			t.Errorf("%s: %d %v, want 400 containing %q", tc.name, resp.StatusCode, body, tc.want)
		}
	}
	if resp, x := f.send("POST", "/api/v1/exceptions/"+next+"/approve", `{"expires_in":"1m"}`, sam); resp.StatusCode != http.StatusOK ||
		x["expires_in"] != "1h0m0s" {
		t.Errorf("an approval that shortens the lifetime: %d %v", resp.StatusCode, x)
	}
	if n := f.count(`SELECT count(*) FROM audit_event WHERE kind LIKE 'exception_%'`); n != 7 {
		t.Errorf("%d exception events, want 7: 4 requests, 2 approvals and 1 revocation", n)
	}
}

// TestExceptionDisabledRequester: a disabled person's exception stays listed, and their pull
// token gets the challenge.
func TestExceptionDisabledRequester(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.findings.byVersion["4.17.20"] = []core.Finding{{ID: "GHSA-high", Class: core.Vulnerability, Severity: core.SeverityHigh}}
	dave := f.signIn("dave", f.person("dave", "developer"), nil)
	_, pull := f.personalToken("dave", identity.PurposePull)
	resp, x := f.send("POST", "/api/v1/exceptions", `{"repository":"npm-a","package":"lodash","versions":["4.17.20"],"reason":"x"}`, dave)
	id, _ := x["id"].(string)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("dave's request: %d %v", resp.StatusCode, x)
	}
	if status, _, body := f.call("POST", "/api/v1/exceptions/"+id+"/approve", "", ""); status != http.StatusOK {
		t.Fatalf("root approves: %d %v", status, body)
	}
	identify := func() error {
		_, err := f.ids.Identify(ctx, core.PresentedCredential{Scheme: "bearer", Secret: pull}, netip.MustParseAddrPort("192.0.2.7:1"), nil, "npm-a")
		return err
	}
	if err := identify(); err != nil {
		t.Fatalf("dave's pull token before he is disabled: %v", err)
	}
	if status, _, body := f.call("PATCH", "/api/v1/users/dave", `{"disabled":true}`, ""); status != http.StatusOK {
		t.Fatalf("disable dave: %d %v", status, body)
	}
	if err := identify(); !errors.Is(err, identity.ErrUnauthenticated) {
		t.Errorf("dave's pull token after he is disabled: %v, want ErrUnauthenticated, the gateway's challenge", err)
	}
	status, _, list := f.call("GET", "/api/v1/exceptions", "", "")
	xs, _ := list["exceptions"].([]any)
	if status != http.StatusOK || len(xs) != 1 || get(xs[0].(map[string]any), "requester", "state") != "requester=dave state=approved" {
		t.Errorf("the list after dave is disabled: %d %v, want his approved exception", status, list)
	}
}
