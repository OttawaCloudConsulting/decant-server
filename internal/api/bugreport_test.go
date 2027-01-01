// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A bug report can become public, so the server decides what each role may put in one.
func TestBugReportDetailsFollowTheRole(t *testing.T) {
	f := newFixture(t)
	keys := func(name string, roles ...string) string {
		header := f.signIn(name, f.person(name, roles...), nil)
		_, got := f.send("GET", "/api/v1/bug-report", "", header)
		if got["version"] != "1.2.3" || got["edition"] != "Server" {
			t.Errorf("%s: %v", name, got)
		}
		var out []string
		for _, line := range got["environment"].([]any) {
			key, _, _ := strings.Cut(line.(string), ":")
			out = append(out, key)
		}
		if s := fmt.Sprint(got); strings.Contains(s, "npm-a") || strings.Contains(s, name) {
			t.Errorf("%s: the report names a repository or an account: %s", name, s)
		}
		return strings.Join(out, ", ")
	}
	const public = "advisories, local sign-in, OIDC providers"
	if got := keys("p-none"); got != public {
		t.Errorf("no role: %s", got)
	}
	if got := keys("p-policy", "policy_admin"); got != public {
		t.Errorf("policy admin: %s", got)
	}
	if got := keys("p-admin", "admin"); got != public+", OS, architecture, failure mode, report-only repositories" {
		t.Errorf("admin: %s", got)
	}

	mux, _ := routes(f.db, f.ids, f.pol, f.cache, nil, "", nil, readDeadline, dryRunDeadline, &kevFeed{}, nil, BugReports{URL: BugReportsOff}, nil)
	r, _ := http.NewRequest("GET", "/api/v1/bug-report", nil)
	if _, pattern := mux.Handler(r); pattern != "" {
		t.Errorf("bug reports are off, but %s is served", pattern)
	}
}
