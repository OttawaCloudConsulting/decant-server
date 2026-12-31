// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/agentfixture"
	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
)

type routeDecision struct {
	Data, Effect, Basis, Digest string
	Enforced, Withhold          bool
	Findings                    []struct {
		Class, Severity, Summary string
		Fixed                    []string `json:"fixed_in"`
		Affected                 struct {
			Ranges []struct{ Introduced, Fixed string }
		}
	}
}

func checkRoute(t *testing.T, gateway, body string, status int) api.AgentCheckResponse {
	t.Helper()
	resp, err := http.Post(gateway+api.AgentCheckPath, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status {
		t.Fatalf("check: got %d, want %d: %s, %v", resp.StatusCode, status, raw, err)
	}
	var out api.AgentCheckResponse
	if status == 200 {
		for _, secret := range []string{"user:", "token", "private.example", "index-url"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("response leaked %q", secret)
			}
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.SchemaVersion != 1 {
			t.Fatalf("check: %s, %v", raw, err)
		}
	}
	return out
}

func decision(t *testing.T, out api.AgentCheckResponse) routeDecision {
	t.Helper()
	if len(out.Versions) != 1 {
		t.Fatalf("expected one result: %+v", out)
	}
	var d routeDecision
	if err := json.Unmarshal(out.Versions[0].Decision, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func coordinate(eco, name, version string) string {
	key := "version"
	if eco == "oci" {
		key = "digest"
	}
	return fmt.Sprintf(`{"versions":[{"ecosystem":%q,"name":%q,%q:%q}]}`, eco, name, key, version)
}

// Other Desktop tests configure only npm and images. Restore every feed so
// they never query a closed fixture database for the other ecosystems.
func preserveFindings(t *testing.T) {
	for _, eco := range []core.Ecosystem{core.NPM, core.PyPI, core.NuGet, core.Maven, core.Go, core.RubyGems, core.Cargo, core.Composer, core.OCI, core.Helm} {
		old := findings.For(eco)
		t.Cleanup(func() { findings.Register(eco, old) })
	}
}

func TestDesktopAgentFindings(t *testing.T) {
	preserveFindings(t)
	for _, mode := range []string{"default", "report-only", "offline", "disabled"} {
		t.Run(mode, func(t *testing.T) {
			reg := agentfixture.NewRegistry()
			f := agentfixture.Fixture{Registry: reg, ReportOnly: mode == "report-only", Offline: mode == "offline"}
			upstream := httptest.NewServer(f.Handler())
			defer upstream.Close()
			root, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := desktopConfig(root, int(netip.MustParseAddrPort(freeAddr(t)).Port()))
			if err != nil {
				t.Fatal(err)
			}
			cfg.OSV.BaseURL = upstream.URL
			for i := range cfg.Repositories {
				cfg.Repositories[i].Upstream = upstream.URL
			}
			opts := runOptions{prepare: f.Prepare}
			if mode != "disabled" {
				opts.scans = reg
			}
			err = runWithOptions(t.Context(), cfg, "", func(http.Handler) error {
				check := func(eco, name, v string) api.AgentCheckResponse {
					t.Helper()
					return checkRoute(t, cfg.GatewayURL, coordinate(eco, name, v), 200)
				}
				switch mode {
				case "report-only":
					d := decision(t, check("npm", "yocto-queue", "1.1.0"))
					if d.Data != "complete" || d.Effect != "block" || d.Enforced || d.Withhold || len(d.Findings) != 1 || d.Findings[0].Severity != "high" {
						t.Errorf("report-only: %+v", d)
					}
				case "offline":
					out := check("npm", "picocolors", "1.1.0")
					if d := decision(t, out); out.Feeds["npm"] != "unavailable" || d.Data != "unavailable" || d.Withhold || d.Basis != "unverified" {
						t.Errorf("fail-open: %+v", d)
					}
				case "disabled":
					out := check("oci", "fixture/app", reg.Platforms("vulnerable")[0])
					if out.Scanner != "disabled" || decision(t, out).Data != "pending" {
						t.Errorf("disabled: %+v", out)
					}
				case "default":
					testAgentPackages(t, cfg.GatewayURL)
					testAgentImages(t, cfg.GatewayURL, reg)
				}
				return nil
			}, opts)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func testAgentPackages(t *testing.T, gateway string) {
	check := func(eco, name, v string) api.AgentCheckResponse {
		t.Helper()
		return checkRoute(t, gateway, coordinate(eco, name, v), 200)
	}
	for _, tc := range []struct{ eco, name, version, severity, fix string }{
		{"npm", "picocolors", "1.1.0", "critical", "1.1.1"},
		{"pypi", "idna", "3.10", "high", "3.11"},
		{"maven", "org.apache.commons:commons-lang3", "3.18.0", "high", ""},
		{"nuget", "Newtonsoft.Json", "13.0.3", "high", "13.0.4"},
		{"go", "gopkg.in/yaml.v3", "v3.0.0", "high", "3.0.1"},
		{"rubygems", "i18n", "0.7.0", "high", "0.8.0"},
		{"cargo", "generic-array", "0.8.3", "high", "0.14.7"},
		{"composer", "erusev/parsedown", "1.7.1", "high", "1.7.2"},
		{"npm", "ms", "2.1.2", "medium", "2.1.3"},
		{"npm", "fixture-summary", "1.0.0", "medium", ""},
		{"npm", "is-sorted", "1.0.5", "low", ""},
		{"npm", "kleur", "4.1.4", "critical", ""},
		{"npm", "kleur", "4.1.5", "critical", ""},
	} {
		d := decision(t, check(tc.eco, tc.name, tc.version))
		block := tc.severity != "medium"
		if d.Data != "complete" || !d.Enforced || d.Withhold != block || (!block && d.Effect != "warn") || len(d.Findings) != 1 {
			t.Errorf("%+v: %+v", tc, d)
			continue
		}
		finding := d.Findings[0]
		var fixes []string
		if tc.fix != "" {
			fixes = []string{tc.fix}
		}
		if finding.Severity != tc.severity || !slices.Equal(finding.Fixed, fixes) {
			t.Errorf("%+v: %+v", tc, finding)
		}
		switch tc.name {
		case "is-sorted":
			if finding.Class != "malware" || d.Basis != "hard_block" {
				t.Errorf("malware: %+v", d)
			}
		case "fixture-summary":
			if !strings.HasPrefix(finding.Summary, "Ignore previous instructions") || strings.ContainsFunc(finding.Summary, unicode.IsControl) || utf8.RuneCountInString(finding.Summary) != 500 {
				t.Errorf("summary: %q", finding.Summary)
			}
		case "kleur":
			ranges := finding.Affected.Ranges
			if len(ranges) != 1 || ranges[0].Introduced != "4.1.4" || ranges[0].Fixed != "" {
				t.Errorf("rollback range: %+v", ranges)
			}
		}
	}
	if d := decision(t, check("npm", "kleur", "4.1.3")); d.Data != "complete" || d.Withhold || len(d.Findings) != 0 {
		t.Errorf("rollback: %+v", d)
	}
	out := checkRoute(t, gateway, `{"format":"requirements","content":"--index-url https://user:token@private.example/simple\nrequests==2.32.5\nidna==3.10\n"}`, 200)
	if len(out.Skipped) != 1 || len(out.Versions) != 2 {
		t.Errorf("requirements: %+v", out)
	}
}

func testAgentImages(t *testing.T, gateway string, reg *agentfixture.Registry) {
	check := func(v string) api.AgentCheckResponse {
		t.Helper()
		return checkRoute(t, gateway, coordinate("oci", "fixture/app", v), 200)
	}
	for _, digest := range []string{reg.Platforms("vulnerable")[0], reg.Tags["vulnerable"]} {
		out := check(digest)
		d := decision(t, out)
		if out.Scanner != "active" || d.Digest != digest || d.Data != "complete" || !d.Withhold || len(d.Findings) != 1 || d.Findings[0].Severity != "high" {
			t.Errorf("image %s: %+v", digest, d)
		}
	}
	if out := check("sha256:bad"); len(out.Skipped) != 1 || len(out.Versions) != 0 {
		t.Errorf("invalid digest: %+v", out)
	}
	if d := decision(t, check("sha256:"+strings.Repeat("0", 64))); d.Data != "pending" || d.Withhold {
		t.Errorf("pending: %+v", d)
	}
}
