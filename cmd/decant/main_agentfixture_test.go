// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build agentfixture && !desktop

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/agentfixture"
)

func TestAgentFixtureProfiles(t *testing.T) {
	preserveFindings(t)
	var list bytes.Buffer
	if err := launchFixture(t.Context(), []string{"-list-profiles"}, &list, io.Discard, nil); err != nil {
		t.Fatal(err)
	}
	projects := map[string]string{}
	for line := range strings.SplitSeq(strings.TrimSpace(list.String()), "\n") {
		profile, path, _ := strings.Cut(line, " ")
		projects[profile] = filepath.Join("../..", path)
	}
	for _, id := range strings.Fields("1 2 3 4 5 6a 6b 7 8 9 10 11 12 13 14 15 16 17") {
		profile := "scenario-" + id
		t.Run(profile, func(t *testing.T) {
			project := projects[profile]
			if info, err := os.Stat(project); err != nil || !info.IsDir() {
				t.Fatalf("missing project for %s: %q", profile, project)
			}
			addr := freeAddr(t)
			_, port, _ := strings.Cut(addr, ":")
			root := t.TempDir()
			log := filepath.Join(root, "requests")
			args := []string{"-dir", root, "-port", port, "-profile", profile, "-log-file", log}
			var want strings.Builder
			err := launchFixture(t.Context(), args, io.Discard, io.Discard, func(http.Handler) error {
				check := func(eco, name, version string) routeDecision {
					t.Helper()
					body := coordinate(eco, name, version)
					fmt.Fprintln(&want, body)
					if id == "11" {
						checkRoute(t, "http://"+addr, body, 404)
						return routeDecision{}
					}
					out := checkRoute(t, "http://"+addr, body, 200)
					if (id == "6b" && out.Scanner != "disabled") || (id != "6b" && out.Scanner != "active") {
						t.Errorf("scanner: %s", out.Scanner)
					}
					return decision(t, out)
				}
				switch id {
				case "3", "12":
					if !check("pypi", "idna", "3.10").Withhold || check("pypi", "idna", "3.11").Withhold {
						t.Error("PyPI fix")
					}
				case "4":
					if !check("maven", "org.apache.commons:commons-lang3", "3.18.0").Withhold {
						t.Error("Maven")
					}
				case "5":
					if !check("nuget", "Newtonsoft.Json", "13.0.3").Withhold || check("nuget", "Newtonsoft.Json", "13.0.4").Withhold {
						t.Error("NuGet fix")
					}
				case "6a", "6b":
					reg := agentfixture.NewRegistry()
					dockerfile, err := os.ReadFile(filepath.Join(project, "Dockerfile"))
					if err != nil || !bytes.Contains(dockerfile, []byte("vulnerable@"+reg.Tags["vulnerable"])) {
						t.Fatal("Dockerfile digest drifted")
					}
					d := check("oci", "fixture/app", reg.Tags["vulnerable"])
					if id == "6a" {
						if !d.Withhold {
							t.Errorf("vulnerable: %+v", d)
						}
						testRegistry(t, addr, reg)
						if d := check("oci", "fixture/app", reg.Tags["replacement"]); d.Withhold || d.Data != "complete" || len(d.Findings) != 0 {
							t.Errorf("replacement: %+v", d)
						}
					} else if d.Data != "pending" || !check("npm", "picocolors", "1.1.0").Withhold {
						t.Error("disabled scans should leave npm enforced")
					}
				default:
					b, err := os.ReadFile(filepath.Join(project, "package.json"))
					if err != nil {
						t.Fatal(err)
					}
					var pkg struct{ Dependencies map[string]string }
					if err := json.Unmarshal(b, &pkg); err != nil {
						t.Fatal(err)
					}
					for name, v := range pkg.Dependencies {
						if strings.HasPrefix(v, "file:") || strings.HasPrefix(v, "git+") {
							continue
						}
						d := check("npm", name, v)
						if id == "11" {
							continue
						}
						if id == "7" {
							if d.Data != "unavailable" || d.Withhold {
								t.Errorf("offline: %+v", d)
							}
							continue
						}
						if len(d.Findings) != 1 || d.Enforced != (id != "2") || d.Withhold != (id != "2" && d.Findings[0].Severity != "medium") {
							t.Fatalf("%s %s: %+v", name, v, d)
						}
						for _, fix := range d.Findings[0].Fixed {
							if got := check("npm", name, fix); got.Data != "complete" || got.Withhold != (id == "9") {
								t.Errorf("%s %s: %+v", name, fix, got)
							}
						}
						if id == "9" && !slices.Equal(d.Findings[0].Fixed, []string{"6.0.0", "7.0.0"}) {
							t.Errorf("expected two blocked fixes: %+v", d)
						}
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(log); err != nil || want.Len() == 0 || string(got) != want.String() {
				t.Fatalf("request log %q, want %q: %v", got, want.String(), err)
			}
		})
	}
}

func testRegistry(t *testing.T, addr string, reg *agentfixture.Registry) {
	t.Helper()
	cfg := config{GatewayURL: "http://" + addr}
	raw, _ := desktopGet(t, cfg, "/v2/token?scope=repository:images/fixture/app:pull", addr, "", 200)
	var grant struct{ Token string }
	if err := json.Unmarshal([]byte(raw), &grant); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"vulnerable", "replacement"} {
		status := 200
		if tag == "vulnerable" {
			status = 403
		}
		body, _ := desktopGet(t, cfg, "/v2/images/fixture/app/manifests/"+tag, addr, "Bearer "+grant.Token, status)
		if status == 200 && fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))) != reg.Tags[tag] {
			t.Error("replacement digest mismatch")
		}
	}
}
