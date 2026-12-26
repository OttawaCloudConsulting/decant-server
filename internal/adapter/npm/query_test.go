// SPDX-License-Identifier: AGPL-3.0-or-later

package npm_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestParseAdvisoryQuery(t *testing.T) {
	a := npm.Adapter{}
	req, err := a.Parse(core.Inbound{
		Method: "POST", Path: "/-/npm/v1/security/advisories/bulk",
		Header: map[string][]string{"Authorization": {"Bearer test"}},
	})
	if err != nil || req.Kind != adapter.AdvisoryQuery || req.Credential != (core.PresentedCredential{Scheme: "bearer", Secret: "test"}) {
		t.Fatalf("bulk request: %+v, %v", req, err)
	}
	got, err := a.ParseAdvisoryQuery([]byte(`{"@scope\/Pkg":["1.2.3","1.2.3","2.0.0-beta.1+build"],"a":["0.0.0"]}`))
	want := []adapter.PackageQuery{
		{Package: core.PackageRef{Ecosystem: core.NPM, Name: "@scope/Pkg"}, Versions: []core.VersionRef{{Version: "1.2.3"}, {Version: "2.0.0-beta.1+build"}}},
		{Package: core.PackageRef{Ecosystem: core.NPM, Name: "a"}, Versions: []core.VersionRef{{Version: "0.0.0"}}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("bulk query: %+v, %v; want %+v", got, err, want)
	}
	for _, body := range []string{
		"", "[]", "null", "{}{}", `{"a":null}`, `{"a":[]}`, `{"a":"1.0.0"}`, `{"a":[true]}`,
		`{"a":["1.0.0"]`, `{"a":["1.0.0"],"\u0061":["2.0.0"]}`, `{"a":["1.0.0",null]}`,
		`{"@scope":["1.2.3"]}`, `{"a/b":["1.2.3"]}`, `{"@scope/..":["1.2.3"]}`,
		`{"a":[""]}`, `{"a":["latest"]}`, `{"a":["1.0.0 || *"]}`,
	} {
		if _, err := a.ParseAdvisoryQuery([]byte(body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestAdvisoryQueryCounts(t *testing.T) {
	var packages strings.Builder
	for i := range 4097 {
		fmt.Fprintf(&packages, `"p%d":["1.0.0"],`, i)
	}
	for _, body := range []string{
		"{" + strings.TrimSuffix(packages.String(), ",") + "}",
		`{"a":[` + strings.Repeat(`"1.0.0",`, 8191) + `"1.0.0"],"b":["1.0.0"]}`,
	} {
		if _, err := (npm.Adapter{}).ParseAdvisoryQuery([]byte(body)); !errors.Is(err, adapter.ErrQueryTooLarge) {
			t.Errorf("oversize query: %v", err)
		}
	}
}

func TestRenderAdvisoryQuery(t *testing.T) {
	first := core.Finding{ID: "A", Summary: "one", URL: "https://example.org/A", Severity: core.SeverityMedium, Source: "Example DB via OSV, CC-BY-4.0", Affected: core.VersionSet{All: true}}
	second := core.Finding{ID: "B", Severity: core.SeverityLow}
	resp, err := (npm.Adapter{}).RenderAdvisoryQuery([]core.PackageDecisions{{
		Package: core.PackageRef{Ecosystem: core.NPM, Name: "@org/pkg"},
		Decisions: []core.Decision{
			{Version: core.VersionRef{Version: "1.0.0"}, Effect: core.EffectWarn, Findings: []core.Finding{first, second}},
			{Version: core.VersionRef{Version: "1.0.1"}, Effect: core.EffectAllow, Findings: []core.Finding{first}},
			{Version: core.VersionRef{Version: "1.0.2"}, Effect: core.EffectBlock, Findings: []core.Finding{first}},
			{Version: core.VersionRef{Version: "1.0.3"}, Effect: core.EffectWarn, Findings: []core.Finding{first}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string][]map[string]string
	want := map[string][]map[string]string{"@org/pkg": {
		{"id": "A", "name": "@org/pkg", "title": "one (source: Example DB via OSV, CC-BY-4.0)", "url": "https://example.org/A", "severity": "moderate", "vulnerable_versions": "1.0.0 || 1.0.3", "source": "Example DB via OSV, CC-BY-4.0"},
		{"id": "B", "name": "@org/pkg", "title": "B", "url": "https://osv.dev/vulnerability/B", "severity": "low", "vulnerable_versions": "1.0.0"},
	}}
	if err := json.Unmarshal(resp.Body, &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("bulk response: %s, %v; want %+v", resp.Body, err, want)
	}
}
