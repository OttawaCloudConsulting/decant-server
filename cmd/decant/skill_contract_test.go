// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// TestVulnerabilitySkillContract holds the vulnerability skill to its outline and to the
// check route as the desktop serves it.
func TestVulnerabilitySkillContract(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile("skills/" + name + "/SKILL.md")
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	skill := read("decant-vulnerabilities")

	if n := len(strings.Fields(skill)); n >= 2000 {
		t.Errorf("the skill has %d words, want under 2,000", n)
	}
	if !strings.HasPrefix(skill, "---\nname: decant-vulnerabilities\n") || !strings.Contains(read("decant"), "`decant-vulnerabilities`") {
		t.Error("the pull skill must point to this skill by its name")
	}
	at := 0
	for i, name := range []string{"Collect", "Report", "Offer three fix levels", "Remediate", "Verify", "Never"} {
		next := strings.Index(skill[at:], fmt.Sprintf("\n## %d. %s\n", i+1, name))
		if next < 0 {
			t.Fatalf("section %d, %s, is missing or out of order", i+1, name)
		}
		at += next
	}
	for i, level := range []string{"Fix it for me", "Critical and High", "Triaged fixes"} {
		if !strings.Contains(skill, fmt.Sprintf("\n%d. **%s** — ", i+1, level)) {
			t.Errorf("fix level %d must be named %q", i+1, level)
		}
	}
	if strings.Count(skill, "`SCAN_WAIT` = ") != 1 || strings.Count(skill, "minute") != 1 || strings.Count(skill, "`SCAN_WAIT`") < 2 {
		t.Error("SCAN_WAIT must get its value once, as a constant, and be used by name")
	}
	// The desktop replaces this address with the gateway's, so the skill may name no other.
	if n := strings.Count(skill, "127.0.0.1:4874"); n == 0 || n != strings.Count(skill, "127.0.0.1") {
		t.Error("every loopback address must be the 127.0.0.1:4874 placeholder")
	}
	for _, state := range []core.DataState{core.Pending, core.Stale, core.Unavailable, core.Unparseable} {
		if name := policy.DataStateName(state); !strings.Contains(skill, "`\""+name+"\"`") {
			t.Errorf("the skill does not name the data state %q", name)
		}
	}

	// Send each request the skill shows, as the skill says to send it.
	methods := regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b`).FindAllString(skill, -1)
	// A route is any path that follows the gateway's address or starts a word.
	routes := regexp.MustCompile("(?:http://127\\.0\\.0\\.1:4874|[\\s`])(/[^\\s`]+)").FindAllStringSubmatch(skill, -1)
	media := regexp.MustCompile("`Content-Type: ([^`]+)`").FindStringSubmatch(skill)
	examples := regexp.MustCompile("(?s)```json\n(.*?)```").FindAllStringSubmatch(skill, -1)
	if len(methods) == 0 || len(routes) == 0 || media == nil || len(examples) == 0 {
		t.Fatalf("the skill must show a request: methods %q, routes %q, media type %q, %d examples", methods, routes, media, len(examples))
	}
	cfg := desktopTestConfig(t, http.NotFound)
	err := run(t.Context(), cfg, "", func(http.Handler) error {
		for _, method := range methods {
			for _, route := range routes {
				for _, example := range examples {
					req, err := http.NewRequest(method, cfg.GatewayURL+route[1], strings.NewReader(example[1]))
					if err != nil {
						t.Fatal(err)
					}
					req.Header.Set("Content-Type", media[1])
					resp, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					var out api.AgentCheckResponse
					err = json.NewDecoder(resp.Body).Decode(&out)
					resp.Body.Close()
					if err != nil || resp.StatusCode != 200 {
						t.Errorf("%s %s answered %d, %v: %s", method, route[1], resp.StatusCode, err, example[1])
					} else if !strings.Contains(skill, fmt.Sprintf("`schema_version` is not `%d`", out.SchemaVersion)) {
						t.Errorf("the skill does not accept schema_version %d", out.SchemaVersion)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Collect the JSON names of the route's types, with every omitzero field filled in.
	// The route answers each version with one decision of policy.DecisionsJSON.
	var request api.AgentCheckRequest
	var response api.AgentCheckResponse
	var decided core.PackageDecisions
	for _, v := range []any{&request, &response, &decided} {
		fill(reflect.ValueOf(v).Elem())
	}
	var doc struct{ Decisions []json.RawMessage }
	if b, err := json.Marshal(policy.DecisionsJSON(decided)); err != nil || json.Unmarshal(b, &doc) != nil || len(doc.Decisions) != 1 {
		t.Fatalf("decisions: %s, %v", b, err)
	}
	response.Versions[0].Decision = doc.Decisions[0]
	names := map[string]bool{}
	for _, v := range []any{request, response} {
		var tree any
		if b, err := json.Marshal(v); err != nil || json.Unmarshal(b, &tree) != nil {
			t.Fatalf("%T: %s, %v", v, b, err)
		}
		jsonNames(names, "", tree)
	}

	// A bare lower-case code span names a JSON field, and a.b names b inside a. Values are
	// written as JSON. The three exceptions are keys of package.json and package-lock.json.
	field := regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)
	checked := 0
	for _, m := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(skill, -1) {
		span := m[1]
		if !field.MatchString(span) || json.Valid([]byte(span)) || slices.Contains([]string{"overrides", "resolved", "integrity"}, span) {
			continue
		}
		checked++
		parts := strings.Split(span, ".")
		for i, part := range parts {
			if !names[part] || i > 0 && !names[parts[i-1]+"."+part] {
				t.Errorf("the skill names `%s`, which the check route's JSON does not have", span)
				break
			}
		}
	}
	if checked == 0 {
		t.Error("found no field names in the skill")
	}
}

// fill gives every settable field under v a value that is not zero.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Map:
		key, value := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(key)
		fill(value)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, value)
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int:
		v.SetInt(1)
	case reflect.Uint8, reflect.Uint64:
		v.SetUint(1)
	}
}

// jsonNames adds every object key under v, and every parent.child pair of keys.
func jsonNames(names map[string]bool, parent string, v any) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			names[k], names[parent+"."+k] = true, true
			jsonNames(names, k, child)
		}
	case []any:
		for _, child := range v {
			jsonNames(names, parent, child)
		}
	}
}
