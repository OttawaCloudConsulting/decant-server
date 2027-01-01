// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

const example = `{
  "listen": {"api": "127.0.0.1:8081", "gateway": "127.0.0.1:8080", "debug": "127.0.0.1:8082"},
  "database": "/var/lib/decant/decant.db",
  "blob_dir": "/var/lib/decant/blobs",
  "repositories": [
    {"id": "npm-public", "ecosystem": "npm", "upstream": "https://registry.npmjs.org"},
    {"id": "npm-mirror", "ecosystem": "npm", "upstream": "http://10.0.0.5:4873/",
     "artifact_origins": {"https://cdn.example/tarballs/": "http://10.0.0.6/tarballs/"}}
  ],
  "cache": {"metadata_ttl": "2m"},
  "osv": {"base_url": "http://127.0.0.1:9000/osv", "poll_interval": "1h"},
  "trusted_proxies": ["10.0.4.0/24", "2001:db8:1::/48"]
}`

func TestParseConfig(t *testing.T) {
	cfg, err := parseConfig([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen.API != "127.0.0.1:8081" || cfg.Database != "/var/lib/decant/decant.db" || cfg.BlobDir != "/var/lib/decant/blobs" {
		t.Errorf("parsed %+v", cfg)
	}
	if got := cfg.repoIDs(); !slices.Equal(got, []core.RepoID{"npm-public", "npm-mirror"}) {
		t.Errorf("repoIDs = %v", got)
	}
	if got := cfg.repoEcosystems(); !maps.Equal(got, map[core.RepoID]core.Ecosystem{"npm-public": core.NPM, "npm-mirror": core.NPM}) {
		t.Errorf("repoEcosystems = %v", got)
	}
	if cfg.Listen.Debug != "127.0.0.1:8082" || cfg.OSV.BaseURL != "http://127.0.0.1:9000/osv" || time.Duration(cfg.OSV.PollInterval) != time.Hour {
		t.Errorf("parsed listen.debug %q, osv %+v", cfg.Listen.Debug, cfg.OSV)
	}
	if cfg.metadataTTL() != 2*time.Minute {
		t.Errorf("metadataTTL = %v, want 2m", cfg.metadataTTL())
	}
	if got := cfg.cacheRepos(); len(got) != 2 || got[1].ID != "npm-mirror" || got[1].Upstream.String() != "http://10.0.0.5:4873/" ||
		len(got[0].ArtifactOrigins) != 0 || len(got[1].ArtifactOrigins) != 1 ||
		got[1].ArtifactOrigins["https://cdn.example/tarballs/"].String() != "http://10.0.0.6/tarballs/" {
		t.Errorf("cacheRepos = %+v", got)
	}
	if got := cfg.trustedProxies(); !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("10.0.4.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}) {
		t.Errorf("trustedProxies = %v", got)
	}
	minimal := `{"listen": {"api": ":1", "gateway": ":2"}, "database": "d", "blob_dir": "b", "repositories": [{"id": "npm", "ecosystem": "npm", "upstream": "https://registry.npmjs.org"}]}`
	if cfg, err := parseConfig([]byte(minimal)); err != nil || cfg.Listen.Debug != "" || cfg.OSV.BaseURL != "" || cfg.OSV.PollInterval != 0 || cfg.metadataTTL() != 5*time.Minute || len(cfg.trustedProxies()) != 0 {
		t.Errorf("parseConfig without debug or osv: %+v, %v", cfg, err)
	}
}

func TestParseConfigRejects(t *testing.T) {
	for _, tc := range []struct{ name, old, new, want string }{
		{"unknown field", `"database"`, `"admin_token": "x", "database"`, `unknown field "admin_token"`},
		{"trailing data", `]\n}`, `]\n} {}`, "unexpected data"},
		{"api address", `"127.0.0.1:8081"`, `"localhost"`, "listen.api"},
		{"gateway missing", `, "gateway": "127.0.0.1:8080"`, ``, "listen.gateway"},
		{"same listeners", `"127.0.0.1:8080"`, `"127.0.0.1:8081"`, "must differ"},
		{"bug report URL credentials", `"database"`, `"bug_report_url": "https://u:p@tracker.example", "database"`, "bug_report_url"},
		{"bug report URL", `"database"`, `"bug_report_url": "javascript:alert(1)", "database"`, "bug_report_url"},
		{"database", `"database": "/var/lib/decant/decant.db"`, `"database": ""`, "database is required"},
		{"blob dir", `"blob_dir": "/var/lib/decant/blobs",`, ``, "blob_dir is required"},
		{"repository id", `"npm-public"`, `"NPM public"`, "repositories[0].id"},
		{"duplicate id", `"npm-mirror"`, `"npm-public"`, "not unique"},
		{"ecosystem", `"ecosystem": "npm", "upstream": "http:`, `"ecosystem": "example", "upstream": "http:`, "not supported"},
		{"relative upstream", `"https://registry.npmjs.org"`, `"registry.npmjs.org"`, "absolute http or https URL"},
		{"upstream scheme", `"https://registry.npmjs.org"`, `"ftp://registry.npmjs.org"`, "absolute http or https URL"},
		{"relative origin prefix", `"https://cdn.example/tarballs/":`, `"cdn.example/tarballs/":`, "artifact_origins prefix"},
		{"origin prefix scheme", `"https://cdn.example/tarballs/":`, `"file:///tarballs/":`, "artifact_origins prefix"},
		{"origin prefix user info", `"https://cdn.example/tarballs/":`, `"https://u:p@cdn.example/tarballs/":`, "no user info, query or fragment"},
		{"origin prefix query", `"https://cdn.example/tarballs/":`, `"https://cdn.example/tarballs/?a=1":`, "no user info, query or fragment"},
		{"origin prefix empty query", `"https://cdn.example/tarballs/":`, `"https://cdn.example/tarballs?":`, "no user info, query or fragment"},
		{"origin prefix fragment", `"https://cdn.example/tarballs/":`, `"https://cdn.example/tarballs/#":`, "no user info, query or fragment"},
		{"relative origin base", `"http://10.0.0.6/tarballs/"`, `"/tarballs/"`, `artifact_origins["https://cdn.example/tarballs/"]`},
		{"origin base scheme", `"http://10.0.0.6/tarballs/"`, `"ftp://10.0.0.6/tarballs/"`, "absolute http or https URL"},
		{"origin base host", `"http://10.0.0.6/tarballs/"`, `"http:///tarballs/"`, "absolute http or https URL"},
		{"debug not loopback", `"127.0.0.1:8082"`, `"0.0.0.0:8082"`, "must be a loopback address"},
		{"debug on the api address", `"127.0.0.1:8082"`, `"127.0.0.1:8081"`, "listen.debug must differ"},
		{"debug address", `"127.0.0.1:8082"`, `"localhost"`, "listen.debug"},
		{"osv base url", `"http://127.0.0.1:9000/osv"`, `"127.0.0.1:9000/osv"`, "osv.base_url"},
		{"osv poll interval", `"1h"`, `"hourly"`, "invalid duration"},
		{"negative poll interval", `"1h"`, `"-1h"`, "osv.poll_interval must not be negative"},
		{"negative metadata ttl", `"2m"`, `"-2m"`, "cache.metadata_ttl must not be negative"},
		{"trusted proxy that is an address", `"10.0.4.0/24"`, `"10.0.4.1"`, `trusted_proxies[0] "10.0.4.1" must be an address prefix`},
		{"trusted proxy that is a name", `"10.0.4.0/24"`, `"proxy.internal/24"`, `trusted_proxies[0] "proxy.internal/24" must be an address prefix`},
		{"trusted proxy length out of range", `"2001:db8:1::/48"`, `"2001:db8:1::/129"`, `trusted_proxies[1] "2001:db8:1::/129" must be an address prefix`},
		{"trusted proxies that cover every IPv4 address", `"10.0.4.0/24"`, `"0.0.0.0/0"`, `trusted_proxies[0] "0.0.0.0/0" trusts every address`},
		{"trusted proxies that cover every IPv6 address", `"2001:db8:1::/48"`, `"::/0"`, `trusted_proxies[1] "::/0" trusts every address`},
		{"trusted proxies not a list", `["10.0.4.0/24", "2001:db8:1::/48"]`, `"10.0.4.0/24"`, "cannot unmarshal string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.Replace(example, strings.ReplaceAll(tc.old, `\n`, "\n"), strings.ReplaceAll(tc.new, `\n`, "\n"), 1)
			if in == example {
				t.Fatalf("the edit %q matched nothing", tc.old)
			}
			_, err := parseConfig([]byte(in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parseConfig: %v, want an error containing %q", err, tc.want)
			}
		})
	}
	if _, err := parseConfig([]byte(`{"listen": {"api": ":1", "gateway": ":2"}, "database": "d", "blob_dir": "b", "repositories": []}`)); err == nil ||
		!strings.Contains(err.Error(), "at least one repository") {
		t.Errorf("parseConfig with no repositories: %v", err)
	}
}

func TestUnknownEcosystemListsSupported(t *testing.T) {
	_, err := parseConfig([]byte(strings.Replace(example, `"ecosystem": "npm"`, `"ecosystem": "example"`, 1)))
	if err == nil {
		t.Fatal("parseConfig accepted the ecosystem example")
	}
	_, list, ok := strings.Cut(err.Error(), "this build supports ")
	if !ok {
		t.Fatalf("parseConfig: %v, want the supported ecosystems", err)
	}
	listed := strings.Split(list, ", ")
	for e := range adapters {
		if !slices.Contains(listed, string(e)) {
			t.Errorf("parseConfig: %v, want %q listed", err, e)
		}
	}
	if len(listed) != len(adapters)+2 || !slices.Contains(listed, "oci") || !slices.Contains(listed, "helm") {
		t.Errorf("parseConfig lists %q, want %d package and registry ecosystems", listed, len(adapters)+2)
	}
}

func TestRateLimits(t *testing.T) {
	base := `{"listen": {"api": ":1", "gateway": ":2"}, "database": "d", "blob_dir": "b",
		"repositories": [{"id": "npm", "ecosystem": "npm", "upstream": "https://registry.npmjs.org"}]`
	for _, tc := range []struct {
		name, limits string
		want         ratelimit.Config
	}{
		{"absent", ``, ratelimit.Config{
			Consumer: ratelimit.Rate{Burst: 5000, PerSecond: 500}, Source: ratelimit.Rate{Burst: 20000, PerSecond: 2000}}},
		{"consumer only", `{"consumer": {"burst": 20, "per_second": 1}}`, ratelimit.Config{
			Consumer: ratelimit.Rate{Burst: 20, PerSecond: 1}, Source: ratelimit.Rate{Burst: 20000, PerSecond: 2000}}},
		{"both", `{"consumer": {"burst": 1, "per_second": 2}, "source": {"burst": 3, "per_second": 1000000000}}`, ratelimit.Config{
			Consumer: ratelimit.Rate{Burst: 1, PerSecond: 2}, Source: ratelimit.Rate{Burst: 3, PerSecond: 1000000000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := base + `}`
			if tc.limits != "" {
				in = base + `, "rate_limits": ` + tc.limits + `}`
			}
			cfg, err := parseConfig([]byte(in))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.limits(); got != tc.want {
				t.Errorf("limits = %+v, want %+v", got, tc.want)
			}
			if l, err := cfg.limiter(); l == nil || err != nil {
				t.Errorf("limiter = %v, %v; want a Limiter", l, err)
			}
		})
	}
	cfg, err := parseConfig([]byte(base + `, "rate_limits": {"disabled": true}}`))
	if l, lerr := cfg.limiter(); err != nil || l != nil || lerr != nil {
		t.Errorf("disabled: parseConfig %v, limiter %v, %v; want no Limiter", err, l, lerr)
	}
	for _, tc := range []struct{ name, limits, want string }{
		{"empty class", `{"consumer": {}}`, "rate_limits: ratelimit: consumer: burst 0"},
		{"burst only", `{"source": {"burst": 20}}`, "rate_limits: ratelimit: source: per_second 0"},
		{"negative burst", `{"consumer": {"burst": -1, "per_second": 1}}`, "burst -1"},
		{"refill too high", `{"source": {"burst": 1, "per_second": 1000000001}}`, "per_second 1000000001"},
		{"bad class while disabled", `{"disabled": true, "consumer": {"burst": 0, "per_second": 1}}`, "burst 0"},
		{"unknown field", `{"consumer": {"burst": 1, "rate": 1}}`, `unknown field "rate"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig([]byte(base + `, "rate_limits": ` + tc.limits + `}`))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parseConfig: %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

const withProviders = `{"listen": {"api": ":1", "gateway": ":2"}, "database": "d", "blob_dir": "b",
  "repositories": [{"id": "npm", "ecosystem": "npm", "upstream": "https://registry.npmjs.org"}],
  "public_url": "https://decant.example",
  "oidc_providers": [
    {"id": "dex1", "issuer": "https://dex1.example/dex", "client_id": "decant", "client_secret_env": "DEX1_SECRET",
     "scopes": ["profile", "groups"], "username_claim": "name", "groups_claim": "groups", "roles_claim": "groups",
     "role_map": {"admins": "admin", "devs": "developer"}, "default_role": "viewer", "max_sign_in_age": "1h"},
    {"id": "dex2", "issuer": "http://127.0.0.1:5557/dex", "client_id": "decant", "client_secret_env": "DEX2_SECRET"}
  ]}`

// TestProviders: oidc_providers parse with their defaults, preferred_username and 30 days, and
// take each client secret from the variable that the provider names. An empty variable refuses
// serve with a message that names it and the provider.
func TestProviders(t *testing.T) {
	cfg, err := parseConfig([]byte(withProviders))
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"DEX1_SECRET": "s1", "DEX2_SECRET": "s2"}
	got, err := cfg.providers(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	want := []identity.ProviderConfig{
		{ID: "dex1", Issuer: "https://dex1.example/dex", ClientID: "decant", ClientSecret: "s1", Scopes: []string{"profile", "groups"},
			UsernameClaim: "name", GroupsClaim: "groups", RolesClaim: "groups",
			RoleMap: map[string]identity.Role{"admins": identity.RoleAdmin, "devs": identity.RoleDeveloper}, DefaultRole: identity.RoleViewer, MaxSignInAge: time.Hour},
		{ID: "dex2", Issuer: "http://127.0.0.1:5557/dex", ClientID: "decant", ClientSecret: "s2", UsernameClaim: "preferred_username", MaxSignInAge: 30 * 24 * time.Hour},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("providers =\n%+v\nwant\n%+v", got, want)
	}
	delete(env, "DEX2_SECRET")
	if _, err := cfg.providers(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), `oidc_providers[1] "dex2": the environment variable DEX2_SECRET`) {
		t.Errorf("providers with DEX2_SECRET unset: %v, want an error naming dex2 and DEX2_SECRET", err)
	}

	for _, tc := range []struct{ name, old, new, want string }{
		{"no public url", `"public_url": "https://decant.example",`, ``, "public_url"},
		{"public url with a query", `"https://decant.example"`, `"https://decant.example/?a=1"`, "public_url"},
		{"public url missing host", `"https://decant.example"`, `"https://:8080"`, "public_url"},
		{"relative public url", `"https://decant.example"`, `"decant.example"`, "public_url"},
		{"provider id", `"id": "dex1"`, `"id": "Dex 1"`, `oidc_providers[0].id "Dex 1"`},
		{"duplicate id", `"id": "dex2"`, `"id": "dex1"`, `oidc_providers[1].id "dex1" is not unique`},
		{"plain http issuer", `"https://dex1.example/dex"`, `"http://dex1.example/dex"`, "oidc_providers[0].issuer"},
		{"duplicate issuer", `"http://127.0.0.1:5557/dex"`, `"https://dex1.example/dex"`, "oidc_providers[1].issuer"},
		{"no client id", `"client_id": "decant", "client_secret_env": "DEX2_SECRET"`, `"client_secret_env": "DEX2_SECRET"`, "oidc_providers[1].client_id is required"},
		{"no secret variable", `, "client_secret_env": "DEX2_SECRET"`, ``, "oidc_providers[1].client_secret_env"},
		{"secret variable name", `"DEX1_SECRET"`, `"DEX1 SECRET"`, "oidc_providers[0].client_secret_env"},
		{"client secret in the file", `"client_secret_env": "DEX1_SECRET"`, `"client_secret": "x"`, `unknown field "client_secret"`},
		{"unknown role", `"devs": "developer"`, `"devs": "dev"`, `oidc_providers[0].role_map["devs"] "dev"`},
		{"unknown default role", `"default_role": "viewer"`, `"default_role": "root"`, "oidc_providers[0].default_role"},
		{"role map without roles claim", `"roles_claim": "groups",`, ``, "role_map needs roles_claim"},
		{"negative age", `"1h"`, `"-1h"`, "max_sign_in_age must not be negative"},
		{"scope with a space", `"profile", "groups"`, `"profile groups"`, "oidc_providers[0].scopes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.Replace(withProviders, tc.old, tc.new, 1)
			if in == withProviders {
				t.Fatalf("the edit %q matched nothing", tc.old)
			}
			if _, err := parseConfig([]byte(in)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parseConfig: %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestGatewayURL(t *testing.T) {
	parse := func(raw string) (config, error) {
		return parseConfig([]byte(strings.Replace(example, "{", `{"gateway_url":"`+raw+`",`, 1)))
	}
	for _, raw := range []string{"", "http://localhost:8080", "https://mirror.example/gateway", "https://mirror.example/gateway/"} {
		if cfg, err := parse(raw); err != nil || cfg.GatewayURL != raw {
			t.Errorf("gateway_url %q: got %q, %v", raw, cfg.GatewayURL, err)
		}
	}
	for _, raw := range []string{"mirror", "//mirror", "https://:8080", "ftp://mirror", "http://user@mirror", "http://mirror?", "http://mirror?a", "http://mirror#", "http://mirror#frag"} {
		if _, err := parse(raw); err == nil || !strings.Contains(err.Error(), "gateway_url") {
			t.Errorf("gateway_url %q: got %v, want invalid gateway_url", raw, err)
		}
	}
}

func TestRegistryConfig(t *testing.T) {
	const config = `{
		"listen":{"api":":1","gateway":":2"}, "database":"d", "blob_dir":"b",
		"gateway_url":"https://gateway.test", "trivy_cache_dir":"db",
		"repositories":[{"id":"images","ecosystem":"oci","upstream":"https://images.test/"},
			{"id":"charts","ecosystem":"helm","upstream":"https://charts.test"}]}`
	if _, err := parseConfig([]byte(config)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ before, after, want string }{
		{"https://gateway.test", "", "gateway_url"},
		{"https://gateway.test", "https://gateway.test/path", "origins"},
		{"https://gateway.test", "https://gateway.test/%2F", "origins"},
		{"https://images.test/", "https://user@images.test", "origins"},
		{"https://charts.test", "https://charts.test/repo", "origins"},
		{`"images"`, `"v2"`, "reserved"},
		{`"db"`, `""`, "trivy_cache_dir"},
	} {
		_, err := parseConfig([]byte(strings.Replace(config, tc.before, tc.after, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("replacing %q with %q: got %v, want %s", tc.before, tc.after, err, tc.want)
		}
	}
}

func TestHelmRepositoryMode(t *testing.T) {
	const config = `{
        "listen":{"api":":1","gateway":":2"},"database":"d","blob_dir":"b",
        "gateway_url":"https://gateway.test","trivy_cache_dir":"db",
        "repositories":[{"id":"charts","ecosystem":"helm","helm_mode":"index","upstream":"https://chart.test/stable/"},
            {"id":"registry","ecosystem":"helm","helm_mode":"oci","upstream":"https://oci.test"}]}`
	if _, err := parseConfig([]byte(config)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ from, to string }{
		{`"index"`, `"other"`}, {`"helm"`, `"npm"`}, {`"helm"`, `"oci"`},
		{"chart.test/stable/", "user@chart.test/stable/"}, {"stable/", "stable/?query"},
		{"gateway.test", "gateway.test/extra"}, {`"db"`, `""`},
	} {
		if _, err := parseConfig([]byte(strings.Replace(config, tc.from, tc.to, 1))); err == nil {
			t.Errorf("accepted %s replaced by %s", tc.from, tc.to)
		}
	}
}

// TestWarnPlainHTTP checks that each upstream fetched over plain HTTP from a host that is not
// loopback gets one warning naming its field and repository, without the URL's user info, and
// that loopback and https upstreams get none.
func TestWarnPlainHTTP(t *testing.T) {
	cfg, err := parseConfig([]byte(`{
  "listen": {"api": ":1", "gateway": ":2"}, "database": "d", "blob_dir": "b",
  "osv": {"base_url": "http://osv.internal/osv"},
  "repositories": [
    {"id": "npm-mirror", "ecosystem": "npm", "upstream": "http://mirror:s3cret@10.0.0.5:4873/npm/"},
    {"id": "npm-public", "ecosystem": "npm", "upstream": "https://registry.npmjs.org",
     "artifact_origins": {"http://cdn.example/tarballs/": "http://10.0.0.6/tarballs/", "https://a.example/": "http://localhost:8000/"}},
    {"id": "npm-local", "ecosystem": "npm", "upstream": "http://127.0.0.1:4873/"},
    {"id": "npm-local6", "ecosystem": "npm", "upstream": "http://[::1]:4873/"}
  ]}`))
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cfg.warnPlainHTTP(slog.New(slog.NewJSONHandler(&logs, nil)))
	if strings.Contains(logs.String(), "s3cret") || strings.Contains(logs.String(), "mirror:") {
		t.Errorf("a warning printed user info: %s", logs.String())
	}
	var got []string
	for line := range strings.Lines(logs.String()) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec["level"] != "WARN" {
			t.Errorf("level %v, want WARN", rec["level"])
		}
		got = append(got, fmt.Sprint(rec["field"], " ", rec["repository"], " ", rec["url"]))
	}
	want := []string{
		"osv.base_url <nil> http://osv.internal",
		"repositories[0].upstream npm-mirror http://10.0.0.5:4873",
		`repositories[1].artifact_origins["http://cdn.example/tarballs/"] npm-public http://10.0.0.6`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
