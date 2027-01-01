// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity/oidc"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

// config is the file that decant serve reads. Relative paths are relative to the working
// directory. Secrets never go in it: the bootstrap token comes from DECANT_BOOTSTRAP_TOKEN, and
// each OIDC provider's client secret from the environment variable that the provider names.
type config struct {
	Listen struct {
		// API serves the management API.
		API string `json:"api"`
		// Gateway serves package traffic, each repository under /<id>/.
		Gateway string `json:"gateway"`
		// Debug, when set, serves /debug/vars and /debug/cache without authentication, so it must be a
		// loopback address.
		Debug string `json:"debug"`
	} `json:"listen"`
	Database      string       `json:"database"`
	BlobDir       string       `json:"blob_dir"`
	TrivyCacheDir string       `json:"trivy_cache_dir"`
	Repositories  []repository `json:"repositories"`
	Cache         struct {
		// MetadataTTL is how long a cached packument is served before the next read revalidates
		// it upstream, such as "5m". Zero means 5 minutes, the registry's own max-age.
		MetadataTTL duration `json:"metadata_ttl"`
	} `json:"cache"`
	AuditRetention auditRetention `json:"audit_retention"`
	// RateLimits limits each consumer's and each source address's package requests, per process.
	RateLimits struct {
		// Disabled turns both limits off.
		Disabled bool `json:"disabled"`
		// Consumer and Source each replace their default in defaultLimits when set.
		Consumer *rate `json:"consumer"`
		Source   *rate `json:"source"`
	} `json:"rate_limits"`
	OSV struct {
		// BaseURL serves the OSV export. Empty means the public bucket.
		BaseURL string `json:"base_url"`
		// PollInterval is the wait between OSV syncs, such as "10m". Zero means 10 minutes.
		PollInterval duration `json:"poll_interval"`
	} `json:"osv"`
	// TrustedProxies are the address prefixes of the reverse proxies in front of the gateway and
	// the management API, such as ["10.0.4.0/24"]. Behind one, decant judges and audits a request,
	// and limits and audits a sign-in, by the client address that the proxies appended to
	// X-Forwarded-For. A request from an address in these prefixes can name any source, so list
	// only proxies. Empty means decant trusts no proxy, and every request's source is its socket
	// peer.
	TrustedProxies []string `json:"trusted_proxies"`
	// PublicURL is where people's browsers reach the management API, such as
	// https://decant.example.com. Each provider's redirect URI is
	// <public_url>/api/v1/auth/<id>/callback. oidc_providers need it.
	PublicURL string `json:"public_url"`

	GatewayURL string `json:"gateway_url"`
	// BugReportURL is where the console's Report a bug goes. Empty means Decant's public issue
	// form, an http or https URL an internal tracker, and "off" removes it.
	BugReportURL string `json:"bug_report_url"`
	// OIDCProviders are the OpenID Connect providers that people sign in through, side by side.
	// A change needs a restart.
	OIDCProviders []oidcProvider `json:"oidc_providers"`
}

// oidcProvider is one OpenID Connect provider (decision 10 of the fifth slice).
type oidcProvider struct {
	// ID names the provider: a person from it is <id>:<username>, and a group <id>:<group>. It
	// follows the account-name grammar.
	ID string `json:"id"`
	// Issuer is exactly as the provider's discovery document names it, an https URL, or http to a
	// loopback address.
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// ClientSecretEnv names the environment variable that holds the client secret. decant
	// refuses to start when it is empty.
	ClientSecretEnv string `json:"client_secret_env"`
	// Scopes are requested beside openid, such as ["profile", "groups"].
	Scopes []string `json:"scopes"`
	// UsernameClaim names the claim that names a person at their first sign-in. Empty means
	// preferred_username.
	UsernameClaim string `json:"username_claim"`
	// GroupsClaim names the claim that holds a person's groups, such as groups or cognito:groups.
	// Empty means the provider gives no groups.
	GroupsClaim string `json:"groups_claim"`
	// RolesClaim names the claim whose values RoleMap maps to roles, such as roles. It may name
	// the same claim as GroupsClaim.
	RolesClaim string                   `json:"roles_claim"`
	RoleMap    map[string]identity.Role `json:"role_map"`
	// DefaultRole is the role of a person none of whose roles_claim values role_map maps.
	DefaultRole identity.Role `json:"default_role"`
	// MaxSignInAge is how long a person's sessions and tokens work after their last sign-in
	// through the provider, such as "720h". Zero means 30 days.
	MaxSignInAge duration `json:"max_sign_in_age"`
}

// Defaults of a provider's fields, from decisions 2 and 7 of the fifth slice.
const (
	defaultUsernameClaim = "preferred_username"
	defaultMaxSignInAge  = 30 * 24 * time.Hour
)

// envName is the grammar of an environment variable's name that client_secret_env may give.
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// rate is one class of token buckets: Burst tokens when full, refilled at PerSecond.
type rate struct {
	Burst     int `json:"burst"`
	PerSecond int `json:"per_second"`
}

// defaultLimits are the limits when rate_limits does not set them. A consumer's burst covers two
// of the largest measured installs at once, and a source address gets 4 times a consumer's
// limits, for CI behind NAT.
var defaultLimits = ratelimit.Config{
	Consumer: ratelimit.Rate{Burst: 5000, PerSecond: 500},
	Source:   ratelimit.Rate{Burst: 20000, PerSecond: 2000},
}

// duration is a time.Duration written as a Go duration string.
type duration time.Duration

func (d *duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = duration(v)
	return err
}

type repository struct {
	ID        core.RepoID    `json:"id"`
	Ecosystem core.Ecosystem `json:"ecosystem"`
	Upstream  string         `json:"upstream"`
	HelmMode  string         `json:"helm_mode"`
	// ArtifactOrigins maps a URL prefix that the upstream's metadata may list files under to the
	// base URL that decant fetches those files from, such as
	// {"https://files.pythonhosted.org/packages/": "https://files.pythonhosted.org/packages/"}.
	ArtifactOrigins map[string]string `json:"artifact_origins"`
}

var repoID = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func loadConfig(path string) (config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return config{}, err
	}
	cfg, err := parseConfig(b)
	if err != nil {
		return config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func parseConfig(b []byte) (config, error) {
	var cfg config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return config{}, err
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return config{}, errors.New("unexpected data after the JSON object")
	}
	return cfg, cfg.validate()
}

func (c config) validate() error {
	for _, l := range []struct{ name, addr string }{{"listen.api", c.Listen.API}, {"listen.gateway", c.Listen.Gateway}} {
		if _, _, err := net.SplitHostPort(l.addr); err != nil {
			return fmt.Errorf("%s: %w", l.name, err)
		}
	}
	if c.Listen.API == c.Listen.Gateway {
		return errors.New("listen.api and listen.gateway must differ")
	}
	if c.Listen.Debug != "" {
		host, _, err := net.SplitHostPort(c.Listen.Debug)
		if err != nil {
			return fmt.Errorf("listen.debug: %w", err)
		}
		if ip, err := netip.ParseAddr(host); host != "localhost" && (err != nil || !ip.IsLoopback()) {
			return fmt.Errorf("listen.debug %q must be a loopback address", c.Listen.Debug)
		}
		if c.Listen.Debug == c.Listen.API || c.Listen.Debug == c.Listen.Gateway {
			return errors.New("listen.debug must differ from listen.api and listen.gateway")
		}
	}
	if _, ok := httpURL(c.OSV.BaseURL); c.OSV.BaseURL != "" && !ok {
		return fmt.Errorf("osv.base_url %q must be an absolute http or https URL", c.OSV.BaseURL)
	}
	// Every signed-in user sees this URL, so it may hold no credentials.
	if u, ok := httpURL(c.BugReportURL); c.BugReportURL != "" && c.BugReportURL != api.BugReportsOff && (!ok || u.User != nil) {
		return fmt.Errorf("bug_report_url must be %q or an absolute http or https URL with no user info", api.BugReportsOff)
	}
	if c.OSV.PollInterval < 0 {
		return errors.New("osv.poll_interval must not be negative")
	}
	if err := c.AuditRetention.validate(); err != nil {
		return err
	}
	if c.Cache.MetadataTTL < 0 {
		return errors.New("cache.metadata_ttl must not be negative")
	}
	for i, p := range c.TrustedProxies {
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return fmt.Errorf("trusted_proxies[%d] %q must be an address prefix, such as 10.0.4.0/24 or 2001:db8::/48", i, p)
		}
		if prefix.Bits() == 0 {
			return fmt.Errorf("trusted_proxies[%d] %q trusts every address, so any client could choose its own source", i, p)
		}
	}
	if c.Database == "" {
		return errors.New("database is required")
	}
	if c.BlobDir == "" {
		return errors.New("blob_dir is required")
	}
	if len(c.Repositories) == 0 {
		return errors.New("at least one repository is required")
	}
	seen := map[core.RepoID]bool{}
	for i, r := range c.Repositories {
		switch {
		case !repoID.MatchString(string(r.ID)):
			return fmt.Errorf("repositories[%d].id %q must be 1 to 63 lower-case letters, digits or hyphens, and start and end with a letter or digit", i, r.ID)
		case seen[r.ID]:
			return fmt.Errorf("repositories[%d].id %q is not unique", i, r.ID)
		case r.HelmMode != "" && (r.Ecosystem != core.Helm || r.HelmMode != "index" && r.HelmMode != "oci"):
			return fmt.Errorf("repositories[%d].helm_mode must be index or oci on a helm repository", i)
		case adapters[r.Ecosystem] == nil && !registryEcosystem(r.Ecosystem):
			return fmt.Errorf("repositories[%d].ecosystem %q is not supported; this build supports %s", i, r.Ecosystem, supported())
		}
		seen[r.ID] = true
		if registryEcosystem(r.Ecosystem) {
			if r.HelmMode == "index" {
				if !originURL(c.GatewayURL) || !baseURL(r.Upstream) {
					return fmt.Errorf("repositories[%d]: Helm index requires a gateway_url origin and an upstream base URL without credentials, query or fragment", i)
				}
			} else if !originURL(c.GatewayURL) || !originURL(r.Upstream) {
				return fmt.Errorf("repositories[%d]: registry upstream and gateway_url must be origins without paths, credentials, queries or fragments", i)
			}
			if c.TrivyCacheDir == "" {
				return errors.New("trivy_cache_dir is required for registry repositories")
			}
		}
		if _, ok := httpURL(r.Upstream); !ok {
			return fmt.Errorf("repositories[%d].upstream %q must be an absolute http or https URL", i, r.Upstream)
		}
		for _, prefix := range slices.Sorted(maps.Keys(r.ArtifactOrigins)) {
			if u, ok := httpURL(prefix); !ok || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(prefix, "#") {
				return fmt.Errorf("repositories[%d].artifact_origins prefix %q must be an absolute http or https URL with no user info, query or fragment", i, prefix)
			}
			if _, ok := httpURL(r.ArtifactOrigins[prefix]); !ok {
				return fmt.Errorf("repositories[%d].artifact_origins[%q] %q must be an absolute http or https URL", i, prefix, r.ArtifactOrigins[prefix])
			}
		}
	}
	for _, r := range c.Repositories {
		if registryEcosystem(r.Ecosystem) && seen["v2"] {
			return errors.New("repository id v2 is reserved when registry repositories are configured")
		}
	}
	if _, err := ratelimit.New(c.limits()); err != nil {
		return fmt.Errorf("rate_limits: %w", err)
	}
	if c.GatewayURL != "" && !baseURL(c.GatewayURL) {
		return fmt.Errorf("gateway_url must be an absolute http or https URL with no user info, query or fragment")
	}
	return c.validateProviders()
}

// validateProviders checks public_url and oidc_providers. It does not read the client secrets,
// which only serve needs.
func (c config) validateProviders() error {
	if c.PublicURL != "" || len(c.OIDCProviders) > 0 {
		if !baseURL(c.PublicURL) {
			return fmt.Errorf("public_url %q must be an absolute http or https URL with no user info, query or fragment, and oidc_providers need it", c.PublicURL)
		}
	}
	ids, issuers := map[string]bool{}, map[string]bool{}
	for i, p := range c.OIDCProviders {
		at := fmt.Sprintf("oidc_providers[%d]", i)
		switch {
		case !repoID.MatchString(p.ID):
			return fmt.Errorf("%s.id %q must be 1 to 63 lower-case letters, digits or hyphens, and start and end with a letter or digit", at, p.ID)
		case ids[p.ID]:
			return fmt.Errorf("%s.id %q is not unique", at, p.ID)
		case oidc.CheckURL(p.Issuer) != nil:
			return fmt.Errorf("%s.issuer %q must be an https URL, or http to a loopback address", at, p.Issuer)
		case issuers[p.Issuer]:
			return fmt.Errorf("%s.issuer %q is another provider's too; a person is keyed by issuer and subject, so each provider needs its own", at, p.Issuer)
		case p.ClientID == "":
			return fmt.Errorf("%s.client_id is required", at)
		case !envName.MatchString(p.ClientSecretEnv):
			return fmt.Errorf("%s.client_secret_env %q must name an environment variable, such as DECANT_DEX_CLIENT_SECRET", at, p.ClientSecretEnv)
		case p.DefaultRole != "" && !p.DefaultRole.Valid():
			return fmt.Errorf("%s.default_role %q is not one of viewer, developer, security_analyst, policy_admin and admin", at, p.DefaultRole)
		case len(p.RoleMap) > 0 && p.RolesClaim == "":
			return fmt.Errorf("%s.role_map needs roles_claim, the claim whose values it maps", at)
		case p.MaxSignInAge < 0:
			return fmt.Errorf("%s.max_sign_in_age must not be negative", at)
		}
		for _, v := range slices.Sorted(maps.Keys(p.RoleMap)) {
			if !p.RoleMap[v].Valid() {
				return fmt.Errorf("%s.role_map[%q] %q is not one of viewer, developer, security_analyst, policy_admin and admin", at, v, p.RoleMap[v])
			}
		}
		for _, sc := range p.Scopes {
			if sc == "" || strings.ContainsFunc(sc, func(r rune) bool { return r <= ' ' || r == '"' || r == '\\' || r > '~' }) {
				return fmt.Errorf("%s.scopes holds %q, which is not a scope", at, sc)
			}
		}
		ids[p.ID], issuers[p.Issuer] = true, true
	}
	return nil
}

// providers returns oidc_providers with their defaults and their client secrets from getenv. A
// provider whose secret variable is empty is an error that names it.
func (c config) providers(getenv func(string) string) ([]identity.ProviderConfig, error) {
	var out []identity.ProviderConfig
	for i, p := range c.OIDCProviders {
		secret := getenv(p.ClientSecretEnv)
		if secret == "" {
			return nil, fmt.Errorf("oidc_providers[%d] %q: the environment variable %s, which client_secret_env names, is empty", i, p.ID, p.ClientSecretEnv)
		}
		age := time.Duration(p.MaxSignInAge)
		if age == 0 {
			age = defaultMaxSignInAge
		}
		out = append(out, identity.ProviderConfig{ID: p.ID, Issuer: p.Issuer, ClientID: p.ClientID, ClientSecret: secret,
			Scopes: p.Scopes, UsernameClaim: cmp.Or(p.UsernameClaim, defaultUsernameClaim), GroupsClaim: p.GroupsClaim,
			RolesClaim: p.RolesClaim, RoleMap: p.RoleMap, DefaultRole: p.DefaultRole, MaxSignInAge: age})
	}
	return out, nil
}

// warnPlainHTTP logs one warning for each upstream that decant fetches over plain HTTP from a host
// that is not loopback: an attacker on the path can swap a package together with the hashes that
// vouch for it, or strip advisories from the OSV feed. Plain HTTP stays allowed for air-gapped
// mirrors and test fixtures. A warning names the URL by scheme and host only, so it never prints
// user info.
func (c config) warnPlainHTTP(log *slog.Logger) {
	warn := func(field string, repo core.RepoID, raw string) {
		u, ok := httpURL(raw)
		if !ok || u.Scheme != "http" {
			return
		}
		if ip, err := netip.ParseAddr(u.Hostname()); u.Hostname() == "localhost" || err == nil && ip.IsLoopback() {
			return
		}
		args := []any{"field", field}
		if repo != "" {
			args = append(args, "repository", repo)
		}
		log.Warn("upstream uses plain HTTP, so an attacker on the network path can change what decant fetches from it",
			append(args, "url", u.Scheme+"://"+u.Host)...)
	}
	warn("osv.base_url", "", c.OSV.BaseURL)
	for i, r := range c.Repositories {
		warn(fmt.Sprintf("repositories[%d].upstream", i), r.ID, r.Upstream)
		for _, prefix := range slices.Sorted(maps.Keys(r.ArtifactOrigins)) {
			warn(fmt.Sprintf("repositories[%d].artifact_origins[%q]", i, prefix), r.ID, r.ArtifactOrigins[prefix])
		}
	}
}

func baseURL(raw string) bool {
	u, ok := httpURL(raw)
	return ok && u.Hostname() != "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && !strings.Contains(raw, "#")
}

func originURL(raw string) bool {
	u, ok := httpURL(raw)
	return ok && baseURL(raw) && (u.EscapedPath() == "" || u.EscapedPath() == "/")
}

func registryEcosystem(e core.Ecosystem) bool {
	return e == core.OCI || e == core.Helm
}

func httpURL(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	return u, err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func supported() string {
	names := []string{string(core.OCI), string(core.Helm)}
	for e := range adapters {
		names = append(names, string(e))
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}

func (c config) repoIDs() []core.RepoID {
	ids := make([]core.RepoID, len(c.Repositories))
	for i, r := range c.Repositories {
		ids[i] = r.ID
	}
	return ids
}

// trustedProxies is trusted_proxies, parsed.
func (c config) trustedProxies() []netip.Prefix {
	prefixes := make([]netip.Prefix, len(c.TrustedProxies))
	for i, p := range c.TrustedProxies {
		prefixes[i], _ = netip.ParsePrefix(p)
	}
	return prefixes
}

// metadataTTL is cache.metadata_ttl with its default.
func (c config) metadataTTL() time.Duration {
	if c.Cache.MetadataTTL == 0 {
		return 5 * time.Minute
	}
	return time.Duration(c.Cache.MetadataTTL)
}

// limits is rate_limits with its defaults. It ignores Disabled, so that validate checks the
// limits that a disabled configuration would turn back on.
func (c config) limits() ratelimit.Config {
	l := defaultLimits
	if r := c.RateLimits.Consumer; r != nil {
		l.Consumer = ratelimit.Rate(*r)
	}
	if r := c.RateLimits.Source; r != nil {
		l.Source = ratelimit.Rate(*r)
	}
	return l
}

// limiter returns the Limiter that rate_limits describes, or nil when rate_limits.disabled is set.
func (c config) limiter() (*ratelimit.Limiter, error) {
	if c.RateLimits.Disabled {
		return nil, nil
	}
	return ratelimit.New(c.limits())
}

const goProxyRedirectOrigin = "https://storage.googleapis.com/proxy-golang-org-prod/"

func (c config) cacheRepos() []cache.Repo {
	repos := make([]cache.Repo, len(c.Repositories))
	for i, r := range c.Repositories {
		u, _ := url.Parse(r.Upstream)
		origins := make(map[string]*url.URL, len(r.ArtifactOrigins))
		for prefix, base := range r.ArtifactOrigins {
			origins[prefix], _ = url.Parse(base)
		}
		repo := cache.Repo{ID: r.ID, Upstream: u, ArtifactOrigins: origins}
		if r.Ecosystem == core.Go {
			repo.AllowLocalHash = true
			repo.RedirectOrigins = []string{goProxyRedirectOrigin}
		}
		if r.Ecosystem == core.Composer {
			repo.AllowLocalHash = true
		}
		repos[i] = repo
	}
	return repos
}

func (c config) repoEcosystems() map[core.RepoID]core.Ecosystem {
	m := make(map[core.RepoID]core.Ecosystem, len(c.Repositories))
	for _, r := range c.Repositories {
		m[r.ID] = r.Ecosystem
	}
	return m
}
