// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/desktopmenu"
	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/menu/keys"
)

func TestDesktopMenu(t *testing.T) {
	var events []string
	bar := desktopmenu.New(func(event string) { events = append(events, event) })
	if len(bar.Items) != 5 || bar.Items[0].Role != menu.AppMenuRole ||
		bar.Items[1].Role != menu.EditMenuRole || bar.Items[2].Role != menu.WindowMenuRole {
		t.Fatal("expected the standard App, Edit and Window menus plus Settings and Report a Bug")
	}
	settings := bar.Items[3]
	if settings.Label != "Settings…" || settings.Disabled || settings.Hidden || settings.Click == nil ||
		settings.Accelerator == nil || settings.Accelerator.Key != "," ||
		keys.ToMacModifier(settings.Accelerator) != keys.NSEventModifierFlagCommand {
		t.Fatalf("expected Settings… with Command-comma, got %+v", settings)
	}
	settings.Click(nil)
	bar.Items[4].Click(nil)
	if !slices.Equal(events, []string{"open-settings", "report-bug"}) {
		t.Fatalf("Settings and Report a Bug emitted %q", events)
	}
}

func TestDesktopDefaults(t *testing.T) {
	cfg, err := desktopConfig(t.TempDir(), desktopPort)
	if err != nil || cfg.Listen.Gateway != "127.0.0.1:4874" || cfg.GatewayURL != "http://"+cfg.Listen.Gateway ||
		cfg.Listen.API != "" || cfg.Listen.Debug != "" || len(cfg.Repositories) != 9 {
		t.Fatalf("desktop defaults: %+v, %v", cfg, err)
	}
	for _, port := range []int{-1, 0, 65536} {
		if _, err := desktopConfig(t.TempDir(), port); err == nil {
			t.Errorf("accepted port %d", port)
		}
	}
	p := localPulls{}
	_, err = p.Identify(t.Context(), core.PresentedCredential{Scheme: "none"}, netip.MustParseAddrPort("192.0.2.1:80"), nil, "npm")
	if err != identity.ErrUnauthenticated {
		t.Errorf("non-loopback pull: %v", err)
	}
}

func desktopTestConfig(t *testing.T, handler http.HandlerFunc) config {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := desktopConfig(root, int(netip.MustParseAddrPort(freeAddr(t)).Port()))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Repositories = []repository{
		{ID: "npm", Ecosystem: core.NPM, Upstream: upstream.URL},
		{ID: "images", Ecosystem: core.OCI, Upstream: upstream.URL},
	}
	cfg.OSV.BaseURL = upstream.URL
	return cfg
}

func desktopAPI(t *testing.T, site http.Handler, method, route, body string, status int) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, "/api/v1/"+route, strings.NewReader(body))
	req.Host = "wails"
	req.Header.Set("Origin", "wails://wails")
	site.ServeHTTP(rec, req)
	if rec.Code != status {
		t.Errorf("%s %s: %d, want %d: %s", method, route, rec.Code, status, rec.Body)
	}
	return rec.Body.String()
}

func desktopGet(t *testing.T, cfg config, path, host, header string, status int) (string, string) {
	t.Helper()
	req, err := http.NewRequest("GET", cfg.GatewayURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	if strings.HasPrefix(header, "Bearer ") {
		req.Header.Set("Authorization", header)
	} else if header != "" {
		req.Header.Set(header, "invalid")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != status {
		t.Errorf("pull %s: %d, want %d: %.200s, %v", path, resp.StatusCode, status, b, err)
	}
	return string(b), resp.Header.Get("X-Request-Id")
}

func TestServerHasNoCacheUsage(t *testing.T) {
	site := api.New(nil, nil, nil, nil, nil, "", nil, nil, api.BugReports{})
	desktopAPI(t, site, "GET", "cache/usage", "", 404)
}

func TestDesktopWindow(t *testing.T) {
	const artifact = "test tarball"
	const path = "/pad/-/pad-1.0.0.tgz"
	sum := sha512.Sum512([]byte(artifact))
	fixture := func(file string) string {
		b, err := os.ReadFile("../../internal/adapter/oci/testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	manifest, layer := fixture("manifest-arm64.json"), fixture("layer.tar.gz")
	layerPath := fmt.Sprintf("blobs/sha256:%x", sha256.Sum256([]byte(layer)))
	duringPull := make(chan func(), 1)
	cfg := desktopTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pad":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"name":"pad","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"pad","version":"1.0.0","dist":{"tarball":"https://registry.npmjs.org%s","integrity":"sha512-%s"}}}}`, path, base64.StdEncoding.EncodeToString(sum[:]))
		case "/v2/team/app/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			io.WriteString(w, manifest)
		case "/v2/team/app/" + layerPath:
			io.WriteString(w, layer)
		case path:
			select {
			case f := <-duringPull:
				f()
			default:
			}
			io.WriteString(w, artifact)
		default:
			http.NotFound(w, r)
		}
	})
	api := func(site http.Handler, method, route, body string, status int) string {
		t.Helper()
		return desktopAPI(t, site, method, route, body, status)
	}
	pull := func(path, host, header string, status int) string {
		t.Helper()
		body, _ := desktopGet(t, cfg, path, host, header, status)
		return body
	}
	err := run(t.Context(), cfg, "", func(site http.Handler) error {
		usage := func() string {
			return strings.TrimSpace(api(site, "GET", "cache/usage", "", 200))
		}
		if got := usage(); got != `{"size_bytes":0}` {
			t.Errorf("empty cache: %s", got)
		}
		api(site, "GET", "dashboards/osv", "", 200)
		me := api(site, "GET", "me", "", 200)
		if !strings.Contains(me, `"desktop":true`) || !strings.Contains(me, `"platform":"`+runtime.GOOS+`"`) ||
			!strings.Contains(me, `"administer"`) || strings.Contains(me, "own_tokens") {
			t.Errorf("unexpected desktop capabilities: %s", me)
		}
		for _, route := range []string{"users", "providers", "me/tokens", "sign-in-options", "exceptions"} {
			api(site, "GET", route, "", 404)
		}
		for _, route := range []string{"bootstrap", "sign-in", "users", "service-accounts"} {
			api(site, "POST", route, "{}", 404)
		}
		addr := cfg.Listen.Gateway
		for _, path := range []string{"/api/v1/cache/usage", "/api/v1/me", "/api/v1/health", "/api/v1/check", "/-/decant/v1/pulled", "/-/decant/v1/check/", "/-/decant/other",
			"/api/v1/update", "/api/v1/update/check", "/api/v1/update/download", "/api/v1/update/install"} {
			pull(path, addr, "", 404)
		}
		for _, name := range []string{"decant", "decant-vulnerabilities"} {
			skill := "skills/" + name + "/SKILL.md"
			pull("/"+skill, addr, "", 404)
			api(site, "GET", skill, "", 404)
			rec := httptest.NewRecorder()
			site.ServeHTTP(rec, httptest.NewRequest("GET", "/"+skill, nil))
			if rec.Code != 404 {
				t.Errorf("window served /%s: %d", skill, rec.Code)
			}
		}
		pull("/npm/pad", "other.example", "", 403)
		pull("/npm/pad", addr, "Authorization", 401)
		pull("/npm/pad", addr, "X-Forwarded-For", 401)
		if !strings.Contains(pull("/npm/pad", addr, "", 200), cfg.GatewayURL+"/npm"+path) {
			t.Error("metadata did not point back to the loopback gateway")
		}
		duringPull <- func() {
			usage()
			api(site, "POST", "cache/purge", "", 409)
		}
		if got := pull("/npm"+path, addr, "", 200); got != artifact {
			t.Errorf("artifact: %q", got)
		}
		checkPad := func(want string) {
			t.Helper()
			resp, err := http.Post(cfg.GatewayURL+"/-/decant/v1/check", "application/json", strings.NewReader(`{"versions":[{"ecosystem":"npm","name":"pad","version":"1.0.0"}]}`))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 || !strings.Contains(string(b), want) {
				t.Fatalf("check pad: %s, %v, want %s", b, err, want)
			}
		}
		checkPad(`"withhold":false`)
		source := findings.For(core.NPM)
		findings.Register(core.NPM, padAdvisory{})
		checkPad(`"id":"GHSA-after-pull"`)
		pull("/npm"+path, addr, "", 403)
		findings.Register(core.NPM, source)
		checkPad(`"withhold":false`)
		api(site, "POST", "rules", `{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"pad"},"versions":{"all":true}},"scope":{"kind":"consumer","id":"anonymous"},"action":"block"}`, 201)
		checkPad(`"reason":"rule_block"`)
		if !strings.Contains(pull("/npm"+path, addr, "", 403), "rule_block") {
			t.Error("pull did not match the check's anonymous rule")
		}
		const image = "/v2/images/team/app/"
		pull(image+"manifests/latest", addr, "", 401)
		var grant struct{ Token string }
		token := pull("/v2/token?scope=repository:images/team/app:pull", addr, "", 200)
		if err := json.Unmarshal([]byte(token), &grant); err != nil || grant.Token == "" {
			t.Fatalf("anonymous registry exchange: %v", err)
		}
		bearer := "Bearer " + grant.Token
		pull(image+"manifests/latest", addr, bearer, 200)
		if got := pull(image+layerPath, addr, bearer, 200); got != layer {
			t.Error("image layer mismatch")
		}
		extra := filepath.Join(cfg.BlobDir, "keep.txt")
		if err := os.WriteFile(extra, []byte("unrelated"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		rec := httptest.NewRecorder()
		site.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, "GET", "/api/v1/cache/usage", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("cancelled usage: %d, want 503", rec.Code)
		}
		rec = httptest.NewRecorder()
		site.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, "POST", "/api/v1/cache/purge", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("cancelled purge: %d, want 503", rec.Code)
		}
		marker := filepath.Join(cfg.BlobDir, ".decant-catalog")
		if err := os.Rename(marker, marker+".saved"); err != nil {
			t.Fatal(err)
		}
		before := api(site, "GET", "dashboards/cache", "", 200)
		api(site, "POST", "cache/purge", "", 500)
		if after := api(site, "GET", "dashboards/cache", "", 200); after != before || strings.Contains(after, `"referenced_bytes":0`) {
			t.Errorf("invalid store lost references: %s -> %s", before, after)
		}
		if err := os.Rename(marker+".saved", marker); err != nil {
			t.Fatal(err)
		}
		populated := usage()
		bad := filepath.Join(cfg.BlobDir, "sha256", "00", strings.Repeat("0", 64))
		if err := os.WriteFile(bad, []byte("damaged"), 0600); err != nil {
			t.Fatal(err)
		}
		var result struct {
			Removed int64 `json:"removed_bytes"`
			Skipped int   `json:"skipped"`
		}
		body := api(site, "POST", "cache/purge", "", 200)
		if err := json.Unmarshal([]byte(body), &result); err != nil || result.Skipped != 1 || result.Removed < int64(len(artifact)+len(layer)+len(manifest)) {
			t.Errorf("unexpected purge result %q", body)
		}
		if want := fmt.Sprintf(`{"size_bytes":%d}`, result.Removed); populated != want {
			t.Errorf("cache before purge: %s, want %s", populated, want)
		}
		if files, err := filepath.Glob(filepath.Join(cfg.BlobDir, "sha256", "*", "*")); err != nil || len(files) != 1 || files[0] != bad {
			t.Errorf("blobs after purge: %v, %v", files, err)
		}
		if err := os.Remove(bad); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(extra); err != nil {
			t.Error(err)
		}
		if !strings.Contains(api(site, "GET", "dashboards/cache", "", 200), `"referenced_bytes":0`) {
			t.Error("catalog still contains references")
		}
		if !strings.Contains(api(site, "POST", "cache/purge", "", 200), `"removed_bytes":0`) {
			t.Error("second purge was not empty")
		}
		if got := usage(); got != `{"size_bytes":0}` {
			t.Errorf("purged cache: %s", got)
		}
		pull(image+layerPath, addr, bearer, 403)
		pull(image+"manifests/latest", addr, bearer, 200)
		pull(image+layerPath, addr, bearer, 200)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := net.Dial("tcp", cfg.Listen.Gateway); err == nil {
		c.Close()
		t.Fatal("gateway still running after window closed")
	}
	err = run(t.Context(), cfg, "", func(site http.Handler) error {
		report := api(site, "GET", "pulled", "", 200)
		if !strings.Contains(report, `"account":"anonymous"`) || !strings.Contains(report, `"name":"pad"`) || !strings.Contains(report, `"effect":"block"`) {
			t.Errorf("expected local history under saved policy: %s", report)
		}
		body := api(site, "GET", "explain?account=desktop&repository=npm&package=pad&version=1.0.0", "", 200)
		if !strings.Contains(body, `"effect":"block"`) {
			t.Errorf("expected anonymous decision: %s", body)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDesktopArguments(t *testing.T) {
	for _, test := range []struct {
		args string
		want int
	}{
		{"", desktopPort}, {"-psn_0_12345", desktopPort}, {"-psn_0_12345 -port 4875", 4875},
		{"-port abc", 0}, {"-invalid", 0}, {"4875", 0}, {"-port 4875 extra", 0},
	} {
		got, _, err := parseDesktopArgs(strings.Fields(test.args))
		if got != test.want || (err != nil) != (test.want == 0) {
			t.Errorf("%q gave %d, %v", test.args, got, err)
		}
	}
	for _, args := range []string{"-version", "-port 4875 -version"} {
		if _, _, err := parseDesktopArgs(strings.Fields(args)); !errors.Is(err, errShowVersion) {
			t.Errorf("%q gave %v", args, err)
		}
	}
}

func TestDesktopAgentSkill(t *testing.T) {
	for name, endpoints := range map[string][]string{
		"decant": {
			"http://127.0.0.1:15432/npm/",
			"http://127.0.0.1:15432/pypi/simple/",
			"http://127.0.0.1:15432/maven/",
			"http://127.0.0.1:15432/nuget/v3/index.json",
			"http://127.0.0.1:15432/go/",
			"http://127.0.0.1:15432/rubygems/",
			"sparse+http://127.0.0.1:15432/cargo/",
			"http://127.0.0.1:15432/composer/",
			"docker pull 127.0.0.1:15432/images/library/",
		},
		"decant-vulnerabilities": {"POST http://127.0.0.1:15432/-/decant/v1/check"},
	} {
		bundled, err := os.ReadFile("skills/" + name + "/SKILL.md")
		if err != nil {
			t.Fatal(err)
		}
		got, err := (&AgentSkill{port: desktopPort}).Text(name)
		if err != nil || got == "" || got != string(bundled) {
			t.Errorf("default %s skill differs from the bundled file: %v", name, err)
		}
		got, err = (&AgentSkill{port: 15432}).Text(name)
		if err != nil || strings.Contains(got, "127.0.0.1:4874") {
			t.Errorf("custom port left a default endpoint in the %s skill: %v", name, err)
		}
		for _, endpoint := range endpoints {
			if !strings.Contains(got, endpoint) {
				t.Errorf("%s skill missing %q", name, endpoint)
			}
		}
	}
	for _, name := range []string{"", "other", "Decant", "decant/SKILL.md", "../decant"} {
		if got, err := (&AgentSkill{port: desktopPort}).Text(name); err == nil || got != "" {
			t.Errorf("unknown skill %q gave %q, %v", name, got, err)
		}
	}
}

func TestDesktopAgentCheck(t *testing.T) {
	cfg := desktopTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/") || strings.Contains(r.URL.Path, "pad") {
			t.Errorf("unexpected upstream request %s", r.URL)
		}
		http.NotFound(w, r)
	})
	err := run(t.Context(), cfg, "", func(site http.Handler) error {
		for _, tc := range []struct {
			method, host, header, value, media string
			want                               int
		}{
			{"POST", "", "", "", "application/json; charset=utf-8", 200},
			{"POST", "bad.example", "", "", "application/json", 403},
			{"POST", "", "Authorization", "", "application/json", 401},
			{"POST", "", "X-Forwarded-For", "127.0.0.1", "application/json", 401},
			{"POST", "", "Origin", "https://other.example", "application/json", 403},
			{"POST", "", "Sec-Fetch-Site", "cross-site", "application/json", 403},
			{"POST", "", "", "", "text/plain", 415},
			{"POST", "", "", "", "", 415},
			{"OPTIONS", "", "Origin", "https://other.example", "", 405},
			{"GET", "", "", "", "", 405},
		} {
			body := `{"versions":[{"ecosystem":"npm","name":"pad","version":"1.0.0"},{"ecosystem":"oci","name":"alpine","digest":"sha256:` + strings.Repeat("a", 64) + `"}]}`
			req, err := http.NewRequest(tc.method, cfg.GatewayURL+"/-/decant/v1/check", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			if tc.header != "" {
				req.Header.Set(tc.header, tc.value)
			}
			if tc.media != "" {
				req.Header.Set("Content-Type", tc.media)
			}
			if tc.method == "OPTIONS" {
				req.Header.Set("Access-Control-Request-Method", "POST")
				req.Header.Set("Access-Control-Request-Headers", "content-type")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != tc.want {
				t.Errorf("%+v: %d %s %v", tc, resp.StatusCode, b, err)
			}
			for k := range resp.Header {
				if strings.HasPrefix(k, "Access-Control-") {
					t.Errorf("%+v: %s", tc, k)
				}
			}
			if tc.host == "" && (resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store") {
				t.Errorf("%+v: %v", tc, resp.Header)
			}
			if tc.want == 200 && (!strings.Contains(string(b), `"data":"pending"`) || !strings.Contains(string(b), `"data":"unavailable"`)) {
				t.Errorf("missing local decisions: %s", b)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

type padAdvisory struct{}

func (padAdvisory) Lookup(_ context.Context, p core.PackageRef, vs []core.VersionRef) (core.FindingSet, error) {
	fs := core.FindingSet{ByVersion: make([]core.VersionFindings, len(vs))}
	for i, v := range vs {
		fs.ByVersion[i].State = core.Complete
		if p.Name == "pad" && v.Version == "1.0.0" {
			fs.ByVersion[i].Findings = []core.Finding{{ID: "GHSA-after-pull", Class: core.Vulnerability, Severity: core.SeverityHigh}}
		}
	}
	return fs, nil
}

func TestAgentCheckRejectsRemotePeer(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", api.AgentCheckPath, nil)
	req.RemoteAddr = "192.0.2.1:1234"
	api.NewAgentCheck(nil, nil, localPulls{}, api.DesktopOptions{}).ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Errorf("remote check: %d", rec.Code)
	}
}

func TestUserDesktopDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, c := range []struct{ dataHome, cacheHome, data, cache string }{
		{"", "", filepath.Join(home, ".local", "share", "decant"), filepath.Join(home, ".cache", "decant")},
		{"/xdg/data", "/xdg/cache", "/xdg/data/decant", "/xdg/cache/decant"},
		{"relative/data", "", filepath.Join(home, ".local", "share", "decant"), filepath.Join(home, ".cache", "decant")},
	} {
		t.Setenv("XDG_DATA_HOME", c.dataHome)
		t.Setenv("XDG_CACHE_HOME", c.cacheHome)
		if runtime.GOOS != "linux" {
			continue // os.UserCacheDir reads XDG_CACHE_HOME only on Linux and other Unix systems.
		}
		got, err := userDesktopDirs("linux")
		want := desktopDirs{Data: c.data, Trivy: filepath.Join(c.cache, "trivy"), Update: filepath.Join(c.cache, "update")}
		if err != nil || got != want {
			t.Errorf("XDG_DATA_HOME=%q XDG_CACHE_HOME=%q: got %+v, %v; want %+v", c.dataHome, c.cacheHome, got, err, want)
		}
	}
	if runtime.GOOS == "windows" {
		t.Setenv("LocalAppData", home)
		got, err := userDesktopDirs("windows")
		data := filepath.Join(home, "Decant")
		want := desktopDirs{Data: data, Trivy: filepath.Join(data, "trivy"), Update: filepath.Join(data, "update")}
		if err != nil || got != want {
			t.Errorf("windows: got %+v, %v; want %+v", got, err, want)
		}
	}
	if runtime.GOOS == "darwin" {
		got, err := userDesktopDirs("darwin")
		support := filepath.Join(home, "Library", "Application Support", "Decant")
		want := desktopDirs{Data: support, Trivy: filepath.Join(support, "trivy"), Update: filepath.Join(home, "Library", "Caches", "Decant", "update")}
		if err != nil || got != want {
			t.Errorf("darwin: got %+v, %v; want %+v", got, err, want)
		}
	}
}
