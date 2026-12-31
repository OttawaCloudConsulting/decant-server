// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func init() {
	registerRunner(rubyGemsRunner{client: "bundle"})
}

type rubyGemsRunner struct {
	client string // "bundle" or "gem"
}

func (rubyGemsRunner) Name() string          { return "rubygems" }
func (r rubyGemsRunner) ClientLabel() string { return r.client }

func (rubyGemsRunner) Rows() []Row {
	return []Row{
		{
			Label:        "low",
			Package:      "rexml",
			NormPackage:  "rexml",
			Version:      "3.4.1",
			CleanVersion: "3.4.2",
			Advisories:   []string{"GHSA-c2f4-jgmc-q2r5"},
			TopSeverity:  "low",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:        "medium",
			Package:      "rack-cors",
			NormPackage:  "rack-cors",
			Version:      "1.0.3",
			CleanVersion: "1.0.5",
			Advisories:   []string{"GHSA-pf8f-w267-mq2h"},
			TopSeverity:  "medium",
			Effect:       "warn",
			Reason:       "severity_medium",
			Withheld:     false,
		},
		{
			Label:              "high",
			Package:            "i18n",
			NormPackage:        "i18n",
			Version:            "0.7.0",
			CleanVersion:       "0.8.0",
			Advisories:         []string{"GHSA-34hf-g744-jw64"},
			TopSeverity:        "high",
			Effect:             "block",
			Reason:             "severity_high",
			Withheld:           true,
			WithheldAtMetadata: true,
		},
		{
			Label:              "critical",
			Package:            "rest-client",
			NormPackage:        "rest-client",
			Version:            "1.7.3",
			CleanVersion:       "1.8.0",
			Advisories:         []string{"GHSA-3fhf-6939-qg8p"},
			TopSeverity:        "critical",
			Effect:             "block",
			Reason:             "severity_critical",
			Withheld:           true,
			WithheldAtMetadata: true,
		},
		{
			Label:        "unrated",
			Package:      "rainbow",
			NormPackage:  "rainbow",
			Version:      "3.1.0",
			CleanVersion: "3.1.1",
			Advisories:   []string{"DECANT-TEST-0009"},
			TopSeverity:  "unrated",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
			Unrated:      true,
		},
		{
			Label:              "malware",
			Package:            "colorize",
			NormPackage:        "colorize",
			Version:            "1.0.5",
			CleanVersion:       "1.1.0",
			Advisories:         []string{"MAL-DECANT-TEST-0008"},
			Effect:             "block",
			Reason:             "malware",
			Withheld:           true,
			WithheldAtMetadata: true,
			Malware:            true,
		},
	}
}

func (r rubyGemsRunner) PullVersion(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	if r.client == "gem" {
		return runGemInstall(ctx, cfg, pkg, version)
	}
	return runBundleInstall(ctx, cfg, pkg, version)
}

func (r rubyGemsRunner) ListVersions(ctx context.Context, cfg ProbeConfig, pkg string) ([]string, string, error) {
	// Both Bundler and gem install resolve versions from /info/<gem>.
	infoURL := cfg.GatewayURL + "/" + cfg.Repo + "/info/" + pkg
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, infoURL, nil)
	if err != nil {
		return nil, "", err
	}
	if cfg.PullToken != "" {
		req.SetBasicAuth("__token__", cfg.PullToken)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	rawBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, "", err
	}
	raw := string(rawBytes)
	if resp.StatusCode != http.StatusOK {
		return nil, raw, fmt.Errorf("GET %s: status %d", infoURL, resp.StatusCode)
	}
	return parseRubyCompactInfoVersions(raw), raw, nil
}

func (rubyGemsRunner) DirectURL(cfg ProbeConfig, pkg, version string) string {
	return cfg.GatewayURL + "/" + cfg.Repo + "/gems/" + pkg + "-" + version + ".gem"
}

func parseRubyCompactInfoVersions(body string) []string {
	lines := strings.Split(body, "\n")
	start := 0
	for i, line := range lines {
		if strings.TrimRight(line, "\r") == "---" {
			start = i + 1
			break
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range lines[start:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		verPlat, _, _ := strings.Cut(line, " ")
		ver, _, _ := strings.Cut(verPlat, "-")
		if ver != "" && !seen[ver] {
			seen[ver] = true
			out = append(out, ver)
		}
	}
	return out
}

func runBundleInstall(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-bundle-*")
	if err != nil {
		return "", -1, err
	}
	defer removeAllWritable(tmp)

	workDir := filepath.Join(tmp, "work")
	cfgDir := filepath.Join(tmp, "bundle-cfg")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", -1, err
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return "", -1, err
	}
	gemfile := fmt.Sprintf("source \"https://rubygems.org\"\ngem %q, \"= %s\"\n", pkg, version)
	if err := os.WriteFile(filepath.Join(workDir, "Gemfile"), []byte(gemfile), 0o600); err != nil {
		return "", -1, err
	}

	repoURL := cfg.GatewayURL + "/" + cfg.Repo + "/"
	var bcfg strings.Builder
	bcfg.WriteString("---\n")
	fmt.Fprintf(&bcfg, "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: %q\n", repoURL)
	if cfg.PullToken != "" {
		// Per-host credential in .bundle/config; never written into Gemfile.
		key := strings.ReplaceAll(strings.ToUpper(repoURL), ".", "__")
		fmt.Fprintf(&bcfg, "BUNDLE_%s: %q\n", key, "__token__:"+cfg.PullToken)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config"), []byte(bcfg.String()), 0o600); err != nil {
		return "", -1, err
	}

	env := cleanRubyEnv(os.Environ())
	env = append(env,
		"HOME="+tmp,
		"BUNDLE_APP_CONFIG="+cfgDir,
		"BUNDLE_USER_CACHE="+filepath.Join(tmp, "bundle-cache"),
		"BUNDLE_USER_CONFIG="+filepath.Join(tmp, "empty-user-config"),
		"BUNDLE_USER_PLUGIN="+filepath.Join(tmp, "bundle-plugin"),
		"BUNDLE_PATH="+filepath.Join(tmp, "vendor-bundle"),
		"BUNDLE_DISABLE_SHARED_GEMS=true",
		"BUNDLE_RETRY=0",
		"GEM_HOME="+filepath.Join(tmp, "gem-home"),
		"GEM_PATH="+filepath.Join(tmp, "gem-home"),
	)

	cmd := exec.CommandContext(ctx, "bundle", "install", "--gemfile", filepath.Join(workDir, "Gemfile"))
	cmd.Dir = workDir
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err = cmd.Run()
	if err == nil {
		return buf.String(), 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return buf.String(), exitErr.ExitCode(), nil
	}
	return buf.String(), -1, err
}

func runGemInstall(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-gem-*")
	if err != nil {
		return "", -1, err
	}
	defer removeAllWritable(tmp)

	sourceURL := cfg.GatewayURL + "/" + cfg.Repo + "/"
	if cfg.PullToken != "" {
		if u, err := url.Parse(sourceURL); err == nil {
			u.User = url.UserPassword("__token__", cfg.PullToken)
			sourceURL = u.String()
		}
	}

	gemHome := filepath.Join(tmp, "gem-home")
	gemBin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(gemHome, 0o700); err != nil {
		return "", -1, err
	}
	env := cleanRubyEnv(os.Environ())
	env = append(env,
		"HOME="+tmp,
		"GEM_HOME="+gemHome,
		"GEM_PATH="+gemHome,
		"GEM_SPEC_CACHE="+filepath.Join(tmp, "spec-cache"),
	)

	cmd := exec.CommandContext(ctx, "gem", "install", pkg,
		"-v", version,
		"--clear-sources",
		"--source", sourceURL,
		"--no-document",
		"--install-dir", gemHome,
		"--bindir", gemBin,
		"--config-file", filepath.Join(tmp, "gemrc"),
	)
	cmd.Dir = tmp
	cmd.Env = env
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err = cmd.Run()
	if err == nil {
		return buf.String(), 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return buf.String(), exitErr.ExitCode(), nil
	}
	return buf.String(), -1, err
}

func cleanRubyEnv(in []string) []string {
	out := make([]string, 0, len(in))
	for _, kv := range in {
		k, _, _ := strings.Cut(kv, "=")
		uk := strings.ToUpper(k)
		if uk == "HOME" || uk == "GEM_HOME" || uk == "GEM_PATH" || uk == "GEM_SPEC_CACHE" ||
			uk == "RUBYOPT" || strings.HasPrefix(uk, "BUNDLE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}
