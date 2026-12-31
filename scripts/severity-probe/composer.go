// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func init() {
	registerRunner(composerRunner{})
}

type composerRunner struct{}

func (composerRunner) Name() string { return "composer" }

var composerDistRefs = map[string]string{
	"handcraftedinthealps/goodby-csv@1.4.2": "6dc287cb3c3b8d055a0a4889661ef2aeb0bbdfa8",
	"guzzlehttp/psr7@2.12.2":                "5ec8b151cfda84f9c3d582c23459333ee17e4b4b",
	"erusev/parsedown@1.7.1":                "92e9c27ba0e74b8b028b111d1b6f956a15c01fc1",
	"catfan/medoo@v1.7.4":                   "0c1e8cd5554867d431ee54406e33f56a58e2079a",
	"drupal/core@12.0.0":                    "0f59b47abcd42ddc7c1cb28bb5f311b7406c9d93",
	"psr/log@3.0.1":                         "79dff0b268932c640297f5208d6298f71855c03e",
}

func (composerRunner) Rows() []Row {
	return []Row{
		{
			Label:        "low",
			Package:      "handcraftedinthealps/goodby-csv",
			NormPackage:  "handcraftedinthealps/goodby-csv",
			Version:      "1.4.2",
			CleanVersion: "1.4.3",
			Advisories:   []string{"GHSA-x3c7-22c8-prg7"},
			TopSeverity:  "low",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:        "medium",
			Package:      "guzzlehttp/psr7",
			NormPackage:  "guzzlehttp/psr7",
			Version:      "2.12.2",
			CleanVersion: "2.13.4",
			Advisories:   []string{"GHSA-c2w2-prh8-qm98"},
			TopSeverity:  "medium",
			Effect:       "warn",
			Reason:       "severity_medium",
			Withheld:     false,
		},
		{
			Label:        "high",
			Package:      "erusev/parsedown",
			NormPackage:  "erusev/parsedown",
			Version:      "1.7.1",
			CleanVersion: "v1.7.2",
			Advisories:   []string{"GHSA-62m3-fc7f-jpp8"},
			TopSeverity:  "high",
			Effect:       "block",
			Reason:       "severity_high",
			Withheld:     true,
		},
		{
			Label:        "critical",
			Package:      "catfan/medoo",
			NormPackage:  "catfan/medoo",
			Version:      "v1.7.4",
			CleanVersion: "v1.7.5",
			Advisories:   []string{"GHSA-q9p4-qfc8-fvpp"},
			TopSeverity:  "critical",
			Effect:       "block",
			Reason:       "severity_critical",
			Withheld:     true,
		},
		{
			Label:        "unrated",
			Package:      "drupal/core",
			NormPackage:  "drupal/core",
			Version:      "12.0.0",
			CleanVersion: "12.0.1",
			Advisories:   []string{"DRUPAL-CORE-2026-020"},
			TopSeverity:  "unrated",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:        "malware",
			Package:      "psr/log",
			NormPackage:  "psr/log",
			Version:      "3.0.1",
			CleanVersion: "3.0.2",
			Advisories:   []string{"MAL-DECANT-TEST-0010"},
			Effect:       "block",
			Reason:       "malware",
			Withheld:     true,
			Malware:      true,
		},
	}
}

func (r composerRunner) DirectURL(cfg ProbeConfig, pkg, version string) string {
	ref := composerDistRefs[strings.ToLower(pkg)+"@"+version]
	return cfg.GatewayURL + "/" + cfg.Repo + "/dist/" + strings.ToLower(pkg) + "/" + url.PathEscape(version) + "/" + ref + ".zip"
}

func (r composerRunner) PullVersion(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	// Step A: run composer update from a fresh project with no lockfile and empty caches.
	out, code, err := runComposerUpdate(ctx, cfg, pkg, version)
	if err != nil || code == 0 {
		return out, code, err
	}
	// When composer update fails because Decant withheld the version from p2, also attempt
	// composer install from a lockfile pointing directly at Decant's archive URL (and with
	// no source fallback) so the real Composer client hits Decant's archive 403 refusal and
	// records an artifact_refused audit event (and proves Composer 2.2 LTS does not fall back).
	if ref := composerDistRefs[strings.ToLower(pkg)+"@"+version]; ref != "" {
		out2, code2, err2 := runComposerLockInstall(ctx, cfg, pkg, version, ref)
		if err2 != nil {
			return out + "\n--- lock install ---\n" + out2, code2, err2
		}
		if code2 == 0 {
			return out + "\n--- lock install succeeded unexpectedly ---\n" + out2, 0, nil
		}
		return out + "\n--- lock install ---\n" + out2, code2, nil
	}
	return out, code, nil
}

func (composerRunner) ListVersions(ctx context.Context, cfg ProbeConfig, pkg string) ([]string, string, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-composer-list-*")
	if err != nil {
		return nil, "", err
	}
	defer removeAllWritable(tmp)

	workDir, env, err := prepareComposerWorkdir(tmp, cfg, nil)
	if err != nil {
		return nil, "", err
	}
	out, code, err := execComposer(ctx, cfg, workDir, env, "show", "--all", "--available", pkg, "--format=json", "--no-interaction", "--no-plugins")
	if err != nil || code != 0 {
		return nil, out, fmt.Errorf("composer show exit %d: %v", code, err)
	}
	// Composer may print warning lines before the JSON object; slice from the first '{'.
	jsonStart := strings.IndexByte(out, '{')
	if jsonStart < 0 {
		return nil, out, fmt.Errorf("composer show returned no JSON")
	}
	var parsed struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal([]byte(out[jsonStart:]), &parsed); err != nil {
		return nil, out, fmt.Errorf("decode composer show JSON: %w", err)
	}
	return parsed.Versions, out, nil
}

func runComposerUpdate(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-composer-pull-*")
	if err != nil {
		return "", -1, err
	}
	defer removeAllWritable(tmp)

	workDir, env, err := prepareComposerWorkdir(tmp, cfg, map[string]string{pkg: version})
	if err != nil {
		return "", -1, err
	}
	args := []string{"update", "--no-interaction", "--no-plugins", "--no-scripts"}
	return execComposer(ctx, cfg, workDir, env, args...)
}

func runComposerLockInstall(ctx context.Context, cfg ProbeConfig, pkg, version, ref string) (string, int, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-composer-lock-*")
	if err != nil {
		return "", -1, err
	}
	defer removeAllWritable(tmp)

	workDir, env, err := prepareComposerWorkdir(tmp, cfg, map[string]string{pkg: version})
	if err != nil {
		return "", -1, err
	}
	cjBytes, err := os.ReadFile(filepath.Join(workDir, "composer.json"))
	if err != nil {
		return "", -1, err
	}
	sum := md5.Sum(cjBytes)
	distURL := cfg.GatewayURL + "/" + cfg.Repo + "/dist/" + strings.ToLower(pkg) + "/" + url.PathEscape(version) + "/" + ref + ".zip"
	lock := map[string]any{
		"_readme":      []string{"Synthetic lockfile for severity-probe direct archive refusal check"},
		"content-hash": hex.EncodeToString(sum[:]),
		"packages": []map[string]any{{
			"name":    strings.ToLower(pkg),
			"version": version,
			"type":    "library",
			"dist": map[string]any{
				"type":      "zip",
				"url":       distURL,
				"reference": ref,
				"shasum":    "",
			},
		}},
		"packages-dev":       []any{},
		"aliases":            []any{},
		"minimum-stability":  "stable",
		"stability-flags":    map[string]any{},
		"prefer-stable":      false,
		"prefer-lowest":      false,
		"platform":           map[string]any{},
		"platform-dev":       map[string]any{},
		"plugin-api-version": "2.2.0",
	}
	lb, _ := json.MarshalIndent(lock, "", "  ")
	if err := os.WriteFile(filepath.Join(workDir, "composer.lock"), lb, 0o600); err != nil {
		return "", -1, err
	}
	return execComposer(ctx, cfg, workDir, env, "install", "--no-interaction", "--no-plugins", "--no-scripts")
}

func prepareComposerWorkdir(tmp string, cfg ProbeConfig, require map[string]string) (string, []string, error) {
	workDir := filepath.Join(tmp, "work")
	homeDir := filepath.Join(tmp, "home")
	cacheDir := filepath.Join(tmp, "cache")
	for _, d := range []string{workDir, homeDir, cacheDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", nil, err
		}
	}
	repoURL := cfg.GatewayURL + "/" + cfg.Repo + "/"
	cfgObj := map[string]any{
		"policy":            false,
		"notify-on-install": false,
		"allow-plugins":     false,
	}
	if strings.HasPrefix(repoURL, "http://") {
		cfgObj["secure-http"] = false
	}
	cj := map[string]any{
		"repositories": []any{
			map[string]any{"packagist.org": false},
			map[string]any{"type": "composer", "url": repoURL},
		},
		"config": cfgObj,
	}
	if len(require) > 0 {
		cj["require"] = require
	}
	b, _ := json.MarshalIndent(cj, "", "  ")
	if err := os.WriteFile(filepath.Join(workDir, "composer.json"), b, 0o600); err != nil {
		return "", nil, err
	}
	if cfg.PullToken != "" {
		if u, err := url.Parse(cfg.GatewayURL); err == nil && u.Host != "" {
			auth := map[string]any{
				"http-basic": map[string]any{
					u.Host: map[string]string{
						"username": "__token__",
						"password": cfg.PullToken,
					},
				},
			}
			ab, _ := json.Marshal(auth)
			if err := os.WriteFile(filepath.Join(homeDir, "auth.json"), ab, 0o600); err != nil {
				return "", nil, err
			}
		}
	}

	env := cleanComposerEnv(os.Environ())
	env = append(env,
		"COMPOSER_HOME="+homeDir,
		"COMPOSER_CACHE_DIR="+cacheDir,
		"COMPOSER_POLICY=0",
		"COMPOSER_NO_INTERACTION=1",
		"COMPOSER_ALLOW_SUPERUSER=1",
	)
	return workDir, env, nil
}

func execComposer(ctx context.Context, cfg ProbeConfig, workDir string, env []string, args ...string) (string, int, error) {
	bin, prefixArgs, err := resolveComposerCommand(cfg.ComposerBin)
	if err != nil {
		return "", -1, err
	}
	fullArgs := append(prefixArgs, args...)
	cmd := exec.CommandContext(ctx, bin, fullArgs...)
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

func resolveComposerCommand(override string) (string, []string, error) {
	if override != "" {
		if strings.HasSuffix(override, ".phar") {
			return "php", []string{override}, nil
		}
		return override, nil, nil
	}
	if p := os.Getenv("COMPOSER_BIN"); p != "" {
		if strings.HasSuffix(p, ".phar") {
			return "php", []string{p}, nil
		}
		return p, nil, nil
	}
	if p, err := exec.LookPath("composer"); err == nil {
		return p, nil, nil
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".local", "bin", "composer")
		if _, err := os.Stat(cand); err == nil {
			return cand, nil, nil
		}
	}
	return "", nil, errors.New("composer binary not found (set -composer-bin or COMPOSER_BIN)")
}

func cleanComposerEnv(in []string) []string {
	skip := map[string]bool{
		"COMPOSER": true, "COMPOSER_HOME": true, "COMPOSER_CACHE_DIR": true,
		"COMPOSER_AUTH": true, "COMPOSER_POLICY": true, "COMPOSER_NO_AUDIT": true,
		"COMPOSER_MIRROR_PATH_REPOS": true,
	}
	out := make([]string, 0, len(in))
	for _, kv := range in {
		k, _, _ := strings.Cut(kv, "=")
		if skip[strings.ToUpper(k)] {
			continue
		}
		out = append(out, kv)
	}
	return out
}
