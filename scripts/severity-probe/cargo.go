// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func init() {
	registerRunner(cargoRunner{})
}

type cargoRunner struct{}

func (cargoRunner) Name() string { return "cargo" }

func (cargoRunner) WithheldPullChecksMetadata() bool { return true }

func (cargoRunner) ApplyDirectAuth(req *http.Request, token string) {
	req.Header.Set("Authorization", token)
}

func (cargoRunner) Rows() []Row {
	return []Row{
		{
			Label:        "low",
			Package:      "remove_dir_all",
			NormPackage:  "remove-dir-all",
			Version:      "0.7.0",
			CleanVersion: "0.8.0",
			Advisories:   []string{"GHSA-mc8h-8q98-g5hr", "RUSTSEC-2023-0018"},
			TopSeverity:  "low",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:        "medium",
			Package:      "tar",
			NormPackage:  "tar",
			Version:      "0.4.45",
			CleanVersion: "0.4.46",
			Advisories:   []string{"GHSA-3pv8-6f4r-ffg2"},
			TopSeverity:  "medium",
			Effect:       "warn",
			Reason:       "severity_medium",
			Withheld:     false,
		},
		{
			Label:        "high",
			Package:      "generic-array",
			NormPackage:  "generic-array",
			Version:      "0.8.3",
			CleanVersion: "0.14.7",
			Advisories:   []string{"GHSA-3358-4f7f-p4j4", "RUSTSEC-2020-0146"},
			TopSeverity:  "high",
			Effect:       "block",
			Reason:       "severity_high",
			Withheld:     true,
		},
		{
			Label:        "critical",
			Package:      "smallvec",
			NormPackage:  "smallvec",
			Version:      "1.6.0",
			CleanVersion: "1.6.1",
			Advisories:   []string{"GHSA-43w2-9j62-hq99", "RUSTSEC-2021-0003"},
			TopSeverity:  "critical",
			Effect:       "block",
			Reason:       "severity_critical",
			Withheld:     true,
		},
		{
			Label:        "unrated",
			Package:      "h2",
			NormPackage:  "h2",
			Version:      "0.4.15",
			CleanVersion: "0.4.16",
			Advisories:   []string{"RUSTSEC-2026-0258"},
			TopSeverity:  "unrated",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:       "malware",
			Package:     "itoa",
			NormPackage: "itoa",
			Version:     "1.0.0",
			Advisories:  []string{"MAL-DECANT-TEST-0007"},
			Effect:      "block",
			Reason:      "malware",
			Withheld:    true,
			Malware:     true,
		},
	}
}

func (cargoRunner) PullVersion(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-cargo-*")
	if err != nil {
		return "", -1, err
	}
	defer removeAllWritable(tmp)

	cargoHome := filepath.Join(tmp, "cargo-home")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(filepath.Join(workDir, "src"), 0o700); err != nil {
		return "", -1, err
	}
	manifest := fmt.Sprintf("[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n%s = \"=%s\"\n", pkg, version)
	if err := os.WriteFile(filepath.Join(workDir, "Cargo.toml"), []byte(manifest), 0o600); err != nil {
		return "", -1, err
	}
	if err := os.WriteFile(filepath.Join(workDir, "src", "lib.rs"), []byte("pub fn probe() {}\n"), 0o600); err != nil {
		return "", -1, err
	}

	var cargoCfg string
	if cfg.PullToken != "" {
		cargoCfg = fmt.Sprintf(
			"[source.crates-io]\nreplace-with = \"decant\"\n\n[registries.decant]\nindex = \"sparse+%s/%s/\"\ncredential-provider = \"cargo:token\"\n",
			cfg.GatewayURL, cfg.Repo,
		)
	} else {
		cargoCfg = fmt.Sprintf(
			"[source.crates-io]\nreplace-with = \"decant\"\n\n[source.decant]\nregistry = \"sparse+%s/%s/\"\n",
			cfg.GatewayURL, cfg.Repo,
		)
	}
	cfgPath := filepath.Join(tmp, "cargo-config.toml")
	if err := os.WriteFile(cfgPath, []byte(cargoCfg), 0o600); err != nil {
		return "", -1, err
	}

	env := cleanCargoEnv(os.Environ())
	env = append(env, "CARGO_HOME="+cargoHome)
	if cfg.PullToken != "" {
		env = append(env, "CARGO_REGISTRIES_DECANT_TOKEN="+cfg.PullToken)
	}

	cmd := exec.CommandContext(ctx, findCargoExe(), "fetch", "--manifest-path", filepath.Join(workDir, "Cargo.toml"), "--config", cfgPath)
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

func (cargoRunner) ListVersions(ctx context.Context, cfg ProbeConfig, pkg string) ([]string, string, error) {
	u := cfg.GatewayURL + "/" + cfg.Repo + "/" + cargoIndexPath(pkg)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, "", err
	}
	if cfg.PullToken != "" {
		req.Header.Set("Authorization", cfg.PullToken)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, string(body), fmt.Errorf("GET %s: status %d", u, resp.StatusCode)
	}
	var versions []string
	for line := range strings.SplitSeq(string(body), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry struct {
			Vers string `json:"vers"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil, string(body), fmt.Errorf("parse sparse index line: %w", err)
		}
		versions = append(versions, entry.Vers)
	}
	return versions, string(body), nil
}

func (cargoRunner) DirectURL(cfg ProbeConfig, pkg, version string) string {
	return cfg.GatewayURL + "/" + cfg.Repo + "/crates/" + pkg + "/" + version + "/download"
}

func cargoIndexPath(name string) string {
	lower := strings.ToLower(name)
	switch len(lower) {
	case 1:
		return "1/" + lower
	case 2:
		return "2/" + lower
	case 3:
		return "3/" + lower[:1] + "/" + lower
	default:
		return lower[:2] + "/" + lower[2:4] + "/" + lower
	}
}

func cleanCargoEnv(in []string) []string {
	skip := map[string]bool{
		"CARGO_HOME":                    true,
		"CARGO_REGISTRIES_DECANT_TOKEN": true,
		"CARGO_REGISTRY_TOKEN":          true,
		"CARGO_NET_OFFLINE":             true,
	}
	out := make([]string, 0, len(in))
	hasRustup := false
	for _, kv := range in {
		k, _, _ := strings.Cut(kv, "=")
		uk := strings.ToUpper(k)
		if skip[uk] {
			continue
		}
		if uk == "RUSTUP_HOME" {
			hasRustup = true
		}
		out = append(out, kv)
	}
	if !hasRustup {
		if home, err := os.UserHomeDir(); err == nil {
			rustup := filepath.Join(home, ".rustup")
			if _, err := os.Stat(rustup); err == nil {
				out = append(out, "RUSTUP_HOME="+rustup)
			}
		}
	}
	return out
}

func findCargoExe() string {
	if p, err := exec.LookPath("cargo"); err == nil {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil {
		cand := filepath.Join(home, ".cargo", "bin", "cargo")
		if runtime.GOOS == "windows" {
			cand += ".exe"
		}
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "cargo"
}
