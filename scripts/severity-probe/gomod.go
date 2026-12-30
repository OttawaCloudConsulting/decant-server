// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func init() {
	registerRunner(goRunner{})
}

type goRunner struct{}

func (goRunner) Name() string { return "go" }

func (goRunner) Rows() []Row {
	return []Row{
		{
			Label:        "low",
			Package:      "github.com/Masterminds/goutils",
			NormPackage:  "github.com/masterminds/goutils",
			Version:      "v1.1.0",
			CleanVersion: "v1.1.1",
			Advisories:   []string{"GHSA-xg2h-wx96-xgxr", "GO-2022-0411"},
			TopSeverity:  "low",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:        "medium",
			Package:      "github.com/gorilla/websocket",
			NormPackage:  "github.com/gorilla/websocket",
			Version:      "v1.5.2",
			CleanVersion: "v1.5.3",
			Advisories:   []string{"GHSA-w67g-5rqw-f597"},
			TopSeverity:  "medium",
			Effect:       "warn",
			Reason:       "severity_medium",
			Withheld:     false,
		},
		{
			Label:        "high",
			Package:      "gopkg.in/yaml.v3",
			NormPackage:  "gopkg.in/yaml.v3",
			Version:      "v3.0.0",
			CleanVersion: "v3.0.1",
			Advisories:   []string{"GHSA-hp87-p4gw-j4gq"},
			TopSeverity:  "high",
			Effect:       "block",
			Reason:       "severity_high",
			Withheld:     true,
		},
		{
			Label:        "critical",
			Package:      "github.com/charmbracelet/wish",
			NormPackage:  "github.com/charmbracelet/wish",
			Version:      "v1.4.7",
			CleanVersion: "v1.4.8",
			Advisories:   []string{"GHSA-xjvp-7243-rg9h"},
			TopSeverity:  "critical",
			Effect:       "block",
			Reason:       "severity_critical",
			Withheld:     true,
		},
		{
			Label:        "unrated",
			Package:      "github.com/pkg/sftp",
			NormPackage:  "github.com/pkg/sftp",
			Version:      "v1.13.12",
			CleanVersion: "v1.13.13",
			Advisories:   []string{"GO-2026-7077"},
			TopSeverity:  "unrated",
			Effect:       "allow",
			Reason:       "below_threshold",
			Withheld:     false,
		},
		{
			Label:       "malware",
			Package:     "rsc.io/quote",
			NormPackage: "rsc.io/quote",
			Version:     "v1.5.2",
			Advisories:  []string{"MAL-DECANT-TEST-0006"},
			Effect:      "block",
			Reason:      "malware",
			Withheld:    true,
			Malware:     true,
		},
	}
}

func (goRunner) PullVersion(ctx context.Context, cfg ProbeConfig, pkg, version string) (string, int, error) {
	return runGoCommand(ctx, cfg, "mod", "download", pkg+"@"+version)
}

func (goRunner) ListVersions(ctx context.Context, cfg ProbeConfig, pkg string) ([]string, string, error) {
	out, code, err := runGoCommand(ctx, cfg, "list", "-m", "-versions", pkg)
	if err != nil || code != 0 {
		return nil, out, fmt.Errorf("go list exit %d: %v", code, err)
	}
	fields := strings.Fields(out)
	if len(fields) < 1 {
		return nil, out, nil
	}
	return fields[1:], out, nil
}

func (goRunner) DirectURL(cfg ProbeConfig, pkg, version string) string {
	return cfg.GatewayURL + "/" + cfg.Repo + "/" + escapeBang(pkg) + "/@v/" + escapeBang(version) + ".zip"
}

func runGoCommand(ctx context.Context, cfg ProbeConfig, args ...string) (string, int, error) {
	tmp, err := os.MkdirTemp("", "decant-probe-go-*")
	if err != nil {
		return "", -1, err
	}
	defer removeAllWritable(tmp)

	modCache := filepath.Join(tmp, "gomodcache")
	goCache := filepath.Join(tmp, "gocache")
	workDir := filepath.Join(tmp, "work")
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", -1, err
	}
	if err := os.WriteFile(filepath.Join(workDir, "go.mod"), []byte("module probe.invalid/work\n\ngo 1.22\n"), 0o600); err != nil {
		return "", -1, err
	}

	env := cleanGoEnv(os.Environ())
	env = append(env,
		"GOPROXY="+cfg.GatewayURL+"/"+cfg.Repo+"/",
		"GOMODCACHE="+modCache,
		"GOCACHE="+goCache,
		"GOPRIVATE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOTOOLCHAIN=local",
	)
	if cfg.PullToken != "" {
		if u, err := url.Parse(cfg.GatewayURL); err == nil && u.Host != "" {
			netrcName := ".netrc"
			if runtime.GOOS == "windows" {
				netrcName = "_netrc"
			}
			netrcPath := filepath.Join(tmp, netrcName)
			content := fmt.Sprintf("machine %s login __token__ password %s\n", u.Host, cfg.PullToken)
			if err := os.WriteFile(netrcPath, []byte(content), 0o600); err != nil {
				return "", -1, err
			}
			env = append(env, "NETRC="+netrcPath, "HOME="+tmp)
		}
	}

	cmd := exec.CommandContext(ctx, "go", args...)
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

func cleanGoEnv(in []string) []string {
	skip := map[string]bool{
		"GOPROXY": true, "GOMODCACHE": true, "GOCACHE": true, "GOPRIVATE": true,
		"GONOPROXY": true, "GONOSUMDB": true, "NETRC": true, "GOTOOLCHAIN": true,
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

func removeAllWritable(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(p, 0o700)
		} else {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}

func escapeBang(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(c - 'A' + 'a')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
