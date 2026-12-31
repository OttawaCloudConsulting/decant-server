// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktoptest

package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDesktopTestBuildOverrides(t *testing.T) {
	dir := t.TempDir()
	port, overrides, err := parseDesktopArgs([]string{
		"-port", "14874",
		"-data-dir", dir,
		"-osv-base-url", "http://127.0.0.1:18099",
		"-osv-poll-interval", "2s",
		"-metadata-ttl", "30s",
		"-upstream", "go=http://127.0.0.1:18100/",
		"-artifact-origin", "go=https://storage.googleapis.com/proxy-golang-org-prod/=http://127.0.0.1:18101/",
		"-upstream", "cargo=http://127.0.0.1:18102/",
		"-artifact-origin", "cargo=https://static.crates.io/crates/=http://127.0.0.1:18103/",
	})
	if err != nil {
		t.Fatalf("parseDesktopArgs: %v", err)
	}
	if port != 14874 {
		t.Fatalf("port = %d, want 14874", port)
	}
	dirs := overrides.applyDirs(desktopDirs{Data: "/ignored", Trivy: "/ignored", Update: "/ignored"})
	if dirs.Data != dir || dirs.Trivy != filepath.Join(dir, "trivy") || dirs.Update != filepath.Join(dir, "update") {
		t.Fatalf("dirs = %+v", dirs)
	}
	cfg, err := desktopConfig(dir, port)
	if err != nil {
		t.Fatal(err)
	}
	if err := overrides.applyConfig(&cfg); err != nil {
		t.Fatalf("applyConfig: %v", err)
	}
	if cfg.OSV.BaseURL != "http://127.0.0.1:18099" || time.Duration(cfg.OSV.PollInterval) != 2*time.Second || time.Duration(cfg.Cache.MetadataTTL) != 30*time.Second {
		t.Fatalf("OSV/cache config = %+v %+v", cfg.OSV, cfg.Cache)
	}
	var foundGo, foundCargo bool
	for _, r := range cfg.Repositories {
		switch r.ID {
		case "go":
			foundGo = true
			if r.Upstream != "http://127.0.0.1:18100/" {
				t.Errorf("go upstream = %q", r.Upstream)
			}
			if got := r.ArtifactOrigins["https://storage.googleapis.com/proxy-golang-org-prod/"]; got != "http://127.0.0.1:18101/" {
				t.Errorf("go artifact origin = %q", got)
			}
		case "cargo":
			foundCargo = true
			if r.Upstream != "http://127.0.0.1:18102/" {
				t.Errorf("cargo upstream = %q", r.Upstream)
			}
			if got := r.ArtifactOrigins["https://static.crates.io/crates/"]; got != "http://127.0.0.1:18103/" {
				t.Errorf("cargo artifact origin = %q", got)
			}
		}
	}
	if !foundGo {
		t.Fatal("go repository missing")
	}
	if !foundCargo {
		t.Fatal("cargo repository missing")
	}
}
