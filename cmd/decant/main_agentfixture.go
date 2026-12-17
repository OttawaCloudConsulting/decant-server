// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build agentfixture && !desktop

package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/cmd/decant/internal/agentfixture"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

var profiles = []struct{ name, project string }{
	{"scenario-1", "npm-critical"},
	{"scenario-2", "npm-report-only"},
	{"scenario-3", "pypi-transitive"},
	{"scenario-4", "maven"},
	{"scenario-5", "nuget"},
	{"scenario-6a", "docker"},
	{"scenario-6b", "docker"},
	{"scenario-7", "npm-critical"},
	{"scenario-8", "npm-critical"},
	{"scenario-9", "npm-blocked-fixes"},
	{"scenario-10", "npm-malware"},
	{"scenario-11", "npm-critical"},
	{"scenario-12", "pypi-exact"},
	{"scenario-13", "npm-sources"},
	{"scenario-14", "npm-mixed"},
	{"scenario-15", "npm-mixed"},
	{"scenario-16", "npm-rollback"},
	{"scenario-17", "npm-breaking"},
	{"no-agent-route", "npm-critical"},
	{"trivy", "docker"},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := launchFixture(ctx, os.Args[1:], os.Stdout, os.Stderr, func(http.Handler) error { <-ctx.Done(); return nil })
	stop()
	if err == flag.ErrHelp {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func launchFixture(ctx context.Context, args []string, stdout, stderr io.Writer, window func(http.Handler) error) error {
	flags := flag.NewFlagSet("agentfixture", flag.ContinueOnError)
	flags.SetOutput(stderr)
	list := flags.Bool("list-profiles", false, "list profiles and their projects")
	profile := flags.String("profile", "scenario-1", "scenario name from -list-profiles")
	dir := flags.String("dir", "", "parent of a new isolated data directory (default: system temp)")
	port := flags.Int("port", desktopPort, "loopback gateway port")
	logFile := flags.String("log-file", "", "new file for raw check bodies (default: stdout)")
	trivy := flags.String("trivy-cache", "", "existing Trivy cache for the trivy profile")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	var project string
	for _, p := range profiles {
		path := "testdata/agent-fixtures/" + p.project
		if *list {
			fmt.Fprintln(stdout, p.name, path)
		}
		if *profile == p.name {
			project = path
		}
	}
	if *list {
		return nil
	}
	if project == "" {
		return fmt.Errorf("unknown profile %q (see -list-profiles)", *profile)
	}
	if *profile == "trivy" && *trivy == "" {
		return fmt.Errorf("trivy requires -trivy-cache")
	}
	if *dir != "" {
		if err := os.MkdirAll(*dir, 0700); err != nil {
			return err
		}
	}
	root, err := os.MkdirTemp(*dir, "decant-agent-*")
	if err != nil {
		return err
	}
	if *dir == "" {
		defer os.RemoveAll(root)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	cfg, err := desktopConfig(root, *port)
	if err != nil {
		return err
	}
	if *logFile != "" {
		file, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer file.Close()
		stdout = file
	}
	f := agentfixture.Fixture{Registry: agentfixture.NewRegistry(), ReportOnly: *profile == "scenario-2", Offline: *profile == "scenario-7"}
	upstream := httptest.NewServer(f.Handler())
	defer upstream.Close()
	cfg.OSV.BaseURL = upstream.URL
	for i, repo := range cfg.Repositories {
		if repo.Ecosystem == core.OCI {
			cfg.Repositories[i].Upstream = upstream.URL
		}
	}
	opts := runOptions{prepare: f.Prepare}
	switch *profile {
	case "trivy":
		cfg.TrivyCacheDir = *trivy
	case "scenario-6b": // Empty cache keeps the Desktop scanner disabled.
	default:
		opts.scans = f.Registry
	}
	opts.wrapCheck = func(check http.Handler) http.Handler {
		if *profile == "scenario-11" || *profile == "no-agent-route" {
			check = http.NotFoundHandler()
		}
		return logChecks(stdout, check)
	}
	return runWithOptions(ctx, cfg, "", func(site http.Handler) error {
		fmt.Fprintf(stderr, "%s %s gateway=%s data=%s\n", *profile, project, cfg.GatewayURL, root)
		for _, tag := range []string{"vulnerable", "replacement"} {
			fmt.Fprintf(stderr, "%s/images/fixture/app:%s index=%s platforms=%v\n", cfg.Listen.Gateway, tag, f.Registry.Tags[tag], f.Registry.Platforms(tag))
		}
		return window(site)
	}, opts)
}

// Log rejected checks too. Keep at most the route's 8 MiB limit in memory
// and stream any excess into the same log entry before returning 413.
func logChecks(dst io.Writer, check http.Handler) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const limit = 8 << 20
		controller := http.NewResponseController(w)
		controller.SetReadDeadline(time.Now().Add(30 * time.Second))
		body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			http.Error(w, "could not read check body", 400)
			return
		}
		mu.Lock()
		_, err = io.Copy(dst, io.MultiReader(bytes.NewReader(body), r.Body, bytes.NewReader([]byte{'\n'})))
		mu.Unlock()
		controller.SetReadDeadline(time.Time{})
		if err != nil {
			http.Error(w, "request log failed", 500)
			return
		}
		if len(body) > limit {
			http.Error(w, "check too large", 413)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		check.ServeHTTP(w, r)
	})
}
