// SPDX-License-Identifier: AGPL-3.0-or-later

// Command severity-probe verifies Decant's end-to-end severity identification and enforcement
// against a running Decant Desktop or Decant Server instance using the real package client.
//
// It runs unchanged from bash and PowerShell. For each severity row it:
//  1. Pulls the clean counterpart version (when defined) with an empty client cache.
//  2. Queries the current decision (Desktop: POST /-/decant/v1/check; Server: GET /api/v1/explain).
//  3. Lists versions with the real client and verifies listed vs withheld + metadata_filtered audit event.
//  4. Pulls the vulnerable version with an empty client cache and verifies client outcome + audit event.
//  5. Requests the package file directly and verifies 200 vs 403 body + request lookup agreement.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	var (
		ecosystem   = flag.String("ecosystem", "go", "ecosystem to probe (go, rubygems, cargo, composer)")
		clientFlag  = flag.String("client", "", "client to run (rubygems: both, bundle, or gem; default both)")
		mode        = flag.String("mode", "desktop", "target edition mode: desktop or server")
		gatewayURL  = flag.String("gateway", "http://127.0.0.1:4874", "Decant gateway base URL")
		repo        = flag.String("repo", "", "repository ID (default: ecosystem name)")
		apiURL      = flag.String("api", "", "Decant Server management API base URL (server mode)")
		apiToken    = flag.String("api-token", "", "API token for reading decisions and audit events (server mode)")
		pullToken   = flag.String("pull-token", "", "repository-scoped pull token for downloads (server mode)")
		account     = flag.String("account", "", "account name for /api/v1/explain (server mode; optional)")
		dbPath      = flag.String("db", "", "path to Desktop SQLite database opened read-only (desktop mode)")
		skipUnrated = flag.Bool("skip-unrated", false, "skip crafted unrated row (for release builds against live OSV)")
		skipMalware = flag.Bool("skip-malware", false, "skip the crafted malware row (for release builds against live OSV)")
		skipDrupal  = flag.Bool("skip-drupal", false, "skip the drupal/core row (for Composer 2.2 LTS runs)")
		composerBin = flag.String("composer-bin", "", "path to composer executable or .phar (for composer ecosystem)")
		rowsFilter  = flag.String("rows", "", "comma-separated severities to run (default: all)")
		timeout     = flag.Duration("timeout", 2*time.Minute, "timeout per client step")
	)
	flag.Parse()

	ecoRunners, err := runnersFor(*ecosystem, *clientFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "severity-probe:", err)
		os.Exit(2)
	}
	if *repo == "" {
		*repo = *ecosystem
	}

	var src Inspector
	switch *mode {
	case "desktop":
		if *dbPath == "" {
			fmt.Fprintln(os.Stderr, "severity-probe: -db is required in desktop mode")
			os.Exit(2)
		}
		ds, err := newDesktopInspector(*gatewayURL, *dbPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "severity-probe:", err)
			os.Exit(2)
		}
		defer ds.Close()
		src = ds
	case "server":
		if *apiURL == "" || *apiToken == "" {
			fmt.Fprintln(os.Stderr, "severity-probe: -api and -api-token are required in server mode")
			os.Exit(2)
		}
		src = newServerInspector(*apiURL, *apiToken, *account)
	default:
		fmt.Fprintf(os.Stderr, "severity-probe: unknown -mode %q (want desktop or server)\n", *mode)
		os.Exit(2)
	}

	var wanted map[string]bool
	if *rowsFilter != "" {
		wanted = map[string]bool{}
		for r := range strings.SplitSeq(*rowsFilter, ",") {
			if s := strings.ToLower(strings.TrimSpace(r)); s != "" {
				wanted[s] = true
			}
		}
	}

	cfg := ProbeConfig{
		GatewayURL:  strings.TrimRight(*gatewayURL, "/"),
		Repo:        *repo,
		PullToken:   *pullToken,
		SkipUnrated: *skipUnrated,
		SkipMalware: *skipMalware,
		SkipDrupal:  *skipDrupal,
		ComposerBin: *composerBin,
		Rows:        wanted,
		Timeout:     *timeout,
	}

	failed := 0
	total := 0
	for _, ecoRunner := range ecoRunners {
		clientLabel := ""
		if lr, ok := ecoRunner.(labeledRunner); ok {
			clientLabel = " [" + lr.ClientLabel() + "]"
		}
		results := RunProbe(context.Background(), ecoRunner, src, cfg)
		for _, res := range results {
			total++
			status := "PASS"
			if !res.OK {
				status = "FAIL"
				failed++
			}
			fmt.Printf("[%s] %-8s%s %-34s %-10s %s\n", status, res.Row.Label, clientLabel, res.Row.Package, res.Row.Version, res.Summary)
			for _, issue := range res.Errors {
				fmt.Printf("       - %s\n", issue)
			}
		}
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "severity-probe: %d of %d rows failed\n", failed, total)
		os.Exit(1)
	}
}
