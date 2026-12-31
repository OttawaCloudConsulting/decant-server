// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

func runRecord(ctx context.Context, args []string) error {
	fs := newFlagSet("record")
	eco := fs.String("ecosystem", "go", "ecosystem to record (go, rubygems, cargo, composer)")
	project := fs.String("project", "", "project directory (default: scripts/slice-e2e/lockfiles/go-load, ruby-load, cargo-load or composer-load)")
	outDir := fs.String("out", "", "output directory for recorded upstream")
	upstream := fs.String("upstream", "", "upstream registry URL")
	osvBase := fs.String("osv-base", defaultOSVBaseURL, "OSV bucket URL for the recorded snapshot (rubygems with -record-osv, cargo, composer; empty skips it for cargo and composer)")
	recordOSV := fs.Bool("record-osv", true, "also download OSV snapshot for rubygems")
	artifactOrigin := fs.String("artifact-origin", defaultCargoArtifactOrigin, "upstream artifact origin URL prefix (cargo)")
	target := fs.String("target", defaultCargoTarget, "pinned Rust target triple for cargo fetch --locked (cargo)")
	extraCrates := fs.String("extra-crates", "itoa,aws-sdk-ec2", "comma-separated extra crate index files to record for metadata benchmarks (cargo)")
	composerBin := fs.String("composer-bin", "", "composer executable or .phar (composer only)")
	_ = fs.Parse(args)

	if *eco == "rubygems" {
		if *project == "" {
			*project = "scripts/slice-e2e/lockfiles/ruby-load"
		}
		if *outDir == "" {
			*outDir = "data/ruby-load-recording"
		}
		if *upstream == "" {
			*upstream = "https://rubygems.org"
		}
		return runRecordRubyGems(ctx, *project, *outDir, *upstream, *osvBase, *recordOSV)
	}
	if *eco == "cargo" {
		if *project == "" {
			*project = "scripts/slice-e2e/lockfiles/cargo-load"
		}
		if *outDir == "" {
			*outDir = "data/cargo-load-recording"
		}
		if *upstream == "" {
			*upstream = defaultCargoUpstream
		}
		var extras []string
		for c := range strings.SplitSeq(*extraCrates, ",") {
			if s := strings.TrimSpace(c); s != "" {
				extras = append(extras, s)
			}
		}
		return recordCargo(ctx, *project, *outDir, *upstream, *artifactOrigin, *target, extras, *osvBase)
	}
	if *eco == "composer" {
		if *project == "" {
			*project = "scripts/slice-e2e/lockfiles/composer-load"
		}
		if *outDir == "" {
			*outDir = "data/composer-load-recording"
		}
		if *upstream == "" {
			*upstream = "https://repo.packagist.org"
		}
		return runRecordComposer(ctx, *project, *outDir, *upstream, *osvBase, *composerBin)
	}
	if *eco != "go" {
		return fmt.Errorf("unsupported ecosystem %q", *eco)
	}
	if *project == "" {
		*project = "scripts/slice-e2e/lockfiles/go-load"
	}
	if *outDir == "" {
		*outDir = "data/go-load-recording"
	}
	if *upstream == "" {
		*upstream = "https://proxy.golang.org"
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	rp := NewRecordingProxy(*upstream, goStorageRedirectPrefix, *outDir)
	srv := httptest.NewServer(rp)
	defer srv.Close()

	tmpCache, err := os.MkdirTemp("", "decant-record-go-*")
	if err != nil {
		return err
	}
	defer removeAllWritable(tmpCache)

	cmd := exec.CommandContext(ctx, "go", "mod", "download")
	cmd.Dir = *project
	cmd.Env = buildGoClientEnv(srv.URL+"/", filepath.Join(tmpCache, "mod"), filepath.Join(tmpCache, "build"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("go mod download: %v\n%s", err, string(out))
	}
	m, err := rp.WriteManifest(*eco)
	if err != nil {
		return err
	}
	fmt.Printf("recorded %d files (%d artifacts) into %s\n", len(m.Files), len(m.Artifacts), *outDir)
	return nil
}

func runClient(ctx context.Context, args []string) error {
	fs := newFlagSet("client")
	eco := fs.String("ecosystem", "go", "ecosystem (go, rubygems, cargo, composer)")
	project := fs.String("project", "", "project directory")
	recording := fs.String("recording", "", "recorded upstream directory")
	osvMirror := fs.String("osv-mirror", "", "URL of local OSV mirror (required for -side decant)")
	decantBin := fs.String("decant-bin", "", "path to decant binary (server or desktoptest)")
	edition := fs.String("edition", "server", "decant edition: server or desktop")
	side := fs.String("side", "both", "direct, decant, or both")
	rounds := fs.Int("rounds", 10, "number of independent rounds")
	duringLoad := fs.Bool("during-osv-load", false, "start client concurrently with first OSV advisory load")
	warmIndex := fs.Bool("warm-index", false, "informational Server run keeping only Bundler's compact-index cache between rounds (rubygems)")
	target := fs.String("target", "", "pinned Rust target triple (cargo; default from recording manifest)")
	composerBin := fs.String("composer-bin", "", "composer executable or .phar (composer only)")
	_ = fs.Parse(args)

	if *eco == "rubygems" {
		if *project == "" {
			*project = "scripts/slice-e2e/lockfiles/ruby-load"
		}
		if *recording == "" {
			*recording = "data/ruby-load-recording"
		}
		return runClientRubyGems(ctx, *project, *recording, *osvMirror, *decantBin, *edition, *side, *rounds, *duringLoad, *warmIndex)
	}
	if *eco == "cargo" {
		if *project == "" {
			*project = "scripts/slice-e2e/lockfiles/cargo-load"
		}
		if *recording == "" {
			*recording = "data/cargo-load-recording"
		}
		return runCargoClient(ctx, *project, *recording, *osvMirror, *decantBin, *edition, *side, *rounds, *duringLoad, *target)
	}
	if *eco != "go" && *eco != "composer" {
		return fmt.Errorf("unsupported ecosystem %q", *eco)
	}
	if *project == "" {
		*project = "scripts/slice-e2e/lockfiles/" + *eco + "-load"
	}
	if *recording == "" {
		*recording = "data/" + *eco + "-load-recording"
	}
	var rc *ReplayCluster
	var err error
	if *eco == "composer" {
		rc, err = StartComposerReplay(*recording)
	} else {
		rc, err = StartReplay(*recording)
	}
	if err != nil {
		return err
	}
	defer rc.Close()

	sides := []string{*side}
	if *side == "both" {
		sides = []string{"direct", "decant"}
	}

	for _, s := range sides {
		for r := range *rounds {
			if s == "direct" {
				var dur time.Duration
				if *eco == "composer" {
					dur, err = runComposerDirectRound(ctx, *project, *recording, *composerBin, rc)
				} else {
					dur, err = runGoDirectRound(ctx, *project, rc)
				}
				if err != nil {
					return fmt.Errorf("direct round %d: %w", r+1, err)
				}
				fmt.Println(formatBenchLine("BenchmarkClientRun/"+*eco+"/direct", dur))
			} else {
				if *decantBin == "" || *osvMirror == "" {
					return errors.New("-decant-bin and -osv-mirror are required for -side decant")
				}
				var dur time.Duration
				var peakRSS int64
				var feedState string
				if *eco == "composer" {
					dur, peakRSS, feedState, err = runComposerDecantRound(ctx, *project, *decantBin, *edition, *osvMirror, *composerBin, rc, *duringLoad)
				} else {
					dur, peakRSS, feedState, err = runGoDecantRound(ctx, *project, *decantBin, *edition, *osvMirror, rc, *duringLoad)
				}
				if err != nil {
					return fmt.Errorf("decant round %d: %w", r+1, err)
				}
				name := "BenchmarkClientRun/" + *eco + "/decant"
				if *duringLoad {
					name = "BenchmarkClientRun/" + *eco + "/decant-during-load"
				}
				var extra []string
				if peakRSS > 0 {
					extra = append(extra, fmt.Sprintf("%d peak-rss-bytes/op", peakRSS))
				}
				if *duringLoad {
					extra = append(extra, fmt.Sprintf("# feed=%s", feedState))
				}
				fmt.Println(formatBenchLine(name, dur, extra...))
			}
		}
	}
	return nil
}

func runGoDirectRound(ctx context.Context, project string, rc *ReplayCluster) (time.Duration, error) {
	tmp, err := os.MkdirTemp("", "decant-load-direct-*")
	if err != nil {
		return 0, err
	}
	defer removeAllWritable(tmp)
	modCache := filepath.Join(tmp, "mod")
	buildCache := filepath.Join(tmp, "build")

	// For direct mode, serve redirect targets locally via a tiny proxy that resolves the
	// recorded RedirectTo to rc.RedirectServer so direct go mod download never contacts GCS.
	directProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Get(rc.UpstreamServer.URL + r.URL.EscapedPath())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusFound {
			loc := resp.Header.Get("Location")
			if strings.HasPrefix(loc, rc.Manifest.RedirectPrefix) {
				u, _ := url.Parse(loc)
				rel := strings.TrimPrefix(u.Scheme+"://"+u.Host+u.EscapedPath(), rc.Manifest.RedirectPrefix)
				resp2, err := http.Get(rc.RedirectServer.URL + "/" + rel)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadGateway)
					return
				}
				defer resp2.Body.Close()
				w.WriteHeader(resp2.StatusCode)
				io.Copy(w, resp2.Body)
				return
			}
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	defer directProxy.Close()

	beforeUnexpected := rc.UnexpectedHits.Load()
	start := time.Now()
	cmd := exec.CommandContext(ctx, "go", "mod", "download")
	cmd.Dir = project
	cmd.Env = buildGoClientEnv(directProxy.URL+"/", modCache, buildCache)
	out, err := cmd.CombinedOutput()
	dur := time.Since(start)
	if err != nil {
		return 0, fmt.Errorf("go mod download failed: %v\n%s", err, string(out))
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if err := verifyGoModCache(modCache, rc.Manifest.Artifacts); err != nil {
		return 0, err
	}
	return dur, nil
}

func runGoDecantRound(ctx context.Context, project, decantBin, edition, osvMirror string, rc *ReplayCluster, duringLoad bool) (time.Duration, int64, string, error) {
	work, err := os.MkdirTemp("", "decant-load-round-*")
	if err != nil {
		return 0, 0, "", err
	}
	defer removeAllWritable(work)

	gwAddr, err := freeLocalAddr()
	if err != nil {
		return 0, 0, "", err
	}
	apiAddr, err := freeLocalAddr()
	if err != nil {
		return 0, 0, "", err
	}
	dbPath := filepath.Join(work, "decant.db")
	blobDir := filepath.Join(work, "blobs")

	var proc *exec.Cmd
	var gatewayURL string
	if edition == "desktop" {
		_, port, _ := net.SplitHostPort(gwAddr)
		dbPath = filepath.Join(work, "desktop.db")
		gatewayURL = "http://" + gwAddr
		proc = exec.CommandContext(ctx, decantBin,
			"-port", port,
			"-data-dir", work,
			"-osv-base-url", osvMirror,
			"-osv-poll-interval", "1h",
			"-upstream", "go="+rc.UpstreamServer.URL+"/",
			"-artifact-origin", "go="+rc.Manifest.RedirectPrefix+"="+rc.RedirectServer.URL+"/",
		)
	} else {
		gatewayURL = "http://" + gwAddr
		cfg := map[string]any{
			"listen":      map[string]string{"api": apiAddr, "gateway": gwAddr},
			"gateway_url": gatewayURL,
			"database":    dbPath,
			"blob_dir":    blobDir,
			"rate_limits": map[string]any{"disabled": true},
			"osv":         map[string]any{"base_url": osvMirror, "poll_interval": "1h"},
			"repositories": []map[string]any{{
				"id":        "go",
				"ecosystem": "go",
				"upstream":  rc.UpstreamServer.URL + "/",
				"artifact_origins": map[string]string{
					rc.Manifest.RedirectPrefix: rc.RedirectServer.URL + "/",
				},
			}},
		}
		cfgBytes, _ := json.Marshal(cfg)
		cfgPath := filepath.Join(work, "config.json")
		if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
			return 0, 0, "", err
		}
		var tok [32]byte
		rand.Read(tok[:])
		proc = exec.CommandContext(ctx, decantBin, "serve", "-config", cfgPath)
		proc.Env = append(os.Environ(), "DECANT_BOOTSTRAP_TOKEN="+hex.EncodeToString(tok[:]))
	}
	var logBuf bytes.Buffer
	proc.Stdout = &logBuf
	proc.Stderr = &logBuf
	if err := proc.Start(); err != nil {
		return 0, 0, "", fmt.Errorf("start decant: %w", err)
	}
	stopped := false
	stopProc := func() int64 {
		if stopped {
			return 0
		}
		stopped = true
		sampled := sampleProcessRSSBytes(proc.Process.Pid)
		_ = proc.Process.Signal(os.Interrupt)
		done := make(chan error, 1)
		go func() { done <- proc.Wait() }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = proc.Process.Kill()
			<-done
		}
		return max(sampled, exitPeakRSSBytes(proc.ProcessState))
	}
	defer stopProc()

	// Wait for gateway listener and (unless duringLoad) for Go OSV feed == complete.
	var feedState string
	pollFeed := func() (string, bool) {
		if edition == "desktop" {
			return checkDesktopFeed(gatewayURL, "go")
		}
		return checkServerFeed("http://"+apiAddr, "go")
	}
	pollInterval := 100 * time.Millisecond
	if duringLoad {
		pollInterval = 10 * time.Millisecond
	}
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if st, ok := pollFeed(); ok {
			feedState = st
			if duringLoad || st == "complete" {
				break
			}
		}
		time.Sleep(pollInterval)
	}
	if feedState == "" || (!duringLoad && feedState != "complete") {
		stopProc()
		return 0, 0, feedState, fmt.Errorf("decant feed not ready (state=%q)\n%s", feedState, logBuf.String())
	}
	if edition == "server" {
		if err := enableServerAnonymous("http://"+apiAddr, proc.Env, "go"); err != nil {
			stopProc()
			return 0, 0, feedState, err
		}
	}
	if duringLoad {
		// Re-check feed state immediately before starting the timed client so a run that
		// starts after OSV loading already completed (or whose feed state could not be
		// confirmed) is never reported as concurrent.
		st, ok := pollFeed()
		if !ok || st == "" {
			stopProc()
			return 0, 0, "", fmt.Errorf("failed to confirm pre-client OSV feed state\n%s", logBuf.String())
		}
		feedState = st
		if feedState == "complete" {
			stopProc()
			return 0, 0, feedState, fmt.Errorf("OSV feed already completed before timed client started (state=%q)", feedState)
		}
	}

	modCache := filepath.Join(work, "mod")
	buildCache := filepath.Join(work, "build")
	beforeUnexpected := rc.UnexpectedHits.Load()

	// Sample peak RSS while client runs; join via sampleDone before reading.
	doneSample := make(chan struct{})
	sampleDone := make(chan int64, 1)
	go func() {
		var maxSampled int64
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-doneSample:
				sampleDone <- maxSampled
				return
			case <-t.C:
				if rss := sampleProcessRSSBytes(proc.Process.Pid); rss > maxSampled {
					maxSampled = rss
				}
			}
		}
	}()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "go", "mod", "download")
	cmd.Dir = project
	cmd.Env = buildGoClientEnv(gatewayURL+"/go/", modCache, buildCache)
	out, err := cmd.CombinedOutput()
	dur := time.Since(start)
	close(doneSample)
	maxSampled := <-sampleDone
	if err != nil {
		stopProc()
		return 0, 0, feedState, fmt.Errorf("go mod download through decant failed: %v\n%s\ndecant logs:\n%s", err, string(out), logBuf.String())
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, 0, feedState, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if err := verifyGoModCache(modCache, rc.Manifest.Artifacts); err != nil {
		return 0, 0, feedState, err
	}
	peakRSS := max(maxSampled, stopProc())
	if err := verifyAuditEventsSQLite(dbPath, "go", rc.Manifest.Artifacts); err != nil {
		return 0, 0, feedState, err
	}
	return dur, peakRSS, feedState, nil
}

func runMetadata(ctx context.Context, args []string) error {
	fs := newFlagSet("metadata")
	eco := fs.String("ecosystem", "go", "ecosystem (go, rubygems, cargo)")
	decantURL := fs.String("decant", "", "Decant gateway repo URL (e.g. http://127.0.0.1:4874/go)")
	upstreamURL := fs.String("upstream", "", "recorded upstream URL (e.g. http://127.0.0.1:18290)")
	token := fs.String("token", "", "optional pull token for Decant")
	condition := fs.String("condition", "none", "condition label (none or ranges50)")
	pathsFlag := fs.String("paths", "", "comma-separated paths (e.g. rsc.io/quote/@v/list or it/oa/itoa,aw/s-/aws-sdk-ec2)")
	rounds := fs.Int("rounds", 10, "number of rounds")
	pairs := fs.Int("pairs", 100, "alternating requests per side per round (min 100)")
	_ = fs.Parse(args)

	if *decantURL == "" || *upstreamURL == "" || *pathsFlag == "" {
		return errors.New("-decant, -upstream, and -paths are required")
	}
	paths := strings.Split(*pathsFlag, ",")
	client := &http.Client{Timeout: 30 * time.Second}
	res, err := RunMetadataBenchWithEcosystem(ctx, client, *eco, strings.TrimRight(*decantURL, "/"), strings.TrimRight(*upstreamURL, "/"), *token, *condition, paths, *rounds, *pairs)
	if err != nil {
		return err
	}
	for _, line := range res {
		fmt.Println(line)
	}
	return nil
}

// RunMetadataBench alternates requests to upstream and Decant (warm cache), validating status,
// headers and body outside the timed section, and emits Go benchmark lines for benchstat.
func RunMetadataBench(ctx context.Context, client *http.Client, decantBase, upstreamBase, token, condition string, paths []string, rounds, pairs int) ([]string, error) {
	return RunMetadataBenchWithEcosystem(ctx, client, "go", decantBase, upstreamBase, token, condition, paths, rounds, pairs)
}

func RunMetadataBenchWithEcosystem(ctx context.Context, client *http.Client, ecosystem, decantBase, upstreamBase, token, condition string, paths []string, rounds, pairs int) ([]string, error) {
	fetch := func(base, p, tok string) (time.Duration, int, http.Header, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+strings.TrimPrefix(p, "/"), nil)
		if err != nil {
			return 0, 0, nil, nil, err
		}
		if tok != "" {
			if ecosystem == "cargo" {
				req.Header.Set("Authorization", tok)
			} else {
				req.SetBasicAuth("__token__", tok)
			}
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, 0, nil, nil, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		dur := time.Since(start)
		return dur, resp.StatusCode, resp.Header, body, err
	}

	// Warm caches and capture expected reference responses outside timing.
	type expected struct {
		status int
		ct     string
		body   []byte
	}
	wantDecant := make([]expected, len(paths))
	wantUpstream := make([]expected, len(paths))
	for i, p := range paths {
		_, st, h, b, err := fetch(upstreamBase, p, "")
		if err != nil || st != http.StatusOK {
			return nil, fmt.Errorf("warmup upstream %s: status=%d err=%v", p, st, err)
		}
		wantUpstream[i] = expected{st, h.Get("Content-Type"), b}
		_, st, h, b, err = fetch(decantBase, p, token)
		if err != nil || st != http.StatusOK {
			return nil, fmt.Errorf("warmup decant %s: status=%d err=%v", p, st, err)
		}
		wantDecant[i] = expected{st, h.Get("Content-Type"), b}
	}

	var lines []string
	for pi, p := range paths {
		label := strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "_")
		for range rounds {
			baseTimes := make([]time.Duration, 0, pairs)
			decantTimes := make([]time.Duration, 0, pairs)
			for i := range pairs {
				order := [2]bool{false, true} // false=upstream, true=decant
				if i%2 == 1 {
					order = [2]bool{true, false}
				}
				for _, isDecant := range order {
					if isDecant {
						d, st, h, b, err := fetch(decantBase, p, token)
						if err != nil {
							return nil, fmt.Errorf("decant %s: %w", p, err)
						}
						// Verify status, Content-Type, and body outside the timed section.
						if st != wantDecant[pi].status || h.Get("Content-Type") != wantDecant[pi].ct || !bytes.Equal(b, wantDecant[pi].body) {
							return nil, fmt.Errorf("decant %s response drifted (status=%d ct=%q len=%d)", p, st, h.Get("Content-Type"), len(b))
						}
						decantTimes = append(decantTimes, d)
					} else {
						d, st, _, b, err := fetch(upstreamBase, p, "")
						if err != nil {
							return nil, fmt.Errorf("upstream %s: %w", p, err)
						}
						if st != wantUpstream[pi].status || !bytes.Equal(b, wantUpstream[pi].body) {
							return nil, fmt.Errorf("upstream %s response drifted (status=%d len=%d)", p, st, len(b))
						}
						baseTimes = append(baseTimes, d)
					}
				}
			}
			b50, b95 := percentile(baseTimes, 0.50), percentile(baseTimes, 0.95)
			d50, d95 := percentile(decantTimes, 0.50), percentile(decantTimes, 0.95)
			lines = append(lines,
				formatBenchLine(fmt.Sprintf("BenchmarkMetadata/%s/%s/p50", condition, label), d50,
					fmt.Sprintf("%d base-ns/op", b50.Nanoseconds()),
					fmt.Sprintf("%d added-ns/op", (d50-b50).Nanoseconds())),
				formatBenchLine(fmt.Sprintf("BenchmarkMetadata/%s/%s/p95", condition, label), d95,
					fmt.Sprintf("%d base-ns/op", b95.Nanoseconds()),
					fmt.Sprintf("%d added-ns/op", (d95-b95).Nanoseconds())),
			)
		}
	}
	return lines, nil
}

func percentile(xs []time.Duration, p float64) time.Duration {
	cp := slices.Clone(xs)
	slices.Sort(cp)
	if len(cp) == 0 {
		return 0
	}
	idx := int(p*float64(len(cp))) - 1
	if p*float64(len(cp)) > float64(idx+1) {
		idx++
	}
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

func buildGoClientEnv(proxyURL, modCache, buildCache string) []string {
	skip := map[string]bool{
		"GOPROXY": true, "GOMODCACHE": true, "GOCACHE": true,
		"GOPRIVATE": true, "GONOPROXY": true, "GONOSUMDB": true,
		"GOSUMDB": true, "GOENV": true, "GOWORK": true, "GOTOOLCHAIN": true,
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if skip[strings.ToUpper(k)] {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"GOENV=off",
		"GOWORK=off",
		"GOPROXY="+proxyURL,
		"GOSUMDB=off",
		"GOMODCACHE="+modCache,
		"GOCACHE="+buildCache,
		"GOPRIVATE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOTOOLCHAIN=local",
	)
}

func verifyGoModCache(modCache string, artifacts []ExpectedAsset) error {
	for _, a := range artifacts {
		rel := filepath.Join("cache", "download", filepath.FromSlash(escapeBang(a.Module)), "@v", escapeBang(a.Version)+".zip")
		full := filepath.Join(modCache, rel)
		gotHash, gotSize, err := fileSHA256(full)
		if err != nil {
			return fmt.Errorf("expected artifact %s@%s missing at %s: %w", a.Module, a.Version, full, err)
		}
		if gotSize != a.Size || gotHash != a.SHA256 {
			return fmt.Errorf("artifact %s@%s mismatch: got size=%d sha256=%s, want size=%d sha256=%s",
				a.Module, a.Version, gotSize, gotHash, a.Size, a.SHA256)
		}
	}
	return nil
}

func verifyAuditEventsSQLite(dbPath, repo string, artifacts []ExpectedAsset) error {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_busy_timeout=5000")
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT package, version FROM audit_event WHERE repo = ? AND kind = 'artifact_served'`, repo)
	if err != nil {
		return err
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var pkg, ver string
		if err := rows.Scan(&pkg, &ver); err != nil {
			return err
		}
		seen[pkg+"@"+ver] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range artifacts {
		key := strings.ToLower(a.Module) + "@" + a.Version
		if !seen[key] {
			return fmt.Errorf("missing artifact_served audit event for %s", key)
		}
	}
	return nil
}

func checkDesktopFeed(gatewayURL, eco string) (string, bool) {
	resp, err := http.Post(gatewayURL+"/-/decant/v1/check", "application/json", strings.NewReader(`{"versions":[]}`))
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var out struct {
		Feeds map[string]string `json:"feeds"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return "", false
	}
	return out.Feeds[eco], true
}

func checkServerFeed(apiURL, eco string) (string, bool) {
	resp, err := http.Get(apiURL + "/api/v1/health")
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var out struct {
		Ecosystems map[string]struct{ State string } `json:"ecosystems"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return "", false
	}
	return out.Ecosystems[eco].State, true
}

func enableServerAnonymous(apiURL string, env []string, repo string) error {
	var boot string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "DECANT_BOOTSTRAP_TOKEN="); ok {
			boot = v
		}
	}
	pass := "load-runner-admin-password-12345"
	if err := apiPost(apiURL+"/api/v1/bootstrap", "", map[string]string{"token": boot, "name": "root", "password": pass}, nil); err != nil {
		return err
	}
	var cookie *http.Cookie
	reqBody, _ := json.Marshal(map[string]string{"name": "root", "password": pass})
	resp, err := http.Post(apiURL+"/api/v1/sign-in", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-decant_session" {
			cookie = c
		}
	}
	if cookie == nil {
		return errors.New("sign-in returned no session cookie")
	}
	return apiPost(apiURL+"/api/v1/repositories/"+repo+"/anonymous", "", map[string]any{
		"enabled": true,
		"ranges":  []string{"127.0.0.1/32", "::1/128"},
	}, cookie)
}

func apiPost(u, bearer string, body any, cookie *http.Cookie) error {
	b, _ := json.Marshal(body)
	method := http.MethodPost
	if strings.HasSuffix(u, "/anonymous") {
		method = http.MethodPut
	}
	req, err := http.NewRequest(method, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %d %s", method, u, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func freeLocalAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr, nil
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
