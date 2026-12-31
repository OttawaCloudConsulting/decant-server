// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

func base64Std(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

type lockSpec struct {
	Name     string
	Version  string
	Platform string
	Deps     []string
}

type lockGraph struct {
	Specs        []lockSpec
	DepsByFile   map[string][]string
	Dependencies []string
}

func (s lockSpec) fileName() string {
	if s.Platform == "" || s.Platform == "ruby" {
		return s.Name + "-" + s.Version + ".gem"
	}
	return s.Name + "-" + s.Version + "-" + s.Platform + ".gem"
}

// parseGemfileLock extracts every gem spec (name, version, optional platform, and direct
// dependency names) from the GEM section(s) of a Gemfile.lock.
func parseGemfileLock(path string) ([]lockSpec, error) {
	g, err := parseGemfileLockGraph(path)
	if err != nil {
		return nil, err
	}
	return g.Specs, nil
}

func parseGemfileLockGraph(path string) (*lockGraph, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	g := &lockGraph{DepsByFile: map[string][]string{}}
	seen := map[string]bool{}
	seenRoot := map[string]bool{}
	section := ""
	inSpecs := false
	curFile := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			section = ""
			inSpecs = false
			curFile = ""
			continue
		}
		if !strings.HasPrefix(line, " ") {
			section = strings.TrimSpace(line)
			inSpecs = false
			curFile = ""
			continue
		}
		switch section {
		case "GEM":
			if line == "  specs:" {
				inSpecs = true
				curFile = ""
				continue
			}
			if !inSpecs {
				continue
			}
			if strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") {
				trimmed := strings.TrimSpace(line)
				name, rest, ok := strings.Cut(trimmed, " (")
				if !ok || !strings.HasSuffix(rest, ")") {
					curFile = ""
					continue
				}
				verPlat := strings.TrimSuffix(rest, ")")
				ver, plat, _ := strings.Cut(verPlat, "-")
				spec := lockSpec{Name: name, Version: ver, Platform: plat}
				fn := spec.fileName()
				curFile = fn
				if !seen[fn] {
					seen[fn] = true
					g.Specs = append(g.Specs, spec)
				}
			} else if strings.HasPrefix(line, "      ") && curFile != "" {
				dep := strings.TrimSpace(line)
				dep, _, _ = strings.Cut(dep, " ")
				dep = strings.TrimSuffix(dep, "!")
				if dep != "" {
					g.DepsByFile[curFile] = append(g.DepsByFile[curFile], dep)
				}
			}
		case "DEPENDENCIES":
			if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") {
				dep := strings.TrimSpace(line)
				dep, _, _ = strings.Cut(dep, " ")
				dep = strings.TrimSuffix(dep, "!")
				if dep != "" && !seenRoot[dep] {
					seenRoot[dep] = true
					g.Dependencies = append(g.Dependencies, dep)
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(g.Specs) == 0 {
		return nil, fmt.Errorf("no GEM specs found in %s", path)
	}
	for i := range g.Specs {
		g.Specs[i].Deps = g.DepsByFile[g.Specs[i].fileName()]
	}
	return g, nil
}

func runRecordRubyGems(ctx context.Context, project, outDir, upstream, osvBase string, recordOSV bool) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	lockPath := filepath.Join(project, "Gemfile.lock")
	specs, err := parseGemfileLock(lockPath)
	if err != nil {
		return err
	}

	rp := NewRecordingProxy(upstream, "", outDir)
	srv := httptest.NewServer(rp)
	defer srv.Close()

	httpClient := &http.Client{Timeout: 5 * time.Minute}
	fetchRecord := func(p string) (RecordedFile, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+p, nil)
		if err != nil {
			return RecordedFile{}, err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return RecordedFile{}, err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return RecordedFile{}, err
		}
		if resp.StatusCode != http.StatusOK {
			return RecordedFile{}, fmt.Errorf("GET %s: status %d", p, resp.StatusCode)
		}
		sum := sha256.Sum256(body)
		return RecordedFile{
			Path:   p,
			Size:   int64(len(body)),
			SHA256: hex.EncodeToString(sum[:]),
		}, nil
	}

	// 1. Record compact index roots (/names, /versions).
	for _, rootPath := range []string{"/names", "/versions"} {
		if _, err := fetchRecord(rootPath); err != nil {
			return fmt.Errorf("record %s: %w", rootPath, err)
		}
	}

	// 2. Record /info/<gem> for every unique gem in Gemfile.lock plus benchmark gems (rexml, aws-sdk-ec2).
	uniqueGems := map[string]bool{"rexml": true, "aws-sdk-ec2": true}
	for _, s := range specs {
		uniqueGems[s.Name] = true
	}
	gemNames := make([]string, 0, len(uniqueGems))
	for g := range uniqueGems {
		gemNames = append(gemNames, g)
	}
	slices.Sort(gemNames)
	for _, g := range gemNames {
		if _, err := fetchRecord("/info/" + g); err != nil {
			return fmt.Errorf("record /info/%s: %w", g, err)
		}
	}

	// 3. Record every .gem file across ALL platforms listed in Gemfile.lock.
	for _, s := range specs {
		fn := s.fileName()
		p := "/gems/" + fn
		rec, err := fetchRecord(p)
		if err != nil {
			return fmt.Errorf("record %s: %w", p, err)
		}
		rp.mu.Lock()
		rp.artifacts[p] = ExpectedAsset{
			Module:   s.Name,
			Version:  s.Version,
			Platform: s.Platform,
			Filename: fn,
			Path:     p,
			Size:     rec.Size,
			SHA256:   rec.SHA256,
		}
		rp.mu.Unlock()
	}

	// 4. Verify bundle cache --no-install succeeds against the recording proxy for the current host
	// and captures any additional files Bundler may request.
	tmpWork, err := os.MkdirTemp("", "decant-record-ruby-*")
	if err != nil {
		return err
	}
	defer removeAllWritable(tmpWork)
	if err := copyRubyProject(project, tmpWork, true); err != nil {
		return err
	}
	if out, err := runBundleCache(ctx, tmpWork, srv.URL+"/", filepath.Join(tmpWork, "bundle-cache")); err != nil {
		return fmt.Errorf("record bundle cache --no-install failed: %w\n%s", err, out)
	}

	var snap *OSVSnapshot
	if recordOSV {
		snap, err = recordOSVSnapshot(ctx, osvBase, "RubyGems", outDir)
		if err != nil {
			return fmt.Errorf("record OSV snapshot: %w", err)
		}
	}

	m, err := rp.WriteManifestWithOSV("rubygems", snap)
	if err != nil {
		return err
	}
	fmt.Printf("recorded %d files (%d gem artifacts across all platforms) into %s\n", len(m.Files), len(m.Artifacts), outDir)
	if snap != nil {
		fmt.Printf("recorded OSV RubyGems snapshot: all.zip=%d bytes (%s), modified_id.csv=%d bytes (%s)\n",
			snap.AllZipSize, snap.AllZipModified, snap.CSVSize, snap.CSVLastModified)
	}
	return nil
}

func recordOSVSnapshot(ctx context.Context, osvBase, ecoDir, outDir string) (*OSVSnapshot, error) {
	destDir := filepath.Join(outDir, "osv", ecoDir)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}
	dl := func(name string) (int64, string, error) {
		u := strings.TrimRight(osvBase, "/") + "/" + ecoDir + "/" + name
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return 0, "", err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, "", fmt.Errorf("GET %s: status %d", u, resp.StatusCode)
		}
		f, err := os.Create(filepath.Join(destDir, name))
		if err != nil {
			return 0, "", err
		}
		n, err := io.Copy(f, resp.Body)
		if err := errors.Join(err, f.Close()); err != nil {
			return 0, "", err
		}
		return n, resp.Header.Get("Last-Modified"), nil
	}
	zSize, zMod, err := dl("all.zip")
	if err != nil {
		return nil, err
	}
	cSize, cMod, err := dl("modified_id.csv")
	if err != nil {
		return nil, err
	}
	return &OSVSnapshot{
		Ecosystem:       ecoDir,
		AllZipFile:      filepath.ToSlash(filepath.Join("osv", ecoDir, "all.zip")),
		AllZipSize:      zSize,
		AllZipModified:  zMod,
		CSVFile:         filepath.ToSlash(filepath.Join("osv", ecoDir, "modified_id.csv")),
		CSVSize:         cSize,
		CSVLastModified: cMod,
	}, nil
}

func runClientRubyGems(ctx context.Context, project, recording, osvMirror, decantBin, edition, side string, rounds int, duringLoad, warmIndex bool) error {
	rc, err := StartReplay(recording)
	if err != nil {
		return err
	}
	defer rc.Close()

	if warmIndex {
		if edition != "server" {
			return errors.New("-warm-index is supported only for -edition server")
		}
		if decantBin == "" || osvMirror == "" {
			return errors.New("-decant-bin and -osv-mirror are required for -warm-index")
		}
		return runRubyWarmIndexRounds(ctx, project, decantBin, osvMirror, rc, rounds)
	}

	sides := []string{side}
	if side == "both" {
		sides = []string{"direct", "decant"}
	}

	for _, s := range sides {
		for r := range rounds {
			if s == "direct" {
				dur, err := runRubyDirectRound(ctx, project, rc)
				if err != nil {
					return fmt.Errorf("direct round %d: %w", r+1, err)
				}
				fmt.Println(formatBenchLine("BenchmarkClientRun/rubygems/direct", dur))
			} else {
				if decantBin == "" || osvMirror == "" {
					return errors.New("-decant-bin and -osv-mirror are required for -side decant")
				}
				dur, peakRSS, feedState, err := runRubyDecantRound(ctx, project, decantBin, edition, osvMirror, rc, duringLoad)
				if err != nil {
					return fmt.Errorf("decant round %d: %w", r+1, err)
				}
				name := "BenchmarkClientRun/rubygems/decant"
				if duringLoad {
					name = "BenchmarkClientRun/rubygems/decant-during-load"
				}
				var extra []string
				if peakRSS > 0 {
					extra = append(extra, fmt.Sprintf("%d peak-rss-bytes/op", peakRSS))
				}
				if duringLoad {
					extra = append(extra, fmt.Sprintf("# feed=%s", feedState))
				}
				fmt.Println(formatBenchLine(name, dur, extra...))
			}
		}
	}
	return nil
}

func runRubyDirectRound(ctx context.Context, project string, rc *ReplayCluster) (time.Duration, error) {
	work, err := os.MkdirTemp("", "decant-ruby-direct-*")
	if err != nil {
		return 0, err
	}
	defer removeAllWritable(work)
	if err := copyRubyProject(project, work, true); err != nil {
		return 0, err
	}

	beforeUnexpected := rc.UnexpectedHits.Load()
	start := time.Now()
	out, err := runBundleCache(ctx, work, rc.UpstreamServer.URL+"/", filepath.Join(work, "bundle-cache"))
	dur := time.Since(start)
	if err != nil {
		return 0, fmt.Errorf("bundle cache --no-install failed: %v\n%s", err, out)
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if _, err := verifyRubyVendorCache(filepath.Join(work, "vendor", "cache"), filepath.Join(project, "Gemfile.lock"), rc.Manifest.Artifacts); err != nil {
		return 0, err
	}
	return dur, nil
}

func runRubyDecantRound(ctx context.Context, project, decantBin, edition, osvMirror string, rc *ReplayCluster, duringLoad bool) (time.Duration, int64, string, error) {
	work, err := os.MkdirTemp("", "decant-ruby-round-*")
	if err != nil {
		return 0, 0, "", err
	}
	defer removeAllWritable(work)

	projDir := filepath.Join(work, "proj")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		return 0, 0, "", err
	}
	if err := copyRubyProject(project, projDir, true); err != nil {
		return 0, 0, "", err
	}

	proc, gwURL, apiAddr, dbPath, logBuf, stopProc, err := startDecantRuby(ctx, work, decantBin, edition, osvMirror, rc.UpstreamServer.URL+"/")
	if err != nil {
		return 0, 0, "", err
	}
	defer stopProc()

	pollFeed := func() (string, bool) {
		if edition == "desktop" {
			return checkDesktopFeed(gwURL, "rubygems")
		}
		return checkServerFeed("http://"+apiAddr, "rubygems")
	}
	var feedState string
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
		return 0, 0, feedState, fmt.Errorf("decant rubygems feed not ready (state=%q)\n%s", feedState, logBuf.String())
	}
	if edition == "server" {
		if err := enableServerAnonymous("http://"+apiAddr, proc.Env, "rubygems"); err != nil {
			stopProc()
			return 0, 0, feedState, err
		}
	}
	if duringLoad {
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

	beforeUnexpected := rc.UnexpectedHits.Load()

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
	out, err := runBundleCache(ctx, projDir, gwURL+"/rubygems/", filepath.Join(work, "bundle-cache"))
	dur := time.Since(start)
	close(doneSample)
	maxSampled := <-sampleDone
	if err != nil {
		stopProc()
		return 0, 0, feedState, fmt.Errorf("bundle cache --no-install through decant failed: %v\n%s\ndecant logs:\n%s", err, out, logBuf.String())
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, 0, feedState, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	pulled, err := verifyRubyVendorCache(filepath.Join(projDir, "vendor", "cache"), filepath.Join(project, "Gemfile.lock"), rc.Manifest.Artifacts)
	if err != nil {
		return 0, 0, feedState, err
	}
	peakRSS := max(maxSampled, stopProc())
	if err := verifyRubyAuditEventsSQLite(dbPath, "rubygems", pulled); err != nil {
		return 0, 0, feedState, err
	}
	return dur, peakRSS, feedState, nil
}

// runRubyWarmIndexRounds implements RM-38's informational warm-index client run on Server:
// keep only Bundler's compact-index cache between rounds, clear all gems and the lock file,
// count a round only if it requests /versions, and record 304, 206, and 200 counts.
func runRubyWarmIndexRounds(ctx context.Context, project, decantBin, osvMirror string, rc *ReplayCluster, rounds int) error {
	work, err := os.MkdirTemp("", "decant-ruby-warmindex-*")
	if err != nil {
		return err
	}
	defer removeAllWritable(work)

	proc, gwURL, apiAddr, _, logBuf, stopProc, err := startDecantRuby(ctx, work, decantBin, "server", osvMirror, rc.UpstreamServer.URL+"/")
	if err != nil {
		return err
	}
	defer stopProc()

	deadline := time.Now().Add(2 * time.Minute)
	var ready bool
	for time.Now().Before(deadline) {
		if st, ok := checkServerFeed("http://"+apiAddr, "rubygems"); ok && st == "complete" {
			ready = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		stopProc()
		return fmt.Errorf("decant rubygems feed not ready\n%s", logBuf.String())
	}
	if err := enableServerAnonymous("http://"+apiAddr, proc.Env, "rubygems"); err != nil {
		stopProc()
		return err
	}

	var count304, count206, count200, countTotal atomic.Int64
	targetURL, _ := url.Parse(gwURL)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(targetURL)
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.Request.URL.Path == "/rubygems/versions" && resp.Request.Method == http.MethodGet {
				countTotal.Add(1)
				switch resp.StatusCode {
				case http.StatusNotModified:
					count304.Add(1)
				case http.StatusPartialContent:
					count206.Add(1)
				case http.StatusOK:
					count200.Add(1)
				}
			}
			return nil
		},
	}
	spy := httptest.NewServer(proxy)
	defer spy.Close()

	// Persistent compact-index cache kept across rounds.
	sharedBundleCache := filepath.Join(work, "shared-bundle-cache")

	// Prime the compact-index cache once before timed warm-index rounds.
	primeDir := filepath.Join(work, "prime")
	if err := os.MkdirAll(primeDir, 0o700); err != nil {
		return err
	}
	if err := copyRubyProject(project, primeDir, false); err != nil {
		return err
	}
	if out, err := runBundleCache(ctx, primeDir, spy.URL+"/rubygems/", sharedBundleCache); err != nil {
		return fmt.Errorf("warm-index prime failed: %v\n%s\ndecant logs:\n%s", err, out, logBuf.String())
	}

	for r := range rounds {
		roundDir := filepath.Join(work, fmt.Sprintf("round-%d", r+1))
		if err := os.MkdirAll(roundDir, 0o700); err != nil {
			return err
		}
		// Copy ONLY Gemfile (no Gemfile.lock, no vendor/cache) so Bundler resolves against /versions.
		if err := copyRubyProject(project, roundDir, false); err != nil {
			return err
		}
		count304.Store(0)
		count206.Store(0)
		count200.Store(0)
		countTotal.Store(0)

		beforeUnexpected := rc.UnexpectedHits.Load()
		start := time.Now()
		out, err := runBundleCache(ctx, roundDir, spy.URL+"/rubygems/", sharedBundleCache)
		dur := time.Since(start)
		if err != nil {
			return fmt.Errorf("warm-index round %d failed: %v\n%s\ndecant logs:\n%s", r+1, err, out, logBuf.String())
		}
		if rc.UnexpectedHits.Load() != beforeUnexpected {
			return fmt.Errorf("warm-index round %d unexpected upstream hits: %v", r+1, rc.UnexpectedPaths())
		}
		if countTotal.Load() == 0 {
			return fmt.Errorf("warm-index round %d did not request /versions (round invalid)", r+1)
		}
		if _, err := verifyRubyVendorCache(filepath.Join(roundDir, "vendor", "cache"), filepath.Join(project, "Gemfile.lock"), rc.Manifest.Artifacts); err != nil {
			return fmt.Errorf("warm-index round %d: %w", r+1, err)
		}
		fmt.Println(formatBenchLine("BenchmarkClientRun/rubygems/decant-warm-index", dur,
			fmt.Sprintf("%d versions-304/op", count304.Load()),
			fmt.Sprintf("%d versions-206/op", count206.Load()),
			fmt.Sprintf("%d versions-200/op", count200.Load()),
		))
	}
	return nil
}

func startDecantRuby(ctx context.Context, work, decantBin, edition, osvMirror, upstreamURL string) (*exec.Cmd, string, string, string, *bytes.Buffer, func() int64, error) {
	gwAddr, err := freeLocalAddr()
	if err != nil {
		return nil, "", "", "", nil, nil, err
	}
	apiAddr, err := freeLocalAddr()
	if err != nil {
		return nil, "", "", "", nil, nil, err
	}
	dbPath := filepath.Join(work, "decant.db")
	blobDir := filepath.Join(work, "blobs")
	gatewayURL := "http://" + gwAddr

	var proc *exec.Cmd
	if edition == "desktop" {
		_, port, _ := net.SplitHostPort(gwAddr)
		dbPath = filepath.Join(work, "desktop.db")
		proc = exec.CommandContext(ctx, decantBin,
			"-port", port,
			"-data-dir", work,
			"-osv-base-url", osvMirror,
			"-osv-poll-interval", "1h",
			"-upstream", "rubygems="+upstreamURL,
		)
	} else {
		cfg := map[string]any{
			"listen":      map[string]string{"api": apiAddr, "gateway": gwAddr},
			"gateway_url": gatewayURL,
			"database":    dbPath,
			"blob_dir":    blobDir,
			"rate_limits": map[string]any{"disabled": true},
			"osv":         map[string]any{"base_url": osvMirror, "poll_interval": "1h"},
			"repositories": []map[string]any{{
				"id":        "rubygems",
				"ecosystem": "rubygems",
				"upstream":  upstreamURL,
			}},
		}
		cfgBytes, _ := json.Marshal(cfg)
		cfgPath := filepath.Join(work, "config.json")
		if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
			return nil, "", "", "", nil, nil, err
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
		return nil, "", "", "", nil, nil, fmt.Errorf("start decant: %w", err)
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
	return proc, gatewayURL, apiAddr, dbPath, &logBuf, stopProc, nil
}

func copyRubyProject(src, dst string, withLock bool) error {
	files := []string{"Gemfile"}
	if withLock {
		files = append(files, "Gemfile.lock")
	}
	for _, name := range files {
		b, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, name), b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func runBundleCache(ctx context.Context, dir, repoURL, userCache string) (string, error) {
	cfgDir := filepath.Join(dir, ".bundle")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return "", err
	}
	cfgContent := fmt.Sprintf("---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: %q\n", repoURL)
	if err := os.WriteFile(filepath.Join(cfgDir, "config"), []byte(cfgContent), 0o600); err != nil {
		return "", err
	}

	env := cleanRubyClientEnv(os.Environ())
	env = append(env,
		"HOME="+dir,
		"BUNDLE_APP_CONFIG="+cfgDir,
		"BUNDLE_USER_CACHE="+userCache,
		"BUNDLE_USER_CONFIG="+filepath.Join(dir, "empty-user-config"),
		"BUNDLE_USER_PLUGIN="+filepath.Join(dir, "bundle-plugin"),
		"BUNDLE_PATH="+filepath.Join(dir, "vendor", "bundle"),
		"BUNDLE_DISABLE_SHARED_GEMS=true",
		"BUNDLE_RETRY=0",
		"GEM_HOME="+filepath.Join(dir, "gem-home"),
		"GEM_PATH="+filepath.Join(dir, "gem-home"),
	)

	cmd := exec.CommandContext(ctx, "bundle", "cache", "--no-install")
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func cleanRubyClientEnv(in []string) []string {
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

// verifyRubyVendorCache verifies every .gem downloaded into vendor/cache matches the recorded
// artifact bytes and, when lockPath is non-empty, confirms complete platform-resolved closure
// from Gemfile.lock's DEPENDENCIES through every pulled spec's direct dependencies.
func verifyRubyVendorCache(vendorCache, lockPath string, artifacts []ExpectedAsset) ([]ExpectedAsset, error) {
	byFile := make(map[string]ExpectedAsset, len(artifacts))
	for _, a := range artifacts {
		fn := a.Filename
		if fn == "" {
			fn = filepath.Base(a.Path)
		}
		byFile[fn] = a
	}
	entries, err := os.ReadDir(vendorCache)
	if err != nil {
		return nil, fmt.Errorf("read vendor/cache: %w", err)
	}
	var pulled []ExpectedAsset
	seenGems := map[string]bool{}
	seenFiles := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".gem") {
			continue
		}
		want, ok := byFile[e.Name()]
		if !ok {
			return nil, fmt.Errorf("unexpected gem %s in vendor/cache", e.Name())
		}
		gotHash, gotSize, err := fileSHA256(filepath.Join(vendorCache, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", e.Name(), err)
		}
		if gotSize != want.Size || gotHash != want.SHA256 {
			return nil, fmt.Errorf("gem %s mismatch: got size=%d sha256=%s, want size=%d sha256=%s",
				e.Name(), gotSize, gotHash, want.Size, want.SHA256)
		}
		pulled = append(pulled, want)
		seenGems[want.Module] = true
		seenFiles[e.Name()] = true
	}
	if len(pulled) == 0 {
		return nil, errors.New("vendor/cache contains no .gem files")
	}
	if lockPath != "" {
		g, err := parseGemfileLockGraph(lockPath)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", lockPath, err)
		}
		for _, root := range g.Dependencies {
			if root != "bundler" && !seenGems[root] {
				return nil, fmt.Errorf("missing root dependency %s in vendor/cache", root)
			}
		}
		for fn := range seenFiles {
			for _, dep := range g.DepsByFile[fn] {
				if dep != "bundler" && !seenGems[dep] {
					return nil, fmt.Errorf("missing dependency %s (required by %s) in vendor/cache", dep, fn)
				}
			}
		}
		return pulled, nil
	}
	for _, a := range artifacts {
		if a.Platform == "" && !seenGems[a.Module] {
			hasPlat := false
			for _, other := range artifacts {
				if other.Module == a.Module && other.Platform != "" {
					hasPlat = true
					break
				}
			}
			if !hasPlat {
				return nil, fmt.Errorf("missing expected gem %s@%s in vendor/cache", a.Module, a.Version)
			}
		}
	}
	return pulled, nil
}

func verifyRubyAuditEventsSQLite(dbPath, repo string, artifacts []ExpectedAsset) error {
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
		key := a.Module + "@" + a.Version
		if !seen[key] {
			return fmt.Errorf("missing artifact_served audit event for %s", key)
		}
	}
	return nil
}
