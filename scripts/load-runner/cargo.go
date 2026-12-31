// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	defaultCargoUpstream       = "https://index.crates.io"
	defaultCargoArtifactOrigin = "https://static.crates.io/crates/"
	defaultCargoTarget         = "x86_64-unknown-linux-gnu"
	defaultOSVBaseURL          = "https://osv-vulnerabilities.storage.googleapis.com"
)

// CargoRecordingProxy records a Cargo sparse index (original config.json + per-crate files)
// and every .crate download from the artifact origin into outDir.
type CargoRecordingProxy struct {
	upstreamURL    string
	artifactOrigin string
	outDir         string
	client         *http.Client
	dlServerURL    string

	mu          sync.Mutex
	files       map[string]RecordedFile
	originFiles map[string]RecordedFile
	artifacts   map[string]ExpectedAsset
	osvDir      string
	osvZipSize  int64
	osvLastMod  string
	osvCSVMod   string
}

func NewCargoRecordingProxy(upstreamURL, artifactOrigin, outDir string) *CargoRecordingProxy {
	return &CargoRecordingProxy{
		upstreamURL:    strings.TrimRight(upstreamURL, "/"),
		artifactOrigin: strings.TrimRight(artifactOrigin, "/") + "/",
		outDir:         outDir,
		client:         &http.Client{Timeout: 5 * time.Minute},
		files:          map[string]RecordedFile{},
		originFiles:    map[string]RecordedFile{},
		artifacts:      map[string]ExpectedAsset{},
	}
}

func (p *CargoRecordingProxy) IndexHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := p.upstreamURL + r.URL.EscapedPath()
		resp, err := p.client.Get(target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if resp.StatusCode == http.StatusOK {
			if err := p.saveIndexFile(r.URL.Path, resp.Header.Get("Content-Type"), body); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		// Return a rewritten config.json pointing .crate downloads at the local recording dl server
		// while keeping the original upstream config.json recorded on disk for Decant replay.
		if resp.StatusCode == http.StatusOK && r.URL.Path == "/config.json" && p.dlServerURL != "" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, "{\"dl\":%q}\n", p.dlServerURL+"/crates")
			return
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(body)
	})
}

func (p *CargoRecordingProxy) DownloadHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel, ok := strings.CutPrefix(r.URL.EscapedPath(), "/crates/")
		if !ok || rel == "" {
			http.NotFound(w, r)
			return
		}
		target := p.artifactOrigin + rel
		resp, err := p.client.Get(target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		if resp.StatusCode == http.StatusOK {
			if err := p.saveOriginFile(r.URL.Path, resp.Header.Get("Content-Type"), body); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(body)
	})
}

func (p *CargoRecordingProxy) saveIndexFile(reqPath, ct string, body []byte) error {
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	relFile := filepath.Join("files", hexSum)
	if err := writeRecordedFile(filepath.Join(p.outDir, relFile), body); err != nil {
		return err
	}
	p.mu.Lock()
	p.files[reqPath] = RecordedFile{
		Path:        reqPath,
		ContentType: ct,
		LocalFile:   filepath.ToSlash(relFile),
		Size:        int64(len(body)),
		SHA256:      hexSum,
	}
	p.mu.Unlock()
	return nil
}

func (p *CargoRecordingProxy) saveOriginFile(reqPath, ct string, body []byte) error {
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	relFile := filepath.Join("crates", hexSum)
	if err := writeRecordedFile(filepath.Join(p.outDir, relFile), body); err != nil {
		return err
	}
	p.mu.Lock()
	p.originFiles[reqPath] = RecordedFile{
		Path:        reqPath,
		ContentType: ct,
		LocalFile:   filepath.ToSlash(relFile),
		Size:        int64(len(body)),
		SHA256:      hexSum,
	}
	// Parse /crates/<crate>/<version>/download
	segs := strings.Split(strings.TrimPrefix(reqPath, "/"), "/")
	if len(segs) == 4 && segs[0] == "crates" && segs[3] == "download" {
		p.artifacts[reqPath] = ExpectedAsset{
			Module:  segs[1],
			Version: segs[2],
			Path:    reqPath,
			Size:    int64(len(body)),
			SHA256:  hexSum,
		}
	}
	p.mu.Unlock()
	return nil
}

func (p *CargoRecordingProxy) FetchExtraCrateIndex(ctx context.Context, crate string) error {
	idxPath := "/" + cargoIndexPath(crate)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.upstreamURL+idxPath, nil)
	if err != nil {
		return err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch extra crate %q (%s): status %d", crate, idxPath, resp.StatusCode)
	}
	return p.saveIndexFile(idxPath, resp.Header.Get("Content-Type"), body)
}

func (p *CargoRecordingProxy) RecordOSVSnapshot(ctx context.Context, osvBaseURL string) error {
	base := strings.TrimRight(osvBaseURL, "/")
	osvSub := filepath.Join("osv", "crates.io")
	destDir := filepath.Join(p.outDir, osvSub)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	fetchOne := func(name string) (int64, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/crates.io/"+name, nil)
		if err != nil {
			return 0, "", err
		}
		resp, err := p.client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, "", fmt.Errorf("GET %s/crates.io/%s: %s", base, name, resp.Status)
		}
		f, err := os.Create(filepath.Join(destDir, name))
		if err != nil {
			return 0, "", err
		}
		n, copyErr := io.Copy(f, resp.Body)
		closeErr := f.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return 0, "", err
		}
		return n, resp.Header.Get("Last-Modified"), nil
	}
	zipSize, zipLM, err := fetchOne("all.zip")
	if err != nil {
		return err
	}
	_, csvLM, err := fetchOne("modified_id.csv")
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.osvDir = "osv"
	p.osvZipSize = zipSize
	p.osvLastMod = zipLM
	p.osvCSVMod = csvLM
	p.mu.Unlock()
	return nil
}

func (p *CargoRecordingProxy) WriteManifest(target string) (Manifest, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := Manifest{
		Ecosystem:      "cargo",
		RecordedAt:     time.Now().UTC(),
		UpstreamURL:    p.upstreamURL,
		ArtifactOrigin: p.artifactOrigin,
		Target:         target,
		OSVDir:         p.osvDir,
		OSVZipSize:     p.osvZipSize,
		OSVLastMod:     p.osvLastMod,
		OSVCSVLastMod:  p.osvCSVMod,
		Files:          make([]RecordedFile, 0, len(p.files)),
		OriginFiles:    make([]RecordedFile, 0, len(p.originFiles)),
		Artifacts:      make([]ExpectedAsset, 0, len(p.artifacts)),
	}
	for _, f := range p.files {
		m.Files = append(m.Files, f)
	}
	for _, f := range p.originFiles {
		m.OriginFiles = append(m.OriginFiles, f)
	}
	for _, a := range p.artifacts {
		m.Artifacts = append(m.Artifacts, a)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	return m, os.WriteFile(filepath.Join(p.outDir, "manifest.json"), append(b, '\n'), 0o644)
}

func recordCargo(ctx context.Context, project, outDir, upstream, artifactOrigin, target string, extraCrates []string, osvBaseURL string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	rp := NewCargoRecordingProxy(upstream, artifactOrigin, outDir)
	dlSrv := httptest.NewServer(rp.DownloadHandler())
	defer dlSrv.Close()
	rp.dlServerURL = dlSrv.URL
	idxSrv := httptest.NewServer(rp.IndexHandler())
	defer idxSrv.Close()

	tmpCache, err := os.MkdirTemp("", "decant-record-cargo-*")
	if err != nil {
		return err
	}
	defer removeAllWritable(tmpCache)

	cfgPath, err := writeCargoRegistryConfig(tmpCache, idxSrv.URL+"/")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, findCargoExe(), "fetch", "--locked", "--target", target, "--config", cfgPath)
	cmd.Dir = project
	cmd.Env = buildCargoClientEnv(filepath.Join(tmpCache, "cargo-home"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("cargo fetch --locked --target %s: %v\n%s", target, err, string(out))
	}
	for _, crate := range extraCrates {
		if err := rp.FetchExtraCrateIndex(ctx, crate); err != nil {
			return err
		}
	}
	if osvBaseURL != "" {
		if err := rp.RecordOSVSnapshot(ctx, osvBaseURL); err != nil {
			return err
		}
	}
	m, err := rp.WriteManifest(target)
	if err != nil {
		return err
	}
	fmt.Printf("recorded %d index files, %d origin files (%d artifacts, osv_zip=%d bytes) for target %s into %s\n",
		len(m.Files), len(m.OriginFiles), len(m.Artifacts), m.OSVZipSize, target, outDir)
	return nil
}

func cargoOSVSnapshotHandler(osvRoot string) http.Handler {
	allowed := map[string]string{
		"/crates.io/all.zip":         filepath.Join(osvRoot, "crates.io", "all.zip"),
		"/crates.io/modified_id.csv": filepath.Join(osvRoot, "crates.io", "modified_id.csv"),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := allowed[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		w.Write(data)
	})
}

func runCargoClient(ctx context.Context, project, recording, osvMirror, decantBin, edition, side string, rounds int, duringLoad bool, target string) error {
	rc, err := StartReplay(recording)
	if err != nil {
		return err
	}
	defer rc.Close()

	// If -osv-mirror was not supplied and the recording includes an OSV snapshot, serve it locally
	// with fresh Last-Modified so Decant treats it as complete during offline replay.
	if osvMirror == "" && rc.Manifest.OSVDir != "" {
		osvRoot := filepath.Join(recording, filepath.FromSlash(rc.Manifest.OSVDir))
		if _, err := os.Stat(filepath.Join(osvRoot, "crates.io", "all.zip")); err == nil {
			osvSrv := httptest.NewServer(cargoOSVSnapshotHandler(osvRoot))
			defer osvSrv.Close()
			osvMirror = osvSrv.URL
		}
	}

	if target == "" {
		target = rc.Manifest.Target
		if target == "" {
			target = defaultCargoTarget
		}
	}

	sides := []string{side}
	if side == "both" {
		sides = []string{"direct", "decant"}
	}
	for _, s := range sides {
		for r := range rounds {
			if s == "direct" {
				dur, err := runCargoDirectRound(ctx, project, target, rc)
				if err != nil {
					return fmt.Errorf("cargo direct round %d: %w", r+1, err)
				}
				fmt.Println(formatBenchLine("BenchmarkClientRun/cargo/direct", dur))
			} else {
				if decantBin == "" || osvMirror == "" {
					return errors.New("-decant-bin and -osv-mirror are required for -side decant")
				}
				dur, peakRSS, feedState, err := runCargoDecantRound(ctx, project, target, decantBin, edition, osvMirror, rc, duringLoad)
				if err != nil {
					return fmt.Errorf("cargo decant round %d: %w", r+1, err)
				}
				name := "BenchmarkClientRun/cargo/decant"
				if duringLoad {
					name = "BenchmarkClientRun/cargo/decant-during-load"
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

func runCargoDirectRound(ctx context.Context, project, target string, rc *ReplayCluster) (time.Duration, error) {
	tmp, err := os.MkdirTemp("", "decant-load-cargo-direct-*")
	if err != nil {
		return 0, err
	}
	defer removeAllWritable(tmp)

	cargoHome := filepath.Join(tmp, "cargo-home")
	cfgPath, err := writeCargoRegistryConfig(tmp, rc.DirectServer.URL+"/")
	if err != nil {
		return 0, err
	}

	beforeUnexpected := rc.UnexpectedHits.Load()
	start := time.Now()
	cmd := exec.CommandContext(ctx, findCargoExe(), "fetch", "--locked", "--target", target, "--config", cfgPath)
	cmd.Dir = project
	cmd.Env = buildCargoClientEnv(cargoHome)
	out, err := cmd.CombinedOutput()
	dur := time.Since(start)
	if err != nil {
		return 0, fmt.Errorf("cargo fetch direct failed: %v\n%s", err, string(out))
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if err := verifyCargoCache(cargoHome, rc.Manifest.Artifacts); err != nil {
		return 0, err
	}
	return dur, nil
}

func runCargoDecantRound(ctx context.Context, project, target, decantBin, edition, osvMirror string, rc *ReplayCluster, duringLoad bool) (time.Duration, int64, string, error) {
	work, err := os.MkdirTemp("", "decant-load-cargo-round-*")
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

	originPrefix := rc.Manifest.ArtifactOrigin
	if originPrefix == "" {
		originPrefix = defaultCargoArtifactOrigin
	}
	originTarget := rc.ArtifactServer.URL + "/crates/"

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
			"-upstream", "cargo="+rc.UpstreamServer.URL+"/",
			"-artifact-origin", "cargo="+originPrefix+"="+originTarget,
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
				"id":        "cargo",
				"ecosystem": "cargo",
				"upstream":  rc.UpstreamServer.URL + "/",
				"artifact_origins": map[string]string{
					originPrefix: originTarget,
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

	var feedState string
	pollFeed := func() (string, bool) {
		if edition == "desktop" {
			return checkDesktopFeed(gatewayURL, "cargo")
		}
		return checkServerFeed("http://"+apiAddr, "cargo")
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
		return 0, 0, feedState, fmt.Errorf("decant cargo feed not ready (state=%q)\n%s", feedState, logBuf.String())
	}
	if edition == "server" {
		if err := enableServerAnonymous("http://"+apiAddr, proc.Env, "cargo"); err != nil {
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

	cargoHome := filepath.Join(work, "cargo-home")
	cargoCfgPath, err := writeCargoRegistryConfig(work, gatewayURL+"/cargo/")
	if err != nil {
		return 0, 0, feedState, err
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
	cmd := exec.CommandContext(ctx, findCargoExe(), "fetch", "--locked", "--target", target, "--config", cargoCfgPath)
	cmd.Dir = project
	cmd.Env = buildCargoClientEnv(cargoHome)
	out, err := cmd.CombinedOutput()
	dur := time.Since(start)
	close(doneSample)
	maxSampled := <-sampleDone
	if err != nil {
		stopProc()
		return 0, 0, feedState, fmt.Errorf("cargo fetch through decant failed: %v\n%s\ndecant logs:\n%s", err, string(out), logBuf.String())
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, 0, feedState, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if err := verifyCargoCache(cargoHome, rc.Manifest.Artifacts); err != nil {
		return 0, 0, feedState, err
	}
	peakRSS := max(maxSampled, stopProc())
	if err := verifyCargoAuditEventsSQLite(dbPath, "cargo", rc.Manifest.Artifacts); err != nil {
		return 0, 0, feedState, err
	}
	return dur, peakRSS, feedState, nil
}

func writeCargoRegistryConfig(dir, sparseBaseURL string) (string, error) {
	cfg := fmt.Sprintf("[source.crates-io]\nreplace-with = \"decant\"\n\n[source.decant]\nregistry = \"sparse+%s\"\n", sparseBaseURL)
	p := filepath.Join(dir, "cargo-config.toml")
	return p, os.WriteFile(p, []byte(cfg), 0o600)
}

func buildCargoClientEnv(cargoHome string) []string {
	skip := map[string]bool{
		"CARGO_HOME":           true,
		"CARGO_NET_OFFLINE":    true,
		"CARGO_REGISTRY_TOKEN": true,
	}
	var env []string
	hasRustup := false
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		uk := strings.ToUpper(k)
		if skip[uk] {
			continue
		}
		if uk == "RUSTUP_HOME" {
			hasRustup = true
		}
		env = append(env, kv)
	}
	if !hasRustup {
		if home, err := os.UserHomeDir(); err == nil {
			rustup := filepath.Join(home, ".rustup")
			if _, err := os.Stat(rustup); err == nil {
				env = append(env, "RUSTUP_HOME="+rustup)
			}
		}
	}
	return append(env, "CARGO_HOME="+cargoHome)
}

func verifyCargoCache(cargoHome string, artifacts []ExpectedAsset) error {
	cacheRoot := filepath.Join(cargoHome, "registry", "cache")
	found := map[string]string{}
	_ = filepath.WalkDir(cacheRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".crate") {
			found[d.Name()] = p
		}
		return nil
	})
	for _, a := range artifacts {
		fname := a.Module + "-" + a.Version + ".crate"
		full, ok := found[fname]
		if !ok {
			return fmt.Errorf("expected crate %s missing from %s", fname, cacheRoot)
		}
		gotHash, gotSize, err := fileSHA256(full)
		if err != nil {
			return fmt.Errorf("hash %s: %w", full, err)
		}
		if gotSize != a.Size || gotHash != a.SHA256 {
			return fmt.Errorf("crate %s mismatch: got size=%d sha256=%s, want size=%d sha256=%s",
				fname, gotSize, gotHash, a.Size, a.SHA256)
		}
	}
	return nil
}

func verifyCargoAuditEventsSQLite(dbPath, repo string, artifacts []ExpectedAsset) error {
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
		norm := strings.ReplaceAll(strings.ToLower(a.Module), "_", "-")
		key := norm + "@" + a.Version
		if !seen[key] {
			return fmt.Errorf("missing artifact_served audit event for %s", key)
		}
	}
	return nil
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
