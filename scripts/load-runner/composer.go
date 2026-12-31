// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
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
	"strings"
	"sync"
	"time"
)

const composerCodeloadPrefix = "https://codeload.github.com/"

func runRecordComposer(ctx context.Context, project, outDir, upstream, osvBase, composerBin string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	rp := newComposerRecordingProxy(upstream, outDir)
	srv := httptest.NewServer(rp)
	defer srv.Close()
	rp.setProxyBase(srv.URL)

	// Record Packagist OSV snapshot alongside the metadata/archive dataset.
	if osvBase != "" {
		if _, err := recordOSVSnapshot(ctx, osvBase, "Packagist", outDir); err != nil {
			return fmt.Errorf("record OSV Packagist snapshot: %w", err)
		}
	}

	// Pre-record filter summary endpoint if Packagist advertises it.
	rp.recordAuxEndpoint(ctx, "/lists/all/summary.json", strings.TrimRight(upstream, "/")+"/lists/all/summary.json")

	tmpWork, err := os.MkdirTemp("", "decant-record-composer-*")
	if err != nil {
		return err
	}
	defer removeAllWritable(tmpWork)

	workDir := filepath.Join(tmpWork, "work")
	homeDir := filepath.Join(tmpWork, "home")
	cacheDir := filepath.Join(tmpWork, "cache")
	for _, d := range []string{workDir, homeDir, cacheDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := writeLoadComposerJSON(project, workDir, srv.URL+"/"); err != nil {
		return err
	}

	out, err := runComposerCmd(ctx, composerBin, workDir, homeDir, cacheDir,
		"update", "--no-interaction", "--no-scripts", "--no-plugins", "--no-audit")
	if err != nil {
		return fmt.Errorf("composer update during record: %v\n%s", err, out)
	}

	// Also record aws/aws-sdk-php and psr/log p2 files so metadata benchmarks can reuse the recording.
	for _, extraPkg := range []string{"psr/log", "aws/aws-sdk-php"} {
		resp, err := http.Get(srv.URL + "/p2/" + extraPkg + ".json")
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}

	// Read the generated composer.lock to record every resolved package's expected archive hash & size.
	artifacts, err := collectComposerArtifacts(filepath.Join(workDir, "composer.lock"), rp)
	if err != nil {
		return err
	}
	m, err := rp.writeManifest(artifacts)
	if err != nil {
		return err
	}
	fmt.Printf("recorded %d composer files (%d artifacts) into %s\n", len(m.Files), len(m.Artifacts), outDir)
	return nil
}

type composerRecordingProxy struct {
	upstreamURL string
	outDir      string
	client      *http.Client
	mu          sync.Mutex
	proxyBase   string
	files       map[string]RecordedFile
	codeload    map[string]RecordedFile // keyed by "/<owner>/<repo>/legacy.zip/<ref>"
}

func newComposerRecordingProxy(upstreamURL, outDir string) *composerRecordingProxy {
	return &composerRecordingProxy{
		upstreamURL: strings.TrimRight(upstreamURL, "/"),
		outDir:      outDir,
		client:      &http.Client{Timeout: 5 * time.Minute},
		files:       map[string]RecordedFile{},
		codeload:    map[string]RecordedFile{},
	}
}

func (rp *composerRecordingProxy) setProxyBase(base string) {
	rp.mu.Lock()
	rp.proxyBase = strings.TrimRight(base, "/")
	rp.mu.Unlock()
}

func (rp *composerRecordingProxy) getProxyBase() string {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	return rp.proxyBase
}

func (rp *composerRecordingProxy) recordAuxEndpoint(ctx context.Context, path, targetURL string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return
	}
	resp, err := rp.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}
	sum := sha256.Sum256(body)
	hexSum := hex.EncodeToString(sum[:])
	relFile := filepath.Join("files", hexSum)
	if writeRecordedFile(filepath.Join(rp.outDir, relFile), body) == nil {
		rp.mu.Lock()
		rp.files[path] = RecordedFile{
			Path:        path,
			ContentType: resp.Header.Get("Content-Type"),
			LocalFile:   filepath.ToSlash(relFile),
			Size:        int64(len(body)),
			SHA256:      hexSum,
		}
		rp.mu.Unlock()
	}
}

func (rp *composerRecordingProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if strings.HasSuffix(p, "~dev.json") {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(p, "/api/security-advisories") {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"advisories":{}}`))
		return
	}
	if strings.HasPrefix(p, "/codeload/") {
		rel := strings.TrimPrefix(p, "/codeload")
		target := strings.TrimRight(composerCodeloadPrefix, "/") + rel
		resp, err := rp.client.Get(target)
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
			sum := sha256.Sum256(body)
			hexSum := hex.EncodeToString(sum[:])
			relFile := filepath.Join("redirect", hexSum)
			if err := writeRecordedFile(filepath.Join(rp.outDir, relFile), body); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			rp.mu.Lock()
			rp.codeload[rel] = RecordedFile{
				Path:         "/codeload" + rel,
				ContentType:  resp.Header.Get("Content-Type"),
				RedirectTo:   composerCodeloadPrefix + strings.TrimPrefix(rel, "/"),
				RedirectFile: filepath.ToSlash(relFile),
				Size:         int64(len(body)),
				SHA256:       hexSum,
			}
			rp.mu.Unlock()
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(resp.StatusCode)
		w.Write(body)
		return
	}

	target := rp.upstreamURL + r.URL.EscapedPath()
	resp, err := rp.client.Get(target)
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
		toSave := body
		if p == "/packages.json" {
			// Make security-advisories & filter URLs relative so offline replay stays 100% local.
			toSave = relativizePackagesJSON(body)
		}
		sum := sha256.Sum256(toSave)
		hexSum := hex.EncodeToString(sum[:])
		relFile := filepath.Join("files", hexSum)
		if err := writeRecordedFile(filepath.Join(rp.outDir, relFile), toSave); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rp.mu.Lock()
		rp.files[p] = RecordedFile{
			Path:        p,
			ContentType: resp.Header.Get("Content-Type"),
			LocalFile:   filepath.ToSlash(relFile),
			Size:        int64(len(toSave)),
			SHA256:      hexSum,
		}
		rp.mu.Unlock()
	}

	out := body
	if resp.StatusCode == http.StatusOK {
		base := rp.getProxyBase()
		if p == "/packages.json" {
			out = rewriteDirectPackagesJSON(body, base)
		} else if strings.HasPrefix(p, "/p2/") && strings.HasSuffix(p, ".json") {
			out = rewriteDirectP2(body, base+"/codeload")
		}
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	w.Write(out)
}

func (rp *composerRecordingProxy) writeManifest(artifacts []ExpectedAsset) (Manifest, error) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	m := Manifest{
		Ecosystem:      "composer",
		RecordedAt:     time.Now().UTC(),
		UpstreamURL:    rp.upstreamURL,
		RedirectPrefix: composerCodeloadPrefix,
		Files:          make([]RecordedFile, 0, len(rp.files)+len(rp.codeload)),
		Artifacts:      artifacts,
	}
	for _, f := range rp.files {
		m.Files = append(m.Files, f)
	}
	for _, f := range rp.codeload {
		m.Files = append(m.Files, f)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	return m, os.WriteFile(filepath.Join(rp.outDir, "manifest.json"), append(b, '\n'), 0o644)
}

func collectComposerArtifacts(lockPath string, rp *composerRecordingProxy) ([]ExpectedAsset, error) {
	b, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
			Dist    *struct {
				Type      string `json:"type"`
				URL       string `json:"url"`
				Reference string `json:"reference"`
			} `json:"dist"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	rp.mu.Lock()
	defer rp.mu.Unlock()
	var out []ExpectedAsset
	for _, p := range lock.Packages {
		if p.Dist == nil || p.Dist.URL == "" {
			continue
		}
		u, err := url.Parse(p.Dist.URL)
		if err != nil {
			continue
		}
		rel := strings.TrimPrefix(u.Path, "/codeload")
		rec, ok := rp.codeload[rel]
		if !ok {
			return nil, fmt.Errorf("recorded archive missing for %s@%s (%s)", p.Name, p.Version, rel)
		}
		out = append(out, ExpectedAsset{
			Module:  strings.ToLower(p.Name),
			Version: p.Version,
			Path:    p.Dist.Reference + "." + p.Dist.Type,
			Size:    rec.Size,
			SHA256:  rec.SHA256,
		})
	}
	return out, nil
}

// relativizePackagesJSON replaces absolute upstream security-advisories and filter URLs with
// root-relative paths so Decant's RenderPassThrough resolves them to the local replay server.
func relativizePackagesJSON(raw []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return raw
	}
	if sa, ok := doc["security-advisories"].(map[string]any); ok {
		sa["api-url"] = "/api/security-advisories/"
	}
	if flt, ok := doc["filter"].(map[string]any); ok {
		flt["summary-url"] = "/lists/all/summary.json"
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return b
}

func rewriteDirectPackagesJSON(raw []byte, localBase string) []byte {
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return raw
	}
	localBase = strings.TrimRight(localBase, "/")
	doc["packages"] = []any{}
	doc["metadata-url"] = localBase + "/p2/%package%.json"
	for _, k := range []string{"mirrors", "providers-url", "providers-api", "providers", "metadata-changes-url", "search", "list", "notify-batch", "notify"} {
		delete(doc, k)
	}
	if sa, ok := doc["security-advisories"].(map[string]any); ok {
		sa["api-url"] = localBase + "/api/security-advisories/"
	}
	if flt, ok := doc["filter"].(map[string]any); ok {
		flt["summary-url"] = localBase + "/lists/all/summary.json"
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return b
}

// rewriteDirectP2 rewrites GitHub API zipball/tarball URLs in a raw p2 JSON body to point at
// localArchiveBase (e.g. http://127.0.0.1:<port>) so direct Composer runs stay 100% offline.
func rewriteDirectP2(raw []byte, localArchiveBase string) []byte {
	localArchiveBase = strings.TrimRight(localArchiveBase, "/")
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil {
		return raw
	}
	pkgs, ok := doc["packages"].(map[string]any)
	if !ok {
		return raw
	}
	for _, v := range pkgs {
		arr, ok := v.([]any)
		if !ok {
			continue
		}
		for _, item := range arr {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			delete(obj, "source")
			dist, ok := obj["dist"].(map[string]any)
			if !ok {
				continue
			}
			delete(dist, "mirrors")
			u, _ := dist["url"].(string)
			if mapped := mapGitHubURLForDirect(u, localArchiveBase); mapped != "" {
				dist["url"] = mapped
			}
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return raw
	}
	return b
}

func mapGitHubURLForDirect(raw, localBase string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "api.github.com") {
		return ""
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), "/repos/")
	if !ok {
		return ""
	}
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) != 4 {
		return ""
	}
	var legacy string
	switch parts[2] {
	case "zipball":
		legacy = "legacy.zip"
	case "tarball":
		legacy = "legacy.tar.gz"
	default:
		return ""
	}
	return localBase + "/" + parts[0] + "/" + parts[1] + "/" + legacy + "/" + parts[3]
}

// StartComposerReplay starts local replay servers for a recorded Composer dataset.
func StartComposerReplay(dir string) (*ReplayCluster, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	byPath := make(map[string]RecordedFile, len(m.Files))
	byArchive := make(map[string]RecordedFile, len(m.Files))
	for _, f := range m.Files {
		if f.RedirectTo != "" && f.RedirectFile != "" {
			if u, err := url.Parse(f.RedirectTo); err == nil {
				byArchive[u.EscapedPath()] = f
			}
			continue
		}
		byPath[f.Path] = f
	}

	rc := &ReplayCluster{Manifest: m}
	rc.RedirectServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := byArchive[r.URL.EscapedPath()]
		if !ok {
			rc.recordUnexpected("archive " + r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if f.ContentType != "" {
			w.Header().Set("Content-Type", f.ContentType)
		}
		http.ServeFile(w, r, filepath.Join(dir, f.RedirectFile))
	}))

	rc.UpstreamServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "~dev.json") {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/security-advisories") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"advisories":{}}`))
			return
		}
		f, ok := byPath[r.URL.Path]
		if !ok || f.LocalFile == "" {
			rc.recordUnexpected("upstream " + r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if f.ContentType != "" {
			w.Header().Set("Content-Type", f.ContentType)
		}
		http.ServeFile(w, r, filepath.Join(dir, f.LocalFile))
	}))

	return rc, nil
}

func runComposerDirectRound(ctx context.Context, project, recording, composerBin string, rc *ReplayCluster) (time.Duration, error) {
	tmp, err := os.MkdirTemp("", "decant-load-composer-direct-*")
	if err != nil {
		return 0, err
	}
	defer removeAllWritable(tmp)

	workDir := filepath.Join(tmp, "work")
	homeDir := filepath.Join(tmp, "home")
	cacheDir := filepath.Join(tmp, "cache")
	for _, d := range []string{workDir, homeDir, cacheDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return 0, err
		}
	}

	// Pre-rewrite packages.json and p2/*.json in memory outside timing so direct mode has
	// zero proxy rewriting overhead while keeping all requests 100% local.
	preBuilt := make(map[string][]byte, len(rc.Manifest.Files))
	var directURL string
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "~dev.json") {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/security-advisories") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"advisories":{}}`))
			return
		}
		body, ok := preBuilt[r.URL.Path]
		if !ok {
			rc.recordUnexpected("direct " + r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	defer directSrv.Close()
	directURL = directSrv.URL

	for _, f := range rc.Manifest.Files {
		if f.LocalFile == "" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(recording, f.LocalFile))
		if err != nil {
			return 0, err
		}
		switch {
		case f.Path == "/packages.json":
			preBuilt[f.Path] = rewriteDirectPackagesJSON(raw, directURL)
		case strings.HasPrefix(f.Path, "/p2/") && strings.HasSuffix(f.Path, ".json"):
			preBuilt[f.Path] = rewriteDirectP2(raw, rc.RedirectServer.URL)
		default:
			preBuilt[f.Path] = raw
		}
	}

	if err := writeLoadComposerJSON(project, workDir, directURL+"/"); err != nil {
		return 0, err
	}

	beforeUnexpected := rc.UnexpectedHits.Load()
	start := time.Now()
	out, err := runComposerCmd(ctx, composerBin, workDir, homeDir, cacheDir,
		"update", "--no-interaction", "--no-scripts", "--no-plugins", "--no-audit")
	dur := time.Since(start)
	if err != nil {
		return 0, fmt.Errorf("composer update direct failed: %v\n%s", err, out)
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if err := verifyComposerInstall(workDir, cacheDir, rc.Manifest.Artifacts); err != nil {
		return 0, err
	}
	return dur, nil
}

func runComposerDecantRound(ctx context.Context, project, decantBin, edition, osvMirror, composerBin string, rc *ReplayCluster, duringLoad bool) (time.Duration, int64, string, error) {
	work, err := os.MkdirTemp("", "decant-load-composer-round-*")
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
			"-upstream", "composer="+rc.UpstreamServer.URL+"/",
			"-artifact-origin", "composer="+composerCodeloadPrefix+"="+rc.RedirectServer.URL+"/",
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
				"id":        "composer",
				"ecosystem": "composer",
				"upstream":  rc.UpstreamServer.URL + "/",
				"artifact_origins": map[string]string{
					composerCodeloadPrefix: rc.RedirectServer.URL + "/",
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
			return checkDesktopFeed(gatewayURL, "composer")
		}
		return checkServerFeed("http://"+apiAddr, "composer")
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
		return 0, 0, feedState, fmt.Errorf("decant composer feed not ready (state=%q)\n%s", feedState, logBuf.String())
	}
	if edition == "server" {
		if err := enableServerAnonymous("http://"+apiAddr, proc.Env, "composer"); err != nil {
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

	workDir := filepath.Join(work, "proj")
	homeDir := filepath.Join(work, "composer-home")
	cacheDir := filepath.Join(work, "composer-cache")
	for _, d := range []string{workDir, homeDir, cacheDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return 0, 0, feedState, err
		}
	}
	if err := writeLoadComposerJSON(project, workDir, gatewayURL+"/composer/"); err != nil {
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
	out, err := runComposerCmd(ctx, composerBin, workDir, homeDir, cacheDir,
		"update", "--no-interaction", "--no-scripts", "--no-plugins", "--no-audit")
	dur := time.Since(start)
	close(doneSample)
	maxSampled := <-sampleDone
	if err != nil {
		stopProc()
		return 0, 0, feedState, fmt.Errorf("composer update through decant failed: %v\n%s\ndecant logs:\n%s", err, out, logBuf.String())
	}
	if rc.UnexpectedHits.Load() != beforeUnexpected {
		return 0, 0, feedState, fmt.Errorf("unexpected upstream requests: %v", rc.UnexpectedPaths())
	}
	if err := verifyComposerInstall(workDir, cacheDir, rc.Manifest.Artifacts); err != nil {
		return 0, 0, feedState, err
	}
	peakRSS := max(maxSampled, stopProc())
	if err := verifyAuditEventsSQLite(dbPath, "composer", rc.Manifest.Artifacts); err != nil {
		return 0, 0, feedState, err
	}
	return dur, peakRSS, feedState, nil
}

func writeLoadComposerJSON(srcProject, dstDir, repoURL string) error {
	raw, err := os.ReadFile(filepath.Join(srcProject, "composer.json"))
	if err != nil {
		return err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	doc["repositories"] = []any{
		map[string]any{"packagist.org": false},
		map[string]any{"type": "composer", "url": repoURL},
	}
	cfg, _ := doc["config"].(map[string]any)
	if cfg == nil {
		cfg = map[string]any{}
		doc["config"] = cfg
	}
	cfg["secure-http"] = false
	cfg["policy"] = false
	cfg["notify-on-install"] = false
	cfg["allow-plugins"] = false
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dstDir, "composer.json"), append(out, '\n'), 0o600)
}

func verifyComposerInstall(workDir, cacheDir string, artifacts []ExpectedAsset) error {
	lockBytes, err := os.ReadFile(filepath.Join(workDir, "composer.lock"))
	if err != nil {
		return fmt.Errorf("read composer.lock: %w", err)
	}
	type lockedPkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Dist    struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"dist"`
	}
	var lock struct {
		Packages []lockedPkg `json:"packages"`
	}
	if err := json.Unmarshal(lockBytes, &lock); err != nil {
		return fmt.Errorf("parse composer.lock: %w", err)
	}
	locked := make(map[string]lockedPkg, len(lock.Packages))
	for _, p := range lock.Packages {
		locked[strings.ToLower(p.Name)] = p
	}
	for _, a := range artifacts {
		lp, ok := locked[strings.ToLower(a.Module)]
		if !ok || lp.Version != a.Version {
			return fmt.Errorf("composer.lock %s: got %q, want %q", a.Module, lp.Version, a.Version)
		}
		vendorDir := filepath.Join(workDir, "vendor", filepath.FromSlash(a.Module))
		if fi, err := os.Stat(vendorDir); err != nil || !fi.IsDir() {
			return fmt.Errorf("installed package directory missing: %s", vendorDir)
		}
		// Composer caches downloaded archives under cache/files/<vendor>/<name>/<sha1(dist.url)>.<dist.type>.
		distType := lp.Dist.Type
		if distType == "" {
			distType = "zip"
		}
		urlHash := sha1.Sum([]byte(lp.Dist.URL))
		cacheName := hex.EncodeToString(urlHash[:]) + "." + distType
		cachedZip := filepath.Join(cacheDir, "files", filepath.FromSlash(a.Module), cacheName)
		gotHash, gotSize, err := fileSHA256(cachedZip)
		if err != nil {
			return fmt.Errorf("expected cached archive %s@%s missing at %s: %w", a.Module, a.Version, cachedZip, err)
		}
		if gotSize != a.Size || gotHash != a.SHA256 {
			return fmt.Errorf("archive %s@%s mismatch: got size=%d sha256=%s, want size=%d sha256=%s",
				a.Module, a.Version, gotSize, gotHash, a.Size, a.SHA256)
		}
	}
	return nil
}

func runComposerCmd(ctx context.Context, composerBin, workDir, homeDir, cacheDir string, args ...string) (string, error) {
	bin, prefix, err := resolveLoadComposer(composerBin)
	if err != nil {
		return "", err
	}
	fullArgs := append(prefix, args...)
	cmd := exec.CommandContext(ctx, bin, fullArgs...)
	cmd.Dir = workDir
	cmd.Env = buildComposerClientEnv(homeDir, cacheDir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func resolveLoadComposer(override string) (string, []string, error) {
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

func buildComposerClientEnv(homeDir, cacheDir string) []string {
	skip := map[string]bool{
		"COMPOSER": true, "COMPOSER_HOME": true, "COMPOSER_CACHE_DIR": true,
		"COMPOSER_AUTH": true, "COMPOSER_POLICY": true, "COMPOSER_NO_AUDIT": true,
		"COMPOSER_MIRROR_PATH_REPOS": true,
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
		"COMPOSER_HOME="+homeDir,
		"COMPOSER_CACHE_DIR="+cacheDir,
		"COMPOSER_POLICY=0",
		"COMPOSER_NO_INTERACTION=1",
		"COMPOSER_ALLOW_SUPERUSER=1",
	)
}
