// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const goStorageRedirectPrefix = "https://storage.googleapis.com/proxy-golang-org-prod/"

// Manifest describes a recorded upstream dataset for offline replay and byte verification.
type Manifest struct {
	Ecosystem      string          `json:"ecosystem"`
	RecordedAt     time.Time       `json:"recorded_at"`
	UpstreamURL    string          `json:"upstream_url"`
	RedirectPrefix string          `json:"redirect_prefix,omitempty"`
	OSVSnapshot    *OSVSnapshot    `json:"osv_snapshot,omitempty"`
	ArtifactOrigin string          `json:"artifact_origin,omitempty"`
	Target         string          `json:"target,omitempty"`
	OSVDir         string          `json:"osv_dir,omitempty"`
	OSVZipSize     int64           `json:"osv_zip_size,omitempty"`
	OSVLastMod     string          `json:"osv_last_modified,omitempty"`
	OSVCSVLastMod  string          `json:"osv_csv_last_modified,omitempty"`
	Files          []RecordedFile  `json:"files"`
	OriginFiles    []RecordedFile  `json:"origin_files,omitempty"`
	Artifacts      []ExpectedAsset `json:"artifacts"`
}

// OSVSnapshot records the date and size of a locally recorded OSV ecosystem export.
type OSVSnapshot struct {
	Ecosystem       string `json:"ecosystem"`
	AllZipFile      string `json:"all_zip_file"`
	AllZipSize      int64  `json:"all_zip_size"`
	AllZipModified  string `json:"all_zip_last_modified,omitempty"`
	CSVFile         string `json:"csv_file"`
	CSVSize         int64  `json:"csv_size"`
	CSVLastModified string `json:"csv_last_modified,omitempty"`
}

// RecordedFile is one recorded HTTP response path on the upstream or redirect storage server.
type RecordedFile struct {
	Path         string `json:"path"`
	ContentType  string `json:"content_type,omitempty"`
	LocalFile    string `json:"local_file,omitempty"`
	RedirectTo   string `json:"redirect_to,omitempty"`
	RedirectFile string `json:"redirect_file,omitempty"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256,omitempty"`
}

// ExpectedAsset is one package artifact that must arrive in the client cache with exact bytes.
type ExpectedAsset struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Platform string `json:"platform,omitempty"`
	Filename string `json:"filename,omitempty"`
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// ReplayCluster serves recorded upstream responses and redirect/artifact-origin targets
// locally with zero external network traffic.
type ReplayCluster struct {
	Manifest       Manifest
	UpstreamServer *httptest.Server
	DirectServer   *httptest.Server
	RedirectServer *httptest.Server
	ArtifactServer *httptest.Server
	UnexpectedHits atomic.Int64
	mu             sync.Mutex
	unexpected     []string
}

func StartReplay(dir string) (*ReplayCluster, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	byPath := make(map[string]RecordedFile, len(m.Files))
	byRedirect := make(map[string]RecordedFile)
	for _, f := range m.Files {
		byPath[f.Path] = f
		if f.RedirectTo != "" {
			if u, err := url.Parse(f.RedirectTo); err == nil {
				rel := strings.TrimPrefix(u.Scheme+"://"+u.Host+u.EscapedPath(), m.RedirectPrefix)
				byRedirect["/"+rel] = f
			}
		}
	}
	byOrigin := make(map[string]RecordedFile, len(m.OriginFiles))
	for _, f := range m.OriginFiles {
		byOrigin[f.Path] = f
	}

	rc := &ReplayCluster{Manifest: m}
	rc.RedirectServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := byRedirect[r.URL.Path]
		if !ok || f.RedirectFile == "" {
			rc.recordUnexpected("redirect " + r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if f.ContentType != "" {
			w.Header().Set("Content-Type", f.ContentType)
		}
		http.ServeFile(w, r, filepath.Join(dir, f.RedirectFile))
	}))

	rc.ArtifactServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := byOrigin[r.URL.Path]
		if !ok || f.LocalFile == "" {
			rc.recordUnexpected("artifact " + r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if f.ContentType != "" {
			w.Header().Set("Content-Type", f.ContentType)
		}
		if f.SHA256 != "" {
			if raw, err := hex.DecodeString(f.SHA256); err == nil && len(raw) == sha256.Size {
				w.Header().Set("ETag", `"`+f.SHA256[:32]+`"`)
				w.Header().Set("Repr-Digest", "sha-256=:"+base64Std(raw)+":")
			}
		}
		http.ServeFile(w, r, filepath.Join(dir, f.LocalFile))
	}))

	serveUpstream := func(direct bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if direct && m.Ecosystem == "cargo" && r.URL.Path == "/config.json" {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, "{\"dl\":%q}\n", rc.ArtifactServer.URL+"/crates")
				return
			}
			f, ok := byPath[r.URL.Path]
			if !ok {
				rc.recordUnexpected("upstream " + r.URL.Path)
				http.NotFound(w, r)
				return
			}
			if f.RedirectTo != "" {
				http.Redirect(w, r, f.RedirectTo, http.StatusFound)
				return
			}
			if f.ContentType != "" {
				w.Header().Set("Content-Type", f.ContentType)
			}
			http.ServeFile(w, r, filepath.Join(dir, f.LocalFile))
		}
	}

	rc.UpstreamServer = httptest.NewServer(serveUpstream(false))
	rc.DirectServer = httptest.NewServer(serveUpstream(true))

	return rc, nil
}

func (rc *ReplayCluster) recordUnexpected(p string) {
	rc.UnexpectedHits.Add(1)
	rc.mu.Lock()
	if len(rc.unexpected) < 20 {
		rc.unexpected = append(rc.unexpected, p)
	}
	rc.mu.Unlock()
}

func (rc *ReplayCluster) UnexpectedPaths() []string {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	cp := make([]string, len(rc.unexpected))
	copy(cp, rc.unexpected)
	return cp
}

func (rc *ReplayCluster) Close() {
	rc.UpstreamServer.Close()
	if rc.DirectServer != nil {
		rc.DirectServer.Close()
	}
	rc.RedirectServer.Close()
	if rc.ArtifactServer != nil {
		rc.ArtifactServer.Close()
	}
}

// RecordingProxy proxies requests to upstreamURL while recording every fetched file and
// approved redirect target into outDir.
type RecordingProxy struct {
	upstreamURL    string
	redirectPrefix string
	outDir         string
	client         *http.Client
	mu             sync.Mutex
	files          map[string]RecordedFile
	artifacts      map[string]ExpectedAsset
}

func NewRecordingProxy(upstreamURL, redirectPrefix, outDir string) *RecordingProxy {
	c := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &RecordingProxy{
		upstreamURL:    strings.TrimRight(upstreamURL, "/"),
		redirectPrefix: redirectPrefix,
		outDir:         outDir,
		client:         c,
		files:          map[string]RecordedFile{},
		artifacts:      map[string]ExpectedAsset{},
	}
}

func (rp *RecordingProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/sumdb/") {
		http.NotFound(w, r)
		return
	}
	target := rp.upstreamURL + r.URL.EscapedPath()
	resp, err := rp.client.Get(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound && rp.redirectPrefix != "" {
		loc := resp.Header.Get("Location")
		if strings.HasPrefix(loc, rp.redirectPrefix) {
			objResp, err := rp.client.Get(loc)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer objResp.Body.Close()
			body, err := io.ReadAll(objResp.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			sum := sha256.Sum256(body)
			hexSum := hex.EncodeToString(sum[:])
			relFile := filepath.Join("redirect", hexSum)
			if err := writeRecordedFile(filepath.Join(rp.outDir, relFile), body); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			u, _ := url.Parse(loc)
			sanitizedRedirect := ""
			if u != nil {
				u.RawQuery = "Recorded=1"
				sanitizedRedirect = u.String()
			}
			rp.saveFile(RecordedFile{
				Path:         r.URL.Path,
				ContentType:  objResp.Header.Get("Content-Type"),
				RedirectTo:   sanitizedRedirect,
				RedirectFile: filepath.ToSlash(relFile),
				Size:         int64(len(body)),
				SHA256:       hexSum,
			})
			if ct := objResp.Header.Get("Content-Type"); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			w.WriteHeader(objResp.StatusCode)
			w.Write(body)
			return
		}
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if resp.StatusCode == http.StatusOK {
		sum := sha256.Sum256(body)
		hexSum := hex.EncodeToString(sum[:])
		relFile := filepath.Join("files", hexSum)
		if err := writeRecordedFile(filepath.Join(rp.outDir, relFile), body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rp.saveFile(RecordedFile{
			Path:        r.URL.Path,
			ContentType: resp.Header.Get("Content-Type"),
			LocalFile:   filepath.ToSlash(relFile),
			Size:        int64(len(body)),
			SHA256:      hexSum,
		})
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if rd := resp.Header.Get("Repr-Digest"); rd != "" {
		w.Header().Set("Repr-Digest", rd)
	}
	if et := resp.Header.Get("ETag"); et != "" {
		w.Header().Set("ETag", et)
	}
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func (rp *RecordingProxy) saveFile(f RecordedFile) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	rp.files[f.Path] = f
	if strings.HasSuffix(f.Path, ".zip") {
		if mod, verZip, ok := strings.Cut(strings.TrimPrefix(f.Path, "/"), "/@v/"); ok {
			ver := strings.TrimSuffix(verZip, ".zip")
			rp.artifacts[f.Path] = ExpectedAsset{
				Module:  unescapeBang(mod),
				Version: unescapeBang(ver),
				Path:    f.Path,
				Size:    f.Size,
				SHA256:  f.SHA256,
			}
		}
	}
}

func (rp *RecordingProxy) WriteManifest(ecosystem string) (Manifest, error) {
	return rp.WriteManifestWithOSV(ecosystem, nil)
}

func (rp *RecordingProxy) WriteManifestWithOSV(ecosystem string, snap *OSVSnapshot) (Manifest, error) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	m := Manifest{
		Ecosystem:      ecosystem,
		RecordedAt:     time.Now().UTC(),
		UpstreamURL:    rp.upstreamURL,
		RedirectPrefix: rp.redirectPrefix,
		OSVSnapshot:    snap,
		Files:          make([]RecordedFile, 0, len(rp.files)),
		Artifacts:      make([]ExpectedAsset, 0, len(rp.artifacts)),
	}
	for _, f := range rp.files {
		m.Files = append(m.Files, f)
	}
	for _, a := range rp.artifacts {
		m.Artifacts = append(m.Artifacts, a)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	return m, os.WriteFile(filepath.Join(rp.outDir, "manifest.json"), append(b, '\n'), 0o644)
}

func writeRecordedFile(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o644)
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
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

func unescapeBang(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '!' && i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z' {
			b.WriteByte(s[i+1] - 'a' + 'A')
			i++
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func formatBenchLine(name string, dur time.Duration, extra ...string) string {
	base := fmt.Sprintf("%s 1 %d ns/op", name, dur.Nanoseconds())
	if len(extra) == 0 {
		return base
	}
	return base + " " + strings.Join(extra, " ")
}
