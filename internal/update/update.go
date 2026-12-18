// SPDX-License-Identifier: AGPL-3.0-or-later

// Package update checks GitHub Releases for a newer Decant Desktop, downloads and verifies it,
// and swaps it in for the installed app: Decant.app on macOS, or the AppImage on x86_64 Linux.
// It uses only the standard library.
package update

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultFeed is the GitHub API root of the repository that publishes Decant Desktop.
	DefaultFeed = "https://api.github.com/repos/OttawaCloudConsulting/decant-server"

	zipName      = "Decant-macOS.zip"
	appImageName = "Decant-Linux-x86_64.AppImage"
	bundleID     = "com.ottawacloudconsulting.decant"

	checkEvery   = time.Hour
	maxRelease   = 1 << 20
	maxSum       = 1 << 10
	maxZip       = 512 << 20
	stallTimeout = time.Minute
)

//go:embed install.sh
var installScript []byte

type State string

const (
	// StateUnknown means the latest version could not be read.
	StateUnknown     State = "unknown"
	StateCurrent     State = "current"
	StateAvailable   State = "available"
	StateDownloading State = "downloading"
	StateReady       State = "ready"
	StateInstalling  State = "installing"
)

var (
	ErrNotAvailable = errors.New("there is no update to download")
	ErrNotReady     = errors.New("there is no downloaded update to install")
	ErrBusy         = errors.New("an update is already downloading or installing")
	errDamaged      = errors.New("the downloaded update is missing or damaged. Download it again")
)

// Status is what the Settings page shows.
type Status struct {
	Current  string `json:"current"`
	Latest   string `json:"latest,omitempty"`
	State    State  `json:"state"`
	Received int64  `json:"received,omitempty"`
	Total    int64  `json:"total,omitempty"`
	// Error describes the last failed check, download or install.
	Error string `json:"error,omitempty"`
	// Blocker says why this copy of Decant cannot install an update, when it cannot.
	Blocker string `json:"blocker,omitempty"`
	URL     string `json:"url,omitempty"`
}

type Config struct {
	// Version is the running version, such as "0.14.2". Anything else counts as a development build.
	Version string
	// Feed is the GitHub API root of the repository. It defaults to DefaultFeed.
	Feed string
	// Dir holds downloads and staged updates, and nothing else. Decant empties it after an install.
	Dir string
	// Quit asks Decant to close its window and exit.
	Quit   func()
	Client *http.Client
}

type release struct {
	Tag        string  `json:"tag_name"`
	URL        string  `json:"html_url"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []asset `json:"assets"`
}

type asset struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
	State  string `json:"state"`
	Digest string `json:"digest"`
}

type Manager struct {
	cfg    Config
	feed   *url.URL
	client *http.Client
	ctx    context.Context
	stop   context.CancelFunc

	// Replaced by tests, which run on any platform.
	goos       string
	goarch     string
	getenv     func(string) string
	executable func() (string, error)
	extract    func(ctx context.Context, zip, dest string) error
	verify     func(ctx context.Context, app, version string) error
	start      func(script string, args []string) error
	opener     string
	pid        func() int
	owned      func(path string) bool
	quitDelay  time.Duration
	giveUp     time.Duration

	mu      sync.Mutex
	st      Status
	rel     *release
	checked time.Time
}

// New clears whatever an earlier run left in cfg.Dir, except a finished download of a newer
// version. It never touches the network.
func New(cfg Config) (*Manager, error) { return newOn(cfg, runtime.GOOS, runtime.GOARCH) }

// newOn is New for a given platform, so tests can stand in for any of them.
func newOn(cfg Config, goos, goarch string) (*Manager, error) {
	if cfg.Feed == "" {
		cfg.Feed = DefaultFeed
	}
	feed, err := url.Parse(cfg.Feed)
	if err != nil || feed.Host == "" || cfg.Dir == "" || !filepath.IsAbs(cfg.Dir) || filepath.Dir(cfg.Dir) == cfg.Dir {
		return nil, errors.New("update: a feed URL and an absolute directory that is not a filesystem root are required")
	}
	m := &Manager{
		cfg: cfg, feed: feed, goos: goos, goarch: goarch, getenv: os.Getenv,
		executable: os.Executable, extract: dittoExtract, verify: codesignVerify, start: startDetached,
		opener: "/usr/bin/open", pid: os.Getpid, owned: ownedByUser, quitDelay: 400 * time.Millisecond, giveUp: 90 * time.Second,
		st: Status{Current: cfg.Version, State: StateUnknown},
	}
	if goos == "linux" {
		// The helper runs the new AppImage itself to reopen Decant.
		m.extract, m.verify, m.opener = stageAppImage, appImageVerify, "/usr/bin/env"
	}
	m.ctx, m.stop = context.WithCancel(context.Background())
	m.client = cfg.Client
	if m.client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.ResponseHeaderTimeout = 30 * time.Second
		m.client = &http.Client{Transport: transport}
	}
	redirect := m.client.CheckRedirect
	client := *m.client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if !m.trusted(req.URL) {
			return fmt.Errorf("refusing to follow a redirect to %s", req.URL.Host)
		}
		if redirect != nil {
			return redirect(req, via)
		}
		return nil
	}
	m.client = &client
	m.sweep()
	return m, nil
}

// Close stops a running download.
func (m *Manager) Close() { m.stop() }

func (m *Manager) trusted(u *url.URL) bool {
	if u.Host == m.feed.Host && u.Scheme == m.feed.Scheme {
		return true
	}
	host := u.Hostname()
	return u.Scheme == "https" && (host == "github.com" || host == "api.github.com" || strings.HasSuffix(host, ".githubusercontent.com"))
}

func (m *Manager) snapshot() Status { return m.st }

// Status returns the last known status without using the network.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.snapshot()
}

// Check asks GitHub for the latest release. Unless force is set, an answer less than an hour old
// is reused. It never interrupts a download or an install.
func (m *Manager) Check(ctx context.Context, force bool) Status {
	m.mu.Lock()
	if m.st.State == StateDownloading || m.st.State == StateInstalling ||
		!force && !m.checked.IsZero() && time.Since(m.checked) < checkEvery {
		defer m.mu.Unlock()
		return m.snapshot()
	}
	m.mu.Unlock()

	asked := ctx
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	rel, err := m.latest(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st.State == StateDownloading || m.st.State == StateInstalling || err != nil && asked.Err() != nil {
		// A caller that left, such as a page that closed, is no reason to report a failure.
		return m.snapshot()
	}
	m.st.Blocker = m.blocker()
	if err != nil {
		m.st.Error = "Could not check for updates: " + err.Error()
		if m.st.State == StateCurrent || m.st.State == StateUnknown {
			m.st.State = StateUnknown
		}
		return m.snapshot()
	}
	// Only an answer is reused. A failure is tried again on the next visit.
	m.checked = time.Now()
	m.st.Error = ""
	m.st.Latest = strings.TrimPrefix(rel.Tag, "v")
	m.st.URL = ""
	if u, err := url.Parse(rel.URL); err == nil && u.Scheme == "https" {
		m.st.URL = rel.URL
	}
	if !m.newer(rel.Tag) {
		m.st.State, m.rel = StateCurrent, nil
		m.st.Received, m.st.Total = 0, 0
		// Installing leaves nothing behind. This also covers an install that finished while
		// Decant was closed.
		os.RemoveAll(m.cfg.Dir)
		return m.snapshot()
	}
	m.rel = rel
	m.st.Total = m.zip(rel).Size
	m.st.State, m.st.Received = StateAvailable, 0
	if m.downloaded(rel) {
		m.st.State, m.st.Received = StateReady, m.st.Total
	}
	return m.snapshot()
}

func (m *Manager) newer(tag string) bool {
	latest, _ := parseVersion(tag)
	current, ok := parseVersion(m.cfg.Version)
	return !ok || current.less(latest)
}

// assetName is the release file this platform installs, or "" when Decant cannot update itself here.
func (m *Manager) assetName() string {
	switch {
	case m.goos == "darwin":
		return zipName
	case m.goos == "linux" && m.goarch == "amd64":
		return appImageName
	}
	return ""
}

func (m *Manager) zip(rel *release) asset {
	name := m.assetName()
	for _, a := range rel.Assets {
		if name != "" && a.Name == name {
			return a
		}
	}
	return asset{}
}

func (m *Manager) latest(ctx context.Context) (*release, error) {
	body, err := m.get(ctx, m.cfg.Feed+"/releases/latest", maxRelease, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, errors.New("GitHub sent an unreadable release")
	}
	if rel.Draft || rel.Prerelease || !releaseTag.MatchString(rel.Tag) {
		return nil, fmt.Errorf("the latest release %q is not a version Decant can install", rel.Tag)
	}
	name := m.assetName()
	if name == "" {
		// The blocker says this system cannot update itself. The newer version is still worth showing.
		return &rel, nil
	}
	var sum, zip bool
	for _, a := range rel.Assets {
		ok := a.State == "" || a.State == "uploaded"
		sum = sum || ok && a.Name == name+".sha256"
		zip = zip || ok && a.Name == name
	}
	if !sum || !zip {
		return nil, fmt.Errorf("release %s has no %s", rel.Tag, name)
	}
	return &rel, nil
}

func (m *Manager) get(ctx context.Context, rawURL string, limit int64, accept string) ([]byte, error) {
	resp, err := m.open(ctx, rawURL, accept)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("the response was larger than expected")
	}
	return body, nil
}

func (m *Manager) open(ctx context.Context, rawURL, accept string) (*http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !m.trusted(u) {
		return nil, fmt.Errorf("refusing to fetch %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "Decant-Desktop")
	resp, err := m.client.Do(req)
	if err != nil {
		return nil, errors.New("could not reach " + u.Host)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s answered HTTP %d", u.Host, resp.StatusCode)
	}
	return resp, nil
}

// blocker explains why an update cannot be installed here, or returns "".
func (m *Manager) blocker() string {
	_, why := m.target()
	return why
}

// target is the app bundle or AppImage that is running, as long as Decant may replace it.
func (m *Manager) target() (string, string) {
	switch {
	case m.goos == "linux" && m.assetName() != "":
		return m.appImageTarget()
	case m.goos != "darwin":
		return "", "Decant cannot update itself on this system. Download the new version from the release page."
	}
	exe, err := m.executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", "Decant cannot find its own app."
	}
	macos := filepath.Dir(exe)
	app := filepath.Dir(filepath.Dir(macos))
	if filepath.Base(macos) != "MacOS" || filepath.Base(filepath.Dir(macos)) != "Contents" || !strings.HasSuffix(app, ".app") {
		return "", "This copy of Decant is not an installed app, so it cannot update itself. Install Decant.app to update."
	}
	if strings.Contains(app, "/AppTranslocation/") {
		return "", "macOS is running Decant from a temporary location. Move Decant to Applications and reopen it to update."
	}
	if !m.owned(app) {
		return "", "Decant.app belongs to another user, so Decant cannot replace it. Install Decant from the disk image to update."
	}
	if !writable(filepath.Dir(app)) {
		return "", "Decant cannot write to " + filepath.Dir(app) + ". Move Decant to Applications to update."
	}
	return app, ""
}

// appImageTarget is the AppImage file that started this Decant. The AppImage runtime sets
// APPIMAGE to that file and APPDIR to where it mounted or unpacked it. A Decant started some
// other way can inherit both from a parent, so the running program must sit inside APPDIR.
func (m *Manager) appImageTarget() (string, string) {
	const notAppImage = "This copy of Decant is not running from its AppImage, so it cannot update itself. Download " + appImageName + " to update."
	image, appDir := m.getenv("APPIMAGE"), m.getenv("APPDIR")
	if !filepath.IsAbs(image) || !filepath.IsAbs(appDir) {
		return "", notAppImage
	}
	exe, err := m.executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err == nil {
		appDir, err = filepath.EvalSymlinks(appDir)
	}
	if err != nil {
		return "", notAppImage
	}
	if rel, err := filepath.Rel(appDir, exe); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", notAppImage
	}
	image, err = filepath.EvalSymlinks(image)
	if err != nil {
		return "", "Decant cannot find its AppImage."
	}
	if info, err := os.Stat(image); err != nil || !info.Mode().IsRegular() {
		return "", notAppImage
	}
	if !m.owned(image) {
		return "", "The AppImage belongs to another user, so Decant cannot replace it. Download " + appImageName + " to a folder you own to update."
	}
	if !writable(filepath.Dir(image)) {
		return "", "Decant cannot write to " + filepath.Dir(image) + ". Move the AppImage to a folder you own to update."
	}
	return image, ""
}

// writable reports whether Decant can create files in dir, where the helper puts the new copy.
func writable(dir string) bool {
	probe, err := os.CreateTemp(dir, ".decant-update-*")
	if err != nil {
		return false
	}
	probe.Close()
	os.Remove(probe.Name())
	return true
}

func (m *Manager) versionDir(v string) string { return filepath.Join(m.cfg.Dir, v) }

// downloaded reports whether a finished, matching download of rel is on disk.
func (m *Manager) downloaded(rel *release) bool {
	name := m.assetName()
	if name == "" {
		return false
	}
	dir := m.versionDir(strings.TrimPrefix(rel.Tag, "v"))
	want, err := os.ReadFile(filepath.Join(dir, name+".sha256"))
	if err != nil {
		return false
	}
	got, err := fileSum(filepath.Join(dir, name))
	if err != nil || got != strings.TrimSpace(string(want)) {
		return false
	}
	// The saved checksum sits in a folder other programs can write to. When GitHub reports its
	// own digest for the release file, that digest decides.
	if d, ok := strings.CutPrefix(m.zip(rel).Digest, "sha256:"); ok {
		return strings.EqualFold(d, got)
	}
	return true
}

// sweep deletes what no longer helps: everything once the app is up to date, and otherwise
// everything but a finished download of a newer version.
func (m *Manager) sweep() {
	entries, err := os.ReadDir(m.cfg.Dir)
	if err != nil {
		return
	}
	current, known := parseVersion(m.cfg.Version)
	name := m.assetName()
	for _, e := range entries {
		path := filepath.Join(m.cfg.Dir, e.Name())
		v, ok := parseVersion(e.Name())
		if !e.IsDir() || !ok || known && !current.less(v) {
			os.RemoveAll(path)
			continue
		}
		files, _ := os.ReadDir(path)
		for _, f := range files {
			if name == "" || f.Name() != name && f.Name() != name+".sha256" {
				os.RemoveAll(filepath.Join(path, f.Name()))
			}
		}
	}
}

// Download fetches the latest release in the background. Poll Status for progress.
func (m *Manager) Download() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case m.st.State == StateDownloading || m.st.State == StateInstalling:
		return ErrBusy
	case m.st.State != StateAvailable || m.rel == nil:
		return ErrNotAvailable
	case m.st.Blocker != "":
		return errors.New(m.st.Blocker)
	}
	rel := m.rel
	m.st.State, m.st.Error, m.st.Received = StateDownloading, "", 0
	go m.download(rel)
	return nil
}

func (m *Manager) download(rel *release) {
	err := m.fetch(rel)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.st.State, m.st.Received = StateAvailable, 0
		m.st.Error = "Could not download the update: " + err.Error()
		return
	}
	m.st.State, m.st.Received = StateReady, m.st.Total
}

func (m *Manager) fetch(rel *release) error {
	version := strings.TrimPrefix(rel.Tag, "v")
	name := m.assetName()
	var zip, sum asset
	for _, a := range rel.Assets {
		switch {
		case name == "":
		case a.Name == name:
			zip = a
		case a.Name == name+".sha256":
			sum = a
		}
	}
	if zip.Size <= 0 || zip.Size > maxZip {
		return errors.New("the download has an unexpected size")
	}
	ctx, cancel := context.WithTimeout(m.ctx, 30*time.Second)
	defer cancel()
	text, err := m.get(ctx, sum.URL, maxSum, "application/octet-stream")
	if err != nil {
		return err
	}
	want, err := parseSum(string(text), name)
	if err != nil {
		return err
	}
	if d, ok := strings.CutPrefix(zip.Digest, "sha256:"); ok && !strings.EqualFold(d, want) {
		return errors.New("the checksum file does not match the release")
	}

	dir := m.versionDir(version)
	// Another version's files are no use any more.
	if entries, err := os.ReadDir(m.cfg.Dir); err == nil {
		for _, e := range entries {
			if e.Name() != version {
				os.RemoveAll(filepath.Join(m.cfg.Dir, e.Name()))
			}
		}
	}
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	part := filepath.Join(dir, name+".part")
	fail := func(err error) error {
		os.RemoveAll(dir)
		return err
	}
	got, err := m.save(zip, part)
	if err != nil {
		return fail(err)
	}
	if got != want {
		return fail(errors.New("the download does not match its checksum"))
	}
	if err := os.WriteFile(filepath.Join(dir, name+".sha256"), []byte(got), 0o600); err != nil {
		return fail(err)
	}
	if err := os.Rename(part, filepath.Join(dir, name)); err != nil {
		return fail(err)
	}
	return nil
}

// save downloads a into path and returns its SHA-256. It gives up when no bytes arrive for a minute.
func (m *Manager) save(a asset, path string) (string, error) {
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	idle := time.AfterFunc(stallTimeout, cancel)
	defer idle.Stop()
	resp, err := m.open(ctx, a.URL, "application/octet-stream")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer out.Close()
	hash := sha256.New()
	buf := make([]byte, 64<<10)
	var n int64
	for {
		read, err := resp.Body.Read(buf)
		if read > 0 {
			idle.Reset(stallTimeout)
			n += int64(read)
			if n > a.Size {
				return "", errors.New("the download is larger than the release says")
			}
			hash.Write(buf[:read])
			if _, err := out.Write(buf[:read]); err != nil {
				return "", err
			}
			m.mu.Lock()
			m.st.Received = n
			m.mu.Unlock()
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", errors.New("the connection dropped")
		}
	}
	if n != a.Size {
		return "", errors.New("the download ended early")
	}
	return hex.EncodeToString(hash.Sum(nil)), out.Close()
}

// parseSum reads the sha256 file that shasum or sha256sum writes for name: a hex digest, then
// the file name.
func parseSum(text, name string) (string, error) {
	fields := strings.Fields(text)
	if len(fields) == 0 || len(fields) > 2 || len(fields[0]) != 64 {
		return "", errors.New("the checksum file is unreadable")
	}
	sum := strings.ToLower(fields[0])
	if _, err := hex.DecodeString(sum); err != nil {
		return "", errors.New("the checksum file is unreadable")
	}
	if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") != name {
		return "", errors.New("the checksum file is for another download")
	}
	return sum, nil
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Install replaces the running app with the downloaded one. It stages and checks the new app,
// starts a helper that waits for Decant to exit, and then asks Decant to quit. The helper
// swaps the app, reopens it and deletes the download and the staged copy.
func (m *Manager) Install() error {
	m.mu.Lock()
	switch {
	case m.st.State == StateDownloading || m.st.State == StateInstalling:
		m.mu.Unlock()
		return ErrBusy
	case m.st.State != StateReady || m.rel == nil:
		m.mu.Unlock()
		return ErrNotReady
	}
	rel := m.rel
	if !m.downloaded(rel) {
		// Offer the download again instead of an Install that cannot work.
		os.RemoveAll(m.versionDir(strings.TrimPrefix(rel.Tag, "v")))
		m.st.State, m.st.Received = StateAvailable, 0
		m.st.Error = "the downloaded update is missing or damaged. Download it again"
		defer m.mu.Unlock()
		return errDamaged
	}
	m.st.State, m.st.Error = StateInstalling, ""
	m.mu.Unlock()

	if err := m.stage(rel); err != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.st.State = StateReady
		m.st.Error = "Could not install the update: " + err.Error()
		return err
	}
	// Let the answer reach the page before the window closes. If Decant is still open after
	// the helper has given up, offer the install again.
	time.AfterFunc(m.quitDelay, m.cfg.Quit)
	time.AfterFunc(m.giveUp, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.st.State == StateInstalling {
			m.st.State = StateReady
			m.st.Error = "Decant did not close, so the update was not applied."
		}
	})
	return nil
}

func (m *Manager) stage(rel *release) error {
	if m.cfg.Quit == nil {
		return errors.New("Decant cannot close itself here")
	}
	app, why := m.target()
	if why != "" {
		return errors.New(why)
	}
	version := strings.TrimPrefix(rel.Tag, "v")
	dir := m.versionDir(version)
	if !m.downloaded(rel) {
		return errors.New("the downloaded update is missing or damaged. Download it again")
	}
	staged := filepath.Join(dir, "staged")
	os.RemoveAll(staged)
	if err := os.MkdirAll(staged, 0o700); err != nil {
		return err
	}
	fail := func(err error) error {
		os.RemoveAll(staged)
		return err
	}
	name := m.assetName()
	if err := m.extract(m.ctx, filepath.Join(dir, name), staged); err != nil {
		return fail(fmt.Errorf("could not unpack it: %w", err))
	}
	next := filepath.Join(staged, "Decant.app")
	if name == appImageName {
		next = filepath.Join(staged, appImageName)
	}
	if err := m.verify(m.ctx, next, version); err != nil {
		return fail(fmt.Errorf("the new app failed its checks: %w", err))
	}
	script := filepath.Join(m.cfg.Dir, "install.sh")
	if err := os.WriteFile(script, installScript, 0o700); err != nil {
		return fail(err)
	}
	if err := m.start(script, []string{strconv.Itoa(m.pid()), app, next, m.cfg.Dir, m.opener}); err != nil {
		return fail(err)
	}
	return nil
}

func dittoExtract(ctx context.Context, zip, dest string) error {
	if out, err := exec.CommandContext(ctx, "/usr/bin/ditto", "-x", "-k", zip, dest).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// codesignVerify checks that app is a whole, signed Decant of the expected version.
func codesignVerify(ctx context.Context, app, version string) error {
	plist := filepath.Join(app, "Contents", "Info.plist")
	for key, want := range map[string]string{"CFBundleIdentifier": bundleID, "CFBundleShortVersionString": strings.SplitN(version, "-", 2)[0]} {
		out, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", key, "raw", "-o", "-", plist).Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			return fmt.Errorf("%s is not %q", key, want)
		}
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", app).CombinedOutput(); err != nil {
		return fmt.Errorf("its signature is invalid: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// stageAppImage copies the downloaded AppImage into dest as an executable for the helper to
// move into place.
func stageAppImage(_ context.Context, src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(filepath.Join(dest, appImageName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// appImageVerify checks that path is a Decant AppImage of the expected version: an ELF program
// with the AppImage type 2 mark that prints version when run with -version.
func appImageVerify(ctx context.Context, path, version string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	head := make([]byte, 11)
	_, err = io.ReadFull(f, head)
	f.Close()
	if err != nil || string(head[:4]) != "\x7fELF" || string(head[8:]) != "AI\x02" {
		return errors.New("it is not an AppImage")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-version")
	cmd.Env = withoutAppImageEnv(os.Environ())
	// The AppImage runtime's mount helper can hold the output open for a moment after it exits.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("it did not run: %w", err)
	}
	if got := strings.TrimSpace(string(out)); got != version {
		return fmt.Errorf("it is version %q, not %q", got, version)
	}
	return nil
}

// withoutAppImageEnv drops what the running AppImage's runtime set, so a program Decant starts
// does not take this AppImage for its own. APPIMAGE_EXTRACT_AND_RUN stays: it says how this
// system runs AppImages.
func withoutAppImageEnv(env []string) []string {
	kept := env[:0:0]
	for _, kv := range env {
		switch name, _, _ := strings.Cut(kv, "="); name {
		case "APPIMAGE", "APPDIR", "ARGV0", "OWD":
		default:
			kept = append(kept, kv)
		}
	}
	return kept
}
