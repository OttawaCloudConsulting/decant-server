// SPDX-License-Identifier: AGPL-3.0-or-later

package update

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{
		{"0.14.1", "0.14.2", true},
		{"0.14.2", "0.14.2", false},
		{"0.9.9", "0.14.0", true},
		{"v1.0.0", "0.99.99", false},
		{"0.15.0-dev", "0.15.0", true},
		{"0.15.0", "0.15.0-dev", false},
		{"0.0.0-dev", "0.0.1", true},
	} {
		a, ok1 := parseVersion(c.a)
		b, ok2 := parseVersion(c.b)
		if !ok1 || !ok2 || a.less(b) != c.less {
			t.Errorf("%s < %s: want %v (parsed %v %v)", c.a, c.b, c.less, ok1, ok2)
		}
	}
	for _, bad := range []string{"", "(devel)", "1.2", "1.2.3.4", "01.2.3", "1.2.x", "1.2.3-"} {
		if _, ok := parseVersion(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestParseSum(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	if got, err := parseSum(sum+"  Decant-macOS.zip\n", zipName); err != nil || got != sum {
		t.Errorf("shasum output: %q, %v", got, err)
	}
	if got, err := parseSum(sum+"  Decant-Linux-x86_64.AppImage\n", appImageName); err != nil || got != sum {
		t.Errorf("sha256sum output: %q, %v", got, err)
	}
	if _, err := parseSum(sum+"\n", zipName); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "abc", sum + "  other.zip", sum + "  Decant-Linux-x86_64.AppImage", strings.Repeat("zz", 32), sum + " a b"} {
		if _, err := parseSum(bad, zipName); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// feed serves one GitHub release whose macOS zip holds a fake Decant.app. Set name to serve
// zip as another release file instead.
type feed struct {
	*httptest.Server
	tag      string
	name     string
	zip      []byte
	sum      string // overrides the checksum file
	digest   string // overrides the API digest
	latest   func(http.ResponseWriter)
	requests int
}

func newFeed(t *testing.T, tag string) *feed {
	t.Helper()
	f := &feed{tag: tag}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{
		"Decant.app/Contents/MacOS/Decant": "new binary " + tag,
		"Decant.app/Contents/Info.plist":   "plist",
	} {
		w, _ := zw.Create(name)
		io.WriteString(w, body)
	}
	zw.Close()
	f.zip = buf.Bytes()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		f.requests++
		if f.latest != nil {
			f.latest(w)
			return
		}
		digest := f.digest
		if digest == "" {
			digest = "sha256:" + f.hash()
		}
		json.NewEncoder(w).Encode(release{Tag: f.tag, URL: "https://example.test/release", Assets: []asset{
			{Name: f.asset(), Size: int64(len(f.zip)), URL: f.URL + "/download/zip", State: "uploaded", Digest: digest},
			{Name: f.asset() + ".sha256", Size: 83, URL: f.URL + "/download/sum", State: "uploaded"},
		}})
	})
	mux.HandleFunc("/download/zip", func(w http.ResponseWriter, r *http.Request) { w.Write(f.zip) })
	mux.HandleFunc("/download/sum", func(w http.ResponseWriter, r *http.Request) {
		if f.sum != "" {
			io.WriteString(w, f.sum)
			return
		}
		fmt.Fprintf(w, "%s  %s\n", f.hash(), f.asset())
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

func (f *feed) asset() string {
	if f.name != "" {
		return f.name
	}
	return zipName
}

func (f *feed) hash() string {
	sum := sha256.Sum256(f.zip)
	return hex.EncodeToString(sum[:])
}

// needsUnix skips tests of the macOS and Linux updaters, which check file owners and run a shell
// script. Decant does not update itself on Windows.
func needsUnix(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs Unix file owners and a shell")
	}
}

func newManager(t *testing.T, f *feed, current string) *Manager {
	t.Helper()
	needsUnix(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := newOn(Config{Version: current, Feed: f.URL, Dir: filepath.Join(root, "Decant", "update"), Quit: func() {}}, "darwin", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	// Run as an installed app that may be replaced.
	app := fakeApp(t, root)
	m.executable = func() (string, error) { return filepath.Join(app, "Contents", "MacOS", "Decant"), nil }
	return m
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func download(t *testing.T, m *Manager) Status {
	t.Helper()
	if err := m.Download(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the download", func() bool { return m.Status().State != StateDownloading })
	return m.Status()
}

func TestCheck(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	for _, c := range []struct {
		current string
		want    State
	}{
		{"0.14.1", StateAvailable},
		{"0.14.2", StateCurrent},
		{"0.15.0", StateCurrent},
		{"(devel)", StateAvailable},
		{"0.14.2-dev", StateAvailable},
	} {
		m := newManager(t, f, c.current)
		st := m.Check(t.Context(), false)
		if st.State != c.want || st.Latest != "0.14.2" || st.Current != c.current || st.Error != "" {
			t.Errorf("current %s: %+v", c.current, st)
		}
	}
}

func TestCheckReusesRecentAnswers(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	m.Check(t.Context(), false)
	m.Check(t.Context(), false)
	if f.requests != 1 {
		t.Errorf("%d requests", f.requests)
	}
	m.Check(t.Context(), true)
	if f.requests != 2 {
		t.Errorf("a forced check made %d requests in total", f.requests)
	}
}

func TestCheckFailures(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	for name, serve := range map[string]func(http.ResponseWriter){
		"not found":  func(w http.ResponseWriter) { http.NotFound(w, nil) },
		"bad json":   func(w http.ResponseWriter) { io.WriteString(w, "{") },
		"prerelease": func(w http.ResponseWriter) { io.WriteString(w, `{"tag_name":"v9.0.0","prerelease":true}`) },
		"odd tag":    func(w http.ResponseWriter) { io.WriteString(w, `{"tag_name":"nightly"}`) },
		"no assets":  func(w http.ResponseWriter) { io.WriteString(w, `{"tag_name":"v9.0.0","assets":[]}`) },
	} {
		t.Run(name, func(t *testing.T) {
			f.latest = serve
			st := newManager(t, f, "0.14.1").Check(t.Context(), false)
			if st.State != StateUnknown || !strings.HasPrefix(st.Error, "Could not check for updates: ") || st.Latest != "" {
				t.Errorf("%+v", st)
			}
		})
	}
}

func TestDownloadVerifiesTheChecksum(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	m.Check(t.Context(), false)
	st := download(t, m)
	if st.State != StateReady || st.Received != st.Total || st.Total != int64(len(f.zip)) {
		t.Fatalf("%+v", st)
	}
	dir := filepath.Join(m.cfg.Dir, "0.14.2")
	if got, err := os.ReadFile(filepath.Join(dir, zipName)); err != nil || !bytes.Equal(got, f.zip) {
		t.Errorf("zip on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, zipName+".part")); !os.IsNotExist(err) {
		t.Errorf("partial download left behind: %v", err)
	}

	// A restart finds the finished download, and a later check keeps it.
	again, err := newOn(Config{Version: "0.14.1", Feed: f.URL, Dir: m.cfg.Dir}, "darwin", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if st := again.Check(t.Context(), false); st.State != StateReady {
		t.Errorf("after restart: %+v", st)
	}
}

func TestDownloadRejectsBadChecksums(t *testing.T) {
	other := strings.Repeat("0", 64)
	for name, change := range map[string]func(*feed){
		"checksum file":  func(f *feed) { f.sum = other + "  " + zipName },
		"api digest":     func(f *feed) { f.digest = "sha256:" + other },
		"wrong filename": func(f *feed) { f.sum = f.hash() + "  Other.zip" },
		"garbage":        func(f *feed) { f.sum = "not a checksum" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFeed(t, "v0.14.2")
			change(f)
			m := newManager(t, f, "0.14.1")
			m.Check(t.Context(), false)
			st := download(t, m)
			if st.State != StateAvailable || !strings.HasPrefix(st.Error, "Could not download the update: ") {
				t.Errorf("%+v", st)
			}
			if _, err := os.Stat(filepath.Join(m.cfg.Dir, "0.14.2")); !os.IsNotExist(err) {
				t.Errorf("a rejected download stayed on disk: %v", err)
			}
			if err := m.Install(); err != ErrNotReady {
				t.Errorf("Install: %v", err)
			}
		})
	}
}

func TestDownloadRefusals(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.2")
	if err := m.Download(); err != ErrNotAvailable {
		t.Errorf("before a check: %v", err)
	}
	m.Check(t.Context(), false)
	if err := m.Download(); err != ErrNotAvailable {
		t.Errorf("up to date: %v", err)
	}
	m = newManager(t, f, "0.14.1")
	m.Check(t.Context(), false)
	m.mu.Lock()
	m.st.Blocker = "no"
	m.mu.Unlock()
	if err := m.Download(); err == nil || err.Error() != "no" {
		t.Errorf("blocked: %v", err)
	}
}

func TestRedirectsStayOnTrustedHosts(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "payload") }))
	defer evil.Close()
	f := newFeed(t, "v0.14.2")
	f.latest = func(w http.ResponseWriter) {
		json.NewEncoder(w).Encode(release{Tag: "v0.14.2", Assets: []asset{
			{Name: zipName, Size: 5, URL: evil.URL},
			{Name: zipName + ".sha256", Size: 5, URL: f.URL + "/download/sum"},
		}})
	}
	m := newManager(t, f, "0.14.1")
	// The asset sits on a host that is neither the feed nor GitHub.
	m.Check(t.Context(), false)
	st := download(t, m)
	if st.State != StateAvailable || !strings.Contains(st.Error, "refusing to fetch") {
		t.Errorf("%+v", st)
	}

	f.latest = func(w http.ResponseWriter) {
		json.NewEncoder(w).Encode(release{Tag: "v0.14.2", Assets: []asset{
			{Name: zipName, Size: 5, URL: f.URL + "/redirect"},
			{Name: zipName + ".sha256", Size: 5, URL: f.URL + "/download/sum"},
		}})
	}
	f.Config.Handler.(*http.ServeMux).HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusFound)
	})
	m = newManager(t, f, "0.14.1")
	m.Check(t.Context(), false)
	st = download(t, m)
	if st.State != StateAvailable || !strings.Contains(st.Error, "could not reach") {
		t.Errorf("%+v", st)
	}
}

func TestTrustedHosts(t *testing.T) {
	m, err := New(Config{Version: "0.1.0", Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for u, want := range map[string]bool{
		"https://api.github.com/repos/x":                 true,
		"https://github.com/o/r/releases/download/v1/a":  true,
		"https://objects.githubusercontent.com/x":        true,
		"https://release-assets.githubusercontent.com/x": true,
		"http://github.com/x":                            false,
		"https://github.com.evil.test/x":                 false,
		"https://evilgithubusercontent.com/x":            false,
		"https://example.test/x":                         false,
		"https://notgithub.com/x":                        false,
	} {
		parsed, _ := url.Parse(u)
		if got := m.trusted(parsed); got != want {
			t.Errorf("%s: %v", u, got)
		}
	}
}

// fakeApp writes a Decant.app whose binary says what it is, and returns its path.
func fakeApp(t *testing.T, root string) string {
	t.Helper()
	app := filepath.Join(root, "Applications", "Decant.app")
	if err := os.MkdirAll(filepath.Join(app, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "Contents", "MacOS", "Decant"), []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return app
}

func unzip(_ context.Context, name, dest string) error {
	r, err := zip.OpenReader(name)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		path := filepath.Join(dest, f.Name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		in, _ := f.Open()
		body, _ := io.ReadAll(in)
		in.Close()
		if err := os.WriteFile(path, body, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// deadPID is the id of a process that has exited, so the helper does not wait.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	return cmd.Process.Pid
}

// installable returns a manager that runs as an old app, with the new version downloaded.
func installable(t *testing.T, f *feed) (*Manager, string, chan struct{}, string) {
	t.Helper()
	m := newManager(t, f, "0.14.1")
	root := filepath.Dir(filepath.Dir(m.cfg.Dir))
	app := filepath.Join(root, "Applications", "Decant.app")
	opened := filepath.Join(root, "opened")
	opener := filepath.Join(root, "open.sh")
	if err := os.WriteFile(opener, []byte("#!/bin/sh\necho \"$1\" >"+opened+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	quit := make(chan struct{})
	m.cfg.Quit = func() { close(quit) }
	m.extract = unzip
	m.verify = func(_ context.Context, next, version string) error {
		if _, err := os.Stat(filepath.Join(next, "Contents", "Info.plist")); err != nil || version != "0.14.2" {
			return fmt.Errorf("bad bundle %s %s", next, version)
		}
		return nil
	}
	m.opener = opener
	m.pid = func() int { return deadPID(t) }
	m.quitDelay = time.Millisecond
	m.Check(t.Context(), false)
	if st := download(t, m); st.State != StateReady {
		t.Fatalf("%+v", st)
	}
	return m, app, quit, opened
}

func TestInstallReplacesTheAppAndCleansUp(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m, app, quit, opened := installable(t, f)
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.State != StateInstalling {
		t.Errorf("%+v", st)
	}
	select {
	case <-quit:
	case <-time.After(5 * time.Second):
		t.Fatal("Decant was not asked to quit")
	}
	// The helper removes the whole directory last-but-one, then reopens the app.
	waitFor(t, "the helper to reopen the app", func() bool {
		_, err := os.Stat(opened)
		return err == nil
	})
	if body, err := os.ReadFile(filepath.Join(app, "Contents", "MacOS", "Decant")); err != nil || string(body) != "new binary v0.14.2" {
		t.Errorf("installed binary: %q, %v", body, err)
	}
	if got, _ := os.ReadFile(opened); strings.TrimSpace(string(got)) != app {
		t.Errorf("reopened %q", got)
	}
	for _, left := range []string{m.cfg.Dir, app + ".update", app + ".previous"} {
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Errorf("%s was left behind: %v", left, err)
		}
	}
	log, _ := os.ReadFile(filepath.Join(filepath.Dir(m.cfg.Dir), "update.log"))
	if !strings.Contains(string(log), "Updated "+app) {
		t.Errorf("log: %q", log)
	}
}

func TestInstallKeepsTheOldAppWhenTheCopyFails(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m, app, _, opened := installable(t, f)
	// The helper cannot copy a bundle that is not there.
	m.extract = func(_ context.Context, _, dest string) error {
		if err := os.MkdirAll(filepath.Join(dest, "Decant.app", "Contents"), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dest, "Decant.app", "Contents", "Info.plist"), nil, 0o644)
	}
	m.start = func(script string, args []string) error {
		args[2] = filepath.Join(args[3], "missing.app")
		return startDetached(script, args)
	}
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the helper to reopen the app", func() bool {
		_, err := os.Stat(opened)
		return err == nil
	})
	if body, _ := os.ReadFile(filepath.Join(app, "Contents", "MacOS", "Decant")); string(body) != "old binary" {
		t.Errorf("the old app changed: %q", body)
	}
	if _, err := os.Stat(app + ".update"); !os.IsNotExist(err) {
		t.Errorf("partial copy left behind: %v", err)
	}
}

func TestInstallFailuresLeaveTheDownloadForARetry(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	for name, change := range map[string]func(*Manager){
		"unpack": func(m *Manager) {
			m.extract = func(context.Context, string, string) error { return fmt.Errorf("disk full") }
		},
		"verify": func(m *Manager) {
			m.verify = func(context.Context, string, string) error { return fmt.Errorf("bad signature") }
		},
		"start": func(m *Manager) {
			m.start = func(string, []string) error { return fmt.Errorf("no shell") }
		},
		"not an app": func(m *Manager) {
			m.executable = func() (string, error) { return "/tmp/decant", nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, _, quit, _ := installable(t, f)
			change(m)
			err := m.Install()
			if err == nil {
				t.Fatal("Install succeeded")
			}
			st := m.Status()
			if st.State != StateReady || !strings.HasPrefix(st.Error, "Could not install the update: ") {
				t.Errorf("%+v", st)
			}
			select {
			case <-quit:
				t.Error("Decant quit although nothing was installed")
			case <-time.After(50 * time.Millisecond):
			}
			if _, err := os.Stat(filepath.Join(m.cfg.Dir, "0.14.2", "staged")); !os.IsNotExist(err) {
				t.Errorf("staged copy left behind: %v", err)
			}
			if _, err := os.Stat(filepath.Join(m.cfg.Dir, "0.14.2", zipName)); err != nil {
				t.Errorf("the download was removed: %v", err)
			}
		})
	}
}

func TestInstallRefusesADamagedDownload(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m, _, _, _ := installable(t, f)
	if err := os.WriteFile(filepath.Join(m.cfg.Dir, "0.14.2", zipName), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("Install: %v", err)
	}
}

func TestInstallNeedsAReadyDownload(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	if err := m.Install(); err != ErrNotReady {
		t.Errorf("Install: %v", err)
	}
	m.Check(t.Context(), false)
	if err := m.Install(); err != ErrNotReady {
		t.Errorf("Install before the download: %v", err)
	}
}

func TestBlockers(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	root := t.TempDir()
	for name, c := range map[string]struct{ exe, want string }{
		"dist build":   {filepath.Join(root, "decant"), "not an installed app"},
		"translocated": {"", "temporary location"},
		"read-only":    {"", "cannot write"},
	} {
		t.Run(name, func(t *testing.T) {
			exe := c.exe
			switch name {
			case "translocated":
				exe = filepath.Join(root, "AppTranslocation", "x", "d", "Decant.app", "Contents", "MacOS", "Decant")
				os.MkdirAll(filepath.Dir(exe), 0o755)
				os.WriteFile(exe, nil, 0o755)
			case "read-only":
				if os.Geteuid() == 0 {
					t.Skip("root can write anywhere")
				}
				ro := filepath.Join(root, "ro")
				exe = filepath.Join(ro, "Decant.app", "Contents", "MacOS", "Decant")
				os.MkdirAll(filepath.Dir(exe), 0o755)
				os.WriteFile(exe, nil, 0o755)
				os.Chmod(ro, 0o555)
				t.Cleanup(func() { os.Chmod(ro, 0o755) })
			default:
				os.WriteFile(exe, nil, 0o755)
			}
			m.executable = func() (string, error) { return exe, nil }
			if got := m.Check(t.Context(), true).Blocker; !strings.Contains(got, c.want) {
				t.Errorf("blocker %q, want %q", got, c.want)
			}
		})
	}
	m.executable = func() (string, error) {
		return filepath.Join(fakeApp(t, t.TempDir()), "Contents", "MacOS", "Decant"), nil
	}
	if got := m.Check(t.Context(), true).Blocker; got != "" {
		t.Errorf("a writable app is blocked: %q", got)
	}
}

func TestSweep(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "update")
	write := func(name string) {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("install.sh")
	write("0.14.0/" + zipName)             // already installed or older
	write("0.14.1/" + zipName)             // the running version
	write("0.14.2/" + zipName)             // newer: kept
	write("0.14.2/" + zipName + ".sha256") // newer: kept
	write("0.14.2/" + zipName + ".part")   // unfinished
	write("0.14.2/staged/Decant.app/x")    // staged copy
	write("notes.txt")
	if _, err := newOn(Config{Version: "0.14.1", Dir: dir}, "darwin", "arm64"); err != nil {
		t.Fatal(err)
	}
	var left []string
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, path)
			left = append(left, filepath.ToSlash(rel))
		}
		return nil
	})
	if got, want := strings.Join(left, " "), "0.14.2/Decant-macOS.zip 0.14.2/Decant-macOS.zip.sha256"; got != want {
		t.Errorf("left %q, want %q", got, want)
	}
}

func TestCheckRemovesDownloadsOnceCurrent(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	m.Check(t.Context(), false)
	download(t, m)
	// The app was updated by other means, and then restarted.
	again, err := newOn(Config{Version: "0.14.2", Feed: f.URL, Dir: m.cfg.Dir}, "darwin", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(m.cfg.Dir); len(left) != 0 {
		t.Errorf("startup left %v in %s", left, m.cfg.Dir)
	}
	os.MkdirAll(filepath.Join(m.cfg.Dir, "junk"), 0o755)
	if st := again.Check(t.Context(), false); st.State != StateCurrent {
		t.Errorf("%+v", st)
	}
	if _, err := os.Stat(m.cfg.Dir); !os.IsNotExist(err) {
		t.Errorf("a current app kept %s: %v", m.cfg.Dir, err)
	}
}

func TestNewNeedsADirectory(t *testing.T) {
	for _, dir := range []string{"", "relative", "/"} {
		if _, err := New(Config{Dir: dir}); err == nil {
			t.Errorf("accepted %q", dir)
		}
	}
}

func TestInstallOffersDownloadAgainWhenTheFileIsDamaged(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m, _, quit, _ := installable(t, f)
	if err := os.WriteFile(filepath.Join(m.cfg.Dir, "0.14.2", zipName), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Install(); err != errDamaged {
		t.Fatalf("Install: %v", err)
	}
	st := m.Status()
	if st.State != StateAvailable || st.Received != 0 || !strings.Contains(st.Error, "Download it again") {
		t.Errorf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(m.cfg.Dir, "0.14.2")); !os.IsNotExist(err) {
		t.Errorf("the damaged download stayed on disk: %v", err)
	}
	select {
	case <-quit:
		t.Error("Decant quit although nothing was installed")
	case <-time.After(50 * time.Millisecond):
	}
	if st := download(t, m); st.State != StateReady {
		t.Errorf("the download cannot be repeated: %+v", st)
	}
}

// Another program can rewrite the saved zip and its saved checksum. GitHub's digest still decides.
func TestSavedChecksumDoesNotOutrankTheReleaseDigest(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	m.Check(t.Context(), false)
	download(t, m)
	dir := filepath.Join(m.cfg.Dir, "0.14.2")
	planted := []byte("planted app")
	sum := sha256.Sum256(planted)
	os.WriteFile(filepath.Join(dir, zipName), planted, 0o600)
	os.WriteFile(filepath.Join(dir, zipName+".sha256"), []byte(hex.EncodeToString(sum[:])), 0o600)
	if st := m.Check(t.Context(), true); st.State != StateAvailable {
		t.Errorf("a planted download was accepted: %+v", st)
	}
}

func TestCheckDoesNotRememberACancelledOrFailedAsk(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if st := m.Check(ctx, false); st.Error != "" || st.State != StateUnknown {
		t.Errorf("a caller that left caused %+v", st)
	}
	f.latest = func(w http.ResponseWriter) { http.NotFound(w, nil) }
	m.Check(t.Context(), false)
	f.latest = nil
	if st := m.Check(t.Context(), false); st.State != StateAvailable || st.Error != "" {
		t.Errorf("a failure was reused for an hour: %+v", st)
	}
}

func TestAnAppAnotherUserOwnsIsNotReplaced(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	m.owned = func(string) bool { return false }
	if got := m.Check(t.Context(), false).Blocker; !strings.Contains(got, "belongs to another user") {
		t.Errorf("blocker %q", got)
	}
	if !ownedByUser(t.TempDir()) {
		t.Error("a directory this user made is not owned by this user")
	}
}

func TestOnlyHTTPSReleasePagesAreLinked(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m := newManager(t, f, "0.14.1")
	f.latest = func(w http.ResponseWriter) {
		json.NewEncoder(w).Encode(release{Tag: "v0.14.2", URL: "javascript:alert(1)", Assets: []asset{
			{Name: zipName, Size: 1, URL: f.URL + "/download/zip"}, {Name: zipName + ".sha256", Size: 1, URL: f.URL + "/download/sum"},
		}})
	}
	if st := m.Check(t.Context(), false); st.State != StateAvailable || st.URL != "" {
		t.Errorf("%+v", st)
	}
}

func TestSwapIgnoresLeftoversFromAnEarlierTry(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m, app, _, opened := installable(t, f)
	for _, left := range []string{app + ".update", app + ".previous"} {
		if err := os.MkdirAll(filepath.Join(left, "Contents"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the helper to reopen the app", func() bool {
		_, err := os.Stat(opened)
		return err == nil
	})
	if body, _ := os.ReadFile(filepath.Join(app, "Contents", "MacOS", "Decant")); string(body) != "new binary v0.14.2" {
		t.Errorf("installed binary: %q", body)
	}
	if _, err := os.Stat(filepath.Join(app, "Decant.app")); !os.IsNotExist(err) {
		t.Errorf("the new app was nested inside the old one: %v", err)
	}
}

func TestAssetName(t *testing.T) {
	for _, c := range []struct{ goos, goarch, want string }{
		{"darwin", "arm64", zipName},
		{"darwin", "amd64", zipName},
		{"linux", "amd64", appImageName},
		{"linux", "arm64", ""},
		{"windows", "amd64", ""},
	} {
		if got := (&Manager{goos: c.goos, goarch: c.goarch}).assetName(); got != c.want {
			t.Errorf("%s/%s: %q, want %q", c.goos, c.goarch, got, c.want)
		}
	}
}

func TestAnUnsupportedSystemSeesTheReleaseButCannotDownload(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	m, err := newOn(Config{Version: "0.14.1", Feed: f.URL, Dir: filepath.Join(t.TempDir(), "update")}, "linux", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	st := m.Check(t.Context(), false)
	if st.State != StateAvailable || st.Latest != "0.14.2" || !strings.Contains(st.Blocker, "cannot update itself on this system") {
		t.Fatalf("%+v", st)
	}
	if err := m.Download(); err == nil || !strings.Contains(err.Error(), "cannot update itself") {
		t.Errorf("Download: %v", err)
	}
}

// appImageManager runs as Decant started from root/Apps/Decant.AppImage, mounted at root/mount.
func appImageManager(t *testing.T, f *feed, current string) (*Manager, string, map[string]string) {
	t.Helper()
	needsUnix(t)
	f.name = appImageName
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := newOn(Config{Version: current, Feed: f.URL, Dir: filepath.Join(root, "cache", "update"), Quit: func() {}}, "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	image := filepath.Join(root, "Apps", "Decant.AppImage")
	exe := filepath.Join(root, "mount", "usr", "bin", "decant")
	for _, file := range []string{image, exe} {
		os.MkdirAll(filepath.Dir(file), 0o755)
		if err := os.WriteFile(file, []byte("old AppImage"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"APPIMAGE": image, "APPDIR": filepath.Join(root, "mount")}
	m.getenv = func(k string) string { return env[k] }
	m.executable = func() (string, error) { return exe, nil }
	return m, image, env
}

func TestAppImageBlockers(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	for name, c := range map[string]struct {
		change func(t *testing.T, m *Manager, image string, env map[string]string)
		want   string
	}{
		"no AppImage": {func(_ *testing.T, _ *Manager, _ string, env map[string]string) { delete(env, "APPIMAGE") }, "not running from its AppImage"},
		"no APPDIR":   {func(_ *testing.T, _ *Manager, _ string, env map[string]string) { delete(env, "APPDIR") }, "not running from its AppImage"},
		"inherited": {func(_ *testing.T, m *Manager, image string, _ map[string]string) {
			m.executable = func() (string, error) { return filepath.Join(filepath.Dir(filepath.Dir(image)), "decant"), nil }
		}, "not running from its AppImage"},
		"sibling of APPDIR": {func(_ *testing.T, m *Manager, image string, env map[string]string) {
			env["APPDIR"] = filepath.Join(filepath.Dir(filepath.Dir(image)), "mount", "usr", "bin", "dec")
		}, "not running from its AppImage"},
		"not a file": {func(_ *testing.T, _ *Manager, image string, env map[string]string) {
			env["APPIMAGE"] = filepath.Dir(image)
		}, "not running from its AppImage"},
		"another user's": {func(_ *testing.T, m *Manager, _ string, _ map[string]string) {
			m.owned = func(string) bool { return false }
		}, "belongs to another user"},
		"read-only folder": {func(t *testing.T, _ *Manager, image string, _ map[string]string) {
			if os.Geteuid() == 0 {
				t.Skip("root can write anywhere")
			}
			os.Chmod(filepath.Dir(image), 0o555)
			t.Cleanup(func() { os.Chmod(filepath.Dir(image), 0o755) })
		}, "cannot write to"},
	} {
		t.Run(name, func(t *testing.T) {
			m, image, env := appImageManager(t, f, "0.14.1")
			c.change(t, m, image, env)
			if got := m.Check(t.Context(), true).Blocker; !strings.Contains(got, c.want) {
				t.Errorf("blocker %q, want %q", got, c.want)
			}
		})
	}
	m, _, _ := appImageManager(t, f, "0.14.1")
	if st := m.Check(t.Context(), true); st.Blocker != "" || st.State != StateAvailable {
		t.Errorf("a writable AppImage: %+v", st)
	}
}

// Everything is real but the feed and the version check, which needs a real AppImage.
func TestInstallReplacesTheAppImage(t *testing.T) {
	f := newFeed(t, "v0.14.2")
	f.zip = []byte("new AppImage")
	m, image, _ := appImageManager(t, f, "0.14.1")
	root := filepath.Dir(filepath.Dir(image))
	// The helper must not hand the new AppImage the old one's runtime variables.
	t.Setenv("APPIMAGE", image)
	t.Setenv("APPDIR", filepath.Join(root, "mount"))
	opened := filepath.Join(root, "opened")
	opener := filepath.Join(root, "open.sh")
	if err := os.WriteFile(opener, []byte("#!/bin/sh\necho \"$1 ${APPIMAGE:-unset} ${APPDIR:-unset}\" >"+opened+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m.opener, m.pid, m.quitDelay = opener, func() int { return deadPID(t) }, time.Millisecond
	var checked string
	m.verify = func(_ context.Context, next, version string) error {
		checked = next + " " + version
		return nil
	}
	m.Check(t.Context(), false)
	if st := download(t, m); st.State != StateReady {
		t.Fatalf("%+v", st)
	}
	if err := m.Install(); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(m.cfg.Dir, "0.14.2", "staged", appImageName) + " 0.14.2"; checked != want {
		t.Errorf("checked %q, want %q", checked, want)
	}
	waitFor(t, "the helper to reopen the AppImage", func() bool {
		_, err := os.Stat(opened)
		return err == nil
	})
	if got, _ := os.ReadFile(opened); strings.TrimSpace(string(got)) != image+" unset unset" {
		t.Errorf("reopened with %q", got)
	}
	info, err := os.Stat(image)
	if body, _ := os.ReadFile(image); err != nil || string(body) != "new AppImage" || info.Mode().Perm()&0o100 == 0 {
		t.Errorf("installed AppImage: %q, %v, %v", body, info, err)
	}
	for _, left := range []string{m.cfg.Dir, image + ".update", image + ".previous"} {
		if _, err := os.Stat(left); !os.IsNotExist(err) {
			t.Errorf("%s was left behind: %v", left, err)
		}
	}
}
