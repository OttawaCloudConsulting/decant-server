// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/update"
)

const desktopPort = 4874

// The window is the only way to read a skill. No URL serves one.
var (
	//go:embed skills/decant/SKILL.md
	pullSkill string
	//go:embed skills/decant-vulnerabilities/SKILL.md
	vulnerabilitySkill string
)

type AgentSkill struct{ port int }

// Text is the only native binding. It needs no network or filesystem access.
func (s *AgentSkill) Text(name string) (string, error) {
	var skill string
	switch name {
	case "decant":
		skill = pullSkill
	case "decant-vulnerabilities":
		skill = vulnerabilitySkill
	default:
		return "", fmt.Errorf("unknown agent skill %q", name)
	}
	return strings.ReplaceAll(skill, "127.0.0.1:4874", fmt.Sprintf("127.0.0.1:%d", s.port)), nil
}

// errShowVersion asks Decant Desktop to print its version and exit. The updater runs a downloaded
// AppImage with -version to check what it holds.
var errShowVersion = errors.New("print the version")

func parseDesktopArgs(args []string) (int, desktopOverrides, error) {
	flags := flag.NewFlagSet("Decant", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	port := flags.Int("port", desktopPort, "local package gateway port")
	showVersion := flags.Bool("version", false, "print the version and exit")
	var overrides desktopOverrides
	registerDesktopTestFlags(flags, &overrides)
	var filtered []string
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-psn_") {
			filtered = append(filtered, arg)
		}
	}
	if err := flags.Parse(filtered); err != nil {
		return 0, desktopOverrides{}, err
	}
	if flags.NArg() != 0 {
		return 0, desktopOverrides{}, fmt.Errorf("unexpected argument %q. Use -port followed by a port number", flags.Arg(0))
	}
	if *showVersion {
		return 0, desktopOverrides{}, errShowVersion
	}
	return *port, overrides, nil
}

func desktopConfig(root string, port int) (config, error) {
	if port < 1 || port > 65535 {
		return config{}, errors.New("pull port must be between 1 and 65535")
	}
	const (
		files    = "https://files.pythonhosted.org/packages/"
		crates   = "https://static.crates.io/crates/"
		codeload = "https://codeload.github.com/"
	)
	cfg := config{
		TrivyCacheDir: filepath.Join(root, "trivy"),
		Database:      filepath.Join(root, "desktop.db"),
		BlobDir:       filepath.Join(root, "blobs"),
		Repositories: []repository{
			{ID: "images", Ecosystem: core.OCI, Upstream: "https://" + hubRegistry},
			{ID: "npm", Ecosystem: core.NPM, Upstream: "https://registry.npmjs.org/"},
			{ID: "pypi", Ecosystem: core.PyPI, Upstream: "https://pypi.org/", ArtifactOrigins: map[string]string{files: files}},
			{ID: "maven", Ecosystem: core.Maven, Upstream: "https://repo.maven.apache.org/maven2/"},
			{ID: "nuget", Ecosystem: core.NuGet, Upstream: "https://api.nuget.org/"},
			{ID: "go", Ecosystem: core.Go, Upstream: "https://proxy.golang.org/"},
			{ID: "rubygems", Ecosystem: core.RubyGems, Upstream: "https://rubygems.org/"},
			{ID: "cargo", Ecosystem: core.Cargo, Upstream: "https://index.crates.io/", ArtifactOrigins: map[string]string{crates: crates}},
			{ID: "composer", Ecosystem: core.Composer, Upstream: "https://repo.packagist.org/", ArtifactOrigins: map[string]string{codeload: codeload}},
		},
	}
	cfg.Listen.Gateway = fmt.Sprintf("127.0.0.1:%d", port)
	cfg.GatewayURL = "http://" + cfg.Listen.Gateway
	return cfg, nil
}

// quitWindow closes the window, which ends the app through runWindow's drain. The window sets it
// once it has started.
var quitWindow atomic.Pointer[func()]

func quitDesktop() {
	if quit := quitWindow.Load(); quit != nil {
		(*quit)()
	}
}

// desktopUpdates returns the updater for the running app, or nil when it cannot start.
// DECANT_UPDATE_FEED points it at another GitHub API root, for tests.
func desktopUpdates(dir string) *update.Manager {
	if dir == "" {
		return nil
	}
	mgr, err := update.New(update.Config{
		Version: version(),
		Feed:    os.Getenv("DECANT_UPDATE_FEED"),
		Dir:     dir,
		Quit:    quitDesktop,
	})
	if err != nil {
		return nil
	}
	return mgr
}

// desktopDirs are where Decant Desktop keeps its files. Data holds the database and the blobs it
// lists, together, so that a cache cleaner cannot remove blobs the database still lists. Trivy and
// Update hold files Decant can download again. Update is empty when there is no cache directory.
type desktopDirs struct{ Data, Trivy, Update string }

// userDesktopDirs follows each platform's conventions. macOS keeps everything but updates in
// ~/Library/Application Support/Decant. Linux follows the XDG Base Directory specification:
// $XDG_DATA_HOME/decant (~/.local/share/decant) and $XDG_CACHE_HOME/decant (~/.cache/decant).
// Windows keeps everything in %LocalAppData%\Decant, because %AppData% can roam to other computers.
func userDesktopDirs(goos string) (desktopDirs, error) {
	cache, cacheErr := os.UserCacheDir()
	if goos != "linux" {
		config, err := os.UserConfigDir()
		if goos == "windows" {
			config, err = cache, cacheErr
		}
		if err != nil {
			return desktopDirs{}, err
		}
		dirs := desktopDirs{Data: filepath.Join(config, "Decant")}
		dirs.Trivy = filepath.Join(dirs.Data, "trivy")
		if cacheErr == nil {
			dirs.Update = filepath.Join(cache, "Decant", "update")
		}
		return dirs, nil
	}
	if cacheErr != nil {
		return desktopDirs{}, cacheErr
	}
	data := os.Getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(data) {
		home, err := os.UserHomeDir()
		if err != nil {
			return desktopDirs{}, err
		}
		data = filepath.Join(home, ".local", "share")
	}
	return desktopDirs{
		Data:   filepath.Join(data, "decant"),
		Trivy:  filepath.Join(cache, "decant", "trivy"),
		Update: filepath.Join(cache, "decant", "update"),
	}, nil
}

func desktop(port int, overrides desktopOverrides, window func(http.Handler, desktopDirs) error) error {
	dirs, err := userDesktopDirs(runtime.GOOS)
	if err != nil {
		return err
	}
	dirs = overrides.applyDirs(dirs)
	for _, dir := range []string{dirs.Data, dirs.Trivy} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}
	root, err := filepath.EvalSymlinks(dirs.Data)
	if err != nil {
		return err
	}
	cfg, err := desktopConfig(root, port)
	if err != nil {
		return err
	}
	cfg.TrivyCacheDir = dirs.Trivy
	if err := overrides.applyConfig(&cfg); err != nil {
		return err
	}
	open := func(site http.Handler) error { return window(site, dirs) }
	return runWithOptions(context.Background(), cfg, "", open, runOptions{updates: desktopUpdates(dirs.Update)})
}

// Desktop has no pull credentials or trusted proxies. Never fall back to
// anonymous access when a client presents credentials.
type localPulls struct{}

func (localPulls) Identify(_ context.Context, cred core.PresentedCredential, peer netip.AddrPort, forwarded []string, _ core.RepoID) (core.Consumer, error) {
	if !peer.Addr().IsLoopback() || len(forwarded) != 0 || cred != (core.PresentedCredential{Scheme: "none"}) {
		return core.Consumer{}, identity.ErrUnauthenticated
	}
	return core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous, Source: peer.Addr()}, nil
}

func runWindow(addr string, gateway, site http.Handler, window func(http.Handler) error) error {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("cannot start local pulls on %s (use -port to choose another port): %w", addr, err)
	}
	// Wails dispatches requests independently of the TCP listener. Cancel both
	// transports on quit, then drain handlers before releasing storage.
	lifetime, cancel := context.WithCancel(context.Background())
	var active sync.RWMutex
	track := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			active.RLock()
			defer active.RUnlock()
			if lifetime.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			ctx, stop := context.WithCancel(r.Context())
			defer stop()
			detach := context.AfterFunc(lifetime, stop)
			defer detach()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	srv := newServer(track(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != addr {
			http.Error(w, "invalid gateway host", http.StatusForbidden)
			return
		}
		gateway.ServeHTTP(w, r)
	})))
	stopped := make(chan error, 1)
	go func() { stopped <- srv.Serve(ln) }()
	windowErr := window(track(site))
	cancel()
	shutdownErr := srv.Close()
	active.Lock()
	active.Unlock()
	serveErr := <-stopped
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	return errors.Join(windowErr, shutdownErr, serveErr)
}
