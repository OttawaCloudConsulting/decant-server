// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/cargo"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/composer"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/gomod"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/maven"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/npm"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/nuget"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/pypi"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/rubygems"
	"github.com/OttawaCloudConsulting/decant-server/internal/api"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache/blob"
	blobfs "github.com/OttawaCloudConsulting/decant-server/internal/cache/blob/fs"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/osv"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/scan"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
	"github.com/OttawaCloudConsulting/decant-server/internal/store"
	"github.com/OttawaCloudConsulting/decant-server/internal/ui"
	"github.com/OttawaCloudConsulting/decant-server/internal/update"
)

// reopenBootstrap deletes the bootstrap row in the database that the configuration at path names,
// so that the next serve needs DECANT_BOOTSTRAP_TOKEN and a bootstrap creates a new local Admin.
// It is for an operator with access to the host and the database, and reports to out.
func reopenBootstrap(ctx context.Context, path string, out io.Writer) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, store.Config{Path: cfg.Database})
	if err != nil {
		return err
	}
	defer db.Close()
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		return err
	}
	defer rec.Close()
	ids, err := identity.New(ctx, db, rec, identity.Config{Repos: cfg.repoIDs(), TrustedProxies: cfg.trustedProxies()})
	if err != nil {
		return err
	}
	reopened, err := ids.ReopenBootstrap(ctx)
	if err != nil {
		return err
	}
	if !reopened {
		fmt.Fprintln(out, "bootstrap is not done, so there was nothing to reopen")
		return nil
	}
	fmt.Fprintln(out, "bootstrap reopened, and local sign-in is all: start decant serve with DECANT_BOOTSTRAP_TOKEN, then POST /api/v1/bootstrap")
	return nil
}

var releaseVersion string

func version() string {
	if releaseVersion != "" {
		return releaseVersion
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

// Registry repositories share /v2/ and bypass the package adapters.
var adapters = map[core.Ecosystem]adapter.Adapter{
	core.NPM:      npm.Adapter{},
	core.PyPI:     pypi.Adapter{},
	core.Maven:    maven.Adapter{},
	core.NuGet:    nuget.Adapter{},
	core.Go:       gomod.Adapter{},
	core.RubyGems: rubygems.Adapter{},
	core.Cargo:    cargo.Adapter{},
	core.Composer: composer.Adapter{},
}

var findingsMetrics = expvar.NewMap("findings")

// newServer returns a server for one of serve's listeners. IdleTimeout closes a keep-alive
// connection that has no request for 2 minutes. There is no ReadTimeout or WriteTimeout: the
// gateway streams large artifacts, a sign-in may wait over a minute in its handler, and an expired
// read deadline cancels a running handler's context.
func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
}

// serve runs until ctx ends, then stops taking requests, finishes the ones in flight, stops the
// OSV syncs, and commits queued audit events before it closes the database. Until bootstrap is
// done, it needs bootstrapToken, the value of DECANT_BOOTSTRAP_TOKEN.
func serve(ctx context.Context, path, bootstrapToken string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	cfg.warnPlainHTTP(slog.Default())
	return run(ctx, cfg, bootstrapToken, nil)
}

// run shares the gateway, storage and policy engine. Only the server build
// publishes a management listener. The desktop window runs on the main thread.
func run(ctx context.Context, cfg config, bootstrapToken string, window func(http.Handler) error) error {
	return runWithOptions(ctx, cfg, bootstrapToken, window, runOptions{})
}

type runOptions struct {
	scans interface {
		findings.Source
		Status() string
	}
	prepare   func(context.Context, *policy.Service, map[core.Ecosystem]*osv.Source, *findings.Coverage) error
	wrapCheck func(http.Handler) http.Handler
	// updates serves the Desktop Settings page's update section. It is nil in tests that do not use it.
	updates *update.Manager
}

func runWithOptions(ctx context.Context, cfg config, bootstrapToken string, window func(http.Handler) error, opts runOptions) error {
	limits, err := cfg.limiter()
	if err != nil {
		return err
	}
	providers, err := cfg.providers(os.Getenv)
	if err != nil {
		return err
	}

	blobs, err := blobfs.New(cfg.BlobDir)
	if err != nil {
		return err
	}
	defer blobs.Close()
	db, err := store.Open(ctx, store.Config{Path: cfg.Database})
	if err != nil {
		return err
	}
	defer db.Close()
	rec, err := audit.New(ctx, db, audit.Config{})
	if err != nil {
		return err
	}
	defer rec.Close()
	ids, err := identity.New(ctx, db, rec, identity.Config{BootstrapToken: bootstrapToken, Repos: cfg.repoIDs(), TrustedProxies: cfg.trustedProxies(),
		PublicURL: cfg.PublicURL, Providers: providers})
	if err != nil {
		return err
	}
	var pulls identity.Identifier = ids
	if window != nil {
		pulls = localPulls{}
	} else {
		done, err := ids.Bootstrapped(ctx)
		switch {
		case err != nil:
			return err
		case !done && len(bootstrapToken) < identity.MinBootstrapToken:
			return fmt.Errorf("bootstrap is not done, so DECANT_BOOTSTRAP_TOKEN must hold a secret of at least %d characters, "+
				"which POST /api/v1/bootstrap then takes to create the first Admin", identity.MinBootstrapToken)
		case done && bootstrapToken != "":
			slog.Warn("DECANT_BOOTSTRAP_TOKEN is set, and bootstrap is done, so the token no longer works; remove it from the environment")
		}
	}
	repos := cfg.repoEcosystems()
	pol, err := policy.New(ctx, db, rec, policy.Config{Repos: repos})
	if err != nil {
		return err
	}
	sources := map[core.Ecosystem]*osv.Source{}
	registries := map[core.RepoID]gateway.RegistryRepo{}
	helmIndexes := map[core.RepoID]bool{}
	var origins []*url.URL
	for _, r := range cfg.Repositories {
		if r.HelmMode == "index" {
			helmIndexes[r.ID] = true
			continue
		}
		if registryEcosystem(r.Ecosystem) {
			u, _ := url.Parse(r.Upstream)
			origins = append(origins, u)
			registries[r.ID] = gateway.RegistryRepo{Ecosystem: r.Ecosystem, Host: u.Host}
			continue
		}
		if sources[r.Ecosystem] != nil {
			continue
		}
		src, err := osv.New(ctx, db, osv.Config{
			Ecosystem:    r.Ecosystem,
			BaseURL:      cfg.OSV.BaseURL,
			PollInterval: time.Duration(cfg.OSV.PollInterval),
			MaxDataAge:   pol.MaxDataAge,
		})
		if err != nil {
			return err
		}
		findings.Register(r.Ecosystem, src)
		sources[r.Ecosystem] = src
		if cfg.Listen.Debug != "" {
			findingsMetrics.Set(string(r.Ecosystem), src.Metrics())
			defer findingsMetrics.Delete(string(r.Ecosystem))
		}
	}
	syncCtx, stopSync := context.WithCancel(ctx)
	var syncs sync.WaitGroup
	var c *cache.Cache
	for _, src := range sources {
		syncs.Go(func() { src.Run(syncCtx) })
	}
	// A provider that is down does not stop decant from starting: discovery retries in the
	// background, so break-glass signs in meanwhile (decision 10).
	if window == nil {
		syncs.Go(func() { ids.RunDiscovery(syncCtx) })
	}
	defer func() {
		stopSync()
		syncs.Wait()
		if window != nil && c != nil {
			c.WaitIdle()
		}
	}()

	client := upstreamClient()
	if len(origins) != 0 {
		client.Transport = registryTransport(client.Transport, origins)
	}
	c, err = cache.New(ctx, db, cache.Config{
		Repos:  cfg.cacheRepos(),
		Blobs:  blobs,
		Client: client,
		TTL:    cfg.metadataTTL(),
	})
	if err != nil {
		return err
	}
	id, err := c.CatalogID(ctx)
	if err != nil {
		return err
	}
	if err := blobs.Bind(cfg.Database, id); err != nil {
		return err
	}
	var gwRepos []gateway.Repo
	for _, r := range cfg.Repositories {
		if registryEcosystem(r.Ecosystem) {
			continue
		}
		gwRepos = append(gwRepos, gateway.Repo{ID: r.ID, Adapter: adapters[r.Ecosystem]})
	}
	var gatewayURL *url.URL
	if cfg.GatewayURL != "" {
		gatewayURL, _ = url.Parse(cfg.GatewayURL)
	}
	gw := gateway.New(gwRepos, pulls, pol, c, rec, limits, cfg.PublicURL, gatewayURL)
	var scanner *scan.Source
	var coverage *findings.Coverage
	var desktopOptions api.DesktopOptions
	if len(registries) != 0 || len(helmIndexes) != 0 {
		scanner, err = scan.New(ctx, db, cfg.TrivyCacheDir, func(ctx context.Context, img scan.Image, digest string, size int64) (io.ReadCloser, error) {
			entry, err := c.ImageBlob(ctx, img.Repo, img.Name, digest, size)
			if err != nil {
				return nil, err
			}
			return c.Open(ctx, entry)
		})
		if err != nil {
			return err
		}
		var results findings.Source = scanner
		if opts.scans != nil {
			results = opts.scans
		}
		coverage, err = findings.NewCoverage(ctx, db, results)
		if err != nil {
			return err
		}
		findings.Register(core.OCI, coverage)
		findings.Register(core.Helm, coverage)
		if cfg.Listen.Debug != "" {
			findingsMetrics.Set("scan", scanner.Metrics(pol.MaxDataAge))
			defer findingsMetrics.Delete("scan")
		}
		gw.EnableRegistry(cfg.GatewayURL, registries, helmIndexes, scanner, coverage)
		if opts.scans != nil {
			desktopOptions.ScanStatus = opts.scans.Status
		} else if window == nil || scanner.Status() != "unavailable" {
			desktopOptions.ScanStatus = scanner.Status
			syncs.Go(func() { scanner.Run(syncCtx) })
		}
	}

	bugs := api.BugReports{URL: cfg.BugReportURL, Version: version(), OS: osVersion(window != nil), WebEngine: webEngine()}
	if desktopOptions.ScanStatus != nil {
		bugs.Scanner = func() (string, time.Time) { return desktopOptions.ScanStatus(), scanner.DatabaseBuilt() }
	}
	site := http.NewServeMux()
	if window != nil {
		if opts.prepare != nil {
			if err := opts.prepare(ctx, pol, sources, coverage); err != nil {
				return err
			}
		}
		site.Handle("/", ui.DesktopHandler())
		check := api.NewAgentCheck(report.New(db, ids, pol, repos), coverage, localPulls{}, desktopOptions)
		if opts.wrapCheck != nil {
			check = opts.wrapCheck(check)
		}
		var gate sync.RWMutex
		pulls := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gate.RLock()
			defer gate.RUnlock()
			if r.URL.EscapedPath() == api.AgentCheckPath {
				check.ServeHTTP(w, r)
				return
			}
			gw.ServeHTTP(w, r)
		})
		if opts.updates != nil {
			desktopOptions.Updates = opts.updates
			defer opts.updates.Close()
		}
		desktopOptions.Bugs = bugs
		desktopOptions.CacheUsage = blobs.Usage
		desktopOptions.Purge = func(ctx context.Context) (blob.PurgeResult, error) {
			if !gate.TryLock() {
				return blob.PurgeResult{}, api.ErrCacheBusy
			}
			defer gate.Unlock()
			var clearScans func(store.Tx) error
			if scanner != nil {
				resume := scanner.PauseForPurge()
				if resume == nil {
					return blob.PurgeResult{}, api.ErrCacheBusy
				}
				defer resume()
				clearScans = scan.ClearManifests
			}
			c.WaitIdle()
			return blobs.Purge(ctx, cfg.Database, id, func() error {
				return c.ClearCatalog(ctx, clearScans)
			})
		}
		site.Handle("/api/", api.NewDesktop(db, ids, pol, c, repos, cfg.GatewayURL, desktopOptions))
		return runWindow(cfg.Listen.Gateway, pulls, site, window)
	}
	site.Handle("/", ui.Handler())
	site.Handle("/api/", api.New(db, ids, pol, c, repos, cfg.GatewayURL, helmIndexes, cfg.AuditRetention.cutoff, bugs))
	servers := map[string]*http.Server{
		cfg.Listen.API:     newServer(site),
		cfg.Listen.Gateway: newServer(gw),
	}
	if cfg.Listen.Debug != "" {
		mux := http.NewServeMux()
		mux.Handle("GET /debug/vars", expvar.Handler())
		mux.Handle("GET /debug/cache", gateway.CacheMetrics(c))
		servers[cfg.Listen.Debug] = newServer(mux)
	}
	served := make(chan error, len(servers))
	for addr, srv := range servers {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		go func() { served <- srv.Serve(ln) }()
		slog.Info("decant listening", "addr", ln.Addr().String(), "gateway", addr == cfg.Listen.Gateway, "debug", addr == cfg.Listen.Debug)
	}
	if cfg.AuditRetention.Days > 0 {
		syncs.Go(func() { cfg.AuditRetention.run(syncCtx, db) })
	}
	slog.Info("decant serving", "database", cfg.Database, "blob_dir", cfg.BlobDir)

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	slog.Info("decant shutting down")
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var errs []error
	for _, srv := range servers {
		errs = append(errs, srv.Shutdown(shutdown))
	}
	return errors.Join(errs...)
}
