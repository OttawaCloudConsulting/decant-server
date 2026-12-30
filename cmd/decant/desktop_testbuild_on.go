// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build desktoptest

package main

import (
	"flag"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// desktopOverrides enables pointing the Desktop app and console at a local advisory mirror,
// recorded upstreams, recorded artifact origins, and an isolated data folder during testing
// and performance measurement. It is compiled only with -tags desktoptest.
type desktopOverrides struct {
	dataDir         string
	osvBaseURL      string
	osvPollInterval time.Duration
	metadataTTL     time.Duration
	upstreams       keyValueList
	artifactOrigins keyValueList
}

type keyValueList []string

func (k *keyValueList) String() string { return strings.Join(*k, ",") }
func (k *keyValueList) Set(v string) error {
	*k = append(*k, v)
	return nil
}

func registerDesktopTestFlags(fs *flag.FlagSet, o *desktopOverrides) {
	fs.StringVar(&o.dataDir, "data-dir", "", "isolated data folder for Desktop test builds")
	fs.StringVar(&o.osvBaseURL, "osv-base-url", "", "advisory mirror base URL for Desktop test builds")
	fs.DurationVar(&o.osvPollInterval, "osv-poll-interval", 0, "OSV poll interval override for Desktop test builds")
	fs.DurationVar(&o.metadataTTL, "metadata-ttl", 0, "metadata cache TTL override for Desktop test builds")
	fs.Var(&o.upstreams, "upstream", "override repository upstream as repo=url (repeatable)")
	fs.Var(&o.artifactOrigins, "artifact-origin", "override repository artifact origin as repo=prefix=target (repeatable)")
}

func (o desktopOverrides) applyDirs(dirs desktopDirs) desktopDirs {
	if o.dataDir == "" {
		return dirs
	}
	return desktopDirs{
		Data:   o.dataDir,
		Trivy:  filepath.Join(o.dataDir, "trivy"),
		Update: filepath.Join(o.dataDir, "update"),
	}
}

func (o desktopOverrides) applyConfig(cfg *config) error {
	if o.osvBaseURL != "" {
		if _, ok := httpURL(o.osvBaseURL); !ok {
			return fmt.Errorf("-osv-base-url %q must be an absolute http or https URL", o.osvBaseURL)
		}
		cfg.OSV.BaseURL = o.osvBaseURL
	}
	if o.osvPollInterval < 0 {
		return fmt.Errorf("-osv-poll-interval must not be negative")
	}
	if o.osvPollInterval > 0 {
		cfg.OSV.PollInterval = duration(o.osvPollInterval)
	}
	if o.metadataTTL < 0 {
		return fmt.Errorf("-metadata-ttl must not be negative")
	}
	if o.metadataTTL > 0 {
		cfg.Cache.MetadataTTL = duration(o.metadataTTL)
	}
	repoIdx := make(map[core.RepoID]int, len(cfg.Repositories))
	for i, r := range cfg.Repositories {
		repoIdx[r.ID] = i
	}
	for _, item := range o.upstreams {
		repo, rawURL, ok := strings.Cut(item, "=")
		if !ok || repo == "" || rawURL == "" {
			return fmt.Errorf("-upstream %q must have form repo=url", item)
		}
		idx, exists := repoIdx[core.RepoID(repo)]
		if !exists {
			return fmt.Errorf("-upstream: unknown repository %q", repo)
		}
		if _, ok := httpURL(rawURL); !ok {
			return fmt.Errorf("-upstream %q: %q must be an absolute http or https URL", repo, rawURL)
		}
		cfg.Repositories[idx].Upstream = rawURL
	}
	for _, item := range o.artifactOrigins {
		repo, rest, ok := strings.Cut(item, "=")
		if !ok || repo == "" {
			return fmt.Errorf("-artifact-origin %q must have form repo=prefix=target", item)
		}
		prefix, target, ok := strings.Cut(rest, "=")
		if !ok || prefix == "" || target == "" {
			return fmt.Errorf("-artifact-origin %q must have form repo=prefix=target", item)
		}
		idx, exists := repoIdx[core.RepoID(repo)]
		if !exists {
			return fmt.Errorf("-artifact-origin: unknown repository %q", repo)
		}
		if _, ok := httpURL(prefix); !ok {
			return fmt.Errorf("-artifact-origin %q: prefix %q must be an absolute http or https URL", repo, prefix)
		}
		if _, ok := httpURL(target); !ok {
			return fmt.Errorf("-artifact-origin %q: target %q must be an absolute http or https URL", repo, target)
		}
		if cfg.Repositories[idx].ArtifactOrigins == nil {
			cfg.Repositories[idx].ArtifactOrigins = map[string]string{}
		}
		cfg.Repositories[idx].ArtifactOrigins[prefix] = target
	}
	return nil
}
