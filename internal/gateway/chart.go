// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/helm"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/oci"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	chart "github.com/OttawaCloudConsulting/decant-server/internal/findings/helm"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// Only configured image repositories may supply a chart's findings. Never
// turn an image name in an untrusted chart into a new upstream address.
func (reg *registry) imageRef(raw string) (core.RepoID, string, string, bool) {
	host, name, ok := strings.Cut(raw, "/")
	if !ok || host != "localhost" && !strings.ContainsAny(host, ".:") {
		host, name = "docker.io", raw
	}
	if host == "docker.io" || host == "index.docker.io" {
		host = "registry-1.docker.io"
	}
	if host == "registry-1.docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	name, digest, pinned := strings.Cut(name, "@")
	ref := "latest"
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, ref = name[:i], name[i+1:]
	}
	if pinned {
		ref = digest
	}
	var repo core.RepoID
	for id, r := range reg.repos {
		if r.Ecosystem == core.OCI && strings.EqualFold(r.Host, host) {
			if repo != "" {
				return "", "", "", false
			}
			repo = id
		}
	}
	return repo, name, ref, repo != ""
}

// inspectChart analyses a chart archive the cache holds. Analysis is a pure function of the
// archive's bytes but may cost seconds of CPU, so it is kept by entry.Blob, the SHA-256 the cache
// computed over the bytes as it stored them.
func (g *gateway) inspectChart(ctx context.Context, entry cache.Entry) (chart.Coverage, error) {
	return g.charts.analyze(ctx, entry.Blob, func() (io.ReadCloser, error) { return g.cache.Open(ctx, entry) })
}

// chartAnalysesKept bounds the analyses chartAnalyses keeps. One holds at most 256 image
// references and the paths of a chart's files, so 256 of them hold a few MiB at worst.
const chartAnalysesKept = 256

// chartAnalyses keeps the analyses of the most recent chartAnalysesKept chart archives by digest,
// with the error when the archive itself was invalid, and runs one analysis of a digest at a time.
// An error opening or reading the archive is not kept. The zero value is ready to use.
type chartAnalyses struct {
	// run is chart.Analyze, unless a test sets it.
	run func(io.Reader) (chart.Coverage, error)

	mu      sync.Mutex
	done    map[[32]byte]chartAnalysis
	order   [][32]byte // done's keys, oldest first
	running map[[32]byte]chan struct{}
}

type chartAnalysis struct {
	coverage chart.Coverage
	err      error
}

// analyze returns the analysis of the archive whose SHA-256 is sum, reading it from open only
// when no analysis of sum is kept or running. Callers append to the slices of a Coverage, so each
// gets copies of its own.
func (a *chartAnalyses) analyze(ctx context.Context, sum [32]byte, open func() (io.ReadCloser, error)) (chart.Coverage, error) {
	for {
		a.mu.Lock()
		if r, ok := a.done[sum]; ok {
			a.mu.Unlock()
			return r.clone()
		}
		wait, ok := a.running[sum]
		if !ok {
			if a.running == nil {
				a.running = map[[32]byte]chan struct{}{}
			}
			ch := make(chan struct{})
			a.running[sum] = ch
			a.mu.Unlock()
			return a.lead(sum, ch, open).clone()
		}
		a.mu.Unlock()
		// The running analysis is kept, or failed to read and is not; look again either way.
		select {
		case <-wait:
		case <-ctx.Done():
			return chart.Coverage{}, ctx.Err()
		}
	}
}

// lead runs the analysis of sum that analyze registered as ch, and keeps its result when the
// error, if any, came from the bytes and not from reading them.
func (a *chartAnalyses) lead(sum [32]byte, ch chan struct{}, open func() (io.ReadCloser, error)) (r chartAnalysis) {
	kept := false
	defer func() {
		a.mu.Lock()
		delete(a.running, sum)
		if kept {
			if a.done == nil {
				a.done = map[[32]byte]chartAnalysis{}
			}
			if len(a.order) >= chartAnalysesKept {
				delete(a.done, a.order[0])
				a.order = a.order[1:]
			}
			a.done[sum] = r
			a.order = append(a.order, sum)
		}
		a.mu.Unlock()
		close(ch)
	}()
	body, err := open()
	if err != nil {
		return chartAnalysis{err: err}
	}
	defer body.Close()
	run := a.run
	if run == nil {
		run = chart.Analyze
	}
	src := &readErr{r: body}
	r.coverage, r.err = run(src)
	kept = src.err == nil
	return r
}

func (r chartAnalysis) clone() (chart.Coverage, error) {
	c := r.coverage
	c.Images, c.Missing = slices.Clone(c.Images), slices.Clone(c.Missing)
	return c, r.err
}

// readErr keeps the first error other than io.EOF that r returned.
type readErr struct {
	r   io.Reader
	err error
}

func (e *readErr) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF && e.err == nil {
		e.err = err
	}
	return n, err
}

func (g *gateway) resolveChart(ctx context.Context, c *call, ref string) (*manifestResult, error) {
	name := c.req.Package.Name
	req, err := oci.ParseReference(name, ref)
	if err != nil {
		return nil, err
	}
	budget := cache.Budget{Docs: 1, DocBytes: 1 << 20}
	src := g.cache.Source(c.repo, budget)
	if !core.ValidOCIDigest(ref) {
		src = g.cache.Revalidate(c.repo, budget)
	}
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(doc.Body))
	if core.ValidOCIDigest(ref) && digest != ref {
		return nil, cache.ErrIntegrity
	}
	if h := http.Header(doc.Header).Values("Docker-Content-Digest"); len(h) > 0 && (len(h) != 1 || h[0] != digest) {
		return nil, cache.ErrIntegrity
	}
	var manifest helm.Manifest
	if err := json.Unmarshal(doc.Body, &manifest); err != nil {
		return nil, err
	}
	layer, err := manifest.Chart()
	if err != nil {
		return nil, err
	}
	if layer.Size > 16<<20 {
		return nil, cache.ErrBudget
	}
	entry, err := g.cache.ImageBlob(ctx, c.repo, name, layer.Digest, layer.Size)
	if err != nil {
		return nil, err
	}
	coverage, err := g.inspectChart(ctx, entry)
	if err != nil {
		return nil, err
	}
	tag, err := helm.Tag(coverage.Version)
	if err != nil || path.Base(name) != coverage.Name || ref != digest && ref != tag {
		return nil, errors.New("chart name or version does not match the manifest request")
	}
	if ref != digest {
		pinned, err := oci.ParseReference(name, digest)
		if err != nil {
			return nil, err
		}
		if err := g.cache.PinManifest(ctx, c.repo, pinned.Upstream, digest, int64(len(doc.Body))); err != nil {
			return nil, err
		}
	}
	m := &manifestResult{body: doc.Body, mediaType: "application/vnd.oci.image.manifest.v1+json", version: coverage.Version,
		refs:   map[string]cache.ImageReference{manifest.Config.Digest: {Size: manifest.Config.Size}},
		detail: manifestDetail{Digest: digest, Reference: ref, Images: coverage.Images, Missing: coverage.Missing}}
	for _, l := range manifest.Layers {
		m.refs[l.Digest] = cache.ImageReference{Size: l.Size}
	}
	return g.decideChart(ctx, c, m)
}

const reasonImagesWithheld core.ReasonCode = "image_details_withheld"

func (g *gateway) decideChart(ctx context.Context, c *call, m *manifestResult) (*manifestResult, error) {
	var denied *manifestResult
	checked := map[core.RepoID]bool{}
	withhold := false
	for _, raw := range m.detail.Images {
		repo, image, version, ok := g.registry.imageRef(raw)
		if !ok {
			m.detail.Missing = append(m.detail.Missing, raw)
			continue
		}
		if !checked[repo] {
			checked[repo] = true
			_, err := g.ids.Identify(ctx, c.cred, c.peer, c.forwarded, repo)
			switch {
			case errors.Is(err, identity.ErrUnauthenticated), errors.Is(err, identity.ErrForbidden):
				withhold = true
			case err != nil:
				return nil, err
			}
		}
		result, err := g.resolveImage(ctx, repo, c.consumer, image, version)
		if err != nil {
			if !errors.Is(err, cache.ErrNotFound) && !errors.Is(err, cache.ErrUpstream) {
				return nil, err
			}
			m.detail.Missing = append(m.detail.Missing, raw)
			continue
		}
		m.leaves = append(m.leaves, result.leaves...)
		if denied == nil && result.decision.Withhold() {
			denied = result
			m.detail.BlockedBy = raw
		}
	}
	// A mutable image tag can resolve differently on concurrent chart pulls.
	// Each decision needs the exact set resolved for this request.
	incomplete := len(m.detail.Missing) > 0
	resolved := fmt.Sprintf("%s\n%t\n%s", m.detail.Digest, incomplete, strings.Join(m.leaves, "\n"))
	key := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(resolved)))
	if err := g.registry.coverage.Track(ctx, key, m.leaves, incomplete); err != nil {
		return nil, err
	}
	decideCalls.Add(1)
	pd, err := g.eng.Decide(ctx, policy.Query{Repo: c.repo, Package: c.req.Package, Consumer: c.consumer, Versions: []core.VersionRef{{Version: m.version, Digest: key}}})
	if err != nil {
		return nil, err
	}
	m.detail.CoverageDigest = key
	d := pd.Decisions[0]
	if denied != nil && d.Effect != core.EffectBlock {
		d.Effect, d.Basis = denied.decision.Effect, denied.decision.Basis
		d.Reason, d.Rule = denied.decision.Reason, denied.decision.Rule
	}
	if withhold {
		// The images still decide the chart, but a caller who may not pull one of them learns only its effect.
		d = core.Decision{Effect: d.Effect, Enforced: d.Enforced, Reason: reasonImagesWithheld}
		pd = core.PackageDecisions{PolicyGen: pd.PolicyGen}
		m.detail = manifestDetail{Digest: m.detail.Digest, Reference: m.detail.Reference}
	}
	m.setDecision(d, pd)
	return m, nil
}
