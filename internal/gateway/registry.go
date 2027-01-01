// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/adapter/oci"
	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/cache"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings/scan"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

type RegistryRepo struct {
	Ecosystem core.Ecosystem
	Host      string
}

type registry struct {
	auth        *RegistryAuth
	repos       map[core.RepoID]RegistryRepo
	helmIndexes map[core.RepoID]*chartCatalog
	queue       *scan.Source
	coverage    *findings.Coverage
}

func (g *gateway) EnableRegistry(base string, repos map[core.RepoID]RegistryRepo, helmIndexes map[core.RepoID]bool, scanner *scan.Source, coverage *findings.Coverage) {
	catalogs := make(map[core.RepoID]*chartCatalog, len(helmIndexes))
	for id, indexed := range helmIndexes {
		if indexed {
			catalogs[id] = new(chartCatalog)
		}
	}
	g.registry = &registry{NewRegistryAuth(g.ids, base, slices.Sorted(maps.Keys(repos))), repos, catalogs, scanner, coverage}
}

type manifestDetail struct {
	CoverageDigest string   `json:"coverage_digest,omitempty"`
	Digest         string   `json:"digest"`
	Reference      string   `json:"reference"`
	Blob           string   `json:"blob,omitempty"`
	Data           string   `json:"data"`
	Images         []string `json:"images,omitempty"`
	Platforms      []string `json:"platforms,omitempty"`
	Missing        []string `json:"missing,omitempty"`
	Subject        string   `json:"subject,omitempty"`
	BlockedBy      string   `json:"blocked_by,omitempty"`
}

type manifestResult struct {
	body      []byte
	mediaType string
	refs      map[string]cache.ImageReference
	version   string
	detail    manifestDetail
	decision  core.Decision
	facts     audit.DecisionFacts
	leaves    []string
}

func (m *manifestResult) setDecision(d core.Decision, pd core.PackageDecisions) {
	m.decision, m.facts = d, facts(&d, pd)
	m.detail.Data = policy.DataStateName(d.Data)
}

func (g *gateway) serveRegistry(w http.ResponseWriter, r *http.Request, id string) {
	path := r.URL.EscapedPath()
	if path == "/v2/" || path == "/v2/token" {
		g.registry.auth.ServeHTTP(w, r)
		return
	}
	repo, rest, _ := strings.Cut(strings.TrimPrefix(path, "/v2/"), "/")
	i := strings.LastIndexByte(rest, '/')
	if i < 1 || i == len(rest)-1 {
		registryError(w, 404, "NAME_UNKNOWN")
		return
	}
	j := strings.LastIndexByte(rest[:i], '/')
	if j < 1 {
		registryError(w, 404, "NAME_UNKNOWN")
		return
	}
	name, kind, ref := rest[:j], rest[j+1:i], rest[i+1:]
	cfg, ok := g.registry.repos[core.RepoID(repo)]
	if !ok || kind != "manifests" && kind != "blobs" {
		registryError(w, 404, "NAME_UNKNOWN")
		return
	}
	req, err := oci.ParseReference(name, ref)
	if err != nil || kind == "blobs" && !core.ValidOCIDigest(ref) {
		registryError(w, 400, "DIGEST_INVALID")
		return
	}
	consumer, cred, ok := g.registry.auth.Identify(w, r, core.RepoID(repo), name)
	if !ok {
		return
	}
	if g.limits != nil {
		key := consumer.ID
		if consumer.Kind == core.ConsumerAnonymous {
			key = ""
		}
		if result := g.limits.Allow(key, consumer.Source, time.Now()); !result.OK() {
			g.limited(w, id, result)
			return
		}
	}
	req.Package.Ecosystem = cfg.Ecosystem
	peer, _ := netip.ParseAddrPort(r.RemoteAddr)
	c := &call{repo: core.RepoID(repo), consumer: consumer, id: id, req: req, cred: cred, peer: peer, forwarded: r.Header.Values("X-Forwarded-For")}
	w.Header().Set("Cache-Control", "private, no-cache")
	w.Header().Set("Vary", "Authorization, Accept")
	if kind == "blobs" {
		g.serveImageBlob(w, r, c, ref)
		return
	}
	m, err := g.resolveManifest(r.Context(), c, ref)
	if err != nil {
		g.registryFailure(w, c, err)
		return
	}
	if !g.recordManifest(w, r, c, m) {
		return
	}
	if r.Method == http.MethodGet && len(m.refs) > 0 {
		err = g.cache.AdmitImage(r.Context(), c.repo, c.consumer, name, m.detail.Digest, m.refs, time.Now().Add(30*time.Minute))
		if err != nil {
			g.fail(w, r, id, 503, "cannot admit image", err)
			return
		}
	}
	w.Header().Set("Content-Type", m.mediaType)
	w.Header().Set("Docker-Content-Digest", m.detail.Digest)
	w.Header().Set("Content-Length", strconv.Itoa(len(m.body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		send(w, bytes.NewReader(m.body))
	}
}

func (g *gateway) registryFailure(w http.ResponseWriter, c *call, err error) {
	if errors.Is(err, errUnboundAttestation) {
		registryError(w, 403, "DENIED")
		return
	}
	if errors.Is(err, cache.ErrNotFound) {
		registryError(w, 404, "MANIFEST_UNKNOWN")
		return
	}
	g.log.Error("registry request failed", "request_id", c.id, "err", err)
	registryError(w, 502, "UNKNOWN")
}

func (m *manifestResult) event(c *call) audit.Event {
	b, _ := json.Marshal(m.detail)
	ev := audit.Event{Kind: audit.ArtifactServed, RequestID: c.id, Repo: c.repo, Consumer: c.consumer, Package: c.req.Package, Version: m.version, Decision: m.facts, Detail: b}
	if m.decision.Withhold() {
		ev.Kind = audit.ArtifactRefused
	}
	return ev
}

func (g *gateway) recordManifest(w http.ResponseWriter, r *http.Request, c *call, m *manifestResult) bool {
	ev := m.event(c)
	if !g.record(w, r, c, ev) {
		return false
	}
	if ev.Kind == audit.ArtifactServed {
		return true
	}
	if m.decision.Data == core.Pending {
		w.Header().Set("Retry-After", "5")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(403)
	json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": "DENIED", "message": string(m.facts.Reason) + " (request ID " + c.id + ")"}}})
	return false
}

func (g *gateway) resolveManifest(ctx context.Context, c *call, ref string) (*manifestResult, error) {
	if pd, ok := g.eng.DecideName(policy.Query{Consumer: c.consumer, Repo: c.repo, Package: c.req.Package}); ok {
		d := pd.Decisions[0]
		return &manifestResult{decision: d, facts: facts(&d, pd), detail: manifestDetail{Reference: ref}}, nil
	}
	if c.req.Package.Ecosystem == core.Helm {
		return g.resolveChart(ctx, c, ref)
	}
	index, att, err := oci.ResolvePull(ctx, c.repo, c.req, g.imageSource(c.repo, ref))
	if err != nil {
		return nil, err
	}
	if att != nil {
		return g.resolveAttestation(ctx, c, att)
	}
	return g.evaluateImage(ctx, c.consumer, ref, index)
}

func (g *gateway) resolveImage(ctx context.Context, repo core.RepoID, consumer core.Consumer, name, ref string) (*manifestResult, error) {
	req, err := oci.ParseReference(name, ref)
	if err != nil {
		return nil, err
	}
	index, err := oci.Resolve(ctx, repo, req, g.imageSource(repo, ref))
	if err != nil {
		return nil, err
	}
	return g.evaluateImage(ctx, consumer, ref, index)
}

func (g *gateway) imageSource(repo core.RepoID, ref string) adapter.MetadataSource {
	budget := cache.Budget{Docs: 65, DocBytes: 4 << 20}
	if !core.ValidOCIDigest(ref) {
		return g.cache.Revalidate(repo, budget)
	}
	return g.cache.Source(repo, budget)
}

func (g *gateway) evaluateImage(ctx context.Context, consumer core.Consumer, ref string, index *oci.Index) (*manifestResult, error) {
	repo, name := index.Repo, index.Name
	digest := index.Descriptor.Digest
	m := &manifestResult{version: digest, mediaType: index.Descriptor.MediaType, body: index.Documents[digest], detail: manifestDetail{Reference: ref, Digest: digest}}
	versions := index.Versions()
	for i, v := range versions {
		versions[i].Version = v.Digest
		if i == 0 && len(versions) > 1 {
			continue
		}
		m.leaves = append(m.leaves, v.Digest)
		if err := g.registry.queue.Enqueue(ctx, scan.Image{Repo: repo, Name: name, Digest: v.Digest, Manifest: index.Documents[v.Digest]}); err != nil {
			return nil, err
		}
	}
	if len(versions) > 1 {
		m.detail.Platforms = m.leaves
		if err := g.registry.coverage.Track(ctx, digest, m.leaves, false); err != nil {
			return nil, err
		}
		m.refs = make(map[string]cache.ImageReference, len(index.Companions))
		for d, link := range index.Companions {
			m.refs[d] = cache.ImageReference{Size: link.Size, Subject: link.Subject, IsManifest: true}
		}
	} else {
		m.refs = imageBlobs(index.Manifests[0], "")
	}
	return g.decideImage(ctx, repo, consumer, core.PackageRef{Ecosystem: core.OCI, Name: name}, versions, m)
}

func imageBlobs(m core.ImageManifest, subject string) map[string]cache.ImageReference {
	refs := map[string]cache.ImageReference{m.Config.Digest: {Size: m.Config.Size, Subject: subject}}
	for _, l := range m.Layers {
		refs[l.Digest] = cache.ImageReference{Size: l.Size, Subject: subject}
	}
	return refs
}

var errUnboundAttestation = errors.New("no admitted index for attestation")

// Only the authorized index can supply the subject for legacy BuildKit
// manifests. A subject embedded in a newer artifact must agree with it.
func (g *gateway) resolveAttestation(ctx context.Context, c *call, att *oci.Attestation) (*manifestResult, error) {
	d := att.Manifest.Descriptor
	parents, err := g.cache.AttestationParents(ctx, c.repo, c.consumer, c.req.Package.Name, d.Digest, time.Now())
	if err != nil {
		return nil, err
	}
	var subject string
	for _, p := range parents {
		if p.Size != d.Size || att.Subject != "" && att.Subject != p.Subject {
			continue
		}
		if subject != "" && subject != p.Subject {
			return nil, errUnboundAttestation
		}
		subject = p.Subject
	}
	if subject == "" {
		return nil, errUnboundAttestation
	}
	m := &manifestResult{body: att.Body, mediaType: d.MediaType, refs: imageBlobs(att.Manifest, subject)}
	return g.decideLeaf(ctx, c, m, d.Digest, subject)
}

// Keep the response digest intact while evaluating and auditing the platform
// version. Attestations never enter the scanner as runnable images.
func (g *gateway) decideLeaf(ctx context.Context, c *call, m *manifestResult, digest, subject string) (*manifestResult, error) {
	m.detail = manifestDetail{Digest: digest, Reference: digest, Subject: subject}
	m.version = digest
	if subject != "" {
		m.version = subject
	}
	v := core.VersionRef{Version: m.version, Digest: m.version}
	return g.decideImage(ctx, c.repo, c.consumer, c.req.Package, []core.VersionRef{v}, m)
}

func (g *gateway) decideImage(ctx context.Context, repo core.RepoID, consumer core.Consumer, pkg core.PackageRef, versions []core.VersionRef, m *manifestResult) (*manifestResult, error) {
	decideCalls.Add(1)
	pd, err := g.eng.Decide(ctx, policy.Query{Consumer: consumer, Repo: repo, Package: pkg, Versions: versions})
	if err != nil {
		return nil, err
	}
	m.setDecision(pd.Decisions[0], pd)
	for _, child := range pd.Decisions[1:] {
		if !m.decision.Withhold() && child.Withhold() {
			m.setDecision(child, pd)
			m.detail.BlockedBy = child.Version.Digest
		}
	}
	return m, nil
}

func (g *gateway) serveImageBlob(w http.ResponseWriter, r *http.Request, c *call, digest string) {
	ctx := r.Context()
	name := c.req.Package.Name
	parents, err := g.cache.ImageParents(ctx, c.repo, c.consumer, name, digest, time.Now())
	if err != nil {
		g.fail(w, r, c.id, 503, "cannot read admitted manifests", err)
		return
	}
	var denied *manifestResult
	for _, p := range parents {
		var m *manifestResult
		if c.req.Package.Ecosystem == core.Helm {
			m, err = g.resolveManifest(ctx, c, p.Manifest)
		} else {
			m, err = g.decideLeaf(ctx, c, &manifestResult{}, p.Manifest, p.Subject)
		}
		if err != nil {
			g.registryFailure(w, c, err)
			return
		}
		m.detail.Blob = digest
		if m.decision.Withhold() {
			denied = m
			continue
		}
		entry, err := g.cache.ImageBlob(ctx, c.repo, name, digest, p.Size)
		if errors.Is(err, cache.ErrArtifactTooLarge) {
			status, reason, msg := failure(err)
			ev := m.event(c)
			ev.Kind, ev.Decision.Reason = audit.ArtifactRefused, reason
			if g.record(w, r, c, ev) {
				registryErrorMessage(w, status, "UNKNOWN", msg+" (request ID "+c.id+")")
			}
			return
		}
		if err != nil {
			g.registryFailure(w, c, err)
			return
		}
		body, err := g.cache.Open(ctx, entry)
		if err != nil {
			g.fail(w, r, c.id, 503, "cannot open verified blob", err)
			return
		}
		defer body.Close()
		if !g.recordManifest(w, r, c, m) {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			if n, err := send(w, body); err == nil && n == entry.Size {
				g.cache.RecordServed(p.Cached)
			}
		}
		return
	}
	if denied != nil {
		g.recordManifest(w, r, c, denied)
		return
	}
	ev := audit.Event{Kind: audit.BlobDenied, RequestID: c.id, Repo: c.repo, Consumer: c.consumer, Package: c.req.Package, Version: digest,
		Decision: audit.DecisionFacts{Effect: core.EffectBlock, Enforced: true, Reason: "no_admitted_manifest"}}
	if g.record(w, r, c, ev) {
		registryError(w, 403, "DENIED")
	}
}
