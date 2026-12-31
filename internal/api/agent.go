// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
	"github.com/OttawaCloudConsulting/decant-server/internal/report"
)

const AgentCheckPath = "/-/decant/v1/check"

// AgentCheckRequest names either a complete dependency file or selected versions.
type AgentCheckRequest struct {
	Format   *lockfile.Format `json:"format,omitzero"`
	Content  *string          `json:"content,omitzero"`
	Versions []AgentVersion   `json:"versions,omitzero"`
}

type AgentVersion struct {
	Ecosystem core.Ecosystem `json:"ecosystem"`
	Name      string         `json:"name"`
	Version   string         `json:"version,omitzero"`
	Digest    string         `json:"digest,omitzero"`
}

type AgentCheckResponse struct {
	SchemaVersion  int                       `json:"schema_version"`
	GeneratedAt    time.Time                 `json:"generated_at"`
	Feeds          map[core.Ecosystem]string `json:"feeds"`
	Scanner        string                    `json:"scanner"`
	Versions       []AgentCheckResult        `json:"versions"`
	Skipped        []skippedJSON             `json:"skipped"`
	SkippedOmitted int                       `json:"skipped_omitted"`
}

type AgentCheckResult struct {
	Repo     core.RepoID     `json:"repository"`
	Package  packageJSON     `json:"package"`
	Version  string          `json:"version"`
	Decision json.RawMessage `json:"decision"`
}

// NewAgentCheck serves only the Desktop loopback check, behind runWindow's Host guard.
func NewAgentCheck(views *report.Service, coverage *findings.Coverage, callers identity.Identifier, options DesktopOptions) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+AgentCheckPath, func(w http.ResponseWriter, r *http.Request) {
		peer, _ := netip.ParseAddrPort(r.RemoteAddr)
		cred := core.PresentedCredential{Scheme: "none"}
		if len(r.Header.Values("Authorization")) != 0 {
			cred.Scheme = "invalid"
		}
		if _, err := callers.Identify(r.Context(), cred, peer, r.Header.Values("X-Forwarded-For"), ""); err != nil {
			writeError(w, http.StatusUnauthorized, "local requests without credentials only")
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 {
			writeError(w, http.StatusUnsupportedMediaType, "expected application/json")
			return
		}
		body, ok := readCheckBody(w, r)
		if !ok {
			return
		}
		f, err := agentFile(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "expected a supported format and content or a versions array within the entry limit")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), readDeadline)
		defer cancel()
		out, err := agentCheck(ctx, views, coverage, options, f)
		if err != nil || ctx.Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "could not complete the local check")
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	return protect(mux)
}

func decodeAgentRequest(body []byte, req *AgentCheckRequest) error {
	// Check the count before allocating a slice for a body full of tiny
	// objects. No field admits null, which would otherwise look absent.
	dec := jsontext.NewDecoder(bytes.NewReader(body))
	objects := 0
	for {
		tok, err := dec.ReadToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if tok.Kind() == '{' {
			objects++
		}
		if tok.Kind() == 'n' || objects > 1+lockfile.MaxEntries {
			return errors.New("invalid check request")
		}
	}
	return jsonv2.Unmarshal(body, req, jsonv2.RejectUnknownMembers(true))
}

func agentFile(body []byte) (lockfile.File, error) {
	var req AgentCheckRequest
	var f lockfile.File
	if err := decodeAgentRequest(body, &req); err != nil {
		return f, err
	}
	if req.Versions == nil {
		if req.Format == nil || req.Content == nil {
			return f, errors.New("missing file")
		}
		parsed, err := lockfile.Parse(*req.Format, []byte(*req.Content))
		if err != nil {
			return f, err
		}
		// Parser diagnostics can include full pip options, source URLs and local paths.
		for i, sk := range parsed.Skipped {
			if *req.Format == lockfile.Requirements {
				parsed.Skipped[i].Reason, _, _ = strings.Cut(sk.Reason, ": ")
			} else {
				parsed.Skipped[i] = lockfile.Skipped{Where: fmt.Sprintf("skipped entry %d", i+1), Reason: "no supported package version"}
			}
		}
		f = parsed
	} else {
		if req.Format != nil || req.Content != nil {
			return f, errors.New("invalid versions request")
		}
		for i, v := range req.Versions {
			where := fmt.Sprintf("versions[%d]", i)
			if v.Name == "" {
				return f, errors.New("missing name")
			}
			if v.Ecosystem == core.OCI {
				if v.Version != "" {
					return f, errors.New("image requires digest")
				}
				if !core.ValidOCIDigest(v.Digest) {
					f.Skipped = append(f.Skipped, lockfile.Skipped{Where: where, Reason: "invalid sha256 image digest"})
					continue
				}
				if !strings.Contains(v.Name, "/") {
					v.Name = "library/" + v.Name
				}
				v.Version = v.Digest
			} else if v.Digest != "" || v.Version == "" || v.Ecosystem == "" {
				return f, errors.New("package requires ecosystem and version")
			}
			f.Entries = append(f.Entries, lockfile.Entry{Where: where, Ecosystem: v.Ecosystem, Name: v.Name, Version: v.Version})
		}
	}
	entries := f.Entries[:0]
	for i, e := range f.Entries {
		if req.Versions == nil {
			e.Where = fmt.Sprintf("entry %d", i+1)
		}
		// Only package coordinates are public. Never return paths, URLs or raw parser errors.
		if !agentCoordinate(e) {
			f.Skipped = append(f.Skipped, lockfile.Skipped{Where: e.Where, Reason: "invalid package name or version"})
			continue
		}
		entries = append(entries, e)
	}
	f.Entries = entries
	return f, nil
}

func agentCoordinate(e lockfile.Entry) bool {
	if e.Name == "" || strings.ContainsFunc(e.Name, unicode.IsControl) || strings.ContainsFunc(e.Version, unicode.IsControl) || strings.ContainsAny(e.Name, "?#\\ \r\n\t") || strings.ContainsAny(e.Version, "@/?#\\ \r\n\t") {
		return false
	}
	switch e.Ecosystem {
	case core.OCI:
		first, _, _ := strings.Cut(e.Name, "/")
		return first != "" && !strings.Contains(first, ".") && !strings.ContainsAny(e.Name, "@:") && !strings.Contains(e.Name, "//")
	case core.Maven:
		return !strings.ContainsAny(e.Name, "@/") && !strings.Contains(e.Version, ":")
	case core.NPM:
		if strings.HasPrefix(e.Name, "@") {
			scope, name, _ := strings.Cut(e.Name[1:], "/")
			return scope != "" && name != "" && !strings.ContainsAny(scope, "@:") && !strings.ContainsAny(name, "@/:") && !strings.Contains(e.Version, ":")
		}
	case core.PyPI, core.NuGet, core.RubyGems, core.Cargo:
	case core.Go:
		if strings.HasPrefix(e.Name, "/") || strings.HasSuffix(e.Name, "/") || strings.Contains(e.Name, "//") || strings.ContainsAny(e.Name, "@:") || strings.Contains(e.Version, ":") {
			return false
		}
		for seg := range strings.SplitSeq(e.Name, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return false
			}
		}
		return true
	case core.Composer:
		vendor, name, ok := strings.Cut(e.Name, "/")
		return ok && vendor != "" && name != "" && vendor != "." && vendor != ".." && name != "." && name != ".." &&
			!strings.ContainsAny(vendor, "@/:") && !strings.ContainsAny(name, "@/:") && !strings.Contains(e.Version, ":")
	default:
		return false
	}
	return !strings.ContainsAny(e.Name, "@/:") && !strings.Contains(e.Version, ":")
}

type imageKey struct{ name, digest string }

func agentCheck(ctx context.Context, views *report.Service, coverage *findings.Coverage, options DesktopOptions, f lockfile.File) (AgentCheckResponse, error) {
	out := AgentCheckResponse{
		SchemaVersion: 1, Feeds: map[core.Ecosystem]string{}, Scanner: options.scannerState(),
		Versions: []AgentCheckResult{}, Skipped: []skippedJSON{}, SkippedOmitted: f.SkippedOmitted,
	}
	for _, eco := range []core.Ecosystem{core.NPM, core.PyPI, core.Maven, core.NuGet, core.Go, core.RubyGems, core.Cargo, core.Composer} {
		h, err := packageHealth(ctx, eco)
		if err != nil {
			return out, err
		}
		out.Feeds[eco] = h.State
	}
	// Submit the index and all recorded leaves in one policy snapshot. Only
	// explicitly requested digests get their own rows in the response.
	requested := map[imageKey][]string{}
	for _, e := range f.Entries {
		if e.Ecosystem != core.OCI {
			continue
		}
		key := imageKey{e.Name, e.Version}
		if _, ok := requested[key]; ok {
			continue
		}
		if coverage == nil {
			return out, errors.New("missing image coverage")
		}
		children, err := coverage.Children(ctx, e.Version)
		if err != nil {
			return out, err
		}
		requested[key] = children
		for _, digest := range children {
			f.Entries = append(f.Entries, lockfile.Entry{Ecosystem: core.OCI, Name: e.Name, Version: digest})
		}
	}
	skipped := f.Skipped
	f.Skipped = nil
	rep, err := views.Check(ctx, core.AnonymousID, f, []core.RepoID{"images", "npm", "pypi", "maven", "nuget", "go", "rubygems", "cargo", "composer"})
	if err != nil {
		return out, err
	}
	for _, sk := range rep.Skipped {
		skipped = append(skipped, lockfile.Skipped{Where: sk.Entry, Reason: "invalid name or unavailable repository"})
	}
	out.SkippedOmitted += max(0, len(skipped)-lockfile.MaxSkipped)
	for _, sk := range skipped[:min(len(skipped), lockfile.MaxSkipped)] {
		out.Skipped = append(out.Skipped, skippedJSON{Entry: sk.Where, Reason: sk.Reason})
	}
	images := map[imageKey]core.Decision{}
	for _, v := range rep.Versions {
		if v.Package.Ecosystem == core.OCI {
			images[imageKey{v.Package.Name, v.Decision.Version.Version}] = v.Decision
		}
	}
	for _, v := range rep.Versions {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		d := v.Decision
		if v.Package.Ecosystem == core.OCI {
			children, ok := requested[imageKey{v.Package.Name, d.Version.Version}]
			if !ok {
				continue
			}
			for _, digest := range children {
				child, ok := images[imageKey{v.Package.Name, digest}]
				if !ok {
					return out, errors.New("missing child decision")
				}
				if !d.Withhold() && child.Withhold() {
					child.Version, child.Findings, child.Data = d.Version, d.Findings, d.Data
					d = child
					break
				}
			}
			d.Version.Digest = d.Version.Version
		}
		d.Findings = slices.Clone(d.Findings)
		for i := range d.Findings {
			sanitizeFinding(&d.Findings[i])
		}
		raw, err := decisionJSON(d)
		if err != nil {
			return out, err
		}
		out.Versions = append(out.Versions, AgentCheckResult{v.Repo, packageJSON(v.Package), d.Version.Version, raw})
	}
	out.GeneratedAt = time.Now().UTC()
	return out, nil
}

var urlCredentials = regexp.MustCompile(`//[^/\s?#]*@`)

func redact(s string) string { return urlCredentials.ReplaceAllString(s, "//") }

func sanitizeFinding(f *core.Finding) {
	f.ID, f.Source, f.URL = redact(f.ID), redact(f.Source), redact(f.URL)
	summary := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, f.Summary)
	summary = redact(summary)
	n := 0
	for i := range summary {
		if n == 500 {
			summary = summary[:i]
			break
		}
		n++
	}
	f.Summary = summary
	for _, list := range []*[]string{&f.Aliases, &f.FixedIn, &f.Affected.Exact} {
		*list = slices.Clone(*list)
		for i, s := range *list {
			(*list)[i] = redact(s)
		}
	}
	f.Affected.Ranges = slices.Clone(f.Affected.Ranges)
	for i, r := range f.Affected.Ranges {
		f.Affected.Ranges[i] = core.VersionRange{Introduced: redact(r.Introduced), Fixed: redact(r.Fixed), LastAffected: redact(r.LastAffected)}
	}
}
