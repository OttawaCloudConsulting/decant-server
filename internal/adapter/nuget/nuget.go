// SPDX-License-Identifier: AGPL-3.0-or-later

// Package nuget adapts the NuGet V3 protocol as dotnet 11.0.100 restores through it: a service
// index that names two resources, the flat container's version lists and .nupkg files, and
// decant's own vulnerability feed, which lists the versions decant warns the consumer about.
package nuget

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for every request that is not one of the documents dotnet
// restore reads, such as registration, search, a .nuspec, or a version not in normalized form.
var ErrNotSupported = errors.New("nuget: request not supported")

// Paths below the repository, as the service index names them, and the upstream paths Index reads.
const (
	serviceIndexPath = "v3/index.json"
	feedIndexPath    = "v3/vulnerabilities/index.json"
	feedPagePath     = "v3/vulnerabilities/" + feedPageName + ".json"
	flatPrefix       = "v3-flatcontainer/"
	// registrationPrefix is the registration hive that lists SemVer 2.0.0 versions too.
	registrationPrefix = "v3/registration5-gz-semver2/"
)

// Variants of an AdvisoryFeed request: the feed's index, or its one page.
const (
	variantFeedIndex = "feed-index"
	variantFeedPage  = "feed-page"
)

type Adapter struct{}

func (Adapter) Ecosystem() core.Ecosystem { return core.NuGet }

// Parse accepts GET and HEAD for the service index, the feed's index and page, a version list
// "v3-flatcontainer/<id>/index.json", and a package "v3-flatcontainer/<id>/<version>/<id>.<version>.nupkg".
// The id is lowercased, as nuget.org's flat container accepts it in any case. The version must be
// in normalized form, in any case, because upstream answers 404 for any other form.
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	req := adapter.Request{Credential: credential(in.Header)}
	p := strings.TrimPrefix(in.Path, "/")
	switch p {
	case serviceIndexPath:
		req.Kind = adapter.Plumbing
		return req, nil
	case feedIndexPath:
		req.Kind, req.Variant = adapter.AdvisoryFeed, variantFeedIndex
		return req, nil
	case feedPagePath:
		req.Kind, req.Variant = adapter.AdvisoryFeed, variantFeedPage
		return req, nil
	}
	segs, err := segments(p)
	if err != nil {
		return adapter.Request{}, err
	}
	if len(segs) < 3 || segs[0]+"/" != flatPrefix || !validID(segs[1]) {
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}
	id := core.NuGet.NormalizeName(segs[1])
	req.Package = core.PackageRef{Ecosystem: core.NuGet, Name: id}
	switch {
	case len(segs) == 3 && segs[2] == "index.json":
		req.Kind, req.Upstream = adapter.Metadata, listRef(id)
		return req, nil
	case len(segs) == 4:
		v := strings.ToLower(segs[2])
		if c, ok := canonical(v); ok && c == v && strings.ToLower(segs[3]) == id+"."+v+".nupkg" {
			req.Kind, req.Artifact, req.Upstream = adapter.Artifact, artifactKey(id, v), leafRef(id, v)
			return req, nil
		}
	}
	return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
}

func segments(p string) ([]string, error) {
	var segs []string
	for raw := range strings.SplitSeq(p, "/") {
		s, err := url.PathUnescape(raw)
		if err != nil || strings.Contains(s, "/") {
			return nil, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		segs = append(segs, s)
	}
	return segs, nil
}

// idPattern is NuGet's package id rule, ^\w+([.-]\w+)*$, with .NET's \w. It admits the
// non-ASCII look-alike ids that malware publishes, so their files are decided like any other.
var idPattern = regexp.MustCompile(`^[\p{L}\p{Mn}\p{Nd}\p{Pc}]+([.-][\p{L}\p{Mn}\p{Nd}\p{Pc}]+)*$`)

func validID(id string) bool { return idPattern.MatchString(id) }

// artifactKey is the package file's path below the flat container, unescaped.
func artifactKey(id, v string) core.ArtifactKey {
	return core.ArtifactKey(id + "/" + v + "/" + id + "." + v + ".nupkg")
}

// listRef is the package's version list in the flat container.
func listRef(id string) core.UpstreamRef {
	return core.UpstreamRef{Path: flatPrefix + url.PathEscape(id) + "/index.json"}
}

// leafRef is the registration leaf of one version. It exists exactly when the version does, so it
// is the document an artifact request names, and it links to the catalog leaf that holds the
// package's digest.
func leafRef(id, v string) core.UpstreamRef {
	return core.UpstreamRef{Path: registrationPrefix + url.PathEscape(id) + "/" + url.PathEscape(v) + ".json"}
}

// nupkgRef is the package file in the flat container.
func nupkgRef(id, v string) core.UpstreamRef {
	return core.UpstreamRef{Path: flatPrefix + url.PathEscape(id) + "/" + url.PathEscape(v) + "/" + url.PathEscape(id+"."+v+".nupkg")}
}

// credential reads the token dotnet sends: Basic, after a 401, with the token as the password of
// the package source in NuGet.Config. The username is ignored. A Bearer token is taken as is.
func credential(h map[string][]string) core.PresentedCredential {
	none := core.PresentedCredential{Scheme: "none"}
	v := headerValues(h, "Authorization")
	if len(v) == 0 {
		return none
	}
	scheme, secret, _ := strings.Cut(strings.TrimSpace(v[0]), " ")
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return none
	}
	switch strings.ToLower(scheme) {
	case "bearer":
		return core.PresentedCredential{Scheme: "bearer", Secret: secret}
	case "basic":
		userPass, err := base64.StdEncoding.DecodeString(secret)
		if err != nil {
			return none
		}
		if _, password, _ := strings.Cut(string(userPass), ":"); password != "" {
			return core.PresentedCredential{Scheme: "basic", Secret: password}
		}
	}
	return none
}

func headerValues(h map[string][]string, name string) []string {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// Refuse answers a plain 403. dotnet 11.0.100 prints no response body and retries a 403 six
// times, so the body, with the reason, the findings and the request ID, serves other clients
// such as curl.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	reason := string(r.Decision.Reason)
	if len(r.Decision.Findings) > 0 {
		ids := make([]string, len(r.Decision.Findings))
		for i, f := range r.Decision.Findings {
			ids[i] = f.ID
		}
		reason += ": " + strings.Join(ids, ", ")
	}
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s", req.Package.Name, r.Decision.Version.Version, reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	return jsonError(403, msg, nil)
}

// Challenge answers 401 with a Basic challenge. dotnet sends credentials only after one.
func (Adapter) Challenge(adapter.Request) core.Response {
	return jsonError(401, "decant needs a token: set it as the password of this package source in NuGet.Config",
		map[string][]string{"WWW-Authenticate": {`Basic realm="decant"`}})
}

func jsonError(status int, msg string, header map[string][]string) core.Response {
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	h := map[string][]string{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: append(body, '\n')}
}
