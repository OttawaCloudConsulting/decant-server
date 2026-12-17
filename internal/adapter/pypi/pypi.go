// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pypi adapts the PyPI Simple API (PEP 503 HTML and PEP 691 JSON) as pip 26.2.1 reads
// it: project pages, files and their .metadata, refusals and challenges.
package pypi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strconv"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for every request that is not a project page or a file
// read, such as the /simple/ root, an upload, or the JSON API.
var ErrNotSupported = errors.New("pypi: request not supported")

// Variants of a request. A project page is rendered as JSON or HTML for the client. A file
// request that already carries refusedParam was redirected there by Refuse.
const (
	variantJSON    = "json"
	variantHTML    = "html"
	variantRefused = "refused"
)

const (
	mediaJSON = "application/vnd.pypi.simple.v1+json"
	mediaHTML = "text/html; charset=utf-8"

	refusedParam = "decant-refused"
)

type Adapter struct{}

func (Adapter) Ecosystem() core.Ecosystem { return core.PyPI }

// Parse accepts GET and HEAD for "simple/<project>/" and "files/<project>/<file>", where <file>
// may end in ".metadata", with or without a leading slash. The project is named in its PEP 503
// form, because upstream answers 301 to any other form and cache follows no redirect.
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	segs, err := segments(in.Path)
	if err != nil {
		return adapter.Request{}, err
	}
	if len(segs) != 3 || !validProject(segs[1]) {
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}
	project := core.PyPI.NormalizeName(segs[1])
	req := adapter.Request{
		Kind:       adapter.Metadata,
		Credential: credential(in.Header),
		Package:    core.PackageRef{Ecosystem: core.PyPI, Name: project},
		Upstream:   pageRef(project),
	}
	switch {
	case segs[0] == "simple" && segs[2] == "":
		req.Variant = variantOf(headerValues(in.Header, "Accept"))
	case segs[0] == "files" && validFile(segs[2]):
		req.Kind = adapter.Artifact
		req.Artifact = artifactKey(project, segs[2])
		if _, ok := in.Query[refusedParam]; ok {
			req.Variant = variantRefused
		}
	default:
		return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
	}
	return req, nil
}

func segments(p string) ([]string, error) {
	var segs []string
	for raw := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		s, err := url.PathUnescape(raw)
		if err != nil || strings.Contains(s, "/") {
			return nil, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		segs = append(segs, s)
	}
	return segs, nil
}

// validProject accepts a PEP 508 name: ASCII letters and digits, with '.', '_' and '-' inside.
func validProject(name string) bool {
	if name == "" || !alnum(name[0]) || !alnum(name[len(name)-1]) {
		return false
	}
	for i := range len(name) {
		if c := name[i]; !alnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func alnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// validFile accepts a file name of printable ASCII without spaces that does not start with a
// dot and holds no path separator. Index leaves out any file whose name this refuses, so every
// file it renders parses back.
func validFile(name string) bool {
	if name == "" || name[0] == '.' {
		return false
	}
	for i := range len(name) {
		if c := name[i]; c <= ' ' || c >= 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

func artifactKey(project, file string) core.ArtifactKey {
	return core.ArtifactKey(project + "/" + file)
}

// pageRef is the project's Simple page. Every request reads it as JSON, whatever the client
// asked for, so cache holds one copy per project.
func pageRef(project string) core.UpstreamRef {
	return core.UpstreamRef{Path: "simple/" + project + "/", Header: map[string][]string{"Accept": {mediaJSON}}}
}

// releasesRef is the JSON API document whose "releases" names the release that lists each file.
func releasesRef(project string) core.UpstreamRef {
	return core.UpstreamRef{Path: "pypi/" + project + "/json"}
}

// variantOf picks JSON when Accept gives the PEP 691 JSON type a q above zero and at least the
// q of every HTML type. With no Accept, or only "*/*", the page is HTML, as for older clients.
func variantOf(accept []string) string {
	var json, html float64
	for _, field := range accept {
		for item := range strings.SplitSeq(field, ",") {
			media, params, _ := strings.Cut(item, ";")
			q, ok := qValue(params)
			if !ok {
				q = 1
			}
			switch strings.ToLower(strings.TrimSpace(media)) {
			case "application/vnd.pypi.simple.v1+json", "application/vnd.pypi.simple.latest+json":
				json = max(json, q)
			case "application/vnd.pypi.simple.v1+html", "application/vnd.pypi.simple.latest+html", "text/html":
				html = max(html, q)
			}
		}
	}
	if json > 0 && json >= html {
		return variantJSON
	}
	return variantHTML
}

func qValue(params string) (float64, bool) {
	for p := range strings.SplitSeq(params, ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
		if strings.EqualFold(k, "q") {
			q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			return q, err == nil
		}
	}
	return 0, false
}

// credential reads the token pip sends: Basic from the index URL, netrc or keyring, whose
// password is the token. The username, "__token__" by PyPI's convention, is ignored. A Bearer
// token is taken as is.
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

// Refuse redirects a file request to the same path with "?decant-refused=<reason>-<request ID>".
// pip 26.2.1 never prints a response body, but it prints the URL it ends on, so the reason and
// the request ID reach the developer. The redirected request is decided again, and Refuse
// answers it with a plain 403.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	if req.Variant == variantRefused {
		return text(403, msg, nil)
	}
	location := "?" + refusedParam + "=" + url.QueryEscape(string(r.Decision.Reason)+"-"+r.RequestID)
	return text(302, msg, map[string][]string{"Location": {location}})
}

// Challenge answers 401 with a Basic challenge, the only scheme pip answers. With --no-input,
// pip 26.2.1 shows it only as "from versions: none".
func (Adapter) Challenge(adapter.Request) core.Response {
	return text(401, "decant needs a token: put __token__:<token> in the index URL, netrc or keyring",
		map[string][]string{"WWW-Authenticate": {`Basic realm="decant"`}})
}

func text(status int, msg string, header map[string][]string) core.Response {
	h := map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: []byte(msg + "\n")}
}
