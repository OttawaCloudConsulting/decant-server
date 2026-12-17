// SPDX-License-Identifier: AGPL-3.0-or-later

// Package npm adapts the npm registry protocol: packuments, tarballs and bulk advisories.
package npm

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strconv"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for requests such as publishing or a single-version read.
var ErrNotSupported = errors.New("npm: request not supported")

// Variants of a packument request. A tarball request reads the full packument, because that is
// the one npm install requests, so the cache already holds it.
const (
	variantFull        = "full"
	variantAbbreviated = "abbreviated"
)

const (
	mediaFull        = "application/json"
	mediaAbbreviated = "application/vnd.npm.install-v1+json"
)

type Adapter struct{}

func (Adapter) Ecosystem() core.Ecosystem { return core.NPM }

// Parse recognizes the bulk audit POST without reading its body. It accepts GET and HEAD
// for "name", "@scope/name" and "@scope%2fname", each optionally
// followed by "/-/file.tgz". The path may be escaped or not, with or without a leading slash.
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method == "POST" && strings.TrimPrefix(in.Path, "/") == "-/npm/v1/security/advisories/bulk" {
		return adapter.Request{Kind: adapter.AdvisoryQuery, Credential: credential(in.Header)}, nil
	}
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	name, file, err := splitPath(in.Path)
	if err != nil {
		return adapter.Request{}, err
	}
	req := adapter.Request{
		Kind:       adapter.Metadata,
		Credential: credential(in.Header),
		Package:    core.PackageRef{Ecosystem: core.NPM, Name: name},
		Variant:    variantOf(headerValues(in.Header, "Accept")),
	}
	if file != "" {
		req.Kind = adapter.Artifact
		req.Variant = variantFull
		req.Artifact = artifactKey(name, file)
	}
	req.Upstream = packumentRef(name, req.Variant)
	return req, nil
}

func splitPath(p string) (name, file string, err error) {
	var segs []string
	for raw := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		s, err := url.PathUnescape(raw)
		if err != nil {
			return "", "", fmt.Errorf("%w: path %q: %v", ErrNotSupported, p, err)
		}
		segs = append(segs, strings.Split(s, "/")...)
	}
	n := 1
	if strings.HasPrefix(segs[0], "@") {
		n = 2
	}
	if len(segs) < n {
		return "", "", fmt.Errorf("%w: path %q", ErrNotSupported, p)
	}
	name = strings.Join(segs[:n], "/")
	if !validName(name) {
		return "", "", fmt.Errorf("%w: path %q", ErrNotSupported, p)
	}
	switch rest := segs[n:]; {
	case len(rest) == 0:
		return name, "", nil
	case len(rest) == 2 && rest[0] == "-" && validFile(rest[1]):
		return name, rest[1], nil
	}
	return "", "", fmt.Errorf("%w: path %q", ErrNotSupported, p)
}

// validName accepts "name" or "@scope/name" whose parts use only the characters that
// encodeURIComponent leaves alone and do not start with a dot. That excludes "." and "..",
// and "-" is the registry's own route prefix.
func validName(name string) bool {
	parts := []string{name}
	if scope, rest, ok := strings.Cut(name, "/"); ok {
		parts = []string{strings.TrimPrefix(scope, "@"), rest}
		if !strings.HasPrefix(scope, "@") {
			return false
		}
	}
	for _, s := range parts {
		if s == "" || s == "-" || s[0] == '.' || strings.Trim(s, nameChars) != "" {
			return false
		}
	}
	return true
}

var fileCharOK = func() [256]bool {
	var t [256]bool
	for i := 0; i < len(nameChars); i++ {
		t[nameChars[i]] = true
	}
	t['+'] = true
	return t
}()

func validFile(f string) bool {
	if len(f) <= len(".tgz") || f[0] == '.' || !strings.HasSuffix(f, ".tgz") {
		return false
	}
	for i := 0; i < len(f); i++ {
		if !fileCharOK[f[i]] {
			return false
		}
	}
	return true
}

func validFileBytes(file []byte) bool {
	if len(file) <= len(".tgz") || file[0] == '.' || !bytes.HasSuffix(file, []byte(".tgz")) {
		return false
	}
	for _, b := range file {
		if !fileCharOK[b] {
			return false
		}
	}
	return true
}

const nameChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!*'()"

func artifactKey(name, file string) core.ArtifactKey {
	return core.ArtifactKey(name + "/-/" + file)
}

func packumentRef(name, variant string) core.UpstreamRef {
	accept := mediaFull
	if variant == variantAbbreviated {
		accept = mediaAbbreviated
	}
	return core.UpstreamRef{Path: url.PathEscape(name), Header: map[string][]string{"Accept": {accept}}}
}

// variantOf picks the abbreviated packument when Accept lists its media type with a q above zero.
func variantOf(accept []string) string {
	for _, field := range accept {
		for item := range strings.SplitSeq(field, ",") {
			media, params, _ := strings.Cut(item, ";")
			if !strings.EqualFold(strings.TrimSpace(media), mediaAbbreviated) {
				continue
			}
			if q, ok := qValue(params); !ok || q > 0 {
				return variantAbbreviated
			}
		}
	}
	return variantFull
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

// credential reads the token npm sends: "Bearer" for _authToken, "Basic" for _auth.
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

// Refuse answers 403 with the reason in the "error" field, which npm prints on its
// "npm error 403" line.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s@%s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	return jsonError(403, msg, nil)
}

// Challenge answers 401 with a Bearer challenge. npm 11.7.0 then prints "Unable to authenticate,
// your authentication token seems to be invalid" and suggests npm login. It shows the body's
// error only for a 401 without WWW-Authenticate, so the body serves other clients such as curl.
func (Adapter) Challenge(adapter.Request) core.Response {
	return jsonError(401, "decant needs a token: set _authToken for this registry in .npmrc",
		map[string][]string{"WWW-Authenticate": {`Bearer realm="decant"`}})
}

func jsonError(status int, msg string, header map[string][]string) core.Response {
	// AppendQuote reports invalid UTF-8 after replacing it, and the replaced text still reads.
	body, _ := jsontext.AppendQuote([]byte(`{"error":`), msg)
	h := map[string][]string{"Content-Type": {mediaFull}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: append(body, '}')}
}
