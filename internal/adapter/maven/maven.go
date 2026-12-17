// SPDX-License-Identifier: AGPL-3.0-or-later

// Package maven adapts a Maven 2 layout repository, such as Maven Central, as mvn 3.10.2 reads
// it: maven-metadata.xml, files and their .sha1 sidecars, refusals and challenges.
package maven

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// ErrNotSupported is returned by Parse for every request that is not a maven-metadata.xml, a
// file, or a .sha1 sidecar of either: a snapshot, a .md5, .asc, .sha256 or .sha512 path, a
// directory, an upload.
var ErrNotSupported = errors.New("maven: request not supported")

const (
	metadataFile = "maven-metadata.xml"
	sha1Suffix   = ".sha1"

	// variantSHA1 asks for a .sha1 sidecar: the hex SHA-1 of a file, or of the
	// maven-metadata.xml that Render would serve.
	variantSHA1 = "sha1"
)

// unsupportedSuffixes end the files decant does not serve: sidecars and signatures other than a
// file's own .sha1, and a .sha1 of any of them. mvn 3.10.2 asks for a .md5 only after a .sha1
// answers 404, and never for the others.
var unsupportedSuffixes = []string{".md5", ".asc", ".sha256", ".sha512", sha1Suffix}

type Adapter struct{}

func (Adapter) Ecosystem() core.Ecosystem { return core.Maven }

// Parse accepts GET and HEAD for "<group path>/<artifact>/maven-metadata.xml" and
// "<group path>/<artifact>/<version>/<artifact>-<version><rest>", each with or without ".sha1",
// and with or without a leading slash. The package is "<group>:<artifact>", with the group path's
// slashes as dots. A group's plugin list, such as "org/apache/maven/plugins/maven-metadata.xml",
// has the same shape and parses as the package "org.apache.maven:plugins".
func (Adapter) Parse(in core.Inbound) (adapter.Request, error) {
	if in.Method != "GET" && in.Method != "HEAD" {
		return adapter.Request{}, fmt.Errorf("%w: %s %s", ErrNotSupported, in.Method, in.Path)
	}
	segs, err := segments(in.Path)
	if err != nil {
		return adapter.Request{}, err
	}
	n := len(segs)
	req := adapter.Request{Kind: adapter.Metadata, Credential: credential(in.Header)}
	switch last := segs[n-1]; {
	case last == metadataFile || last == metadataFile+sha1Suffix:
		if n < 3 || snapshot(segs[n-2]) {
			break
		}
		req.Package = packageRef(segs[:n-2], segs[n-2])
		req.Upstream = core.UpstreamRef{Path: strings.Join(segs[:n-1], "/") + "/" + metadataFile}
		if last != metadataFile {
			req.Variant = variantSHA1
		}
		return req, nil
	case n >= 4:
		artifact, version := segs[n-3], segs[n-2]
		name, sidecar := strings.CutSuffix(last, sha1Suffix)
		if snapshot(version) || !fileOf(name, artifact, version) {
			break
		}
		req.Package = packageRef(segs[:n-3], artifact)
		file := strings.Join(segs[:n-1], "/") + "/" + name
		// A file names its own sidecar, so a sidecar upstream does not have answers 404, as a
		// missing file should.
		req.Upstream = core.UpstreamRef{Path: file + sha1Suffix}
		if sidecar {
			req.Variant = variantSHA1
			return req, nil
		}
		req.Kind = adapter.Artifact
		req.Artifact = core.ArtifactKey(file)
		return req, nil
	}
	return adapter.Request{}, fmt.Errorf("%w: path %q", ErrNotSupported, in.Path)
}

// segments splits a path into decoded segments of letters, digits and "._~+-", refusing ".",
// ".." and empty segments. Such a segment needs no escaping, so joined with "/" the segments are
// both the decoded and the escaped form of the path.
func segments(p string) ([]string, error) {
	var segs []string
	for raw := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		s, err := url.PathUnescape(raw)
		if err != nil || !validSegment(s) {
			return nil, fmt.Errorf("%w: path %q", ErrNotSupported, p)
		}
		segs = append(segs, s)
	}
	return segs, nil
}

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
			c == '.' || c == '_' || c == '~' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

// snapshot reports a snapshot version directory, as maven-resolver's DefaultArtifact does.
func snapshot(version string) bool { return strings.HasSuffix(version, "SNAPSHOT") }

// fileOf reports whether name is a file of artifact at version: "<artifact>-<version>" followed by
// a classifier or an extension, and not a sidecar or signature that decant does not serve.
func fileOf(name, artifact, version string) bool {
	rest, ok := strings.CutPrefix(name, artifact+"-"+version)
	if !ok || len(rest) < 2 || rest[0] != '.' && rest[0] != '-' {
		return false
	}
	for _, s := range unsupportedSuffixes {
		if strings.HasSuffix(name, s) {
			return false
		}
	}
	return true
}

func packageRef(group []string, artifact string) core.PackageRef {
	return core.PackageRef{Ecosystem: core.Maven, Name: strings.Join(group, ".") + ":" + artifact}
}

// credential reads the token mvn sends: Basic from a settings.xml server, whose password is the
// token, sent only after a 401. The username is ignored. A Bearer token is taken as is.
func credential(h map[string][]string) core.PresentedCredential {
	none := core.PresentedCredential{Scheme: "none"}
	var v []string
	for k, vs := range h {
		if strings.EqualFold(k, "Authorization") {
			v = vs
		}
	}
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

// Refuse answers a plain 403, whose JSON body names the reason and the request ID for clients
// such as curl. mvn 3.10.2 prints neither the body nor a reason phrase, only "Could not transfer
// artifact <coordinates> from/to <server> (<URL>): HTTP Status: 403". It neither retries nor
// caches a 403, so it asks again on its next run.
func (Adapter) Refuse(req adapter.Request, r adapter.Refusal) core.Response {
	msg := fmt.Sprintf("decant refused %s %s (%s), request ID %s",
		req.Package.Name, r.Decision.Version.Version, r.Decision.Reason, r.RequestID)
	if r.Explain != nil {
		msg += ", details at " + r.Explain.String()
	}
	body, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{msg})
	return core.Response{Status: 403, Body: append(body, '\n'),
		Header: map[string][]string{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}}}
}

// Challenge answers 401 with a Basic challenge. mvn sends the credentials of the settings.xml
// server whose id matches the repository only after one.
func (Adapter) Challenge(adapter.Request) core.Response {
	return text(401, "decant needs a token: put it in the password of the settings.xml server for this repository",
		map[string][]string{"WWW-Authenticate": {`Basic realm="decant"`}})
}

func text(status int, msg string, header map[string][]string) core.Response {
	h := map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}}
	maps.Copy(h, header)
	return core.Response{Status: status, Header: h, Body: []byte(msg + "\n")}
}
