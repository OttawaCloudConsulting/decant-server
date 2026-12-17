// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"html"
	"net/url"
	"strconv"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// Render writes the page as PEP 691 JSON when the client accepts it, and as PEP 503 HTML
// otherwise. It drops withheld versions and every file of a withheld release, and points each
// file at <base>files/<project>/<file>. Of each file it keeps the sha256, requires-python,
// yanked, and core-metadata only with a sha256, and in JSON also size and upload-time. It drops
// provenance and every other member, and ignores view.Warning: section 8 keeps yank reasons off
// as a warning channel.
func (x *index) Render(view adapter.View) (core.Response, error) {
	if view.Base == nil || view.Withheld == nil {
		return core.Response{}, errors.New("pypi: render needs a base URL and a Withheld function")
	}
	base := strings.TrimSuffix(view.Base.String(), "/") + "/files/" + x.project + "/"
	if x.variant == variantJSON {
		return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {mediaJSON}},
			Body: x.appendJSON(view.Withheld, base)}, nil
	}
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {mediaHTML}},
		Body: x.appendHTML(view.Withheld, base)}, nil
}

func (x *index) appendJSON(withheld func(core.VersionRef) bool, base string) []byte {
	quotedBase, _ := jsontext.AppendQuote(nil, base)
	quotedBasePrefix := quotedBase[:len(quotedBase)-1]

	out := make([]byte, 0, len(x.files)*320+len(x.versions)*16+160)
	out = append(out, `{"meta":{"api-version":`...)
	out = quote(out, x.apiVersion)
	out = append(out, `},"name":`...)
	out = quote(out, x.project)
	if x.status != nil {
		out = append(out, `,"project-status":{"status":`...)
		out = quote(out, x.status.Status)
		if x.status.Reason != "" {
			out = append(out, `,"reason":`...)
			out = quote(out, x.status.Reason)
		}
		out = append(out, '}')
	}
	out = append(out, `,"versions":[`...)
	first := true
	for _, v := range x.versions {
		if withheld(core.VersionRef{Version: v}) {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = quote(out, v)
	}
	out = append(out, `],"files":[`...)
	first = true
	for i := range x.files {
		f := &x.files[i]
		if withheld(core.VersionRef{Version: f.release}) {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = append(out, `{"filename":`...)
		out = quote(out, f.name)
		out = append(out, `,"url":`...)
		if isSimpleURLSafe(f.name) {
			out = append(out, quotedBasePrefix...)
			out = append(out, f.name...)
			out = append(out, '"')
		} else {
			out = quote(out, base+url.PathEscape(f.name))
		}
		out = append(out, `,"hashes":{"sha256":"`...)
		out = hex.AppendEncode(out, f.sha256[:])
		out = append(out, `"}`...)
		if f.requiresPython != "" {
			out = append(out, `,"requires-python":`...)
			out = quote(out, f.requiresPython)
		}
		out = append(out, `,"yanked":`...)
		switch {
		case !f.isYanked:
			out = append(out, "false"...)
		case f.yanked == "":
			out = append(out, "true"...)
		default:
			out = quote(out, f.yanked)
		}
		if f.hasSize {
			out = append(out, `,"size":`...)
			out = strconv.AppendInt(out, f.size, 10)
		}
		if f.uploadTime != "" {
			out = append(out, `,"upload-time":`...)
			out = quote(out, f.uploadTime)
		}
		out = append(out, `,"core-metadata":`...)
		if !f.hasMeta {
			out = append(out, "false"...)
		} else {
			out = append(out, `{"sha256":"`...)
			out = hex.AppendEncode(out, f.metadata[:])
			out = append(out, `"}`...)
		}
		out = append(out, '}')
	}
	return append(out, "]}"...)
}

// isSimpleURLSafe reports whether s contains only RFC 3986 unreserved bytes (so url.PathEscape,
// JSON quoting, and HTML attribute escaping all leave s unchanged).
func isSimpleURLSafe(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			continue
		}
		return false
	}
	return true
}

// quote appends s as a JSON string. Every string here came from a parsed document, so it is
// valid UTF-8, and AppendQuote cannot fail.
func quote(out []byte, s string) []byte {
	out, _ = jsontext.AppendQuote(out, s)
	return out
}

func (x *index) appendHTML(withheld func(core.VersionRef) bool, base string) []byte {
	name := html.EscapeString(x.project)
	htmlBase := html.EscapeString(base)
	out := make([]byte, 0, len(x.files)*240+256)
	out = append(out, "<!DOCTYPE html>\n<html>\n  <head>\n    <meta name=\"pypi:repository-version\" content=\""...)
	out = append(out, html.EscapeString(x.apiVersion)...)
	out = append(out, "\">\n"...)
	if x.status != nil {
		out = append(out, "    <meta name=\"pypi:project-status\" content=\""...)
		out = append(out, html.EscapeString(x.status.Status)...)
		out = append(out, "\">\n"...)
		if x.status.Reason != "" {
			out = append(out, "    <meta name=\"pypi:project-status-reason\" content=\""...)
			out = append(out, html.EscapeString(x.status.Reason)...)
			out = append(out, "\">\n"...)
		}
	}
	out = append(out, "    <title>Links for "...)
	out = append(out, name...)
	out = append(out, "</title>\n  </head>\n  <body>\n    <h1>Links for "...)
	out = append(out, name...)
	out = append(out, "</h1>\n"...)
	for i := range x.files {
		f := &x.files[i]
		if withheld(core.VersionRef{Version: f.release}) {
			continue
		}
		out = append(out, "    <a href=\""...)
		if isSimpleURLSafe(f.name) {
			out = append(out, htmlBase...)
			out = append(out, f.name...)
		} else {
			out = append(out, html.EscapeString(base+url.PathEscape(f.name))...)
		}
		out = append(out, "#sha256="...)
		out = hex.AppendEncode(out, f.sha256[:])
		out = append(out, '"')
		if f.requiresPython != "" {
			out = append(out, " data-requires-python=\""...)
			out = append(out, html.EscapeString(f.requiresPython)...)
			out = append(out, '"')
		}
		if f.isYanked {
			out = append(out, " data-yanked=\""...)
			out = append(out, html.EscapeString(f.yanked)...)
			out = append(out, '"')
		}
		if f.hasMeta {
			out = append(out, " data-core-metadata=\"sha256="...)
			out = hex.AppendEncode(out, f.metadata[:])
			out = append(out, '"')
		}
		out = append(out, '>')
		if isSimpleURLSafe(f.name) {
			out = append(out, f.name...)
		} else {
			out = append(out, html.EscapeString(f.name)...)
		}
		out = append(out, "</a><br />\n"...)
	}
	return append(out, "  </body>\n</html>\n"...)
}
