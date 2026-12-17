// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"encoding/json/jsontext"
	"errors"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// Render copies the packument in document order. It drops withheld versions from "versions"
// and "time", re-points or drops dist-tags (see retarget), points every dist.tarball at
// view.Base, and sets "deprecated" to the warning text on warned versions, replacing any
// upstream deprecation message. Every other byte is copied from upstream.
func (x *index) Render(view adapter.View) (core.Response, error) {
	if view.Base == nil || view.Withheld == nil {
		return core.Response{}, errors.New("npm: render needs a base URL and a Withheld function")
	}
	// The quoted base without its closing quote. Each tarball appends its path and the quote.
	base, err := jsontext.AppendQuote(nil, strings.TrimSuffix(view.Base.String(), "/")+"/")
	if err != nil {
		return core.Response{}, err
	}
	base = base[:len(base)-1]

	n := len(x.versions)
	visible := make([]bool, n)
	var warnings []string
	var hasWarn []bool
	extraBytes := 0
	hiddenBytes := 0
	baseDelta := len(base) + len(x.relPrefix)
	for i := range n {
		v := &x.versions[i]
		ref := core.VersionRef{Version: v.v}
		if view.Withheld(ref) {
			hiddenBytes += v.value.end - v.key.start
			continue
		}
		visible[i] = true
		tarballLen := baseDelta + len(v.file) + 1
		if v.escapedFile != "" {
			tarballLen = baseDelta + len(v.escapedFile) + 1
		}
		if d := tarballLen - (v.tarball.end - v.tarball.start); d > 0 {
			extraBytes += d
		}
		if view.Warning != nil {
			if text, ok := view.Warning(ref); ok {
				if warnings == nil {
					warnings = make([]string, n)
					hasWarn = make([]bool, n)
				}
				warnings[i] = text
				hasWarn[i] = true
				// Account for ,"deprecated":"..." plus potential JSON escaping overhead.
				extraBytes += len(text) + 24
			}
		}
	}

	est := len(x.body) - hiddenBytes + extraBytes + 64
	if est < 64 {
		est = 64
	}
	out := make([]byte, 0, est)
	out = append(out, '{')
	first := true
	for _, m := range x.members {
		// npm can take a manifest from stagedVersions (--include-staged) or
		// policyRestrictions, whose versions and tarball URLs nothing here filters or
		// rewrites, so both are dropped.
		if m.name == "stagedVersions" || m.name == "policyRestrictions" {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		switch m.name {
		case "versions":
			out = x.appendVersions(append(x.appendSpan(out, m.key), ':'), visible, warnings, hasWarn, base)
		case "dist-tags":
			out = x.appendTags(append(x.appendSpan(out, m.key), ':'), visible)
		case "time":
			out = x.appendTimes(append(x.appendSpan(out, m.key), ':'), visible)
		default:
			out = append(out, x.body[m.key.start:m.end]...)
		}
	}
	out = append(out, '}')

	media := mediaFull
	if x.variant == variantAbbreviated {
		media = mediaAbbreviated
	}
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {media}}, Body: out}, nil
}

func (x *index) appendSpan(out []byte, s span) []byte { return append(out, x.body[s.start:s.end]...) }

func (x *index) appendVersions(out []byte, visible []bool, warnings []string, hasWarn []bool, base []byte) []byte {
	out = append(out, '{')
	first := true
	var lastText string
	var lastQuoted []byte
	for i := range x.versions {
		if !visible[i] {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		v := &x.versions[i]
		if hasWarn == nil || !hasWarn[i] {
			out = x.appendVersionPlain(out, v, base)
			continue
		}
		text := warnings[i]
		if text != lastText || lastQuoted == nil {
			lastText = text
			lastQuoted, _ = jsontext.AppendQuote(lastQuoted[:0], text)
		}
		out = x.appendVersionWarned(out, v, base, lastQuoted)
	}
	return append(out, '}')
}

func (x *index) appendTarball(out []byte, pos int, v *version, base []byte) ([]byte, int) {
	out = append(out, x.body[pos:v.tarball.start]...)
	out = append(out, base...)
	out = append(out, x.relPrefix...)
	if v.escapedFile != "" {
		out = append(out, v.escapedFile...)
	} else {
		out = append(out, v.file...)
	}
	out = append(out, '"')
	return out, v.tarball.end
}

func (x *index) appendDeprecated(out []byte, pos int, v *version, quotedText []byte) ([]byte, int) {
	at := v.deprecated
	if at.end == 0 {
		out = append(out, x.body[pos:v.value.end-1]...)
		out = append(out, `,"deprecated":`...)
		out = append(out, quotedText...)
		return out, v.value.end - 1
	}
	out = append(out, x.body[pos:at.start]...)
	out = append(out, quotedText...)
	return out, at.end
}

func (x *index) appendVersionPlain(out []byte, v *version, base []byte) []byte {
	out, pos := x.appendTarball(out, v.key.start, v, base)
	return append(out, x.body[pos:v.value.end]...)
}

// appendVersionWarned copies one "version": {...} member, replacing the dist.tarball string and
// the "deprecated" value or appending a new "deprecated" member before the closing brace.
func (x *index) appendVersionWarned(out []byte, v *version, base []byte, quotedText []byte) []byte {
	pos := v.key.start
	if v.deprecated.end != 0 && v.deprecated.start < v.tarball.start {
		out, pos = x.appendDeprecated(out, pos, v, quotedText)
		out, pos = x.appendTarball(out, pos, v, base)
	} else {
		out, pos = x.appendTarball(out, pos, v, base)
		out, pos = x.appendDeprecated(out, pos, v, quotedText)
	}
	return append(out, x.body[pos:v.value.end]...)
}

func (x *index) appendTags(out []byte, visible []bool) []byte {
	out = append(out, '{')
	first := true
	for _, t := range x.tags {
		target, ok := x.retarget(t, visible)
		if !ok {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = append(x.appendSpan(out, t.key), ':')
		out, _ = jsontext.AppendQuote(out, target)
	}
	return append(out, '}')
}

// retarget keeps a tag whose target is visible. A gone "latest" moves to the highest visible
// version below its old target that is not a prerelease. When the old target does not parse,
// "below" is undefined and latest is dropped, like every other tag whose target is gone.
// npm then installs the highest visible version itself.
func (x *index) retarget(t tag, visible []bool) (string, bool) {
	if i, ok := x.byVersion[t.target]; ok && visible[i] {
		return t.target, true
	}
	if t.name != "latest" {
		return "", false
	}
	c, _ := vercmp.For(core.NPM)
	old, err := c.Parse(t.target)
	if err != nil {
		return "", false
	}
	var best vercmp.Version
	for i, v := range x.versions {
		if !visible[i] || prerelease(v.v) {
			continue
		}
		pv, err := c.Parse(v.v)
		if err != nil || !less(pv, old) || (best != nil && !less(best, pv)) {
			continue
		}
		best = pv
	}
	if best == nil {
		return "", false
	}
	return best.String(), true
}

func less(a, b vercmp.Version) bool {
	c, err := a.Compare(b)
	return err == nil && c < 0
}

// prerelease reports a hyphen before any build metadata. It holds for strings that vercmp
// parses, where the hyphen can only start the prerelease.
func prerelease(v string) bool {
	main, _, _ := strings.Cut(v, "+")
	return strings.Contains(main, "-")
}

func (x *index) appendTimes(out []byte, visible []bool) []byte {
	out = append(out, '{')
	first := true
	for _, e := range x.times {
		var i int
		var ok bool
		if e.keySpan.end > 0 {
			i, ok = x.byVersion[string(x.body[e.keySpan.start:e.keySpan.end])]
		} else {
			i, ok = x.byVersion[e.keyStr]
		}
		if ok && !visible[i] {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = append(out, x.body[e.raw.start:e.raw.end]...)
	}
	return append(out, '}')
}
