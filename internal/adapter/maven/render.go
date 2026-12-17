// SPDX-License-Identifier: AGPL-3.0-or-later

package maven

import (
	"bytes"
	"cmp"
	"crypto/sha1"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// Render drops each withheld version from <versions>. A <latest>, <release> or legacy <version>
// that names a withheld version is set to the newest visible listed version, by the Maven
// comparer, or dropped when no listed version is visible. Every other byte is upstream's, so a
// document with nothing withheld renders unchanged, and so does a group's plugin list. As
// maven-metadata.xml.sha1, Render answers the hex SHA-1 of the document it would serve.
// view.Warning is ignored: mvn has no warning channel.
func (m *metadata) Render(view adapter.View) (core.Response, error) {
	if view.Withheld == nil {
		return core.Response{}, errors.New("maven: render needs a Withheld function")
	}
	body := m.filter(func(v string) bool { return view.Withheld(core.VersionRef{Version: v}) })
	if m.sha1 {
		sum := sha1.Sum(body)
		return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"text/plain"}},
			Body: hex.AppendEncode(nil, sum[:])}, nil
	}
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"text/xml"}}, Body: body}, nil
}

// edit replaces the bytes in span with with.
type edit struct {
	span [2]int
	with []byte
}

func (m *metadata) filter(withheld func(string) bool) []byte {
	var edits []edit
	var visible []string
	for _, e := range m.listed {
		if withheld(e.version) {
			edits = append(edits, edit{span: e.whole})
			continue
		}
		visible = append(visible, e.version)
	}
	var (
		newestComputed bool
		newestEscaped  []byte
	)
	for _, e := range m.tags {
		if !withheld(e.version) {
			continue
		}
		if len(visible) == 0 {
			edits = append(edits, edit{span: e.whole})
			continue
		}
		if !newestComputed {
			newestComputed = true
			maven, _ := vercmp.For(core.Maven)
			var newest vercmp.Version
			for _, vs := range visible {
				// The Maven comparer parses every string.
				v, _ := maven.Parse(vs)
				if newest == nil {
					newest = v
				} else if c, _ := v.Compare(newest); c > 0 {
					newest = v
				}
			}
			var b bytes.Buffer
			xml.EscapeText(&b, []byte(newest.String()))
			newestEscaped = b.Bytes()
		}
		edits = append(edits, edit{span: e.text, with: newestEscaped})
	}
	if len(edits) == 0 {
		return m.raw
	}
	slices.SortFunc(edits, func(a, b edit) int { return cmp.Compare(a.span[0], b.span[0]) })
	out := make([]byte, 0, len(m.raw))
	at := 0
	for _, e := range edits {
		out = append(append(out, m.raw[at:e.span[0]]...), e.with...)
		at = e.span[1]
	}
	return append(out, m.raw[at:]...)
}
