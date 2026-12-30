// SPDX-License-Identifier: AGPL-3.0-or-later

package rubygems

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type infoEntry struct {
	version  string
	platform string
	line     []byte // exact raw line bytes including any trailing '\n'
}

type infoIndex struct {
	gem      string
	raw      []byte
	header   []byte // bytes up to and including "---\n" (empty if input had no header separator)
	entries  []infoEntry
	versions []core.VersionRef
	files    map[core.ArtifactKey]adapter.Located
}

// Index reads /info/<gem> and parses every version/platform line and its SHA-256 checksum.
func (Adapter) Index(ctx context.Context, req adapter.Request, src adapter.MetadataSource) (adapter.Index, error) {
	doc, err := src.Read(ctx, req.Upstream)
	if err != nil {
		return nil, err
	}
	return parseInfo(req.Package.Name, doc.Body)
}

func parseInfo(gem string, body []byte) (*infoIndex, error) {
	idx := &infoIndex{
		gem:   gem,
		raw:   body,
		files: make(map[core.ArtifactKey]adapter.Located),
	}

	// Scan for header separator line "---" (matches Gem::CompactIndexClient::Parser#lines).
	pos := 0
	bodyStart := 0
	for pos < len(body) {
		nl := bytes.IndexByte(body[pos:], '\n')
		var lineEnd, nextPos int
		if nl >= 0 {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			lineEnd = len(body)
			nextPos = len(body)
		}
		line := trimCR(body[pos:lineEnd])
		if len(line) == 3 && line[0] == '-' && line[1] == '-' && line[2] == '-' {
			idx.header = body[:nextPos]
			bodyStart = nextPos
			break
		}
		pos = nextPos
	}

	seenVer := make(map[string]struct{})
	for pos = bodyStart; pos < len(body); {
		nl := bytes.IndexByte(body[pos:], '\n')
		var lineEnd, nextPos int
		if nl >= 0 {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		} else {
			lineEnd = len(body)
			nextPos = len(body)
		}
		rawLine := body[pos:nextPos]
		trimmed := trimCR(body[pos:lineEnd])
		pos = nextPos
		if len(trimmed) == 0 {
			continue
		}

		// Format: "<version>[-<platform>] [deps]|<reqs>"
		sp := bytes.IndexByte(trimmed, ' ')
		if sp <= 0 {
			return nil, fmt.Errorf("rubygems: malformed /info/%s line %q", gem, string(trimmed))
		}
		verPlat := string(trimmed[:sp])
		ver, plat, _ := strings.Cut(verPlat, "-")
		if ver == "" {
			return nil, fmt.Errorf("rubygems: empty version in /info/%s line %q", gem, string(trimmed))
		}
		rest := trimmed[sp+1:]

		idx.entries = append(idx.entries, infoEntry{
			version:  ver,
			platform: plat,
			line:     rawLine,
		})
		if _, ok := seenVer[ver]; !ok {
			seenVer[ver] = struct{}{}
			idx.versions = append(idx.versions, core.VersionRef{Version: ver})
		}

		// Extract SHA-256 checksum from "|checksum:<64 hex>,...".
		var integrity core.Integrity
		if pipe := bytes.IndexByte(rest, '|'); pipe >= 0 {
			if digest, ok := extractChecksum(rest[pipe+1:]); ok {
				integrity = core.Integrity{Algorithm: core.SHA256, Digest: digest}
			} else {
				integrity = core.Integrity{Algorithm: core.HashNone}
			}
		} else {
			integrity = core.Integrity{Algorithm: core.HashNone}
		}

		fileName := gemFileName(gem, ver, plat)
		key := core.ArtifactKey("gems/" + fileName)
		idx.files[key] = adapter.Located{
			Version:   core.VersionRef{Version: ver},
			Source:    core.UpstreamRef{Path: "gems/" + fileName},
			Integrity: integrity,
		}
	}

	return idx, nil
}

func (idx *infoIndex) Versions() []core.VersionRef {
	return idx.versions
}

func (idx *infoIndex) Locate(key core.ArtifactKey) (adapter.Located, bool) {
	loc, ok := idx.files[key]
	return loc, ok
}

// Render omits withheld versions while leaving allowed version lines completely unchanged.
// It never forwards upstream ETag, Digest, or Repr-Digest headers.
func (idx *infoIndex) Render(view adapter.View) (core.Response, error) {
	anyWithheld := false
	for _, v := range idx.versions {
		if view.Withheld != nil && view.Withheld(v) {
			anyWithheld = true
			break
		}
	}
	if !anyWithheld {
		// Re-emit canonical lines cleanly (preserving exact bytes of header + every entry).
		var size int
		size += len(idx.header)
		for i := range idx.entries {
			size += len(idx.entries[i].line)
		}
		if size == len(idx.raw) && len(idx.entries) > 0 {
			out := make([]byte, len(idx.raw))
			copy(out, idx.raw)
			return core.Response{
				Status: 200,
				Header: headerTextPlainUTF8,
				Body:   out,
			}, nil
		}
		out := make([]byte, 0, size)
		out = append(out, idx.header...)
		for i := range idx.entries {
			out = append(out, idx.entries[i].line...)
		}
		return core.Response{
			Status: 200,
			Header: headerTextPlainUTF8,
			Body:   out,
		}, nil
	}

	out := make([]byte, 0, len(idx.raw))
	out = append(out, idx.header...)
	for i := range idx.entries {
		e := &idx.entries[i]
		if view.Withheld(core.VersionRef{Version: e.version}) {
			continue
		}
		out = append(out, e.line...)
	}
	return core.Response{
		Status: 200,
		Header: headerTextPlainUTF8,
		Body:   out,
	}, nil
}

func gemFileName(gem, version, platform string) string {
	if platform == "" || platform == "ruby" {
		return gem + "-" + version + ".gem"
	}
	return gem + "-" + version + "-" + platform + ".gem"
}

func trimCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

func extractChecksum(reqs []byte) ([]byte, bool) {
	rem := reqs
	for len(rem) > 0 {
		var part []byte
		if comma := bytes.IndexByte(rem, ','); comma >= 0 {
			part, rem = rem[:comma], rem[comma+1:]
		} else {
			part, rem = rem, nil
		}
		if val, ok := bytes.CutPrefix(part, []byte("checksum:")); ok {
			if len(val) != sha256.Size*2 {
				return nil, false
			}
			dst := make([]byte, sha256.Size)
			if _, err := hex.Decode(dst, val); err != nil {
				return nil, false
			}
			return dst, true
		}
	}
	return nil, false
}
