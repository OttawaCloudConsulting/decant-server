// SPDX-License-Identifier: AGPL-3.0-or-later

package helm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

type Archive struct {
	Name, Version, Digest string
	Sources               []string
	Integrity             core.Integrity
}

type Index struct {
	Packages []adapter.PackageQuery
	Skipped  map[string]int
	Archives map[core.ArtifactKey]Archive
	doc      yaml.Node
	entries  *yaml.Node
}

// validChartName matches ^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$.
func validChartName(s string) bool {
	n := len(s)
	if n == 0 {
		return false
	}
	i := 0
	for {
		start := i
		for i < n && (('a' <= s[i] && s[i] <= 'z') || ('0' <= s[i] && s[i] <= '9')) {
			i++
		}
		if i == start {
			return false
		}
		if i == n {
			return true
		}
		switch s[i] {
		case '.':
			i++
		case '_':
			i++
			if i < n && s[i] == '_' {
				i++
			}
		case '-':
			for i < n && s[i] == '-' {
				i++
			}
		default:
			return false
		}
	}
}

// ParseIndex rewrites every usable release to one local path. Only an exact
// lookup of that path can supply the sources and digest for a download.
func ParseIndex(raw []byte, source func(string) (string, bool)) (*Index, error) {
	idx := &Index{Skipped: make(map[string]int)}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&idx.doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF || !validNode(&idx.doc, 0) {
		return nil, errors.New("helm: invalid index.yaml")
	}
	var apiVersion *yaml.Node
	root := idx.doc.Content[0]
	if root.Kind == yaml.MappingNode {
		for i := 0; i < len(root.Content); i += 2 {
			switch root.Content[i].Value {
			case "apiVersion":
				apiVersion = root.Content[i+1]
			case "entries":
				idx.entries = root.Content[i+1]
			}
		}
	}
	if scalar(apiVersion) != "v1" || idx.entries == nil || idx.entries.Kind != yaml.MappingNode {
		return nil, errors.New("helm: expected a v1 repository index")
	}
	entries := idx.entries.Content
	idx.Packages = make([]adapter.PackageQuery, 0, len(entries)/2)
	idx.Archives = make(map[core.ArtifactKey]Archive, len(entries))
	idx.entries.Content = entries[:0]
	for i := 0; i < len(entries); i += 2 {
		name, list := entries[i].Value, entries[i+1]
		if len(name) > 1024 || !validChartName(name) || list.Kind != yaml.SequenceNode {
			idx.Skipped["invalid_chart"]++
			continue
		}
		pkg := adapter.PackageQuery{
			Package:  core.PackageRef{Ecosystem: core.Helm, Name: name},
			Versions: make([]core.VersionRef, 0, len(list.Content)),
		}
		kept := list.Content[:0]
		for _, item := range list.Content {
			a, key, reason := archive(name, item, source)
			if reason != "" {
				idx.Skipped[reason]++
				continue
			}
			if _, duplicate := idx.Archives[key]; duplicate {
				idx.Skipped["duplicate"]++
				continue
			}
			idx.Archives[key] = a
			pkg.Versions = append(pkg.Versions, core.VersionRef{Version: a.Version})
			kept = append(kept, item)
		}
		if len(kept) > 0 {
			list.Content = kept
			idx.entries.Content = append(idx.entries.Content, entries[i], list)
			idx.Packages = append(idx.Packages, pkg)
		}
	}
	return idx, nil
}

func archive(name string, item *yaml.Node, source func(string) (string, bool)) (Archive, core.ArtifactKey, string) {
	if item.Kind != yaml.MappingNode {
		return Archive{}, "", "invalid_metadata"
	}
	var nameNode, versionNode, digestNode, urls *yaml.Node
	for i := 0; i < len(item.Content); i += 2 {
		switch item.Content[i].Value {
		case "name":
			nameNode = item.Content[i+1]
		case "version":
			versionNode = item.Content[i+1]
		case "digest":
			digestNode = item.Content[i+1]
		case "urls":
			urls = item.Content[i+1]
		}
	}
	version := scalar(versionNode)
	rawDigest := strings.TrimPrefix(scalar(digestNode), "sha256:")
	digest, sum, ok := parseSHA256Hex(rawDigest)
	if scalar(nameNode) != name || urls == nil || urls.Kind != yaml.SequenceNode || !ok {
		return Archive{}, "", "invalid_metadata"
	}
	if _, err := Tag(version); err != nil {
		return Archive{}, "", "invalid_version"
	}
	a := Archive{
		Name:      name,
		Version:   version,
		Digest:    "sha256:" + digest,
		Integrity: core.Integrity{Algorithm: core.SHA256, Digest: sum},
	}
	reason := "no_allowed_url"
	for _, u := range urls.Content {
		raw := scalar(u)
		if len(raw) == 0 || len(raw) > 8192 {
			continue
		}
		if strings.HasPrefix(raw, "oci://") {
			reason = "oci_url"
			continue
		}
		if path, ok := source(raw); ok {
			a.Sources = append(a.Sources, path)
			if len(a.Sources) == 8 {
				break
			}
		}
	}
	if len(a.Sources) == 0 {
		return Archive{}, "", reason
	}
	path := "charts/" + digest + "/" + name + "-" + version + ".tgz"
	urls.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: path}}
	return a, core.ArtifactKey(path), ""
}

func parseSHA256Hex(s string) (string, []byte, bool) {
	if len(s) != 64 {
		return "", nil, false
	}
	upper := false
	for i := 0; i < 64; i++ {
		c := s[i]
		if ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') {
			continue
		}
		if 'A' <= c && c <= 'F' {
			upper = true
			continue
		}
		return "", nil, false
	}
	if upper {
		s = strings.ToLower(s)
	}
	sum := make([]byte, 32)
	var tmp [64]byte
	copy(tmp[:], s)
	if _, err := hex.Decode(sum, tmp[:]); err != nil {
		return "", nil, false
	}
	return s, sum, true
}

// Render consumes the index, with one result per package in input order.
func (idx *Index) Render(results []core.PackageDecisions) ([]byte, error) {
	entries := idx.entries.Content
	idx.entries.Content = entries[:0]
	for i, pd := range results {
		list := entries[2*i+1]
		kept := list.Content[:0]
		for j, d := range pd.Decisions {
			if !d.Withhold() {
				kept = append(kept, list.Content[j])
			}
		}
		if len(kept) > 0 {
			list.Content = kept
			idx.entries.Content = append(idx.entries.Content, entries[2*i], list)
		}
	}
	return yaml.Marshal(&idx.doc)
}

func scalar(n *yaml.Node) string {
	if n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str" {
		return n.Value
	}
	return ""
}

// Helm converts YAML to JSON, then matches struct fields case-insensitively.
// Reject ambiguous keys and aliases before selecting or replacing any URLs.
func validNode(n *yaml.Node, depth int) bool {
	if depth > 64 || n.Kind == yaml.AliasNode || n.Anchor != "" {
		return false
	}
	if n.Kind == yaml.MappingNode {
		pairs := len(n.Content) / 2
		if pairs <= 16 {
			var keys [16]string
			for i := 0; i < pairs; i++ {
				k := scalar(n.Content[2*i])
				if k == "" {
					return false
				}
				for j := 0; j < i; j++ {
					if strings.EqualFold(keys[j], k) {
						return false
					}
				}
				keys[i] = k
			}
		} else {
			seen := make(map[string]struct{}, pairs)
			for i := 0; i < len(n.Content); i += 2 {
				k := canonicalKey(scalar(n.Content[i]))
				if k == "" {
					return false
				}
				if _, dup := seen[k]; dup {
					return false
				}
				seen[k] = struct{}{}
			}
		}
	}
	for _, child := range n.Content {
		if !validNode(child, depth+1) {
			return false
		}
	}
	return true
}

func canonicalKey(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 || ('A' <= c && c <= 'Z') {
			return strings.ToLower(strings.ToUpper(s))
		}
	}
	return s
}
