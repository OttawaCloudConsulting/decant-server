// SPDX-License-Identifier: AGPL-3.0-or-later

// Package helm inventories images in a chart without rendering templates.
package helm

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// Coverage lists distinct references as written, including overridable defaults.
// A nonempty Missing lists the files for which coverage is incomplete.
type Coverage struct {
	Name, Version   string
	Images, Missing []string
}

const (
	maxCompressed = 16 << 20
	maxExpanded   = 32 << 20
	maxFile       = 1 << 20
	maxEntries    = 2048
	maxImages     = 256
)

type inventory struct {
	images, missing map[string]bool
}

// Analyze reads a single gzip member containing a single chart. It returns no
// partial inventory on a corrupt archive or a resource limit violation.
func Analyze(r io.Reader) (Coverage, error) {
	compressed := &io.LimitedReader{R: r, N: maxCompressed + 1}
	src := bufio.NewReader(compressed)
	gz, err := gzip.NewReader(src)
	if err != nil {
		return Coverage{}, fmt.Errorf("helm: gzip: %w", err)
	}
	defer gz.Close()
	gz.Multistream(false)
	data := &io.LimitedReader{R: gz, N: maxExpanded + 1}
	result, err := readChart(data)
	if err != nil {
		return Coverage{}, err
	}
	// Reading through gzip EOF checks its checksum. Only tar padding may follow.
	var padding [4096]byte
	for {
		n, err := data.Read(padding[:])
		if data.N == 0 || len(bytes.Trim(padding[:n], "\x00")) != 0 {
			return Coverage{}, errors.New("helm: corrupt or oversized chart")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return Coverage{}, fmt.Errorf("helm: gzip: %w", err)
		}
	}
	if _, err := src.Peek(1); err != io.EOF || compressed.N == 0 {
		return Coverage{}, errors.New("helm: oversized or trailing gzip data")
	}
	return result, nil
}

func readChart(data *io.LimitedReader) (Coverage, error) {
	tr := tar.NewReader(data)
	seen := make(map[string]bool)
	inv := inventory{make(map[string]bool), make(map[string]bool)}
	var result Coverage
	var root string
	var total int64
	for {
		before := data.N
		h, err := tr.Next()
		if err == io.EOF {
			// Next accepts EOF without the two terminal zero blocks. Each
			// entry's body has been consumed, leaving at most 511 bytes of padding.
			if before-data.N < 1024 {
				return Coverage{}, errors.New("helm: truncated tar archive")
			}
			break
		}
		if err != nil {
			return Coverage{}, fmt.Errorf("helm: tar: %w", err)
		}
		name := h.Name
		if h.Typeflag == tar.TypeDir {
			name = strings.TrimSuffix(name, "/")
		} else if h.Typeflag != tar.TypeReg {
			return Coverage{}, errors.New("helm: unsupported tar entry")
		}
		total += h.Size // Sparse entries can exceed their on-stream size.
		if len(seen) >= maxEntries || len(name) > 1024 || h.Size > maxFile || total > maxExpanded {
			return Coverage{}, errors.New("helm: chart entry limit exceeded")
		}
		dir, file, _ := strings.Cut(name, "/")
		if root == "" {
			root = dir
		}
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:\r\n") ||
			dir != root || seen[name] || (h.Typeflag == tar.TypeReg && file == "") {
			return Coverage{}, errors.New("helm: invalid or duplicate chart path")
		}
		seen[name] = true
		if h.Typeflag == tar.TypeDir {
			continue
		}
		body := make([]byte, h.Size)
		if _, err := io.ReadFull(tr, body); err != nil {
			return Coverage{}, fmt.Errorf("helm: read entry: %w", err)
		}
		if file == "Chart.yaml" {
			version, dependencies, err := metadata(body, root)
			if err != nil {
				return Coverage{}, err
			}
			result.Name, result.Version = root, version
			if dependencies {
				inv.missing[file] = true
			}
		} else {
			inv.inspect(file, body)
		}
		if len(inv.images) > maxImages {
			return Coverage{}, errors.New("helm: too many image references")
		}
	}
	if result.Name == "" {
		return Coverage{}, errors.New("helm: missing Chart.yaml")
	}
	result.Images = slices.Sorted(maps.Keys(inv.images))
	result.Missing = slices.Sorted(maps.Keys(inv.missing))
	return result, nil
}

var chartName = regexp.MustCompile(`^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*$`)

func metadata(body []byte, root string) (string, bool, error) {
	// Read nodes directly to avoid alias expansion and the decoder's quadratic
	// duplicate-key check when decoding untrusted mappings into structs.
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&doc) != nil || dec.Decode(new(yaml.Node)) != io.EOF ||
		len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return "", false, errors.New("helm: invalid Chart.yaml")
	}
	fields := make(map[string]*yaml.Node)
	items := doc.Content[0].Content
	for i := 0; i < len(items); i += 2 {
		key := items[i]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || fields[key.Value] != nil {
			return "", false, errors.New("helm: invalid or duplicate Chart.yaml key")
		}
		fields[key.Value] = items[i+1]
	}
	scalar := func(key string) string {
		if n := fields[key]; n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str" {
			return n.Value
		}
		return ""
	}
	api, version := scalar("apiVersion"), scalar("version")
	if scalar("name") != root || !chartName.MatchString(root) || (api != "v1" && api != "v2") || len(version) > 128 {
		return "", false, errors.New("helm: invalid chart identity")
	}
	c, _ := vercmp.For(core.Helm)
	if _, err := c.Parse(version); err != nil {
		return "", false, fmt.Errorf("helm: Chart.yaml: %w", err)
	}
	deps := fields["dependencies"]
	if deps != nil && deps.Kind != yaml.SequenceNode {
		return "", false, errors.New("helm: invalid dependencies")
	}
	return version, deps != nil && len(deps.Content) > 0, nil
}
