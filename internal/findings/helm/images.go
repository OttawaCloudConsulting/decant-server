// SPDX-License-Identifier: AGPL-3.0-or-later

package helm

import (
	"bytes"
	"io"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Keep only literal image names. The registry resolver handles familiar names,
// implicit tags and the final registry-specific validation.
var imageRef = regexp.MustCompile(`^(?:[a-z0-9.-]+:[0-9]+/)?[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$`)

func (inv *inventory) inspect(file string, body []byte) {
	name := file
	for strings.HasPrefix(name, "charts/") {
		// A vendored chart may be disabled, aliased or overridden by its
		// parent. Inspect unpacked defaults, but never recursively inflate.
		inv.missing[file] = true
		_, name, _ = strings.Cut(strings.TrimPrefix(name, "charts/"), "/")
	}
	if name == "requirements.yaml" {
		inv.missing[file] = true
	}
	values := name == "values.yaml"
	if !values && !strings.HasPrefix(name, "templates/") && !strings.HasPrefix(name, "crds/") {
		return
	}
	dynamic := bytes.Contains(body, []byte("{{"))
	if dynamic {
		inv.missing[file] = true
	}
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if err == io.EOF {
			return
		}
		if err != nil {
			inv.missing[file] = true
			// Go template directives often break YAML syntax. Retain simple
			// literal fields alongside them without evaluating any actions.
			if dynamic {
				for line := range bytes.Lines(body) {
					if m := literalImage.FindSubmatch(bytes.TrimSpace(line)); m != nil {
						inv.record(file, string(m[1]))
					}
				}
			}
			return
		}
		inv.walk(file, &doc, values, 0)
	}
}

var literalImage = regexp.MustCompile(`^\s*(?:-\s+)?["']?image["']?\s*:\s*["']?([^\s"']+)["']?\s*(?:#.*)?$`)

func (inv *inventory) walk(file string, n *yaml.Node, values bool, depth int) {
	if depth > 100 || n.Kind == yaml.AliasNode {
		inv.missing[file] = true
		return
	}
	if n.Kind != yaml.MappingNode {
		for _, child := range n.Content {
			inv.walk(file, child, values, depth+1)
		}
		return
	}
	seen := make(map[string]bool)
	for i := 0; i < len(n.Content); i += 2 {
		key, value := n.Content[i], n.Content[i+1]
		// A key with an explicit tag other than !!str, such as !!binary, decodes to something
		// other than its text, so a key that reads as anything may be image. Implicit tags,
		// such as an unquoted 1 or true, carry no TaggedStyle and are not flagged.
		tagged := key.Style&yaml.TaggedStyle != 0 && key.ShortTag() != "!!str"
		if key.Kind != yaml.ScalarNode || key.Value == "<<" || seen[key.Value] || tagged {
			inv.missing[file] = true
		}
		seen[key.Value] = true
		if strings.EqualFold(key.Value, "image") {
			if values {
				inv.missing[file] = true
			}
			switch {
			case value.Kind == yaml.ScalarNode && value.ShortTag() == "!!str":
				inv.record(file, value.Value)
			case values && value.Kind == yaml.MappingNode:
				inv.record(file, defaultImage(value))
			default:
				inv.missing[file] = true
			}
		}
		inv.walk(file, value, values, depth+1)
	}
}

func (inv *inventory) record(file, ref string) {
	if len(ref) > 512 || !imageRef.MatchString(ref) {
		inv.missing[file] = true
		return
	}
	if len(inv.images) <= maxImages {
		inv.images[ref] = true
	}
}

// defaultImage recognizes the common image.{registry,repository,tag,digest}
// values convention. An empty tag often falls back to .Chart.AppVersion.
func defaultImage(n *yaml.Node) string {
	var registry, repo, tag, digest string
	for i := 0; i < len(n.Content); i += 2 {
		key, v := n.Content[i].Value, n.Content[i+1]
		if v.Kind != yaml.ScalarNode || v.ShortTag() == "!!null" {
			continue
		}
		switch key {
		case "registry":
			registry = v.Value
		case "repository":
			repo = v.Value
		case "tag":
			tag = v.Value
		case "digest":
			digest = v.Value
		}
	}
	if repo == "" || (tag == "" && digest == "") {
		return ""
	}
	if registry != "" {
		repo = registry + "/" + repo
	}
	if digest != "" {
		return repo + "@" + digest
	}
	return repo + ":" + tag
}
