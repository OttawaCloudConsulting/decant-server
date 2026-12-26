// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/url"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const (
	maxQueryPackages = 4096
	maxQueryVersions = 8192
)

var errInvalidQuery = errors.New("npm: invalid bulk advisory query")

// ParseAdvisoryQuery accepts one object mapping package names to arrays of exact
// versions. Limit the work while scanning, before allocating a policy query.
func (Adapter) ParseAdvisoryQuery(body []byte) ([]adapter.PackageQuery, error) {
	s := scanner{jsontext.NewDecoder(bytes.NewBuffer(body))}
	if _, err := s.open(); err != nil {
		return nil, errInvalidQuery
	}
	c, _ := vercmp.For(core.NPM)
	var packages []adapter.PackageQuery
	total := 0
	for s.d.PeekKind() != '}' {
		if len(packages) == maxQueryPackages {
			return nil, adapter.ErrQueryTooLarge
		}
		name, _, err := s.str()
		if err != nil || !validName(name) {
			return nil, errInvalidQuery
		}
		if tok, err := s.d.ReadToken(); err != nil || tok.Kind() != '[' {
			return nil, errInvalidQuery
		}
		q := adapter.PackageQuery{Package: core.PackageRef{Ecosystem: core.NPM, Name: name}}
		seen := map[string]bool{}
		for s.d.PeekKind() != ']' {
			total++
			if total > maxQueryVersions {
				return nil, adapter.ErrQueryTooLarge
			}
			v, _, err := s.str()
			if err != nil {
				return nil, errInvalidQuery
			}
			if _, err := c.Parse(v); err != nil {
				return nil, errInvalidQuery
			}
			if !seen[v] {
				seen[v] = true
				q.Versions = append(q.Versions, core.VersionRef{Version: v})
			}
		}
		if _, err := s.close(); err != nil || len(q.Versions) == 0 {
			return nil, errInvalidQuery
		}
		packages = append(packages, q)
	}
	if _, err := s.close(); err != nil {
		return nil, errInvalidQuery
	}
	if _, err := s.d.ReadToken(); err != io.EOF {
		return nil, errInvalidQuery
	}
	return packages, nil
}

type advisory struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Title    string `json:"title"`
	URL      string `json:"url"`
	Severity string `json:"severity"`
	Versions string `json:"vulnerable_versions"`
	Source   string `json:"source,omitzero"`
	warned   []string
}

var npmSeverity = map[core.Severity]string{
	core.SeverityUnrated: "info", core.SeverityLow: "low", core.SeverityMedium: "moderate",
	core.SeverityHigh: "high", core.SeverityCritical: "critical",
}

// title carries the advisory's credit, because npm audit's text report shows the
// title and URL but not the source field.
func title(f core.Finding) string {
	t := cmp.Or(f.Summary, f.ID)
	if f.Source != "" {
		t += " (source: " + f.Source + ")"
	}
	return t
}

// RenderAdvisoryQuery reports the same findings as the packument warning. Use
// the exact warned versions for each ID: an advisory's original range can also
// include versions this consumer has an exception for.
func (Adapter) RenderAdvisoryQuery(results []core.PackageDecisions) (core.Response, error) {
	doc := map[string][]*advisory{}
	for _, pd := range results {
		name := pd.Package.Name
		byID := map[string]*advisory{}
		for _, d := range pd.Decisions {
			if d.Effect != core.EffectWarn {
				continue
			}
			for _, f := range d.Findings {
				a := byID[f.ID]
				if a == nil {
					a = &advisory{
						ID: f.ID, Name: name, Title: title(f),
						URL:      cmp.Or(f.URL, "https://osv.dev/vulnerability/"+url.PathEscape(f.ID)),
						Severity: npmSeverity[f.Severity], Source: f.Source,
					}
					byID[f.ID] = a
					doc[name] = append(doc[name], a)
				}
				a.warned = append(a.warned, d.Version.Version)
			}
		}
		for _, a := range byID {
			a.Versions = strings.Join(a.warned, " || ")
		}
	}
	body, err := json.Marshal(doc)
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {mediaFull}}, Body: body}, err
}
