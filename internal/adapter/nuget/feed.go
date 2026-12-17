// SPDX-License-Identifier: AGPL-3.0-or-later

package nuget

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/adapter"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

// feedPageName is the feed's one page. dotnet caches a page under "vuln_data_<name>".
const feedPageName = "decant"

type serviceIndex struct {
	Version   string     `json:"version"`
	Resources []resource `json:"resources"`
}

type resource struct {
	ID   string `json:"@id"`
	Type string `json:"@type"`
}

// RenderPlumbing writes the service index. It names the flat container and decant's
// vulnerability feed, both under base, and nothing else: no registration or search resource, so
// "dotnet list package --vulnerable" fails while restore works, and no repository-signatures
// resource, whose URLs dotnet requires to be https.
func (Adapter) RenderPlumbing(_ adapter.Request, base *url.URL) core.Response {
	root := strings.TrimSuffix(base.String(), "/") + "/"
	body, _ := json.Marshal(serviceIndex{Version: "3.0.0", Resources: []resource{
		{ID: root + flatPrefix, Type: "PackageBaseAddress/3.0.0"},
		{ID: root + feedIndexPath, Type: "VulnerabilityInfo/6.7.0"},
	}})
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}
}

// FeedRequest accepts a stored version list, the one document per package that lists its
// versions, and maps it to the request Parse makes for that list. Registration and catalog
// leaves are refused.
func (a Adapter) FeedRequest(ref core.UpstreamRef) (adapter.Request, bool) {
	if len(ref.Header) > 0 {
		return adapter.Request{}, false
	}
	req, err := a.Parse(core.Inbound{Method: "GET", Path: ref.Path})
	if err != nil || req.Kind != adapter.Metadata || req.Upstream.Path != ref.Path {
		return adapter.Request{}, false
	}
	return req, true
}

// feedIndexEntry is one page in the vulnerability feed's index.
type feedIndexEntry struct {
	Name    string `json:"@name"`
	ID      string `json:"@id"`
	Updated string `json:"@updated"`
	Comment string `json:"comment,omitempty"`
}

// vulnerability is one entry of a page, under its package's lowercase id.
type vulnerability struct {
	URL      string `json:"url"`
	Severity int    `json:"severity"`
	Versions string `json:"versions"`
}

// severities is NuGet's severity scale: 0 low, 1 moderate, 2 high, 3 critical.
var severities = map[core.Severity]int{
	core.SeverityLow: 0, core.SeverityMedium: 1, core.SeverityHigh: 2, core.SeverityCritical: 3,
}

// severity maps s to NuGet's scale. An unrated finding is -1, NuGet's Unknown: dotnet 11.0.100
// prints it as NU1900, "a known unknown severity vulnerability", with the URL, and no
// NuGetAuditLevel hides it.
func severity(s core.Severity) int {
	if n, ok := severities[s]; ok {
		return n
	}
	return -1
}

// RenderFeed writes the feed's index, which names one page, or that page. The page lists each
// warned version under its package's lowercase id as the exact range "[<version>]", with its top
// finding's severity and osv.dev page. A package's entries are ordered by version, newest first,
// then by URL, as the VulnerabilityInfo resource asks. A page with no entries is "{}": dotnet
// 11.0.100 reads a page as an object and reports NU1900 for the "[]" that the documentation
// gives.
//
// "@updated" is the time of rendering, because the feed is decided anew on each request. dotnet
// requires the member and does not read it; it caches a page by "@name" alone.
func (Adapter) RenderFeed(req adapter.Request, feed adapter.Feed) (core.Response, error) {
	var doc any
	switch req.Variant {
	case variantFeedIndex:
		doc = []feedIndexEntry{{
			Name:    feedPageName,
			ID:      strings.TrimSuffix(feed.Base.String(), "/") + "/" + feedPagePath,
			Updated: time.Now().UTC().Format(time.RFC3339),
			Comment: "The versions decant warns this consumer about",
		}}
	case variantFeedPage:
		type entry struct {
			vulnerability
			version vercmp.Version
		}
		byID := map[string][]entry{}
		for _, e := range feed.Entries {
			if e.Explain == nil {
				return core.Response{}, fmt.Errorf("nuget: feed entry %s %s has no explain URL", e.Package.Name, e.Version.Version)
			}
			id := core.NuGet.NormalizeName(e.Package.Name)
			v, ok := canonical(e.Version.Version)
			if !ok {
				return core.Response{}, fmt.Errorf("nuget: feed entry %s has version %q, which NuGet does not parse", id, e.Version.Version)
			}
			pv, _ := comparer.Parse(v) // canonical parsed it
			byID[id] = append(byID[id], entry{vulnerability{URL: e.Explain.String(), Severity: severity(e.Severity), Versions: "[" + v + "]"}, pv})
		}
		page := make(map[string][]vulnerability, len(byID))
		for id, entries := range byID {
			slices.SortStableFunc(entries, func(a, b entry) int {
				c, _ := b.version.Compare(a.version)
				return cmp.Or(c, cmp.Compare(a.URL, b.URL))
			})
			for _, e := range entries {
				page[id] = append(page[id], e.vulnerability)
			}
		}
		doc = page
	default:
		return core.Response{}, fmt.Errorf("nuget: no feed document for variant %q", req.Variant)
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return core.Response{}, err
	}
	return core.Response{Status: 200, Header: map[string][]string{"Content-Type": {"application/json"}}, Body: body}, nil
}
