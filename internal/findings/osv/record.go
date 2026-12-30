// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// record is one OSV entry as it is stored. A defective record keeps only its id, its modified
// time when that parsed, its defect, and the package names it mentions in affected.
type record struct {
	id        string
	modified  time.Time
	withdrawn time.Time
	class     core.FindingClass
	severity  core.Severity
	summary   string
	aliases   []string
	affected  []affected
	defect    string
	// gone is set for a record that a poll found missing upstream. Nothing else is set.
	gone bool
}

type affected struct {
	pkg string
	set core.VersionSet
}

type osvRecord struct {
	ID        string   `json:"id"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Summary   string   `json:"summary"`
	Aliases   []string `json:"aliases"`
	Affected  []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	// DatabaseSpecific stays raw so that an unexpected shape in a field this package does not
	// read cannot make the record defective.
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type osvPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// parseRecord converts the OSV JSON b, served as the record named id, for the OSV ecosystem
// dir. Only affected entries for dir are kept, under their normalized names. A record that
// cannot be converted exactly comes back with defect set, never with a guessed range.
func parseRecord(b []byte, id, dir string) record {
	var j osvRecord
	if err := json.Unmarshal(b, &j); err != nil {
		return defective(b, id, dir, time.Time{}, "json: "+err.Error())
	}
	modified, err := time.Parse(time.RFC3339Nano, j.Modified)
	if err != nil {
		return defective(b, id, dir, time.Time{}, fmt.Sprintf("modified %q is not RFC 3339", j.Modified))
	}
	if j.ID != id {
		return defective(b, id, dir, modified, fmt.Sprintf("record id %q is served as %q", j.ID, id))
	}
	r := record{id: id, modified: modified, summary: j.Summary, aliases: j.Aliases, class: core.Vulnerability}
	if strings.HasPrefix(id, "MAL-") {
		r.class = core.Malware
	}
	r.severity = severity(j.DatabaseSpecific)
	if j.Withdrawn != "" {
		if r.withdrawn, err = time.Parse(time.RFC3339Nano, j.Withdrawn); err != nil {
			return defective(b, id, dir, modified, fmt.Sprintf("withdrawn %q is not RFC 3339", j.Withdrawn))
		}
		return r
	}
	eco := ecosystem(dir)
	sets := map[string]*core.VersionSet{}
	for _, a := range j.Affected {
		if !inEcosystem(a.Package.Ecosystem, dir) {
			continue
		}
		if a.Package.Name == "" {
			return defective(b, id, dir, modified, "affected package has no name")
		}
		name := eco.NormalizeName(a.Package.Name)
		set := sets[name]
		if set == nil {
			set = &core.VersionSet{}
			sets[name] = set
		}
		set.Exact = append(set.Exact, a.Versions...)
		for _, rg := range a.Ranges {
			switch rg.Type {
			case "GIT":
				continue
			case "SEMVER", "ECOSYSTEM":
			default:
				return defective(b, id, dir, modified, fmt.Sprintf("range type %q", rg.Type))
			}
			ranges, err := pairEvents(rg.Events)
			if err != nil {
				return defective(b, id, dir, modified, err.Error())
			}
			if eco == core.Go {
				for i := range ranges {
					ranges[i].Introduced = padGoBound(ranges[i].Introduced)
					ranges[i].Fixed = padGoBound(ranges[i].Fixed)
					ranges[i].LastAffected = padGoBound(ranges[i].LastAffected)
				}
			}
			set.Ranges = append(set.Ranges, ranges...)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(sets)) {
		if s := sets[name]; len(s.Exact) > 0 || len(s.Ranges) > 0 {
			r.affected = append(r.affected, affected{name, *s})
		}
	}
	return r
}

// pairEvents reads events as alternating introduced and fixed or last_affected events, with a
// final introduced allowed to stay open. Every range in the npm export has that shape. The OSV
// schema lets events come in any order and sorts them by version, so any other shape is refused
// rather than sorted with bounds that may not parse. OSV's introduced "0" means no lower bound.
func pairEvents(events []map[string]string) ([]core.VersionRange, error) {
	if len(events) == 0 {
		return nil, fmt.Errorf("range has no events")
	}
	var out []core.VersionRange
	var open *core.VersionRange
	for _, ev := range events {
		if len(ev) != 1 {
			return nil, fmt.Errorf("event %v does not hold exactly one key", ev)
		}
		for k, v := range ev {
			switch {
			case k == "introduced" && open == nil:
				if v == "0" {
					v = ""
				}
				open = &core.VersionRange{Introduced: v}
			case (k == "fixed" || k == "last_affected") && open != nil:
				if k == "fixed" {
					open.Fixed = v
				} else {
					open.LastAffected = v
				}
				out = append(out, *open)
				open = nil
			default:
				return nil, fmt.Errorf("event %s %q out of order", k, v)
			}
		}
	}
	if open != nil {
		out = append(out, *open)
	}
	return out, nil
}

// padGoBound pads a short Go range bound's numeric core with zeros to three components
// (e.g., "3.4" -> "3.4.0", "2.10-rc2" -> "2.10.0-rc2", "136" -> "136.0.0").
// Called after pairEvents turns OSV's "0" into an empty open lower bound.
// Malformed numeric parts (such as leading zeros like "1.07") are returned unchanged so
// vercmp reports them as unparseable rather than guessing.
func padGoBound(s string) string {
	if s == "" {
		return ""
	}
	v := s
	hasV := false
	if v[0] == 'v' {
		hasV = true
		v = v[1:]
	}
	end := len(v)
	for i := range len(v) {
		if v[i] == '-' || v[i] == '+' {
			end = i
			break
		}
	}
	num, rest := v[:end], v[end:]
	dots := strings.Count(num, ".")
	if dots > 1 {
		return s
	}
	for part := range strings.SplitSeq(num, ".") {
		if len(part) == 0 || (len(part) > 1 && part[0] == '0') {
			return s
		}
		for i := range len(part) {
			if part[i] < '0' || part[i] > '9' {
				return s
			}
		}
	}
	pad := ".0"
	if dots == 0 {
		pad = ".0.0"
	}
	if hasV {
		return "v" + num + pad + rest
	}
	return num + pad + rest
}

// defective keeps what a broken record still says: the normalized names of the packages it
// mentions, when a lenient decode finds them, so that Lookup can report those packages
// Unparseable.
func defective(b []byte, id, dir string, modified time.Time, why string) record {
	r := record{id: id, modified: modified, defect: why}
	var j struct {
		Affected []struct {
			Package osvPackage `json:"package"`
		} `json:"affected"`
	}
	if json.Unmarshal(b, &j) != nil {
		return r
	}
	eco := ecosystem(dir)
	var names []string
	for _, a := range j.Affected {
		if inEcosystem(a.Package.Ecosystem, dir) && a.Package.Name != "" {
			names = append(names, eco.NormalizeName(a.Package.Name))
		}
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		r.affected = append(r.affected, affected{pkg: n})
	}
	return r
}

// inEcosystem reports whether an affected package's ecosystem, such as "Maven" or
// "Maven:https://maven.google.com", is dir's. The OSV schema lets an ecosystem carry a suffix
// after a colon. A Maven advisory scoped to a repository other than Maven Central still applies
// here: decant's Maven packages may come from any upstream, and a block it should not have made
// is safer than an advisory dropped without a word.
func inEcosystem(eco, dir string) bool {
	suffix, ok := strings.CutPrefix(eco, dir)
	return ok && (suffix == "" || suffix[0] == ':')
}

// ecosystem returns the ecosystem whose OSV directory is dir.
func ecosystem(dir string) core.Ecosystem {
	for e, d := range dirs {
		if d == dir {
			return e
		}
	}
	return ""
}

// severity reads GitHub's database_specific.severity, which GHSA records carry. Every other
// record is Unrated.
func severity(raw json.RawMessage) core.Severity {
	var ds struct {
		Severity any `json:"severity"`
	}
	if json.Unmarshal(raw, &ds) != nil {
		return core.SeverityUnrated
	}
	s, _ := ds.Severity.(string)
	switch strings.ToUpper(s) {
	case "LOW":
		return core.SeverityLow
	case "MODERATE", "MEDIUM":
		return core.SeverityMedium
	case "HIGH":
		return core.SeverityHigh
	case "CRITICAL":
		return core.SeverityCritical
	}
	return core.SeverityUnrated
}

// setJSON is how osv_affected stores a VersionSet, in OSV's own words.
type setJSON struct {
	Exact  []string    `json:"versions,omitempty"`
	Ranges []rangeJSON `json:"ranges,omitempty"`
}

type rangeJSON struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

func encodeSet(s core.VersionSet) (string, error) {
	j := setJSON{Exact: s.Exact}
	for _, r := range s.Ranges {
		j.Ranges = append(j.Ranges, rangeJSON(r))
	}
	b, err := json.Marshal(j)
	return string(b), err
}

func decodeSet(s string) (core.VersionSet, error) {
	var j setJSON
	if err := json.Unmarshal([]byte(s), &j); err != nil {
		return core.VersionSet{}, err
	}
	set := core.VersionSet{Exact: j.Exact}
	if len(j.Ranges) > 0 {
		set.Ranges = make([]core.VersionRange, len(j.Ranges))
		for i, r := range j.Ranges {
			set.Ranges[i] = core.VersionRange(r)
		}
	}
	return set, nil
}

var classNames = map[core.FindingClass]string{core.Malware: "malware", core.Vulnerability: "vulnerability"}

var severityNames = map[core.Severity]string{
	core.SeverityUnrated:  "unrated",
	core.SeverityLow:      "low",
	core.SeverityMedium:   "medium",
	core.SeverityHigh:     "high",
	core.SeverityCritical: "critical",
}

func parseClass(name string) (core.FindingClass, bool) {
	switch name {
	case "malware":
		return core.Malware, true
	case "vulnerability":
		return core.Vulnerability, true
	}
	return 0, false
}

func parseSeverity(name string) (core.Severity, bool) {
	switch name {
	case "unrated":
		return core.SeverityUnrated, true
	case "low":
		return core.SeverityLow, true
	case "medium":
		return core.SeverityMedium, true
	case "high":
		return core.SeverityHigh, true
	case "critical":
		return core.SeverityCritical, true
	}
	return 0, false
}
