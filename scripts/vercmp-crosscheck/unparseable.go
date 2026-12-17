// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const (
	causeDefective = "defective record"
	causeExact     = "listed version vercmp refuses"
	causeOpenRange = "range with no bound vercmp parses"
	causeRange     = "range with one bound vercmp refuses"
)

type unparseableReport struct {
	Packages     int                 `json:"packages"`
	EveryVersion map[string][]string `json:"every_version"`
	AnyVersion   map[string][]string `json:"any_version"`
}

// unparseablePackages applies findings/osv's rules from parseRecord, pairEvents and Lookup,
// which that package does not export: a defective record names every package it lists, and a
// version set that holds a range with no bounds matches every version.
func unparseablePackages(path, osvEcosystem string, c vercmp.Comparer) (unparseableReport, error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return unparseableReport{}, err
	}
	defer z.Close()
	type rec struct {
		ID        string `json:"id"`
		Modified  string `json:"modified"`
		Withdrawn string `json:"withdrawn"`
		Affected  []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Type   string              `json:"type"`
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
			Versions []string `json:"versions"`
		} `json:"affected"`
	}
	refused := func(s string) bool {
		_, err := c.Parse(s)
		return err != nil
	}
	causes := map[string]map[string]bool{}
	for _, f := range z.File {
		id, ok := strings.CutSuffix(f.Name, ".json")
		if !ok || strings.Contains(id, "/") {
			continue
		}
		if f.UncompressedSize64 > 8<<20 {
			return unparseableReport{}, fmt.Errorf("%s: over findings/osv's 8 MiB limit", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			return unparseableReport{}, err
		}
		var j rec
		err = json.NewDecoder(r).Decode(&j)
		r.Close()
		if err != nil {
			return unparseableReport{}, fmt.Errorf("%s: %w", f.Name, err)
		}
		_, badModified := time.Parse(time.RFC3339Nano, j.Modified)
		defective := badModified != nil || j.ID != id
		if !defective && j.Withdrawn != "" {
			if _, err := time.Parse(time.RFC3339Nano, j.Withdrawn); err == nil {
				continue
			}
			defective = true
		}
		sets := map[string]*core.VersionSet{}
		for _, a := range j.Affected {
			if a.Package.Ecosystem != osvEcosystem {
				continue
			}
			if a.Package.Name == "" {
				defective = true
				continue
			}
			set := sets[a.Package.Name]
			if set == nil {
				set = &core.VersionSet{}
				sets[a.Package.Name] = set
			}
			set.Exact = append(set.Exact, a.Versions...)
			for _, rg := range a.Ranges {
				switch rg.Type {
				case "GIT":
					continue
				case "SEMVER", "ECOSYSTEM":
				default:
					defective = true
				}
				ranges, ok := pairEvents(rg.Events)
				defective = defective || !ok
				set.Ranges = append(set.Ranges, ranges...)
			}
		}
		for pkg, set := range sets {
			cs := causes[pkg]
			if cs == nil {
				cs = map[string]bool{}
				causes[pkg] = cs
			}
			if defective {
				cs[causeDefective] = true
				continue
			}
			if slices.Contains(set.Ranges, core.VersionRange{}) {
				continue
			}
			if slices.ContainsFunc(set.Exact, refused) {
				cs[causeExact] = true
			}
			for _, r := range set.Ranges {
				var bounds, broken int
				for _, s := range []string{r.Introduced, r.Fixed, r.LastAffected} {
					if s != "" {
						bounds++
						if refused(s) {
							broken++
						}
					}
				}
				switch {
				case broken > 0 && broken == bounds:
					cs[causeOpenRange] = true
				case broken > 0:
					cs[causeRange] = true
				}
			}
		}
	}

	rep := unparseableReport{Packages: len(causes), EveryVersion: map[string][]string{}, AnyVersion: map[string][]string{}}
	for _, pkg := range slices.Sorted(maps.Keys(causes)) {
		cs := causes[pkg]
		if len(cs) == 0 {
			continue
		}
		key := strings.Join(slices.Sorted(maps.Keys(cs)), " + ")
		rep.AnyVersion[key] = append(rep.AnyVersion[key], pkg)
		if cs[causeDefective] || cs[causeExact] || cs[causeOpenRange] {
			rep.EveryVersion[key] = append(rep.EveryVersion[key], pkg)
		}
	}
	fmt.Printf("\nunparseable: of %d %s packages that non-withdrawn records name\n", rep.Packages, osvEcosystem)
	for _, part := range []struct {
		name string
		m    map[string][]string
	}{{"every version the advisory does not match is Unparseable", rep.EveryVersion}, {"some versions are Unparseable", rep.AnyVersion}} {
		total := 0
		for _, ps := range part.m {
			total += len(ps)
		}
		fmt.Printf("  %d packages: %s\n", total, part.name)
		for _, k := range slices.Sorted(maps.Keys(part.m)) {
			ps := part.m[k]
			fmt.Printf("    %4d  %s, e.g. %s\n", len(ps), k, strings.Join(ps[:min(len(ps), 8)], ", "))
		}
	}
	return rep, nil
}

func pairEvents(events []map[string]string) ([]core.VersionRange, bool) {
	if len(events) == 0 {
		return nil, false
	}
	var out []core.VersionRange
	var open *core.VersionRange
	for _, ev := range events {
		if len(ev) != 1 {
			return nil, false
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
				return nil, false
			}
		}
	}
	if open != nil {
		out = append(out, *open)
	}
	return out, true
}
