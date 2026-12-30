// SPDX-License-Identifier: AGPL-3.0-or-later

// Command oracle-go is the reference Go semver oracle using golang.org/x/mod/semver
// for scripts/vercmp-crosscheck.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"slices"

	"golang.org/x/mod/semver"
)

type request struct {
	Op       string     `json:"op"`
	Versions []string   `json:"versions"`
	Lists    [][]string `json:"lists"`
	Jobs     []job      `json:"jobs"`
}

type job struct {
	Set      versionSet `json:"set"`
	Versions []string   `json:"versions"`
}

type versionSet struct {
	All    bool           `json:"All"`
	Exact  []string       `json:"Exact"`
	Ranges []versionRange `json:"Ranges"`
}

type versionRange struct {
	Introduced   string `json:"Introduced"`
	Fixed        string `json:"Fixed"`
	LastAffected string `json:"LastAffected"`
}

type response struct {
	XMod    string     `json:"x_mod,omitempty"`
	Valid   []bool     `json:"valid,omitempty"`
	Ranks   []int      `json:"ranks,omitempty"`
	Lists   [][]string `json:"lists,omitempty"`
	Answers []string   `json:"answers,omitempty"`
}

func normalize(s string) string {
	if len(s) > 0 && s[0] >= '0' && s[0] <= '9' {
		return "v" + s
	}
	return s
}

func isValid(s string) bool {
	return semver.IsValid(normalize(s))
}

func cmpVer(a, b string) int {
	return semver.Compare(normalize(a), normalize(b))
}

func xModVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range bi.Deps {
			if dep.Path == "golang.org/x/mod" {
				return dep.Version
			}
		}
	}
	return "unknown"
}

func main() {
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	res := response{XMod: xModVersion()}
	switch req.Op {
	case "valid":
		res.Valid = make([]bool, len(req.Versions))
		for i, v := range req.Versions {
			res.Valid[i] = isValid(v)
		}
	case "order":
		type item struct {
			idx int
			v   string
		}
		items := make([]item, len(req.Versions))
		for i, v := range req.Versions {
			items[i] = item{i, v}
		}
		slices.SortFunc(items, func(a, b item) int {
			return cmpVer(a.v, b.v)
		})
		res.Ranks = make([]int, len(req.Versions))
		rank := 0
		for i, it := range items {
			if i > 0 && cmpVer(items[i-1].v, it.v) != 0 {
				rank++
			}
			res.Ranks[it.idx] = rank
		}
	case "sort":
		res.Lists = make([][]string, len(req.Lists))
		for i, list := range req.Lists {
			cp := slices.Clone(list)
			slices.SortFunc(cp, cmpVer)
			res.Lists[i] = cp
		}
	case "contains":
		res.Answers = make([]string, len(req.Jobs))
		for i, j := range req.Jobs {
			ans := make([]byte, len(j.Versions))
			for k, v := range j.Versions {
				ans[k] = evalContains(j.Set, v)
			}
			res.Answers[i] = string(ans)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown op %q\n", req.Op)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func evalContains(set versionSet, v string) byte {
	if set.All {
		return 'T'
	}
	if !isValid(v) {
		return 'E'
	}
	hadErr := false
	for _, ex := range set.Exact {
		if !isValid(ex) {
			hadErr = true
			continue
		}
		if cmpVer(v, ex) == 0 {
			return 'T'
		}
	}
	for _, rg := range set.Ranges {
		if rg.Fixed != "" && rg.LastAffected != "" {
			hadErr = true
			continue
		}
		unknown := false
		outside := false
		if rg.Introduced != "" {
			if !isValid(rg.Introduced) {
				unknown = true
			} else if cmpVer(v, rg.Introduced) < 0 {
				outside = true
			}
		}
		if !outside && rg.Fixed != "" {
			if !isValid(rg.Fixed) {
				unknown = true
			} else if cmpVer(v, rg.Fixed) >= 0 {
				outside = true
			}
		}
		if !outside && rg.LastAffected != "" {
			if !isValid(rg.LastAffected) {
				unknown = true
			} else if cmpVer(v, rg.LastAffected) > 0 {
				outside = true
			}
		}
		if outside {
			continue
		}
		if unknown {
			hadErr = true
			continue
		}
		return 'T'
	}
	if hadErr {
		return 'E'
	}
	return 'F'
}
