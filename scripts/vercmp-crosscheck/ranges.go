// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func runRanges(args []string) error {
	fs := flag.NewFlagSet("ranges", flag.ExitOnError)
	var of oracleFlags
	of.register(fs)
	doc := fs.String("doc", "", "the recorded document; default data/npm/full/renovate.json, or for pypi data/pypi/simple/<-package>.json")
	pkg := fs.String("package", "", "for pypi, the project whose recorded Simple page to read")
	out := fs.String("out", "", "file to write; default internal/vercmp/testdata/renovate-ranges.json or pypi-ranges.json")
	seed := fs.Uint64("seed", 3, "seed")
	_ = fs.Parse(args)
	eco, err := of.eco()
	if err != nil {
		return err
	}
	var vs []string
	switch eco {
	case core.NuGet:
		return fmt.Errorf("ranges: no NuGet benchmark reads ranges")
	case core.Maven:
		return fmt.Errorf("ranges: no Maven benchmark reads ranges")
	case core.PyPI:
		if *pkg == "" && *doc == "" {
			return fmt.Errorf("ranges -ecosystem pypi needs -package or -doc")
		}
		*doc = cmp.Or(*doc, "data/pypi/simple/"+*pkg+".json")
		*out = cmp.Or(*out, "internal/vercmp/testdata/pypi-ranges.json")
		b, err := os.ReadFile(*doc)
		if err != nil {
			return err
		}
		if vs, err = simpleVersions(b); err != nil {
			return err
		}
	default:
		*doc = cmp.Or(*doc, "data/npm/full/renovate.json")
		*out = cmp.Or(*out, "internal/vercmp/testdata/renovate-ranges.json")
		b, err := os.ReadFile(*doc)
		if err != nil {
			return err
		}
		var d struct {
			Versions map[string]json.RawMessage `json:"versions"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			return err
		}
		for v := range d.Versions {
			vs = append(vs, v)
		}
		slices.Sort(vs)
	}
	o := of.oracle()
	valid, _, err := o.valid(vs)
	if err != nil {
		return err
	}
	var good []string
	for i, s := range vs {
		if valid[i] {
			good = append(good, s)
		}
	}
	sorted, err := o.sort([][]string{good})
	if err != nil {
		return err
	}
	order := sorted[0]
	r := rand.New(rand.NewPCG(*seed, 4))
	sets := make([]core.VersionSet, 0, 50)
	for i := range 50 {
		a, b := r.IntN(len(order)), r.IntN(len(order))
		a, b = min(a, b), max(a, b)
		var vr core.VersionRange
		switch {
		case i < 20:
			vr.Fixed = order[b]
		case i < 40:
			vr.Introduced, vr.Fixed = order[a], order[b]
		default:
			vr.Introduced, vr.LastAffected = order[a], order[b]
		}
		sets = append(sets, core.VersionSet{Ranges: []core.VersionRange{vr}})
	}
	fmt.Printf("ranges: %d versions from %s, %d sets, seed %d -> %s\n", len(order), *doc, len(sets), *seed, *out)
	return writeJSON(*out, sets)
}
