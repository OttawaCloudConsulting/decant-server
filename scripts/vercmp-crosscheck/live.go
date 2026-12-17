// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

type profile struct {
	osvEcosystem string
	kinds        []string
	sample       map[string]int
	weight       map[string]int
	zip          string
	registry     string
	report       string
	versions     func(dir string, names []string) (sorted map[string][]string, httpStatus map[string]int, err error)
}

var profiles = map[core.Ecosystem]profile{
	core.NPM: {
		osvEcosystem: "npm",
		kinds:        []string{"GHSA", "MAL"},
		sample:       map[string]int{"GHSA": 1500, "MAL": 500},
		weight:       map[string]int{"GHSA": 3, "MAL": 1},
		zip:          "data/osv/npm-all.zip",
		registry:     "data/npm/abbreviated",
		report:       "data/vercmp-crosscheck/report.json",
		versions:     recordPackuments,
	},
	core.PyPI: {
		osvEcosystem: "PyPI",
		kinds:        []string{"GHSA", "PYSEC", "MAL"},
		sample:       map[string]int{"GHSA": 600, "PYSEC": 600, "MAL": 500},
		weight:       map[string]int{"GHSA": 2, "PYSEC": 2, "MAL": 1},
		zip:          "data/osv/pypi-all.zip",
		registry:     "data/pypi/simple",
		report:       "data/vercmp-crosscheck/pypi-report.json",
		versions:     recordSimplePages,
	},
}

func osvZipURL(osvEcosystem string) string {
	return "https://osv-vulnerabilities.storage.googleapis.com/" + osvEcosystem + "/all.zip"
}

// entry is one npm affected[] element of one OSV record: one advisory row for one package.
type entry struct {
	Kind    string          `json:"kind"`
	ID      string          `json:"id"`
	Package string          `json:"package"`
	Set     core.VersionSet `json:"set"`
}

type osvRecord struct {
	ID        string `json:"id"`
	Withdrawn string `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
}

type export struct {
	entries  []entry
	bounds   []string       // every bound and listed version in every npm entry
	counts   map[string]int // what the conversion kept and skipped, by record kind
	zipSHA   string
	zipBytes int64
}

type disagreement struct {
	Entry   entry             `json:"entry"`
	Version string            `json:"version"`
	Oracle  string            `json:"oracle"`
	Got     map[string]string `json:"got"`
}

// sampleHead and sampleRecord are the layout of internal/vercmp/testdata/osv-sample.json and
// pypi-osv-sample.json.
type sampleHead struct {
	Semver    string `json:"semver,omitempty"`
	Packaging string `json:"packaging,omitempty"`
	Source    string `json:"source"`
	Seed      uint64 `json:"seed"`
}

type sampleRecord struct {
	ID      string          `json:"id"`
	Package string          `json:"package"`
	Set     core.VersionSet `json:"set"`
	Cases   [][2]string     `json:"cases"`
}

type liveOptions struct {
	oracleFlags
	zip, registry, sampleOut, report string
	seed                             uint64
	ghsa, pysec, mal, sampleN        int
}

func liveFlags(o *liveOptions) *flag.FlagSet {
	fs := flag.NewFlagSet("live", flag.ExitOnError)
	o.oracleFlags.register(fs)
	fs.StringVar(&o.zip, "zip", "", "the OSV export; downloaded when absent; default data/osv/<ecosystem>-all.zip")
	fs.StringVar(&o.registry, "registry", "", "where registry documents are recorded; default data/npm/abbreviated, data/pypi/simple or data/nuget/flatcontainer")
	fs.Uint64Var(&o.seed, "seed", 3, "sampling seed")
	fs.IntVar(&o.ghsa, "ghsa", -1, "packages to sample from GHSA- records; default 1500 for npm, 600 for pypi")
	fs.IntVar(&o.pysec, "pysec", -1, "packages to sample from PYSEC- records; default 600 for pypi")
	fs.IntVar(&o.mal, "mal", -1, "packages to sample from MAL- records; default 500")
	fs.StringVar(&o.sampleOut, "sample-out", "", "write the unit-test sample of OSV records here")
	fs.IntVar(&o.sampleN, "sample-records", 200, "records in the unit-test sample")
	fs.StringVar(&o.report, "report", "", "full report with every disagreement; default under data/vercmp-crosscheck")
	return fs
}

// liveSummary holds what the pass criteria read: pairs per record kind, and disagreements
// with the oracle per candidate for Contains (by kind), Parse validity and version order.
type liveSummary struct {
	Pairs         map[string]int
	Contains      map[string]map[string]int
	Validity      map[string]int
	Sort          map[string]int
	ErrorEntries  int
	SampleRecords int
}

func runLive(args []string) error {
	var o liveOptions
	_ = liveFlags(&o).Parse(args)
	if o.ecosystem == string(core.NuGet) {
		_, err := liveNuGet(o)
		return err
	}
	if o.ecosystem == string(core.Maven) {
		_, err := liveMaven(o)
		return err
	}
	_, err := live(o)
	return err
}

func live(opt liveOptions) (liveSummary, error) {
	sum := liveSummary{Pairs: map[string]int{}, Contains: map[string]map[string]int{}, Validity: map[string]int{}, Sort: map[string]int{}}
	eco, err := opt.eco()
	if err != nil {
		return sum, err
	}
	pr := profiles[eco]
	o := opt.oracle()
	opt.zip = cmp.Or(opt.zip, pr.zip)
	opt.registry = cmp.Or(opt.registry, pr.registry)
	opt.report = cmp.Or(opt.report, pr.report)
	pr.sample = maps.Clone(pr.sample)
	for kind, n := range map[string]int{"GHSA": opt.ghsa, "PYSEC": opt.pysec, "MAL": opt.mal} {
		if n >= 0 && pr.sample[kind] > 0 {
			pr.sample[kind] = n
		}
	}
	start := time.Now()
	_, library, err := o.valid([]string{})
	if err == nil {
		err = checkOracle(eco, library)
	}
	if err != nil {
		return sum, err
	}
	fmt.Println("oracle:", library)

	if _, err := os.Stat(opt.zip); errors.Is(err, os.ErrNotExist) {
		fmt.Println("downloading", osvZipURL(pr.osvEcosystem))
		if err := fetchFile(osvZipURL(pr.osvEcosystem), opt.zip); err != nil {
			return sum, err
		}
	}
	ex, err := readExport(opt.zip, pr.osvEcosystem, pr.kinds)
	if err != nil {
		return sum, err
	}
	fmt.Printf("all.zip: %d bytes, sha256 %s, %d %s entries\n", ex.zipBytes, ex.zipSHA, len(ex.entries), pr.osvEcosystem)
	printCounts(ex.counts)

	sampled := map[string][]string{}
	var names []string
	for i, kind := range pr.kinds {
		sampled[kind] = samplePackages(ex.entries, kind, pr.sample[kind], opt.seed, uint64(i+1))
		names = append(names, sampled[kind]...)
	}
	versions, statuses, err := pr.versions(opt.registry, names)
	if err != nil {
		return sum, err
	}
	for _, kind := range pr.kinds {
		var served, empty int
		for _, p := range sampled[kind] {
			switch {
			case statuses[p] != http.StatusOK:
			case len(versions[p]) == 0:
				empty++
			default:
				served++
			}
		}
		fmt.Printf("%s seed %d: %d packages sampled, %d served with versions, %d served without versions, %d not served\n",
			kind, opt.seed, len(sampled[kind]), served, empty, len(sampled[kind])-served-empty)
	}

	var jobs []oracleJob
	var jobEntries []entry
	for _, kind := range pr.kinds {
		in := map[string]bool{}
		for _, p := range sampled[kind] {
			in[p] = true
		}
		for _, e := range ex.entries {
			if e.Kind == kind && in[e.Package] && len(versions[e.Package]) > 0 {
				jobs = append(jobs, oracleJob{Set: e.Set, Versions: versions[e.Package]})
				jobEntries = append(jobEntries, e)
			}
		}
	}
	want, err := o.contains(jobs)
	if err != nil {
		return sum, err
	}

	cands := candidates(eco)
	byAnswer := map[string]int{}
	var dis []disagreement
	errorEntries := map[string]int{}
	for _, c := range cands {
		sum.Contains[c.name] = map[string]int{}
	}
	for j, job := range jobs {
		e := jobEntries[j]
		sum.Pairs[e.Kind] += len(job.Versions)
		for k, v := range job.Versions {
			w := string(want[j][k])
			byAnswer[e.Kind+" "+w]++
			if w == "E" {
				errorEntries[fmt.Sprintf("%s %s %+v", e.ID, e.Package, e.Set)]++
			}
			got := map[string]string{}
			for _, c := range cands {
				g := string(answer(vercmp.Contains(c.c, e.Set, v)))
				got[c.name] = g
				if g != w {
					sum.Contains[c.name][e.Kind]++
				}
			}
			for _, g := range got {
				if g != w {
					dis = append(dis, disagreement{Entry: e, Version: v, Oracle: w, Got: got})
					break
				}
			}
		}
	}
	fmt.Println()
	for _, kind := range pr.kinds {
		fmt.Printf("%s: %d entries, %d (entry, version) pairs: %d T, %d F, %d E by the oracle\n", kind,
			countKind(jobEntries, kind), sum.Pairs[kind], byAnswer[kind+" T"], byAnswer[kind+" F"], byAnswer[kind+" E"])
		for _, c := range cands {
			fmt.Printf("  %s: %d disagreements\n", c.name, sum.Contains[c.name][kind])
		}
	}
	for i, d := range dis {
		if i == 40 {
			fmt.Printf("  ... %d more in %s\n", len(dis)-i, opt.report)
			break
		}
		fmt.Printf("  %s %s %q: oracle %s, got %v, set %+v\n", d.Entry.ID, d.Entry.Package, d.Version, d.Oracle, d.Got, d.Entry.Set)
	}
	sum.ErrorEntries = len(errorEntries)
	fmt.Printf("E answers come from %d entries; each holds a bound or version that the oracle rejects:\n", len(errorEntries))
	for _, k := range slices.Sorted(maps.Keys(errorEntries)) {
		fmt.Printf("  %5d pairs  %s\n", errorEntries[k], k)
	}

	validity, err := checkValidity(o, cands, versions, ex.bounds)
	if err != nil {
		return sum, err
	}
	for _, c := range cands {
		sum.Validity[c.name] = len(validity.Wrong[c.name])
	}
	sortDis, err := checkSort(o, cands, versions)
	if err != nil {
		return sum, err
	}
	for name, d := range sortDis.Different {
		sum.Sort[name] = len(d)
	}

	unparseable, err := unparseablePackages(opt.zip, pr.osvEcosystem, cands[0].c)
	if err != nil {
		return sum, err
	}

	if opt.sampleOut != "" {
		n, err := writeSample(o, opt.sampleOut, pr, opt.seed, opt.sampleN, jobs, jobEntries, want, ex.zipSHA)
		if err != nil {
			return sum, err
		}
		sum.SampleRecords = n
	}
	fmt.Printf("\nelapsed %s\n", time.Since(start).Round(time.Second))
	return sum, writeJSON(opt.report, map[string]any{
		"zip_sha256":    ex.zipSHA,
		"seed":          opt.seed,
		"sampled":       sampled,
		"pairs":         sum.Pairs,
		"answers":       byAnswer,
		"disagreements": dis,
		"error_entries": errorEntries,
		"validity":      validity,
		"sort":          sortDis,
		"unparseable":   unparseable,
	})
}

func readExport(path, osvEcosystem string, kinds []string) (export, error) {
	ex := export{counts: map[string]int{}}
	b, err := os.ReadFile(path)
	if err != nil {
		return ex, err
	}
	sum := sha256.Sum256(b)
	ex.zipSHA, ex.zipBytes = hex.EncodeToString(sum[:]), int64(len(b))
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return ex, err
	}
	seen := map[string]bool{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return ex, err
		}
		var rec osvRecord
		err = json.NewDecoder(r).Decode(&rec)
		r.Close()
		if err != nil {
			return ex, fmt.Errorf("%s: %w", f.Name, err)
		}
		kind := recordKind(rec.ID, kinds)
		ex.counts[kind+" records"]++
		if rec.Withdrawn != "" {
			ex.counts[kind+" withdrawn, skipped"]++
			continue
		}
		for _, a := range rec.Affected {
			if a.Package.Ecosystem != osvEcosystem {
				ex.counts[kind+" non-"+osvEcosystem+" affected entries, skipped"]++
				continue
			}
			set := core.VersionSet{Exact: a.Versions}
			for _, r := range a.Ranges {
				if r.Type != "SEMVER" && r.Type != "ECOSYSTEM" {
					ex.counts[kind+" "+r.Type+" ranges, skipped"]++
					continue
				}
				ex.counts[kind+" "+r.Type+" ranges"]++
				var open *core.VersionRange
				for _, ev := range r.Events {
					switch {
					case ev.Introduced != "":
						if open != nil {
							ex.counts[kind+" introduced while a range is open"]++
							set.Ranges = append(set.Ranges, *open)
						}
						lo := ev.Introduced
						if lo == "0" {
							lo = ""
						}
						open = &core.VersionRange{Introduced: lo}
					case ev.Fixed != "" || ev.LastAffected != "":
						if open == nil {
							ex.counts[kind+" fixed or last_affected without introduced, skipped"]++
							continue
						}
						open.Fixed, open.LastAffected = ev.Fixed, ev.LastAffected
						set.Ranges = append(set.Ranges, *open)
						open = nil
					case ev.Limit != "":
						ex.counts[kind+" limit events, skipped"]++
					}
				}
				if open != nil {
					set.Ranges = append(set.Ranges, *open)
				}
			}
			for _, r := range set.Ranges {
				for _, s := range []string{r.Introduced, r.Fixed, r.LastAffected} {
					if s != "" && !seen[s] {
						seen[s] = true
						ex.bounds = append(ex.bounds, s)
					}
				}
			}
			for _, s := range set.Exact {
				if !seen[s] {
					seen[s] = true
					ex.bounds = append(ex.bounds, s)
				}
			}
			if len(set.Ranges) == 0 && len(set.Exact) == 0 {
				ex.counts[kind+" "+osvEcosystem+" entries with no ranges or versions, skipped"]++
				continue
			}
			ex.counts[kind+" "+osvEcosystem+" entries"]++
			ex.entries = append(ex.entries, entry{Kind: kind, ID: rec.ID, Package: a.Package.Name, Set: set})
		}
	}
	return ex, nil
}

func recordKind(id string, kinds []string) string {
	kind, _, _ := strings.Cut(id, "-")
	if !slices.Contains(kinds, kind) {
		return "other"
	}
	return kind
}

func printCounts(counts map[string]int) {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Printf("  %-55s %d\n", k, counts[k])
	}
}

// samplePackages shuffles the sorted distinct package names of one record kind with a fixed
// seed and takes the first n.
func samplePackages(entries []entry, kind string, n int, seed, stream uint64) []string {
	var names []string
	for _, e := range entries {
		if e.Kind == kind {
			names = append(names, e.Package)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	r := rand.New(rand.NewPCG(seed, stream))
	r.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	return names[:min(n, len(names))]
}

// recordPackuments runs scripts/record-npm-fixtures for the names and reads the versions of
// every packument it recorded, sorted by string.
func recordPackuments(dir string, names []string) (map[string][]string, map[string]int, error) {
	cmd := exec.Command("go", "run", "./scripts/record-npm-fixtures", "-abbreviated", "-out", dir)
	cmd.Stdin = strings.NewReader(strings.Join(names, "\n"))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("record-npm-fixtures: %w", err)
	}
	versions := map[string][]string{}
	statuses := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 3 {
			return nil, nil, fmt.Errorf("record-npm-fixtures: bad line %q", sc.Text())
		}
		status, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, nil, err
		}
		statuses[f[0]] = status
		if status != http.StatusOK {
			continue
		}
		b, err := os.ReadFile(f[2])
		if err != nil {
			return nil, nil, err
		}
		var doc struct {
			Versions map[string]json.RawMessage `json:"versions"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f[2], err)
		}
		vs := make([]string, 0, len(doc.Versions))
		for v := range doc.Versions {
			vs = append(vs, v)
		}
		slices.Sort(vs)
		versions[f[0]] = vs
	}
	return versions, statuses, sc.Err()
}

type validityReport struct {
	Strings int                 `json:"strings"`
	Invalid int                 `json:"invalid"`
	Wrong   map[string][]string `json:"wrong"`
}

// checkValidity compares Parse with the oracle's validity on every registry version and every
// bound in the export.
func checkValidity(o oracle, cands []candidate, versions map[string][]string, bounds []string) (validityReport, error) {
	all := slices.Clone(bounds)
	for _, vs := range versions {
		all = append(all, vs...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	valid, _, err := o.valid(all)
	if err != nil {
		return validityReport{}, err
	}
	rep := validityReport{Strings: len(all), Wrong: map[string][]string{}}
	var invalid []string
	for i, s := range all {
		if !valid[i] {
			rep.Invalid++
			invalid = append(invalid, s)
		}
		for _, c := range cands {
			if _, err := c.c.Parse(s); (err == nil) != valid[i] {
				rep.Wrong[c.name] = append(rep.Wrong[c.name], s)
			}
		}
	}
	fmt.Printf("\nvalidity: %d distinct strings (registry versions and export bounds), %d invalid by the oracle: %q\n", len(all), rep.Invalid, invalid)
	names := slices.Sorted(func(yield func(string) bool) {
		for n := range rep.Wrong {
			if !yield(n) {
				return
			}
		}
	})
	for _, c := range cands {
		if _, ok := rep.Wrong[c.name]; !ok {
			fmt.Printf("  %s: 0 disagreements with the oracle\n", c.name)
		}
	}
	for _, n := range names {
		w := rep.Wrong[n]
		fmt.Printf("  %s: %d disagreements with the oracle, e.g. %q\n", n, len(w), w[:min(len(w), 12)])
	}
	return rep, nil
}

type sortReport struct {
	Lists     int                 `json:"lists"`
	Versions  int                 `json:"versions"`
	Different map[string][]string `json:"different"`
}

// checkSort stable-sorts each package's valid versions with every candidate and with the oracle,
// once from sorted-string order and once from its reverse. A stable sort's result is unique,
// so equal output means the two agree on every pair the sort compared; the reversed pass
// catches a pair that one side calls equal and the other orders.
func checkSort(o oracle, cands []candidate, versions map[string][]string) (sortReport, error) {
	var names []string
	var lists [][]string
	var all []string
	for p, vs := range versions {
		if len(vs) > 1 {
			names = append(names, p)
		}
		all = append(all, vs...)
	}
	slices.Sort(names)
	valid, _, err := o.valid(all)
	if err != nil {
		return sortReport{}, err
	}
	ok := map[string]bool{}
	for i, s := range all {
		ok[s] = ok[s] || valid[i]
	}
	rep := sortReport{Different: map[string][]string{}}
	for _, p := range names {
		var l []string
		for _, v := range versions[p] {
			if ok[v] {
				l = append(l, v)
			}
		}
		lists = append(lists, l)
		rep.Versions += len(l)
	}
	for i := range len(lists) {
		r := slices.Clone(lists[i])
		slices.Reverse(r)
		names = append(names, names[i]+" (reversed)")
		lists = append(lists, r)
	}
	rep.Lists = len(lists)
	want, err := o.sort(lists)
	if err != nil {
		return rep, err
	}
	for _, c := range cands {
		for i, l := range lists {
			parsed := map[string]vercmp.Version{}
			for _, s := range l {
				v, err := c.c.Parse(s)
				if err != nil {
					return rep, err
				}
				parsed[s] = v
			}
			got := slices.Clone(l)
			slices.SortStableFunc(got, func(a, b string) int {
				n, _ := parsed[a].Compare(parsed[b])
				return n
			})
			if !slices.Equal(got, want[i]) {
				k := 0
				for got[k] == want[i][k] {
					k++
				}
				rep.Different[c.name] = append(rep.Different[c.name], fmt.Sprintf("%s: at %d got %q, oracle %q", names[i], k, got[k], want[i][k]))
			}
		}
		fmt.Printf("sort: %s orders %d of %d version lists (each package forward and reversed, %d versions) as the oracle does\n", c.name, len(lists)-len(rep.Different[c.name]), len(lists), rep.Versions)
		for _, d := range rep.Different[c.name] {
			fmt.Println("  ", d)
		}
	}
	return rep, nil
}

func shares(n int, kinds []string, weight map[string]int) map[string]int {
	total := 0
	for _, k := range kinds {
		total += weight[k]
	}
	out := map[string]int{}
	left := n
	for i, k := range kinds {
		out[k] = n * weight[k] / total
		if i == len(kinds)-1 {
			out[k] = left
		}
		left -= out[k]
	}
	return out
}

// writeSample picks entries with the seed, first every entry that has an E answer, and gives
// each its own bounds plus registry versions up to 20 cases, with the oracle's answers.
func writeSample(o oracle, path string, pr profile, seed uint64, n int, jobs []oracleJob, entries []entry, want []string, zipSHA string) (int, error) {
	r := rand.New(rand.NewPCG(seed, 3))
	order := r.Perm(len(jobs))
	slices.SortStableFunc(order, func(a, b int) int {
		return cmpBool(strings.Contains(want[b], "E"), strings.Contains(want[a], "E"))
	})
	quota := shares(n, pr.kinds, pr.weight)
	var chosen []int
	for _, i := range order {
		if quota[entries[i].Kind] > 0 {
			quota[entries[i].Kind]--
			chosen = append(chosen, i)
		}
	}
	for _, i := range order {
		if len(chosen) < n && !slices.Contains(chosen, i) {
			chosen = append(chosen, i)
		}
	}
	var picked []oracleJob
	var pickedEntries []entry
	for _, i := range chosen {
		e := entries[i]
		var cases []string
		for _, rg := range e.Set.Ranges {
			cases = append(cases, rg.Introduced, rg.Fixed, rg.LastAffected)
		}
		cases = append(cases, e.Set.Exact...)
		cases = slices.DeleteFunc(cases, func(s string) bool { return s == "" })
		for _, k := range r.Perm(len(jobs[i].Versions)) {
			cases = append(cases, jobs[i].Versions[k])
		}
		cases = dedupe(cases)
		picked = append(picked, oracleJob{Set: e.Set, Versions: cases[:min(len(cases), 20)]})
		pickedEntries = append(pickedEntries, e)
	}
	res, err := o.call(map[string]any{"op": "contains", "jobs": picked})
	if err != nil {
		return 0, err
	}
	var recs []string
	for i, j := range picked {
		sr := sampleRecord{ID: pickedEntries[i].ID, Package: pickedEntries[i].Package, Set: j.Set}
		for k, v := range j.Versions {
			sr.Cases = append(sr.Cases, [2]string{v, string(res.Answers[i][k])})
		}
		b, err := json.Marshal(sr)
		if err != nil {
			return 0, err
		}
		recs = append(recs, "\t\t"+string(b))
	}
	sh := sampleHead{Semver: res.Semver, Source: osvZipURL(pr.osvEcosystem) + " sha256 " + zipSHA, Seed: seed}
	if res.Packaging != "" {
		sh.Packaging = res.library()
	}
	head, err := json.MarshalIndent(sh, "", "\t")
	if err != nil {
		return 0, err
	}
	body := string(head[:len(head)-2]) + ",\n\t\"records\": [\n" + strings.Join(recs, ",\n") + "\n\t]\n}\n"
	fmt.Printf("sample: %d records -> %s\n", len(recs), path)
	return len(recs), os.WriteFile(path, []byte(body), 0o644)
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func countKind(es []entry, kind string) int {
	n := 0
	for _, e := range es {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func fetchFile(url, path string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path + ".partial")
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(path+".partial", path)
}
