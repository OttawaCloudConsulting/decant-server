// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"deps.dev/util/semver"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/vercmp"
)

const (
	mavenArtifactVersion = "3.10.2"
	mavenCentral         = "https://repo.maven.apache.org/maven2/"
	mavenTestSource      = "https://github.com/apache/maven/blob/maven-" + mavenArtifactVersion +
		"/maven-artifact/src/test/java/org/apache/maven/artifact/versioning/ComparableVersionTest.java"
)

const mavenPort = "vercmp (ComparableVersion in Go)"

// mavenCandidates checks the port, and beside it deps.dev/util/semver's Maven system, which
// follows Maven 3.8.6.
func mavenCandidates(port vercmp.Comparer) []candidate {
	return []candidate{{mavenPort, port}, {"deps.dev/util/semver (Maven 3.8.6)", depsDevMaven{}}}
}

type depsDevMaven struct{}

type depsDevMavenVersion struct {
	raw string
	v   *semver.Version
}

func (depsDevMaven) Parse(s string) (vercmp.Version, error) {
	v, err := semver.Maven.Parse(s)
	if err != nil {
		return nil, err
	}
	return depsDevMavenVersion{s, v}, nil
}

func (v depsDevMavenVersion) Compare(other vercmp.Version) (int, error) {
	w, ok := other.(depsDevMavenVersion)
	if !ok {
		return 0, vercmp.ErrIncomparable
	}
	return v.v.Compare(w.v), nil
}

func (v depsDevMavenVersion) String() string { return v.raw }

// mavenOracle runs oracle.java on the Java that mvn runs on, with mvn's lib directory on the
// classpath. That directory holds maven-artifact and Gson. mvn -v names both.
func mavenOracle(script string) oracle {
	script = cmp.Or(script, "scripts/vercmp-crosscheck/oracle.java")
	out, err := exec.Command("mvn", "-v").Output()
	if err != nil {
		return oracle{err: fmt.Errorf("mvn -v: %w", err)}
	}
	var home, runtime string
	for line := range strings.Lines(string(out)) {
		if v, ok := strings.CutPrefix(line, "Maven home: "); ok {
			home = strings.TrimSpace(v)
		}
		if _, v, ok := strings.Cut(line, "runtime: "); ok {
			runtime = strings.TrimSpace(v)
		}
	}
	if home == "" || runtime == "" {
		return oracle{err: fmt.Errorf("mvn -v names no Maven home or Java runtime:\n%s", out)}
	}
	return oracle{argv: []string{filepath.Join(runtime, "bin", "java"), "-cp", filepath.Join(home, "lib", "*"), script}}
}

// compare returns, for each list, the oracle's sign for every pair i < j, as oracle.java orders
// them.
func (o oracle) compare(lists [][]string) ([]string, string, error) {
	res, err := o.call(map[string]any{"op": "compare", "lists": lists})
	if err == nil && len(res.Signs) != len(lists) {
		err = fmt.Errorf("oracle compare: %d answers for %d lists", len(res.Signs), len(lists))
	}
	return res.Signs, res.library(), err
}

// mavenOrdered and mavenEqual transcribe the assertions of ComparableVersionTest that compare
// versions. That test is part of Apache Maven 3.10.2, Copyright The Apache Software Foundation,
// and licensed under the Apache License, Version 2.0: see LICENSES/Apache-2.0.txt and NOTICE at
// the repository root. Changed by Ottawa Cloud Consulting Inc., 2026: the version strings were
// moved from Java assertions into the lists below. The two lists stay under Apache-2.0. In an
// ordered list every version orders before every later one, and in an equal list every pair is
// equal. The test's canonical form, hashCode and instance reuse assertions have no counterpart
// in vercmp. mavenTestCases adds the cases the test builds in loops.
var (
	mavenOrdered = [][]string{
		// VERSIONS_QUALIFIER and VERSIONS_NUMBER
		{"1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11", "1-rc", "1-cr2", "1-rc123",
			"1-SNAPSHOT", "1", "1-sp", "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1", "1-1-snapshot", "1-1", "1-2", "1-123"},
		{"2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1", "2.1.0.1", "2.2",
			"2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a", "11b", "11c", "11m"},
		// testVersionComparing
		{"1", "2"}, {"1.5", "2"}, {"1", "2.5"}, {"1.0", "1.1"}, {"1.1", "1.2"}, {"1.0.0", "1.1"}, {"1.0.1", "1.1"}, {"1.1", "1.2.0"},
		{"1.0-alpha-1", "1.0"}, {"1.0-alpha-1", "1.0-alpha-2"}, {"1.0-alpha-1", "1.0-beta-1"},
		{"1.0-beta-1", "1.0-SNAPSHOT"}, {"1.0-SNAPSHOT", "1.0"}, {"1.0-alpha-1-SNAPSHOT", "1.0-alpha-1"},
		{"1.0", "1.0-1"}, {"1.0-1", "1.0-2"}, {"1.0.0", "1.0-1"},
		{"2.0-1", "2.0.1"}, {"2.0.1-klm", "2.0.1-lmn"}, {"2.0.1", "2.0.1-xyz"},
		{"2.0.1", "2.0.1-123"}, {"2.0.1-xyz", "2.0.1-123"},
		// testMng5568, testMng6572, testMng6964
		{"6.1.0rc3", "6.1.0", "6.1H.5-beta"},
		{"20190126.230843", "1234567890.12345", "123456789012345.1H.5-beta", "12345678901234567890.1H.5-beta"},
		{"1-0.alpha", "1-0.beta", "1"},
		// testMng7594
		{"1-0-1", "1-1"}, {"1-0-0-1", "1-0-1"},
	}
	mavenEqual = [][]string{
		// testVersionsEqual
		{"1", "1"}, {"1", "1.0"}, {"1", "1.0.0"}, {"1.0", "1.0.0"}, {"1", "1-0"}, {"1", "1.0-0"}, {"1.0", "1.0-0"},
		{"1a", "1-a"}, {"1a", "1.0-a"}, {"1a", "1.0.0-a"}, {"1.0a", "1-a"}, {"1.0.0a", "1-a"},
		{"1x", "1-x"}, {"1x", "1.0-x"}, {"1x", "1.0.0-x"}, {"1.0x", "1-x"}, {"1.0.0x", "1-x"},
		{"1ga", "1"}, {"1release", "1"}, {"1final", "1"}, {"1cr", "1rc"},
		{"1a1", "1-alpha-1"}, {"1b2", "1-beta-2"}, {"1m3", "1-milestone-3"},
		{"1X", "1x"}, {"1A", "1a"}, {"1B", "1b"}, {"1M", "1m"}, {"1Ga", "1"}, {"1GA", "1"}, {"1RELEASE", "1"},
		{"1release", "1"}, {"1RELeaSE", "1"}, {"1Final", "1"}, {"1FinaL", "1"}, {"1FINAL", "1"}, {"1Cr", "1Rc"}, {"1cR", "1rC"},
		{"1m3", "1Milestone3"}, {"1m3", "1MileStone3"}, {"1m3", "1MILESTONE3"},
		// testLocaleIndependent, testMng7594
		{"1-abcdefghijklmnopqrstuvwxyz", "1-ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
		{"1-0-1", "1--1"},
	}
)

// mavenProbes are pairs outside ComparableVersionTest, recorded with the oracle's sign.
var mavenProbes = [][2]string{
	// The order is not transitive: 2.2.1.0-RC1 < 2.2.1 < 2.2.1.QA-10278 < 2.2.1.0-RC1.
	{"2.2.1.0-RC1", "2.2.1"}, {"2.2.1", "2.2.1.QA-10278"}, {"2.2.1.QA-10278", "2.2.1.0-RC1"},
	// Spellings that Maven 3.8.6, which deps.dev/util/semver follows, orders apart.
	{"1.0-RC1", "1.0.RC1"}, {"1.0-RC1", "1.0rc1"}, {"1.0.RC1", "1.0rc1"}, {"1.0-cr1", "1.0.RC1"},
	{"12.0.0.alpha0", "12.0.0-alpha0"}, {"12.0.0.beta1", "12.0.0"}, {"1.0.0.beta3", "1.0.0-beta3"},
	// A number is an int up to 9 digits, a long up to 18 and a BigInteger beyond, and a lower
	// class always orders first. Leading ASCII zeros do not count, but a run of nothing but
	// zeros keeps its length.
	{"999999999", "1000000000"}, {"2147483647", "2147483648"}, {"999999999999999999", "1000000000000000000"},
	{"9223372036854775807", "9223372036854775808"}, {"18446744073709551616", "18446744073709551615"},
	{"1.000000000000000000001", "1.1"}, {"1.99999999999999999999999999999", "1.100000000000000000000000000000"},
	{"0000000000.1", "0.1"}, {"1.0000000000.1", "1.0.1"}, {"1.0000000000000000000.1", "1.000000000000000000.1"},
	{"1.0000000000", "1"}, {"0000000000", "0"}, {"1-0000000000-1", "1-0-1"},
	// Digits of any script in the Basic Multilingual Plane are digits. One above it is two UTF-16
	// units to Java, and neither is a digit. Java strips only ASCII zeros before it counts digits.
	{"1.٣", "1.3"}, {"1.٣", "1.4"}, {"١٠", "9"}, {"1.３", "1.3"}, {"1.๓a", "1.3-a"},
	{"1.٠٠٠٠٠٠٠٠٠٣", "1.3"}, {"1.\U0001d7d1", "1.3"}, {"1.\U0001d7d1", "1-a"},
	// Java lowers U+0130 to i and a combining dot, and a capital sigma at the end of a word to ς.
	{"1-İ", "1-i̇"}, {"1-İ", "1-i"}, {"1-Σ", "1-σ"},
	{"1-aΣ", "1-aς"}, {"1-aΣ", "1-aσ"}, {"1-É", "1-é"}, {"1-ẞ", "1-ß"},
	// Unknown qualifiers order as Java strings, by UTF-16 unit.
	{"1-", "1-\U00010000"}, {"1-z", "1-é"}, {"1-abc", "1-abd"}, {"1-ab", "1-abc"},
	// Strings without a version's shape.
	{"", "0"}, {"-", ""}, {".", ""}, {"..", "0.0"}, {"--", "-"}, {"1-", "1"}, {"-1", "1"}, {"a", "1"},
	{"1.0.", "1"}, {" 1", "1"}, {"1 ", "1"}, {"\x00", ""}, {"1_0", "1.0"}, {"1+1", "1-1"},
	// The two strings in the 2026-12-08 export that hold a character outside ASCII.
	{"3�.18", "3.18"}, {"2�.1.0", "2.1.0"},
}

func mavenTestCases() (ordered, equal [][]string) {
	ordered, equal = slices.Clone(mavenOrdered), slices.Clone(mavenEqual)
	// testMng7644
	for _, x := range []string{"abc", "alpha", "a", "beta", "b", "def", "milestone", "m", "RC"} {
		ordered = append(ordered, []string{"1.0.0." + x + "1", "1.0.0-" + x + "2"})
		equal = append(equal, []string{"2-" + x, "2.0." + x, "2.0.0." + x})
	}
	// testVersionEqualWithLeadingZeroes, testVersionZeroEqualWithLeadingZeroes
	var ones, zeros []string
	for n := 19; n >= 1; n-- {
		ones = append(ones, strings.Repeat("0", n-1)+"1")
		zeros = append(zeros, strings.Repeat("0", n))
	}
	return ordered, append(equal, ones, zeros)
}

// mavenOrderFile is internal/vercmp/testdata/maven-order.json. Each pair holds its two versions
// and the sign of the first compared with the second: "<", "=" or ">".
type mavenOrderFile struct {
	MavenArtifact string      `json:"maven_artifact"`
	Source        string      `json:"source"`
	Ordered       [][]string  `json:"ordered"`
	Equal         [][]string  `json:"equal"`
	Pairs         [][3]string `json:"pairs"`
}

// runMavenFixtures asks the oracle to compare every pair in the transcribed test, the probes
// and the sweep. It fails on a transcribed assertion the oracle does not hold, writes the file
// without the sweep, and returns where the port disagrees with the oracle.
func runMavenFixtures(o oracle, out string) ([]string, error) {
	ordered, equal := mavenTestCases()
	lists := slices.Concat(ordered, equal)
	for _, p := range mavenProbes {
		lists = append(lists, p[:])
	}
	sweep := mavenSweep()
	signs, library, err := o.compare(slices.Concat(lists, sweep))
	if err == nil {
		err = checkOracle(core.Maven, library)
	}
	if err != nil {
		return nil, err
	}
	var slips []string
	for i, l := range lists[:len(ordered)+len(equal)] {
		want := byte('<')
		if i >= len(ordered) {
			want = '='
		}
		eachPair(l, func(a, b string, k int) {
			if signs[i][k] != want {
				slips = append(slips, fmt.Sprintf("%q %c %q, transcribed %c", a, signs[i][k], b, want))
			}
		})
	}
	if len(slips) > 0 {
		return nil, fmt.Errorf("%s does not hold %d transcribed assertions:\n  %s", library, len(slips), strings.Join(slips, "\n  "))
	}
	f := mavenOrderFile{MavenArtifact: library, Source: mavenTestSource, Ordered: ordered, Equal: equal}
	for k, p := range mavenProbes {
		f.Pairs = append(f.Pairs, [3]string{p[0], p[1], signs[len(ordered)+len(equal)+k]})
	}
	if err := writeMavenOrder(out, f); err != nil {
		return nil, err
	}
	n, dis := checkPairs(candidates(core.Maven), lists, signs[:len(lists)])
	fmt.Printf("%s: %d ordered lists, %d equal lists and %d probes, %d pairs -> %s\n", library, len(ordered), len(equal), len(mavenProbes), n.compared, out)
	printPairDisagreements(dis, "")
	port, _ := vercmp.For(core.Maven)
	sn, sweepDis := checkPairs([]candidate{{mavenPort, port}}, sweep, signs[len(lists):])
	fmt.Printf("sweep: %d pairs over every code point of the Basic Multilingual Plane, and every digit and cased letter above it\n", sn.compared)
	printPairDisagreements(sweepDis, "")
	return append(dis[mavenPort], sweepDis[mavenPort]...), nil
}

// mavenSweep pairs each code point of the Basic Multilingual Plane outside the surrogates, and
// each digit and cased letter above it, with its lowercase and with the next code point, each
// alone and after a letter. A last pair puts it where a number goes. Together they cover how
// Java classifies, lowers and orders the character.
func mavenSweep() [][]string {
	var lists [][]string
	for r := rune(0); r < unicode.MaxRune; r++ {
		if 0xd800 <= r && r <= 0xdfff ||
			r > 0xffff && !unicode.IsDigit(r) && !unicode.IsUpper(r) && !unicode.IsLower(r) && !unicode.IsTitle(r) {
			continue
		}
		next := r + 1
		if next == 0xd800 {
			next = 0xe000
		}
		c, lower, n := string(r), strings.ToLower(string(r)), string(next)
		lists = append(lists,
			[]string{"1-" + c, "1-" + lower}, []string{"1-a" + c, "1-a" + lower},
			[]string{"1-" + c, "1-" + n}, []string{"1-a" + c, "1-a" + n},
			[]string{"1." + c, "1.1"})
	}
	return lists
}

// eachPair calls fn for every pair i < j of l, with k counting pairs in oracle.java's order.
func eachPair(l []string, fn func(a, b string, k int)) {
	k := 0
	for i := range l {
		for j := i + 1; j < len(l); j++ {
			fn(l[i], l[j], k)
			k++
		}
	}
}

// pairCount counts the comparisons that checkPairs made, and the distinct pairs among them. A
// pair of strings that several packages hold is compared once for each.
type pairCount struct{ compared, distinct int }

// checkPairs compares every pair of every list with each candidate, against the oracle's signs.
// It lists each candidate's disagreements once per distinct pair.
func checkPairs(cands []candidate, lists [][]string, signs []string) (pairCount, map[string][]string) {
	var n pairCount
	index := map[string]uint64{}
	var keys []uint64
	for _, l := range lists {
		for _, s := range l {
			if _, ok := index[s]; !ok {
				index[s] = uint64(len(index))
			}
		}
		eachPair(l, func(a, b string, _ int) {
			x, y := index[a], index[b]
			keys = append(keys, min(x, y)<<32|max(x, y))
		})
	}
	n.compared = len(keys)
	slices.Sort(keys)
	n.distinct = len(slices.Compact(keys))
	dis := map[string][]string{}
	for _, c := range cands {
		parsed := map[string]vercmp.Version{}
		parse := func(s string) vercmp.Version {
			v, ok := parsed[s]
			if !ok {
				v, _ = c.c.Parse(s)
				parsed[s] = v
			}
			return v
		}
		var d []string
		for i, l := range lists {
			eachPair(l, func(a, b string, k int) {
				got := byte('?')
				if va, vb := parse(a), parse(b); va != nil && vb != nil {
					if s, err := va.Compare(vb); err == nil {
						got = "<=>"[sign(s)+1]
					}
				}
				if got != signs[i][k] {
					d = append(d, fmt.Sprintf("%q vs %q: oracle %c, got %c", a, b, signs[i][k], got))
				}
			})
		}
		slices.Sort(d)
		dis[c.name] = slices.Compact(d)
	}
	return n, dis
}

func printPairDisagreements(dis map[string][]string, report string) {
	for _, name := range slices.Sorted(maps.Keys(dis)) {
		d := dis[name]
		fmt.Printf("  %s: %d disagreements\n", name, len(d))
		for i, s := range d {
			if i == 40 && report != "" {
				fmt.Printf("    ... %d more in %s\n", len(d)-i, report)
				break
			}
			fmt.Println("    ", s)
		}
	}
}

// writeMavenOrder writes one list or pair per line, with every character outside ASCII escaped,
// so that combining marks and private-use characters stay visible.
func writeMavenOrder(path string, f mavenOrderFile) error {
	var b bytes.Buffer
	enc := func(v any) string {
		var e bytes.Buffer
		en := json.NewEncoder(&e)
		en.SetEscapeHTML(false)
		_ = en.Encode(v)
		return asciiJSON(strings.TrimSuffix(e.String(), "\n"))
	}
	fmt.Fprintf(&b, "{\n\t\"maven_artifact\": %s,\n\t\"source\": %s,\n", enc(f.MavenArtifact), enc(f.Source))
	section := func(name string, rows []string, last bool) {
		fmt.Fprintf(&b, "\t%q: [\n\t\t%s\n\t]", name, strings.Join(rows, ",\n\t\t"))
		if !last {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	var ordered, equal, pairs []string
	for _, l := range f.Ordered {
		ordered = append(ordered, enc(l))
	}
	for _, l := range f.Equal {
		equal = append(equal, enc(l))
	}
	for _, p := range f.Pairs {
		pairs = append(pairs, enc(p))
	}
	section("ordered", ordered, false)
	section("equal", equal, false)
	section("pairs", pairs, true)
	b.WriteString("}\n")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b.Bytes(), 0o644)
}

// asciiJSON rewrites each character outside ASCII in JSON text as a \u escape.
func asciiJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < utf8.RuneSelf:
			b.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}

// mavenPopular are 40 widely used artifacts, old and new, whose version lists on Maven Central
// join the OSV strings in liveMaven.
var mavenPopular = []string{
	"org.apache.commons:commons-lang3", "com.google.guava:guava", "org.springframework:spring-core", "junit:junit",
	"log4j:log4j", "org.apache.logging.log4j:log4j-core", "commons-io:commons-io", "commons-logging:commons-logging",
	"commons-collections:commons-collections", "commons-lang:commons-lang", "ant:ant", "xerces:xercesImpl",
	"dom4j:dom4j", "javax.servlet:servlet-api", "org.hibernate:hibernate-core", "org.slf4j:slf4j-api",
	"com.fasterxml.jackson.core:jackson-databind", "org.jetbrains.kotlin:kotlin-stdlib", "io.netty:netty-all",
	"org.apache.httpcomponents:httpclient", "commons-httpclient:commons-httpclient", "org.mockito:mockito-core",
	"org.yaml:snakeyaml", "com.google.code.gson:gson", "mysql:mysql-connector-java", "org.postgresql:postgresql",
	"struts:struts", "velocity:velocity", "jdom:jdom", "asm:asm", "cglib:cglib", "hsqldb:hsqldb",
	"aopalliance:aopalliance", "javax.activation:activation", "org.apache.maven:maven-core",
	"org.scala-lang:scala-library", "com.squareup.okhttp3:okhttp", "io.projectreactor:reactor-core",
	"org.apache.tomcat.embed:tomcat-embed-core", "org.springframework.boot:spring-boot-starter-parent",
}

// mavenSummary holds what TestLiveMaven checks, with disagreements per candidate.
type mavenSummary struct {
	Strings   int
	Compared  int
	Distinct  int
	Decisions int
	Order     map[string]int
	Contains  map[string]int
	Validity  map[string]int
}

// liveMaven checks the Maven comparer against ComparableVersion on every distinct version string
// in the OSV Maven export, withdrawn records included, and on the version lists of mavenPopular
// on Maven Central.
//
//   - Parse accepts what the oracle accepts, which is every string.
//   - Every pair of strings that belong to one package, from the export or from Central, orders
//     as the oracle orders it, and so does each pair of neighbours in the sorted list of all
//     strings. The order is not transitive, so the check compares pairs directly and never sorts.
//   - For each Maven entry of a non-withdrawn record, Contains gives the oracle's answer for
//     every string of its package.
func liveMaven(opt liveOptions) (mavenSummary, error) {
	sum := mavenSummary{Order: map[string]int{}, Contains: map[string]int{}, Validity: map[string]int{}}
	start := time.Now()
	o := opt.oracle()
	_, library, err := o.valid([]string{})
	if err == nil {
		err = checkOracle(core.Maven, library)
	}
	if err != nil {
		return sum, err
	}
	fmt.Println("oracle:", library)
	opt.zip = cmp.Or(opt.zip, "data/osv/maven-all.zip")
	opt.registry = cmp.Or(opt.registry, "data/maven/metadata")
	opt.report = cmp.Or(opt.report, "data/vercmp-crosscheck/maven-report.json")
	if _, err := os.Stat(opt.zip); errors.Is(err, os.ErrNotExist) {
		fmt.Println("downloading", osvZipURL("Maven"))
		if err := fetchFile(osvZipURL("Maven"), opt.zip); err != nil {
			return sum, err
		}
	}
	ex, err := readExport(opt.zip, "Maven", []string{"GHSA", "MAL"})
	if err != nil {
		return sum, err
	}
	fmt.Printf("all.zip: %d bytes, sha256 %s, %d Maven entries in non-withdrawn records\n", ex.zipBytes, ex.zipSHA, len(ex.entries))
	printCounts(ex.counts)
	byPackage, err := mavenExportStrings(opt.zip)
	if err != nil {
		return sum, err
	}
	exportStrings := map[string]bool{}
	for _, ss := range byPackage {
		for _, s := range ss {
			exportStrings[s] = true
		}
	}
	central, err := recordMavenMetadata(opt.registry, mavenPopular)
	if err != nil {
		return sum, err
	}
	all := maps.Clone(exportStrings)
	centralVersions := 0
	for name, vs := range central {
		byPackage[name] = append(byPackage[name], vs...)
		centralVersions += len(vs)
		for _, v := range vs {
			all[v] = true
		}
	}
	corpus := slices.Sorted(maps.Keys(all))
	sum.Strings = len(corpus)
	fmt.Printf("strings: %d distinct in the export, %d versions in %d Central version lists, %d distinct in all\n",
		len(exportStrings), centralVersions, len(central), len(corpus))

	var lists [][]string
	packages := 0
	for _, name := range slices.Sorted(maps.Keys(byPackage)) {
		ss := slices.Sorted(slices.Values(byPackage[name]))
		ss = slices.Compact(ss)
		byPackage[name] = ss
		if len(ss) > 1 {
			lists = append(lists, ss)
			packages++
		}
	}
	for i := 1; i < len(corpus); i++ {
		lists = append(lists, []string{corpus[i-1], corpus[i]})
	}
	signs, _, err := o.compare(lists)
	if err != nil {
		return sum, err
	}
	cands := candidates(core.Maven)
	n, orderDis := checkPairs(cands, lists, signs)
	sum.Compared, sum.Distinct = n.compared, n.distinct
	fmt.Printf("\ncompare: %d comparisons of %d distinct pairs, every pair within each of %d packages and %d pairs of neighbours in sorted order\n",
		n.compared, n.distinct, packages, len(corpus)-1)
	printPairDisagreements(orderDis, opt.report)
	for name, d := range orderDis {
		sum.Order[name] = len(d)
	}

	jobs := make([]oracleJob, len(ex.entries))
	for i, e := range ex.entries {
		jobs[i] = oracleJob{Set: e.Set, Versions: byPackage[e.Package]}
		sum.Decisions += len(jobs[i].Versions)
	}
	want, err := o.contains(jobs)
	if err != nil {
		return sum, err
	}
	var containsDis []disagreement
	answers := map[byte]int{}
	for i, job := range jobs {
		e := ex.entries[i]
		for k, v := range job.Versions {
			w := want[i][k]
			answers[w]++
			got := map[string]string{}
			differ := false
			for _, c := range cands {
				g := answer(vercmp.Contains(c.c, e.Set, v))
				got[c.name] = string(g)
				if g != w {
					sum.Contains[c.name]++
					differ = true
				}
			}
			if differ {
				containsDis = append(containsDis, disagreement{Entry: e, Version: v, Oracle: string(w), Got: got})
			}
		}
	}
	fmt.Printf("\ncontains: %d entries, %d (entry, version) pairs: %d T, %d F, %d E by the oracle\n",
		len(jobs), sum.Decisions, answers['T'], answers['F'], answers['E'])
	for _, c := range cands {
		fmt.Printf("  %s: %d disagreements\n", c.name, sum.Contains[c.name])
	}
	for i, d := range containsDis {
		if i == 40 {
			fmt.Printf("  ... %d more in %s\n", len(containsDis)-i, opt.report)
			break
		}
		fmt.Printf("  %s %s %q: oracle %s, got %v, set %+v\n", d.Entry.ID, d.Entry.Package, d.Version, d.Oracle, d.Got, d.Entry.Set)
	}

	validity, err := checkValidity(o, cands, central, slices.Sorted(maps.Keys(exportStrings)))
	if err != nil {
		return sum, err
	}
	for _, c := range cands {
		sum.Validity[c.name] = len(validity.Wrong[c.name])
	}
	fmt.Printf("\nelapsed %s\n", time.Since(start).Round(time.Second))
	return sum, writeJSON(opt.report, map[string]any{
		"zip_sha256":             ex.zipSHA,
		"strings":                sum.Strings,
		"compared":               sum.Compared,
		"distinct_pairs":         sum.Distinct,
		"order_disagreements":    orderDis,
		"decisions":              sum.Decisions,
		"contains_disagreements": containsDis,
		"validity":               validity,
	})
}

// mavenExportStrings reads every version string of every Maven entry in the export, withdrawn
// records included: each introduced, fixed, last_affected and limit value, and each listed
// version, by package.
func mavenExportStrings(path string) (map[string][]string, error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer z.Close()
	out := map[string][]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			return nil, err
		}
		var rec osvRecord
		err = json.NewDecoder(r).Decode(&rec)
		r.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		for _, a := range rec.Affected {
			if a.Package.Ecosystem != "Maven" {
				continue
			}
			ss := out[a.Package.Name]
			for _, rg := range a.Ranges {
				for _, ev := range rg.Events {
					for _, s := range []string{ev.Introduced, ev.Fixed, ev.LastAffected, ev.Limit} {
						if s != "" {
							ss = append(ss, s)
						}
					}
				}
			}
			out[a.Package.Name] = append(ss, a.Versions...)
		}
	}
	return out, nil
}

// recordMavenMetadata reads each artifact's maven-metadata.xml from Maven Central, or from dir
// where an earlier run recorded it, and returns the versions it lists, trimmed as Maven reads them.
func recordMavenMetadata(dir string, names []string) (map[string][]string, error) {
	out := map[string][]string{}
	for _, name := range names {
		group, artifact, ok := strings.Cut(name, ":")
		if !ok || strings.Contains(artifact, ":") {
			return nil, fmt.Errorf("%q is not group:artifact", name)
		}
		rel := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/maven-metadata.xml"
		path := filepath.Join(dir, filepath.FromSlash(rel))
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			b, err = download(mavenCentral+rel, path)
		}
		if err != nil {
			return nil, err
		}
		var doc struct {
			Versions []string `xml:"versioning>versions>version"`
		}
		if err := xml.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for i, v := range doc.Versions {
			doc.Versions[i] = strings.TrimSpace(v)
		}
		out[name] = doc.Versions
	}
	return out, nil
}
