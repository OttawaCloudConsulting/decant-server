// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"cmp"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/audit"
	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// runs.json.gz holds the generator's inputs, so that one seed gives the prototype's table:
//
//   - ci and install: every artifact_served, artifact_refused and metadata_filtered event of two
//     runs through trunk 6b7e5e2's decant serve with npm-public report-only, a cold npm ci and a
//     fresh npm install of lockfiles/ci-load, in time order, each as [ns since the run's first
//     event, kind, ecosystem, repo, package, version, effect, enforced, basis, reason, rule,
//     finding IDs, top severity, policy gen, findings gen, detail]. A metadata detail keeps its
//     counts and, per group, its facts, its number of versions and their total length, and
//     detail writes versions of the same lengths in their place.
//   - newest: the 15 newest versions of each npm package in those runs, from its packument.
//   - pip and maven_deps: the pins of lockfiles/pip-load/requirements.txt and the dependencies
//     of lockfiles/maven-package/pom.xml.
//   - maven and nuget: the first 400 Maven and 60 NuGet package names in OSV, by name.
//
//go:embed runs.json.gz
var runsGz []byte

const (
	day         = 24 * time.Hour
	seed        = 20261210
	devsAtScale = 20
	projects    = 12
)

type facts struct {
	effect, enforced, basis int
	reason, rule            string
	findings                []string
	severity                int
	policyGen, findingsGen  int
}

var allow = facts{effect: 1, basis: 3, reason: "no_findings", policyGen: 1, findingsGen: 939}

// metaDetail is a metadata_filtered event's detail as runs.json.gz keeps it.
type metaDetail struct {
	listed, withheld, passedThrough int
	groups                          []metaGroup
}

type metaGroup struct {
	facts    audit.DecisionFacts
	versions int
	chars    int // the total length of the group's versions
	// pip is set for the generated pip groups, whose versions are 1.0.0 to 1.0.<versions-1>.
	pip bool
}

// event is one event of a measured run, or a generated pip, Maven or NuGet install: its time
// from the install's start and what it decided.
type event struct {
	offset  time.Duration
	kind    audit.Kind
	eco     core.Ecosystem
	repo    core.RepoID
	pkg     string
	version string
	facts
	detail *metaDetail
}

type inputs struct {
	ci, install []event
	newest      map[string][]string
	pip         [][2]string
	mavenDeps   [][2]string
	maven       []string
	nuget       []string
}

func loadInputs() (*inputs, error) {
	zr, err := gzip.NewReader(bytes.NewReader(runsGz))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var doc struct {
		CI, Install [][]json.RawMessage
		Newest      map[string][]string
		Pip         [][2]string
		MavenDeps   [][2]string `json:"maven_deps"`
		Maven       []string
		NuGet       []string `json:"nuget"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	in := &inputs{newest: doc.Newest, pip: doc.Pip, mavenDeps: doc.MavenDeps, maven: doc.Maven, nuget: doc.NuGet}
	for _, run := range []struct {
		rows [][]json.RawMessage
		out  *[]event
	}{{doc.CI, &in.ci}, {doc.Install, &in.install}} {
		for _, r := range run.rows {
			ev, err := parseEvent(r)
			if err != nil {
				return nil, err
			}
			*run.out = append(*run.out, ev)
		}
	}
	return in, nil
}

func parseEvent(r []json.RawMessage) (event, error) {
	var ev event
	var offset int64
	var det []json.RawMessage
	dst := []any{&offset, &ev.kind, &ev.eco, &ev.repo, &ev.pkg, &ev.version, &ev.effect, &ev.enforced,
		&ev.basis, &ev.reason, &ev.rule, &ev.findings, &ev.severity, &ev.policyGen, &ev.findingsGen, &det}
	if len(r) != len(dst) {
		return ev, fmt.Errorf("an event has %d fields, want %d", len(r), len(dst))
	}
	for i, v := range r {
		if err := json.Unmarshal(v, dst[i]); err != nil {
			return ev, err
		}
	}
	ev.offset = time.Duration(offset)
	if det == nil {
		return ev, nil
	}
	var groups [][]json.RawMessage
	d := &metaDetail{}
	for i, dst := range []any{&d.listed, &d.withheld, &d.passedThrough, &groups} {
		if err := json.Unmarshal(det[i], dst); err != nil {
			return ev, err
		}
	}
	for _, g := range groups {
		var mg metaGroup
		for i, dst := range []any{&mg.facts, &mg.versions, &mg.chars} {
			if err := json.Unmarshal(g[i], dst); err != nil {
				return ev, err
			}
		}
		d.groups = append(d.groups, mg)
	}
	ev.detail = d
	return ev, nil
}

type account struct {
	id         core.ConsumerID
	kind       core.ConsumerKind
	credential core.CredentialID
	groups     []core.GroupID
	source     netip.Addr
}

// uuidBits are the random parts of a UUIDv7, drawn as the prototype drew them.
type uuidBits struct {
	a, b, c, d uint64 // 12, 2, 12 and 48 bits
}

func (r *pyRandom) uuid() uuidBits {
	return uuidBits{r.getrandbits(12), r.getrandbits(2), r.getrandbits(12), r.getrandbits(48)}
}

// hex is the UUID's 32 hex digits, with ms as its time.
func (u uuidBits) hex(ms int64) string {
	return fmt.Sprintf("%012x7%03x%x%03x%012x", ms, u.a, 8+u.b, u.c, u.d)
}

func (u uuidBits) canonical(ms int64) string {
	h := u.hex(ms)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// row is one generated event. signIn rows have only an at, an account and an ID.
type row struct {
	at        int64 // Unix time in nanoseconds
	signIn    bool
	who       *account
	ev        event
	dayIndex  int
	id, reqID uuidBits
}

// generator is the prototype's gen.py: 20 developers and 7 CI service accounts at scale 1, over the
// 90 days that end at now. Each working day has 18 cold npm ci, 15% of them with a person's
// token, 6 pip, 6 mvn and 3 dotnet installs by CI, 4 fresh npm install and 60 small installs by
// people, 3% of the fresh installs anonymous. A weekend day has 3% of a working day. 12 npm
// projects each start with 35% of their versions moved to one of the package's 15 newest, and
// move 10% more every 15 days. 9 days have a half-hour window in which every artifact passes
// through as stale. Each random draw matches gen.py's, in order.
type generator struct {
	in    *inputs
	rnd   *pyRandom
	scale float64
	now   int64

	ci       []event
	steady   map[[2]string]facts
	keys     [][2]string // npm (package, version) in the runs, sorted
	keyIndex map[[2]string]int
	versions [][]string // per project, the version that each key installs
	maven    [][2]string
	nuget    [][2]string
	cis      map[string]*account
	devs     []*account
	anon     *account
	outages  map[int]bool
}

func newGenerator(in *inputs, scale float64, now time.Time) *generator {
	g := &generator{in: in, rnd: newPyRandom(seed), scale: scale, now: now.UnixNano(), steady: map[[2]string]facts{}}
	for _, ev := range in.install {
		if ev.kind != audit.MetadataFiltered {
			g.steady[[2]string{ev.pkg, ev.version}] = ev.facts
		}
	}
	for _, ev := range in.ci {
		g.ci = append(g.ci, g.fix(ev))
	}
	keys := map[[2]string]bool{}
	for _, ev := range slices.Concat(g.ci, in.install) {
		if ev.eco == core.NPM && ev.kind != audit.MetadataFiltered {
			keys[[2]string{ev.pkg, ev.version}] = true
		}
	}
	g.keyIndex = map[[2]string]int{}
	for k := range keys {
		g.keys = append(g.keys, k)
	}
	slices.SortFunc(g.keys, func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	for i, k := range g.keys {
		g.keyIndex[k] = i
	}
	for range projects {
		vs := make([]string, len(g.keys))
		for i, k := range g.keys {
			vs[i] = k[1]
		}
		g.drift(vs, 0.35)
		g.versions = append(g.versions, vs)
	}
	g.maven = slices.Clone(in.mavenDeps)
	for _, i := range g.rnd.sample(len(in.maven), 266-len(g.maven)) {
		v := fmt.Sprintf("%d.%d.%d", g.rnd.randint(1, 6), g.rnd.randint(0, 20), g.rnd.randint(0, 9))
		g.maven = append(g.maven, [2]string{in.maven[i], v})
	}
	g.nuget = [][2]string{{"newtonsoft.json", "13.0.3"}, {"serilog.sinks.console", "6.0.0"}, {"awssdk.s3", "4.1.3"}, {"polly", "8.8.0"}}
	for _, i := range g.rnd.sample(len(in.nuget), 5) {
		v := fmt.Sprintf("%d.%d.0", g.rnd.randint(1, 9), g.rnd.randint(0, 9))
		g.nuget = append(g.nuget, [2]string{strings.ToLower(in.nuget[i]), v})
	}
	g.cis = map[string]*account{}
	for i, name := range []string{"ci-a", "ci-b", "ci-web", "ci-api", "ci-data", "ci-java", "ci-dotnet"} {
		g.cis[name] = &account{id: core.ConsumerID(name), kind: core.ConsumerService, credential: g.credential(name),
			source: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})}
	}
	for i := range max(1, int(math.RoundToEven(devsAtScale*scale))) {
		name := fmt.Sprintf("dex1:dev%03d", i)
		g.devs = append(g.devs, &account{id: core.ConsumerID(name), kind: core.ConsumerUser,
			credential: g.credential(name), groups: []core.GroupID{"dex1:engineering"},
			source: netip.AddrFrom4([4]byte{10, 1, byte(i / 250), byte(i%250 + 1)})})
	}
	g.anon = &account{id: core.AnonymousID, kind: core.ConsumerAnonymous, source: netip.AddrFrom4([4]byte{10, 2, 0, 9})}
	g.outages = map[int]bool{}
	for _, d := range g.rnd.sample(90, 9) {
		g.outages[d] = true
	}
	return g
}

// credential mints a token ID from 120 days before now, as gen.py did, drawing its random bits.
func (g *generator) credential(name string) core.CredentialID {
	ms := (g.now-int64(120*day))/1e6 + int64(len(name))
	return core.CredentialID(g.rnd.uuid().canonical(ms))
}

// fix gives a measured cold-install event the facts that the same version had in the install
// run, whose advisories were complete: the cold run read them during the bulk load.
func (g *generator) fix(ev event) event {
	if ev.kind == audit.MetadataFiltered {
		return ev
	}
	f, ok := g.steady[[2]string{ev.pkg, ev.version}]
	if !ok {
		f = ev.facts
		if ev.basis == 4 {
			f = allow
		}
	}
	ev.facts = f
	return ev
}

// drift moves share of a project's npm versions to one of the package's 15 newest.
func (g *generator) drift(vs []string, share float64) {
	for i, k := range g.keys {
		newest := g.in.newest[k[0]]
		if len(newest) > 0 && g.rnd.random() < share {
			vs[i] = newest[g.rnd.below(len(newest))]
		}
	}
}

// apply installs a project's versions in place of a run's npm versions.
func (g *generator) apply(evs []event, vs []string) []event {
	out := make([]event, 0, len(evs))
	for _, ev := range evs {
		if ev.kind != audit.MetadataFiltered && ev.eco == core.NPM {
			if i, ok := g.keyIndex[[2]string{ev.pkg, ev.version}]; ok && vs[i] != ev.version {
				f, ok := g.steady[[2]string{ev.pkg, vs[i]}]
				if !ok {
					f = allow
				}
				ev.version, ev.facts, ev.detail = vs[i], f, nil
			}
		}
		out = append(out, ev)
	}
	return out
}

func (g *generator) subset(evs []event, lo, hi float64) []event {
	keep := g.rnd.uniform(lo, hi)
	var out []event
	for _, ev := range evs {
		if g.rnd.random() < keep {
			out = append(out, ev)
		}
	}
	return out
}

func (g *generator) other() facts {
	x := g.rnd.random()
	switch {
	case x < 0.01:
		return facts{effect: 3, enforced: 1, basis: 3, reason: "severity_high", findings: []string{"GHSA-xxxx-yyyy-zzzz"}, severity: 4, policyGen: 1, findingsGen: 939}
	case x < 0.03:
		return facts{effect: 2, basis: 3, reason: "severity_medium", findings: []string{"GHSA-aaaa-bbbb-cccc"}, severity: 3, policyGen: 1, findingsGen: 939}
	}
	return allow
}

func (g *generator) pipInstall() []event {
	var evs []event
	var t time.Duration
	for _, pin := range g.in.pip {
		t += time.Duration(g.rnd.randint(50, 150)) * time.Millisecond
		if g.rnd.random() < 0.1 {
			evs = append(evs, event{offset: t, kind: audit.MetadataFiltered, eco: core.PyPI, repo: "pypi-public", pkg: pin[0],
				facts: facts{policyGen: 1, findingsGen: 939},
				detail: &metaDetail{listed: 40, withheld: 3, groups: []metaGroup{{
					facts:    audit.DecisionFacts{Effect: core.EffectBlock, Enforced: true, Basis: core.ByBaseline, Reason: "severity_high"},
					versions: g.rnd.randint(1, 60), pip: true,
				}}}})
		}
		f := g.other()
		for range 2 { // the file and its .metadata
			t += time.Duration(g.rnd.randint(20, 80)) * time.Millisecond
			evs = append(evs, event{offset: t, kind: audit.ArtifactServed, eco: core.PyPI, repo: "pypi-public", pkg: pin[0], version: pin[1], facts: f})
		}
	}
	return evs
}

func (g *generator) mavenInstall() []event {
	var evs []event
	var t time.Duration
	for _, dep := range g.maven {
		f := g.other()
		for range 2 { // the file and its .sha1
			t += time.Duration(g.rnd.randint(10, 60)) * time.Millisecond
			evs = append(evs, event{offset: t, kind: audit.ArtifactServed, eco: core.Maven, repo: "maven-central", pkg: dep[0], version: dep[1], facts: f})
		}
	}
	return evs
}

func (g *generator) nugetInstall() []event {
	var evs []event
	var t time.Duration
	for _, dep := range g.nuget {
		t += time.Duration(g.rnd.randint(50, 200)) * time.Millisecond
		evs = append(evs, event{offset: t, kind: audit.ArtifactServed, eco: core.NuGet, repo: "nuget-public", pkg: dep[0], version: dep[1], facts: g.other()})
	}
	return evs
}

type install struct {
	who *account
	evs []event
}

// days generates the 90 days in order and passes each day's rows, sorted by time, to fn.
func (g *generator) days(fn func(d int, rows []row) error) error {
	start := g.now - int64(90*day)
	for d := range 90 {
		day0 := start + int64(d)*int64(day)
		weekend := d%7 == 5 || d%7 == 6
		share := 1.0
		if weekend {
			share = 0.03
		}
		n := func(x float64) int {
			v := x * g.scale * share
			k := int(v)
			if g.rnd.random() < v-float64(k) {
				k++
			}
			return k
		}
		if d%15 == 0 && d > 0 {
			for _, vs := range g.versions {
				g.drift(vs, 0.10)
			}
		}
		var installs []install
		for range n(18) {
			var who *account
			if g.rnd.random() < 0.15 {
				who = g.devs[g.rnd.below(len(g.devs))]
			} else {
				who = g.cis[[]string{"ci-a", "ci-b", "ci-web", "ci-api"}[g.rnd.weighted([]int{40, 20, 20, 20})]]
			}
			evs := g.subset(g.ci, 0.5, 1.0)
			installs = append(installs, install{who, g.apply(evs, g.versions[g.rnd.below(projects)])})
		}
		for range n(6) {
			installs = append(installs, install{g.cis["ci-data"], g.pipInstall()})
		}
		for range n(6) {
			installs = append(installs, install{g.cis["ci-java"], g.mavenInstall()})
		}
		for range n(3) {
			installs = append(installs, install{g.cis["ci-dotnet"], g.nugetInstall()})
		}
		for range n(4) {
			who := g.anon
			if g.rnd.random() >= 0.03 {
				who = g.devs[g.rnd.below(len(g.devs))]
			}
			evs := g.subset(g.in.install, 0.3, 1.0)
			installs = append(installs, install{who, g.apply(evs, g.versions[g.rnd.below(projects)])})
		}
		for range n(60) {
			k := g.rnd.randint(1, 30)
			i0 := g.rnd.below(len(g.in.install) - k)
			who := g.devs[g.rnd.below(len(g.devs))]
			installs = append(installs, install{who, g.apply(g.in.install[i0:i0+k], g.versions[g.rnd.below(projects)])})
		}
		var outage [2]int64
		if g.outages[d] {
			outage[0] = day0 + int64(g.rnd.randint(9, 16))*int64(time.Hour)
			outage[1] = outage[0] + int64(30*time.Minute)
		}
		var rows []row
		for _, inst := range installs {
			lo, hi := 8.0, 18.0
			if weekend {
				lo, hi = 0, 24
			}
			t0 := day0 + int64(g.rnd.uniform(lo, hi)*3600*1e9)
			var base time.Duration
			if len(inst.evs) > 0 {
				base = inst.evs[0].offset
			}
			for _, ev := range inst.evs {
				at := t0 + int64(ev.offset-base)
				if at >= g.now {
					continue
				}
				if ev.kind == audit.ArtifactServed && ev.effect == 3 {
					// a block in an enforcing repository is a refusal
					ev.kind, ev.enforced = audit.ArtifactRefused, 1
				}
				if outage[0] <= at && at < outage[1] && ev.kind != audit.MetadataFiltered {
					ev.facts = facts{effect: 1, basis: 4, reason: "pass_through_stale", policyGen: ev.policyGen, findingsGen: ev.findingsGen}
				}
				rows = append(rows, row{at: at, who: inst.who, ev: ev, dayIndex: d, id: g.rnd.uuid(), reqID: g.rnd.uuid()})
			}
		}
		if !weekend {
			for _, dev := range g.devs {
				at := day0 + int64(g.rnd.uniform(8, 10)*3600*1e9)
				if at < g.now {
					rows = append(rows, row{at: at, signIn: true, who: dev, dayIndex: d, id: g.rnd.uuid()})
				}
			}
		}
		slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(a.at, b.at) })
		if err := fn(d, rows); err != nil {
			return err
		}
	}
	return nil
}

// auditEvent is the row as decant records it.
func (r row) auditEvent() (audit.Event, error) {
	ms := r.at / 1e6
	if r.signIn {
		return audit.Event{ID: audit.EventID(r.id.canonical(ms)), At: time.Unix(0, r.at), Kind: audit.SignIn,
			Actor: core.ActorID(r.who.id), Source: r.who.source, Detail: json.RawMessage(`{"provider":"dex1"}`)}, nil
	}
	ev := r.ev
	out := audit.Event{
		ID:        audit.EventID(r.id.canonical(ms)),
		RequestID: r.reqID.hex(ms),
		At:        time.Unix(0, r.at),
		Kind:      ev.kind,
		Consumer: core.Consumer{ID: r.who.id, Kind: r.who.kind, Credential: r.who.credential, Groups: r.who.groups,
			Source: r.who.source},
		Repo:    ev.repo,
		Package: core.PackageRef{Ecosystem: ev.eco, Name: ev.eco.NormalizeName(ev.pkg)},
		Version: ev.version,
		Decision: audit.DecisionFacts{
			Effect: core.Effect(ev.effect), Enforced: ev.enforced == 1, Basis: core.Basis(ev.basis),
			Reason: core.ReasonCode(ev.reason), Rule: core.RuleID(ev.rule), FindingIDs: ev.findings,
			TopSeverity: core.Severity(ev.severity),
			PolicyGen:   uint64(ev.policyGen + r.dayIndex/7), FindingsGen: uint64(ev.findingsGen + r.dayIndex*24),
		},
	}
	if ev.detail != nil {
		b, err := json.Marshal(ev.detail.metadata())
		if err != nil {
			return audit.Event{}, err
		}
		out.Detail = b
	}
	return out, nil
}

// metadata writes the detail back, with synthetic versions whose lengths add up to the measured
// ones.
func (d *metaDetail) metadata() audit.MetadataDetail {
	m := audit.MetadataDetail{Listed: d.listed, Withheld: d.withheld, PassedThrough: d.passedThrough}
	for _, g := range d.groups {
		og := audit.OutcomeGroup{Facts: g.facts, Versions: make([]string, g.versions)}
		for i := range og.Versions {
			v := fmt.Sprintf("1.0.%d", i)
			if !g.pip {
				v = fmt.Sprintf("0.%d.%d", i/100, i%100)
				if want := g.chars/g.versions + min(1, max(0, g.chars%g.versions-i)); want > len(v)+1 {
					v += "-" + strings.Repeat("x", want-len(v)-1)
				}
			}
			og.Versions[i] = v
		}
		m.Groups = append(m.Groups, og)
	}
	return m
}
