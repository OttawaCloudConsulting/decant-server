// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"errors"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func mavenFor(t *testing.T) Comparer {
	t.Helper()
	c, ok := For(core.Maven)
	if !ok {
		t.Fatal("For(maven) returned no comparer")
	}
	return c
}

func mavenCompare(t *testing.T, c Comparer, a, b string) int {
	t.Helper()
	va, err := c.Parse(a)
	if err != nil {
		t.Fatalf("Parse(%q): %v", a, err)
	}
	vb, err := c.Parse(b)
	if err != nil {
		t.Fatalf("Parse(%q): %v", b, err)
	}
	got, err := va.Compare(vb)
	if err != nil {
		t.Fatalf("Compare(%q, %q): %v", a, b, err)
	}
	return cmpInt(got, 0)
}

// mavenOrderFile is testdata/maven-order.json, which scripts/vercmp-crosscheck writes and checks
// against ComparableVersion itself. Ordered and Equal transcribe ComparableVersionTest from
// maven-artifact 3.10.2: in an ordered list every version orders before every later one, and in
// an equal list every pair is equal. Each pair holds two versions and ComparableVersion's sign.
type mavenOrderFile struct {
	MavenArtifact string      `json:"maven_artifact"`
	Source        string      `json:"source"`
	Ordered       [][]string  `json:"ordered"`
	Equal         [][]string  `json:"equal"`
	Pairs         [][3]string `json:"pairs"`
}

func TestComparableVersionTest(t *testing.T) {
	var f mavenOrderFile
	readJSON(t, "testdata/maven-order.json", &f)
	c := mavenFor(t)
	for _, l := range f.Ordered {
		for i := range l {
			for j := i + 1; j < len(l); j++ {
				if got := mavenCompare(t, c, l[i], l[j]); got != -1 {
					t.Errorf("Compare(%q, %q) = %d; %s orders it first", l[i], l[j], got, f.MavenArtifact)
				}
				if got := mavenCompare(t, c, l[j], l[i]); got != 1 {
					t.Errorf("Compare(%q, %q) = %d; %s orders it last", l[j], l[i], got, f.MavenArtifact)
				}
			}
		}
	}
	for _, l := range f.Equal {
		for _, a := range l {
			for _, b := range l {
				if got := mavenCompare(t, c, a, b); got != 0 {
					t.Errorf("Compare(%q, %q) = %d; %s calls them equal", a, b, got, f.MavenArtifact)
				}
			}
		}
	}
	if len(f.Ordered) < 30 || len(f.Equal) < 50 {
		t.Errorf("%d ordered and %d equal lists; the transcription is incomplete", len(f.Ordered), len(f.Equal))
	}
}

// mavenSigma are the probes where Parse departs from ComparableVersion, with what Compare
// returns. Java lowers a capital sigma at the end of a word to ς, and javaLower lowers every one
// to σ.
var mavenSigma = map[[2]string]int{
	{"1-aΣ", "1-aς"}: 1,
	{"1-aΣ", "1-aσ"}: 0,
}

func TestMavenProbes(t *testing.T) {
	var f mavenOrderFile
	readJSON(t, "testdata/maven-order.json", &f)
	c := mavenFor(t)
	for _, p := range f.Pairs {
		want := strings.Index("<=>", p[2]) - 1
		if exact, ok := mavenSigma[[2]string{p[0], p[1]}]; ok {
			if exact == want {
				t.Errorf("%q vs %q: %s now agrees with Parse; drop it from mavenSigma", p[0], p[1], f.MavenArtifact)
			}
			want = exact
		}
		if got := mavenCompare(t, c, p[0], p[1]); got != want {
			t.Errorf("Compare(%q, %q) = %d, want %d (%s says %s)", p[0], p[1], got, want, f.MavenArtifact, p[2])
		}
		if got := mavenCompare(t, c, p[1], p[0]); got != -want {
			t.Errorf("Compare(%q, %q) = %d, want %d", p[1], p[0], got, -want)
		}
	}
}

// TestMavenCycle asserts the cycle that ComparableVersion 3.10.2 holds, so that no caller may
// rely on the order being transitive.
func TestMavenCycle(t *testing.T) {
	c := mavenFor(t)
	cycle := []string{"2.2.1.0-RC1", "2.2.1", "2.2.1.QA-10278"}
	for i, a := range cycle {
		b := cycle[(i+1)%len(cycle)]
		if got := mavenCompare(t, c, a, b); got != -1 {
			t.Errorf("Compare(%q, %q) = %d, want -1", a, b, got)
		}
	}
	for _, s := range []string{"2.2.1.0-rc1", "2.2.1.0.RC1", "2.2.1.0RC1", "2.2.1.0-cr1"} {
		if got := mavenCompare(t, c, s, cycle[0]); got != 0 {
			t.Errorf("Compare(%q, %q) = %d, want 0", s, cycle[0], got)
		}
	}
}

func TestMavenParseNeverFails(t *testing.T) {
	c := mavenFor(t)
	digits := strings.Repeat("7", 10_000)
	hyphens := strings.Repeat("1-", 500_000) + "1"
	flips := strings.Repeat("1a", 500_000)
	for _, s := range []string{
		"", "-", ".", "--", "..", "-.-", " ", "\x00", "\xff", "\xff\xfe1.0", "1.\xc0", "a\xffb1",
		"latest", "[1.0,2.0)", "${revision}", "1.0-SNAPSHOT", "\U0001d7d1", "İΣ",
		digits, "0." + digits, hyphens, flips, strings.Repeat(".", 100_000), strings.Repeat("-", 100_000),
	} {
		v, err := c.Parse(s)
		if err != nil {
			t.Errorf("Parse(%.40q) = %v", s, err)
			continue
		}
		if v.String() != s {
			t.Errorf("String() = %.40q, want %.40q", v.String(), s)
		}
		if got, err := v.Compare(v); got != 0 || err != nil {
			t.Errorf("Compare(%.40q, itself) = %d, %v", s, got, err)
		}
	}
	if got := mavenCompare(t, c, hyphens, hyphens[:len(hyphens)-1]+"2"); got != -1 {
		t.Errorf("a version 500,000 lists deep compared %d with its successor, want -1", got)
	}
}

func TestMavenNumbersOfAnyLength(t *testing.T) {
	c := mavenFor(t)
	n := strings.Repeat
	tests := []struct {
		a, b string
		want int
	}{
		{"1" + n("0", 10_000), n("9", 10_000), 1},
		{"1." + n("9", 10_000), "1.1" + n("0", 10_000), -1},
		{"2." + n("9", 10_000) + "-rc1", "2." + n("9", 10_000), -1},
		{n("0", 10_000) + "5", "5", 0},
		{"1." + n("0", 10_000) + "5", "1.5", 0},
		{"1." + n("0", 10_000) + ".1", "1." + n("0", 19) + ".1", 0},
		{"9223372036854775807", "9223372036854775806", 1},
		{"9223372036854775808", "9223372036854775807", 1},
		{"18446744073709551616", "18446744073709551617", -1},
		{"170141183460469231731687303715884105728", "170141183460469231731687303715884105727", 1},
	}
	for _, tt := range tests {
		if got := mavenCompare(t, c, tt.a, tt.b); got != tt.want {
			t.Errorf("Compare(%.30q, %.30q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
		if got := mavenCompare(t, c, tt.b, tt.a); got != -tt.want {
			t.Errorf("Compare(%.30q, %.30q) = %d, want %d", tt.b, tt.a, got, -tt.want)
		}
	}
}

func TestMavenContains(t *testing.T) {
	halfOpen := core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0", Fixed: "2.0"}}}
	closed := core.VersionSet{Ranges: []core.VersionRange{{Introduced: "1.0", LastAffected: "2.0"}}}
	tests := []struct {
		name string
		set  core.VersionSet
		v    string
		want string
	}{
		{"an exact version holds every spelling Maven calls equal", core.VersionSet{Exact: []string{"1.0-RC1"}}, "1.0.rc1", "T"},
		{"an exact version holds its trailing zeros", core.VersionSet{Exact: []string{"1.2"}}, "1.2.0.0", "T"},
		{"half-open holds a snapshot of its fixed version", halfOpen, "2.0-SNAPSHOT", "T"},
		{"half-open excludes the release alias of its fixed version", halfOpen, "2.0.RELEASE", "F"},
		{"half-open excludes a service pack of its fixed version", halfOpen, "2.0-sp1", "F"},
		{"half-open excludes a milestone of its lower bound", halfOpen, "1.0-M1", "F"},
		{"closed holds the final alias of its last affected version", closed, "2.0.Final", "T"},
		{"closed excludes a build number after its last affected version", closed, "2.0-1", "F"},
		{"every string is a version", halfOpen, "latest", "F"},
	}
	c := mavenFor(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in, err := Contains(c, tt.set, tt.v)
			if got := answerOf(in, err); got != tt.want {
				t.Errorf("Contains(%+v, %q) = %v, %v; want %s", tt.set, tt.v, in, err, tt.want)
			}
		})
	}
}

func TestMavenAndNPMAreIncomparable(t *testing.T) {
	m, err := mavenFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	n, err := npmFor(t).Parse("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Compare(n); !errors.Is(err, ErrIncomparable) {
		t.Errorf("Compare(npm) error = %v, want ErrIncomparable", err)
	}
	if _, err := n.Compare(m); !errors.Is(err, ErrIncomparable) {
		t.Errorf("npm Compare(maven) error = %v, want ErrIncomparable", err)
	}
}
