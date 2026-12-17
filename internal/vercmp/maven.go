// SPDX-License-Identifier: Apache-2.0
//
// This file is a Go translation of org.apache.maven.artifact.versioning.ComparableVersion
// from maven-artifact 3.10.2, which is Copyright The Apache Software Foundation and licensed
// under the Apache License, Version 2.0. It stays under that licence, not the project's: see
// LICENSES/Apache-2.0.txt and NOTICE at the repository root.
//
// Changed by Ottawa Cloud Consulting Inc., 2026: translated from Java to Go, the item tree
// flattened into one slice, numbers kept as digit strings, and fitted to this package's
// Comparer interface.

package vercmp

import (
	"cmp"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// mavenComparer orders versions as ComparableVersion in maven-artifact 3.10.2 does, the class
// that OSV's Maven ranges are written against. It ports that class, which is Copyright The
// Apache Software Foundation and licensed under the Apache License, Version 2.0. Parse accepts
// every string, as ComparableVersion does.
//
// The order is not transitive: 2.2.1.0-RC1 < 2.2.1 < 2.2.1.QA-10278 < 2.2.1.0-RC1.
type mavenComparer struct{}

// mavenVersion is ComparableVersion's item tree, flattened. ComparableVersion opens a sub-list
// at a hyphen and where digits and letters meet, appends it as the last item of the current
// list, and never returns to the parent. So every list is some scalars followed by at most one
// sub-list, and items holds the lists in order, with a mavenList item where a sub-list starts.
type mavenVersion struct {
	raw      string
	itemsBuf [8]mavenItem
	items    []mavenItem
}

type mavenKind uint8

const (
	mavenNumber mavenKind = iota
	mavenText
	mavenList
)

// mavenItem is a number, a qualifier, or the start of a sub-list.
//
// A number's rank is the class that ComparableVersion stores it in, chosen by the length of
// its digits after leading ASCII zeros: int up to 9 digits, long up to 18, BigInteger beyond.
// A lower class always orders first. s holds the value in ASCII digits without leading zeros,
// and is empty for zero.
//
// A qualifier's rank is its place in mavenQualifiers, or mavenOther for any other qualifier,
// which s then holds.
type mavenItem struct {
	kind mavenKind
	rank uint8
	s    string
}

var mavenQualifiers = [...]string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

const (
	mavenRelease = 5 // the rank of "", which a version without a qualifier compares as
	mavenOther   = uint8(len(mavenQualifiers))
)

func (mavenComparer) Parse(s string) (Version, error) {
	v := &mavenVersion{raw: s}
	v.items = parseMaven(s, v.itemsBuf[:0])
	return v, nil
}

func (v *mavenVersion) Compare(other Version) (int, error) {
	w, ok := other.(*mavenVersion)
	if !ok {
		return 0, fmt.Errorf("%w: maven and %T", ErrIncomparable, other)
	}
	return compareMaven(v.items, w.items), nil
}

func (v *mavenVersion) String() string { return v.raw }

// mavenParser builds the flattened list. Items from list onwards belong to the current list.
type mavenParser struct {
	items []mavenItem
	list  int
}

// parseMaven follows ComparableVersion.parseVersion.
func parseMaven(raw string, dst []mavenItem) []mavenItem {
	v := javaLower(raw)
	p := mavenParser{items: dst}
	isDigit := false
	start := 0
	for i := 0; i < len(v); {
		r, n := rune(v[i]), 1
		if r >= utf8.RuneSelf {
			r, n = utf8.DecodeRuneInString(v[i:])
		}
		switch {
		case r == '.' || r == '-':
			if i == start {
				p.add(mavenItem{kind: mavenNumber})
			} else {
				p.add(mavenToken(isDigit, v[start:i]))
			}
			start = i + n
			if r == '-' {
				p.open()
			}
		case javaDigit(r):
			// 1.0.0.X1 < 1.0.0-X2: a qualifier followed by digits opens a list, as a hyphen does.
			if !isDigit && i > start {
				if len(p.items) > p.list {
					p.open()
				}
				p.add(mavenQualifier(v[start:i], true))
				start = i
				p.open()
			}
			isDigit = true
		default:
			if isDigit && i > start {
				p.add(mavenToken(true, v[start:i]))
				start = i
				p.open()
			}
			isDigit = false
		}
		i += n
	}
	if len(v) > start {
		if !isDigit && len(p.items) > p.list {
			p.open()
		}
		p.add(mavenToken(isDigit, v[start:]))
	}
	p.trim()
	for n := len(p.items); n > 0 && p.items[n-1].kind == mavenList; n-- {
		p.items = p.items[:n-1]
	}
	return p.items
}

func (p *mavenParser) add(it mavenItem) { p.items = append(p.items, it) }

// open starts a sub-list as the last item of the current list. ListItem.normalize removes a
// list's trailing null items, a sub-list that ends up empty among them. The current list is
// complete here, so its trailing nulls go now. parseMaven drops the empty sub-lists at the end.
func (p *mavenParser) open() {
	p.trim()
	p.items = append(p.items, mavenItem{kind: mavenList})
	p.list = len(p.items)
}

func (p *mavenParser) trim() {
	for len(p.items) > p.list && p.items[len(p.items)-1].vsNull() == 0 {
		p.items = p.items[:len(p.items)-1]
	}
}

func mavenToken(isDigit bool, s string) mavenItem {
	if isDigit {
		return mavenNumberItem(s)
	}
	return mavenQualifier(s, false)
}

// mavenNumberItem follows parseItem and stripLeadingZeroes, which strips leading ASCII zeros
// but keeps a run of nothing but zeros whole. So 0000000000 is a long, and 0000000000.1 orders
// after 0.1.
func mavenNumberItem(digits string) mavenItem {
	t := strings.TrimLeft(digits, "0")
	if t == "" {
		return mavenItem{kind: mavenNumber, rank: mavenNumberRank(len(digits))}
	}
	length := len(t)
	for i := 0; i < len(t); i++ {
		if t[i] >= utf8.RuneSelf {
			length = utf8.RuneCountInString(t)
			t = asciiDigits(t)
			break
		}
	}
	return mavenItem{kind: mavenNumber, rank: mavenNumberRank(length), s: t}
}

func mavenNumberRank(length int) uint8 {
	switch {
	case length <= 9:
		return 0
	case length <= 18:
		return 1
	}
	return 2
}

// asciiDigits writes decimal digits from any script as ASCII digits without leading zeros, the
// value Integer.parseInt reads from them. Unicode encodes each script's digits zero to nine in
// one run, and every run in the Basic Multilingual Plane is its own range in unicode.Nd.
func asciiDigits(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		d := r - '0'
		if r >= utf8.RuneSelf {
			for _, rg := range unicode.Nd.R16 {
				if rune(rg.Lo) <= r && r <= rune(rg.Hi) {
					d = (r - rune(rg.Lo)) % 10
					break
				}
			}
		}
		if d != 0 || len(b) > 0 {
			b = append(b, byte('0'+d))
		}
	}
	return string(b)
}

// mavenQualifier follows StringItem's constructor: a, b and m directly before a digit stand
// for alpha, beta and milestone, and ga, final, release and cr are aliases.
func mavenQualifier(s string, followedByDigit bool) mavenItem {
	if followedByDigit {
		switch s {
		case "a":
			s = "alpha"
		case "b":
			s = "beta"
		case "m":
			s = "milestone"
		}
	}
	switch s {
	case "ga", "final", "release":
		s = ""
	case "cr":
		s = "rc"
	}
	for i, q := range mavenQualifiers {
		if s == q {
			return mavenItem{kind: mavenText, rank: uint8(i)}
		}
	}
	return mavenItem{kind: mavenText, rank: mavenOther, s: s}
}

// javaDigit is Character.isDigit on one UTF-16 unit. A digit outside the Basic Multilingual
// Plane is two surrogate units to Java, and neither is a digit.
func javaDigit(r rune) bool {
	if r < utf8.RuneSelf {
		return '0' <= r && r <= '9'
	}
	return r <= 0xffff && unicode.IsDigit(r)
}

// javaLower is String.toLowerCase(Locale.ENGLISH), except that it lowers a Greek capital sigma
// to σ wherever it stands, where Java writes ς at the end of a word.
func javaLower(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			var b strings.Builder
			b.Grow(len(s))
			for _, r := range s {
				if r == 'İ' {
					b.WriteString("i̇")
					continue
				}
				b.WriteRune(unicode.ToLower(r))
			}
			return b.String()
		}
		if 'A' <= c && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasUpper {
		return s
	}
	return strings.ToLower(s)
}

// compareMaven follows ListItem.compareTo. Lists compare item by item, and a list that runs
// out compares its partner's remaining items against null. A sub-list is the last item of its
// list, so two sub-lists at the same place decide the comparison, and the loop moves into them.
func compareMaven(a, b []mavenItem) int {
	i, j := 0, 0
	for {
		switch {
		case i == len(a) && j == len(b):
			return 0
		case i == len(a):
			return -restVsNull(b[j:])
		case j == len(b):
			return restVsNull(a[i:])
		}
		x, y := a[i], b[j]
		switch {
		case x.kind == mavenList && y.kind == mavenList:
		case x.kind == mavenList:
			// 1-1 < 1.1, 1-1 > 1-sp
			if y.kind == mavenNumber {
				return -1
			}
			return 1
		case y.kind == mavenList:
			if x.kind == mavenNumber {
				return 1
			}
			return -1
		default:
			if c := compareMavenScalars(x, y); c != 0 {
				return c
			}
		}
		i++
		j++
	}
}

// restVsNull compares the rest of a list, its sub-lists included, against null: the first
// item that is not null decides.
func restVsNull(items []mavenItem) int {
	for _, it := range items {
		if c := it.vsNull(); c != 0 {
			return c
		}
	}
	return 0
}

// vsNull compares a scalar against null, as a missing item: 1.0 == 1, 1.1 > 1, 1-rc < 1 and
// 1-sp > 1. A sub-list's items follow it, so it compares as null itself.
func (it mavenItem) vsNull() int {
	switch it.kind {
	case mavenNumber:
		if it.s == "" {
			return 0
		}
		return 1
	case mavenText:
		return cmp.Compare(it.rank, mavenRelease)
	}
	return 0
}

// compareMavenScalars orders two numbers by class then value, and two qualifiers by rank, then
// two other qualifiers as Java strings. A number orders after a qualifier.
func compareMavenScalars(x, y mavenItem) int {
	switch {
	case x.kind != y.kind:
		if x.kind == mavenNumber {
			return 1
		}
		return -1
	case x.kind == mavenNumber:
		if c := cmp.Compare(x.rank, y.rank); c != 0 {
			return c
		}
		if c := cmp.Compare(len(x.s), len(y.s)); c != 0 {
			return c
		}
		return strings.Compare(x.s, y.s)
	}
	if c := cmp.Compare(x.rank, y.rank); c != 0 || x.rank != mavenOther {
		return c
	}
	return compareUTF16(x.s, y.s)
}

// compareUTF16 is String.compareTo, which orders by UTF-16 unit. That differs from code point
// order where a character above U+FFFF, whose first unit is a surrogate, meets one from U+E000
// to U+FFFF.
func compareUTF16(a, b string) int {
	for a != "" && b != "" {
		if a[0] < utf8.RuneSelf && b[0] < utf8.RuneSelf {
			if a[0] != b[0] {
				if a[0] < b[0] {
					return -1
				}
				return 1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ra, na := utf8.DecodeRuneInString(a)
		rb, nb := utf8.DecodeRuneInString(b)
		if ra != rb {
			if c := cmp.Compare(firstUTF16Unit(ra), firstUTF16Unit(rb)); c != 0 {
				return c
			}
			return cmp.Compare(ra, rb)
		}
		a, b = a[na:], b[nb:]
	}
	return cmp.Compare(len(a), len(b))
}

func firstUTF16Unit(r rune) rune {
	if r < 0x10000 {
		return r
	}
	return 0xd800 + (r-0x10000)>>10
}
