// SPDX-License-Identifier: AGPL-3.0-or-later

package vercmp

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// pypiComparer parses and orders PyPI versions as packaging 26.2's Version does, which is the
// packaging that pip 26.2.1 vendors. It accepts every version that packaging accepts, and also
// one holding a number longer than CPython's default limit of 4300 digits.
type pypiComparer struct{}

// pypiVersion holds the comparison key of packaging's _cmpkey: the epoch, the release without
// trailing zeros, a suffix that orders the pre, post and dev segments, and the local segment.
type pypiVersion struct {
	raw        string
	epoch      pyNum
	releaseBuf [4]pyNum
	release    []pyNum
	suffix     [3]suffixPart
	local      []localPart
}

// pyNum is a number of any size, as packaging reads one into a Python int: its decimal digits
// with no leading zeros, so zero is "".
type pyNum string

func (a pyNum) compare(b pyNum) int {
	if len(a) != len(b) {
		return cmp.Compare(len(a), len(b))
	}
	for i := range len(a) {
		if a[i] != b[i] {
			return cmp.Compare(a[i], b[i])
		}
	}
	return 0
}

type suffixPart struct {
	rank uint8
	n    pyNum
}

// The pre ranks of the suffix. A dev release with no pre or post segment sorts before every
// pre-release of its release, and a release with no pre segment after them.
const (
	preDevOnly = iota
	preAlpha
	preBeta
	preRC
	preNone
)

// localPart is one segment of a local version. A number sorts after any string.
type localPart struct {
	isNum bool
	n     pyNum
	s     string
}

func (pypiComparer) Parse(s string) (Version, error) {
	var v pypiVersion
	if err := scanPEP440Into(s, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func (v *pypiVersion) Compare(other Version) (int, error) {
	w, ok := other.(*pypiVersion)
	if !ok {
		return 0, fmt.Errorf("%w: pypi and %T", ErrIncomparable, other)
	}
	return comparePyPI(v, w), nil
}

func comparePyPI(v, w *pypiVersion) int {
	if c := v.epoch.compare(w.epoch); c != 0 {
		return c
	}
	if c := compareNums(v.release, w.release); c != 0 {
		return c
	}
	for i := range v.suffix {
		a, b := v.suffix[i], w.suffix[i]
		if a.rank != b.rank {
			return cmp.Compare(a.rank, b.rank)
		}
		if c := a.n.compare(b.n); c != 0 {
			return c
		}
	}
	if (v.local == nil) != (w.local == nil) {
		if v.local == nil {
			return -1
		}
		return 1
	}
	if v.local == nil {
		return 0
	}
	return slices.CompareFunc(v.local, w.local, func(a, b localPart) int {
		switch {
		case a.isNum && b.isNum:
			return a.n.compare(b.n)
		case a.isNum != b.isNum:
			if a.isNum {
				return 1
			}
			return -1
		}
		return strings.Compare(a.s, b.s)
	})
}

func (v *pypiVersion) String() string { return v.raw }

func compareNums(a, b []pyNum) int {
	for i := range min(len(a), len(b)) {
		if c := a[i].compare(b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// scanPEP440 reads s as packaging's Version does. It follows _regex in packaging/version.py:
// surrounding whitespace, an optional "v", then the epoch, release, pre, post, dev and local
// segments, all ASCII and matched without regard to case. Every optional segment is possessive,
// so a segment that matches is never given back. Its separators [._-] are optional, and a pre,
// post or dev label with no number means 0.
func scanPEP440Into(s string, v *pypiVersion) error {
	sc := pep440Scanner{s: trimPython(s)}
	*v = pypiVersion{raw: s}
	v.release = v.releaseBuf[:0]
	if sc.i < len(sc.s) && (sc.s[sc.i] == 'v' || sc.s[sc.i] == 'V') {
		sc.i++
	}

	n, ok := sc.number()
	if !ok {
		return fmt.Errorf("%w: pypi: %q", ErrInvalid, s)
	}
	if sc.i < len(sc.s) && sc.s[sc.i] == '!' {
		v.epoch = n
		sc.i++
		n, ok = sc.number()
		if !ok {
			return fmt.Errorf("%w: pypi: %q", ErrInvalid, s)
		}
	}

	v.release = append(v.release, n)
	for sc.i+1 < len(sc.s) && sc.s[sc.i] == '.' && isDigit(sc.s[sc.i+1]) {
		sc.i++
		n, _ = sc.number()
		v.release = append(v.release, n)
	}
	for len(v.release) > 0 && v.release[len(v.release)-1] == "" {
		v.release = v.release[:len(v.release)-1]
	}

	if sc.i == len(sc.s) {
		v.suffix = [3]suffixPart{{rank: preNone}, {}, {rank: 1}}
		return nil
	}

	pre, preN, hasPre := sc.segment(preLabels)
	var postN pyNum
	hasPost := false
	if sc.i+1 < len(sc.s) && sc.s[sc.i] == '-' && isDigit(sc.s[sc.i+1]) {
		sc.i++
		postN, _ = sc.number()
		hasPost = true
	} else if sc.i < len(sc.s) {
		_, postN, hasPost = sc.segment(postLabels)
	}
	var devN pyNum
	hasDev := false
	if sc.i < len(sc.s) {
		_, devN, hasDev = sc.segment(devLabels)
	}
	preRank := uint8(preNone)
	switch {
	case hasPre:
		preRank = pre
	case !hasPost && hasDev:
		preRank = preDevOnly
	}
	var postRank, devRank uint8 = 0, 1
	if hasPost {
		postRank = 1
	}
	if hasDev {
		devRank = 0
	}
	v.suffix = [3]suffixPart{{preRank, preN}, {postRank, postN}, {devRank, devN}}

	if sc.i+1 < len(sc.s) && sc.s[sc.i] == '+' && isAlnum(sc.s[sc.i+1]) {
		sc.i++
		v.local = append(v.local, sc.localPart())
		for sc.i+1 < len(sc.s) && isSep(sc.s[sc.i]) && isAlnum(sc.s[sc.i+1]) {
			sc.i++
			v.local = append(v.local, sc.localPart())
		}
	}

	if sc.i != len(sc.s) {
		return fmt.Errorf("%w: pypi: %q", ErrInvalid, s)
	}
	return nil
}

type label struct {
	text string
	rank uint8
}

// The labels in the order the alternations of _regex try them.
var (
	preLabels = []label{
		{"alpha", preAlpha}, {"a", preAlpha}, {"beta", preBeta}, {"b", preBeta},
		{"preview", preRC}, {"pre", preRC}, {"c", preRC}, {"rc", preRC},
	}
	postLabels = []label{{"post", 0}, {"rev", 0}, {"r", 0}}
	devLabels  = []label{{"dev", 0}}
)

type pep440Scanner struct {
	s string
	i int
}

func isSep(c byte) bool {
	return c == '.' || c == '_' || c == '-'
}

func matchASCIILower(s string, i int, lower string) bool {
	if len(s)-i < len(lower) {
		return false
	}
	for k := 0; k < len(lower); k++ {
		c := s[i+k]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[k] {
			return false
		}
	}
	return true
}

func (sc *pep440Scanner) segment(labels []label) (rank uint8, n pyNum, ok bool) {
	if sc.i >= len(sc.s) {
		return 0, "", false
	}
	start := sc.i
	if isSep(sc.s[sc.i]) {
		sc.i++
	}
	for _, l := range labels {
		if matchASCIILower(sc.s, sc.i, l.text) {
			sc.i += len(l.text)
			if sc.i < len(sc.s) && isSep(sc.s[sc.i]) {
				sc.i++
			}
			n, _ = sc.number()
			return l.rank, n, true
		}
	}
	sc.i = start
	return 0, "", false
}

func (sc *pep440Scanner) number() (pyNum, bool) {
	start := sc.i
	for sc.i < len(sc.s) && sc.s[sc.i] == '0' {
		sc.i++
	}
	digits := sc.i
	for sc.i < len(sc.s) && isDigit(sc.s[sc.i]) {
		sc.i++
	}
	return pyNum(sc.s[digits:sc.i]), sc.i > start
}

func (sc *pep440Scanner) localPart() localPart {
	start := sc.i
	allDigits := true
	for sc.i < len(sc.s) && isAlnum(sc.s[sc.i]) {
		if !isDigit(sc.s[sc.i]) {
			allDigits = false
		}
		sc.i++
	}
	seg := sc.s[start:sc.i]
	if !allDigits {
		return localPart{s: strings.ToLower(seg)}
	}
	return localPart{isNum: true, n: pyNum(strings.TrimLeft(seg, "0"))}
}

func isAlnum(b byte) bool {
	return isDigit(b) || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

// trimPython strips what Python's \s matches in a str pattern, which is what str.isspace
// accepts: the oracle listed every such code point under Python 3.12.0.
func trimPython(s string) string {
	for len(s) > 0 {
		b := s[0]
		if b < utf8.RuneSelf {
			if !((b >= '\t' && b <= '\r') || (b >= 0x1c && b <= ' ')) {
				break
			}
			s = s[1:]
			continue
		}
		r, n := utf8.DecodeRuneInString(s)
		if !pySpace(r) {
			break
		}
		s = s[n:]
	}
	for len(s) > 0 {
		b := s[len(s)-1]
		if b < utf8.RuneSelf {
			if !((b >= '\t' && b <= '\r') || (b >= 0x1c && b <= ' ')) {
				break
			}
			s = s[:len(s)-1]
			continue
		}
		r, n := utf8.DecodeLastRuneInString(s)
		if !pySpace(r) {
			break
		}
		s = s[:len(s)-n]
	}
	return s
}

func pySpace(r rune) bool {
	switch {
	case '\t' <= r && r <= '\r', 0x1c <= r && r <= ' ', 0x2000 <= r && r <= 0x200a:
		return true
	}
	switch r {
	case 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return false
}
