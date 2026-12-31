// SPDX-License-Identifier: AGPL-3.0-or-later

package composer

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

const maxJSONDepth = 10000

var (
	errJSONSyntax = errors.New("invalid JSON")
	errJSONDepth  = errors.New("JSON nesting depth exceeded")
)

// jsonStrChar classifies bytes inside a JSON string for a single-branch ASCII scan:
// 0 = safe ASCII char, 1 = '"', 2 = '\\', 3 = control (< 0x20), 4 = non-ASCII (>= 0x80).
var jsonStrChar = func() [256]uint8 {
	var t [256]uint8
	for i := range 0x20 {
		t[i] = 3
	}
	t['"'] = 1
	t['\\'] = 2
	for i := 0x80; i < 256; i++ {
		t[i] = 4
	}
	return t
}()

// jsonSimpleChar is true for ASCII bytes that encoding/json.Marshal writes verbatim inside quotes
// (0x20..0x7e excluding '"', '\\', '<', '>', '&').
var jsonSimpleChar = func() [256]bool {
	var t [256]bool
	for i := 0x20; i < 0x7f; i++ {
		t[i] = true
	}
	t['"'] = false
	t['\\'] = false
	t['<'] = false
	t['>'] = false
	t['&'] = false
	return t
}()

// appendJSONString appends s encoded identically to encoding/json.Marshal(s), avoiding
// reflection and heap allocation on the common ASCII fast path.
func appendJSONString(dst []byte, s string) []byte {
	for i := range len(s) {
		if !jsonSimpleChar[s[i]] {
			b, _ := json.Marshal(s)
			return append(dst, b...)
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	dst = append(dst, '"')
	return dst
}

// appendJSONStringBytes is appendJSONString for a []byte input.
func appendJSONStringBytes(dst, s []byte) []byte {
	for i := range len(s) {
		if !jsonSimpleChar[s[i]] {
			b, _ := json.Marshal(string(s))
			return append(dst, b...)
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	dst = append(dst, '"')
	return dst
}

func isSimpleJSONString(s string) bool {
	for i := range len(s) {
		if !jsonSimpleChar[s[i]] {
			return false
		}
	}
	return true
}

// jsonScanner is a zero-allocation RFC 8259 JSON scanner operating directly over an immutable
// byte slice. Spans returned index into b with no leading or trailing whitespace.
type jsonScanner struct {
	b   []byte
	pos int
}

func (s *jsonScanner) skipWS() {
	b := s.b
	p := s.pos
	for p < len(b) {
		c := b[p]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			p++
			continue
		}
		break
	}
	s.pos = p
}

func (s *jsonScanner) peek() byte {
	s.skipWS()
	if s.pos >= len(s.b) {
		return 0
	}
	return s.b[s.pos]
}

func (s *jsonScanner) expectByte(want byte) bool {
	s.skipWS()
	if s.pos < len(s.b) && s.b[s.pos] == want {
		s.pos++
		return true
	}
	return false
}

func (s *jsonScanner) eof() bool {
	s.skipWS()
	return s.pos == len(s.b)
}

func hexVal(c byte) (uint32, bool) {
	switch {
	case '0' <= c && c <= '9':
		return uint32(c - '0'), true
	case 'a' <= c && c <= 'f':
		return uint32(c-'a') + 10, true
	case 'A' <= c && c <= 'F':
		return uint32(c-'A') + 10, true
	}
	return 0, false
}

func parseHex4(b []byte) (rune, bool) {
	if len(b) < 4 {
		return 0, false
	}
	d0, ok0 := hexVal(b[0])
	d1, ok1 := hexVal(b[1])
	d2, ok2 := hexVal(b[2])
	d3, ok3 := hexVal(b[3])
	if !ok0 || !ok1 || !ok2 || !ok3 {
		return 0, false
	}
	return rune(d0<<12 | d1<<8 | d2<<4 | d3), true
}

// readString scans a JSON string starting at the next non-whitespace byte and returns
// its quoted span [start:end] inside s.b along with whether any escape was seen.
func (s *jsonScanner) readString() (start, end int, escaped bool, err error) {
	s.skipWS()
	b := s.b
	p := s.pos
	if p >= len(b) || b[p] != '"' {
		return 0, 0, false, errJSONSyntax
	}
	start = p
	p++
	for p < len(b) {
		cls := jsonStrChar[b[p]]
		if cls == 0 {
			p++
			continue
		}
		switch cls {
		case 1: // '"'
			s.pos = p + 1
			return start, p + 1, escaped, nil
		case 2: // '\\'
			escaped = true
			p++
			if p >= len(b) {
				return 0, 0, false, errJSONSyntax
			}
			switch b[p] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p++
			case 'u':
				p++
				r1, ok := parseHex4(b[p:])
				if !ok {
					return 0, 0, false, errJSONSyntax
				}
				p += 4
				if utf16.IsSurrogate(r1) {
					if r1 >= 0xdc00 {
						// Lone low surrogate; reject as jsontext does by default.
						return 0, 0, false, errJSONSyntax
					}
					if p+6 > len(b) || b[p] != '\\' || b[p+1] != 'u' {
						return 0, 0, false, errJSONSyntax
					}
					r2, ok := parseHex4(b[p+2:])
					if !ok || r2 < 0xdc00 || r2 > 0xdfff {
						return 0, 0, false, errJSONSyntax
					}
					p += 6
				}
			default:
				return 0, 0, false, errJSONSyntax
			}
		case 3: // control < 0x20
			return 0, 0, false, errJSONSyntax
		case 4: // non-ASCII UTF-8
			r, w := utf8.DecodeRune(b[p:])
			if r == utf8.RuneError && w == 1 {
				return 0, 0, false, errJSONSyntax
			}
			p += w
		}
	}
	return 0, 0, false, errJSONSyntax
}

// unquoteStringBytes returns the unquoted UTF-8 bytes of a validated JSON string span.
// When escaped is false, it returns a direct subslice of b with zero allocations.
func unquoteStringBytes(b []byte, start, end int, escaped bool, scratch []byte) ([]byte, error) {
	if !escaped {
		return b[start+1 : end-1], nil
	}
	return jsontext.AppendUnquote(scratch[:0], b[start:end])
}

// skipValue validates and skips one complete JSON value, returning its trimmed span [start:end].
func (s *jsonScanner) skipValue() (int, int, error) {
	return s.skipValueDepth(0)
}

func (s *jsonScanner) skipValueDepth(depth int) (int, int, error) {
	s.skipWS()
	b := s.b
	if s.pos >= len(b) {
		return 0, 0, errJSONSyntax
	}
	start := s.pos
	switch b[start] {
	case '"':
		_, end, _, err := s.readString()
		return start, end, err
	case '{':
		if depth >= maxJSONDepth {
			return 0, 0, errJSONDepth
		}
		s.pos++
		s.skipWS()
		if s.pos < len(b) && b[s.pos] == '}' {
			s.pos++
			return start, s.pos, nil
		}
		for {
			if _, _, _, err := s.readString(); err != nil {
				return 0, 0, err
			}
			if !s.expectByte(':') {
				return 0, 0, errJSONSyntax
			}
			if _, _, err := s.skipValueDepth(depth + 1); err != nil {
				return 0, 0, err
			}
			s.skipWS()
			if s.pos >= len(b) {
				return 0, 0, errJSONSyntax
			}
			if b[s.pos] == ',' {
				s.pos++
				continue
			}
			if b[s.pos] == '}' {
				s.pos++
				return start, s.pos, nil
			}
			return 0, 0, errJSONSyntax
		}
	case '[':
		if depth >= maxJSONDepth {
			return 0, 0, errJSONDepth
		}
		s.pos++
		s.skipWS()
		if s.pos < len(b) && b[s.pos] == ']' {
			s.pos++
			return start, s.pos, nil
		}
		for {
			if _, _, err := s.skipValueDepth(depth + 1); err != nil {
				return 0, 0, err
			}
			s.skipWS()
			if s.pos >= len(b) {
				return 0, 0, errJSONSyntax
			}
			if b[s.pos] == ',' {
				s.pos++
				continue
			}
			if b[s.pos] == ']' {
				s.pos++
				return start, s.pos, nil
			}
			return 0, 0, errJSONSyntax
		}
	case 't':
		if start+4 <= len(b) && b[start+1] == 'r' && b[start+2] == 'u' && b[start+3] == 'e' {
			s.pos = start + 4
			return start, s.pos, nil
		}
		return 0, 0, errJSONSyntax
	case 'f':
		if start+5 <= len(b) && b[start+1] == 'a' && b[start+2] == 'l' && b[start+3] == 's' && b[start+4] == 'e' {
			s.pos = start + 5
			return start, s.pos, nil
		}
		return 0, 0, errJSONSyntax
	case 'n':
		if start+4 <= len(b) && b[start+1] == 'u' && b[start+2] == 'l' && b[start+3] == 'l' {
			s.pos = start + 4
			return start, s.pos, nil
		}
		return 0, 0, errJSONSyntax
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		end, err := scanJSONNumber(b, start)
		if err != nil {
			return 0, 0, err
		}
		s.pos = end
		return start, end, nil
	default:
		return 0, 0, errJSONSyntax
	}
}

func scanJSONNumber(b []byte, p int) (int, error) {
	if b[p] == '-' {
		p++
		if p >= len(b) {
			return 0, errJSONSyntax
		}
	}
	if b[p] == '0' {
		p++
	} else if '1' <= b[p] && b[p] <= '9' {
		p++
		for p < len(b) && '0' <= b[p] && b[p] <= '9' {
			p++
		}
	} else {
		return 0, errJSONSyntax
	}
	if p < len(b) && b[p] == '.' {
		p++
		if p >= len(b) || b[p] < '0' || b[p] > '9' {
			return 0, errJSONSyntax
		}
		p++
		for p < len(b) && '0' <= b[p] && b[p] <= '9' {
			p++
		}
	}
	if p < len(b) && (b[p] == 'e' || b[p] == 'E') {
		p++
		if p < len(b) && (b[p] == '+' || b[p] == '-') {
			p++
		}
		if p >= len(b) || b[p] < '0' || b[p] > '9' {
			return 0, errJSONSyntax
		}
		p++
		for p < len(b) && '0' <= b[p] && b[p] <= '9' {
			p++
		}
	}
	return p, nil
}
