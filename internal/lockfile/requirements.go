// SPDX-License-Identifier: AGPL-3.0-or-later

package lockfile

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

// requirement is a PEP 508 name, its optional extras, and the rest of the requirement.
var requirement = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)

// comment is pip's: a # at the start of a line or after whitespace, to the end of the line.
var comment = regexp.MustCompile(`(^|\s)#.*$`)

// parseRequirements reads each requirement that pins one version with ==, as pip freeze writes
// them. A line ending in a backslash continues on the next, as pip's join_lines reads it: a line
// that is only a comment neither continues nor is continued, and the entry is named by the line
// where it starts. Comments and blank lines are left out. An option line, a direct reference such
// as name @ URL, and any requirement that is not one == pin are skipped. Environment markers after
// ; and per-requirement options such as --hash are ignored.
func parseRequirements(b []byte) (File, error) {
	var f File
	var joined []byte
	// Lines are cut from rest one at a time, not split up front, and a blank line allocates
	// nothing, so that a file of many short lines takes no memory per line.
	rest, more := strings.ReplaceAll(string(b), "\r\n", "\n"), true
	next := func() (line string) {
		line, rest, more = strings.Cut(rest, "\n")
		return line
	}
	for i := 0; more; i++ {
		start := i + 1
		line := next()
		last := line
		if strings.HasSuffix(last, `\`) && !onlyComment(last) && more {
			// Each continued line drops its backslash for a space, appended in place so that
			// joining n lines takes time in proportion to their length, not n times it.
			joined = append(joined[:0], line...)
			for strings.HasSuffix(last, `\`) && !onlyComment(last) && more {
				i++
				last = next()
				joined = append(append(joined[:len(joined)-1], ' '), last...)
			}
			line = string(joined)
		}
		line = strings.TrimSuffix(line, `\`)
		if strings.IndexByte(line, '#') >= 0 {
			line = comment.ReplaceAllString(line, "")
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		where := "line " + strconv.Itoa(start)
		switch {
		case strings.HasPrefix(line, "-"):
			f.skip(where, "a pip option, not a requirement: %s", line)
			continue
		}
		req := line
		if j := optionStart(req); j >= 0 {
			req = req[:j]
		}
		req, _, _ = strings.Cut(req, ";")
		req = strings.TrimSpace(req)
		m := requirement.FindStringSubmatch(req)
		if m == nil {
			f.skip(where, "not a requirement with a package name: %s", line)
			continue
		}
		name, spec := m[1], strings.TrimSpace(m[2])
		if strings.HasPrefix(spec, "@") {
			f.skip(where, "a direct reference, not an == pin: %s", line)
			continue
		}
		version, ok := pin(spec)
		if !ok {
			f.skip(where, "not one == pin of a version: %s", line)
			continue
		}
		if err := f.add(Entry{Where: where, Ecosystem: core.PyPI, Name: name, Version: version}); err != nil {
			return File{}, err
		}
	}
	return f, nil
}

// onlyComment reports whether line is a comment and nothing else, which pip never joins.
func onlyComment(line string) bool { return strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") }

// optionStart is the index of the first per-requirement option, such as --hash=..., in a
// requirement line, or -1.
func optionStart(line string) int {
	for j := 1; j < len(line)-1; j++ {
		if line[j] == '-' && line[j+1] == '-' && (line[j-1] == ' ' || line[j-1] == '\t') {
			return j
		}
	}
	return -1
}

// pin returns the version of a specifier list that is exactly one == clause with no wildcard.
func pin(spec string) (string, bool) {
	v, ok := strings.CutPrefix(spec, "==")
	if !ok || strings.HasPrefix(v, "=") {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, ",*<>=!~ \t") {
		return "", false
	}
	return v, true
}
