// SPDX-License-Identifier: AGPL-3.0-or-later

// Command redact-fixtures removes personal data and long free text from recorded JSON
// fixtures, in place.
//
//	go run ./scripts/redact-fixtures [path ...]
//
// Each path is a JSON file or a directory searched for *.json files. With no paths it
// redacts every fixture directory that holds recorded registry responses, lockfiles or
// bills of materials. Run it after copying newly recorded files into those directories.
//
// It replaces each string value that names a person (authors, maintainers, publishers,
// copyright holders, npm stargazers, PyPI owners) with a placeholder of the same shape,
// keeps the organisations in orgs, replaces any other email address inside a string, and
// trims readme, description, release-notes, licence and deprecation text longer than maxText. Only the
// bytes of the replaced strings change, so field order and formatting stay as recorded.
// A second run changes nothing.
//
// Stdout gets one line per changed file: the number of strings replaced and the file.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var defaultPaths = []string{
	"internal/adapter/npm/testdata",
	"internal/adapter/pypi/testdata",
	"internal/adapter/nuget/testdata",
	"internal/adapter/composer/testdata",
	"internal/lockfile/testdata",
	"scripts/slice-e2e/lockfiles",
}

const (
	placeholderName  = "Example Maintainer"
	placeholderEmail = "maintainer@example.invalid"
	placeholderURL   = "https://example.invalid/maintainer"
	placeholderUser  = "example-user"
	placeholderText  = "Trimmed from the recorded response."
	maxText          = 200
)

// orgs are the organisations named under person keys, which stay as recorded.
var orgs = map[string]bool{
	"Amazon Web Services": true, "App vNext": true, "anchore": true, "FasterXML": true,
	"Google LLC": true, "Joda.org": true, "numpy": true, "OWASP Foundation": true,
	"PostgreSQL Global Development Group": true, "QOS.ch": true,
	"The Apache Software Foundation": true, "The Netty Project": true, "Zaxxer.com": true,
}

// orgEmails are project addresses, not a person's, that stay as recorded.
var orgEmails = map[string]bool{"httpclient-users@hc.apache.org": true}

// personKeys name a person in the string values at or below them.
var personKeys = map[string]bool{
	"author": true, "authors": true, "author_email": true, "maintainer": true,
	"maintainers": true, "maintainer_email": true, "contributors": true, "_npmuser": true,
	"publisher": true, "copyright": true,
}

// textKeys hold free text that no test reads.
var textKeys = map[string]bool{
	"readme": true, "description": true, "releasenotes": true, "license": true, "licensetext": true,
	"deprecated": true,
}

// email matches as fixture-inventory.py does; a domain with an all-digit label is a version.
var email = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)

func isEmail(s string) bool {
	_, domain, _ := strings.Cut(s, "@")
	for _, label := range strings.Split(domain, ".") {
		if strings.Trim(label, "0123456789") == "" {
			return false
		}
	}
	return !orgEmails[s] && s != placeholderEmail
}

// redactValue returns what replaces string s at path (lowercased keys from the root), or s.
func redactValue(path []string, s string) string {
	leaf := ""
	if len(path) > 0 {
		leaf = path[len(path)-1]
	}
	if textKeys[leaf] && len(s) > maxText {
		return placeholderText
	}
	if len(path) >= 2 && path[len(path)-2] == "roles" && leaf == "user" { // PyPI ownership
		return placeholderUser
	}
	if person := nearest(path, personKeys); person != "" && s != "" {
		return redactPerson(person, leaf, s)
	}
	return email.ReplaceAllStringFunc(s, func(m string) string {
		if isEmail(m) {
			return placeholderEmail
		}
		return m
	})
}

func nearest(path []string, keys map[string]bool) string {
	for i := len(path) - 1; i >= 0; i-- {
		if keys[path[i]] {
			return path[i]
		}
	}
	return ""
}

// redactPerson keeps the shape of s: an email, a URL, "Name <email>", a copyright line, or
// a comma-separated list in which only the organisations stay.
func redactPerson(key, leaf, s string) string {
	switch {
	case orgs[s]:
		return s
	case key == "copyright":
		for org := range orgs {
			if strings.Contains(s, org) {
				return s
			}
		}
		return "Copyright (c) " + placeholderName
	case strings.Contains(s, "<") && strings.Contains(s, "@"):
		return placeholderName + " <" + placeholderEmail + ">"
	case leaf == "email" || strings.HasSuffix(leaf, "_email") || strings.Contains(s, "@"):
		return placeholderEmail
	case leaf == "url" || strings.HasPrefix(s, "http"):
		return placeholderURL
	case strings.Contains(s, ", "):
		parts := strings.Split(s, ", ")
		for i, p := range parts {
			if !orgs[p] {
				parts[i] = placeholderName
			}
		}
		return strings.Join(parts, ", ")
	}
	return placeholderName
}

// span is a string literal at raw[start:end] and the literal that replaces it.
type span struct {
	start, end int
	repl       []byte
}

// frame is one open object or array. In an object, key is the last key read and wantKey
// says whether the next string is a key.
type frame struct {
	object, wantKey bool
	key             string
	keys            int // keys renamed so far, for npm's users object
}

// redact returns raw with every string that redactValue changes replaced, and the count.
func redact(raw []byte) ([]byte, int, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var stack []frame
	var spans []span
	path := func() []string {
		p := make([]string, 0, len(stack))
		for _, f := range stack {
			if f.object {
				p = append(p, strings.ToLower(f.key))
			}
		}
		return p
	}
	for {
		before := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		var top *frame
		if len(stack) > 0 {
			top = &stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			if (t == '{' || t == '[') && top != nil && top.object {
				top.wantKey = true // set before append moves the stack
			}
			switch t {
			case '{':
				stack = append(stack, frame{object: true, wantKey: true})
			case '[':
				stack = append(stack, frame{})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		case string:
			start := before + int64(bytes.IndexByte(raw[before:], '"'))
			end := dec.InputOffset()
			repl := t
			if top != nil && top.object && top.wantKey {
				top.key, top.wantKey = t, false
				// npm's users object maps each stargazer's username to true.
				if len(stack) >= 2 && stack[len(stack)-2].object && strings.ToLower(stack[len(stack)-2].key) == "users" {
					top.keys++
					repl = fmt.Sprintf("%s-%d", placeholderUser, top.keys)
				}
			} else {
				repl = redactValue(path(), t)
				if top != nil && top.object {
					top.wantKey = true
				}
			}
			if repl != t {
				lit, err := literal(repl)
				if err != nil {
					return nil, 0, err
				}
				spans = append(spans, span{int(start), int(end), lit})
			}
			continue
		}
		if top != nil && top.object {
			top.wantKey = true
		}
	}
	if len(spans) == 0 {
		return raw, 0, nil
	}
	var out bytes.Buffer
	at := 0
	for _, s := range spans {
		out.Write(raw[at:s.start])
		out.Write(s.repl)
		at = s.end
	}
	out.Write(raw[at:])
	if !json.Valid(out.Bytes()) {
		return nil, 0, errors.New("redacted document is not valid JSON")
	}
	return out.Bytes(), len(spans), nil
}

func literal(s string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func main() {
	flag.Parse()
	roots := flag.Args()
	if len(roots) == 0 {
		roots = defaultPaths
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || filepath.Ext(file) != ".json" {
				return err
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			out, n, err := redact(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			if n == 0 {
				return nil
			}
			fmt.Printf("%d\t%s\n", n, file)
			return os.WriteFile(file, out, 0o644)
		})
		if err != nil {
			log.Fatal(err)
		}
	}
}
