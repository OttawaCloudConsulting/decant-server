// SPDX-License-Identifier: AGPL-3.0-or-later

// Package archtest enforces the import rules of section 3.1 of docs/go-core-architecture.md.
package archtest

import (
	"bufio"
	"cmp"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type Violation struct {
	File   string
	Line   int
	From   string
	Import string
	Rule   string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s:%d: imports %s: %s", v.File, v.Line, v.Import, v.Rule)
}

// Check parses every non-test Go file of the module rooted at dir, whatever its build
// constraints, and returns every import that breaks a rule, sorted by File then Line.
func Check(dir string) ([]Violation, error) {
	module, err := modulePath(filepath.Join(dir, "go.mod"))
	if err != nil {
		return nil, err
	}
	var vs []Violation
	fset := token.NewFileSet()
	err = walk(dir, func(osPath, file string) error {
		if !isGoSource(file) {
			return nil
		}
		f, err := parser.ParseFile(fset, osPath, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		from := path.Dir(file)
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
			ref := classify(imp, module)
			for _, r := range rules {
				if r.applies(from) && r.forbidden(ref) {
					vs = append(vs, Violation{
						File:   file,
						Line:   fset.Position(spec.Path.Pos()).Line,
						From:   from,
						Import: imp,
						Rule:   r.name,
					})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(vs, func(a, b Violation) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	return vs, nil
}

// walk calls fn for every file of the module rooted at dir, skipping testdata, vendor, nested
// modules, and files and directories whose names start with '.' or '_'. file is the
// slash-separated path relative to dir.
func walk(dir string, fn func(osPath, file string) error) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path == dir {
				return nil
			}
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		return fn(path, filepath.ToSlash(rel))
	})
}

func isGoSource(file string) bool {
	return strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go")
}

func modulePath(gomod string) (string, error) {
	f, err := os.Open(gomod)
	if err != nil {
		return "", err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 && fields[0] == "module" {
			if p, err := strconv.Unquote(fields[1]); err == nil {
				return p, nil
			}
			return fields[1], nil
		}
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s: no module line", gomod)
}

type importKind uint8

const (
	stdlib importKind = iota + 1
	local
	external
)

type importRef struct {
	kind importKind
	path string
}

// classify applies the go command's rule: a path whose first element has no dot is standard library.
func classify(path, module string) importRef {
	if under(path, module) {
		rel := strings.TrimPrefix(strings.TrimPrefix(path, module), "/")
		if rel == "" {
			rel = "."
		}
		return importRef{local, rel}
	}
	first, _, _ := strings.Cut(path, "/")
	if !strings.Contains(first, ".") {
		return importRef{stdlib, path}
	}
	return importRef{external, path}
}

func under(path, root string) bool {
	return path == root || strings.HasPrefix(path, root+"/")
}

func underAny(path string, roots ...string) bool {
	return slices.ContainsFunc(roots, func(root string) bool { return under(path, root) })
}
