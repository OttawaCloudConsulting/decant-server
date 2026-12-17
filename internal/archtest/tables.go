// SPDX-License-Identifier: AGPL-3.0-or-later

package archtest

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// TableViolation is SQL in one package that names a table whose prefix is another package's name.
type TableViolation struct {
	File  string
	Line  int
	From  string
	Table string
}

func (v TableViolation) String() string {
	owner, _, _ := strings.Cut(v.Table, "_")
	return fmt.Sprintf("%s:%d: names table %s, which only package %s may query", v.File, v.Line, v.Table, owner)
}

var (
	createTable = regexp.MustCompile("(?i)\\bcreate\\s+(?:temp\\s+|temporary\\s+)?(?:virtual\\s+)?(?:table|view)\\s+" +
		"(?:if\\s+not\\s+exists\\s+)?(?:[\"`\\[]?\\w+[\"`\\]]?\\s*\\.\\s*)?[\"`\\[]?(\\w+)")
	identifier = regexp.MustCompile(`\w+`)
)

// sqlText is one string literal of a non-test Go file, or one whole .sql file.
type sqlText struct {
	file, pkg string
	line      int
	// raw is set when a newline in s is a newline in the source, so lines can be counted.
	raw bool
	s   string
}

// CheckTables reports every word in a string literal of a non-test Go file, or in a .sql file,
// that names a table owned by another package. A table is a name that some CREATE TABLE or
// CREATE VIEW statement in that text creates, and the package that owns it is the one whose
// directory name is the table's prefix, the part before the first underscore. A table whose
// prefix names no package, such as store's schema_version, has no owner. The result is sorted by
// File then Line.
func CheckTables(dir string) ([]TableViolation, error) {
	var texts []sqlText
	packages := map[string]bool{}
	fset := token.NewFileSet()
	err := walk(dir, func(osPath, file string) error {
		pkg := path.Dir(file)
		switch {
		case strings.HasSuffix(file, ".sql"):
			b, err := os.ReadFile(osPath)
			if err != nil {
				return err
			}
			texts = append(texts, sqlText{file, pkg, 1, true, string(b)})
		case isGoSource(file):
			packages[path.Base(pkg)] = true
			f, err := parser.ParseFile(fset, osPath, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				s, err := strconv.Unquote(lit.Value)
				if err == nil {
					texts = append(texts, sqlText{file, pkg, fset.Position(lit.Pos()).Line, lit.Value[0] == '`', s})
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	tables := map[string]bool{}
	for _, t := range texts {
		for _, m := range createTable.FindAllStringSubmatch(t.s, -1) {
			tables[strings.ToLower(m[1])] = true
		}
	}
	var vs []TableViolation
	for _, t := range texts {
		for _, loc := range identifier.FindAllStringIndex(t.s, -1) {
			name := strings.ToLower(t.s[loc[0]:loc[1]])
			owner, _, _ := strings.Cut(name, "_")
			if !tables[name] || !packages[owner] || owner == path.Base(t.pkg) {
				continue
			}
			line := t.line
			if t.raw {
				line += strings.Count(t.s[:loc[0]], "\n")
			}
			vs = append(vs, TableViolation{File: t.file, Line: line, From: t.pkg, Table: name})
		}
	}
	slices.SortStableFunc(vs, func(a, b TableViolation) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
	})
	return vs, nil
}
