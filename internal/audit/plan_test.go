// SPDX-License-Identifier: AGPL-3.0-or-later

package audit

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/store"
)

// readQueries lists every query that a reader runs, by its constant's name, with arguments of
// the shape the reader binds. A reader query added to this package goes here, and
// TestReadQueriesListed fails until it does.
var readQueries = []struct {
	name  string
	query string
	args  []any
}{
	{"pruneBatch", pruneBatch, []any{1000, RetentionBatch, 900}},
	{"exportMarker", exportMarker, []any{"uuid", "sam", "{}"}},
	{"exportRows", exportRows, []any{1, "", 1, 100, 20}},
	{"exportEvents", exportEvents, []any{1, "", 1, 100, 20, 101}},
	{"exportAccount", exportAccount, []any{1, "", 1, 100, 20, 101, "sam", 2, "", ""}},
	{"exportPackage", exportPackage, []any{1, "", 1, 100, 20, 101, "npm", "lodash"}},
	{"getEvent", getEvent, []any{"0193a8b0-0000-7000-8000-000000000000"}},
	{"pageAccount", pageAccount, []any{"ci-a", int64(0), "", "", int64(0), int64(1 << 62), "", 101}},
	{"pagePackage", pagePackage, []any{"npm", "semver", int64(0), int64(1 << 62), "", 101}},
	{"pageAll", pageAll, []any{"", "0193a8b0-0000", 101}},
	{"countAccount", countAccount, []any{"ci-a", int64(0), int64(1 << 62)}},
	{"countAccountOf", countAccountOf, []any{"alice", int64(2), "npm", "semver", int64(0), int64(1 << 62)}},
	{"countPackage", countPackage, []any{"npm", "semver", int64(0), int64(1 << 62)}},
	{"requestEvents", requestEvents, []any{"0193a8b0000070008000000000000000", "", int64(0)}},
	{"latestRefused", latestRefused, []any{int64(0), int64(1 << 62), 100}},
	{"latestFailOpen", latestFailOpen, []any{int64(0), int64(1 << 62), 100}},
	{"pulledBy", pulledBy, []any{int64(1), "ci-a", "", "", "", "", "", 2000}},
	{"pulledIn", pulledIn, []any{int64(1), int64(1 << 62)}},
	{"servedVersions", servedVersions, []any{int64(1), int64(1 << 62)}},
	{"dailyCounts", dailyCounts, []any{int64(20400), int64(20430)}},
}

// scansEvents matches a plan line that visits every row of audit_event, through an index or not.
var scansEvents = regexp.MustCompile(`\bSCAN audit_event( |$)`)

// plans returns the EXPLAIN QUERY PLAN lines of each reader query on db, by name.
func plans(t *testing.T, db *store.DB) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	err := db.Read(context.Background(), func(tx store.Tx) error {
		for _, q := range readQueries {
			rows, err := tx.Query("EXPLAIN QUERY PLAN "+q.query, q.args...)
			if err != nil {
				return err
			}
			for rows.Next() {
				var id, parent, notUsed int
				var detail string
				if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
					rows.Close()
					return err
				}
				out[q.name] = append(out[q.name], detail)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func scans(p map[string][]string) []string {
	var bad []string
	for _, name := range slices.Sorted(maps.Keys(p)) {
		for _, line := range p[name] {
			if scansEvents.MatchString(line) {
				bad = append(bad, name+": "+line)
			}
		}
	}
	return bad
}

// TestReadPlans checks that no reader query scans audit_event.
func TestReadPlans(t *testing.T) {
	p := plans(t, openDB(t))
	for _, name := range slices.Sorted(maps.Keys(p)) {
		t.Logf("%s: %s", name, strings.Join(p[name], "; "))
	}
	if bad := scans(p); len(bad) > 0 {
		t.Errorf("reader queries scan audit_event:\n%s", strings.Join(bad, "\n"))
	}
}

// A time-only range search can still visit every account or every decision.
// Check the selective indexes as well as the absence of full scans.
func TestReadPlansNeedEachIndex(t *testing.T) {
	p := plans(t, openDB(t))
	for query, index := range map[string]string{
		"pruneBatch":  "audit_export_at",
		"pageAccount": "audit_event_consumer_at", "pagePackage": "audit_event_package_at",
		"latestRefused": "audit_event_refused_at", "latestFailOpen": "audit_event_fail_open_at",
		"exportEvents": "audit_event_at_id", "exportAccount": "audit_event_consumer_at", "exportPackage": "audit_event_package_at",
	} {
		if !strings.Contains(strings.Join(p[query], " "), index) {
			t.Errorf("%s: want %s, got %v", query, index, p[query])
		}
	}
}

// TestReadQueriesListed fails when a constant in this package's code holds a SELECT that
// readQueries does not list.
func TestReadQueriesListed(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, q := range readQueries {
		listed[q.name] = true
	}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, file, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i < len(vs.Values) && isSelect(vs.Values[i]) && !listed[name.Name] {
						t.Errorf("%s: the query %s is not in readQueries", fset.Position(name.Pos()), name.Name)
					}
				}
			}
		}
	}
}

// isSelect reports whether a constant's value starts with the string literal SELECT.
func isSelect(e ast.Expr) bool {
	for {
		switch x := e.(type) {
		case *ast.BinaryExpr:
			e = x.X
		case *ast.BasicLit:
			s, err := strconv.Unquote(x.Value)
			return err == nil && strings.HasPrefix(strings.TrimSpace(s), "SELECT")
		default:
			return false
		}
	}
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), store.Config{Path: filepath.Join(t.TempDir(), "audit.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Migrate(context.Background(), schema); err != nil {
		t.Fatal(err)
	}
	return db
}
