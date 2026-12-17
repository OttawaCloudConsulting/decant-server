// SPDX-License-Identifier: AGPL-3.0-or-later

// Command osvseed serves a tiny OSV export for decant's sync to poll: npm/modified_id.csv and
// one npm/<ID>.json per record. For each package named on the command line it serves one
// MODERATE advisory per version set in -ranges, so a poll seeds the same ranges for every
// package. With no packages it serves an empty change list, which a poll reads as "nothing
// changed, data current". Every other ecosystem directory, such as PyPI, serves an empty
// all.zip and an empty change list, so its first sync loads no advisories and its data is
// current.
//
//	go run ./scripts/slice-e2e/osvseed [-addr 127.0.0.1:18199] [-ranges file] [package ...]
package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

type versionRange struct{ Introduced, Fixed, LastAffected string }

type versionSet struct {
	Exact  []string
	Ranges []versionRange
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18199", "address to listen on")
	rangesPath := flag.String("ranges", "internal/vercmp/testdata/renovate-ranges.json", "JSON list of version sets, one advisory each")
	flag.Parse()
	if err := run(*addr, *rangesPath, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "osvseed:", err)
		os.Exit(1)
	}
}

func run(addr, rangesPath string, packages []string) error {
	var sets []versionSet
	if len(packages) > 0 {
		raw, err := os.ReadFile(rangesPath)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &sets); err != nil {
			return fmt.Errorf("%s: %w", rangesPath, err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	records := map[string][]byte{}
	var csv strings.Builder
	n := 0
	for p, name := range packages {
		for i, set := range sets {
			id := fmt.Sprintf("DECANT-SEED-%d-%04d", p+1, i+1)
			modified := now.Add(-time.Duration(n) * time.Second).Format(time.RFC3339)
			n++
			var events []map[string]string
			for _, r := range set.Ranges {
				events = append(events, map[string]string{"introduced": cmp.Or(r.Introduced, "0")})
				switch {
				case r.Fixed != "":
					events = append(events, map[string]string{"fixed": r.Fixed})
				case r.LastAffected != "":
					events = append(events, map[string]string{"last_affected": r.LastAffected})
				}
			}
			rec, err := json.Marshal(map[string]any{
				"id": id, "modified": modified, "summary": "seeded range " + id,
				"affected": []any{map[string]any{
					"package":  map[string]string{"ecosystem": "npm", "name": name},
					"ranges":   []any{map[string]any{"type": "SEMVER", "events": events}},
					"versions": set.Exact,
				}},
				"database_specific": map[string]string{"severity": "MODERATE"},
			})
			if err != nil {
				return err
			}
			records["/npm/"+id+".json"] = rec
			fmt.Fprintf(&csv, "%s,%s\n", modified, id)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "osvseed: %d records for %d packages at http://%s\n", len(records), len(packages), ln.Addr())
	var empty bytes.Buffer
	if err := zip.NewWriter(&empty).Close(); err != nil {
		return err
	}
	return http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch dir, file, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/"); {
		case file == "modified_id.csv":
			w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
			if dir == "npm" {
				w.Write([]byte(csv.String()))
			}
			return
		case file == "all.zip" && dir != "npm":
			w.Write(empty.Bytes())
			return
		}
		rec, ok := records[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(rec)
	}))
}
