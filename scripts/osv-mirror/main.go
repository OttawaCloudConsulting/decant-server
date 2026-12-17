// SPDX-License-Identifier: AGPL-3.0-or-later

// Command osv-mirror builds and serves a local mirror of OSV ecosystem exports with crafted
// records added, laid out like the real bucket, so a decant OSV sync can point at it.
//
//	go run ./scripts/osv-mirror build [-ecosystem npm] [-out data/osv-mirror] [-zip all.zip -csv modified_id.csv]
//	go run ./scripts/osv-mirror build -fixtures-only -ecosystem NuGet -age 48h -out data/test-mirror
//	go run ./scripts/osv-mirror serve [-dir data/osv-mirror] [-addr 127.0.0.1:8099]
//
// build writes one ecosystem's directory, named as in the bucket, such as npm or PyPI. It copies
// every record of the real all.zip and every row of modified_id.csv, then adds each record in
// -records that affects the ecosystem, with modified set to the build time, and published too
// when the record has none. The crafted records are therefore newer than anything a sync has
// seen, and the next poll fetches them. With -fixtures-only, build skips the upstream and dates
// the crafted records and both exports back by -age. serve serves every ecosystem directory, and
// answers <ecosystem>/<ID>.json for every record in that directory's all.zip.
package main

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const defaultBase = "https://osv-vulnerabilities.storage.googleapis.com"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: osv-mirror build|serve [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "build":
		err = runBuild(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "osv-mirror:", err)
		os.Exit(1)
	}
}

func runBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	eco := fs.String("ecosystem", "npm", "ecosystem directory in the OSV bucket, such as npm or PyPI")
	out := fs.String("out", "data/osv-mirror", "mirror directory; the export goes under <out>/<ecosystem>/")
	from := fs.String("from", defaultBase, "OSV bucket to copy when -zip and -csv are not given")
	zipPath := fs.String("zip", "", "local all.zip of the ecosystem to copy instead of downloading")
	csvPath := fs.String("csv", "", "local modified_id.csv of the ecosystem to copy instead of downloading")
	records := fs.String("records", "scripts/osv-mirror/records", "directory of crafted OSV records, one <ID>.json each")
	fixtures := fs.Bool("fixtures-only", false, "build from crafted records alone, without downloading")
	age := fs.Duration("age", 0, "age of a fixtures-only export, e.g. 48h")
	_ = fs.Parse(args)
	if *age < 0 || (*age != 0 && !*fixtures) {
		return errors.New("-age must be nonnegative and requires -fixtures-only")
	}
	if *fixtures && (*zipPath != "" || *csvPath != "") {
		return errors.New("-fixtures-only cannot copy -zip or -csv")
	}

	dir := filepath.Join(*out, *eco)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if !*fixtures && *zipPath == "" {
		*zipPath = filepath.Join(*out, "upstream-"+*eco+"-all.zip")
		if err := download(*from+"/"+*eco+"/all.zip", *zipPath); err != nil {
			return err
		}
	}
	if !*fixtures && *csvPath == "" {
		*csvPath = filepath.Join(*out, "upstream-"+*eco+"-modified_id.csv")
		if err := download(*from+"/"+*eco+"/modified_id.csv", *csvPath); err != nil {
			return err
		}
	}
	snapshot := time.Now().UTC().Add(-*age)
	now := snapshot.Format(time.RFC3339Nano)
	crafted, err := readCrafted(*records, *eco, now)
	if err != nil {
		return err
	}
	entries, err := writeZip(*zipPath, filepath.Join(dir, "all.zip"), crafted)
	if err != nil {
		return err
	}
	rows, err := writeCSV(*csvPath, filepath.Join(dir, "modified_id.csv"), crafted, now)
	if err != nil {
		return err
	}
	for _, c := range crafted {
		if err := os.WriteFile(filepath.Join(dir, c.id+".json"), c.json, 0o644); err != nil {
			return err
		}
		fmt.Printf("crafted %s, modified %s\n", c.id, now)
	}
	if *fixtures {
		// FileServer takes Last-Modified from the file's mtime for both bulk loads and polls.
		for _, name := range []string{"all.zip", "modified_id.csv"} {
			if err := os.Chtimes(filepath.Join(dir, name), time.Time{}, snapshot); err != nil {
				return err
			}
		}
	}
	fmt.Printf("mirror %s: %d records in all.zip, %d rows in modified_id.csv\n", dir, entries, rows)
	return nil
}

func download(url, to string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, resp.Body)
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("GET %s: %w", url, err)
	}
	fmt.Printf("downloaded %s: %d bytes, Last-Modified %s\n", url, n, resp.Header.Get("Last-Modified"))
	return nil
}

type craftedRecord struct {
	id   string
	json []byte
}

// readCrafted returns the records in dir that name eco in an affected package.
func readCrafted(dir, eco, now string) ([]craftedRecord, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []craftedRecord
	for _, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var rec map[string]any
		var osv struct {
			Affected []struct{ Package struct{ Ecosystem string } }
		}
		if err := errors.Join(json.Unmarshal(b, &rec), json.Unmarshal(b, &osv)); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		id := strings.TrimSuffix(filepath.Base(name), ".json")
		if rec["id"] != id {
			return nil, fmt.Errorf("%s: id %v does not match the file name", name, rec["id"])
		}
		affects := false
		for _, a := range osv.Affected {
			affects = affects || a.Package.Ecosystem == eco
		}
		if !affects {
			continue
		}
		rec["modified"] = now
		if _, ok := rec["published"]; !ok {
			rec["published"] = now
		}
		b, err = json.Marshal(rec)
		if err != nil {
			return nil, err
		}
		out = append(out, craftedRecord{id, b})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no crafted records for %s in %s", eco, dir)
	}
	return out, nil
}

// writeZip copies every entry of the upstream zip without recompressing it, except those that
// a crafted record replaces, and adds the crafted records.
func writeZip(from, to string, crafted []craftedRecord) (int, error) {
	var upstream []*zip.File
	if from != "" {
		zr, err := zip.OpenReader(from)
		if err != nil {
			return 0, err
		}
		defer zr.Close()
		upstream = zr.File
	}
	f, err := os.Create(to)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	zw := zip.NewWriter(bufio.NewWriterSize(f, 1<<20))
	replaced := map[string]bool{}
	for _, c := range crafted {
		replaced[c.id+".json"] = true
	}
	n := 0
	for _, zf := range upstream {
		if replaced[zf.Name] {
			continue
		}
		if err := zw.Copy(zf); err != nil {
			return 0, err
		}
		n++
	}
	for _, c := range crafted {
		w, err := zw.Create(c.id + ".json")
		if err != nil {
			return 0, err
		}
		if _, err := w.Write(c.json); err != nil {
			return 0, err
		}
		n++
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	return n, nil
}

// writeCSV puts the crafted records first, since the list runs newest first, then every
// upstream row for another record.
func writeCSV(from, to string, crafted []craftedRecord, now string) (int, error) {
	var upstream io.Reader = strings.NewReader("")
	if from != "" {
		in, err := os.Open(from)
		if err != nil {
			return 0, err
		}
		defer in.Close()
		upstream = in
	}
	out, err := os.Create(to)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	w := bufio.NewWriter(out)
	ids := make([]string, len(crafted))
	for i, c := range crafted {
		ids[i] = c.id
		fmt.Fprintf(w, "%s,%s\n", now, c.id)
	}
	n := len(crafted)
	sc := bufio.NewScanner(upstream)
	for sc.Scan() {
		_, id, _ := strings.Cut(sc.Text(), ",")
		if slices.Contains(ids, id) {
			continue
		}
		fmt.Fprintln(w, sc.Text())
		n++
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return n, w.Flush()
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("dir", "data/osv-mirror", "mirror directory that build wrote")
	addr := fs.String("addr", "127.0.0.1:8099", "listen address; port 0 picks a free one")
	_ = fs.Parse(args)

	h, closeZips, err := mirror(*dir)
	if err != nil {
		return err
	}
	defer closeZips()
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	fmt.Printf("serving %s at http://%s\n", *dir, ln.Addr())
	return http.Serve(ln, h)
}

// mirror serves every file under dir, and <ecosystem>/<ID>.json from <ecosystem>/all.zip for
// each ecosystem directory in dir.
func mirror(dir string) (http.Handler, func(), error) {
	zips, err := filepath.Glob(filepath.Join(dir, "*", "all.zip"))
	if err != nil {
		return nil, nil, err
	}
	if len(zips) == 0 {
		return nil, nil, fmt.Errorf("no <ecosystem>/all.zip in %s", dir)
	}
	var readers []*zip.ReadCloser
	closeZips := func() {
		for _, zr := range readers {
			zr.Close()
		}
	}
	inZip := map[string]*zip.File{}
	for _, name := range zips {
		zr, err := zip.OpenReader(name)
		if err != nil {
			closeZips()
			return nil, nil, err
		}
		readers = append(readers, zr)
		eco := filepath.Base(filepath.Dir(name))
		for _, zf := range zr.File {
			inZip[eco+"/"+zf.Name] = zf
		}
	}
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(os.Stderr, "%s %s\n", r.Method, r.URL.Path)
		p := path.Clean(r.URL.Path)
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(p))); err == nil {
			files.ServeHTTP(w, r)
			return
		}
		zf := inZip[strings.TrimPrefix(p, "/")]
		if zf == nil {
			http.NotFound(w, r)
			return
		}
		rc, err := zf.Open()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rc.Close()
		w.Header().Set("Content-Type", "application/json")
		io.Copy(w, rc)
	}), closeZips, nil
}
