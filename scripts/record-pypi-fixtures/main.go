// SPDX-License-Identifier: AGPL-3.0-or-later

// Command record-pypi-fixtures downloads the two documents adapter/pypi reads for a project:
// its Simple page as PEP 691 JSON, and its JSON API document.
//
//	go run ./scripts/record-pypi-fixtures [-out dir] [-releases v1,v2] [-refresh] [name ...]
//
// Names come from the arguments, or one per line on stdin, and are written in PEP 503 form. Each
// project gets <out>/simple/<name>.json and <out>/pypi/<name>.json, and the response headers in
// recordedHeaders beside each as <name>.headers, a JSON object of string arrays. A project that
// pypi.org does not serve gets <out>/simple/<name>.status holding the HTTP status, so a later
// run skips it too. -releases keeps only the named releases in both documents and their files on
// the Simple page, to commit a small fixture of a large project. At most 8 projects run at once.
//
// Stdout gets one line per name: the name, the HTTP status, and the Simple page's file.
package main

import (
	"bufio"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

const (
	index          = "https://pypi.org/"
	maxConcurrency = 8
	acceptSimple   = "application/vnd.pypi.simple.v1+json"
)

// recordedHeaders describe the document. The rest are per-response noise such as Date, Age
// and X-Served-By.
var recordedHeaders = []string{"Cache-Control", "Content-Type", "Etag", "Last-Modified", "Vary"}

func main() {
	out := flag.String("out", "data/pypi", "directory to write documents into")
	releases := flag.String("releases", "", "comma-separated releases to keep; empty keeps every release")
	conc := flag.Int("c", maxConcurrency, "concurrent projects, at most 8")
	refresh := flag.Bool("refresh", false, "download again even when a file exists")
	flag.Parse()

	names := flag.Args()
	if len(names) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if n := strings.TrimSpace(sc.Text()); n != "" {
				names = append(names, n)
			}
		}
		if err := sc.Err(); err != nil {
			log.Fatal(err)
		}
	}
	for _, dir := range []string{"simple", "pypi"} {
		if err := os.MkdirAll(filepath.Join(*out, dir), 0o755); err != nil {
			log.Fatal(err)
		}
	}
	r := recorder{dir: *out, refresh: *refresh, client: &http.Client{Timeout: 5 * time.Minute}}
	if *releases != "" {
		r.keep = strings.Split(*releases, ",")
	}

	work := make(chan string)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var fetched, skipped, missing, failed int
	for range min(max(*conc, 1), maxConcurrency) {
		wg.Go(func() {
			for name := range work {
				res, status, err := r.record(context.Background(), name)
				mu.Lock()
				switch {
				case err != nil:
					failed++
					log.Printf("%s: %v", name, err)
				case res == resultSkipped:
					skipped++
				case res == resultMissing:
					missing++
				default:
					fetched++
				}
				if err == nil {
					fmt.Printf("%s\t%d\t%s\n", name, status, filepath.Join(r.dir, "simple", name+".json"))
				}
				mu.Unlock()
			}
		})
	}
	for _, n := range names {
		work <- core.PyPI.NormalizeName(n)
	}
	close(work)
	wg.Wait()
	fmt.Fprintf(os.Stderr, "record-pypi-fixtures: %d names, %d fetched, %d already present, %d not served, %d failed\n",
		len(names), fetched, skipped, missing, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

type result int

const (
	resultFetched result = iota + 1
	resultSkipped
	resultMissing
)

type recorder struct {
	dir     string
	keep    []string
	refresh bool
	client  *http.Client
}

func (r recorder) record(ctx context.Context, name string) (result, int, error) {
	simple := filepath.Join(r.dir, "simple", name)
	api := filepath.Join(r.dir, "pypi", name)
	if !r.refresh {
		if _, err := os.Stat(api + ".json"); err == nil {
			return resultSkipped, http.StatusOK, nil
		}
		if b, err := os.ReadFile(simple + ".status"); err == nil {
			status, err := strconv.Atoi(strings.TrimSpace(string(b)))
			return resultSkipped, status, err
		}
	}
	page, status, err := r.fetch(ctx, index+"simple/"+name+"/", acceptSimple)
	if err != nil {
		return 0, 0, err
	}
	if status != http.StatusOK {
		return resultMissing, status, os.WriteFile(simple+".status", []byte(strconv.Itoa(status)+"\n"), 0o644)
	}
	doc, status, err := r.fetch(ctx, index+"pypi/"+name+"/json", "")
	if err != nil {
		return 0, 0, err
	}
	if status != http.StatusOK {
		return 0, 0, fmt.Errorf("JSON API: HTTP %d", status)
	}
	if r.keep != nil {
		if page.body, doc.body, err = trim(page.body, doc.body, r.keep); err != nil {
			return 0, 0, err
		}
	}
	if err := page.write(simple); err != nil {
		return 0, 0, err
	}
	return resultFetched, http.StatusOK, doc.write(api)
}

type document struct {
	header map[string][]string
	body   []byte
}

func (d document) write(base string) error {
	hb, err := json.Marshal(d.header, jsontext.WithIndent("  "))
	if err != nil {
		return err
	}
	if err := os.WriteFile(base+".headers", append(hb, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(base+".json", d.body, 0o644)
}

// fetch GETs u, retrying a transport error, 429 or 5xx up to 4 times. Any other status is
// returned with no body.
func (r recorder) fetch(ctx context.Context, u, accept string) (document, int, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return document{}, 0, err
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := r.client.Do(req)
		var body []byte
		if err == nil {
			body, err = io.ReadAll(resp.Body)
			err = errors.Join(err, resp.Body.Close())
		}
		switch {
		case err == nil && resp.StatusCode == http.StatusOK:
			header := map[string][]string{}
			for _, k := range recordedHeaders {
				if v := resp.Header.Values(k); len(v) > 0 {
					header[k] = v
				}
			}
			return document{header, body}, resp.StatusCode, nil
		case err == nil && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500:
			return document{}, resp.StatusCode, nil
		case attempt == 4:
			if err == nil {
				err = fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
			}
			return document{}, 0, err
		}
		time.Sleep(time.Duration(1<<attempt) * time.Second)
	}
}

// trim keeps only the named releases in the JSON API's "releases", their files in the Simple
// page's "files", and those versions in its "versions". Both documents are written back with
// sorted members, the order pypi.org already uses.
func trim(page, api []byte, keep []string) ([]byte, []byte, error) {
	var doc map[string]jsontext.Value
	if err := json.Unmarshal(api, &doc); err != nil {
		return nil, nil, fmt.Errorf("JSON API: %w", err)
	}
	var releases map[string]jsontext.Value
	if err := json.Unmarshal(doc["releases"], &releases); err != nil {
		return nil, nil, fmt.Errorf("JSON API releases: %w", err)
	}
	files := map[string]bool{}
	for v := range releases {
		if !slices.Contains(keep, v) {
			delete(releases, v)
			continue
		}
		var listed []struct {
			Filename string `json:"filename"`
		}
		if err := json.Unmarshal(releases[v], &listed); err != nil {
			return nil, nil, fmt.Errorf("JSON API release %s: %w", v, err)
		}
		for _, f := range listed {
			files[f.Filename] = true
		}
	}
	var err error
	if doc["releases"], err = json.Marshal(releases, json.Deterministic(true)); err != nil {
		return nil, nil, err
	}

	var simple map[string]jsontext.Value
	if err := json.Unmarshal(page, &simple); err != nil {
		return nil, nil, fmt.Errorf("Simple page: %w", err)
	}
	var entries []jsontext.Value
	var versions []string
	if err := json.Unmarshal(simple["files"], &entries); err != nil {
		return nil, nil, fmt.Errorf("Simple page files: %w", err)
	}
	if err := json.Unmarshal(simple["versions"], &versions); err != nil {
		return nil, nil, fmt.Errorf("Simple page versions: %w", err)
	}
	entries = slices.DeleteFunc(entries, func(e jsontext.Value) bool {
		var f struct {
			Filename string `json:"filename"`
		}
		return json.Unmarshal(e, &f) != nil || !files[f.Filename]
	})
	versions = slices.DeleteFunc(versions, func(v string) bool { return !slices.Contains(keep, v) })
	if simple["files"], err = json.Marshal(entries); err != nil {
		return nil, nil, err
	}
	if simple["versions"], err = json.Marshal(versions); err != nil {
		return nil, nil, err
	}
	page, err = json.Marshal(simple, json.Deterministic(true))
	if err != nil {
		return nil, nil, err
	}
	api, err = json.Marshal(doc, json.Deterministic(true))
	return page, api, err
}
