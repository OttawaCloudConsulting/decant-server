// SPDX-License-Identifier: AGPL-3.0-or-later

// Command record-nuget-fixtures downloads the documents adapter/nuget reads for a package from
// api.nuget.org: its flat-container version list, and for each version the registration leaf
// and the catalog leaf that the registration leaf links to.
//
//	go run ./scripts/record-nuget-fixtures [-out dir] [-versions v1,v2] [-c n] [-refresh] [id ...]
//
// Ids come from the arguments, or one per line on stdin, and are written lowercased. Each
// document is written under <out> at its upstream path, such as
// <out>/v3-flatcontainer/polly/index.json, with the response headers in recordedHeaders beside it
// as <path>.headers, a JSON object of string arrays. A package that nuget.org does not serve gets
// <out>/v3-flatcontainer/<id>/index.json.status holding the HTTP status, so a later run skips it
// too. -versions keeps only the named versions in the version list and records only their leaves,
// to commit a small fixture of a large package. At most 8 requests run at once.
//
// Stdout gets one line per id: the id, the HTTP status, the versions listed and the leaves
// recorded, separated by tabs.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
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
	upstream       = "https://api.nuget.org/"
	registration   = "v3/registration5-gz-semver2/"
	maxConcurrency = 8
)

// recordedHeaders describe the document. The rest are per-response noise such as Date and
// x-ms-request-id. Go's client decodes the registration hive's gzip, so no Content-Encoding is kept.
var recordedHeaders = []string{"Cache-Control", "Content-Type", "Etag", "Last-Modified"}

func main() {
	out := flag.String("out", "data/nuget", "directory to write documents into")
	versions := flag.String("versions", "", "comma-separated versions to keep; empty keeps every version")
	conc := flag.Int("c", maxConcurrency, "concurrent requests, at most 8")
	refresh := flag.Bool("refresh", false, "download again even when a file exists")
	flag.Parse()

	ids := flag.Args()
	if len(ids) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if id := strings.TrimSpace(sc.Text()); id != "" {
				ids = append(ids, id)
			}
		}
		if err := sc.Err(); err != nil {
			log.Fatal(err)
		}
	}
	r := &recorder{
		dir: *out, refresh: *refresh, client: &http.Client{Timeout: 5 * time.Minute},
		slots: make(chan struct{}, min(max(*conc, 1), maxConcurrency)),
	}
	if *versions != "" {
		for v := range strings.SplitSeq(*versions, ",") {
			r.keep = append(r.keep, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	failed := 0
	for _, id := range ids {
		id = core.NuGet.NormalizeName(id)
		status, listed, leaves, err := r.record(context.Background(), id)
		if err != nil {
			failed++
			log.Printf("%s: %v", id, err)
			continue
		}
		fmt.Printf("%s\t%d\t%d\t%d\n", id, status, listed, leaves)
	}
	fmt.Fprintf(os.Stderr, "record-nuget-fixtures: %d ids, %d failed\n", len(ids), failed)
	if failed > 0 {
		os.Exit(1)
	}
}

type recorder struct {
	dir     string
	keep    []string
	refresh bool
	client  *http.Client
	slots   chan struct{} // bounds the requests in flight
}

// record writes the version list of id, then both leaves of each version it keeps. It returns the
// status of the version list, the versions it lists, and the leaves written or already present.
func (r *recorder) record(ctx context.Context, id string) (status, listed, leaves int, err error) {
	list := "v3-flatcontainer/" + url.PathEscape(id) + "/index.json"
	if !r.refresh {
		if b, err := os.ReadFile(r.file(list) + ".status"); err == nil {
			status, err := strconv.Atoi(strings.TrimSpace(string(b)))
			return status, 0, 0, err
		}
	}
	doc, status, err := r.fetch(ctx, upstream+list)
	if err != nil {
		return 0, 0, 0, err
	}
	if status != http.StatusOK {
		return status, 0, 0, r.write(list+".status", []byte(strconv.Itoa(status)+"\n"))
	}
	var body struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(doc.body, &body); err != nil {
		return 0, 0, 0, fmt.Errorf("version list: %w", err)
	}
	if r.keep != nil {
		for _, v := range r.keep {
			if !slices.Contains(body.Versions, v) {
				return 0, 0, 0, fmt.Errorf("version list does not list %s", v)
			}
		}
		body.Versions = slices.DeleteFunc(body.Versions, func(v string) bool { return !slices.Contains(r.keep, v) })
		if doc.body, err = json.Marshal(body); err != nil {
			return 0, 0, 0, err
		}
	}

	var wg sync.WaitGroup
	errs := make([]error, len(body.Versions))
	for i, v := range body.Versions {
		wg.Go(func() { errs[i] = r.leaves(ctx, id, v) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return 0, 0, 0, err
	}
	// The version list is written last, so a list on disk always has its leaves beside it.
	return status, len(body.Versions), len(body.Versions), doc.write(r, list)
}

// leaves records the registration leaf of id at version v and the catalog leaf it links to.
func (r *recorder) leaves(ctx context.Context, id, v string) error {
	leaf := registration + url.PathEscape(id) + "/" + url.PathEscape(v) + ".json"
	var doc document
	if b, err := os.ReadFile(r.file(leaf)); err == nil && !r.refresh {
		doc.body = b
	} else {
		var status int
		if doc, status, err = r.fetch(ctx, upstream+leaf); err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("%s: HTTP %d", leaf, status)
		}
	}
	var reg struct {
		CatalogEntry string `json:"catalogEntry"`
	}
	if err := json.Unmarshal(doc.body, &reg); err != nil {
		return fmt.Errorf("%s: %w", leaf, err)
	}
	catalog, ok := strings.CutPrefix(reg.CatalogEntry, upstream)
	if !ok {
		return fmt.Errorf("%s: catalog entry %q is not under %s", leaf, reg.CatalogEntry, upstream)
	}
	if _, err := os.Stat(r.file(catalog)); err != nil || r.refresh {
		cat, status, err := r.fetch(ctx, reg.CatalogEntry)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return fmt.Errorf("%s: HTTP %d", catalog, status)
		}
		if err := cat.write(r, catalog); err != nil {
			return err
		}
	}
	if doc.header == nil {
		return nil // the registration leaf was already on disk
	}
	return doc.write(r, leaf)
}

func (r *recorder) file(upstreamPath string) string {
	return filepath.Join(r.dir, filepath.FromSlash(upstreamPath))
}

func (r *recorder) write(upstreamPath string, body []byte) error {
	f := r.file(upstreamPath)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return os.WriteFile(f, body, 0o644)
}

type document struct {
	header map[string][]string
	body   []byte
}

func (d document) write(r *recorder, upstreamPath string) error {
	hb, err := json.MarshalIndent(d.header, "", "  ")
	if err != nil {
		return err
	}
	if err := r.write(upstreamPath+".headers", append(hb, '\n')); err != nil {
		return err
	}
	return r.write(upstreamPath, d.body)
}

// fetch GETs u, retrying a transport error, 429 or 5xx up to 4 times. Any other status is
// returned with no body.
func (r *recorder) fetch(ctx context.Context, u string) (document, int, error) {
	r.slots <- struct{}{}
	defer func() { <-r.slots }()
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return document{}, 0, err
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
