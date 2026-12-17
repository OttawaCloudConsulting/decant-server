// SPDX-License-Identifier: AGPL-3.0-or-later

// Command record-npm-fixtures downloads real packuments from registry.npmjs.org.
//
//	go run ./scripts/record-npm-fixtures [-out dir] [-abbreviated] [-c n] [-refresh] [name ...]
//
// Names come from the arguments, or one per line on stdin. Each packument is written to
// <out>/<file>.json, and the response headers in recordedHeaders to <out>/<file>.headers as a
// JSON object of string arrays. A package the registry does not serve gets <file>.status holding
// the HTTP status instead, so a later run skips it too. At most 8 requests run at once.
//
// Stdout gets one line per name: the name, the HTTP status, and the file, separated by tabs.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	registry       = "https://registry.npmjs.org/"
	maxConcurrency = 8
	acceptFull     = "application/json"
	acceptAbbrev   = "application/vnd.npm.install-v1+json"
)

// recordedHeaders describe the document. The rest are per-response noise such as Date,
// Age and CF-Ray, or a Cloudflare Set-Cookie that does not belong in a committed fixture.
var recordedHeaders = []string{"Cache-Control", "Content-Type", "Etag", "Last-Modified", "Vary"}

func main() {
	out := flag.String("out", "data/npm/full", "directory to write packuments into")
	abbreviated := flag.Bool("abbreviated", false, "request abbreviated packuments ("+acceptAbbrev+")")
	conc := flag.Int("c", maxConcurrency, "concurrent requests, at most 8")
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
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	accept := acceptFull
	if *abbreviated {
		accept = acceptAbbrev
	}
	r := recorder{dir: *out, accept: accept, refresh: *refresh, client: &http.Client{Timeout: 5 * time.Minute}}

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
					fmt.Printf("%s\t%d\t%s\n", name, status, r.path(name, status))
				}
				mu.Unlock()
			}
		})
	}
	for _, n := range names {
		work <- n
	}
	close(work)
	wg.Wait()
	fmt.Fprintf(os.Stderr, "record-npm-fixtures: %d names, %d fetched, %d already present, %d not served, %d failed\n",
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
	accept  string
	refresh bool
	client  *http.Client
}

// fileBase names a package's files. Legacy names may hold capitals, so those get a hash
// suffix to stay distinct on a case-insensitive file system.
func fileBase(name string) string {
	if strings.ToLower(name) == name {
		return url.PathEscape(name)
	}
	sum := sha256.Sum256([]byte(name))
	return url.PathEscape(name) + "~" + hex.EncodeToString(sum[:4])
}

func (r recorder) path(name string, status int) string {
	ext := ".status"
	if status == http.StatusOK {
		ext = ".json"
	}
	return filepath.Join(r.dir, fileBase(name)+ext)
}

func (r recorder) record(ctx context.Context, name string) (result, int, error) {
	base := filepath.Join(r.dir, fileBase(name))
	if !r.refresh {
		if _, err := os.Stat(base + ".json"); err == nil {
			return resultSkipped, http.StatusOK, nil
		}
		if b, err := os.ReadFile(base + ".status"); err == nil {
			status, err := strconv.Atoi(strings.TrimSpace(string(b)))
			return resultSkipped, status, err
		}
	}
	for attempt := 0; ; attempt++ {
		status, wait, err := r.fetch(ctx, name, base)
		switch {
		case err == nil && status == http.StatusOK:
			return resultFetched, status, nil
		case err == nil && status != http.StatusTooManyRequests && status < 500:
			return resultMissing, status, os.WriteFile(base+".status", []byte(strconv.Itoa(status)+"\n"), 0o644)
		case attempt == 4:
			if err == nil {
				err = fmt.Errorf("HTTP %d", status)
			}
			return 0, 0, err
		}
		time.Sleep(max(wait, time.Duration(1<<attempt)*time.Second))
	}
}

func (r recorder) fetch(ctx context.Context, name, base string) (int, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, registry+url.PathEscape(name), nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Accept", r.accept)
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		secs, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, time.Duration(secs) * time.Second, nil
	}
	tmp, err := os.CreateTemp(r.dir, ".partial-*")
	if err != nil {
		return 0, 0, err
	}
	defer os.Remove(tmp.Name())
	_, err = io.Copy(tmp, resp.Body)
	err = errors.Join(err, tmp.Close())
	if err != nil {
		return 0, 0, err
	}
	header := map[string][]string{}
	for _, k := range recordedHeaders {
		if v := resp.Header.Values(k); len(v) > 0 {
			header[k] = v
		}
	}
	hb, err := json.MarshalIndent(header, "", "  ")
	if err != nil {
		return 0, 0, err
	}
	if err := os.WriteFile(base+".headers", append(hb, '\n'), 0o644); err != nil {
		return 0, 0, err
	}
	return http.StatusOK, 0, os.Rename(tmp.Name(), base+".json")
}
