// SPDX-License-Identifier: AGPL-3.0-or-later

// Command record-maven-fixtures downloads, from Maven Central, the documents adapter/maven reads.
//
//	go run ./scripts/record-maven-fixtures [-out dir] [-c n] [-refresh] [coordinate ...]
//
// Coordinates come from the arguments, or one per line on stdin, and take three forms:
//
//   - group:artifact records the artifact's maven-metadata.xml and maven-metadata.xml.sha1, and
//     the .pom.sha1 and .jar.sha1 sidecars of every version that <versions> lists.
//   - group:artifact:version records that version's .pom.sha1 and .jar.sha1, for a version the
//     metadata does not list, such as asm:asm:2.2.3.
//   - A group alone records the group's maven-metadata.xml and its .sha1, the plugin list that
//     mvn reads to resolve a plugin prefix.
//
// Each document is written to <out>/<its path below the repository root>, byte for byte. A
// sidecar that Central answers 404 for is skipped, such as the .jar.sha1 of a pom-only version.
// A document already on disk is not downloaded again unless -refresh is set. At most 4 requests
// run at once.
//
// Stdout gets one line per document: its path below <out>, and its size or "absent".
package main

import (
	"bufio"
	"context"
	"encoding/xml"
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
)

const (
	central        = "https://repo.maven.apache.org/maven2/"
	metadataFile   = "maven-metadata.xml"
	maxConcurrency = 4
)

func main() {
	out := flag.String("out", "data/maven", "directory to write documents into")
	conc := flag.Int("c", maxConcurrency, "concurrent requests, at most 4")
	refresh := flag.Bool("refresh", false, "download again even when a file exists")
	flag.Parse()

	coords := flag.Args()
	if len(coords) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			if c := strings.TrimSpace(sc.Text()); c != "" && !strings.HasPrefix(c, "#") {
				coords = append(coords, c)
			}
		}
		if err := sc.Err(); err != nil {
			log.Fatal(err)
		}
	}
	r := &recorder{dir: *out, refresh: *refresh, client: &http.Client{Timeout: 2 * time.Minute},
		sem: make(chan struct{}, min(max(*conc, 1), maxConcurrency))}

	// Metadata first: the sidecars to record depend on the versions it lists.
	var sidecars []string
	for _, c := range coords {
		paths, err := r.coordinate(c)
		if err != nil {
			log.Fatalf("%s: %v", c, err)
		}
		sidecars = append(sidecars, paths...)
	}
	r.all(sidecars)
	fmt.Fprintf(os.Stderr, "record-maven-fixtures: %d coordinates, %d documents written, %d already present, %d absent, %d failed\n",
		len(coords), r.written, r.present, r.absent, r.failed)
	if r.failed > 0 {
		os.Exit(1)
	}
}

type recorder struct {
	dir     string
	refresh bool
	client  *http.Client
	sem     chan struct{}

	mu                               sync.Mutex
	written, present, absent, failed int
}

// coordinate records a coordinate's metadata, and returns the sidecar paths to record.
func (r *recorder) coordinate(c string) ([]string, error) {
	parts := strings.Split(c, ":")
	for _, p := range parts {
		if !valid(p) {
			return nil, errors.New("want group, group:artifact or group:artifact:version")
		}
	}
	dir := strings.ReplaceAll(parts[0], ".", "/")
	if len(parts) == 1 {
		r.all([]string{dir + "/" + metadataFile, dir + "/" + metadataFile + ".sha1"})
		return nil, nil
	}
	dir += "/" + parts[1]
	var versions []string
	switch len(parts) {
	case 2:
		meta := dir + "/" + metadataFile
		r.all([]string{meta, meta + ".sha1"})
		body, err := os.ReadFile(filepath.Join(r.dir, filepath.FromSlash(meta)))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // absent upstream, or failed and counted
		}
		if err != nil {
			return nil, err
		}
		var doc struct {
			Versions []string `xml:"versioning>versions>version"`
		}
		if err := xml.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", meta, err)
		}
		for _, v := range doc.Versions {
			if v = strings.TrimSpace(v); valid(v) && !slices.Contains(versions, v) {
				versions = append(versions, v)
			}
		}
	case 3:
		versions = []string{parts[2]}
	default:
		return nil, errors.New("want group, group:artifact or group:artifact:version")
	}
	var paths []string
	for _, v := range versions {
		for _, ext := range []string{".pom", ".jar"} {
			paths = append(paths, dir+"/"+v+"/"+parts[1]+"-"+v+ext+".sha1")
		}
	}
	return paths, nil
}

// valid accepts what adapter/maven accepts in a path segment.
func valid(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.ContainsRune("._~+-", c)) {
			return false
		}
	}
	return true
}

// all records every path, at most cap(r.sem) at once.
func (r *recorder) all(paths []string) {
	var wg sync.WaitGroup
	for _, p := range paths {
		r.sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-r.sem }()
			r.record(p)
		})
	}
	wg.Wait()
}

func (r *recorder) record(p string) {
	file := filepath.Join(r.dir, filepath.FromSlash(p))
	count := func(n *int, line string) {
		r.mu.Lock()
		defer r.mu.Unlock()
		*n++
		if line != "" {
			fmt.Println(line)
		}
	}
	if !r.refresh {
		if fi, err := os.Stat(file); err == nil {
			count(&r.present, fmt.Sprintf("%s\t%d", p, fi.Size()))
			return
		}
	}
	body, status, err := r.fetch(central + p)
	switch {
	case err != nil:
		log.Printf("%s: %v", p, err)
		count(&r.failed, "")
		return
	case status == http.StatusNotFound:
		count(&r.absent, p+"\tabsent")
		return
	case status != http.StatusOK:
		log.Printf("%s: HTTP %d", p, status)
		count(&r.failed, "")
		return
	}
	err = os.MkdirAll(filepath.Dir(file), 0o755)
	if err == nil {
		err = os.WriteFile(file, body, 0o644)
	}
	if err != nil {
		log.Printf("%s: %v", p, err)
		count(&r.failed, "")
		return
	}
	count(&r.written, fmt.Sprintf("%s\t%d", p, len(body)))
}

// fetch GETs u, retrying a transport error, 429 or 5xx up to 6 times. A retry waits for the
// response's Retry-After seconds, or 2, 4, 8, 16, 32 and 64 seconds: Central answers bursts with
// 429. Any other status is returned with no body.
func (r *recorder) fetch(u string) ([]byte, int, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if err != nil {
			return nil, 0, err
		}
		// Central answers Go's default User-Agent with 429 and a 15-minute Retry-After.
		req.Header.Set("User-Agent", "decant-record-maven-fixtures")
		resp, err := r.client.Do(req)
		var body []byte
		if err == nil {
			body, err = io.ReadAll(resp.Body)
			err = errors.Join(err, resp.Body.Close())
		}
		switch {
		case err == nil && resp.StatusCode == http.StatusOK:
			return body, resp.StatusCode, nil
		case err == nil && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500:
			return nil, resp.StatusCode, nil
		case attempt == 6:
			if err == nil {
				err = fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
			}
			return nil, 0, err
		}
		wait := time.Duration(2<<attempt) * time.Second
		if resp != nil {
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				wait = time.Duration(s) * time.Second
			}
		}
		log.Printf("%s: retrying in %s (attempt %d, status %v, err %v)", u, wait, attempt+1, status(resp), err)
		time.Sleep(wait)
	}
}

func status(resp *http.Response) int {
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}
