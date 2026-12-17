// SPDX-License-Identifier: AGPL-3.0-or-later

// Command faults is a reverse proxy for the slice scenarios. It answers each request whose path
// ends with a -fail suffix with that status, holds each request whose path ends with a -delay
// suffix for that long before forwarding it, and forwards every other request unchanged, the
// client's User-Agent included. It writes one JSON line per request to stdout and prints its
// address on stderr once it listens.
//
//	go run ./scripts/slice-e2e/faults -to https://repo.maven.apache.org/maven2 \
//	    [-addr 127.0.0.1:0] [-fail gson-2.10.pom.sha1=503] [-delay gson-2.9.1.pom.sha1=35s]
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// faults maps a path suffix to its value: a status for -fail, a duration for -delay.
type faults[T any] struct {
	parse func(string) (T, error)
	by    map[string]T
}

func (f *faults[T]) String() string { return fmt.Sprint(f.by) }

func (f *faults[T]) Set(v string) error {
	suffix, value, ok := strings.Cut(v, "=")
	if !ok || suffix == "" {
		return errors.New("want SUFFIX=VALUE")
	}
	x, err := f.parse(value)
	if err != nil {
		return err
	}
	f.by[suffix] = x
	return nil
}

func (f *faults[T]) match(path string) (T, bool) {
	for suffix, x := range f.by {
		if strings.HasSuffix(path, suffix) {
			return x, true
		}
	}
	var zero T
	return zero, false
}

type entry struct {
	Time   time.Time `json:"time"`
	Path   string    `json:"path"`
	Fault  string    `json:"fault,omitempty"`
	Status int       `json:"status"`
	Millis float64   `json:"ms"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "faults:", err)
		os.Exit(1)
	}
}

func run() error {
	to := flag.String("to", "", "upstream to forward to")
	addr := flag.String("addr", "127.0.0.1:0", "address to listen on")
	fail := &faults[int]{parse: strconv.Atoi, by: map[string]int{}}
	delay := &faults[time.Duration]{parse: time.ParseDuration, by: map[string]time.Duration{}}
	flag.Var(fail, "fail", "SUFFIX=STATUS: answer each request whose path ends with SUFFIX with STATUS (repeatable)")
	flag.Var(delay, "delay", "SUFFIX=DURATION: hold each request whose path ends with SUFFIX for DURATION, then forward it (repeatable)")
	flag.Parse()
	target, err := url.Parse(*to)
	if err != nil || target.Host == "" {
		return fmt.Errorf("-to %q is not an absolute URL", *to)
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(target) }}

	var mu sync.Mutex
	log := json.NewEncoder(os.Stdout)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w}
		var fault string
		if status, ok := fail.match(r.URL.Path); ok {
			fault = "fail " + strconv.Itoa(status)
			http.Error(rec, "faults: injected", status)
		} else {
			if d, ok := delay.match(r.URL.Path); ok {
				fault = "delay " + d.String()
				select {
				case <-time.After(d):
				case <-r.Context().Done():
				}
			}
			if r.Context().Err() == nil {
				proxy.ServeHTTP(rec, r)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		log.Encode(entry{start.UTC(), r.URL.EscapedPath(), fault, rec.status, float64(time.Since(start).Microseconds()) / 1000})
	})
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "faults: listening on http://%s\n", ln.Addr())
	return http.Serve(ln, h)
}

// recorder keeps the status, which stays 0 when the client left before an answer.
type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(p)
}
