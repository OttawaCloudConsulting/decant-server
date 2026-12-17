// SPDX-License-Identifier: AGPL-3.0-or-later

// Command fakeupstream is a stand-in npm registry for development. It proxies to a real registry
// or serves files from a directory, writes one JSON line per request, and corrupts the files
// named by -corrupt. It prints its address on stderr once it listens.
//
//	fakeupstream -proxy https://registry.npmjs.org -record data/npm
//	fakeupstream -dir data/npm -corrupt is-number-7.0.0.tgz
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"

	"github.com/OttawaCloudConsulting/decant-server/cmd/fakeupstream/upstream"
)

type list []string

func (l *list) String() string     { return fmt.Sprint(*l) }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fakeupstream:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:0", "address to listen on")
	proxy := flag.String("proxy", "", "registry to forward to, such as https://registry.npmjs.org")
	dir := flag.String("dir", "", "directory to serve files from, instead of -proxy")
	record := flag.String("record", "", "with -proxy, directory to save each 200 GET body in, in -dir's layout")
	maxUpstream := flag.Int("max-upstream", 8, "concurrent requests to -proxy")
	logPath := flag.String("log", "", "file to append the request log to (default stdout)")
	var corrupt list
	flag.Var(&corrupt, "corrupt", "file name, such as is-number-7.0.0.tgz, to serve with one byte flipped (repeatable)")
	flag.Parse()

	cfg := upstream.Config{Dir: *dir, Record: *record, Corrupt: corrupt, MaxUpstream: *maxUpstream, Log: os.Stdout}
	if *proxy != "" {
		u, err := url.Parse(*proxy)
		if err != nil {
			return err
		}
		cfg.Proxy = u
	}
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		cfg.Log = f
	}
	h, err := upstream.New(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "fakeupstream: listening on http://%s\n", ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: h}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	// Shutdown waits for requests in flight, so their log lines are written before exit.
	if err := srv.Shutdown(context.Background()); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
