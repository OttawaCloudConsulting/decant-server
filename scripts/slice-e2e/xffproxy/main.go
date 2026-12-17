// SPDX-License-Identifier: AGPL-3.0-or-later

// xffproxy stands in for an ingress in front of decant. It is Go's httputil.ReverseProxy in
// Director mode, so it appends the address of each peer to X-Forwarded-For, after any entries
// the client sent, and passes the request on with its Host header unchanged.
//
//	go run ./scripts/slice-e2e/xffproxy -listen '[::1]:19480' -target http://127.0.0.1:18180
//
// It logs one line when it listens and runs until it is killed.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func main() {
	listen := flag.String("listen", "", "address to listen on, such as [::1]:19480")
	target := flag.String("target", "", "base URL of decant's gateway, such as http://127.0.0.1:18180")
	flag.Parse()
	u, err := url.Parse(*target)
	if *listen == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: xffproxy -listen ADDR -target URL")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("xffproxy: %s -> %s", ln.Addr(), u)
	srv := &http.Server{Handler: httputil.NewSingleHostReverseProxy(u), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}
