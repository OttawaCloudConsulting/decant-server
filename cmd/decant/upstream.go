// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"expvar"
	"net/http"
	"time"
)

// upstreamFetches counts requests sent to repository upstreams, in expvar as upstream_fetches.
var upstreamFetches = expvar.NewInt("upstream_fetches")

// upstreamClient is the cache's client: 16 idle connections per host, at most 30 seconds to
// response headers, and every request counted.
func upstreamClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 16
	t.ResponseHeaderTimeout = 30 * time.Second
	return &http.Client{Transport: counting{t}}
}

type counting struct{ rt http.RoundTripper }

func (c counting) RoundTrip(req *http.Request) (*http.Response, error) {
	upstreamFetches.Add(1)
	return c.rt.RoundTrip(req)
}
