// SPDX-License-Identifier: AGPL-3.0-or-later

// startflood floods one URL with GET requests from one client address, for start-flood.sh. It
// keeps -c requests in flight, each sender starting its next request when its last one answers,
// names -xff in X-Forwarded-For, and never follows a redirect.
//
//	go run ./scripts/slice-e2e/startflood -url http://127.0.0.1:18781/api/v1/auth/dex1/start -xff 10.0.0.1 -c 64 -out flood.json
//
// It runs until SIGTERM or SIGINT, and then writes to -out a JSON summary: the seconds it ran,
// the requests it sent and their rate, the transport errors, and per status the count and the
// p50, p95, p99 and largest latency in milliseconds.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type status struct {
	N                  int
	P50, P95, P99, Max float64
}

type summary struct {
	Seconds float64
	Sent    int
	Rate    float64
	Errors  int
	Status  map[string]status
}

func main() {
	target := flag.String("url", "", "URL to send GET requests to")
	xff := flag.String("xff", "", "X-Forwarded-For of every request")
	c := flag.Int("c", 64, "requests in flight")
	out := flag.String("out", "", "file for the JSON summary")
	flag.Parse()
	first, err := http.NewRequest(http.MethodGet, *target, nil)
	if *target == "" || err != nil || *out == "" || *c < 1 || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: startflood -url URL [-xff ADDR] [-c 64] -out FILE")
		os.Exit(2)
	}
	if *xff != "" {
		first.Header.Set("X-Forwarded-For", *xff)
	}
	client := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: *c, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext},
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var (
		mu     sync.Mutex
		ms     = map[int][]float64{}
		errors int
		wg     sync.WaitGroup
	)
	stop := make(chan struct{})
	start := time.Now()
	for range *c {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				t0 := time.Now()
				resp, err := client.Do(first.Clone(context.Background()))
				took := float64(time.Since(t0).Microseconds()) / 1000
				if err == nil {
					resp.Body.Close()
				}
				mu.Lock()
				if err != nil {
					errors++
				} else {
					ms[resp.StatusCode] = append(ms[resp.StatusCode], took)
				}
				mu.Unlock()
			}
		})
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig
	seconds := time.Since(start).Seconds()
	close(stop)
	wg.Wait()

	sum := summary{Seconds: seconds, Errors: errors, Status: map[string]status{}}
	for code, l := range ms {
		slices.Sort(l)
		q := func(p float64) float64 { return l[min(len(l)-1, int(p*float64(len(l))))] }
		sum.Status[strconv.Itoa(code)] = status{N: len(l), P50: q(.5), P95: q(.95), P99: q(.99), Max: l[len(l)-1]}
		sum.Sent += len(l)
	}
	sum.Sent += errors
	sum.Rate = float64(sum.Sent) / seconds
	b, err := json.Marshal(sum)
	if err == nil {
		err = os.WriteFile(*out, b, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "startflood:", err)
		os.Exit(1)
	}
}
