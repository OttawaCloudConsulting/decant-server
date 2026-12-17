// SPDX-License-Identifier: AGPL-3.0-or-later

// uiload sends a steady read load to decant's management API, as phase3-load.sh's UI does. It
// starts one request every 1/-rate seconds, whether or not the earlier ones have answered, and
// takes the reads in turn from -plan, starting again at its first line after its last.
//
//	go run ./scripts/slice-e2e/uiload -api http://127.0.0.1:19191/api/v1 -plan plan.tsv -rate 10 -out ui.json
//
// Each line of -plan is a read: a label, the Cookie header that signs its person in, and the
// path under -api, separated by tabs. The plan file holds session secrets, so it never prints.
// uiload runs until SIGTERM or SIGINT, waits up to 30 s for the requests in flight, and then
// writes to -out a JSON summary: the seconds it ran, the requests it started and their rate,
// the transport errors, and per label the count and the p50, p95, p99 and largest latency in
// milliseconds of each status.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type read struct{ label, cookie, path string }

type status struct {
	N                  int
	P50, P95, P99, Max float64
}

type summary struct {
	Seconds float64
	Sent    int
	Rate    float64
	Errors  int
	Labels  map[string]map[string]status
}

func main() {
	base := flag.String("api", "", "base URL of the management API, such as http://127.0.0.1:19191/api/v1")
	planPath := flag.String("plan", "", "file of reads: label, Cookie header and path, tab-separated")
	rate := flag.Float64("rate", 10, "requests started per second")
	out := flag.String("out", "", "file for the JSON summary")
	flag.Parse()
	if *base == "" || *planPath == "" || *out == "" || *rate <= 0 || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: uiload -api URL -plan FILE [-rate 10] -out FILE")
		os.Exit(2)
	}
	plan, err := readPlan(*planPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "uiload:", err)
		os.Exit(1)
	}
	client := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 64, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext},
		Timeout:   30 * time.Second,
	}

	type result struct {
		label string
		code  int
		ms    float64
	}
	var (
		mu      sync.Mutex
		results []result
		wg      sync.WaitGroup
	)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	tick := time.NewTicker(time.Duration(float64(time.Second) / *rate))
	start := time.Now()
	sent := 0
loop:
	for {
		select {
		case <-sig:
			break loop
		case <-tick.C:
		}
		r := plan[sent%len(plan)]
		sent++
		wg.Go(func() {
			// code stays 0 for a transport error.
			code := 0
			t0 := time.Now()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, *base+r.path, nil)
			if err == nil {
				req.Header.Set("Cookie", r.cookie)
				var resp *http.Response
				if resp, err = client.Do(req); err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if err == nil {
						code = resp.StatusCode
					}
				}
			}
			took := float64(time.Since(t0).Microseconds()) / 1000
			mu.Lock()
			results = append(results, result{r.label, code, took})
			mu.Unlock()
		})
	}
	tick.Stop()
	seconds := time.Since(start).Seconds()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
	}

	mu.Lock()
	defer mu.Unlock()
	sum := summary{Seconds: seconds, Sent: sent, Rate: float64(sent) / seconds, Labels: map[string]map[string]status{}}
	ms := map[string]map[int][]float64{}
	for _, r := range results {
		if r.code == 0 {
			sum.Errors++
			continue
		}
		if ms[r.label] == nil {
			ms[r.label] = map[int][]float64{}
		}
		ms[r.label][r.code] = append(ms[r.label][r.code], r.ms)
	}
	sum.Errors += sent - len(results)
	for label, codes := range ms {
		sum.Labels[label] = map[string]status{}
		for code, l := range codes {
			slices.Sort(l)
			q := func(p float64) float64 { return l[min(len(l)-1, int(p*float64(len(l))))] }
			sum.Labels[label][strconv.Itoa(code)] = status{N: len(l), P50: q(.5), P95: q(.95), P99: q(.99), Max: l[len(l)-1]}
		}
	}
	b, err := json.Marshal(sum)
	if err == nil {
		err = os.WriteFile(*out, b, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "uiload:", err)
		os.Exit(1)
	}
}

// readPlan reads the tab-separated reads of path.
func readPlan(path string) ([]read, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var plan []read
	s := bufio.NewScanner(f)
	for s.Scan() {
		parts := strings.Split(s.Text(), "\t")
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "/") {
			return nil, fmt.Errorf("%s:%d: want a label, a Cookie header and a path, tab-separated", path, len(plan)+1)
		}
		plan = append(plan, read{parts[0], parts[1], parts[2]})
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	if len(plan) == 0 {
		return nil, fmt.Errorf("%s holds no read", path)
	}
	return plan, nil
}
