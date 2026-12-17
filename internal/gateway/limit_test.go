// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/ratelimit"
)

// anonymousIDs makes every request without a credential the anonymous consumer from its socket
// peer, and identifies every other request as its Identifier does.
type anonymousIDs struct{ identity.Identifier }

func (a anonymousIDs) Identify(ctx context.Context, cred core.PresentedCredential, peer netip.AddrPort,
	forwarded []string, repo core.RepoID) (core.Consumer, error) {
	if cred.Scheme == "none" {
		return core.Consumer{ID: core.AnonymousID, Kind: core.ConsumerAnonymous, Source: peer.Addr()}, nil
	}
	return a.Identifier.Identify(ctx, cred, peer, forwarded, repo)
}

// limits returns a Limiter whose consumer and source buckets hold the given bursts and refill
// one token a second, so a drained bucket stays empty for the rest of a test.
func limits(t *testing.T, consumer, source int) *ratelimit.Limiter {
	t.Helper()
	l, err := ratelimit.New(ratelimit.Config{
		Consumer: ratelimit.Rate{Burst: consumer, PerSecond: 1},
		Source:   ratelimit.Rate{Burst: source, PerSecond: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// status sends GET path with token and fails the test unless the answer has status want.
func (f *fixture) status(path, token string, want int) response {
	f.t.Helper()
	r := f.get(path, token)
	if r.status != want {
		f.t.Fatalf("GET %s: status %d, want %d: %s", path, r.status, want, r.body)
	}
	return r
}

// TestLimitedRequestReadsAndDecidesNothing drains ci-a's bucket on a cached packument, then asks
// for a packument and a tarball that the cache does not hold. Each gets 429 with Retry-After and
// decant's error body, and reaches neither upstream nor Decide, and writes no audit event.
func TestLimitedRequestReadsAndDecidesNothing(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, limits: limits(t, 2, 100)})
	f.status("/npm-public/is-number", f.tokens["ci-b"], http.StatusOK)
	token := f.tokens["ci-a"]
	f.status("/npm-public/is-number", token, http.StatusOK)
	f.status("/npm-public/is-number", token, http.StatusOK)

	before, upstream, events := counters(t), f.log.String(), f.allEvents("")
	paths := []string{"/npm-public/simple-plist", padPath("1.1.0")}
	for _, path := range paths {
		r := f.status(path, token, http.StatusTooManyRequests)
		id := r.header.Get(gateway.RequestIDHeader)
		var body struct {
			Error string `json:"error"`
		}
		want := "decant: too many requests from this consumer; retry later (request ID " + id + ")"
		if err := json.Unmarshal(r.body, &body); err != nil || id == "" || body.Error != want {
			t.Errorf("GET %s: body %s, want {\"error\": %q}", path, r.body, want)
		}
		if got := r.header.Get("Retry-After"); got != "1" {
			t.Errorf("GET %s: Retry-After %q, want 1", path, got)
		}
	}
	after := counters(t)
	if d := after.decide - before.decide; d != 0 {
		t.Errorf("limited requests made %d Decide calls, want 0", d)
	}
	if got := f.log.String(); got != upstream {
		t.Errorf("limited requests reached upstream:\n%s", got[len(upstream):])
	}
	if n := f.allEvents(""); n != events {
		t.Errorf("limited requests wrote %d audit events, want 0", n-events)
	}
	if c, s := after.limitedConsumer-before.limitedConsumer, after.limitedSource-before.limitedSource; c != 2 || s != 0 {
		t.Errorf("limited_consumer +%d, limited_source +%d; want +2 and +0", c, s)
	}
}

// TestRepositoryDocumentsAreNotLimited empties both buckets, then asks for the service index
// (Plumbing) and the advisory feed (AdvisoryFeed), which pass.
func TestRepositoryDocumentsAreNotLimited(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, adapter: feedAdapter{}, limits: limits(t, 1, 1)})
	token := f.tokens["ci-a"]
	f.status("/npm-public/is-number", token, http.StatusOK)
	f.status("/npm-public/is-number", token, http.StatusTooManyRequests)
	f.status("/npm-public/-/index.json", token, http.StatusOK)
	f.status("/npm-public/-/feed", token, http.StatusOK)
}

// TestChallengeTakesNoToken sends requests that get a challenge or a 403 from one source, then
// spends exactly the tokens that the consumer and source buckets hold.
func TestChallengeTakesNoToken(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, limits: limits(t, 2, 3)})
	for range 3 {
		f.status("/npm-public/is-number", "", http.StatusUnauthorized)
		f.status("/npm-public/is-number", "decant_not-a-token", http.StatusUnauthorized)
		f.status("/npm-public/is-number", f.tokens["other"], http.StatusForbidden)
	}
	f.status("/npm-public/is-number", f.tokens["ci-b"], http.StatusOK)
	f.status("/npm-public/is-number", f.tokens["ci-a"], http.StatusOK)
	f.status("/npm-public/is-number", f.tokens["ci-a"], http.StatusOK)
	f.status("/npm-public/is-number", f.tokens["ci-a"], http.StatusTooManyRequests)
}

// TestConsumersShareTheSourceBucket sends ci-a and ci-b from one address. ci-a empties its own
// bucket of 2, and ci-b still passes on its own bucket until the shared source bucket of 3 is
// empty.
func TestConsumersShareTheSourceBucket(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, limits: limits(t, 2, 3)})
	a, b := f.tokens["ci-a"], f.tokens["ci-b"]
	f.status("/npm-public/is-number", a, http.StatusOK)
	f.status("/npm-public/is-number", a, http.StatusOK)
	before := counters(t)
	f.status("/npm-public/is-number", a, http.StatusTooManyRequests)
	mid := counters(t)
	f.status("/npm-public/is-number", b, http.StatusOK)
	f.status("/npm-public/is-number", b, http.StatusTooManyRequests)
	after := counters(t)
	if c, s := mid.limitedConsumer-before.limitedConsumer, mid.limitedSource-before.limitedSource; c != 1 || s != 0 {
		t.Errorf("ci-a's refusal: limited_consumer +%d, limited_source +%d; want +1 and +0", c, s)
	}
	if c, s := after.limitedConsumer-mid.limitedConsumer, after.limitedSource-mid.limitedSource; c != 0 || s != 1 {
		t.Errorf("ci-b's refusal: limited_consumer +%d, limited_source +%d; want +0 and +1", c, s)
	}
}

// TestAnonymousIsLimitedBySource sends anonymous requests against a consumer burst of 1. They
// pass until the source bucket of 3 is empty, because every anonymous client shares one ID and
// a consumer bucket would limit them all as one.
func TestAnonymousIsLimitedBySource(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, anonymous: true, limits: limits(t, 1, 3)})
	for range 3 {
		f.status("/npm-public/is-number", "", http.StatusOK)
	}
	before := counters(t)
	f.status("/npm-public/is-number", "", http.StatusTooManyRequests)
	after := counters(t)
	if c, s := after.limitedConsumer-before.limitedConsumer, after.limitedSource-before.limitedSource; c != 0 || s != 1 {
		t.Errorf("limited_consumer +%d, limited_source +%d; want +0 and +1", c, s)
	}
}

// TestBothBucketsCount empties both buckets at once. The refusal counts in both counters.
func TestBothBucketsCount(t *testing.T) {
	f := newFixtureWith(t, setup{ttl: time.Minute, limits: limits(t, 1, 1)})
	f.status("/npm-public/is-number", f.tokens["ci-a"], http.StatusOK)
	before := counters(t)
	f.status("/npm-public/is-number", f.tokens["ci-a"], http.StatusTooManyRequests)
	after := counters(t)
	if c, s := after.limitedConsumer-before.limitedConsumer, after.limitedSource-before.limitedSource; c != 1 || s != 1 {
		t.Errorf("limited_consumer +%d, limited_source +%d; want +1 and +1", c, s)
	}
}

// smallSendBuffers keeps each accepted connection's kernel send buffer small, so that a server
// writing to a reader that has stopped blocks after kilobytes rather than megabytes.
type smallSendBuffers struct{ net.Listener }

func (l smallSendBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetWriteBuffer(16 << 10)
	}
	return c, err
}

// slowReaderFixture serves gson's maven-metadata.xml, padded with an XML comment to more than
// size bytes, through a real server whose handler reports on returned when it returns. The
// gateway's write deadline is 250 ms per 64 KiB chunk. It returns the request to send, which
// asks for the document as ci-a, and the bytes the document must arrive as.
func slowReaderFixture(t *testing.T, size int) (addr, request string, body []byte, returned <-chan time.Time) {
	t.Helper()
	t.Cleanup(gateway.SetWriteBounds(64<<10, 250*time.Millisecond))
	m := newMavenFixture(t)
	const meta = "com/google/code/gson/gson/maven-metadata.xml"
	raw, err := os.ReadFile("../adapter/maven/testdata/central/" + meta)
	if err != nil {
		t.Fatal(err)
	}
	body = bytes.Replace(raw, []byte("</metadata>"), []byte("<!-- "+strings.Repeat("x", size)+" -->\n</metadata>"), 1)
	put(t, m.dir, "/"+meta, body)
	done := make(chan time.Time, 1)
	h := m.srv.Config.Handler
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
		done <- time.Now()
	}))
	srv.Listener = smallSendBuffers{srv.Listener}
	srv.Start()
	t.Cleanup(srv.Close)
	auth := base64.StdEncoding.EncodeToString([]byte("ci-a:" + m.tokens["ci-a"]))
	request = fmt.Sprintf("GET /maven-central/%s HTTP/1.1\r\nHost: decant\r\nAuthorization: Basic %s\r\n\r\n", meta, auth)
	return srv.Listener.Addr().String(), request, body, done
}

// dialSmall connects to addr with a receive buffer of size bytes, so that the kernel holds little
// of a response the test has not read.
func dialSmall(t *testing.T, addr string, size int) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	conn := c.(*net.TCPConn)
	conn.SetReadBuffer(size)
	return conn
}

// TestStalledReaderIsDropped asks for an 8 MiB metadata document and reads none of it. The
// handler, which holds the rendered document, must give up within a few write deadlines instead
// of waiting as long as the socket stays open, and the server must close the connection.
func TestStalledReaderIsDropped(t *testing.T) {
	addr, request, body, returned := slowReaderFixture(t, 8<<20)
	conn := dialSmall(t, addr, 4<<10)
	start := time.Now()
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	select {
	case at := <-returned:
		t.Logf("the handler returned %v after the request", at.Sub(start).Round(time.Millisecond))
	case <-time.After(10 * time.Second):
		t.Fatal("the handler is still writing to a reader that has read nothing for 10 s, 40 times the write deadline")
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := io.Copy(io.Discard, conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the server kept the connection open after its write deadline passed")
	}
	if n >= int64(len(body)) {
		t.Errorf("a reader that stalled received all %d bytes", n)
	}
}

// TestSlowReaderGetsTheWholeBody reads a 3 MiB document 16 KiB every 10 ms, well above the
// write deadline's floor of 64 KiB in 250 ms, but slowly enough that the handler writes for
// several deadlines in all. The deadline is per chunk, so the reader must get every byte.
func TestSlowReaderGetsTheWholeBody(t *testing.T) {
	addr, request, body, returned := slowReaderFixture(t, 3<<20)
	conn := dialSmall(t, addr, 64<<10)
	start := time.Now()
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(conn, 16<<10), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got bytes.Buffer
	for {
		_, err := io.CopyN(&got, resp.Body, 16<<10)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("after %d of %d bytes: %v", got.Len(), len(body), err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got.Bytes(), body) {
		t.Fatalf("status %d, %d of %d bytes", resp.StatusCode, got.Len(), len(body))
	}
	if took := (<-returned).Sub(start); took < time.Second {
		t.Errorf("the handler returned after %v, within 4 write deadlines, so the test proved nothing", took)
	} else {
		t.Logf("the handler wrote for %v", took.Round(time.Millisecond))
	}
}
