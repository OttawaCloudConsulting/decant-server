// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/lockfile"
)

// TestCheckSkippedBound: a check answers at most lockfile.MaxSkipped skipped entries, and counts
// the rest in skipped_omitted, whether the parser or the report skipped them.
func TestCheckSkippedBound(t *testing.T) {
	f := newFixture(t)
	root := http.Header{"Authorization": {"Bearer " + f.admin}}
	var pins strings.Builder
	for i := range 3_000 {
		fmt.Fprintf(&pins, "p%d==1.0\n", i)
	}
	for _, tc := range []struct {
		name, query string
		body        string
		total       int
	}{
		{"100,000 lines that are not requirements", "repository=pypi-a", strings.Repeat("a\n", 100_000), 100_000},
		{"3,000 pins and no PyPI repository", "repository=npm-a", pins.String(), 3_000},
	} {
		resp, raw := f.sendRaw("POST", "/api/v1/check?format=requirements&"+tc.query, []byte(tc.body), root)
		var v struct {
			Skipped        []skippedJSON `json:"skipped"`
			SkippedOmitted int           `json:"skipped_omitted"`
		}
		if err := json.Unmarshal(raw, &v); resp.StatusCode != http.StatusOK || err != nil {
			t.Fatalf("%s: %d %v %.200s", tc.name, resp.StatusCode, err, raw)
		}
		if len(v.Skipped) != lockfile.MaxSkipped || v.SkippedOmitted != tc.total-lockfile.MaxSkipped || v.Skipped[0].Entry != "line 1" {
			t.Errorf("%s: %d skipped, %d omitted, first %+v; want %d, %d, line 1",
				tc.name, len(v.Skipped), v.SkippedOmitted, v.Skipped[0], lockfile.MaxSkipped, tc.total-lockfile.MaxSkipped)
		}
		if len(raw) > 256<<10 {
			t.Errorf("%s: a %d-byte answer, want at most 256 KiB", tc.name, len(raw))
		}
	}
	// A file that names more than lockfile.MaxEntries versions is refused with 400.
	var many strings.Builder
	for i := range lockfile.MaxEntries + 1 {
		fmt.Fprintf(&many, "p%d==1.0\n", i)
	}
	resp, raw := f.sendRaw("POST", "/api/v1/check?format=requirements&repository=pypi-a", []byte(many.String()), root)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "more than 50000 package versions") {
		t.Errorf("a file of %d pins: %d %.200s, want 400", lockfile.MaxEntries+1, resp.StatusCode, raw)
	}
}

// TestExplainVersionBounds: explain refuses a version named twice and more than
// maxExplainVersions versions, and answers maxExplainVersions.
func TestExplainVersionBounds(t *testing.T) {
	f := newFixture(t)
	versions := func(n int) []string {
		vs := make([]string, n)
		for i := range vs {
			vs[i] = fmt.Sprintf("1.0.%d", i)
		}
		return vs
	}
	ask := func(vs []string) (int, map[string]any) {
		q := url.Values{"account": {"root"}, "repository": {"npm-a"}, "package": {"lodash"}, "version": vs}
		status, _, body := f.call("GET", "/api/v1/explain?"+q.Encode(), "", "")
		return status, body
	}
	if status, body := ask([]string{"1.0.0", "1.0.1", "1.0.0"}); status != http.StatusBadRequest || !strings.Contains(errorOf(body), `"1.0.0" twice`) {
		t.Errorf("a version twice: %d %v, want 400", status, body)
	}
	if status, body := ask(versions(maxExplainVersions + 1)); status != http.StatusBadRequest || !strings.Contains(errorOf(body), "at most 100") {
		t.Errorf("%d versions: %d %v, want 400", maxExplainVersions+1, status, errorOf(body))
	}
	if status, body := ask(versions(maxExplainVersions)); status != http.StatusOK || len(body["decisions"].([]any)) != maxExplainVersions {
		t.Errorf("%d versions: %d, want 200 with each decided", maxExplainVersions, status)
	}
}

// shorten sets *d to v for the test.
func shorten(t *testing.T, d *time.Duration, v time.Duration) {
	was := *d
	*d = v
	t.Cleanup(func() { *d = was })
}

// rawRequest writes head and body on a new connection to the fixture's server, and returns the
// connection and a reader of its answers.
func (f *fixture) rawRequest(head, body string) (net.Conn, *bufio.Reader) {
	f.t.Helper()
	conn, err := net.Dial("tcp", f.srv.Listener.Addr().String())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { conn.Close() })
	if _, err := io.WriteString(conn, head+"\r\n"+body); err != nil {
		f.t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	return conn, bufio.NewReader(conn)
}

// TestBodyReadDeadline: a request that declares a body and stops sending it gets 400 once the
// read times out, rather than holding its handler for ever, a JSON body and a check's upload
// alike. A body that the handler does not read is dropped after the same time, and the
// connection closed. A body that arrives in time, slowly, is read.
func TestBodyReadDeadline(t *testing.T) {
	f := newFixture(t)
	shorten(t, &bodyReadTimeout, 300*time.Millisecond)
	shorten(t, &checkReadTimeout, 300*time.Millisecond)
	for _, tc := range []struct{ name, head string }{
		{"sign-in", "POST /api/v1/sign-in HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n"},
		{"check", "POST /api/v1/check?format=requirements&repository=pypi-a HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + f.admin + "\r\nContent-Length: 100\r\n"},
	} {
		start := time.Now()
		_, r := f.rawRequest(tc.head, "six")
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Errorf("%s with a stalled body: %v after %v, want 400", tc.name, err, time.Since(start))
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s with a stalled body: %d %s, want 400", tc.name, resp.StatusCode, raw)
		}
	}

	conn, r := f.rawRequest("GET /api/v1/health HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n", "")
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatalf("health with a stalled body: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	if _, err := r.ReadByte(); err != io.EOF {
		t.Errorf("health with a stalled body: the connection is open, %v; want it closed", err)
	}
	conn.Close()

	shorten(t, &bodyReadTimeout, 2*time.Second)
	conn, r = f.rawRequest("POST /api/v1/sign-in HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 34\r\n", `{"name":"root",`)
	time.Sleep(200 * time.Millisecond)
	io.WriteString(conn, `"password":"wrong"}`)
	if resp, err := http.ReadResponse(r, nil); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a sign-in whose body comes slowly: %v %v, want 401", resp, err)
	}

	// Once the body is read, the deadline is gone: a check whose decisions outlast it runs to
	// its own read deadline, with its request's context intact.
	shorten(t, &checkReadTimeout, 100*time.Millisecond)
	f.findings.slow.Store(true)
	start := time.Now()
	resp, raw := f.sendRaw("POST", "/api/v1/check?format=requirements&repository=pypi-a", []byte("six==1.16.0\n"),
		http.Header{"Authorization": {"Bearer " + f.admin}})
	if took := time.Since(start); resp.StatusCode != http.StatusServiceUnavailable || took < readDeadline || !strings.Contains(string(raw), "deadline") {
		t.Errorf("a check that outlasts the body's deadline: %d %s after %v, want the read deadline's 503 after %v", resp.StatusCode, raw, took, readDeadline)
	}
}

// TestExceptionRequestLimits: a Developer's second pending request for the same version gets
// 409, and a reason over policy.MaxExceptionReason characters gets 400. Neither writes a row.
func TestExceptionRequestLimits(t *testing.T) {
	f := newFixture(t)
	dave := f.signIn("dave", f.person("dave", "developer"), nil)
	if resp, body := f.send("POST", "/api/v1/exceptions", exceptionRequest, dave); resp.StatusCode != http.StatusCreated {
		t.Fatalf("dave's request: %d %v", resp.StatusCode, body)
	}
	if resp, body := f.send("POST", "/api/v1/exceptions", exceptionRequest, dave); resp.StatusCode != http.StatusConflict ||
		!strings.Contains(errorOf(body), "already pending") {
		t.Errorf("dave's second request for lodash 1.0.0: %d %v, want 409", resp.StatusCode, body)
	}
	long := `{"repository":"npm-a","package":"lodash","versions":["1.0.1"],"reason":"` + strings.Repeat("x", 2_001) + `"}`
	if resp, body := f.send("POST", "/api/v1/exceptions", long, dave); resp.StatusCode != http.StatusBadRequest ||
		!strings.Contains(errorOf(body), "2000 characters") {
		t.Errorf("a 2,001-character reason: %d %v, want 400", resp.StatusCode, body)
	}
	if n := f.count(`SELECT count(*) FROM policy_exception`); n != 1 {
		t.Errorf("%d requests stored, want 1", n)
	}
}
