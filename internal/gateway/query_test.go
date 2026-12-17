// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/gateway"
)

func (f *fixture) bulk(account string, body io.Reader, encoding string, want int) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest("POST", "/npm-public/-/npm/v1/security/advisories/bulk", body)
	if account != "" {
		req.Header.Set("Authorization", "Bearer "+f.tokens[account])
	}
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	w := httptest.NewRecorder()
	f.srv.Config.Handler.ServeHTTP(w, req)
	if w.Code != want || w.Header().Get(gateway.RequestIDHeader) == "" {
		f.t.Fatalf("bulk: status %d, want %d with request ID: %s", w.Code, want, w.Body)
	}
	return w
}

func compressedQuery(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := io.WriteString(z, body); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBulkUsesLocalFindingsAndConsumerPolicy(t *testing.T) {
	f := newFixture(t)
	f.findings.byPackage = map[string]map[string][]core.Finding{
		"@scope/pkg": {"1.2.3": finding("GHSA-1", core.SeverityMedium), "1.2.4": finding("GHSA-2", core.SeverityHigh)},
	}
	const body = `{"@scope/pkg":["1.2.3","1.2.4","99.0.0"],"unknown":["1.2.3"]}`
	before := counters(t)
	r := f.bulk("ci-a", bytes.NewReader(compressedQuery(t, body)), "gzip", 200)
	if r.Header().Get("Cache-Control") != "private, no-store" || r.Header().Get("Vary") != "Authorization" || r.Header().Get("Content-Type") != "application/json" {
		t.Errorf("bulk headers: %v", r.Header())
	}
	var doc map[string][]map[string]string
	if err := json.Unmarshal(r.Body.Bytes(), &doc); err != nil || len(doc) != 1 || len(doc["@scope/pkg"]) != 1 {
		t.Fatalf("bulk response: %s, %v", r.Body, err)
	}
	if a := doc["@scope/pkg"][0]; a["id"] != "GHSA-1" || a["vulnerable_versions"] != "1.2.3" {
		t.Fatalf("wrong advisory: %v", a)
	}
	if n := counters(t).decide - before.decide; n != 2 {
		t.Errorf("decided %d packages, want 2", n)
	}
	f.rule(core.Allow, core.Scope{Kind: core.ScopeConsumer, ID: "ci-a"}, "@scope/pkg", "1.2.3")
	if got := f.bulk("ci-a", strings.NewReader(body), "", 200).Body.String(); got != "{}" {
		t.Errorf("ci-a after exception: %s", got)
	}
	if got := f.bulk("ci-b", strings.NewReader(body), "", 200).Body.String(); got != r.Body.String() {
		t.Errorf("ci-b after ci-a's exception: %s", got)
	}
	f.findings.err = errors.New("local lookup failed")
	if got := f.bulk("ci-b", strings.NewReader(body), "", 503).Body.String(); strings.Contains(got, "local lookup failed") {
		t.Errorf("internal failure exposed: %s", got)
	}
	if got := f.log.String(); got != "" {
		t.Errorf("bulk reached upstream: %s", got)
	}
}

type unreadBody struct{}

func (unreadBody) Read([]byte) (int, error) { panic("read the body before admission") }

func TestBulkAdmissionBeforeBody(t *testing.T) {
	f := newFixtureWith(t, setup{limits: limits(t, 1, 100)})
	before := counters(t)
	f.bulk("", unreadBody{}, "gzip", 401)
	f.bulk("other", unreadBody{}, "gzip", 403)
	f.bulk("ci-a", strings.NewReader("{}"), "", 200)
	r := f.bulk("ci-a", unreadBody{}, "gzip", 429)
	if r.Header().Get("Retry-After") == "" || counters(t).decide != before.decide || f.log.String() != "" {
		t.Fatalf("limited query: headers %v, upstream %s", r.Header(), f.log)
	}
}

func TestBulkBodyLimits(t *testing.T) {
	f := newFixture(t)
	before := counters(t)
	const limit = 1 << 20
	exact := "{}" + strings.Repeat(" ", limit-2)
	large := exact + " "
	f.bulk("ci-a", strings.NewReader(exact), "", 200)
	f.bulk("ci-a", strings.NewReader(large), "", 413)
	f.bulk("ci-a", io.NopCloser(strings.NewReader(large)), "", 413) // no Content-Length
	f.bulk("ci-a", bytes.NewReader(compressedQuery(t, exact)), "gzip", 200)
	f.bulk("ci-a", bytes.NewReader(compressedQuery(t, large)), "gzip", 413)
	f.bulk("ci-a", strings.NewReader(`{"x":[`+strings.Repeat(`"1.0.0",`, 8192)+`"1.0.0"]}`), "", 413)
	f.bulk("ci-a", strings.NewReader("{}"), "br", 415)
	f.bulk("ci-a", strings.NewReader("{}"), "gzip, gzip", 415)
	f.bulk("ci-a", strings.NewReader("{}"), "gzip", 400)
	corrupt := compressedQuery(t, "{}")
	corrupt[len(corrupt)-1] ^= 1
	f.bulk("ci-a", bytes.NewReader(corrupt), "gzip", 400)
	f.bulk("ci-a", strings.NewReader(`{"x":["1.2.3"]}{}`), "", 400)
	if counters(t).decide != before.decide || f.log.String() != "" {
		t.Fatal("empty or rejected bulk query reached policy or upstream")
	}
}
