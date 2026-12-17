// SPDX-License-Identifier: AGPL-3.0-or-later

package gateway

import (
	"fmt"
	"testing"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
)

func TestIndexCacheAccountsForRenderedSignatures(t *testing.T) {
	var ic indexCache
	const (
		entries  = 256
		versions = 2000
	)
	body := make([]byte, 24000)
	ds := make([]core.Decision, versions)
	for i := range ds {
		ds[i] = core.Decision{
			Version:  core.VersionRef{Version: fmt.Sprintf("1.0.%d", i)},
			Effect:   core.EffectWarn,
			Reason:   "severity_medium",
			Findings: []core.Finding{{ID: fmt.Sprintf("GHSA-%04d", i%50)}},
		}
	}
	for i := range entries {
		k := indexCacheKey{repo: "npm-a", pkg: core.PackageRef{Ecosystem: core.NPM, Name: fmt.Sprintf("pkg-%d", i)}}
		e := &indexCacheEntry{key: k, size: int64(len(body))}
		ic.put(k, e)
		for v := range renderedViewsPerEntry {
			ic.storeRendered(e, fmt.Sprintf("http://gw/%d/", v), ds, core.Response{Status: 200, Body: body}, fmt.Sprintf(`"t%d"`, v))
		}
	}
	if ic.bytes > indexCacheMaxBytes {
		t.Fatalf("indexCache bytes = %d, exceeds max %d", ic.bytes, indexCacheMaxBytes)
	}
	// Verify stored entry size strictly includes the rendered signature overhead, not just body bytes.
	if ic.head == nil {
		t.Fatal("expected at least one cached entry")
	}
	minExpected := int64(len(body)) + int64(renderedViewsPerEntry)*(int64(len(body))+int64(versions))
	if ic.head.size < minExpected {
		t.Errorf("head entry size = %d, want at least %d (must include rendered signatures)", ic.head.size, minExpected)
	}
	var actualRetained int64
	for cur := ic.head; cur != nil; cur = cur.next {
		actualRetained += int64(len(body))
		for _, rv := range cur.rendered {
			if cap(rv.warned) != len(rv.warned) {
				t.Errorf("warned over-allocated: len=%d cap=%d", len(rv.warned), cap(rv.warned))
			}
			actualRetained += int64(cap(rv.resp.Body)) + int64(cap(rv.flags)) + int64(cap(rv.warned))*warnSigStructBytes
		}
	}
	if actualRetained > indexCacheMaxBytes {
		t.Errorf("actual retained backing bytes = %d, exceeds max %d", actualRetained, indexCacheMaxBytes)
	}
}

func TestIndexCacheCompactsOversizedFilteredBody(t *testing.T) {
	var ic indexCache
	k := indexCacheKey{repo: "maven-a", pkg: core.PackageRef{Ecosystem: core.Maven, Name: "g:a"}}
	e := &indexCacheEntry{key: k, size: 52957}
	ic.put(k, e)
	// Simulate a 67-byte filtered Maven response backed by a 52,957-byte array.
	big := make([]byte, 67, 52957)
	copy(big, "<metadata><versioning><versions></versions></versioning></metadata>")
	ds := make([]core.Decision, 2000)
	for i := range ds {
		ds[i] = core.Decision{Effect: core.EffectBlock, Enforced: true}
	}
	ic.storeRendered(e, "http://gw/", ds, core.Response{Status: 200, Body: big}, `"t"`)
	if len(e.rendered) != 1 {
		t.Fatalf("expected 1 rendered view, got %d", len(e.rendered))
	}
	rv := e.rendered[0]
	if cap(rv.resp.Body) != len(rv.resp.Body) {
		t.Errorf("cached body cap = %d, want exact len %d", cap(rv.resp.Body), len(rv.resp.Body))
	}
	wantMem := int64(cap(rv.resp.Body)) + int64(cap(rv.flags))
	if rv.memBytes != wantMem {
		t.Errorf("rv.memBytes = %d, want %d", rv.memBytes, wantMem)
	}
}

func TestIndexCacheLateRenderEnforcesBudget(t *testing.T) {
	var ic indexCache
	const entrySize = 16 << 20
	entries := make([]*indexCacheEntry, 4)
	for i := range 4 {
		k := indexCacheKey{repo: "npm-a", pkg: core.PackageRef{Ecosystem: core.NPM, Name: fmt.Sprintf("big-%d", i)}}
		e := &indexCacheEntry{key: k, size: entrySize}
		ic.put(k, e)
		entries[i] = e
	}
	// entries[0] is now at ic.tail and total ic.bytes == 64 MiB.
	if ic.tail != entries[0] {
		t.Fatalf("expected entries[0] at tail")
	}
	// A late 1 MiB render finishes for entries[0]; LRU must promote it and evict another entry
	// rather than staying over the 64 MiB budget.
	renderBody := make([]byte, 1<<20)
	ic.storeRendered(entries[0], "http://gw/", []core.Decision{{Effect: core.EffectAllow}}, core.Response{Status: 200, Body: renderBody}, `"t"`)
	if ic.bytes > indexCacheMaxBytes {
		t.Fatalf("after late render on tail entry: ic.bytes = %d, exceeds max %d", ic.bytes, indexCacheMaxBytes)
	}
	if ic.head != entries[0] {
		t.Errorf("expected entries[0] promoted to head after render")
	}
}

func TestIndexCacheRenderedLookupHitsForAllowedAndReportOnly(t *testing.T) {
	if flagAllow != 0 {
		t.Fatalf("flagAllow = %d, want 0", flagAllow)
	}
	var ic indexCache
	k := indexCacheKey{repo: "npm-a", pkg: core.PackageRef{Ecosystem: core.NPM, Name: "demo"}}
	e := &indexCacheEntry{key: k, size: 128}
	ic.put(k, e)
	ds := []core.Decision{
		{Version: core.VersionRef{Version: "1.0.0"}, Effect: core.EffectAllow, Enforced: true},
		{Version: core.VersionRef{Version: "2.0.0"}, Effect: core.EffectBlock, Enforced: false}, // report-only (not withheld)
		{Version: core.VersionRef{Version: "3.0.0"}, Effect: core.EffectBlock, Enforced: true},  // withheld
		{Version: core.VersionRef{Version: "4.0.0"}, Effect: core.EffectWarn, Reason: "severity_medium", Findings: []core.Finding{{ID: "GHSA-1"}}},
	}
	wantResp := core.Response{Status: 200, Body: []byte(`{"ok":true}`)}
	ic.storeRendered(e, "http://gw/", ds, wantResp, `"etag-1"`)
	gotResp, gotTag, ok := e.lookupRendered("http://gw/", ds)
	if !ok || gotTag != `"etag-1"` || string(gotResp.Body) != string(wantResp.Body) {
		t.Fatalf("lookupRendered = (%q, %q, %v), want cache hit with etag-1", gotResp.Body, gotTag, ok)
	}
	// Verify warned slice has exact capacity (no over-allocation gap between len and cap).
	if len(e.rendered) != 1 || cap(e.rendered[0].warned) != len(e.rendered[0].warned) {
		t.Errorf("warned len=%d cap=%d, want exact capacity", len(e.rendered[0].warned), cap(e.rendered[0].warned))
	}
}
