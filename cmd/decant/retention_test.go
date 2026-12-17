// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"
)

func TestAuditRetention(t *testing.T) {
	now := time.Date(2026, 10, 31, 15, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		policy string
		want   string
	}{
		{"{}", "off"},
		{`{"days":30}`, "error"},
		{`{"days":29,"allow_unexported":true}`, "error"},
		{`{"days":-1,"allow_unexported":true}`, "error"},
		{`{"days":30,"allow_unexported":true,"exported_before":"2026-09-01T00:00:00Z"}`, "error"},
		{`{"days":30,"exported_before":"2126-09-01T00:00:00Z"}`, "error"},
		{`{"days":30,"allow_unexported":true}`, "2026-10-01T00:00:00Z"},
		{`{"days":30,"exported_before":"2026-09-15T00:00:00Z"}`, "2026-09-15T00:00:00Z"},
		{`{"days":30,"exported_before":"2026-10-15T00:00:00Z"}`, "2026-10-01T00:00:00Z"},
	} {
		s := strings.Replace(example, `"database":`, `"audit_retention":`+tc.policy+`,"database":`, 1)
		cfg, err := parseConfig([]byte(s))
		got := "off"
		if err != nil {
			got = "error"
		} else if cutoff := cfg.AuditRetention.cutoff(now); !cutoff.IsZero() {
			got = cutoff.Format(time.RFC3339)
		}
		if got != tc.want {
			t.Errorf("%s: got %s, want %s (%v)", tc.policy, got, tc.want, err)
		}
	}
}
