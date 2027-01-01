// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/identity"
	"github.com/OttawaCloudConsulting/decant-server/internal/policy"
)

// BugReportsOff is the BugReports.URL that turns Report a bug off.
const BugReportsOff = "off"

// BugReports configures Report a bug. Everything GET /api/v1/bug-report answers can end up in a
// public GitHub issue, so it names no package, repository, host, account, rule or provider.
type BugReports struct {
	// URL is an internal tracker that replaces the public issue form, or BugReportsOff.
	URL     string
	Version string
	// OS names the operating system and its version: the kernel's on a server.
	OS string
	// WebEngine names the desktop window's engine. Empty leaves it to the browser's own name.
	WebEngine string
	// Scanner gives the image scanner's state and when its database was built. Nil means there
	// is no scanner.
	Scanner func() (string, time.Time)
}

type bugReportJSON struct {
	Edition string `json:"edition"`
	Version string `json:"version"`
	// URL is the internal tracker, which gets no details. Empty means the public form.
	URL string `json:"url,omitzero"`
	// WebEngine is set when the browser cannot name its engine's version itself.
	WebEngine   string   `json:"web_engine,omitzero"`
	Environment []string `json:"environment"`
}

// report collects what by may send. Someone who does not administer the server gets only what its
// unauthenticated routes already serve, and the version.
func (b BugReports) report(ctx context.Context, by identity.Actor, desktop bool, health healthJSON, ids *identity.Service, st core.Settings) (bugReportJSON, error) {
	out := bugReportJSON{Edition: "Server", Version: b.Version, URL: b.URL, WebEngine: b.WebEngine}
	feeds := []string{}
	for _, eco := range slices.Sorted(maps.Keys(health.Ecosystems)) {
		h := health.Ecosystems[eco]
		feeds = append(feeds, strings.TrimSpace(fmt.Sprintf("%s %s %s", eco, h.State, h.Age)))
	}
	add := func(key, value string) { out.Environment = append(out.Environment, key+": "+value) }
	add("advisories", strings.Join(feeds, ", "))
	if desktop {
		out.Edition = "Desktop " + map[string]string{"darwin": "macOS", "linux": "Linux", "windows": "Windows"}[runtime.GOOS]
	} else {
		mode, err := ids.LocalSignIn(ctx)
		if err != nil {
			return bugReportJSON{}, err
		}
		add("local sign-in", string(mode))
		add("OIDC providers", fmt.Sprint(len(ids.Providers())))
	}
	if !by.Can(identity.PermAdminister) {
		return out, nil
	}
	add("OS", b.OS)
	add("architecture", runtime.GOARCH)
	if b.Scanner != nil {
		state, built := b.Scanner()
		if !built.IsZero() {
			state += ", database " + built.UTC().Format(time.RFC3339)
		}
		add("Trivy", state)
	}
	add("failure mode", policy.FailureModeName(st.FailureMode[""]))
	reportOnly := 0
	for _, on := range st.ReportOnly {
		if on {
			reportOnly++
		}
	}
	add("report-only repositories", fmt.Sprint(reportOnly))
	return out, nil
}

func (b BugReports) enabled() bool { return b.URL != BugReportsOff }
