// SPDX-License-Identifier: AGPL-3.0-or-later

package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/OttawaCloudConsulting/decant-server/internal/core"
	"github.com/OttawaCloudConsulting/decant-server/internal/findings"
)

type metadata struct {
	UpdatedAt, NextUpdate time.Time
	DownloadedAt          json.RawMessage
}

// Status describes the running worker's local database, not coverage of
// any particular image. An expired database may still supply initial results.
func (s *Source) Status() string {
	if _, err := exec.LookPath("trivy"); err != nil {
		return "unavailable"
	}
	meta, err := s.metadata()
	file, statErr := os.Stat(filepath.Join(s.cacheDir, "db", "trivy.db"))
	if err != nil || statErr != nil || !file.Mode().IsRegular() || file.Size() == 0 {
		return "unavailable"
	}
	if !time.Now().Before(meta.NextUpdate) {
		return "stale"
	}
	return "active"
}

// DatabaseBuilt is when Trivy's vulnerability database was built, or zero when it is unusable.
func (s *Source) DatabaseBuilt() time.Time {
	m, err := s.metadata()
	if err != nil {
		return time.Time{}
	}
	return m.UpdatedAt
}

func (s *Source) metadata() (metadata, error) {
	var m metadata
	data, err := os.ReadFile(filepath.Join(s.cacheDir, "db", "metadata.json"))
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if !m.UpdatedAt.After(time.Unix(0, 0)) || m.UpdatedAt.After(time.Now()) || !m.NextUpdate.After(m.UpdatedAt) {
		return m, errors.New("scan: invalid Trivy DB timestamps")
	}
	return m, nil
}

func (s *Source) scan(ctx context.Context, img Image) ([]core.Finding, error) {
	dir, err := os.MkdirTemp("", "decant-scan-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	config, err := s.layout(ctx, dir, img)
	if err != nil {
		return nil, err
	}
	cache, err := filepath.Abs(s.cacheDir)
	if err != nil {
		return nil, err
	}
	// Trivy reads --input as path:tag and cuts a Windows path at its drive letter, so name the
	// layout relative to cmd.Dir.
	cmd := exec.CommandContext(ctx, "trivy", "image", "--cache-dir", cache, "--cache-backend", "memory",
		"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-version-check", "--disable-telemetry",
		"--scanners", "vuln", "--ignorefile=", "--list-all-pkgs=false", "--format", "json", "--input", ".")
	// Keep ambient Trivy filters, server settings and service credentials out
	// of the subprocess. The layout and the DB are its only inputs.
	cmd.Dir = dir
	isolate(cmd, dir)
	var data reportBytes
	cmd.Stdout = &data
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("trivy: %w", err)
	}
	return parseReport(data, config)
}

// Cap the JSON retained by the gateway even for images containing many
// repeated packages. An oversized report fails the job, never a partial pass.
type reportBytes []byte

func (b *reportBytes) Write(p []byte) (int, error) {
	if len(*b)+len(p) > 64<<20 {
		return 0, errors.New("scan: Trivy report exceeds 64 MiB")
	}
	*b = append(*b, p...)
	return len(p), nil
}

type vulnerability struct {
	VulnerabilityID, Severity, PrimaryURL, Title, FixedVersion string
	DataSource                                                 struct{ ID, Name, URL string }
}

func parseReport(data []byte, config string) ([]core.Finding, error) {
	var report struct {
		SchemaVersion int
		ArtifactType  string
		Metadata      struct{ ImageID string }
		Results       []struct{ Vulnerabilities []vulnerability }
	}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, err
	}
	if report.SchemaVersion != 2 || report.ArtifactType != "container_image" || report.Metadata.ImageID != config {
		return nil, errors.New("scan: invalid Trivy image report")
	}
	var out []core.Finding
	for _, r := range report.Results {
		for _, v := range r.Vulnerabilities {
			if v.VulnerabilityID == "" {
				return nil, errors.New("scan: missing vulnerability ID")
			}
			f := core.Finding{
				ID: v.VulnerabilityID, Class: core.Vulnerability, Severity: severity(v.Severity),
				URL: link(v), Summary: v.Title, Source: findings.TrivyCredit(v.DataSource.ID, v.DataSource.Name, v.DataSource.URL),
			}
			for _, fixed := range strings.Split(v.FixedVersion, ",") {
				if version := strings.TrimSpace(fixed); version != "" {
					f.FixedIn = append(f.FixedIn, version)
				}
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// link is where a finding points. Trivy's PrimaryURL is usually its own page on
// avd.aquasec.com, but Red Hat's CC-BY-4.0 terms ask for a link to the original record.
func link(v vulnerability) string {
	if v.DataSource.ID == "redhat-oval" && strings.HasPrefix(v.VulnerabilityID, "CVE-") {
		return "https://access.redhat.com/security/cve/" + v.VulnerabilityID
	}
	return v.PrimaryURL
}

func severity(s string) core.Severity {
	switch s {
	case "CRITICAL":
		return core.SeverityCritical
	case "HIGH":
		return core.SeverityHigh
	case "MEDIUM":
		return core.SeverityMedium
	case "LOW":
		return core.SeverityLow
	default:
		return core.SeverityUnrated
	}
}
