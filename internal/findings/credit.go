// SPDX-License-Identifier: AGPL-3.0-or-later

package findings

import (
	"cmp"
	"strings"
)

type credit struct{ name, url, licence string }

var ghsa = credit{"GitHub Advisory Database", "https://github.com/advisories", "CC-BY-4.0"}

// credits names each advisory source Decant can show, by OSV ID prefix (upper case) and by
// Trivy DB data-source ID (lower case). Licences are as recorded for launch review LIC-14.
var credits = map[string]credit{
	"GHSA":    ghsa,
	"GO":      {"Go Vulnerability Database", "https://pkg.go.dev/vuln/", "CC-BY-4.0"},
	"DRUPAL":  {"Drupal Advisory Database", "https://github.com/DrupalSecurityTeam/drupal-advisory-database", "MIT"},
	"RUSTSEC": {"RustSec Advisory Database", "https://github.com/rustsec/advisory-db", "CC0-1.0, or CC-BY-4.0 for advisories imported from GitHub"},
	"MAL":     {"OpenSSF Malicious Packages", "https://github.com/ossf/malicious-packages", "Apache-2.0"},
	"PYSEC":   {"PyPA Advisory Database", "https://github.com/pypa/advisory-database", "CC-BY-4.0"},
	"OSV":     {"OSS-Fuzz vulnerabilities", "https://github.com/google/oss-fuzz-vulns", "CC-BY-4.0"},
	"GRADLE":  {"Gradle Advisory Database", "https://github.com/gradle/advisory-database", "Apache-2.0"},
	"GSD":     {"Global Security Database", "https://github.com/cloudsecurityalliance/gsd-database", "CC0-1.0"},
	"EEF":     {"Erlang Ecosystem Foundation CNA", "https://cna.erlef.org/", "CC-BY-4.0"},

	"ghsa":                    ghsa,
	"alma":                    {"AlmaLinux Product Errata", "https://errata.almalinux.org/", "no licence stated"},
	"alpine":                  {"Alpine Secdb", "https://secdb.alpinelinux.org/", "CC-BY-SA-4.0"},
	"amazon":                  {"Amazon Linux Security Center", "https://alas.aws.amazon.com/", "AWS Site Terms"},
	"aqua":                    {"The Aqua Security Vulnerability Database", "https://github.com/aquasecurity/vuln-list-aqua", "Apache-2.0"},
	"azure":                   {"Azure Linux Vulnerability Data", "https://github.com/microsoft/AzureLinuxVulnerabilityData", "MIT"},
	"bitnami":                 {"Bitnami Vulnerability Database", "https://github.com/bitnami/vulndb", "Apache-2.0"},
	"bottlerocket":            {"Bottlerocket Security Advisories", "https://advisories.bottlerocket.aws/", "no licence stated"},
	"cbl-mariner":             {"CBL-Mariner Vulnerability Data", "https://github.com/microsoft/AzureLinuxVulnerabilityData", "MIT"},
	"chainguard":              {"Chainguard Security Data", "https://packages.cgr.dev/chainguard/security.json", "CC-BY-NC-ND-4.0 or the Chainguard License for Commercial Scanners"},
	"debian":                  {"Debian Security Tracker", "https://salsa.debian.org/security-tracker-team/security-tracker", "no licence stated"},
	"echo":                    {"Echo", "https://advisory.echohq.com/", "no licence stated"},
	"echo-osv":                {"Echo OSV", "https://advisory.echohq.com/", "no licence stated"},
	"glad":                    {"GitLab Advisory Database Community", "https://gitlab.com/gitlab-org/advisories-community", "MIT"},
	"govulndb":                {"The Go Vulnerability Database", "https://pkg.go.dev/vuln/", "CC-BY-4.0"},
	"julia":                   {"Julia Ecosystem Security Advisories", "https://github.com/JuliaLang/SecurityAdvisories.jl", "CC-BY-4.0"},
	"k8s":                     {"Official Kubernetes CVE Feed", "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/", "Apache-2.0 and CC-BY-4.0"},
	"minimos":                 {"MinimOS Security Data", "https://packages.mini.dev/advisories/secdb/security.json", "CC-BY-NC-ND-4.0"},
	"nodejs-security-wg":      {"Node.js Ecosystem Security Working Group", "https://github.com/nodejs/security-wg", "MIT"},
	"oracle-oval":             {"Oracle Linux OVAL definitions", "https://linux.oracle.com/security/oval/", "no licence stated"},
	"photon":                  {"Photon OS CVE metadata", "https://packages.broadcom.com/photon/photon_cve_metadata/", "no licence stated"},
	"php-security-advisories": {"PHP Security Advisories Database", "https://github.com/FriendsOfPHP/security-advisories", "Unlicense"},
	"rapidfort":               {"RapidFort Security Advisories", "https://github.com/rapidfort/security-advisories", "no licence stated"},
	"redhat-oval":             {"Red Hat OVAL v2", "https://www.redhat.com/security/data/oval/v2/", "CC-BY-4.0"},
	"rocky":                   {"Rocky Linux updateinfo", "https://download.rockylinux.org/pub/rocky/", "CC-BY-4.0 for Red Hat data and no licence stated otherwise"},
	"rootio":                  {"Root.io Security Patches", "https://api.root.io/external/patch_feed", "no licence stated"},
	"ruby-advisory-db":        {"Ruby Advisory Database", "https://github.com/rubysec/ruby-advisory-db", "public domain except OSVDB-derived advisories"},
	"seal":                    {"Seal Security Database", "http://vulnfeed.sealsecurity.io/", "no licence stated"},
	"suse-cvrf":               {"SUSE CVRF", "https://ftp.suse.com/pub/projects/security/cvrf/", "CC-BY-4.0"},
	"ubuntu":                  {"Ubuntu CVE Tracker", "https://git.launchpad.net/ubuntu-cve-tracker", "no licence stated"},
	"wolfi":                   {"Wolfi Secdb", "https://packages.wolfi.dev/os/security.json", "CC-BY-NC-ND-4.0 or the Chainguard License for Commercial Scanners"},
}

// Decant keeps an excerpt of each record, so every credit says it was modified.
func (c credit) via(feed string) string {
	name := c.name
	if c.url != "" {
		name += " (" + c.url + ")"
	}
	return name + " via " + feed + ", " + c.licence + ", shown as a modified excerpt"
}

// OSVCredit credits the database that an OSV record's ID prefix names.
func OSVCredit(id string) string {
	prefix, _, _ := strings.Cut(id, "-")
	c, ok := credits[prefix]
	if !ok {
		c = credit{"Unrecorded source", "https://osv.dev/", "licence unknown"}
	}
	return c.via("OSV")
}

// TrivyCredit credits a Trivy finding's data source. The name and URL from the
// Trivy DB stand in for a source the table does not record.
func TrivyCredit(id, name, url string) string {
	c, ok := credits[id]
	if !ok {
		c = credit{cmp.Or(name, id, "Unrecorded source"), url, "licence unknown"}
	}
	return c.via("Trivy")
}
