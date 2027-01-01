# Security Policy

Decant is a self-hosted gateway, maintained by Ottawa Cloud Consulting, that sits between package clients and upstream registries and applies policy.

## How to report a vulnerability

Use GitHub private vulnerability reporting on the [decant-server repository](https://github.com/OttawaCloudConsulting/decant-server). Open the repository's **Security** tab and select **Report a vulnerability**, or go directly to <https://github.com/OttawaCloudConsulting/decant-server/security/advisories/new>.

Submitting a report requires a GitHub account. A report submitted this way is visible only to you, the repository administrators, and any collaborators they invite to work on that advisory.

GitHub private vulnerability reporting is the only channel for security reports; no email address, chat channel, or other reporting route is published. Keep suspected vulnerabilities out of public issues, discussions, and pull requests.

For non-security bugs, use **Report a bug** in Decant Desktop or the Decant Server web console, which prepares reviewable diagnostic details before opening GitHub (see [Report a bug](https://ottawacloudconsulting.github.io/decant-docs/report-a-bug/)). Do not use **Report a bug** for suspected vulnerabilities, including any package Decant served when policy should have blocked it.

## What to include

Include enough detail for the maintainers to confirm the issue:

- **Version or commit:** the affected GitHub release, container image tag from `ghcr.io/ottawacloudconsulting/decant-server`, or commit.
- **Deployment mode:** whether you run Decant as a container image, a standalone binary built from source, or Decant Desktop (macOS, Linux, or Windows).
- **Observed impact:** what you observed and what it affects.
- **Reproduction:** the smallest safe reproduction you can provide.

## What to leave out

Before you submit logs or examples, remove:

- Credentials
- Package contents
- Personal data
- Private infrastructure details

## What happens next

The Ottawa Cloud Consulting maintainers will assess your report privately and coordinate a fix and its disclosure with you.
