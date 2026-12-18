# Decant Go core architecture

The gateway owns the package request. Adapters interpret ecosystem protocols. Background workers acquire findings, and policy combines those findings with the current consumer and rules for each decision.

## 3.1 Package boundaries

The section numbers here are stable references used by the implementation. [Import rules](../internal/archtest/rules.go) and [the checker](../internal/archtest/archtest.go) enforce these boundaries in production Go files.

| Package | Responsibility and boundary |
| --- | --- |
| [core](../internal/core) | Shared types for identities, packages, policy and findings. |
| [gateway](../internal/gateway) | Identify the caller, enforce access, coordinate metadata and bytes, apply decisions and record audit events. Only the gateway and command wiring import concrete adapter implementations from outside the adapters. |
| [adapter](../internal/adapter) | Interpret client requests and registry metadata. Use the permitted dependencies and gateway-provided sources. Keep networking, persistence and enforcement in the gateway and its services. |
| [vercmp](../internal/vercmp) and [lockfile](../internal/lockfile) | Compare versions and parse client inputs. Both depend on core and the standard library. Only vercmp may also use its approved comparison module. |
| [policy](../internal/policy) and [findings](../internal/findings) | Keep rule evaluation separate from finding acquisition. Gateway and policy must remain independent of report projections. |
| [store](../internal/store) and [blob storage](../internal/cache/blob) | Store owns database driver imports. Object storage SDKs belong in blob implementations. |
| [OIDC](../internal/identity/oidc) and [UI](../internal/ui) | Depend only on the standard library. |

[Rate limiting](../internal/ratelimit/ratelimit.go) keeps separate in-memory token buckets for consumers and source addresses, grouping IPv6 sources by /64. Each class shards its map and stores the time when each bucket will be full.

## Request and audit ordering

Authenticate before reading package data. Evaluate the versions exposed by metadata and the individual artifact being requested. A cache hit must still satisfy current access and policy. Record what the gateway withheld before sending response bytes. Keep credentials and upstream data out of decision explanations unless the caller is authorized to see them.

## 3.5 Data completeness and failure mode

Use local findings on the request path. Background workers synchronize advisories and scan images. A missing comparison or incomplete scan must remain distinguishable from a clean result. A known block still applies when data is incomplete. Report-only mode preserves the decision in the audit record.

[Policy defaults](../internal/policy/policy.go) use fail-open and a 24-hour freshness limit unless overridden. Maven defaults to seven days and NuGet to eleven days because their historical advisory exports had longer gaps. The empty ecosystem key supplies the fallback. Check the active settings when investigating a decision.

| Condition | Behavior |
| --- | --- |
| Complete data | Apply the current rules and findings. |
| Stale, unavailable, pending or unparseable data | Preserve the reason. If no known block applies, use the configured failure mode. Fail-open may permit the request and fail-closed refuses it. |
| Storage read failure | Return a service error. Missing data and failed reads have different meanings. |

When changing a boundary, update the checker and its tests together. For decision changes, test enforcement, report-only behavior, cache hits, audit output and the affected clients.

## Decant Desktop

### Local agent vulnerability check

RM-28.1 (#148) decided how local coding agents read vulnerability findings and policy decisions from Decant Desktop (the local workstation app that runs a loopback package gateway alongside an embedded desktop window) by choosing Option A, one bounded, read-only check route (`POST /-/decant/v1/check`) on the loopback gateway (`127.0.0.1:<port>`). A local caller submits either a supported dependency file or an explicit list of package versions and image digests and receives policy decisions evaluated against current local findings and rules. No check route ships yet. The invariants below govern RM-28.2 (#149), the implementation and automated test suite for this route.

Two other options from RM-28.1 (#148) were rejected and are no longer open choices.

- Option B, relying only on ecosystem-native audit endpoints such as npm bulk audit and the NuGet vulnerability feed, is warn-only today, omits blocks, fixed versions and data state, and leaves PyPI, Maven and Docker uncovered.
- Option C, omitting a local route and having the user manually copy a report from the desktop window, was rejected rather than kept as an open fallback.

**Threat model and accepted local disclosure.** Any unauthenticated local process can already pull through the loopback gateway and learn whether a version exists and whether Decant blocks it. `POST /-/decant/v1/check` additionally exposes findings, policy decisions, advisory fix versions (`fixed_in`) and scanner or advisory feed state for the versions the caller supplies. Decant Desktop accepts that local disclosure. The route never lists workstation pull history, exposes no management API, and performs no writes, audit events, upstream fetches, image scans or pulls.

### Implementation and test invariants

Automated tests for this route in RM-28.2 (#149) must enforce every server invariant below. The source-filtering rule is a caller invariant enforced before a request is sent.

**Wiring, transport and isolation.**

- Implement the route through an exported handler constructor in [internal/api](../internal/api) (not tied to a specific filename) over `report.Service.Check` in [report.go](../internal/report/report.go), keeping `internal/gateway` and `internal/policy` free of `internal/report` imports as required by [rules.go](../internal/archtest/rules.go).
- Mount the route ahead of the gateway only on the desktop window path via `runWindow` in [desktop.go](../cmd/decant/desktop.go), wired in [main.go](../cmd/decant/main.go) when `window != nil`. Verify it is absent from `serve()` and that `api.NewDesktop` is never mounted on a network listener.
- Verify the desktop gateway binds loopback (`127.0.0.1:<port>`), and `runWindow` enforces strict `Host == addr`, returning `403` for any other `Host` to block DNS rebinding.
- Because the route sits ahead of the gateway, its wrapper must apply the same caller check as `localPulls.Identify` in [desktop.go](../cmd/decant/desktop.go), requiring a loopback peer and returning `401` for a non-loopback peer or when `Authorization` or `X-Forwarded-For` is present.
- Reuse `protect()` from [api.go](../internal/api/api.go) to refuse cross-site browser requests with `403`. Require `application/json` `Content-Type` and return `415` for any other media type so cross-origin browser requests trigger a CORS preflight. Send no `Access-Control-*` headers on any response, including successes, errors and preflight responses.
- Keep every other `/-/decant/*` and `/api/v1/*` path on the loopback gateway returning `404`, extending the existing `/api/v1/me` check in [desktop_test.go](../cmd/decant/desktop_test.go).
- Verify the check route performs no writes, audit events, upstream fetches, image scans or pulls.

**Input bounds, caller filtering and redaction.**

- Accept a JSON object containing **exactly one** input form and return `400` when both or neither are sent. The two valid forms are a file upload with `format` (`package-lock`, `requirements` checking only `==` pins, or `cyclonedx`) and `content`, or a `versions` list of `{ecosystem, name, version}` package entries and `{ecosystem: "oci", name, digest}` image entries.
- Enforce `maxCheckBody` (`8 MiB`) from [api.go](../internal/api/api.go), returning `413` whether exceeded via declared `Content-Length` or while streaming.
- Bound body uploads with `checkReadTimeout` (`5 minutes`) and evaluation work with `readDeadline` (`5s`), verifying that 1,000 versions finish within `readDeadline`.
- Apply `lockfile.MaxEntries` (`50,000`) to both input forms (`400` above the limit) and cap `skipped` at `lockfile.MaxSkipped` (`1,000`), recording overflow in `skipped_omitted` ([lockfile.go](../internal/lockfile/lockfile.go)).
- For `requirements` uploads, report non-`==` entries such as version ranges, direct references and pip options in `skipped`, while ignoring blank lines and comments rather than listing them as skipped ([requirements.go](../internal/lockfile/requirements.go)).
- **Caller invariant for source exclusion.** Before sending a request, callers must classify dependency origins, exclude private registries, Git, file, link, workspace and unknown origins, omit secrets, and send a filtered `versions` list instead of the raw file for mixed lockfiles.
- Never echo credentials, URL userinfo or private-source data anywhere in any response, not only in skip reasons or errors. Because [requirements.go](../internal/lockfile/requirements.go) currently echoes skipped pip options (such as `--index-url`) and non-`==` lines in skip reasons, redact URL userinfo across all echoed text and verify that a `requirements` upload containing `--index-url https://user:token@...` leaks no `user:token` anywhere in the response.
- Treat advisory `summary` strings as untrusted input for a language model by stripping control characters and capping each summary at 500 characters.

**Policy evaluation, parity and feed health.**

- Return `schema_version`, `generated_at`, per-ecosystem advisory feed and OCI scanner states, `skipped`, `skipped_omitted` and per-version decisions in the `policy.DecisionsJSON` shape ([json.go](../internal/policy/json.go)). Map each ecosystem explicitly to Decant Desktop's single configured repository (`images`, `npm`, `pypi`, `maven`, `nuget` in `desktopConfig`) and evaluate for `core.AnonymousID` via `report.Service.Check` and [decide.go](../internal/policy/decide.go).
- Verify that a default-policy blocked High-severity version returns its `findings`, `fixed_in` (when available) and `withhold: true`, a report-only High-severity version returns `enforced: false`, and fail-open with unavailable data preserves `data: unavailable`.
- Verify that an advisory added after a pull changes the next check answer and that consumer-scoped rules targeting `core.AnonymousID` change check output identically to a pull.
- Verify parity with in-app `POST /api/v1/check` (configured with the desktop repositories) across `package-lock`, `requirements`, `cyclonedx` and npm, PyPI, Maven and NuGet `versions` lists expressed as an equivalent CycloneDX document on `effect`, `enforced`, `withhold`, `data`, finding identifiers and `fixed_in`, allowing differences only from advisory `summary` sanitization and required credential or private-source redaction.
- Report per-ecosystem feed and scanner states separately from per-version decision data, matching `GET /api/v1/health` in [api.go](../internal/api/api.go) and desktop wiring in [main.go](../cmd/decant/main.go). Test each advisory feed state (`complete`, `stale`, `unavailable`) and each OCI scanner state (`disabled` when `DesktopOptions.ScanStatus` is nil, plus `active`, `stale` and `unavailable` from `scan.Source.Status()` in [trivy.go](../internal/findings/scan/trivy.go)) separately.
- As in [scan.go](../internal/findings/scan/scan.go), missing scan data yields `pending` even when scanning is disabled, and `pending` does not promise queued work. Test that scanner `disabled` with per-image `pending` is distinct from scanner `active` with per-image `pending`, and that incomplete, skipped or unchecked results (`pending`, `stale`, `unavailable`) are never treated as verified clean while known blocks still apply.

**OCI images and tracked multi-architecture indexes.**

- Normalize short official Docker Hub image names (`alpine` becomes `library/alpine`). Accept `sha256:` digests for both platform manifests and tracked multi-architecture indexes, and skip an invalid OCI digest with a reason before policy evaluation so it does not fail the batch (`policy.Service.checkQuery` rejects invalid digests).
- During pulls, `evaluateImage` in [registry.go](../internal/gateway/registry.go) records index-to-platform leaf mappings in `findings_coverage`, and `findings.Coverage.Lookup` in [composite.go](../internal/findings/composite.go) aggregates leaf findings and incomplete state without new cache resolution. Add read-only access to recorded child digests in `findings_coverage`, evaluate the index and every recorded leaf manifest separately to match `decideImage` withholding, and withhold the index when the index itself or any recorded child returns `Withhold()`.
- When an index is otherwise allowed but a recorded child withholds, drive the returned decision's `effect`, `enforced`, `withhold` and `reason` from that child block so the output stays internally consistent with `policy.DecisionsJSON` while retaining the requested index digest and its aggregate `findings` and `data` state. Honor report-only mode (`enforced: false` does not withhold), and make no promise about child evaluation order because `Coverage.Track` sorts and deduplicates recorded digests.
- When a digest has no `findings_coverage` row, `findings.Coverage.Lookup` ([composite.go](../internal/findings/composite.go)) falls back to direct digest lookup in [scan.go](../internal/findings/scan/scan.go). Test both outcomes separately. A previously scanned platform manifest returns its stored findings and state (`complete` or `stale`), while an unknown index or unscanned platform manifest with no stored scan result returns `pending` without inferring clean, resolving manifests remotely or reading pull history.

### Installer and in-app updates

[build-macos.sh](../scripts/desktop/build-macos.sh) builds the universal app, signs it and writes `Decant-macOS.dmg` (the installer: a window that shows the app, an arrow and an Applications shortcut to drag it onto, laid out by [dmgbuild](../scripts/desktop/dmg/settings.py) with Python 3.11 or later) and `Decant-macOS.zip` (what the updater downloads) to `dist/`, each with a `.sha256` file in `shasum` format. Give it a tag, such as `scripts/desktop/build-macos.sh v0.15.0`, to stamp the version into the binary and `Info.plist`. Without a tag the app is a development build that offers every release as an update. Attach the dmg, the zip and both checksum files to the GitHub release. The updater needs the zip and its checksum file.

By default the script signs the app ad hoc and leaves the dmg unsigned, as CI does, so Gatekeeper blocks a downloaded copy until the user allows it in System Settings. For a release, set `DECANT_SIGN_IDENTITY` to the Developer ID Application identity in the keychain, and `DECANT_NOTARY_PROFILE` to a `notarytool` keychain profile. The script then signs the app with the hardened runtime and a secure timestamp, has Apple notarize it, and staples the ticket before it builds the zip and the dmg. It signs, notarizes and staples the dmg the same way, and checks both with `spctl`. Gatekeeper then accepts both, even offline. macOS still asks once to confirm opening an app downloaded from the internet.

[internal/update](../internal/update) serves the update section of Settings. It uses only the standard library, and only Decant Desktop mounts its routes, in `api.NewDesktop` on the window handler. The loopback gateway never serves them, because they can replace the app.

- **Check.** `GET /api/v1/update` reads `releases/latest` from the GitHub API, at most once an hour, and `POST /api/v1/update/check` always does. A prerelease, a draft or a tag that is not `vMAJOR.MINOR.PATCH` is not offered. `DECANT_UPDATE_FEED` points the app at another API root, for tests. Anonymous reads need the repository's releases to be public.
- **Download.** `POST /api/v1/update/download` starts a background download that Settings polls through `GET /api/v1/update`. The zip must match the release's `.sha256` file and the API digest. Install checks the saved zip again against GitHub's digest, because the saved checksum file lives in a folder other programs can write to. Requests and redirects may only reach GitHub, or the feed's own host. A finished download survives a restart.
- **Install.** `POST /api/v1/update/install` checks the download again, unpacks it with `ditto`, checks the bundle identifier, version and signature, then starts `install.sh` detached and asks the window to quit. The script waits for the app to exit, copies the new app beside the old one, swaps the two with renames, removes the download and the staged copy, and reopens the app. If any step fails, the old app stays and reopens. It writes `update.log` next to the update directory.
- **Where it can install.** Only from an installed `.app` whose folder the user can write. Decant explains why when it cannot, for example when it runs from a mounted disk image, which is read-only, or from a bare executable outside an app bundle. The current user must also own the app. A copy dragged from the dmg is user-owned, so it needs no administrator prompt. A copy that another tool installed as root is refused with a message, because replacing it would leave files behind.
- **Cleanup.** Downloads and staged copies live in `~/Library/Caches/Decant/update`. The helper deletes them after a successful swap. At start-up the app deletes every leftover except a finished download of a newer version, and an up-to-date check deletes the rest.

The update is not authenticated beyond TLS to GitHub and the release's checksum. The updater checks the signature with `codesign --verify --strict`, which proves the bundle is intact but not who built it. A release built with `DECANT_SIGN_IDENTITY` carries the Developer ID signature, but the updater does not require that identity. Downloads that the updater writes carry no quarantine attribute, so Gatekeeper does not prompt for the updated app.
