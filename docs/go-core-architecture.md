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

**macOS packaging and signing.** [build-macos.sh](../scripts/desktop/build-macos.sh) compiles the universal `Decant.app` bundle, signs it, and writes two distribution files to `dist/` alongside `Decant.app`: `Decant-macOS.dmg` (an installer disk image whose window shows the app, an arrow, and an `Applications` shortcut to drag it onto, laid out by [dmgbuild](../scripts/desktop/dmg/settings.py) with Python 3.11 or later) and `Decant-macOS.zip` (the archive downloaded by the macOS in-app updater). Each distribution file gets a `.sha256` checksum file in `shasum` format. Passing a release tag such as `scripts/desktop/build-macos.sh v0.15.0` stamps that version into the binary and `Info.plist`; without a tag, the build is a development build that offers every release as an update.

By default—as in continuous integration (CI)—`build-macos.sh` signs `Decant.app` ad hoc and leaves `Decant-macOS.dmg` unsigned, so macOS Gatekeeper blocks a downloaded copy until the user allows it in System Settings. For a signed release, set `DECANT_SIGN_IDENTITY` to a Developer ID Application identity in the keychain and `DECANT_NOTARY_PROFILE` to a `notarytool` keychain profile. The script then signs the app with the hardened runtime and a secure timestamp, has Apple notarize it, and staples the ticket before creating `Decant-macOS.zip` and `Decant-macOS.dmg`. It signs, notarizes, and staples the disk image the same way and checks both with `spctl`. Gatekeeper then accepts both even offline, though macOS still asks once to confirm opening an app downloaded from the internet.

**Linux AppImage packaging.** [build-linux.sh](../scripts/desktop/build-linux.sh) (`scripts/desktop/build-linux.sh [vMAJOR.MINOR.PATCH]`) packages Decant Desktop for Linux as an AppImage (a single-file Linux application format that runs without installation), writing `dist/Decant-Linux-x86_64.AppImage` and `dist/Decant-Linux-x86_64.AppImage.sha256` in `sha256sum` format. Building requires Docker and an `x86_64` machine. Passing a tag such as `v0.15.0` stamps that version into the app; without a tag, the output is a development build.

The build runs in a container defined by [Dockerfile](../scripts/desktop/linux/Dockerfile) on a pinned Ubuntu 22.04 image so the binary runs on Ubuntu 22.04 and newer distributions. The image copies Go from a pinned `golang` image and downloads `appimagetool` 1.9.1 and a static type 2 AppImage runtime, checking both against pinned Secure Hash Algorithm 256-bit (SHA-256) checksums. Named Docker volumes `decant-linux-gomod` and `decant-linux-gocache` preserve Go's module and build caches across runs. Inside the container, [package.sh](../scripts/desktop/linux/package.sh) compiles `./cmd/decant` with build tags `desktop,production,webkit2_41` and packs the AppImage together with the licence files under `usr/share/doc/decant` and the agent skills under `usr/share/decant/skills`.

**Linux runtime requirements and testing.** Decant does not bundle WebKitGTK; it uses the system's WebKitGTK 4.1 library (`libwebkit2gtk-4.1-0` on Debian and Ubuntu). Before starting the binary, the AppImage's start script ([AppRun](../scripts/desktop/linux/AppRun)) checks for WebKitGTK 4.1. When it is missing, `AppRun` prints the install command for the distribution, shows it in a `zenity` or `kdialog` dialog when one is available, and exits:

- Debian and Ubuntu: `sudo apt install libwebkit2gtk-4.1-0`
- Fedora and Red Hat Enterprise Linux (RHEL): `sudo dnf install webkit2gtk4.1`
- Arch Linux: `sudo pacman -S webkit2gtk-4.1`
- openSUSE: `sudo zypper install libwebkit2gtk-4_1-0`

Because the static type 2 runtime includes Filesystem in Userspace (FUSE) support, the AppImage does not need the `libfuse2` package required by older AppImages. Mounting the AppImage normally still requires the setuid `fusermount3` helper from the `fuse3` package on the host. Without a working FUSE mount, such as inside a container, set `APPIMAGE_EXTRACT_AND_RUN=1` to run the AppImage without mounting it.

After running `scripts/desktop/build-linux.sh`, run [test-linux.sh](../scripts/desktop/test-linux.sh) (requires Docker). It verifies `Decant-Linux-x86_64.AppImage.sha256` and then runs [smoke.sh](../scripts/desktop/linux/smoke.sh) in throwaway Docker containers on Ubuntu 22.04, 24.04, and 26.04, Debian 12 and 13, Fedora 43, and Arch Linux. Each distribution run starts the AppImage on a virtual X display using X Virtual Framebuffer (`Xvfb`) and waits for the local package gateway on `127.0.0.1` to answer and the `Decant Desktop` window to appear. It also verifies a FUSE-mounted run on Ubuntu 24.04 (which has no `libfuse2`) in a privileged container, and confirms that Ubuntu 24.04 and Fedora 43 without WebKitGTK print the install command and exit. In CI, the `desktop-linux` job in [verify.yml](../.github/workflows/verify.yml) runs alongside the macOS `desktop` job on full runs and when a change touches the desktop paths listed in [plan.py](../scripts/ci/plan.py)—files under `scripts/desktop/`, `cmd/decant/skills/`, `internal/cache/blob/fs/`, `internal/findings/scan/`, `internal/update/`, and `LICENSES/`; specific files including `go.mod`, `go.sum`, `cmd/decant/desktop.go`, `cmd/decant/main_desktop.go`, `internal/ui/ui.go`, `web/index.html`, and the licence files; or Go files with a `desktop` or `darwin` build tag (or `_darwin` or `main_desktop` in their name)—not for every change that affects the app (for example, changing `cmd/decant/main.go` alone does not trigger it). When it runs, `desktop-linux` builds the AppImage, runs the desktop-tagged Go checks, race tests, `govulncheck`, and licence check inside the build container via [check.sh](../scripts/desktop/linux/check.sh), and then runs `scripts/desktop/test-linux.sh`.

**Desktop file locations.** `userDesktopDirs` in [desktop.go](../cmd/decant/desktop.go) chooses platform-native directories:

- **Linux:** Follows X Desktop Group (XDG) Base Directory conventions. The database (`desktop.db`) and package cache (`blobs/`) live in `$XDG_DATA_HOME/decant` (`~/.local/share/decant` when `XDG_DATA_HOME` is unset). The Trivy vulnerability database lives in `$XDG_CACHE_HOME/decant/trivy` and update downloads are configured for `$XDG_CACHE_HOME/decant/update` (`~/.cache/decant/trivy` and `~/.cache/decant/update` when `XDG_CACHE_HOME` is unset).
- **macOS:** Keeps the database, package cache, and Trivy vulnerability database in `~/Library/Application Support/Decant`, and update downloads in `~/Library/Caches/Decant/update`.

**GitHub releases.** Attach `Decant-macOS.dmg`, `Decant-macOS.zip`, `Decant-Linux-x86_64.AppImage`, and all three `.sha256` checksum files to the same GitHub release. The macOS updater requires `Decant-macOS.zip` and its `.sha256` checksum file.

**In-app updates (macOS only).** [internal/update](../internal/update) serves the update section of the app's Settings screen. It uses only the Go standard library, and only Decant Desktop mounts its routes, inside `api.NewDesktop` on the window handler. The loopback gateway (Decant's local package proxy on `127.0.0.1`) never exposes update routes because they can replace the app.

The Linux app does not install updates yet; its Settings update section reports `"Updates install on macOS only."` (`target()` in [update.go](../internal/update/update.go)). The updater steps and trust notes below describe macOS:

- **Check.** `GET /api/v1/update` reads `releases/latest` from the GitHub Application Programming Interface (API) at most once an hour, while `POST /api/v1/update/check` always fetches it. Drafts, prereleases, and tags that do not match `vMAJOR.MINOR.PATCH` are not offered. `DECANT_UPDATE_FEED` points the app at another API root for testing. Anonymous reads require the repository's releases to be public.
- **Download.** `POST /api/v1/update/download` starts a background download that Settings polls through `GET /api/v1/update`. The downloaded `Decant-macOS.zip` must always match the release's `.sha256` file. When the GitHub API release asset also reports a digest with a `sha256:` prefix, it is checked too and that digest decides; when the API reports no `sha256:` digest, the checksum file alone is used. Decant runs the same check when verifying a saved download and again before installing, checking the archive against the saved `.sha256` file and—when GitHub reports one—against the `sha256:` API digest, because the saved checksum file sits in a folder other programs can write to. Requests and redirects may only reach GitHub or the configured feed's own host. A finished download survives a restart.
- **Install.** `POST /api/v1/update/install` checks the download again, unpacks it with `ditto`, verifies the bundle identifier, version, and signature, starts `install.sh` detached, and asks the window to quit. `install.sh` waits for the app to exit, copies the new app beside the old one, swaps them with renames, deletes the download and staged copy, and reopens the app. If any step fails, the old app remains in place and reopens. The script writes `update.log` next to the update directory.
- **Where it can install.** Only when running from an installed `.app` bundle in a folder the current user can write to. Decant explains why when it cannot—for example, when launched from a read-only mounted disk image or from a bare executable outside an app bundle. The current user must also own the `.app` bundle. A copy dragged from `Decant-macOS.dmg` is user-owned and needs no administrator prompt; a copy installed as `root` by another tool is refused with a message because replacing it would leave files behind.
- **Cleanup.** Downloads and staged copies live in `~/Library/Caches/Decant/update`. `install.sh` deletes them after a successful swap. At startup, `sweep()` in [update.go](../internal/update/update.go) deletes top-level files, folders whose names are not valid versions, and folders for the current or an older version. Inside folders for a newer version (or any valid version on a development build), it keeps `Decant-macOS.zip` and `Decant-macOS.zip.sha256` and deletes everything else without checking that those two files are complete or valid; Decant verifies them later when checking for releases and again before installing. An up-to-date release check removes the rest.

Updates on macOS are not authenticated beyond Transport Layer Security (TLS) to GitHub and the release checksum. The updater verifies the bundle signature with `codesign --verify --strict`, which proves the bundle is intact but not who built it. A release built with `DECANT_SIGN_IDENTITY` carries the Developer ID signature, though the updater does not require that identity. Downloads written by the updater carry no quarantine attribute, so Gatekeeper does not prompt when opening the updated app.
