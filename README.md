# Decant

Decant is a self-hosted package gateway. It caches upstream artifacts and applies access rules and security policy before serving them to a client. It supports npm, PyPI, Maven, NuGet, OCI images and Helm charts. A web console provides policy management, audit history and explanations for blocked requests.

Point a package manager or container client at Decant, and it checks each version against known vulnerability advisories and your policy rules before serving it. When it refuses an npm, PyPI, Maven or NuGet package, the error names the package, the version, the reason and a request ID you can look up in the console.

## Download

Decant Desktop runs the local gateway and web console in one app.

- **macOS** (Apple silicon and Intel, macOS 14 or later): [Decant-macOS.dmg](https://github.com/OttawaCloudConsulting/decant-server/releases/latest)
- **Linux** (x86_64 AppImage): [Decant-Linux-x86_64.AppImage](https://github.com/OttawaCloudConsulting/decant-server/releases/latest)
- **Windows** (x86_64 installer): [Decant-Windows-x86_64-Setup.exe](https://github.com/OttawaCloudConsulting/decant-server/releases/latest)
- **Server** (Linux container): `ghcr.io/ottawacloudconsulting/decant-server`

Each desktop download has a `.sha256` checksum file on the [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases) page.

## Try it with one npm command

Open Decant Desktop, then run this in an npm project with a lockfile. It leaves your global npm configuration unchanged.

```sh
npm ci --registry=http://127.0.0.1:4874/npm/
```

If Decant refuses a package, the error looks like this:

```text
decant refused aws-cdk-lib@2.232.1 (severity_high), request ID 01a28509c35e7efd93d8ae9ad10f47cd
```

Paste the request ID into **Request lookup** in the console to see the advisories and the fixed versions. The [desktop user guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/) walks through a full example.

## Get started

- **macOS desktop app** — Use the [macOS desktop guide](https://ottawacloudconsulting.github.io/decant-docs/desktop/) to build, install, and update the app and try a local npm pull. To skip building, download the disk image from [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases).
- **Linux desktop app (x86_64)** — Use the [Linux desktop guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-linux/) to check what your computer needs, download or build the app, run it, and update it. To skip building, download `Decant-Linux-x86_64.AppImage` (a single-file Linux app) from [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases).
- **Using the desktop app** — Follow the [desktop user guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/) on macOS or Linux to route package pulls through Decant and respond when it blocks a vulnerable package.
- **Linux container (server)** — Run Decant as a server with the [container guide](https://ottawacloudconsulting.github.io/decant-docs/container/), which covers persistent storage and setting up the first administrator.
- **Operations** — Read the [operator guides](https://ottawacloudconsulting.github.io/decant-docs/) before routing clients through the gateway; they cover failure modes and data freshness for each ecosystem.

## Build from source

Use the Go toolchain specified in [go.mod](go.mod). The repository includes the compiled web console. From the root, run

```sh
go build -o bin/decant ./cmd/decant
./bin/decant version
go test ./...
```

Decant Desktop (the desktop app) is built with separate scripts for macOS, Linux and Windows:

- **macOS:** On a Mac, run `scripts/desktop/build-macos.sh [vX.Y.Z]` to produce `dist/Decant.app`, the `Decant-macOS.dmg` disk image installer, and `Decant-macOS.zip` (the archive the macOS app's Settings screen downloads for in-app updates), along with `.sha256` checksum files for the disk image and archive.
- **Linux:** On an `x86_64` machine with Docker, run `scripts/desktop/build-linux.sh [vMAJOR.MINOR.PATCH]` to package an AppImage (a single-file Linux application that runs without installation), writing `dist/Decant-Linux-x86_64.AppImage` (the file the `x86_64` Linux app's Settings screen downloads for in-app updates) and its `sha256sum` checksum file `dist/Decant-Linux-x86_64.AppImage.sha256`. The build runs inside a pinned Ubuntu 22.04 container so the output runs on Ubuntu 22.04 and newer distributions.
- **Windows:** On an `x86_64` machine with Go, run `scripts\desktop\build-windows.ps1 [vMAJOR.MINOR.PATCH]` in PowerShell to produce `dist\Decant.exe`. Then, with Git for Windows and Inno Setup 6.3 or later, run `scripts\desktop\package-windows.ps1` with the same tag to produce the installer `dist\Decant-Windows-x86_64-Setup.exe`, which installs for the current user without administrator rights. Both files are unsigned; the [windows workflow](.github/workflows/windows.yml) builds signed ones from a release tag. The app does not update itself. It needs the WebView2 runtime, which Windows 11 includes, and keeps its data in `%LocalAppData%\Decant`.

For any of these scripts, passing a release tag such as `v0.15.0` stamps that version into the app; omitting it produces a development build that offers every release as an update.

On Linux, the AppImage uses the system's WebKitGTK 4.1 library (`libwebkit2gtk-4.1-0` on Debian and Ubuntu) rather than bundling its own copy. When that library is missing, starting the app prints the install command for the distribution (and shows it in a dialog when available) and exits. Its static runtime includes Filesystem in Userspace (FUSE) support, so it does not require `libfuse2`, though mounting the AppImage normally still needs the setuid `fusermount3` helper from the `fuse3` package on the host. Without a working FUSE mount, such as in a container, set `APPIMAGE_EXTRACT_AND_RUN=1` to run the AppImage without mounting it. Following X Desktop Group (XDG) Base Directory conventions, the Linux app stores its database (`desktop.db`) and package cache (`blobs/`) in `$XDG_DATA_HOME/decant` (`~/.local/share/decant` by default), its Trivy vulnerability database in `$XDG_CACHE_HOME/decant/trivy` (`~/.cache/decant/trivy` by default), and its update downloads and staged copies in `$XDG_CACHE_HOME/decant/update` (`~/.cache/decant/update` by default). On `x86_64` Linux, Decant Desktop installs updates itself from Settings when launched from a user-owned AppImage in a writable directory. After building, run `scripts/desktop/test-linux.sh` to verify the checksum and test the AppImage in throwaway Docker containers across Ubuntu, Debian, Fedora, and Arch Linux.

See [installer and in-app updates](docs/go-core-architecture.md#installer-and-in-app-updates) for packaging, signing, file locations, testing, and updater details.

See the [engineering notes](docs/go-core-architecture.md) for package boundaries and request handling. When changing the console, rebuild it from `web/` with `npm ci --ignore-scripts` and `npm run build`. Commit the updated embedded files with the source change.

## Participate

Use [Discussions](https://github.com/OttawaCloudConsulting/decant-server/discussions) for ideas and questions, [Issues](https://github.com/OttawaCloudConsulting/decant-server/issues) for scoped work and [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases) for shipped changes. Read [Contributing](CONTRIBUTING.md) before submitting a change. [Report vulnerabilities privately](SECURITY.md).

## Licence

Decant is licensed under [AGPL-3.0-or-later](LICENSE). See [NOTICE](NOTICE) and the [third-party notices](THIRD_PARTY_NOTICES.md). Third-party names identify compatible software and services. Their owners do not sponsor or endorse Decant.
