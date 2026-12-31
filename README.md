# Decant

Decant is a self-hosted package gateway that sits between your package managers or container clients and upstream registries. It caches downloaded artifacts and evaluates each requested version against known vulnerability advisories and your access and security rules before serving it. A built-in web console lets you manage policy, review audit history, and inspect why a request was blocked.

Decant supports ten ecosystems:

- npm
- Python Package Index (PyPI)
- Maven
- NuGet
- Go modules
- Ruby gems (RubyGems and Bundler)
- Rust crates (Cargo)
- PHP packages (Composer 2)
- Open Container Initiative (OCI) images
- Helm charts

Go modules, Ruby gems, Rust crates, and PHP packages work in both Decant Desktop (on macOS, Linux, and Windows, at `http://127.0.0.1:4874/go/`, `http://127.0.0.1:4874/rubygems/`, `sparse+http://127.0.0.1:4874/cargo/`, and `http://127.0.0.1:4874/composer/`) and Decant Server.

When Decant refuses an npm, PyPI, Maven, NuGet, Go module, Ruby gem, Rust crate, or Composer package request, the error message names the package, module, gem, or crate, the version, the reason for the block, and a request identifier (ID). You can paste that request ID into **Request lookup** in the web console to see the matching advisories and fixed versions. Decant can also leave blocked versions out of package metadata, including the RubyGems compact index, the Cargo sparse index, and Composer package files, in which case the client reports that no matching version exists and shows no request ID.

## Download

You can run Decant locally with Decant Desktop—a single application that bundles the local gateway and the web console—or deploy Decant Server as a Linux container.

| Target | Platform | Artifact |
| --- | --- | --- |
| Decant Desktop | macOS (Apple silicon and Intel, macOS 14 or later) | [Decant-macOS.dmg](https://github.com/OttawaCloudConsulting/decant-server/releases/latest) |
| Decant Desktop | Linux (`x86_64` single-file AppImage) | [Decant-Linux-x86_64.AppImage](https://github.com/OttawaCloudConsulting/decant-server/releases/latest) |
| Decant Desktop | Windows (`x86_64` installer) | [Decant-Windows-x86_64-Setup.exe](https://github.com/OttawaCloudConsulting/decant-server/releases/latest) |
| Decant Server | Linux container | `ghcr.io/ottawacloudconsulting/decant-server` |

Each desktop release includes a matching Secure Hash Algorithm 256-bit (SHA-256) checksum file (`.sha256`) on the [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases) page.

## Try it locally

Start Decant Desktop, then run this command inside an npm project that has a lockfile. It routes a single install through the local gateway without changing your global npm configuration:

```sh
npm ci --registry=http://127.0.0.1:4874/npm/
```

For Go modules, Decant Desktop serves the local module proxy at `http://127.0.0.1:4874/go/`. For Ruby gems, it serves a RubyGems source and Bundler mirror at `http://127.0.0.1:4874/rubygems/`. For Rust crates, it serves a Cargo sparse registry at `sparse+http://127.0.0.1:4874/cargo/`; Cargo requires both the `sparse+` prefix and the trailing slash.

For PHP packages, it serves a Composer 2 repository at `http://127.0.0.1:4874/composer/`. Disable Packagist (`"packagist.org": false`), add a Composer repository with that URL, and set `"secure-http": false` only for this loopback setup. A `composer.lock` file generated without Decant contains upstream archive URLs, so it bypasses Decant until you regenerate it through the gateway.

When Decant blocks a package, your client receives an error in this form:

```text
decant refused aws-cdk-lib@2.232.1 (severity_high), request ID 01a28509c35e7efd93d8ae9ad10f47cd
```

Paste the request ID into **Request lookup** in the console to inspect the advisories behind the decision and which versions fix them. For a full end-to-end example, see the [desktop user guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/).

## Guides and documentation

- **macOS desktop setup:** The [macOS desktop guide](https://ottawacloudconsulting.github.io/decant-docs/desktop/) covers installing from the disk image on [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases), running, updating, and testing a local npm pull. To build from source instead, see the [macOS](#macos) build section below.
- **Linux desktop setup (`x86_64`):** The [Linux desktop guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-linux/) covers system requirements, downloading `Decant-Linux-x86_64.AppImage` (a single-file Linux application that runs without installation) from [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases), running it, and updating. To build from source instead, see the [Linux (`x86_64`)](#linux-x86_64) build section below.
- **Daily desktop use:** Follow the [desktop user guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/) on macOS or Linux to route package pulls through Decant and respond when a vulnerable package is blocked.
- **Server container setup:** The [container guide](https://ottawacloudconsulting.github.io/decant-docs/container/) explains how to run Decant as a server, configure persistent storage, and create the first administrator.
- **Operations:** Read the [operator guides](https://ottawacloudconsulting.github.io/decant-docs/) before routing clients through the gateway. They describe failure modes and data freshness for each supported ecosystem.

## Build from source

### Server binary and web console

Install the Go toolchain version declared in [go.mod](go.mod). Because the repository already contains the compiled web console, you can build and test the server binary directly from the repository root:

```sh
go build -o bin/decant ./cmd/decant
./bin/decant version
go test ./...
```

If you edit the web console, rebuild it from `web/` with `npm ci --ignore-scripts` followed by `npm run build`, and commit the regenerated embedded files with your source change.

Package boundaries and request handling are documented in the [engineering notes](docs/go-core-architecture.md).

### Decant Desktop

Decant Desktop is packaged with a platform-specific script for each operating system. Passing a release tag such as `v0.15.0` to any of these scripts stamps that version into the build. Leaving the tag out creates a development build that treats the latest eligible stable release (excluding drafts and prereleases, and requiring matching platform assets on self-updating platforms) as newer; on Windows, Decant does not update itself.

#### macOS

On a Mac with Go, Xcode Command Line Tools, and Python 3.11 or later (for the installer), run:

```sh
scripts/desktop/build-macos.sh
```

To stamp a version into a build of your current checkout instead of creating a development build, pass a tag such as `scripts/desktop/build-macos.sh v0.15.0`. Passing a tag only sets the version number and does not check out that tag's source.

This builds `dist/Decant.app`, the `Decant-macOS.dmg` disk image installer, and `Decant-macOS.zip` (the archive the macOS Settings screen downloads for in-app updates), together with `.sha256` checksum files for both the disk image and the archive.

#### Linux (`x86_64`)

On an `x86_64` host with Docker, run:

```sh
scripts/desktop/build-linux.sh
```

To stamp a version into a build of your current checkout instead of creating a development build, pass a tag such as `scripts/desktop/build-linux.sh v0.15.0`. Passing a tag only sets the version number and does not check out that tag's source.

The script compiles inside a pinned Ubuntu 22.04 container so the output runs on Ubuntu 22.04 and newer distributions. It writes an AppImage (a single-file Linux application that runs without installation) to `dist/Decant-Linux-x86_64.AppImage`—the file the `x86_64` Linux Settings screen downloads for in-app updates—along with its `sha256sum` checksum file at `dist/Decant-Linux-x86_64.AppImage.sha256`.

After building, run `scripts/desktop/test-linux.sh` to check the checksum and test the AppImage in throwaway Docker containers across Ubuntu, Debian, Fedora, and Arch Linux.

Linux runtime and storage notes:

- **WebKitGTK 4.1:** The AppImage relies on the system's WebKitGTK 4.1 library (`libwebkit2gtk-4.1-0` on Debian and Ubuntu) instead of bundling one. If it is not installed, starting the app prints the install command for your distribution (and shows it in a dialog when available) and exits.
- **Mounting:** The static AppImage runtime includes Filesystem in Userspace (FUSE) support, so `libfuse2` is not required. Normal mounting still needs the setuid `fusermount3` helper from the `fuse3` package on the host. In environments without a working FUSE mount, such as containers, set `APPIMAGE_EXTRACT_AND_RUN=1` to run without mounting.
- **File locations:** Following X Desktop Group (XDG) Base Directory conventions, the Linux app stores its database (`desktop.db`) and package cache (`blobs/`) in `$XDG_DATA_HOME/decant` (`~/.local/share/decant` by default), its Trivy vulnerability database in `$XDG_CACHE_HOME/decant/trivy` (`~/.cache/decant/trivy` by default), and update downloads and staged copies in `$XDG_CACHE_HOME/decant/update` (`~/.cache/decant/update` by default).
- **In-app updates:** On `x86_64` Linux, Decant Desktop can install updates from Settings when launched from a user-owned AppImage in a writable directory.

#### Windows (`x86_64`)

On an `x86_64` Windows machine with Go, build the executable in PowerShell:

```powershell
scripts\desktop\build-windows.ps1
```

To stamp a version into a build of your current checkout instead of creating a development build, pass a tag such as `scripts\desktop\build-windows.ps1 v0.15.0`. Passing a tag only sets the version number and does not check out that tag's source.

This creates `dist\Decant.exe`. With Git for Windows and Inno Setup 6.3 or later installed, run `scripts\desktop\package-windows.ps1` (with the same tag, if you passed one) to produce `dist\Decant-Windows-x86_64-Setup.exe`, which installs for the current user without administrator rights.

Local builds are unsigned; the [windows workflow](.github/workflows/windows.yml) builds signed artifacts from a release tag. The Windows app does not update itself. It requires the WebView2 runtime (included in Windows 11) and stores its data in `%LocalAppData%\Decant`.

For packaging, signing, file locations, testing, and updater internals across platforms, see [installer and in-app updates](docs/go-core-architecture.md#installer-and-in-app-updates).

## Participate

- Ask questions and share ideas in [Discussions](https://github.com/OttawaCloudConsulting/decant-server/discussions).
- Track scoped work in [Issues](https://github.com/OttawaCloudConsulting/decant-server/issues).
- Follow shipped changes in [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases).
- Read [Contributing](CONTRIBUTING.md) before opening a change.
- [Report vulnerabilities privately](SECURITY.md).

## Licence

Decant is licensed under the GNU Affero General Public License version 3.0 or later ([AGPL-3.0-or-later](LICENSE)). See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md). Third-party names identify compatible software and services; their owners do not sponsor or endorse Decant.
