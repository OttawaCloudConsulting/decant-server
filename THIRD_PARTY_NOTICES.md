# Third-party notices

decant is Copyright (C) 2026 Ottawa Cloud Consulting Inc. and is licensed under the GNU Affero General Public License, version 3 or any later version (`AGPL-3.0-or-later`). The text is in [LICENSE](LICENSE).

This file lists the work of others that the repository or the container image contains, the licence of each, and the notices those licences require. It is not legal advice.

## 1. Source code that follows other projects

### `internal/vercmp/maven.go`

This file is a Go translation of `org.apache.maven.artifact.versioning.ComparableVersion` from [Apache Maven](https://github.com/apache/maven) 3.10.2 (`maven-artifact`). It stays under the Apache License, Version 2.0, and is not relicensed. The text is in [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt), and Maven's `NOTICE` is reproduced in [NOTICE](NOTICE). The file's header states what was changed.

### `internal/vercmp/pypi.go`, `npm.go`, `nuget.go` and `rubygems.go`

These files are decant's own code, under the project's licence. Each implements the version rules of an upstream library, so that decant orders versions as the package manager does. The upstream projects are credited here, and their notices reproduced, in case any part counts as derived from them.

| File | Follows | Upstream licence |
|---|---|---|
| `pypi.go` | [packaging](https://github.com/pypa/packaging) 26.2 | Apache-2.0 or BSD-2-Clause. Used under Apache-2.0. Copyright (c) Donald Stufft and individual contributors. |
| `npm.go` | [node-semver](https://github.com/npm/node-semver) 7.8.6 | ISC. Copyright (c) Isaac Z. Schlueter and Contributors. |
| `nuget.go` | [NuGet.Versioning](https://github.com/NuGet/NuGet.Client) 8.0.0 | Apache-2.0. Copyright (c) .NET Foundation and Contributors. All rights reserved. |
| `rubygems.go` | [RubyGems](https://github.com/rubygems/rubygems) `Gem::Version` 3.6.7 | MIT or Ruby licence. Used under MIT. Copyright (c) Chad Fowler, Rich Kilmer, Jim Weirich and others. |

The ISC licence of node-semver:

```text
The ISC License

Copyright (c) Isaac Z. Schlueter and Contributors

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR
IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### `scripts/vercmp-crosscheck/maven.go`

The lists `mavenOrdered` and `mavenEqual` in this file hold the version strings of the assertions in `ComparableVersionTest.java` from Apache Maven 3.10.2, moved from Java into Go lists. They stay under the Apache License, Version 2.0, Copyright The Apache Software Foundation. The rest of the file is decant's own code. This tool is not in the container image.

### `scripts/slice-e2e/seedaudit/pyrand.go`

This file is a Go translation of parts of `random.Random` from [CPython](https://github.com/python/cpython) 3.12.0: the generator, its seeding, `random()` and `getrandbits()` from `Modules/_randommodule.c`, and `_randbelow`, `randint`, `uniform`, `choices` and `sample` from `Lib/random.py`. It lets a test tool draw the same numbers as an earlier Python script. It stays under the Python Software Foundation License Version 2 (PSF-2.0), and is not relicensed. The text is in [LICENSES/PSF-2.0.txt](LICENSES/PSF-2.0.txt). The file's header states what was changed. It is a test tool and is not in the container image.

- CPython is Copyright (c) 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011, 2012, 2013, 2014, 2015, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023 Python Software Foundation; All Rights Reserved.
- CPython's generator and its seeding come from the MT19937 reference code, whose notice reads:

```text
A C-program for MT19937, with initialization improved 2002/1/26.
Coded by Takuji Nishimura and Makoto Matsumoto.

Copyright (C) 1997 - 2002, Makoto Matsumoto and Takuji Nishimura,
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

  1. Redistributions of source code must retain the above copyright
     notice, this list of conditions and the following disclaimer.

  2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

  3. The names of its contributors may not be used to endorse or promote
     products derived from this software without specific prior written
     permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR
CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

`scripts/slice-e2e/seedaudit/testdata/pyrandom.json` holds numbers that CPython 3.12.0 printed.

## 2. Test data

Test data is in the repository only. It is excluded from the container image and is not compiled into any binary.

### Version-ordering vectors

Each file records its source and the upstream version in its first lines. The version strings come from the upstream test suites. The expected results were computed by running the upstream library.

| File | Taken from | Licence |
|---|---|---|
| `internal/vercmp/testdata/maven-order.json` | Apache Maven 3.10.2, `ComparableVersionTest.java` | Apache-2.0. Copyright The Apache Software Foundation. |
| `internal/vercmp/testdata/pep440-order.json` | packaging 26.2, `tests/test_version.py` | Apache-2.0 or BSD-2-Clause. Used under Apache-2.0. Copyright (c) Donald Stufft and individual contributors. |
| `internal/vercmp/testdata/semver-order.json` | node-semver 7.8.6, `test/fixtures` | ISC. Copyright (c) Isaac Z. Schlueter and Contributors. |
| `internal/vercmp/testdata/nuget-order.json` | Our own version strings. Results from NuGet.Versioning 8.0.0. | Project licence. |
| `internal/vercmp/testdata/go-order.json` | Our own version strings. Results from `golang.org/x/mod` v0.44.0. | Project licence. |
| `internal/vercmp/testdata/rubygems-order.json` | Our own version strings. Results from RubyGems 3.6.7 on Ruby 3.3.8. | Project licence. |
| `internal/vercmp/testdata/cargo-order.json` | Our own version strings. Results from Rust `semver` 1.0.28 (`Version::cmp_precedence`). | Project licence. |
| `internal/vercmp/testdata/composer-order.json` | Our own version strings. Results from `composer/semver` 3.6.0 on PHP 8.5.4. | Project licence. |

### Advisory data

These files hold extracts of the [OSV](https://osv.dev) exports named in their first lines. They are not complete records: only the fields named here were kept.

| File | OSV export | What was kept |
|---|---|---|
| `internal/vercmp/testdata/osv-sample.json` | npm | A random sample of records: identifier, package name, affected versions and ranges |
| `internal/vercmp/testdata/pypi-osv-sample.json` | PyPI | A random sample of records: identifier, package name, affected versions and ranges |
| `internal/core/testdata/nuget-names.json` | NuGet | Every distinct package name in the export, with no identifiers |

The records in the two samples come from these sources, by identifier prefix. `nuget-names.json` keeps no identifiers, so it does not show which source each name came from. OSV lists the sources of each export and their licences at `https://google.github.io/osv.dev/data/`.

| Prefix | Source | Licence |
|---|---|---|
| `GHSA-` | [GitHub Advisory Database](https://github.com/github/advisory-database) | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `GO-` | [Go Vulnerability Database](https://pkg.go.dev/vuln/) | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `RUSTSEC-` | [RustSec Advisory Database](https://github.com/rustsec/advisory-db) | CC0-1.0, or CC-BY-4.0 for advisories imported from GitHub |
| `DRUPAL-` | [Drupal Advisory Database](https://github.com/DrupalSecurityTeam/drupal-advisory-database) | MIT |
| `PYSEC-` | [PyPI Advisory Database](https://github.com/pypa/advisory-database) | [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `MAL-` | [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) | Apache-2.0 |

`renovate-ranges.json` and `pypi-ranges.json` in `internal/vercmp/testdata` are not advisory data. They are ranges that we generated over the version numbers a package has published.

The 16 advisory files under `cmd/decant/internal/agentfixture/osv/` are our own synthetic advisories under the project's licence, not copies from the GitHub Advisory Database or OpenSSF Malicious Packages. Fifteen use identifiers starting with `GHSA-fixture-` and one uses `MAL-fixture-malware`, only to match the identifier prefixes those sources use. They are embedded only in tests and in the local test launcher built with the `agentfixture` Go build tag (`cmd/decant/main_agentfixture.go`), not in release binaries or the container image.

### Recorded registry responses

`internal/adapter/*/testdata` holds responses recorded from these public registries, for these packages:

| Registry | Packages |
|---|---|
| npm (`registry.npmjs.org`) | `is-number`, `@sideway/formula`, `simple-plist`, `speaker` |
| PyPI (`pypi.org`) | `docutils`, `numpy`, `requests`, `six` |
| Maven Central (`repo.maven.apache.org`) | `asm:asm`, `com.google.code.gson:gson`, `dom4j:dom4j`, `javax.activation:activation`, `org.apache.maven:maven-core`, `org.apache.maven.plugins` |
| NuGet (`api.nuget.org`) | `AWSSDK.Core`, `Newtonsoft.Json`, `Polly` |
| Go module mirror (`proxy.golang.org`) | `github.com/Masterminds/goutils`, `github.com/aws/aws-sdk-go`, `github.com/gorilla/websocket`, `gopkg.in/yaml.v3`, `rsc.io/quote` |
| RubyGems (`rubygems.org`) | `aws-sdk-ec2`, `ffi`, `http-2`, `http-2-next`, `i18n`, `rack-cors`, `rest-client`, `rexml` |
| crates.io sparse index (`index.crates.io`) | `config.json`, `a`, `aws-sdk-ec2`, `h2`, `Inflector`, `itoa`, `remove_dir_all`, `tar` |
| Packagist (`repo.packagist.org`) | `packages.json`, `aws/aws-sdk-php`, `catfan/medoo`, `erusev/parsedown`, `psr/log`, `symfony/polyfill-php72` |

The files are not exactly what the registries served. We changed them in these ways:

- The PyPI records for `numpy` and `requests` keep 3 and 4 releases. The NuGet version lists keep 5 or 6 versions each. The recorders removed the other releases and wrote the JSON again.
- `scripts/redact-fixtures` replaced the name, username, and email address of each person with a placeholder, such as `Example Maintainer` or `maintainer@example.invalid`. Organisation names are kept.
- `scripts/redact-fixtures` replaced each README, description, release note, licence text, and deprecation message longer than 200 characters with a short placeholder.
- Each `.headers` file keeps only some of the response headers. The headers describe the response as it was served, before these changes.

The Maven Central, Go module mirror, RubyGems compact index (`/info/`) and crates.io sparse index files are as served (version lists, dependency constraints, checksums, `.info` timestamps/VCS origin metadata, and `go.mod` files only; no source archives or `quick/Marshal.4.8/` files).

These files are metadata: version lists, checksums, and short descriptions. They are not under decant's licence. Text in them belongs to the project that wrote it, under that project's licence. Most of the files name it. Some do not, or name several: the `docutils` record names BSD, GPL, and public domain. No package content is included.

`internal/adapter/oci/testdata` is our own fixture.

### Lockfiles and bills of materials

`scripts/slice-e2e/lockfiles` holds our own sample projects and the lockfiles that npm wrote for them. `internal/lockfile/testdata` holds lockfiles and bills of materials that npm, syft and the CycloneDX Maven plugin wrote from those projects, and its `README.md` gives the command for each. They list other projects' package names, versions, checksums and declared licences, and `maven-package.cdx.json` also holds the description text of 39 Maven artifacts. `scripts/redact-fixtures` replaced the email address in npm's deprecation message for `glob`, the name of the one person among the `maven-package.cdx.json` publishers, and the descriptions and deprecation messages longer than 200 characters. These files are not under decant's licence, and no package content is included.

`testdata/agent-fixtures/` holds 25 files for our own small sample projects used with the local test launcher in `cmd/decant/main_agentfixture.go`, which runs local dependency-check scenarios and is built only with the `agentfixture` Go build tag (not in release builds or the container image). They consist of nine npm projects (each with a `package.json` and a lockfile in npm's `package-lock.json` format), a local npm sample package (`npm-sources/local/package.json`), a Maven `pom.xml`, a NuGet `Fixture.csproj`, PyPI `requirements.txt` and `constraints.txt` files, and a two-line `Dockerfile`. Each `package-lock.json` lists one to three public npm packages, such as `picocolors`, with each package's name, version, declared licence, resolved address, integrity checksum and, for some, engine requirement and funding fields; at least one entry was adjusted for the tests, adding `?token=fixture-placeholder` to the resolved address in `npm-critical/package-lock.json`. Across these files, only package names, versions, declared licences, resolved addresses, integrity checksums and those engine and funding fields come from other projects. Those package details are not under decant's licence, and no package content or descriptive text is included.

### Measured runs

`scripts/slice-e2e/seedaudit/runs.json.gz` holds our own measurements of two decant runs. It names packages, versions, and advisory identifiers with the `GHSA-` and `MAL-` prefixes in the table under "Advisory data". It also holds the 15 newest versions of each npm package in those runs, from `registry.npmjs.org`, and the first 400 Maven and 60 NuGet package names in the OSV exports. It holds no text from those sources.

## 3. Go modules linked into `decant` and `cache-inventory`

`go.mod` and `go.sum` pin the versions. The repository does not copy their source.

| Module | Licence |
|---|---|
| The Go runtime and standard library | BSD-3-Clause, with a patent grant |
| `deps.dev/util/semver` | Apache-2.0 |
| `go.yaml.in/yaml/v3` | Apache-2.0, with parts under MIT |
| `golang.org/x/crypto`, `golang.org/x/sys` | BSD-3-Clause, with a patent grant |
| `github.com/google/uuid` | BSD-3-Clause |
| `github.com/remyoudompheng/bigfft` | BSD-3-Clause |
| `github.com/dustin/go-humanize` | MIT |
| `modernc.org/sqlite`, `modernc.org/libc`, `modernc.org/memory`, `modernc.org/mathutil` | BSD-3-Clause. They include SQLite (public domain), musl libc (MIT) and other work named in their own third-party files. |

CI checks every module against the list of approved licences. The image build copies each module's licence, notice and patent files into the image, and fails if a module has none.

### Decant Desktop

The macOS application uses [Wails v2](https://github.com/wailsapp/wails) under the MIT licence, Copyright (c) 2018-Present Lea Anthony. The application bundle includes the licences and notices of the linked Go modules under `Contents/Resources/licences/`. The desktop window uses the operating system’s WebKit.

## 4. The container image

The image holds these files. Their licence texts are under `/usr/share/licenses/` in the image.

| In the image | Licence | Notices |
|---|---|---|
| `decant`, `cache-inventory` | AGPL-3.0-or-later, with the parts in sections 1 and 3 | `/usr/share/licenses/decant/` |
| `trivy`, copied unmodified from the [Trivy](https://github.com/aquasecurity/trivy) release image | Apache-2.0. Its modules carry their own licences. | `/usr/share/licenses/trivy/` |
| `/etc/ssl/certs/ca-certificates.crt`, built by Debian's `ca-certificates` package from Mozilla's root list | MPL-2.0 | `/usr/share/licenses/ca-certificates/` |

`decant` runs `trivy` as a separate program. The two are not linked.

### Where the source is

- **decant.** The image labels `org.opencontainers.image.source` and `org.opencontainers.image.revision` name the repository and the commit the image was built from.
- **Trivy.** `https://github.com/aquasecurity/trivy`, at the tag of the version that `trivy --version` reports.
- **Modules inside either binary.** Each directory under `modules/` is named `<module path>@<version>`. That module's source is published at that path and version, and `go mod download <module path>@<version>` fetches it.
- **The CA bundle.** Debian's `ca-certificates` source package, at `https://sources.debian.org/src/ca-certificates/`, in the version that `/usr/share/licenses/ca-certificates/version` names. It holds Mozilla's `certdata.txt`, from which the bundle is built. The `copyright` file in the image is Debian's, for the whole package. Only the certificates are in the image, and they are under MPL-2.0. The package's scripts, which that file puts under GPL-2+, are not.

Some modules inside Trivy are under the Mozilla Public License 2.0, which asks a distributor of binaries to say where the source is. The list above is that statement. The licence files in those module directories, named `LICENSE` or `LICENSE.MPL-2.0`, hold the MPL-2.0 text.

A module's directory keeps the layout of the module: a licence file that sits beside one package is at the same path here.

## 5. Data fetched when decant runs

decant downloads advisory data from the OSV exports and the CISA Known Exploited Vulnerabilities catalog. It also reads Trivy's vulnerability database, but it does not download it: decant runs Trivy with `--skip-db-update` against a database cache that the operator provides. None of this data is in the repository's source or in the image. The operator who runs decant is the one who downloads and uses it.

| Data | Where decant gets it | Terms |
|---|---|---|
| OSV exports | `https://osv-vulnerabilities.storage.googleapis.com` | Each record keeps the terms of the database that its ID prefix names, such as `GHSA-` for the GitHub Advisory Database (CC-BY 4.0) or `PYSEC-` for the PyPA Advisory Database (CC-BY 4.0). OSV lists the sources and their licences at `https://google.github.io/osv.dev/data/`. |
| Trivy vulnerability database | The operator's Trivy cache | Each finding keeps the terms of the data source that Trivy names for it. |
| [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | `https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json` | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) with CISA's [licence preamble](https://github.com/cisagov/kev-data/blob/develop/LICENSE): using the data does not allow use of the CISA logo or the DHS seal, does not mean CISA or DHS endorses decant, and pages that the catalog links to keep their own terms. |

decant keeps only a few fields of each advisory record, such as its ID, summary and severity. Each OSV record and Trivy finding that decant shows, in the console, in API and decision JSON and in the npm audit response, names the source of the record, links to it, names its licence, and says that the record is a modified excerpt. `internal/findings/credit.go` holds the list of sources, their links and their licences.

Packages that decant caches and serves keep their own licences. decant does not change them.

## 6. Names

Trivy, npm, PyPI, Maven, NuGet, Docker, Helm and other product names are the trademarks of their owners. They are used here only to say what decant works with. decant is not affiliated with or endorsed by any of them.

## 7. Documentation

`CONTRIBUTING.md` reproduces the full text of the Developer Certificate of Origin, version 1.1, as the statement a contributor agrees to when signing off a commit with `git commit -s`. That text is not under decant's licence. It is Copyright (C) 2004, 2006 The Linux Foundation and its contributors. Its terms permit copying and distributing verbatim copies of the document, but do not allow changing it; `CONTRIBUTING.md` reproduces it unchanged. This file is in the repository only and is not in the container image.
