---
name: decant
description: Use Decant Desktop on this computer for public npm, PyPI, Maven Central, NuGet, Go modules, RubyGems, Rust crates (Cargo), PHP Composer and Docker Hub downloads when installing dependencies, pulling images or investigating blocked pulls.
---

# Use Decant Desktop

For this project, route supported public downloads through Decant while the app is open. Use these instructions locally. If no task was given, acknowledge the setup and wait for the next request.

Detect the project's package manager and respect its lockfile, versions and integrity checks. Prefer a per-command option or temporary configuration. Keep private sources separate and never send credentials to Decant. Leave global settings, shared project files and CI configuration alone unless the user asks for persistent setup.

## Choose the source

- **npm** — Pass `--registry=http://127.0.0.1:4874/npm/` to npm. For example, use `npm ci --registry=http://127.0.0.1:4874/npm/` for an existing npm lockfile. Keep valid prereleases exact, including `1.0.0-alpha.-1` and `1.0.0-9223372036854775808`. Even when fail-open mode permits downloads without advisory data, enforced hard blocks stop matching versions while unaffected ones can be allowed.
- **PyPI** — Use the project's Python environment and pass `--index-url http://127.0.0.1:4874/pypi/simple/` to pip. Check for extra indexes that could bypass Decant.
- **Maven Central** — Use a temporary Maven settings file with a mirror for `central` pointing to `http://127.0.0.1:4874/maven/`. Pass it with `-s`.
- **NuGet** — In a temporary NuGet configuration, use `http://127.0.0.1:4874/nuget/v3/index.json` in place of nuget.org. Set `allowInsecureConnections="true"` only on this loopback source. Pass the file to `dotnet restore --configfile`.
- **Go** — Set `GOPROXY=http://127.0.0.1:4874/go/` in the command's environment (for example, `GOPROXY=http://127.0.0.1:4874/go/ go mod download`). Do not use `|direct`, which falls back to the source repository after a refusal. Keep `GOSUMDB` at its default so Go verifies checksums directly against `sum.golang.org`. Leave private modules in `GOPRIVATE` or `GONOPROXY` and note that they bypass Decant.
- **RubyGems** — For Bundler, configure the local mirror with `bundle config set --local mirror.https://rubygems.org http://127.0.0.1:4874/rubygems/` (or run `env 'BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/=http://127.0.0.1:4874/rubygems/' bundle install`). For `gem`, pass `--clear-sources --source http://127.0.0.1:4874/rubygems/`. Flag any extra `source`, `git:` or `path:` gems in the `Gemfile`, which bypass Decant.
- **Rust (Cargo)** — Pass a temporary Cargo configuration with `--config` (or `.cargo/config.toml`) that replaces `crates-io` with `sparse+http://127.0.0.1:4874/cargo/`:
  `[source.crates-io]` `replace-with = "decant"`, `[source.decant]` `registry = "sparse+http://127.0.0.1:4874/cargo/"`. Git dependencies, path dependencies and other `[registries]` entries bypass Decant.
- **Composer (PHP)** — Use a temporary Composer configuration (or `COMPOSER_HOME` / temporary `composer.json`) that disables `packagist.org` (`"packagist.org": false`), adds a Composer repository pointing at `http://127.0.0.1:4874/composer/`, and sets `"secure-http": false` only for this loopback source. Never put credentials in `composer.json` or commit temporary repository overrides. Check existing `composer.lock` files: a lockfile generated without Decant embeds upstream `dist` URLs directly and bypasses Decant until regenerated through Decant.
- **Docker Hub** — Keep the namespace and tag or digest. For official images add `library/`, as in `docker pull 127.0.0.1:4874/images/library/alpine:3.22`. For other images use `127.0.0.1:4874/images/owner/image:tag`.

## Check the result

If a tool, lockfile or direct URL would bypass Decant, flag it before proceeding. If the gateway is unreachable, check the address shown in **Home → Local gateway**. A VM, container or remote agent may have its own loopback interface. Stop and explain the mismatch instead of switching to a public registry.

If a policy blocks a download, report the package or image, version, reason and request ID when available, suggest a compatible allowed version and leave the policy intact. To report or fix the vulnerabilities behind a block, follow the `decant-vulnerabilities` skill.

Decant caps each newly cached package file or Docker Hub blob at 4 GiB inclusive, with no aggregate image limit or total cache budget. Verified cache hits still serve when policy allows. A size refusal returns HTTP 502 with a size message and records `artifact_too_large`. A generic 502 alone does not confirm one. Distinguish size refusals from policy blocks. Report the package or image and request ID. Never bypass Decant, purge the cache or retry oversized files or blobs.

Use **Pulled packages**, **Audit trail** or **Request lookup** in Decant to confirm downloads or inspect a request ID. A successful install from a client cache does not prove a new pull or a completed security scan.
