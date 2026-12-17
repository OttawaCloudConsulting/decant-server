# Decant

Decant is a self-hosted package gateway. It caches upstream artifacts and applies access rules and security policy before serving them to a client. It supports npm, PyPI, Maven, NuGet, OCI images and Helm charts. A web console provides policy management, audit history and explanations for blocked requests.

## Get started

- **macOS** — [Build the desktop app](https://ottawacloudconsulting.github.io/decant-docs/desktop/) and try a local npm pull.
- **Using the Mac app** — Follow the [user guide](https://ottawacloudconsulting.github.io/decant-docs/desktop-guide/) to route package pulls through Decant and respond when it blocks a vulnerable package.
- **Linux** — [Run the container](https://ottawacloudconsulting.github.io/decant-docs/container/) with persistent storage and configure the first administrator.
- **Operations** — Read the [operator guides](https://ottawacloudconsulting.github.io/decant-docs/) before routing clients through the gateway. Check failure modes and data freshness for each ecosystem.

## Build from source

Use the Go toolchain specified in [go.mod](go.mod). The repository includes the compiled web console. From the root, run

```sh
go build -o bin/decant ./cmd/decant
./bin/decant version
go test ./...
```

On a Mac, `scripts/desktop/build-macos.sh [vX.Y.Z]` builds `dist/Decant.app`, the `Decant-macOS.dmg` installer and the `Decant-macOS.zip` that the app's Settings update section downloads. See [installer and in-app updates](docs/go-core-architecture.md#installer-and-in-app-updates).

See the [engineering notes](docs/go-core-architecture.md) for package boundaries and request handling. When changing the console, rebuild it from `web/` with `npm ci --ignore-scripts` and `npm run build`. Commit the updated embedded files with the source change.

## Participate

Use [Discussions](https://github.com/OttawaCloudConsulting/decant-server/discussions) for ideas and questions, [Issues](https://github.com/OttawaCloudConsulting/decant-server/issues) for scoped work and [Releases](https://github.com/OttawaCloudConsulting/decant-server/releases) for shipped changes. Read [Contributing](CONTRIBUTING.md) before submitting a change. [Report vulnerabilities privately](SECURITY.md).

## Licence

Decant is licensed under [AGPL-3.0-or-later](LICENSE). See [NOTICE](NOTICE) and the [third-party notices](THIRD_PARTY_NOTICES.md). Third-party names identify compatible software and services. Their owners do not sponsor or endorse Decant.
