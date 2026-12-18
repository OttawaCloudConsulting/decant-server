# SPDX-License-Identifier: AGPL-3.0-or-later
FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS scanner
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS golang

# The licence files of every module inside the Trivy binary. Its own stage, so the downloads
# are cached until the Trivy version or the script changes.
FROM golang AS scanner-licences
COPY --from=scanner /usr/local/bin/trivy /trivy
COPY scripts/image/licences.sh /licences.sh
RUN /licences.sh /licenses/trivy /trivy

FROM golang AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/decant ./cmd/decant
COPY internal ./internal
COPY scripts/cache-inventory ./scripts/cache-inventory
ARG VERSION=0.0.0-dev
ENV CGO_ENABLED=0
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w -X main.releaseVersion=${VERSION}" -o /out/decant ./cmd/decant && \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-s -w" -o /out/cache-inventory ./scripts/cache-inventory && \
    mkdir -p /rootfs/tmp /rootfs/var/lib/decant && chmod 0700 /rootfs/var/lib/decant && chmod 1777 /rootfs/tmp
COPY scripts/image/licences.sh /licences.sh
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /licenses/decant/
COPY LICENSES /licenses/decant/LICENSES
RUN /licences.sh /licenses/decant /out/decant /out/cache-inventory && \
    install -D -m 0644 /usr/share/doc/ca-certificates/copyright /licenses/ca-certificates/copyright && \
    dpkg-query -W -f='ca-certificates ${Version} (Debian source package)\n' ca-certificates >/licenses/ca-certificates/version

FROM scratch
COPY --from=build --chown=65532:65532 /rootfs/ /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/ /usr/local/bin/
COPY --from=scanner /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=build /licenses/ /usr/share/licenses/
COPY --from=scanner-licences /licenses/trivy/ /usr/share/licenses/trivy/
ARG VERSION=0.0.0-dev
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/OttawaCloudConsulting/decant-server" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV PATH=/usr/local/bin HOME=/var/lib/decant
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/decant"]
CMD ["serve", "-config", "/etc/decant/config.json"]
