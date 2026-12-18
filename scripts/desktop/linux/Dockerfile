# SPDX-License-Identifier: AGPL-3.0-or-later
# Build environment for the Linux AppImage. Ubuntu 22.04 has glibc 2.35, so the app runs on that
# release and every newer mainstream distribution. Built by scripts/desktop/build-linux.sh.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS go

FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f
# hadolint ignore=DL3008
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl desktop-file-utils file gcc git imagemagick libc6-dev libgtk-3-dev \
        libwebkit2gtk-4.1-dev pkg-config && \
    rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:/root/go/bin:$PATH GOTOOLCHAIN=local

# appimagetool packs the AppDir. The type 2 runtime is the program at the start of every AppImage.
# This one links libfuse3 statically, so the AppImage needs no libfuse2, which Ubuntu 22.04 and
# later leave out. Both are pinned to a release and checked against its SHA-256.
ARG APPIMAGETOOL_URL=https://github.com/AppImage/appimagetool/releases/download/1.9.1/appimagetool-x86_64.AppImage
ARG APPIMAGETOOL_SHA256=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
ARG RUNTIME_URL=https://github.com/AppImage/type2-runtime/releases/download/20251108/runtime-x86_64
ARG RUNTIME_SHA256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
WORKDIR /opt
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN curl -fsSL -o appimagetool.AppImage "$APPIMAGETOOL_URL" && \
    echo "$APPIMAGETOOL_SHA256  appimagetool.AppImage" | sha256sum --check --strict && \
    chmod +x appimagetool.AppImage && \
    ./appimagetool.AppImage --appimage-extract >/dev/null && \
    mv squashfs-root appimagetool && rm appimagetool.AppImage && \
    curl -fsSL -o runtime-x86_64 "$RUNTIME_URL" && \
    echo "$RUNTIME_SHA256  runtime-x86_64" | sha256sum --check --strict
