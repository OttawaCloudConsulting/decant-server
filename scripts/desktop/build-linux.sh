#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build the Linux AppImage in a pinned Ubuntu 22.04 container. Needs Docker; the console is checked in.
#
# Usage: scripts/desktop/build-linux.sh [vMAJOR.MINOR.PATCH]
#
# Give a tag to stamp that version into the app. Without one it is a development build.
#
# Writes dist/Decant-Linux-x86_64.AppImage and dist/Decant-Linux-x86_64.AppImage.sha256. Attach
# both to the same GitHub release as the macOS files. The Linux app does not install updates yet.
#
# The app uses the system's WebKitGTK 4.1 (libwebkit2gtk-4.1-0). When it is missing, the AppImage
# says how to install it.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [vMAJOR.MINOR.PATCH]" >&2
    exit 2
fi
version=""
if [[ $# -eq 1 ]]; then
    version=$(scripts/image/version.sh "$1")
fi
if [[ $(uname -m) != x86_64 ]]; then
    echo "build-linux.sh builds the x86_64 AppImage, and needs an x86_64 machine." >&2
    exit 1
fi

image=decant-linux-build
docker build --quiet --tag "$image" scripts/desktop/linux >/dev/null
mkdir -p dist
rm -f dist/Decant-Linux-x86_64.AppImage dist/Decant-Linux-x86_64.AppImage.sha256
# Named volumes keep Go's module and build caches between local builds.
docker run --rm \
    --volume "$PWD:/src:ro" --volume "$PWD/dist:/dist" \
    --volume decant-linux-gomod:/root/go/pkg/mod --volume decant-linux-gocache:/root/.cache/go-build \
    --env VERSION="$version" --env OWNER="$(id -u):$(id -g)" \
    "$image" /src/scripts/desktop/linux/package.sh
echo "Built dist/Decant-Linux-x86_64.AppImage (with .sha256 file)${version:+ for version $version}"
