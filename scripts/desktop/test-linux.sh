#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Test dist/Decant-Linux-x86_64.AppImage on mainstream distributions, each in a throwaway container.
# Needs Docker. The FUSE case runs in a privileged container. Run scripts/desktop/build-linux.sh first.
#
# Usage: scripts/desktop/test-linux.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
appimage=dist/Decant-Linux-x86_64.AppImage
if [[ ! -f $appimage ]]; then
    echo "$appimage is missing. Run scripts/desktop/build-linux.sh first." >&2
    exit 1
fi
(cd dist && sha256sum --check --strict Decant-Linux-x86_64.AppImage.sha256)

# image, mode, extra docker run flags. A non-root FUSE mount needs a privileged container: the setuid
# fusermount3 cannot mount under Docker's default restrictions.
cases=(
    "ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f run"
    "ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 run"
    "ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 fuse --privileged"
    "ubuntu:24.04@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18 missing"
    "ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd run"
    "debian:12@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75 run"
    "debian:13@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2 run"
    "fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5 run"
    "fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5 missing"
    "archlinux:latest@sha256:41533ff3bb032b592d715e3b9cb77853bb2135778af096eb618cec6e80eac08c run"
)
failed=()
for c in "${cases[@]}"; do
    read -r image mode extra <<<"$c"
    read -ra flags <<<"${extra:-}"
    echo "::group::$image $mode"
    if docker run --rm ${flags[@]+"${flags[@]}"} \
        --volume "$PWD/$appimage:/Decant.AppImage:ro" \
        --volume "$PWD/scripts/desktop/linux/smoke.sh:/smoke.sh:ro" \
        "$image" bash /smoke.sh "$mode" /Decant.AppImage; then
        echo "::endgroup::"
    else
        echo "::endgroup::"
        failed+=("$image $mode")
    fi
done
if [[ ${#failed[@]} -gt 0 ]]; then
    printf 'FAILED: %s\n' "${failed[@]}" >&2
    exit 1
fi
echo "All ${#cases[@]} Linux cases passed."
