#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
cd "$(dirname "$0")"
for tag in v0.1.0 v12.4.105 v0.0.0-dev v1.0.0-rc.1 v1.0.0-01a.build-5; do
    [[ $(./version.sh "$tag") == "${tag#v}" ]]
done
for tag in v1 v1.2 1.2.3 v01.0.0 v0.01.0 v1.2.03 v1.0.0-01 v1.2.3-alpha..2 \
    v1.2.3- v1.2.3-rc.01 v1.2.3+build v1.0.0_test v1.0.0/path "v1.2.3-$(printf '%0123d' 1)a"; do
    if ./version.sh "$tag" 2>/dev/null; then
        echo "Accepted invalid release tag $tag" >&2
        exit 1
    fi
done
