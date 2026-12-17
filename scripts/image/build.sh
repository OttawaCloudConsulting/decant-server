#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
version=$(scripts/image/version.sh "$1")
revision=$(git rev-parse HEAD)
build_args=(
    --provenance=false
    --platform linux/amd64
    --build-arg "VERSION=$version"
    --build-arg "REVISION=$revision"
    --tag "$2"
)
cache_dir=${DECANT_DOCKER_CACHE_DIR:-}
cache_to=${DECANT_DOCKER_CACHE_TO:-}
cache_args=()
if [[ -n $cache_dir && -f "$cache_dir/index.json" ]]; then
    cache_args+=(--cache-from "type=local,src=$cache_dir")
fi
if [[ -n $cache_to ]]; then
    cache_args+=(--cache-to "type=local,dest=$cache_to,mode=max")
fi
if [[ ${#cache_args[@]} -gt 0 ]]; then
    docker buildx build --load "${build_args[@]}" "${cache_args[@]}" .
else
    docker build "${build_args[@]}" .
fi
scripts/image/smoke.sh "$2" "$version" "$revision"
