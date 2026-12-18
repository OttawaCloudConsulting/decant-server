#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs inside the image from scripts/desktop/linux/Dockerfile: vet, race tests, govulncheck and
# go-licenses for the Linux desktop build, which links different Wails code than macOS.
# Usage: docker run --rm -v "$PWD:/src:ro" decant-linux-build /src/scripts/desktop/linux/check.sh
set -euo pipefail
allowed=${ALLOWED:-MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,Unlicense,CC0-1.0,blessing}
tags=desktop,production,webkit2_41
cp -a /src /build
cd /build
go vet -tags "$tags" ./cmd/decant
go test -race -tags "$tags" ./cmd/decant ./internal/cache/blob/fs ./internal/ui ./internal/findings/scan ./internal/update
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
govulncheck -tags "$tags" ./cmd/decant
go install github.com/google/go-licenses/v2@v2.0.1
GOFLAGS=-tags=$tags go-licenses check ./cmd/decant --allowed_licenses="$allowed" --ignore github.com/OttawaCloudConsulting/decant-server
