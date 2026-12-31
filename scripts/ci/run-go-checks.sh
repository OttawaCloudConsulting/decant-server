#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Run Go static checks, selective or full -race tests, govulncheck, and go-licenses.
set -euo pipefail

base_ref=${BASE_REF:-}
go_full=${GO_FULL:-false}
go_force_uncached=${GO_FORCE_UNCACHED:-false}
allowed=${ALLOWED:-MIT,BSD-2-Clause,BSD-3-Clause,Apache-2.0,ISC,Unlicense,CC0-1.0,blessing}
govulncheck_version=${GOVULNCHECK_VERSION:-v1.11.0}
go_licenses_version=${GO_LICENSES_VERSION:-v2.0.1}
helm_version=${HELM_VERSION:-v4.3.3}
# Official checksum from https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz.sha256sum
helm_sha256=${HELM_SHA256:-6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656}
helm_url=${HELM_URL:-https://get.helm.sh/helm-${helm_version}-linux-amd64.tar.gz}

gobin="$(go env GOPATH)/bin"
export PATH="$gobin:$PATH"

install_helm() {
    if command -v helm >/dev/null 2>&1; then
        return 0
    fi
    local tmp
    tmp=$(mktemp -d)
    (
        trap 'rm -rf "$tmp"' EXIT
        curl -fsSL -o "$tmp/helm.tar.gz" "$helm_url"
        printf '%s  %s\n' "$helm_sha256" "$tmp/helm.tar.gz" | sha256sum --check --strict
        tar -xzf "$tmp/helm.tar.gz" -C "$tmp" linux-amd64/helm
        mkdir -p "$gobin"
        install -m 0755 "$tmp/linux-amd64/helm" "$gobin/helm"
    )
}

selection=$(python3 scripts/ci/select_go_packages.py \
    --base "$base_ref" \
    --full "$go_full")

has_main_go=$(jq -r '.has_main_go' <<<"$selection")
has_oidc_diff=$(jq -r '.has_oidc_diff' <<<"$selection")
has_severity_probe=$(jq -r '.has_severity_probe // false' <<<"$selection")
has_load_runner=$(jq -r '.has_load_runner // false' <<<"$selection")
full_fallback=$(jq -r '.full_fallback' <<<"$selection")
total_packages=$(jq -r '.total_packages' <<<"$selection")
mapfile -t packages < <(jq -r '.packages[]' <<<"$selection")

echo "Go checks: main=$has_main_go oidc_diff=$has_oidc_diff severity_probe=$has_severity_probe load_runner=$has_load_runner full=$full_fallback pkgs=$total_packages"

echo "::group::gofmt"
unformatted="$(gofmt -l .)"
if [[ -n $unformatted ]]; then
    echo "$unformatted"
    exit 1
fi
echo "::endgroup::"

if [[ $has_main_go == true ]]; then
    echo "::group::go vet"
    go vet ./...
    echo "::endgroup::"

    echo "::group::static linux server binaries"
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o /dev/null ./cmd/decant
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o /dev/null ./scripts/cache-inventory
    echo "::endgroup::"
fi

if [[ $has_oidc_diff == true ]]; then
    echo "::group::go vet scripts/oidc-diff"
    (cd scripts/oidc-diff && go vet ./...)
    echo "::endgroup::"
fi

if [[ $has_severity_probe == true ]]; then
    echo "::group::go vet and test scripts/severity-probe"
    (cd scripts/severity-probe && go vet ./... && go test -race ./...)
    echo "::endgroup::"
fi

if [[ $has_load_runner == true ]]; then
    echo "::group::go vet and test scripts/load-runner"
    (cd scripts/load-runner && go vet ./... && go test -race ./...)
    echo "::endgroup::"
fi

need_helm=false
if [[ $go_full == true ]]; then
    need_helm=true
else
    for pkg in "${packages[@]}"; do
        if [[ $pkg == ./internal/findings/helm ]]; then
            need_helm=true
            break
        fi
    done
fi

if [[ $need_helm == true ]]; then
    echo "::group::helm"
    install_helm
    echo "::endgroup::"
fi

if [[ ${#packages[@]} -gt 0 ]]; then
    echo "::group::go test -race (${#packages[@]} packages)"
    test_args=(-race)
    if [[ $go_force_uncached == true ]]; then
        test_args+=(-count=1)
    fi
    go test "${test_args[@]}" "${packages[@]}"
    echo "::endgroup::"
fi

if [[ $has_main_go == true ]]; then
    echo "::group::govulncheck"
    if ! command -v govulncheck >/dev/null 2>&1; then
        go install "golang.org/x/vuln/cmd/govulncheck@${govulncheck_version}"
    fi
    govulncheck ./...
    echo "::endgroup::"
fi

if [[ $has_main_go == true || $has_oidc_diff == true || $has_severity_probe == true || $has_load_runner == true ]]; then
    echo "::group::go-licenses"
    if ! command -v go-licenses >/dev/null 2>&1; then
        go install "github.com/google/go-licenses/v2@${go_licenses_version}"
    fi
    if [[ $has_main_go == true ]]; then
        GOOS=linux GOARCH=amd64 go-licenses check ./cmd/... ./internal/... ./scripts/... \
            --allowed_licenses="$allowed" \
            --ignore github.com/OttawaCloudConsulting/decant-server
    fi
    if [[ $has_oidc_diff == true ]]; then
        (
            cd scripts/oidc-diff
            GOOS=linux GOARCH=amd64 go-licenses check ./... \
                --allowed_licenses="$allowed" \
                --ignore github.com/OttawaCloudConsulting/decant-server
        )
    fi
    if [[ $has_severity_probe == true ]]; then
        (
            cd scripts/severity-probe
            GOOS=linux GOARCH=amd64 go-licenses check ./... \
                --allowed_licenses="$allowed" \
                --ignore github.com/OttawaCloudConsulting/decant-server
        )
    fi
    if [[ $has_load_runner == true ]]; then
        (
            cd scripts/load-runner
            GOOS=linux GOARCH=amd64 go-licenses check ./... \
                --allowed_licenses="$allowed" \
                --ignore github.com/OttawaCloudConsulting/decant-server
        )
    fi
    echo "::endgroup::"
fi
