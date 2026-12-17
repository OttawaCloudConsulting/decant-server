#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
E2E_DIR=${E2E_DIR:-data/slice-e2e-ui}
E2E_API=${E2E_API:-127.0.0.1:19311}
E2E_GW=${E2E_GW:-127.0.0.1:19310}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19312}
export E2E_DIR E2E_API E2E_GW E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
: "${E2E_TEMPLATE:?set E2E_TEMPLATE to the 1x audit template}"
test -f "$E2E_TEMPLATE"
parent=$E2E_DIR
mkdir -p "$parent"
E2E_DIR=$(mktemp -d "$parent/ui.XXXXXX")
export E2E_DIR
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	dex_stop_all
	[ -z "${pid:-}" ] || kill "$pid" 2>/dev/null || true
	rm -rf "$E2E_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
cp "$E2E_TEMPLATE" "$E2E_DIR/decant.db"
sync
sleep 10
mirror=${E2E_MIRROR:-127.0.0.1:19313}
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$mirror" >"$E2E_DIR/osv.log" 2>&1 &
pid=$!
dex_start dex1 "${E2E_DEX1_PORT:-5632}" "$API/auth/dex1/callback" dev000:devs
providers=$(dex_provider dex1 '{"default_role":"developer"}' | jq -cs .)
export E2E_GATEWAY_URL=$GW
export E2E_PYPI=https://pypi.org/ E2E_MAVEN=https://repo.maven.apache.org/maven2/ E2E_NUGET=https://api.nuget.org/
scripts/slice-e2e/serve.sh -osv "http://$mirror" -providers "$providers"
for account in ci-api ci-data ci-dotnet ci-java ci-web; do
	api POST /service-accounts -d "{\"name\":\"$account\"}" > /dev/null
done
for role in viewer developer security_analyst policy_admin; do
	matrix_person "${role//_/-}" "$role"
done
matrix_person test-admin admin
matrix_person developer2 developer
matrix_person unassigned
for scenario in "$@"; do node "scripts/slice-e2e/$scenario"; done
