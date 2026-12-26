#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC1091
# ui-add-rule.sh checks Add Rule in Chrome on a new database with a local npm registry. It needs
# no network. E2E_CHROME names another browser binary, and E2E_SHOTS a directory for screenshots.
set -euo pipefail
umask 077
export E2E_API=${E2E_API:-127.0.0.1:19401} E2E_GW=${E2E_GW:-127.0.0.1:19400} E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19402}
upstream=${E2E_UPSTREAM:-127.0.0.1:19403}
E2E_DIR=$(mktemp -d)
export E2E_DIR
source scripts/slice-e2e/lib.sh
source scripts/slice-e2e/role-matrix.sh

cleanup() {
	scripts/slice-e2e/serve.sh -stop
	if [[ -n ${pid:-} ]]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
	fi
	rm -rf -- "$E2E_DIR"
}
trap cleanup EXIT

mkdir "$E2E_DIR"/{registry,package}
cp internal/adapter/npm/testdata/full/is-number.json "$E2E_DIR/registry/is-number"
for version in 6.0.0 7.0.0; do
	jq -n --arg version "$version" '{name: "is-number", version: $version}' > "$E2E_DIR/package/package.json"
	tgz=$E2E_DIR/registry/is-number%2F-%2Fis-number-$version.tgz
	tar -czf "$tgz" -C "$E2E_DIR" package
	integrity=sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)
	jq --arg version "$version" --arg hash "$integrity" '.versions[$version].dist.integrity = $hash' \
		"$E2E_DIR/registry/is-number" > "$E2E_DIR/metadata"
	mv "$E2E_DIR/metadata" "$E2E_DIR/registry/is-number"
done
go build -o bin/fakeupstream ./cmd/fakeupstream
bin/fakeupstream -dir "$E2E_DIR/registry" -addr "$upstream" > "$E2E_DIR/upstream.log" &
pid=$!
touch "$E2E_DIR/decant.db"
scripts/slice-e2e/serve.sh -nowait -osv http://127.0.0.1:19404 -upstream "http://$upstream"
matrix_person viewer viewer
matrix_person developer developer
matrix_person security-analyst security_analyst
matrix_person policy-admin policy_admin
matrix_person test-admin admin
node scripts/slice-e2e/ui-add-rule.mjs
