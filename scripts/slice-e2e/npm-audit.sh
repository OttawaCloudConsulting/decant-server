#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC1091,SC2154 # lib.sh sets status and fails.
# Run npm audit and npm install against a disposable gateway, registry and OSV export.
# No public registry or existing database is needed.
export E2E_DIR=${E2E_DIR:-data/slice-e2e-npm-audit}
export E2E_GW=${E2E_GW:-127.0.0.1:19780}
export E2E_API=${E2E_API:-127.0.0.1:19781}
export E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19782}
export E2E_OSV_DB=$E2E_DIR/empty.db
upstream=${E2E_UPSTREAM:-127.0.0.1:19783}
mirror=${E2E_MIRROR:-127.0.0.1:19784}
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
OUT=$(mktemp -d)
export E2E_NPM=$OUT/npm
pids=()
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	rm -rf "$OUT"
}
trap cleanup EXIT

mkdir -p "$E2E_DIR"/{mirror/npm,registry,package}
: > "$E2E_OSV_DB"
stamp=$(date -u +%FT%TZ)
cat > "$E2E_DIR/DECANT-TEST-NPM.json" <<JSON
{"id":"DECANT-TEST-NPM","modified":"$stamp","published":"$stamp","summary":"Local npm audit fixture",
 "affected":[{"package":{"ecosystem":"npm","name":"is-number"},"versions":["7.0.0"]}],
 "database_specific":{"severity":"MODERATE"}}
JSON
python3 -m zipfile -c "$E2E_DIR/mirror/npm/all.zip" "$E2E_DIR/DECANT-TEST-NPM.json"
echo "$stamp,DECANT-TEST-NPM" > "$E2E_DIR/mirror/npm/modified_id.csv"

# Back the recorded packument with a local tarball for the install warning.
echo '{"name":"is-number","version":"7.0.0"}' > "$E2E_DIR/package/package.json"
tgz=$E2E_DIR/registry/is-number%2F-%2Fis-number-7.0.0.tgz
tar -czf "$tgz" -C "$E2E_DIR" package
integrity=sha512-$(openssl dgst -sha512 -binary "$tgz" | openssl base64 -A)
jq --arg hash "$integrity" '.versions["7.0.0"].dist.integrity = $hash' \
	internal/adapter/npm/testdata/full/is-number.json > "$E2E_DIR/registry/is-number"

go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/fakeupstream ./cmd/fakeupstream
bin/osv-mirror serve -dir "$E2E_DIR/mirror" -addr "$mirror" > "$E2E_DIR/mirror.log" 2>&1 &
pids+=($!)
bin/fakeupstream -dir "$E2E_DIR/registry" -addr "$upstream" > "$E2E_DIR/upstream.log" &
pids+=($!)
scripts/slice-e2e/serve.sh -fresh -osv "http://$mirror" -upstream "http://$upstream"
npm_setup

for project in left-pad is-number; do
	cp scripts/slice-e2e/lockfiles/"$project"/{package,package-lock}.json "$NPMW/project/"
	api POST "/check?repository=$REPO&format=package-lock&account=ci-a" \
		--data-binary @"$NPMW/project/package-lock.json" > "$OUT/check.json"
	check "$project check ran for ci-a with complete findings" \
		"$(jq -r '[.account, .versions[].decision.data] | join(" ")' "$OUT/check.json")" 'ci-a complete'
	npmv ci-a audit --json
	expected=0
	[ "$project" = is-number ] && expected=1
	check "$project audit exit status" "$status" "$expected"
	check "$project vulnerable packages" "$(jq '.metadata.vulnerabilities.total' "$OUT/npm.out")" "$expected"
	check "$project advisory IDs and versions agree with the signed-in check" \
		"$(jq -r '.vulnerabilities[].via[] | [.name, .range, .source] | @tsv' "$OUT/npm.out")" \
		"$(jq -r '.versions[] | select(.decision.effect == "warn") | [.package.name, .version, .decision.findings[].id] | @tsv' "$OUT/check.json")"
done
check "npm received the medium advisory" "$(jq -r '.vulnerabilities["is-number"].severity' "$OUT/npm.out")" moderate

rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"npm audit fixture"}'
cp scripts/slice-e2e/lockfiles/ci-load/{package,package-lock}.json "$NPMW/project/"
npmv ci-b audit --json
check "ci-load with ci-b's exception" "$status" 0
check "ci-b has no warnings" "$(jq '.metadata.vulnerabilities.total' "$OUT/npm.out")" 0
check "only npm's follow-up packument GETs can reach the registry" \
	"$(jq -s 'all(.method == "GET" and .path == "/is-number")' "$E2E_DIR/upstream.log")" true

install=$(mktemp -d "$NPMW/install.XXXXXX")
echo '{"name":"test-install","version":"1.0.0","private":true}' > "$install/package.json"
npmin "$install" ci-a install is-number@7.0.0 --ignore-scripts --no-fund --fetch-retries=0
check "install succeeds" "$status" 0
check "install still prints the deprecation warning" \
	"$(grep -cF 'deprecated is-number@7.0.0: decant warns: severity_medium (DECANT-TEST-NPM)' "$OUT/npm.err")" 1

echo "$fails failures"
[ "$fails" = 0 ]
