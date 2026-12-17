#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
E2E_DIR=${E2E_DIR:-data/slice-e2e-explain}
export E2E_DIR
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
mirror=${E2E_MIRROR:-127.0.0.1:18184}
public=http://${E2E_API:?}
locks=scripts/slice-e2e/lockfiles
export E2E_PYPI=https://pypi.org/ E2E_MAVEN=https://repo.maven.apache.org/maven2/ E2E_NUGET=https://api.nuget.org/
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$mirror" > "$E2E_DIR/mirror.log" 2>&1 &
pid=$!
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	kill "$pid" 2>/dev/null || true
	[ -z "${OUT:-}" ] || rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
E2E_GATEWAY_URL=$GW scripts/slice-e2e/serve.sh -fresh -osv "http://$mirror" -providers '[]'
npm_setup
pip_setup
maven_setup
maven_settings ci-a
matrix_person dev developer
matrix_person other developer
check "Developer signs in" "$(matrix_sign_in dev)" 200
jar=$(matrix_jar dev)
check "gateway and sorted repositories" "$(curl -fsS -b "$jar" "$API/repositories" | jq -r '.gateway_url, .repositories[].id' | paste -sd' ' -)" "$GW $MREPO $REPO $NREPO $PREPO"
check "no policy access" "$(curl -sS -o /dev/null -w '%{http_code}' -b "$jar" "$API/rules")" 403
for who in dev other; do
	rule "{\"target\":{\"ecosystem\":\"npm\",\"name\":{\"kind\":\"exact\",\"value\":\"chalk\"},\"versions\":{\"all\":true}},\"scope\":{\"kind\":\"consumer\",\"id\":\"$who\"},\"action\":\"block\",\"reason\":\"only $who\"}"
done
check "only the deciding reason" "$(curl -fsS -b "$jar" "$API/explain?repository=$REPO&package=chalk&version=5.3.0&account=other" |
	jq -r '.rules == {(.decisions[0].rule): "only dev"}')" true

rm -rf "${NPMW:?}/cache" "$NPMW/project"
cp -R "$locks/left-pad" "$NPMW/project"
npmv ci-a ci
check "npm refused" "${status:?}" 1
id=$(grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" | head -1 | cut -d' ' -f3)
check "npm prints the request link" "$(grep -Fc "request ID $id, details at $public/requests/$id" "$OUT/npm.err")" 1
curl -fsS "$public/" > "$OUT/index"
check "request page" "$(curl -sS -o "$OUT/page" -w '%{http_code}' "$public/requests/$id")" 200
cmp "$OUT/index" "$OUT/page"
check "recorded refusal" "$(api GET "/requests/$id" | jq -r '.request_id, .events[].kind' | paste -sd' ' -)" "$id artifact_refused"
check "other consumers cannot read the request" "$(curl -sS -o /dev/null -w '%{http_code}' -b "$jar" "$API/requests/$id")" 404

refused() {
	local code rid credentials
	credentials="ci-a:$(token ci-a)"
	code=$(curl -sS -L -u "$credentials" -D "$OUT/headers" -o "$OUT/body" -w '%{http_code}' "$GW/$1")
	rid=$(awk 'tolower($1)=="x-request-id:" {id=$2} END {print id}' "$OUT/headers" | tr -d '\r')
	check "$1 refusal" "$code" 403
	[ -n "$rid" ]
	check "$1 link" "$(grep -Fc "details at $public/requests/$rid" "$OUT/body")" 1
}
refused "$PREPO/files/pyjokes/pyjokes-0.8.3-py3-none-any.whl"
refused "$MREPO/com/github/lalyos/jfiglet/0.0.9/jfiglet-0.0.9.pom"
refused "$NREPO/v3-flatcontainer/ardalis.guardclauses/1.0.1/ardalis.guardclauses.1.0.1.nupkg"
pipin ci-a download --no-deps -r "$PWD/$locks/pip-pyjokes/requirements.txt"
check "pip refusal ID" "$(grep -cE '403 .*\?decant-refused=malware-[0-9a-f]{32}' "$OUT/pip.err")" 1
api PUT /settings -d "$(api GET /settings | jq -c '.thresholds.maven = {block_at: "critical", warn_at: "medium"}')" > /dev/null
dir=$(mvn_project "$MVNW/project" com.github.lalyos:jfiglet:0.0.9)
mvnin ci-a "$MVNW/repo" "$dir" org.apache.maven.plugins:maven-dependency-plugin:3.11.0:list
check "Maven reports a refused POM" "$(grep -c 'jfiglet:pom:0.0.9 .*HTTP Status: 403$' "$OUT/mvn.out")" 1
say "Result: $fails failed checks"
[ "$fails" = 0 ]
