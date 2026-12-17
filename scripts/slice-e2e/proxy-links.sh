#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/decant-proxy.XXXXXXXX")
export E2E_DIR=$work E2E_OSV_DB=$work/empty.db
export E2E_GW=127.0.0.1:18400 E2E_API=127.0.0.1:18401 E2E_DEBUG=127.0.0.1:18402
mirror=127.0.0.1:18403
up=127.0.0.1:18404
export E2E_GATEWAY_URL=https://127.0.0.1:18405/gateway
export E2E_PYPI=https://pypi.org/ E2E_NUGET=https://api.nuget.org/
unset E2E_MAVEN E2E_NUGET_PRIVATE E2E_PYPI_FILES E2E_DOTNET PIP_EXTRA_INDEX_URL PIP_TRUSTED_HOST
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"

pids=()
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o "$work/osv-mirror" ./scripts/osv-mirror
go build -o "$work/fakeupstream" ./cmd/fakeupstream
for eco in npm PyPI NuGet; do
	"$work/osv-mirror" build -fixtures-only -ecosystem "$eco" -out "$work/mirror"
done
"$work/osv-mirror" serve -dir "$work/mirror" -addr "$mirror" > "$work/mirror.log" &
pids+=("$!")
"$work/fakeupstream" -proxy https://registry.npmjs.org -addr "$up" -log "$work/npm.log" &
pids+=("$!")
: > "$E2E_OSV_DB"
scripts/slice-e2e/serve.sh -fresh -osv "http://$mirror" -upstream "http://$up" -limits '{"disabled":true}'
api PUT /settings -d "$(api GET /settings | jq '.thresholds.nuget = {block_at:"high",warn_at:"medium"}')" > /dev/null

cert=$work/cert.pem
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
	-keyout "$work/key.pem" -out "$cert" 2> "$work/openssl.log"
node --input-type=module > "$work/proxy.log" <<'JS' &
import http from 'node:http'
import https from 'node:https'
import {readFileSync} from 'node:fs'
const {E2E_DIR, E2E_GATEWAY_URL, E2E_GW} = process.env
const {port, hostname, pathname} = new URL(E2E_GATEWAY_URL)
const key = readFileSync(E2E_DIR + '/key.pem')
const cert = readFileSync(E2E_DIR + '/cert.pem')
https.createServer({key, cert}, (req, res) => {
	if (!req.url.startsWith(pathname + '/')) return res.writeHead(404).end()
	const headers = {...req.headers, host: E2E_GW, 'x-forwarded-proto': 'https'}
	const target = 'http://' + E2E_GW + req.url.slice(pathname.length)
	req.pipe(http.request(target, {headers, method: req.method}, response => {
		console.log(response.statusCode, req.url, response.headers['x-request-id'])
		response.pipe(res.writeHead(response.statusCode, response.headers))
	}))
}).listen(port, hostname, () => console.log('ready'))
JS
pids+=("$!")
for _ in {1..50}; do grep -q ready "$work/proxy.log" && break; sleep 0.1; done

base=$E2E_GATEWAY_URL
secret=$(token ci-a)
get() { curl -fsS --cacert "$cert" -u "ci-a:$secret" "$@"; }
curl -fsS --cacert "$cert" -H "Authorization: Bearer $secret" "$base/$REPO/is-number" > "$work/npm.json"
jq -r '.versions["7.0.0"].dist.tarball' "$work/npm.json"
jq -e --arg root "$base/$REPO/is-number/-/" '(.versions | length) > 0 and all(.versions[]; .dist.tarball | startswith($root))' "$work/npm.json"
get -H 'Accept: application/vnd.pypi.simple.v1+json' "$base/$PREPO/simple/six/" |
	jq -e --arg root "$base/$PREPO/files/six/" '(.files | length) > 0 and all(.files[]; .url | startswith($root))'
nuget=$base/$NREPO
get "$nuget/v3/index.json" |
	jq -er --arg root "$nuget" '[.resources[]."@id"] | sort |
		select(. == [$root+"/v3-flatcontainer/", $root+"/v3/vulnerabilities/index.json"])[]'
get "$nuget/v3/vulnerabilities/index.json" |
	jq -er --arg page "$nuget/v3/vulnerabilities/decant.json" 'map(."@id") | select(. == [$page])[]'

mkdir "$work/npm"
printf 'registry=%s/%s/\n//%s/%s/:_authToken=%s\ncafile=%s\n' "$base" "$REPO" "${base#https://}" "$REPO" "$secret" "$cert" > "$work/npmrc"
(cd "$work/npm" && NPM_CONFIG_USERCONFIG="$work/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
	npm install --cache "$work/cache" --no-audit --no-fund --ignore-scripts --fetch-retries=0 is-number@7.0.0)
jq -e '.version == "7.0.0"' "$work/npm/node_modules/is-number/package.json"
HOME=$work PIP_CONFIG_FILE=/dev/null PIP_INDEX_URL="https://ci-a:$secret@${base#https://}/$PREPO/simple/" \
	"${DECANT_PYTHON:-python3}" -I -m pip install --no-deps --no-cache-dir --disable-pip-version-check \
	--no-input --cert "$cert" --target "$work/pip" six==1.17.0
test -f "$work/pip/six.py"

OUT=$work
nuget_setup
nuget_config ci-a "$nuget/v3/index.json" ci-a
dir=$(nuget_project "$NUGW/restore" 'ByteSize:[2.1.1]')
SSL_CERT_FILE=$cert dotnetin ci-a "$dir"
test "${status:?}" = 0
test "$(restored "$dir" ByteSize)" = 2.1.1
grep -q 'NU1902:.*DECANT-TEST-0005' "$OUT/dotnet.out"

audited() {
	local path=$1 kind=$2 id
	id=$(awk -v path="/gateway/$path" '$1 == 200 && $2 == path {print $3}' "$work/proxy.log")
	test "$(db "select kind,repo,package,version from audit_event where request_id='$id' and consumer_id='ci-a'")" = "$kind|${path%%/*}|${3:-}|${4:-}"
	echo "$kind $id $base/$path"
}
audited "$REPO/is-number/-/is-number-7.0.0.tgz" artifact_served is-number 7.0.0
audited "$PREPO/files/six/six-1.17.0-py2.py3-none-any.whl" artifact_served six 1.17.0
audited "$NREPO/v3-flatcontainer/bytesize/2.1.1/bytesize.2.1.1.nupkg" artifact_served bytesize 2.1.1
audited "$NREPO/v3/vulnerabilities/decant.json" advisory_feed_served
