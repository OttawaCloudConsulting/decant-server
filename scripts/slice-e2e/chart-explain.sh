#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
E2E_DIR=$(mktemp -d "${TMPDIR:-/tmp}/decant-chart.XXXXXXXX")
E2E_GW=${E2E_GW:-127.0.0.1:18600}
E2E_API=${E2E_API:-127.0.0.1:18601}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18602}
upstream=127.0.0.1:${E2E_REGISTRY_PORT:-18603}
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
cleanup() {
	if [ -n "${pid:-}" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	if [ -n "${container:-}" ]; then docker rm -f "$container" >/dev/null; fi
	if [ -n "${local_image:-}" ]; then docker image rm "$local_image" >/dev/null; fi
	rm -rf "${E2E_DIR:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
export DOCKER_CONFIG="$E2E_DIR/docker" HELM_CONFIG_HOME="$E2E_DIR/helm" HELM_CACHE_HOME="$E2E_DIR/cache"
export HELM_REGISTRY_CONFIG="$HELM_CONFIG_HOME/registry.json"
mkdir -p "$DOCKER_CONFIG" "$HELM_CONFIG_HOME" "$E2E_DIR/demo/templates" "$E2E_DIR/pulls" "$E2E_DIR/trivy"
cp -R "${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}/db" "$E2E_DIR/trivy/"
go build -o "$E2E_DIR/decant" ./cmd/decant

say "Publish a chart with a mutable image tag"
container=$(docker run --rm -d -p "$upstream:5000" registry:3)
for _ in {1..100}; do curl -sf "http://$upstream/v2/" >/dev/null && break; sleep 0.1; done
image=$upstream/team/tiny:v1
if docker image inspect "$image" >/dev/null 2>&1; then echo "Image $image exists" >&2; exit 1; fi
openssl rand -hex 16 > "$E2E_DIR/version"
tar -C "$E2E_DIR" -cf - version | docker image import - "$image"
local_image=$image
docker push "$image"
manifest=http://$upstream/v2/team/tiny/manifests/v1
curl -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
	"$manifest" > "$E2E_DIR/image"
jq -c . "$E2E_DIR/image" > "$E2E_DIR/next"
first=sha256:$(sha256sum "$E2E_DIR/image" | cut -d' ' -f1)
second=sha256:$(sha256sum "$E2E_DIR/next" | cut -d' ' -f1)
[ "$first" != "$second" ]
printf 'apiVersion: v2\nname: demo\nversion: 1.0.0\n' > "$E2E_DIR/demo/Chart.yaml"
printf 'kind: Pod\nspec:\n  containers:\n    - image: "%s"\n' "$image" > "$E2E_DIR/demo/templates/pod.yaml"
helm package "$E2E_DIR/demo" -d "$E2E_DIR"
helm push "$E2E_DIR/demo-1.0.0.tgz" "oci://$upstream/team" --plain-http

say "Start a disposable gateway with two developers"
jq -n --arg gw "$E2E_GW" --arg api "$E2E_API" --arg debug "$E2E_DEBUG" --arg dir "$E2E_DIR" --arg up "http://$upstream" '
	{listen:{gateway:$gw,api:$api,debug:$debug},gateway_url:("http://"+$gw),database:($dir+"/decant.db"),
	 blob_dir:($dir+"/blobs"),trivy_cache_dir:($dir+"/trivy"),repositories:[
	 {id:"images",ecosystem:"oci",upstream:$up},{id:"charts",ecosystem:"helm",upstream:$up}]}' > "$E2E_DIR/config.json"
bootstrap=$(openssl rand -hex 32)
DECANT_BOOTSTRAP_TOKEN=$bootstrap "$E2E_DIR/decant" serve -config "$E2E_DIR/config.json" 2>"$E2E_DIR/serve.log" &
pid=$!
for _ in {1..100}; do
	kill -0 "$pid"
	grep -q 'decant serving' "$E2E_DIR/serve.log" && break
	sleep 0.1
done
grep -q 'decant serving' "$E2E_DIR/serve.log"
admin=$(jq -n --arg password "$(openssl rand -hex 32)" '{name:"e2e-admin",password:$password}')
jq --arg token "$bootstrap" '.token=$token' <<<"$admin" | curl -fsS -d @- "$API/bootstrap" >/dev/null
curl -fsS -c "$E2E_DIR/admin" -d "$admin" "$API/sign-in" >/dev/null
curl -fsS -b "$E2E_DIR/admin" -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret > "$E2E_DIR/admin-token"
for user in alice bob; do
	matrix_person "$user" developer
	[ "$(matrix_sign_in "$user")" = 200 ]
done
owner() { curl -fsS -b "$(matrix_jar alice)" "$API/$1"; }
curl -fsS -b "$(matrix_jar alice)" -d '{"purpose":"pull","repositories":["charts","images"]}' "$API/me/tokens" |
	jq -er .secret | helm registry login "$E2E_GW" --plain-http -u decant --password-stdin
pull() { helm pull "oci://$E2E_GW/charts/team/demo" --version 1.0.0 --plain-http -d "$E2E_DIR/pulls"; }
latest() {
	db "SELECT request_id FROM audit_event WHERE repo='charts' AND consumer_id='alice' AND kind='artifact_$1'
	    AND json_extract(detail,'$.blob') IS NULL ORDER BY rowid DESC LIMIT 1"
}
wait_scan() {
	for _ in {1..240}; do
		if owner "explain?repository=images&package=team/tiny&version=$1" | jq -e '.decisions[0].data == "complete"' >/dev/null; then return; fi
		sleep 0.5
	done
	echo "Scan for $1 did not finish" >&2
	exit 1
}

say "Serve the chart, then move the tag and block the new image"
pull
cmp "$E2E_DIR/demo-1.0.0.tgz" "$E2E_DIR/pulls/demo-1.0.0.tgz"
served=$(latest served)
owner "requests/$served" > "$E2E_DIR/served"
wait_scan "$first"
api GET /settings | jq '.failure_mode.helm="fail_closed"' | api PUT /settings -d @- >/dev/null
jq -n --arg d "$second" '{target:{ecosystem:"oci",name:{kind:"exact",value:"team/tiny"},versions:{exact:[$d]}},
	scope:{kind:"consumer",id:"alice"},action:"block",reason:"test moved tag"}' | api POST /rules -d @- >/dev/null
curl -fsS -X PUT -H "Content-Type: $(jq -er .mediaType "$E2E_DIR/image")" --data-binary "@$E2E_DIR/next" "$manifest"
if pull; then echo "Moved tag should be refused" >&2; exit 1; fi
wait_scan "$second"
if pull; then echo "Image rule should still block the chart" >&2; exit 1; fi
refused=$(latest refused)
owner "requests/$refused" > "$E2E_DIR/refused"
jq -e --arg image "$image" '.events[0] | .decision.reason=="rule_block" and .detail.blocked_by==$image' "$E2E_DIR/refused" >/dev/null
query='explain?repository=charts&package=team/demo&version=1.0.0'

say "Explain both manifests using only recorded coverage"
registry_reads() { docker logs "$container" 2>&1 | grep -Ec '"(GET|HEAD) /v2/[^ ]* HTTP/'; }
before=$(registry_reads)
explain() {
	local id=$1 expected=$2 original=$3 key
	key=$(jq -er '.events[0].detail.coverage_digest' "$E2E_DIR/$original")
	[ "$(db "SELECT children FROM findings_coverage WHERE digest='$key'")" = "[\"$expected\"]" ]
	owner "$query&request_id=$id" | jq -e --slurpfile old "$E2E_DIR/$original" '
		.recorded == $old[0].events[0] and .decisions[0].digest == .recorded.detail.coverage_digest
		and .decisions[0].data=="complete" and .decisions[0].withhold==false' >/dev/null
	owner "requests/$id" | cmp - "$E2E_DIR/$original"
	echo "$original $id still names $expected. Current chart evaluation allows it."
}
explain "$served" "$first" served
explain "$refused" "$second" refused
for id in "$served" "$refused" unknown; do
	status=$(curl -sS -b "$(matrix_jar bob)" -o "$E2E_DIR/bob-$id" -w '%{http_code}' "$API/$query&account=alice&request_id=$id")
	[ "$status" = 404 ]
done
cmp "$E2E_DIR/bob-$served" "$E2E_DIR/bob-unknown"
cmp "$E2E_DIR/bob-$refused" "$E2E_DIR/bob-unknown"
echo "Both foreign IDs match the unknown 404 byte for byte."
owner "$query" | jq -e '.decisions[0] | .data=="unavailable" and .withhold' >/dev/null
mv "$E2E_DIR/trivy/db/metadata.json" "$E2E_DIR/metadata.json"
owner "$query&request_id=$served" | jq -e '.decisions[0] | .data=="stale" and .withhold' >/dev/null
owner "requests/$served" | cmp - "$E2E_DIR/served"
[ "$before" = "$(registry_reads)" ]
echo "Missing coverage and stale scans fail closed. No upstream requests during lookups."
