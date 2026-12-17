#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
E2E_DIR=$(mktemp -d "${TMPDIR:-/tmp}/decant-helm-exceptions.XXXXXXXX")
E2E_GW=${E2E_GW:-127.0.0.1:19100}
E2E_API=${E2E_API:-127.0.0.1:19101}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19102}
upstream=127.0.0.1:${E2E_REGISTRY_PORT:-19103}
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

say "Publish a chart and its image"
container=$(docker run --rm -d -p "$upstream:5000" registry:3)
for _ in {1..100}; do curl -sf "http://$upstream/v2/" >/dev/null && break; sleep 0.1; done
image=$upstream/team/tiny:v1
if docker image inspect "$image" >/dev/null 2>&1; then echo "Image $image exists" >&2; exit 1; fi
openssl rand -hex 16 > "$E2E_DIR/version"
tar -C "$E2E_DIR" -cf - version | docker image import - "$image"
local_image=$image
docker push "$image"
printf 'apiVersion: v2\nname: demo\nversion: 1.0.0\n' > "$E2E_DIR/demo/Chart.yaml"
printf 'kind: Pod\nspec:\n  containers:\n    - image: "%s"\n' "$image" > "$E2E_DIR/demo/templates/pod.yaml"
publish() {
	helm package "$E2E_DIR/demo" -d "$E2E_DIR"
	helm push "$E2E_DIR/demo-1.0.0.tgz" "oci://$upstream/team" --plain-http
}
publish

say "Start a disposable gateway with a developer and an analyst"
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
matrix_person alice developer
matrix_person bob security_analyst
export E2E_DIR E2E_API
for user in alice bob; do
	[ "$(matrix_sign_in "$user")" = 200 ]
	curl -fsS -b "$(matrix_jar "$user")" -d '{"purpose":"pull","repositories":["charts","images"]}' "$API/me/tokens" |
		jq -er .secret | HELM_REGISTRY_CONFIG="$E2E_DIR/$user.json" helm registry login "$E2E_GW" --plain-http -u decant --password-stdin
done
pull() {
	HELM_REGISTRY_CONFIG="$E2E_DIR/$1.json" helm pull "oci://$E2E_GW/charts/team/demo" --version 1.0.0 --plain-http -d "$E2E_DIR/pulls"
}
refused() {
	local mark
	mark=$(db 'SELECT max(rowid) FROM audit_event')
	if pull "$1"; then echo "Expected a refusal for $1" >&2; exit 1; fi
	refusal=$(db "SELECT request_id FROM audit_event WHERE rowid>$mark AND consumer_id='$1' AND repo='charts'
		AND kind='artifact_refused' AND json_extract(detail,'$.coverage_digest') IS NOT NULL ORDER BY rowid DESC LIMIT 1")
	[ -n "$refusal" ]
	api GET "/requests/$refusal" | jq -e --arg reason "$2" '.events[0].decision | .enforced and .reason==$reason' >/dev/null
}
rule() {
	jq -n --arg eco "$1" --arg name "$2" --arg action "$3" '
		{target:{ecosystem:$eco,name:{kind:"exact",value:$name},versions:{all:true}},
		 scope:{kind:"everyone"},action:$action,reason:"Release review"}' | api POST /rules -d @- | jq -er .id
}
ui() { node scripts/slice-e2e/ui-helm-exceptions.mjs "$1" "$refusal"; }

say "Wait for the real scan, then require review with Helm set to fail closed"
pull alice
served=$(db "SELECT request_id FROM audit_event WHERE repo='charts' AND kind='artifact_served'
	AND json_extract(detail,'$.blob') IS NULL ORDER BY rowid DESC LIMIT 1")
for _ in {1..240}; do
	state=$(api GET "/explain?account=alice&repository=charts&package=team/demo&version=1.0.0&request_id=$served" | jq -er '.decisions[0].data')
	[ "$state" = complete ] && break
	sleep 0.5
done
[ "$state" = complete ]
api GET /settings | jq '.failure_mode.helm="fail_closed"' | api PUT /settings -d @- >/dev/null
rule helm team/demo block >/dev/null
refused alice rule_block
say "Age the first refusal past retention and verify a newer pull cannot replace it"
old=$refusal
jq -n --arg id "$old" '{repository:"charts",package:"team/demo",versions:["1.0.0"],request_id:$id,reason:"Past retention"}' |
	curl -fsS -b "$(matrix_jar alice)" -d @- "$API/exceptions" | jq -e '.state=="requested"' >/dev/null
kill "$pid"
wait "$pid" || true
pid=
db "UPDATE audit_event SET at=at-40*86400000000000 WHERE request_id='$old'"
jq '.audit_retention={days:30,allow_unexported:true}' "$E2E_DIR/config.json" > "$E2E_DIR/pruned.json"
"$E2E_DIR/decant" serve -config "$E2E_DIR/pruned.json" 2>>"$E2E_DIR/serve.log" &
pid=$!
for _ in {1..100}; do
	kill -0 "$pid"
	if vars >/dev/null 2>&1 && [ "$(db "SELECT count(*) FROM audit_event WHERE request_id='$old'")" = 0 ]; then break; fi
	sleep 0.1
done
refused alice rule_block
node scripts/slice-e2e/ui-helm-exceptions.mjs pruned "$old"
ui request

say "A stale scan prevents approval. Restore freshness and approve as Bob."
mv "$E2E_DIR/trivy/db/metadata.json" "$E2E_DIR/metadata.json"
ui stale
mv "$E2E_DIR/metadata.json" "$E2E_DIR/trivy/db/metadata.json"
ui approve
rm -f "$E2E_DIR/pulls/demo-1.0.0.tgz"
pull alice
cmp "$E2E_DIR/demo-1.0.0.tgz" "$E2E_DIR/pulls/demo-1.0.0.tgz"
refused bob rule_block

say "An approved exception still respects hard chart blocks and independent image rules"
hard=$(rule helm team/demo block_hard)
refused alice rule_block_hard
api DELETE "/rules/$hard"
block=$(rule oci team/tiny block)
refused alice rule_block
api GET "/requests/$refusal" | jq -e --arg image "$image" '.events[0].detail.blocked_by==$image' >/dev/null
ui image
api DELETE "/rules/$block"

say "Replace the same chart version with an unresolved reference. The existing approval cannot waive fail-closed coverage."
echo 'image: "{{ .Values.image }}"' > "$E2E_DIR/demo/templates/pod.yaml"
publish
refused alice unverified_unavailable
ui incomplete
echo "Helm exception checks passed"
