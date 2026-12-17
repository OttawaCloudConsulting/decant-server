#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# TRIVY_CACHE_DIR=/path/to/trivy-cache scripts/slice-e2e/registry.sh
# Populate the cache first with trivy image --download-db-only. Docker must run locally.
set -euo pipefail
umask 077
E2E_DIR=$(mktemp -d "${TMPDIR:-/tmp}/decant-registry.XXXXXXXX")
E2E_GW=127.0.0.1:${E2E_REGISTRY_PORT:-19680}
E2E_API=127.0.0.1:${E2E_REGISTRY_API_PORT:-19681}
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
export DOCKER_CONFIG="$E2E_DIR/docker" HELM_CONFIG_HOME="$E2E_DIR/helm" HELM_CACHE_HOME="$E2E_DIR/cache"
export HELM_REGISTRY_CONFIG="$HELM_CONFIG_HOME/registry.json"
mkdir -p "$DOCKER_CONFIG" "$HELM_CONFIG_HOME" "$E2E_DIR/demo/templates" "$E2E_DIR/pulls"
trivy_cache=${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}
image=$E2E_GW/images/team/tiny
chart=oci://$E2E_GW/charts/team/demo
fails=0
cleanup() {
	if [ "$?" != 0 ] && [ -f "$E2E_DIR/serve.log" ]; then tail -30 "$E2E_DIR/serve.log" >&2; fi
	if [ -n "${pid:-}" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	if [ -n "${container:-}" ]; then docker rm -f "$container" >/dev/null || true; fi
	if [ -n "${upstream_image:-}" ]; then docker image rm "$upstream_image" >/dev/null 2>&1 || true; fi
	if [ -n "${pulling:-}" ]; then
		docker image rm "$image:v1" "$image@$digest" >/dev/null 2>&1 || true
	fi
	rm -rf "${E2E_DIR:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
[ -f "$trivy_cache/db/trivy.db" ] || { echo "No Trivy database in $trivy_cache" >&2; exit 1; }
if docker image inspect "$image:v1" >/dev/null 2>&1; then
	echo "Choose another E2E_REGISTRY_PORT. $image:v1 already exists." >&2
	exit 1
fi

say "Push one scratch image and a chart that names it to a disposable registry"
container=$(docker run --rm -d -p 127.0.0.1::5000 registry:3)
upstream=$(docker port "$container" 5000/tcp)
for _ in $(seq 1 100); do curl -sf "http://$upstream/v2/" >/dev/null && break; sleep 0.1; done
curl -fsS "http://$upstream/v2/" >/dev/null
openssl rand -hex 16 > "$E2E_DIR/version"
if docker image inspect "$upstream/team/tiny:v1" >/dev/null 2>&1; then
	echo "Refusing to replace $upstream/team/tiny:v1" >&2
	exit 1
fi
tar -C "$E2E_DIR" -cf - version | docker image import - "$upstream/team/tiny:v1"
upstream_image=$upstream/team/tiny:v1
docker push "$upstream_image"
docker image rm "$upstream_image" >/dev/null
upstream_image=
curl -fsS -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
	"http://$upstream/v2/team/tiny/manifests/v1" > "$E2E_DIR/manifest"
digest=sha256:$(openssl dgst -sha256 -r "$E2E_DIR/manifest" | cut -d' ' -f1)
layer=$(jq -er '.layers[0].digest' "$E2E_DIR/manifest")
publish_manifest() {
	curl -fsS -X PUT -H "Content-Type: $(jq -er .mediaType "$E2E_DIR/manifest")" \
		--data-binary "@$1" "http://$upstream/v2/team/tiny/manifests/$2"
}
publish_manifest "$E2E_DIR/manifest" alias
cat > "$E2E_DIR/demo/Chart.yaml" <<CHART
apiVersion: v2
name: demo
version: 1.0.0
CHART
cat > "$E2E_DIR/demo/templates/pod.yaml" <<POD
apiVersion: v1
kind: Pod
metadata:
  name: demo
spec:
  containers:
    - name: tiny
      image: "$upstream/team/tiny:v1"
POD
helm package "$E2E_DIR/demo" -d "$E2E_DIR"
helm push "$E2E_DIR/demo-1.0.0.tgz" "oci://$upstream/team" --plain-http

echo 'image: "{{ .Values.image }}"' > "$E2E_DIR/demo/templates/pod.yaml"
helm package "$E2E_DIR/demo" --version 1.0.1 -d "$E2E_DIR"
helm push "$E2E_DIR/demo-1.0.1.tgz" "oci://$upstream/team" --plain-http

rm "$E2E_DIR/demo/templates/pod.yaml"
helm package "$E2E_DIR/demo" --version 1.0.2 -d "$E2E_DIR"
helm push "$E2E_DIR/demo-1.0.2.tgz" "oci://$upstream/team" --plain-http

say "Start Decant and create two consumers"
jq -n --arg gw "$E2E_GW" --arg api "$E2E_API" --arg dir "$E2E_DIR" --arg cache "$trivy_cache" --arg up "http://$upstream" '
	{listen:{gateway:$gw, api:$api}, gateway_url:("http://"+$gw), database:($dir+"/decant.db"),
	 blob_dir:($dir+"/blobs"), trivy_cache_dir:$cache, repositories:[
	 {id:"images",ecosystem:"oci",upstream:$up}, {id:"charts",ecosystem:"helm",upstream:$up}]}' > "$E2E_DIR/config.json"
go build -o "$E2E_DIR/decant" ./cmd/decant
bootstrap=$(openssl rand -hex 32)
DECANT_BOOTSTRAP_TOKEN=$bootstrap "$E2E_DIR/decant" serve -config "$E2E_DIR/config.json" 2>"$E2E_DIR/serve.log" &
pid=$!
for _ in $(seq 1 100); do
	kill -0 "$pid"
	grep -q 'decant serving' "$E2E_DIR/serve.log" && break
	sleep 0.1
done
grep -q 'decant serving' "$E2E_DIR/serve.log"
admin=$(jq -n --arg password "$(openssl rand -hex 32)" '{name:"e2e-admin",password:$password}')
jq --arg token "$bootstrap" '.token=$token' <<<"$admin" | curl -fsS -d @- "$API/bootstrap" >/dev/null
curl -fsS -c "$E2E_DIR/cookies" -d "$admin" "$API/sign-in" >/dev/null
curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret > "$E2E_DIR/admin-token"
for account in ci-a ci-b; do
	api POST /service-accounts -d "{\"name\":\"$account\"}" >/dev/null
	api POST "/service-accounts/$account/tokens" -d '{"repositories":["images","charts"]}' | jq -er .secret > "$E2E_DIR/token-$account"
done
login() {
	docker login "$E2E_GW" -u decant --password-stdin < "$E2E_DIR/token-$1"
	helm registry login "$E2E_GW" --plain-http -u decant --password-stdin < "$E2E_DIR/token-$1"
}
pull_chart() {
	rm -f "$E2E_DIR/pulls/demo-1.0.0.tgz"
	helm pull "$chart" --version 1.0.0 --plain-http -d "$E2E_DIR/pulls"
	cmp "$E2E_DIR/demo-1.0.0.tgz" "$E2E_DIR/pulls/demo-1.0.0.tgz"
}
block() {
	jq -n --arg eco "$1" --arg name "$2" --arg version "$3" '
		{target:{ecosystem:$eco,name:{kind:"exact",value:$name},versions:{exact:[$version]}},
		 scope:{kind:"consumer",id:"ci-a"}, action:"block",reason:"registry smoke test"}' |
		api POST /rules -d @- | jq -er .id
}
refused() {
	local mark
	mark=$(db 'select max(rowid) from audit_event')
	local repo=$1
	shift
	if "$@"; then echo "Unexpected pull success: $*" >&2; return 1; fi
	check "$repo refusal was enforced and audited for ci-a" \
		"$(db "select exists(select 1 from audit_event where rowid > $mark and repo='$repo' and consumer_id='ci-a' and kind='artifact_refused' and enforced=1 and effect=3 and request_id<>'')")" 1
}

say "Fail closed until the scanner has verified the image"
login ci-a
api GET /settings | jq '.failure_mode.oci="fail_closed"' | api PUT /settings -d @- >/dev/null
service=$(curl -sS -D - -o /dev/null "$GW/v2/" | tr -d '\r' | sed -n 's/.*service="\([^"]*\)".*/\1/p')
bearer=$(curl -fsS -u "decant:$(token ci-a)" -G "$GW/v2/token" --data-urlencode "service=$service" \
	--data-urlencode 'scope=repository:images/team/tiny:pull' | jq -er '.token // .access_token')
registry_status() {
	curl -sS -w '%{http_code}' -o "$E2E_DIR/response" -H "Authorization: Bearer $bearer" "$GW/v2/images/team/tiny/$1"
}
check "blob without admitted manifest is denied" "$(registry_status "blobs/$layer")" 403
start=$(now)
status=$(registry_status manifests/v1)
case "$status" in 403|503) ;; *) echo "Expected pending decision, got HTTP $status" >&2; exit 1 ;; esac
check "first request is pending" "$(db "select reason from audit_event where repo='images' and version='$digest' order by rowid desc limit 1")" unverified_pending
for _ in $(seq 1 240); do
	state=$(api GET /explain -G --data-urlencode 'repository=images' --data-urlencode 'package=team/tiny' \
		--data-urlencode "version=$digest" --data-urlencode 'account=ci-a' | jq -er '.decisions[0].data')
	[ "$state" = complete ] && break
	sleep 0.5
done
check "the scanner finished without an admitted pull" "$state" complete
echo "Time to a complete scan: $(awk -v a="$start" -v b="$(now)" 'BEGIN{print b-a}') s"

say "Admit both clients, then block only ci-a on the cached image"
pulling=1
time docker pull "$image:v1"
docker image rm "$image:v1" >/dev/null
time docker pull "$image@$digest"
check "admitted layer" "$(registry_status "blobs/$layer")" 200
check "verified layer bytes" "sha256:$(openssl dgst -sha256 -r "$E2E_DIR/response" | cut -d' ' -f1)" "$layer"
time pull_chart
rule_id=$(block oci team/tiny "$digest")
refused images docker pull "$image:v1"
check "another tag cannot bypass the digest rule" "$(registry_status manifests/alias)" 403
check "direct manifest digest cannot bypass the rule" "$(registry_status "manifests/$digest")" 403
check "recheck the cached layer after blocking its parent" "$(registry_status "blobs/$layer")" 403
refused charts helm pull "$chart" --version 1.0.0 --plain-http -d "$E2E_DIR/pulls"
api GET /settings | jq '.report_only.charts=true' | api PUT /settings -d @- >/dev/null
pull_chart
check "report-only chart records the image block without enforcing it" "$(db "select exists(select 1 from audit_event where repo='charts' and consumer_id='ci-a' and kind='artifact_served' and effect=3 and enforced=0 and reason='rule_block')")" 1
api GET /settings | jq '.report_only.charts=false' | api PUT /settings -d @- >/dev/null
login ci-b
docker pull "$image:v1"
time pull_chart
check "ci-b's allowed image pull records its digest" "$(db "select exists(select 1 from audit_event where repo='images' and consumer_id='ci-b' and kind='artifact_served' and version='$digest')")" 1
if [ "${E2E_REGISTRY_UI:-0}" = 1 ]; then
	# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
	source "$(dirname "$0")/role-matrix.sh"
	matrix_person test-admin admin
	matrix_person developer developer
	check "developer signs in" "$(matrix_sign_in developer)" 200
	curl -fsS -b "$(matrix_jar developer)" -d '{"purpose":"pull","repositories":["images","charts"]}' \
		"$API/me/tokens" | jq -er .secret > "$E2E_DIR/token-developer"
	login developer
	docker pull "$image:v1"
	pull_chart
	check "personal pull records the developer" "$(db "select exists(select 1 from audit_event where repo='images' and consumer_id='developer' and kind='artifact_served' and version='$digest')")" 1
	export E2E_DIR E2E_API E2E_GW E2E_IMAGE_DIGEST=$digest
	node "$(dirname "$0")/ui-registry.mjs"
fi
api DELETE "/rules/$rule_id"

say "Block the chart directly without blocking its image"
login ci-a
block helm team/demo 1.0.0 >/dev/null
refused charts helm pull "$chart" --version 1.0.0 --plain-http -d "$E2E_DIR/pulls"
docker pull "$image:v1"
say "Apply the chart failure mode to unresolved templates"
helm pull "$chart" --version 1.0.1 --plain-http -d "$E2E_DIR/pulls"
check "incomplete chart is passed through visibly" "$(db "select reason from audit_event where repo='charts' and version='1.0.1' order by rowid desc limit 1")" pass_through_unavailable
api GET /settings | jq '.failure_mode.helm="fail_closed"' | api PUT /settings -d @- >/dev/null
refused charts helm pull "$chart" --version 1.0.1 --plain-http -d "$E2E_DIR/pulls"
say "Move a tag and check that the original refusal keeps its digest"
original=$(db "select request_id from audit_event where repo='images' and consumer_id='ci-a' and version='$digest' and reason='rule_block' and json_extract(detail,'$.reference')='v1' limit 1")
jq -c . "$E2E_DIR/manifest" > "$E2E_DIR/next"
next=sha256:$(openssl dgst -sha256 -r "$E2E_DIR/next" | cut -d' ' -f1)
[ "$next" != "$digest" ]
publish_manifest "$E2E_DIR/next" v1
registry_status manifests/v1 >/dev/null
check "moved tag resolves to a new digest" "$(db "select version from audit_event where repo='images' and consumer_id='ci-a' order by rowid desc limit 1")" "$next"
check "earlier refusal retains its digest" "$(api GET "/requests/$original" | jq -er '.events[0].detail.digest')" "$digest"
say "Fetch an admitted chart archive after its registry goes offline"
chart_token=$(curl -fsS -u "decant:$(token ci-a)" -G "$GW/v2/token" --data-urlencode "service=$service" \
	--data-urlencode 'scope=repository:charts/team/demo:pull' | jq -er '.token')
chart_url=$GW/v2/charts/team/demo
chart_layer=$(curl -fsS -H "Authorization: Bearer $chart_token" "$chart_url/manifests/1.0.2" | jq -er '.layers[0].digest')
docker stop "$container" >/dev/null
container=
curl -fsS -H "Authorization: Bearer $chart_token" "$chart_url/blobs/$chart_layer" -o "$E2E_DIR/offline.tgz"
cmp "$E2E_DIR/demo-1.0.2.tgz" "$E2E_DIR/offline.tgz"
say "Result: $fails failed checks"
[ "$fails" = 0 ]
