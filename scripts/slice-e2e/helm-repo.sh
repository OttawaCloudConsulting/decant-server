#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
E2E_DIR=$(mktemp -d "${TMPDIR:-/tmp}/decant-helm.XXXXXXXX")
E2E_GW=${E2E_GW:-127.0.0.1:19870}
E2E_API=${E2E_API:-127.0.0.1:19871}
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
export HELM_CONFIG_HOME="$E2E_DIR/helm" HELM_CACHE_HOME="$E2E_DIR/cache" GNUPGHOME="$E2E_DIR/keys"
cleanup() {
	if [ "$?" != 0 ] && [ -f "$E2E_DIR/serve.log" ]; then tail -30 "$E2E_DIR/serve.log" >&2; fi
	if [ -n "${pid:-}" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
	if [ -n "${upstream:-}" ]; then kill "$upstream" 2>/dev/null || true; wait "$upstream" || true; fi
	rm -rf "${E2E_DIR:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say "Publish a signed chart under an upstream subdirectory"
mkdir -p "$GNUPGHOME" "$E2E_DIR"/{demo,parent,public/stable,pulls}
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Decant Test <test@example.invalid>' rsa2048 sign 1d
gpg --export-secret-keys > "$E2E_DIR/secret.gpg"
gpg --export > "$E2E_DIR/public.gpg"
printf 'apiVersion: v2\nname: demo\nversion: 1.0.0\n' > "$E2E_DIR/demo/Chart.yaml"
repo=$E2E_DIR/public/stable
helm package "$E2E_DIR/demo" --sign --key 'Decant Test' --keyring "$E2E_DIR/secret.gpg" -d "$repo"
helm repo index "$repo"
python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$E2E_DIR/public" > "$E2E_DIR/upstream.log" 2>&1 &
upstream=$!
for _ in {1..100}; do
	port=$(sed -n 's/.* port \([0-9]*\) .*/\1/p' "$E2E_DIR/upstream.log")
	[ -n "$port" ] && break
	sleep 0.1
done
test -n "$port"

say "Start Decant with an indexed Helm repository"
jq -n --arg gw "$E2E_GW" --arg api "$E2E_API" --arg dir "$E2E_DIR" --arg up "http://127.0.0.1:$port/stable" '
	{listen:{gateway:$gw,api:$api}, gateway_url:("http://"+$gw), database:($dir+"/decant.db"),
	 blob_dir:($dir+"/blobs"), trivy_cache_dir:($dir+"/trivy"),
	 repositories:[{id:"charts",ecosystem:"helm",helm_mode:"index",upstream:$up}]}' > "$E2E_DIR/config.json"
go build -o "$E2E_DIR/decant" ./cmd/decant
bootstrap=$(openssl rand -hex 32)
DECANT_BOOTSTRAP_TOKEN=$bootstrap "$E2E_DIR/decant" serve -config "$E2E_DIR/config.json" 2>"$E2E_DIR/serve.log" &
pid=$!
for _ in {1..100}; do
	kill -0 "$pid"
	grep -q 'decant serving' "$E2E_DIR/serve.log" && break
	sleep 0.1
done
grep -q 'decant serving' "$E2E_DIR/serve.log"
admin=$(jq -n --arg password "$(openssl rand -hex 32)" '{name:"test-admin",password:$password}')
jq --arg token "$bootstrap" '.token=$token' <<<"$admin" | curl -fsS -d @- "$API/bootstrap" >/dev/null
curl -fsS -c "$E2E_DIR/cookies" -d "$admin" "$API/sign-in" >/dev/null
curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret > "$E2E_DIR/admin-token"
curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"pull","repositories":["charts"]}' "$API/me/tokens" |
	jq -er .secret > "$E2E_DIR/token-charts"

say "Discover, verify, render and use the chart as a dependency"
helm repo add charts "$GW/charts/" --username decant --password-stdin < "$E2E_DIR/token-charts"
helm repo update charts
helm search repo charts/demo -o json | jq -e '.[0].version == "1.0.0"'
helm pull charts/demo --verify --keyring "$E2E_DIR/public.gpg" -d "$E2E_DIR/pulls"
cmp "$repo/demo-1.0.0.tgz" "$E2E_DIR/pulls/demo-1.0.0.tgz"
helm template demo charts/demo --version 1.0.0
cat > "$E2E_DIR/parent/Chart.yaml" <<'EOF'
apiVersion: v2
name: parent
version: 1.0.0
dependencies:
  - name: demo
    version: 1.0.0
    repository: "@charts"
EOF
helm dependency update "$E2E_DIR/parent"
cmp "$repo/demo-1.0.0.tgz" "$E2E_DIR/parent/charts/demo-1.0.0.tgz"

say "Enforce a new rule on a cached pull and hide the version on refresh"
api POST /rules -d '{"target":{"ecosystem":"helm","name":{"kind":"exact","value":"demo"},"versions":{"exact":["1.0.0"]}},
	"scope":{"kind":"consumer","id":"test-admin"},"action":"block","reason":"Helm repository smoke test"}' >/dev/null
if HELM_CACHE_HOME="$E2E_DIR/fresh-cache" helm pull charts/demo --repository-cache "$E2E_DIR/cache/repository" --version 1.0.0 -d "$E2E_DIR"; then exit 1; fi
test ! -f "$E2E_DIR/demo-1.0.0.tgz"
test "$(db "select count(*) from audit_event where repo='charts' and kind='artifact_refused' and reason='rule_block' and enforced=1")" -gt 0
helm repo update charts
helm search repo charts/demo -o json | jq -e 'length == 0'
