#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# TRIVY_CACHE_DIR=/path/to/populated/cache scripts/slice-e2e/findings-health.sh
set -euo pipefail
umask 077
E2E_DIR=$(mktemp -d "${TMPDIR:-/tmp}/decant-health.XXXXXXXX")
port=${E2E_HEALTH_PORT:-18800}
E2E_GW=127.0.0.1:$port
E2E_API=127.0.0.1:$((port+1))
E2E_DEBUG=127.0.0.1:$((port+2))
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
cleanup() {
	for child in "${server:-}" "${mirror:-}" "${registry:-}"; do
		if [[ -n $child ]]; then
			kill "$child" 2>/dev/null || true
			wait "$child" 2>/dev/null || true
		fi
	done
	rm -rf "${E2E_DIR:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

python3 - "$E2E_DIR" "$((port+3))" 2>"$E2E_DIR/registry.log" <<'PY' &
import hashlib, io, json, os, sys, tarfile, zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

root = Path(sys.argv[1])
npm = root / "mirror/npm"
npm.mkdir(parents=True)
with zipfile.ZipFile(npm / "all.zip", "w"):
    pass
(npm / "modified_id.csv").touch()
for path in npm.iterdir():
    os.utime(path, (1600000000, 1600000000))

files = {}
def add(kind, body):
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    media = "application/vnd.oci.image." + kind
    path = "manifests" if kind.startswith("manifest") else "blobs"
    files[f"/v2/team/tiny/{path}/{digest}"] = (media, body)
    return dict(mediaType=media, size=len(body), digest=digest)

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tar:
    tar.addfile(tarfile.TarInfo("version"))
layer = add("layer.v1.tar", buf.getvalue())
config = add("config.v1+json", json.dumps(dict(architecture="amd64", os="linux",
    rootfs=dict(type="layers", diff_ids=[layer["digest"]]))).encode())
manifest = add("manifest.v1+json", json.dumps(dict(schemaVersion=2, config=config,
    mediaType="application/vnd.oci.image.manifest.v1+json", layers=[layer])).encode())

class Registry(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in files:
            self.send_error(404)
            return
        media, body = files[self.path]
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

httpd = HTTPServer(("127.0.0.1", int(sys.argv[2])), Registry)
(root / "digest").write_text(manifest["digest"])
httpd.serve_forever()
PY
registry=$!
for _ in {1..100}; do [[ -s $E2E_DIR/digest ]] && break; sleep 0.1; done
digest=$(cat "$E2E_DIR/digest")
start_mirror() {
	python3 -m http.server "$((port+4))" --bind 127.0.0.1 --directory "$E2E_DIR/mirror" 2>/dev/null &
	mirror=$!
	for _ in {1..100}; do
		kill -0 "$mirror"
		curl -sf "$osv/npm/all.zip" >/dev/null && return
		sleep 0.1
	done
	return 1
}
osv=http://127.0.0.1:$((port+4))
start_mirror
cache=${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}/db
mkdir "$E2E_DIR/db"
cp "$cache/trivy.db" "$E2E_DIR/available.db"
jq -n --arg gw "$E2E_GW" --arg api "$E2E_API" --arg debug "$E2E_DEBUG" --arg dir "$E2E_DIR" \
	--arg osv "$osv" --arg up "http://127.0.0.1:$((port+3))" '
	{listen:{gateway:$gw,api:$api,debug:$debug},gateway_url:("http://"+$gw),database:($dir+"/decant.db"),
	blob_dir:($dir+"/blobs"),trivy_cache_dir:$dir,osv:{base_url:$osv,poll_interval:"1s"},
	repositories:[{id:"images",ecosystem:"oci",upstream:$up},{id:"packages",ecosystem:"npm",upstream:$up}]}' > "$E2E_DIR/config.json"
go build -o "$E2E_DIR/decant" ./cmd/decant
bootstrap=$(openssl rand -hex 32)
DECANT_BOOTSTRAP_TOKEN=$bootstrap "$E2E_DIR/decant" serve -config "$E2E_DIR/config.json" 2>"$E2E_DIR/serve.log" &
server=$!
for _ in {1..100}; do
	kill -0 "$server"
	grep -q 'decant serving' "$E2E_DIR/serve.log" && break
	sleep 0.1
done
admin=$(jq -n --arg password "$(openssl rand -hex 32)" '{name:"health-admin",password:$password}')
jq --arg token "$bootstrap" '.token=$token' <<<"$admin" | curl -fsS -d @- "$API/bootstrap" >/dev/null
curl -fsS -c "$E2E_DIR/cookies" -d "$admin" "$API/sign-in" >/dev/null
secret=$(curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"pull","repositories":["images"]}' "$API/me/tokens" | jq -er .secret)
service=$(curl -sS -D - -o /dev/null "$GW/v2/" | tr -d '\r' | sed -n 's/.*service="\([^"]*\)".*/\1/p')
bearer=$(curl -fsS -u "decant:$secret" -G "$GW/v2/token" --data-urlencode "service=$service" \
	--data-urlencode 'scope=repository:images/team/tiny:pull' | jq -er .token)
pull() {
	curl -fsS -H "Authorization: Bearer $bearer" "$GW/v2/images/team/tiny/manifests/$digest" > "$E2E_DIR/manifest"
	[[ sha256:$(openssl dgst -sha256 -r "$E2E_DIR/manifest" | cut -d' ' -f1) == "$digest" ]]
}
health() {
	local sample
	for _ in {1..240}; do
		sample=$(vars | jq -c .findings)
		if jq -e "$1" <<<"$sample" >/dev/null; then
			jq -e 'keys == ["npm","scan"]
				and (.npm | keys == ["available","data_age_seconds","failed_attempts","last_success_unix","max_data_age_seconds","stale"])
				and (.scan | keys - ["db_age_seconds","db_available","db_expired","db_next_update_unix",
					"failed_attempts","max_data_age_seconds","oldest_wait_seconds","pending_jobs"] == [])
				and (.scan.max_data_age_seconds | keys == ["helm","oci"])
				and all(.. | scalars; type=="number" or type=="boolean")' <<<"$sample" >/dev/null
			echo "$sample"
			return
		fi
		sleep 0.25
	done
	echo "Timed out waiting for $1" >&2
	return 1
}

say "The mirror serves an old snapshot, then stops. The scanner has no database."
health '.npm.available and .npm.stale and .npm.last_success_unix > 0 and .npm.data_age_seconds > .npm.max_data_age_seconds
	and .scan.db_available == false and .scan.pending_jobs == 0'
kill "$mirror"
wait "$mirror" || true
mirror=
pull
health '.npm.failed_attempts > 0 and .npm.stale and .scan.pending_jobs == 1 and .scan.oldest_wait_seconds >= 1'

say "Expired metadata with no database file causes a failed scan"
jq '.UpdatedAt=((now-172800)|todate) | .NextUpdate=((now-3600)|todate)' "$cache/metadata.json" > "$E2E_DIR/db/metadata.json"
pull
health '.scan.db_expired and .scan.db_available == false and .scan.db_next_update_unix < now
	and .scan.db_age_seconds > .scan.max_data_age_seconds.oci and .scan.failed_attempts > 0 and .scan.pending_jobs == 1'

say "The file is present but its revision has expired"
mv "$E2E_DIR/available.db" "$E2E_DIR/db/trivy.db"
health '.scan.db_available and .scan.db_expired and .scan.pending_jobs == 1'

say "Restore both inputs with a tighter policy limit than Trivy uses"
curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret > "$E2E_DIR/admin-token"
api GET /settings > "$E2E_DIR/settings"
jq '.max_data_age.oci="1ns"' "$E2E_DIR/settings" | api PUT /settings -d @- >/dev/null
touch "$E2E_DIR/mirror/npm/modified_id.csv"
start_mirror
cp "$cache/metadata.json" "$E2E_DIR/db/next"
mv "$E2E_DIR/db/next" "$E2E_DIR/db/metadata.json"
pull
health '.scan.db_available and .scan.db_expired == false and .scan.db_age_seconds > .scan.max_data_age_seconds.oci
	and .scan.max_data_age_seconds.oci == 1e-9 and .scan.pending_jobs == 0'

say "Restore normal policy and verify recovery"
api PUT /settings -d "@$E2E_DIR/settings" >/dev/null
health '.npm.available and .npm.stale == false and .npm.data_age_seconds < .npm.max_data_age_seconds
	and .scan.db_available and .scan.db_expired == false and .scan.db_next_update_unix > now
	and .scan.db_age_seconds < .scan.max_data_age_seconds.oci and .scan.pending_jobs == 0 and .scan.oldest_wait_seconds == 0'
[[ $(db 'SELECT count(*) FROM scan_image WHERE findings IS NOT NULL AND ready_at IS NULL') == 1 ]]
for origin in "$GW" "http://$E2E_API"; do
	curl -sS "$origin/debug/vars" > "$E2E_DIR/public"
	if grep -Eq '"(findings|findings_osv_sync_cycles|memstats)"' "$E2E_DIR/public"; then
		echo "$origin exposes diagnostics" >&2
		exit 1
	fi
done
echo "PASS. Scan result committed and neither public listener exposes debug metrics."
