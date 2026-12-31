#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
umask 077
E2E_DIR=$(mktemp -d "${TMPDIR:-/tmp}/decant-alerts.XXXXXXXX")
port=${E2E_ALERT_PORT:-19360}
E2E_GW=127.0.0.1:$port
E2E_API=127.0.0.1:$((port+1))
E2E_DEBUG=127.0.0.1:$((port+2))
up=http://127.0.0.1:$((port+3))
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
cleanup() {
	for child in "${monitor:-}" "${server:-}" "${fixture:-}"; do
		if [[ -n $child ]]; then
			kill "$child" 2>/dev/null || true
			wait "$child" 2>/dev/null || true
		fi
	done
	rm -rf "${E2E_DIR:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

python3 - "$E2E_DIR" "$((port+3))" 2>"$E2E_DIR/fixture.log" <<'PY' &
import hashlib, os, sys, zipfile
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

root = Path(sys.argv[1])
public = root / "public"
for ecosystem in ("npm", "Maven", "PyPI", "NuGet", "Go", "RubyGems", "crates.io", "Packagist"):
    feed = public / ecosystem
    feed.mkdir(parents=True)
    with zipfile.ZipFile(feed / "all.zip", "w"):
        pass
    (feed / "modified_id.csv").touch()
    for path in feed.iterdir():
        os.utime(path, (1600000000, 1600000000))

for file in ("config-amd64.json", "layer.tar.gz", "manifest-amd64.json"):
    body = (Path("internal/adapter/oci/testdata") / file).read_bytes()
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    folder = public / "v2/team/tiny" / ("manifests" if file.startswith("manifest") else "blobs")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / digest).write_bytes(body)

class Fixture(SimpleHTTPRequestHandler):
    def guess_type(self, path):
        if "/manifests/" in path:
            return "application/vnd.oci.image.manifest.v1+json"
        return super().guess_type(path)

    def do_POST(self):
        assert self.path == "/notify"
        with (root / "received").open("ab") as out:
            out.write(self.rfile.read(int(self.headers["Content-Length"])) + b"\n")
        self.send_response(204)
        self.end_headers()

os.chdir(public)
server = HTTPServer(("127.0.0.1", int(sys.argv[2])), Fixture)
(root / "digest").write_text(digest)
server.serve_forever()
PY
fixture=$!
cache=${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}/db
mkdir "$E2E_DIR/db"
cp "$cache/trivy.db" "$E2E_DIR/available.db"
go build -o "$E2E_DIR/decant" ./cmd/decant
digest=$(cat "$E2E_DIR/digest")
jq -n --arg gw "$E2E_GW" --arg api "$E2E_API" --arg debug "$E2E_DEBUG" --arg dir "$E2E_DIR" --arg up "$up" '
	{listen:{gateway:$gw,api:$api,debug:$debug},gateway_url:("http://"+$gw),database:($dir+"/decant.db"),
	blob_dir:($dir+"/blobs"),trivy_cache_dir:$dir,osv:{base_url:$up,poll_interval:"1s"},
	repositories: (["oci","npm","maven","pypi","nuget","go","rubygems","cargo","composer"] | map({id:.,ecosystem:.,upstream:$up}))}' > "$E2E_DIR/config.json"
bootstrap=$(openssl rand -hex 32)
DECANT_BOOTSTRAP_TOKEN=$bootstrap "$E2E_DIR/decant" serve -config "$E2E_DIR/config.json" 2>"$E2E_DIR/serve.log" &
server=$!
for _ in {1..100}; do
	kill -0 "$server"
	grep -q 'decant serving' "$E2E_DIR/serve.log" && break
	sleep 0.1
done
admin=$(jq -n --arg password "$(openssl rand -hex 32)" '{name:"alerts-admin",password:$password}')
jq --arg token "$bootstrap" '.token=$token' <<<"$admin" | curl -fsS -d @- "$API/bootstrap" >/dev/null
curl -fsS -c "$E2E_DIR/cookies" -d "$admin" "$API/sign-in" >/dev/null
curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret > "$E2E_DIR/admin-token"
secret=$(curl -fsS -b "$E2E_DIR/cookies" -d '{"purpose":"pull","repositories":["oci"]}' "$API/me/tokens" | jq -er .secret)
service=$(curl -sS -D - -o /dev/null "$GW/v2/" | tr -d '\r' | sed -n 's/.*service="\([^"]*\)".*/\1/p')
bearer=$(curl -fsS -u "decant:$secret" -G "$GW/v2/token" --data-urlencode "service=$service" \
	--data-urlencode 'scope=repository:oci/team/tiny:pull' | jq -er .token)
pull() {
	local code
	code=$(curl -sS -o "$E2E_DIR/body" -w '%{http_code}' -H "Authorization: Bearer $bearer" "$GW/v2/oci/team/tiny/manifests/$digest")
	[[ $code == "$1" ]]
	if [[ $code == 200 ]]; then cmp "$E2E_DIR/body" internal/adapter/oci/testdata/manifest-amd64.json; fi
}
mkfifo "$E2E_DIR/in" "$E2E_DIR/out"
python3 scripts/alerts.py --stall-seconds 1 < "$E2E_DIR/in" > "$E2E_DIR/out" &
monitor=$!
exec 3>"$E2E_DIR/in" 4<"$E2E_DIR/out"

sample() {
	local result changes got
	for _ in {1..200}; do
		result=$(vars | jq -c '{findings, gateway:{decisions:.gateway.decisions},
			identity:(.identity | {sign_in_limited,break_glass_sign_ins})}')
		if jq -e "${1:-true}" <<<"$result" >/dev/null; then
			echo "$result" >&3
			IFS= read -r changes <&4
			if [[ $changes != '[]' ]]; then
				curl --noproxy '*' -fsS -H 'Content-Type: application/json' -d "$changes" "$up/notify"
				echo "$result"
				echo "$changes" | tee -a "$E2E_DIR/sent"
			fi
			got=$(jq -er 'map(if keys == ["alert","status"] then .alert+"="+.status else error("unexpected label") end) | join(" ")' <<<"$changes")
			[[ $got == "${2:-}" ]] || { echo "Got [$got], expected [${2:-}]" >&2; exit 1; }
			return
		fi
		sleep 0.1
	done
	echo "Timed out waiting for $1" >&2
	return 1
}

resolve_after() {
	local i
	for ((i=0; i<$1; i++)); do sample; done
	sample true "$2=resolved"
	sample
}

events() {
	local n
	n=$(db "SELECT count(*) FROM audit_event WHERE $1")
	echo "$1 matched $n audit rows"
	[[ $n == "$2" ]]
}

say "Eight stale feeds and a missing scanner database"
sample '(.findings | [.cargo,.composer,.go,.maven,.npm,.nuget,.pypi,.rubygems] | all(.available and .stale)) and (.findings.scan.db_available | not)' \
	'stale_cargo=firing stale_composer=firing stale_go=firing stale_maven=firing stale_npm=firing stale_nuget=firing stale_pypi=firing stale_rubygems=firing stale_trivy=firing'
sample
for entry in npm:npm Maven:maven PyPI:pypi NuGet:nuget Go:go RubyGems:rubygems crates.io:cargo Packagist:composer; do
	feed=${entry%%:*}
	name=${entry#*:}
	touch "$E2E_DIR/public/$feed/modified_id.csv"
	sample ".findings.$name | .available and (.stale | not)" "stale_$name=resolved"
done

say "An audit write failure withholds the response and leaves counters unchanged"
db "CREATE TRIGGER fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT,'injected'); END"
pull 503
db 'DROP TRIGGER fail'
events "kind LIKE 'artifact_%'" 0
vars | jq -e '.gateway.decisions == {"enforced":{},"report_only":{}}' >/dev/null

say "A pending pull passes through and the queue stalls"
pull 200
events "kind='artifact_served' AND reason='pass_through_pending'" 1
sample '.gateway.decisions.enforced["allow.pass_through_pending"] == 1 and .findings.scan.pending_jobs == 1 and .findings.scan.oldest_wait_seconds >= 1' 'fail_open=firing stalled_queue=firing'
sample

say "Restore Trivy and drain the queue"
mv "$E2E_DIR/available.db" "$E2E_DIR/db/trivy.db"
cp "$cache/metadata.json" "$E2E_DIR/db/metadata.json"
sample '.findings.scan | .db_available and (.db_expired | not) and .pending_jobs == 0 and .oldest_wait_seconds == 0' 'stale_trivy=resolved stalled_queue=resolved'
resolve_after 2 fail_open

say "Trivy reaches NextUpdate while the revision meets the policy age limit"
jq '.UpdatedAt=((now-7200)|todate) | .NextUpdate=((now-3600)|todate)' "$cache/metadata.json" > "$E2E_DIR/db/next"
mv "$E2E_DIR/db/next" "$E2E_DIR/db/metadata.json"
sample '.findings.scan | .db_expired and .db_age_seconds < .max_data_age_seconds.oci' 'stale_trivy=firing'
sample
cp "$cache/metadata.json" "$E2E_DIR/db/next"
mv "$E2E_DIR/db/next" "$E2E_DIR/db/metadata.json"
sample '.findings.scan.db_expired | not' 'stale_trivy=resolved'

say "A stricter age limit makes the scan stale"
api GET /settings > "$E2E_DIR/settings"
jq '.max_data_age.oci="1ns"' "$E2E_DIR/settings" | api PUT /settings -d @- >/dev/null
pull 200
events "kind='artifact_served' AND reason='pass_through_stale'" 1
sample '.gateway.decisions.enforced["allow.pass_through_stale"] == 1 and .findings.scan.db_age_seconds > .findings.scan.max_data_age_seconds.oci' 'fail_open=firing stale_trivy=firing'
sample
api PUT /settings -d "@$E2E_DIR/settings" >/dev/null
pull 200
sample '.gateway.decisions.enforced["allow.no_findings"] >= 1 and .findings.scan.db_age_seconds < .findings.scan.max_data_age_seconds.oci' 'stale_trivy=resolved'
resolve_after 2 fail_open

say "Five report-only blocks serve bytes and five enforced blocks refuse them"
rule=$(jq -n --arg d "$digest" '{target:{ecosystem:"oci",name:{kind:"exact",value:"team/tiny"},versions:{exact:[$d]}},
	scope:{kind:"everyone"},action:"block"}' | api POST /rules -d @- | jq -er .id)
jq '.report_only.oci=true' "$E2E_DIR/settings" | api PUT /settings -d @- >/dev/null
for _ in {1..5}; do pull 200; done
events "kind='artifact_served' AND reason='rule_block' AND enforced=0" 5
sample '.gateway.decisions.report_only["block.rule_block"] == 5 and .gateway.decisions.enforced["block.rule_block"] == null'
api PUT /settings -d "@$E2E_DIR/settings" >/dev/null
for _ in {1..4}; do pull 403; done
sample '.gateway.decisions.enforced["block.rule_block"] == 4'
pull 403
events "kind='artifact_refused' AND reason='rule_block' AND enforced=1" 5
sample '.gateway.decisions.enforced["block.rule_block"] == 5' 'block_spike=firing'
api DELETE "/rules/$rule" >/dev/null
pull 200
resolve_after 3 block_spike

say "Break-glass sign-in, then a source limited after twenty failures"
api PATCH /users/alerts-admin -d '{"break_glass":true}' >/dev/null
curl -fsS -d "$admin" "$API/sign-in" >/dev/null
events "kind='break_glass_used'" 1
sample '.identity.break_glass_sign_ins == 1' 'break_glass=firing'
resolve_after 4 break_glass
for n in {1..21}; do
	code=$(curl -sS -w '%{http_code}' -o /dev/null -d '{"name":"unknown","password":"wrong"}' "$API/sign-in")
	if [[ $n == 21 ]]; then [[ $code == 429 ]]; else [[ $code == 401 ]]; fi
done
events "kind='sign_in_failed'" 20
sample '.identity.sign_in_limited == 1' 'login_failures=firing'
resolve_after 4 login_failures

vars | jq -e '.gateway.decisions == {
	enforced:{"allow.no_findings":2, "allow.pass_through_pending":1, "allow.pass_through_stale":1, "block.rule_block":5},
	report_only:{"block.rule_block":5}}' >/dev/null
cmp "$E2E_DIR/sent" "$E2E_DIR/received"

say "A missing npm reading must not hide a PyPI incident"
vars | jq -c '
    .findings = {npm:{available:false},pypi:{available:true,stale:false}} | .,
    (.findings.npm = null | .findings.pypi.stale = true),
    (.findings.npm = null)
' | python3 scripts/alerts.py | jq -se '. == [
    [{"alert":"stale_npm","status":"firing"}],
    [{"alert":"stale_pypi","status":"firing"}],
    [{"alert":"stale_pypi","status":"resolved"}]
]' >/dev/null
echo "PASS. The local receiver saw every incident fire and resolve once."
