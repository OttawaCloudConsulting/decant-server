#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# See https://github.com/OttawaCloudConsulting/decant-docs/blob/main/docs/recovery.md. With no arguments, use only a disposable local fixture.
set -euo pipefail
umask 077

transfer() {
	python3 - "$@" <<'PY'
import fcntl, hashlib, json, shutil, sqlite3, sys, tempfile, time
from pathlib import Path

action, source, target = sys.argv[1:]
backup = action == "backup"
src = Path(source)
dst = Path(target)
if dst.is_symlink() or (dst.exists() and (not dst.is_dir() or any(dst.iterdir()))):
    sys.exit("Destination is occupied")
dst = dst.resolve()

def require_file(path):
    if path.is_symlink() or not path.is_file():
        sys.exit(f"Missing or unsafe file: {path}")
    return path

def copy_tree(root, dest):
    if root.is_symlink() or not root.is_dir():
        sys.exit(f"Missing or unsafe directory: {root}")
    dest.mkdir(parents=True)
    for item in root.iterdir():
        if item.is_dir():
            copy_tree(item, dest / item.name)
        else:
            shutil.copyfile(require_file(item), dest / item.name)

config = require_file(src if backup else src / "source.json")
settings = json.loads(config.read_bytes())
layout = {"database": "decant.db", "blob_dir": "blobs", "trivy_cache_dir": "trivy"}
if any(key.lower() in layout and key not in layout for key in settings):
    sys.exit("Use lower-case storage keys in the configuration")
paths = {}
for key, name in layout.items():
    if not settings.get(key):
        sys.exit(f"Missing {key}")
    paths[key] = Path(settings[key]) if backup else src / name
db = require_file(paths["database"])
blobs = paths["blob_dir"]
scanner = paths["trivy_cache_dir"] / "db"
for directory in ([blobs, scanner.parent] if backup else [src]):
    if dst.is_relative_to(directory.resolve()):
        sys.exit("Destination must be outside the input tree")
for name in ("trivy.db", "metadata.json"):
    if not require_file(scanner / name).stat().st_size:
        sys.exit(f"Empty scanner file: {name}")
if not backup:
    expected = json.loads(require_file(src / "sha256.json").read_bytes())

start = time.monotonic()
with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".recovery-") as tmp:
    stage = Path(tmp) / "data"
    stage.mkdir()
    with db.open("r+b" if backup else "rb") as handle:
        if backup:
            try:
                fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                sys.exit("Database in use. Stop Decant first.")
        with (stage / "decant.db").open("wb") as out:
            shutil.copyfileobj(handle, out, 1024 * 1024)
        for suffix in ("-wal", "-shm", "-journal"):
            side = db.with_name(db.name + suffix)
            if side.exists() or side.is_symlink():
                shutil.copyfile(require_file(side), stage / ("decant.db" + suffix))
        shutil.copyfile(config, stage / "source.json")
        copy_tree(blobs, stage / "blobs")
        copy_tree(scanner, stage / "trivy/db")
    copied = time.monotonic()
    hashes = {}
    size = 0
    for path in stage.rglob("*"):
        if path.is_file():
            size += path.stat().st_size
            with path.open("rb") as f:
                hashes[str(path.relative_to(stage))] = hashlib.file_digest(f, "sha256").hexdigest()
    if not backup and hashes != expected:
        sys.exit("Backup checksum mismatch")

    # SQLite can replay a journal or change side files on open. Check a private copy.
    for path in stage.glob("decant.db*"):
        shutil.copyfile(path, Path(tmp) / path.name)
    conn = sqlite3.connect(Path(tmp) / "decant.db")
    if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or conn.execute("PRAGMA foreign_key_check").fetchone():
        sys.exit("SQLite integrity check failed")
    count = 0
    for digest, length in conn.execute("SELECT blob,size FROM cache_metadata UNION SELECT blob,size FROM cache_artifact"):
        key = f"blobs/sha256/{digest[:2]}/{digest}"
        if hashes.get(key) != digest or (stage / key).stat().st_size != length:
            sys.exit(f"Missing or corrupt blob: {digest}")
        count += 1
    conn.close()
    if backup:
        (stage / "sha256.json").write_text(json.dumps(hashes, sort_keys=True))
    else:
        settings.update({key: str(dst / name) for key, name in layout.items()})
        (stage / "source.json").unlink()
        (stage / "config.json").write_text(json.dumps(settings, indent=2) + "\n")
    stage.rename(dst)
    print(f"{action} bytes={size} copy={copied-start:.3f}s verify={time.monotonic()-copied:.3f}s SQLite=ok blobs={count}")
PY
}

case "$#:${1:-}" in
	3:backup|3:restore) transfer "$@"; exit ;;
	0:) port=18500 ;;
	1:reclaim) port=19400 ;;
	*) echo "usage: $0 [backup CONFIG DEST | restore BACKUP DEST]" >&2; exit 2 ;;
esac

work=$(mktemp -d "$(realpath "${TMPDIR:-/tmp}")/decant-recovery.XXXXXXXX")
export E2E_DIR=$work
E2E_GW=127.0.0.1:$port
E2E_API=127.0.0.1:$((port+1))
origin_port=$((port+2))
# shellcheck source=scripts/slice-e2e/lib.sh disable=SC1091
source "$(dirname "$0")/lib.sh"
export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
pid=
origin=
cleanup() {
	for p in "$pid" "$origin"; do
		[ -n "$p" ] || continue
		kill "$p" 2>/dev/null || true
		wait "$p" 2>/dev/null || true
	done
	rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
trap 'echo "Rehearsal failed at line $LINENO" >&2' ERR

seed=$work/seed
say "Build a private host with a local npm, OSV and OCI origin"
mkdir -p "$seed/trivy"
cp -R "${TRIVY_CACHE_DIR:?set TRIVY_CACHE_DIR}/db" "$seed/trivy/"
go build -o "$work/decant" ./cmd/decant
python3 - "$work" "$origin_port" >"$work/upstream.log" 2>&1 <<'PY' &
import gzip, hashlib, io, json, sys, tarfile, zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

def archive(name, data):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        tar.addfile(entry, io.BytesIO(data))
    return buf.getvalue()

empty = io.BytesIO()
zipfile.ZipFile(empty, "w").close()
files = {"/osv/npm/all.zip": ("application/zip", empty.getvalue())}
versions = {}
for version in ("1.0.0", "2.0.0"):
    pkg = dict(name="sample", version=version)
    data = gzip.compress(archive("package/package.json", json.dumps(pkg).encode()), mtime=0)
    path = "/sample/-/sample-" + version + ".tgz"
    files[path] = ("application/octet-stream", data)
    pkg["dist"] = dict(shasum=hashlib.sha1(data).hexdigest(), tarball="https://registry.npmjs.org" + path)
    versions[version] = pkg
files["/sample"] = ("application/json", json.dumps({"name":"sample","dist-tags":{"latest":"1.0.0"},"versions":versions}).encode())

def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

def blob(media, data):
    files["/v2/tiny/blobs/" + digest(data)] = (media, data)
    return dict(mediaType=media, digest=digest(data), size=len(data))

layer = archive("version", b"recovery\n")
config = dict(os="linux", architecture="amd64", rootfs=dict(type="layers", diff_ids=[digest(layer)]))
media = "application/vnd.oci.image.manifest.v1+json"
manifest = json.dumps(dict(schemaVersion=2, mediaType=media,
    config=blob("application/vnd.oci.image.config.v1+json", json.dumps(config).encode()),
    layers=[blob("application/vnd.oci.image.layer.v1.tar+gzip", gzip.compress(layer, mtime=0))])).encode()
files["/v2/tiny/manifests/" + digest(manifest)] = (media, manifest)

second = json.dumps(dict(json.loads(manifest), annotations={"version":"2"})).encode()
files["/v2/tiny/manifests/" + digest(second)] = (media, second)
Path(sys.argv[1], "second").write_bytes(second)

class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in files:
            return self.send_error(404)
        kind, data = files[self.path]
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

server = HTTPServer(("127.0.0.1", int(sys.argv[2])), Origin)
Path(sys.argv[1], "manifest").write_bytes(manifest)
server.serve_forever()
PY
origin=$!
for _ in {1..100}; do [ -s "$work/manifest" ] && break; sleep .02; done
[ -s "$work/manifest" ]
kill -0 "$origin"

cat > "$seed/config.json" <<JSON
{
  "listen":{"gateway":"$E2E_GW","api":"$E2E_API"},
  "gateway_url":"$GW","public_url":"http://$E2E_API",
  "database":"decant.db","blob_dir":"blobs","trivy_cache_dir":"trivy",
  "oidc_providers":[{"id":"test","issuer":"http://127.0.0.1:$origin_port/issuer","client_id":"test","client_secret_env":"RECOVERY_CLIENT_SECRET"}],
  "osv":{"base_url":"http://127.0.0.1:$origin_port/osv"},
  "repositories":[
    {"id":"npm","ecosystem":"npm","upstream":"http://127.0.0.1:$origin_port"},
    {"id":"images","ecosystem":"oci","upstream":"http://127.0.0.1:$origin_port"}
  ]
}
JSON
export RECOVERY_CLIENT_SECRET
RECOVERY_CLIENT_SECRET=$(openssl rand -hex 32)

start() {
	host=$1
	: >"$work/server.log"
	(cd "$host" && exec "$work/decant" serve -config config.json) 2>"$work/server.log" &
	pid=$!
	for _ in {1..200}; do
		kill -0 "$pid"
		grep -q 'decant serving' "$work/server.log" && return
		sleep .02
	done
	return 1
}
stop() {
	kill "$pid"
	wait "$pid"
	pid=
}
sql() { sqlite3 -readonly -cmd '.timeout 5000' "$host/decant.db" "$1"; }
login() {
	curl -fsS -c "$work/cookies" -d "@$work/$1.json" "$API/sign-in" |
		jq -e '.roles == ["admin"]' >/dev/null
	curl -fsS -b "$work/cookies" -d '{"purpose":"api"}' "$API/me/tokens" | jq -er .secret > "$work/admin-token"
}
install_sample() {
	local project
	project=$(mktemp -d "$work/client.XXXXXXXX")
	(cd "$project" && HOME=$project NPM_CONFIG_USERCONFIG=$work/npmrc NPM_CONFIG_GLOBALCONFIG=/dev/null \
		npm install --cache "$project/cache" --fetch-retries=0 --ignore-scripts --no-audit --no-fund --no-save sample@1.0.0 >/dev/null)
	jq -e '.name=="sample" and .version=="1.0.0"' "$project/node_modules/sample/package.json" >/dev/null
}
refusal() {
	local code
	code=$(curl -sS -H "Authorization: Bearer $(token ci)" -o "$work/blocked" -w '%{http_code}' "$GW/npm/sample/-/sample-2.0.0.tgz")
	[ "$code" = 403 ]
	grep -q rule_block "$work/blocked"
}
pull() {
	local bearer part digest=${1:-$digest}
	bearer=$(curl -fsS -u "decant:$(token ci)" -G "$GW/v2/token" --data-urlencode "service=$E2E_GW" \
		--data-urlencode 'scope=repository:images/tiny:pull' | jq -er .token)
	for part in "manifests/$digest" "blobs/$config" "blobs/$layer"; do
		curl -fsS -H "Authorization: Bearer $bearer" "$GW/v2/images/tiny/$part" -o "$work/part"
		[ "$(sha256sum "$work/part" | cut -d' ' -f1)" = "${part##*:}" ]
	done
	echo "Verified image $digest and layer $layer"
}
decisions() {
	local mark=$1
	[ "$(sql "select count(*) from audit_event where rowid>$mark and consumer_id='ci' and package='sample'
		and kind='artifact_served' and version='1.0.0' and reason='no_findings'")" = 1 ]
	[ "$(sql "select count(*) from audit_event where rowid>$mark and consumer_id='ci' and package='sample'
		and kind='artifact_refused' and version='2.0.0' and enforced=1 and reason='rule_block' and rule_id='$rule_id'")" = 1 ]
	sql "select id, request_id, kind, version, reason, rule_id from audit_event
		where rowid>$mark and package='sample' and kind like 'artifact_%'"
}
reject() {
	local reason=$1
	shift
	if transfer "$@" >"$work/error" 2>&1 || ! grep -Fq "$reason" "$work/error"; then
		cat "$work/error" >&2
		exit 1
	fi
	echo "Rejected: $reason"
}

say "Seed two admins, a service account, an enforced rule and verified content"
export DECANT_BOOTSTRAP_TOKEN
DECANT_BOOTSTRAP_TOKEN=$(openssl rand -hex 32)
start "$seed"
for name in operator glass; do
	jq -n --arg name "$name" --arg password "$(openssl rand -hex 32)" '{name:$name,password:$password}' > "$work/$name.json"
done
jq '.token=env.DECANT_BOOTSTRAP_TOKEN' "$work/operator.json" | curl -fsS -d @- "$API/bootstrap" >/dev/null
unset DECANT_BOOTSTRAP_TOKEN
login operator
api POST /users -d '{"name":"glass"}' >/dev/null
api PATCH /users/glass -d '{"roles":["admin"],"break_glass":true}' >/dev/null
jq '{password}' "$work/glass.json" | api PUT /users/glass/password -d @- >/dev/null
api POST /service-accounts -d '{"name":"ci"}' >/dev/null
api POST /service-accounts/ci/tokens -d '{"repositories":["images","npm"]}' | jq -er .secret > "$work/token-ci"
printf 'registry=%s/npm/\n//%s/npm/:_authToken=%s\nupdate-notifier=false\n' "$GW" "$E2E_GW" "$(token ci)" > "$work/npmrc"
rule_id=$(api POST /rules -d '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"sample"},"versions":{"exact":["2.0.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"recovery test"}' | jq -er .id)
[ "$(sql "select loaded from osv_state where ecosystem='npm'")" = 1 ]
install_sample
refusal
digest=sha256:$(sha256sum "$work/manifest" | cut -d' ' -f1)
config=$(jq -er .config.digest "$work/manifest")
layer=$(jq -er '.layers[0].digest' "$work/manifest")
pull
if [ "${1:-}" = reclaim ]; then
	second=sha256:$(sha256sum "$work/second" | cut -d' ' -f1)
	pull "$second"
fi
for _ in {1..200}; do
	[ "$(sql "select count(*) from scan_image where digest='$digest' and findings is not null")" = 1 ] && break
	sleep .1
done
[ "$(sql "select count(*) from scan_image where digest='$digest' and findings is not null")" = 1 ]
decisions 0
say "Take the origin offline and check stopped-service backup and refusal cases"
kill "$origin"
wait "$origin" || true
origin=
(cd "$seed" && reject "Database in use" backup config.json "$work/rejected")
[ ! -e "$work/rejected" ]
stop
events='select id,request_id from audit_event order by rowid'
sql "$events" > "$work/events"
mark=$(sql 'select max(rowid) from audit_event')
python3 - "$seed/decant.db" <<'PY'
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA user_version=85")
os._exit(0)  # Leave a committed WAL and shared memory file for the offline copy.
PY

backup=$work/backup
restored=$work/restored
(cd "$seed" && transfer backup config.json "$backup")
reject "Destination is occupied" restore "$backup" "$seed"
mv "$backup/trivy/db/metadata.json" "$work/metadata"
reject "Missing or unsafe file" restore "$backup" "$restored"
mv "$work/metadata" "$backup/trivy/db/metadata.json"
echo ' ' >> "$backup/source.json"
reject "Backup checksum mismatch" restore "$backup" "$restored"
[ ! -e "$restored" ]
cp "$seed/config.json" "$backup/source.json"
for side in decant.db decant.db-wal decant.db-shm; do cmp "$seed/$side" "$backup/$side"; done
diff -qr "$seed/blobs" "$backup/blobs"
diff -qr "$seed/trivy/db" "$backup/trivy/db"
mv "$seed" "$work/offline"

say "Restore to an empty host and repeat the install, refusal and image pull"
mkdir "$restored"
before=$(now)
transfer restore "$backup" "$restored"
copied=$(now)
start "$restored"
ready=$(now)
install_sample
after=$(now)
awk -v a="$before" -v b="$copied" -v c="$ready" -v d="$after" \
	'BEGIN{printf "restore ready=%.3f install=%.3f start_to_install=%.3f total=%.3f\n", c-b,d-c,d-b,d-a}'
[ "$(sql 'PRAGMA user_version')" = 85 ]
sql "$events limit $(wc -l < "$work/events")" > "$work/retained"
cmp "$work/events" "$work/retained"
echo "Retained $(wc -l < "$work/events") audit ID and request ID pairs, including the original policy decisions"
login operator
api GET /rules | jq -e --arg id "$rule_id" '.rules | any(.id == $id and .action == "block")' >/dev/null
refusal
decisions "$mark"
pull
[ "$(sql "select count(*) from audit_event where rowid>$mark and repo='images' and kind='artifact_served'
	and version='$digest' and reason='no_findings'")" -gt 0 ]
say "Restrict local login on the restored copy and verify break-glass access"
api PUT /local-sign-in -d '{"mode":"break_glass_only"}' >/dev/null
[ "$(curl -sS -o /dev/null -w '%{http_code}' -d "@$work/operator.json" "$API/sign-in")" = 403 ]
login glass
[ "$(sql "select count(*) from audit_event where rowid>$mark and actor='glass' and kind='break_glass_used'")" = 1 ]
stop
echo "PASS: fresh npm install, enforced refusal, fresh registry token, verified image, admin and audited break-glass sign-in"
