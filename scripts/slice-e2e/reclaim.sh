#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Run exclusively on the disposable restored host from the recovery rehearsal.
set -euo pipefail
# shellcheck source=scripts/slice-e2e/recovery.sh disable=SC1091
source "$(dirname "$0")/recovery.sh" reclaim

say "Check the restored pair with the upstream still offline"
go build -o "$work/inventory" ./scripts/cache-inventory
inventory() { "$work/inventory" -reclaim -db "$restored/decant.db" -blobs "$restored/blobs" "$@"; }
package_hash() {
	curl -fsS -H "Authorization: Bearer $(token ci)" "$GW/npm/sample/-/sample-1.0.0.tgz" | sha256sum | cut -d' ' -f1
}
start "$restored"
pull
pull "$second"
package=$(package_hash)
if inventory -apply invalid >"$work/live" 2>&1; then exit 1; fi
grep 'cannot lock blob directory' "$work/live"
mark=$(sql 'select max(rowid) from audit_event')
before=$(now)
stop
python3 - "$restored" "$work/inventory" "$layer" <<'PY'
import hashlib, json, sqlite3, subprocess, sys, time
from pathlib import Path
host = Path(sys.argv[1])
db = host / "decant.db"
root = host / "blobs"
cmd = [sys.argv[2], "-reclaim", "-db", db, "-blobs", root]

def sha(data):
    return hashlib.sha256(data).hexdigest()

def files():
    return {p: sha(p.read_bytes()) for p in host.rglob("*") if p.is_file() and "trivy" not in p.parts}

with sqlite3.connect(db.as_uri()+"?mode=ro&immutable=1", uri=True) as conn:
    refs = dict(conn.execute("SELECT blob,size FROM cache_artifact UNION SELECT blob,size FROM cache_metadata"))
    assert conn.execute("SELECT count(DISTINCT manifest) FROM cache_image_parent WHERE blob=?", (sys.argv[3],)).fetchone() == (2,)
conn.close()
for d, size in refs.items():
    data = (root/"sha256"/d[:2]/d).read_bytes()
    assert len(data) == size and sha(data) == d
(root/"staging"/"blob-partial").write_bytes(b"partial")
(root/"unrelated").write_bytes(b"keep")
original = files()
planted = {}
for data in (b"first planted orphan", b"second planted orphan"):
    d = sha(data)
    path = root/"sha256"/d[:2]/d
    with path.open("xb") as f:
        f.write(data)
    planted[d] = len(data)
before = files()
preview = json.loads(subprocess.check_output(cmd))
assert files() == before and preview["removed"] == preview["reclaimed_bytes"] == 0
assert {o["digest"]:o["bytes"] for o in preview["orphans"]} == planted
assert preview["reclaimable_bytes"] == sum(planted.values())
apply = cmd + ["-apply",preview["preview"]]
start = time.monotonic()
result = json.loads(subprocess.check_output(apply))
duration = time.monotonic() - start
assert result["removed"] == len(planted) and result["reclaimed_bytes"] == sum(planted.values())
assert files() == original
repeat = subprocess.run(apply, capture_output=True)
assert repeat.returncode and b"stale preview" in repeat.stderr
assert files() == original and not json.loads(subprocess.check_output(cmd))["orphans"]
print(f"PASS preview unchanged, reclaimed {sum(planted.values())} bytes in {duration:.3f}s, stale replay refused")
print(f"Preserved database, {len(refs)} catalog digests, staging and unrelated files")
PY
start "$restored"
ready=$(now)
awk -v a="$before" -v b="$ready" 'BEGIN{printf "downtime incl. fixture setup and checks %.3fs\n",b-a}'
install_sample
refusal
decisions "$mark"
[ "$(package_hash)" = "$package" ]
pull
pull "$second"
stop
echo "PASS: npm SHA-256 $package, two verified manifests with shared layer $layer, enforced refusal"
