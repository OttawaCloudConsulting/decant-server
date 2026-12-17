#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# pip-artifact.sh runs the P18 live scenarios A to E with pip 26.2.1 and prints a transcript, then
# scenario F's artifact half: artifact.sh against a decant that serves PyPI too. It starts its
# own processes and stops them on exit: osv-mirror serving data/osv-mirror, one fakeupstream
# proxying pypi.org for the index, a second proxying files.pythonhosted.org for the files, and
# decant serve (serve.sh -fresh) with npm-public and pypi-public. decant's first PyPI OSV poll
# reads the mirror and so takes in MAL-DECANT-TEST-0002, which covers every pyjokes version.
# Each scenario starts from reset.sh -cache: no rules, default settings, an empty gateway cache,
# and pip with no cache.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/pip-artifact.sh
#
# The mirror needs go run ./scripts/osv-mirror build for npm and for -ecosystem PyPI.
# E2E_PYPI_UP, E2E_FILES_UP and E2E_MIRROR move the two fakeupstreams and the mirror.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
PUP=${E2E_PYPI_UP:-127.0.0.1:18185}
FUP=${E2E_FILES_UP:-127.0.0.1:18186}
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
LOCKS=scripts/slice-e2e/lockfiles
for e in npm PyPI; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done
pip_setup

mirror_pid="" files_pid="" index_pid=""
stop_mirror() { [ -z "$mirror_pid" ] || { kill "$mirror_pid" 2>/dev/null || true; wait "$mirror_pid" 2>/dev/null || true; mirror_pid=""; }; }
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	stop_mirror
	for p in $files_pid $index_pid; do kill "$p" 2>/dev/null || true; done
	rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
started() {
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/$1.err" && return; sleep 0.1; done
	echo "fakeupstream $1 did not start" >&2
	exit 1
}
bin/fakeupstream -proxy https://pypi.org -addr "$PUP" -log "$E2E_DIR/pypi-index.log" 2> "$E2E_DIR/pypi-index.err" &
index_pid=$!
started pypi-index
files() {
	[ -z "$files_pid" ] || { kill "$files_pid"; wait "$files_pid" 2>/dev/null || true; }
	bin/fakeupstream -proxy https://files.pythonhosted.org -addr "$FUP" -log "$E2E_DIR/pypi-files.log" "$@" 2> "$E2E_DIR/pypi-files.err" &
	files_pid=$!
	started pypi-files
}
files
export E2E_PYPI=http://$PUP/ E2E_PYPI_FILES=http://$FUP/packages/
scripts/slice-e2e/serve.sh -stop
scripts/slice-e2e/serve.sh -fresh -osv "http://$MIRROR"

begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	logged=$(wc -l < "$E2E_DIR/pypi-files.log")
}
events() {
	echo "\$ sqlite3 decant.db \"select request_id, kind, consumer_id, package, version, effect, reason, finding_ids from audit_event where kind like 'artifact%' and rowid > \$mark\""
	db "select request_id, kind, consumer_id, package, version, effect, reason, coalesce(finding_ids, '') from audit_event where kind like 'artifact%' and rowid > $mark"
}
count_events() { db "select count(*) from audit_event where rowid > $mark and kind = '$1'"; }
fetched() { tail -n +$((logged + 1)) "$E2E_DIR/pypi-files.log" | jq -r .path | grep -c -- "$1\$" || true; }
blobs() { find "$E2E_DIR/blobs/sha256" -type f | sort; }
starts_zip() { [ "$(head -c 4 "$OUT/body" | xxd -p)" = 504b0304 ]; }
saved() { find "$PIPW/run" -type f -name '*.whl' -exec basename {} \; | sort | paste -sd, -; }

say "Setup: $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2) on Python $("$DECANT_PYTHON" -I -c 'import platform; print(platform.python_version())'), fakeupstreams on $PUP (pypi.org) and $FUP (files.pythonhosted.org), OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -); MAL-DECANT-TEST-0002: $(db "select count(*) from osv_affected where advisory_id = 'MAL-DECANT-TEST-0002' and package = 'pyjokes'") row for pyjokes"

begin "A. Never-seen version"
echo "lockfile: $(grep -v '^#' "$LOCKS/pip-pyjokes/requirements.txt")"
pipin ci-a download --no-deps -r "$PWD/$LOCKS/pip-pyjokes/requirements.txt"
wheel=$GW/$PREPO/files/pyjokes/pyjokes-0.8.3-py3-none-any.whl
id=$(grep -oE "decant-refused=malware-[0-9a-f]{32}" "$OUT/pip.err" | head -1 | cut -d- -f3)
check "pip download exits non-zero" "$([ "$status" != 0 ] && echo yes)" yes
check "pip prints the refusal and the request ID" "$(grep -cE "403 Client Error: Forbidden for url: $wheel\?decant-refused=malware-[0-9a-f]{32}( |$)" "$OUT/pip.err")" 1
check "no wheel saved" "$(saved)" ""
check "upstream never sent pyjokes-0.8.3-py3-none-any.whl" "$(fetched /pyjokes-0.8.3-py3-none-any.whl)" 0
check "two artifact_refused rows, the 302 and the 403" "$(count_events artifact_refused)" 2
check "both name the malware record" "$(db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_refused' and reason = 'malware' and finding_ids = '[\"MAL-DECANT-TEST-0002\"]'")" 2
check "the first carries the request ID pip printed" "$(db "select count(*) from audit_event where request_id = '$id' and kind = 'artifact_refused'")" 1
events
echo "Every version hidden: pip download pyjokes in an empty directory"
pipin ci-a download --no-deps pyjokes
check "pip download pyjokes exits non-zero" "$([ "$status" != 0 ] && echo yes)" yes
check "pip finds no version" "$(grep -c 'Could not find a version that satisfies the requirement pyjokes (from versions: none)' "$OUT/pip.err")" 1
check "no file request reached upstream" "$(fetched pyjokes)" 0

begin "B. Corrupt file"
files -corrupt six-1.16.0-py2.py3-none-any.whl
echo "files fakeupstream restarted with -corrupt six-1.16.0-py2.py3-none-any.whl"
pget ci-a simple/six/ > /dev/null
echo "Simple page and JSON API document cached: HTTP $code"
before_blobs=$(blobs)
before_mismatch=$(vars | jq .gateway.integrity_mismatches)
pget ci-a files/six/six-1.16.0-py2.py3-none-any.whl
check "status" "$code" 502
check "body under 1 KB" "$((size < 1024))" 1
check "body does not start with PK\\x03\\x04" "$(starts_zip && echo zip || echo none)" none
check "body quotes the request ID" "$(grep -c "$rid" "$OUT/body")" 1
check "upstream served the corrupted file" "$(tail -n +$((logged + 1)) "$E2E_DIR/pypi-files.log" | jq -r 'select(.corrupted) | .path' | xargs -n1 basename)" six-1.16.0-py2.py3-none-any.whl
check "blob directory unchanged" "$(blobs)" "$before_blobs"
check "no cache_artifact row" "$(db "select count(*) from cache_artifact")" 0
check "audit_event records integrity_mismatch" "$(db "select kind || ' ' || reason from audit_event where request_id = '$rid'")" "artifact_refused integrity_mismatch"
check "gateway.integrity_mismatches rose by one" "$(($(vars | jq .gateway.integrity_mismatches) - before_mismatch))" 1
events
echo "pip download of the same file"
mark=$(db "select coalesce(max(rowid), 0) from audit_event")
pipin ci-a download --no-deps "six @ $GW/$PREPO/files/six/six-1.16.0-py2.py3-none-any.whl"
check "pip download exits non-zero" "$([ "$status" != 0 ] && echo yes)" yes
check "no wheel saved" "$(saved)" ""
echo "pip asked $(count_events artifact_refused) times; each got a 502 and wrote one integrity_mismatch row: $(db "select count(*) from audit_event where rowid > $mark and reason = 'integrity_mismatch'")"
files
echo "files fakeupstream restarted without -corrupt"

begin "C. Audit failure"
echo "failure_mode: $(api GET /settings | jq -c .failure_mode)"
trigger="CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;"
echo "\$ sqlite3 decant.db \"$trigger\""
db "$trigger"
pget ci-a files/six/six-1.17.0-py2.py3-none-any.whl
check "status" "$code" 503
check "body quotes the request ID" "$(grep -c "$rid" "$OUT/body")" 1
check "no PK\\x03\\x04 in the body" "$(zipped && echo found || echo none)" none
check "no audit row for the request" "$(db "select count(*) from audit_event where request_id = '$rid'")" 0
echo "\$ sqlite3 decant.db \"DROP TRIGGER audit_fail;\""
db "DROP TRIGGER audit_fail;"
pget ci-a files/six/six-1.17.0-py2.py3-none-any.whl
check "status after DROP TRIGGER" "$code" 200
check "the body is the wheel" "$(starts_zip && echo zip || echo none)" zip
check "sha256 matches the Simple page" "$(shasum -a 256 "$OUT/body" | cut -d' ' -f1)" "$(simple_sha256 six six-1.17.0-py2.py3-none-any.whl)"
events

begin "D. Two consumers"
pip_two_consumers
check "upstream sent six-1.16.0-py2.py3-none-any.whl once" "$(fetched /six-1.16.0-py2.py3-none-any.whl)" 1
events

begin "E. Install after hiding"
rule '{"target":{"ecosystem":"pypi","name":{"kind":"exact","value":"six"},"versions":{"exact":["1.17.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario E"}'
env=$(fresh_venv "$PIPW/venv-e")
pipin ci-a --python "$env/bin/python" install six
check "pip install exits 0" "$status" 0
check "installed version" "$("$env/bin/python" -I -c 'import importlib.metadata as m; print(m.version("six"))')" 1.16.0
check "upstream sent six-1.16.0-py2.py3-none-any.whl once" "$(fetched /six-1.16.0-py2.py3-none-any.whl)" 1
check "upstream never sent a six 1.17.0 file" "$(fetched 1.17.0-py2.py3-none-any.whl)$(fetched six-1.17.0.tar.gz)" 00
events

scripts/slice-e2e/reset.sh -cache
say "F. npm unchanged: artifact.sh against a decant that also serves pypi-public"
scripts/slice-e2e/serve.sh -stop
stop_mirror
f_status=0
scripts/slice-e2e/artifact.sh > "$E2E_DIR/artifact-f.txt" 2>&1 || f_status=$?
grep -E '^(ok|FAIL): |^## ' "$E2E_DIR/artifact-f.txt"
echo "(full transcript in $E2E_DIR/artifact-f.txt)"
check "artifact.sh served pypi-public too" "$(jq -r '.repositories[].id' "$E2E_DIR/config.json" | paste -sd, -)" "$REPO,$PREPO"
check "artifact.sh exits 0" "$f_status" 0

say "Result: $fails failed checks"
[ "$fails" = 0 ]
