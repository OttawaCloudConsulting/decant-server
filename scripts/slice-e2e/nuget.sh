#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# nuget.sh runs the P29 live scenarios with dotnet SDK 11.0.100 and prints a transcript: A to F
# through fakeupstream in front of nuget.org, then G against local OSV fixtures. It starts its
# own processes and stops them on exit: osv-mirror serving data/osv-mirror, fakeupstream proxying
# api.nuget.org, and decant serve (serve.sh -fresh) with npm-public and nuget-public, whose
# upstream is fakeupstream. decant's first NuGet OSV poll reads the mirror and so takes in two
# crafted records: MAL-DECANT-TEST-0004, which lists Ardalis.GuardClauses 1.0.1.0 where nuget.org
# lists 1.0.1, and DECANT-TEST-0005, a moderate advisory for ByteSize 2.1.1. For G, decant
# starts on an empty database for each of two snapshots, 48 hours old and fresh.
#
# Every dotnet restore runs with --no-http-cache, a NuGet.Config of its own that names one
# source, and an empty package folder and HTTP cache under the run's directory, never ~/.nuget.
# dotnet caches the vulnerability feed for 30 minutes in the HTTP cache, so no run sees another's
# feed. Each scenario starts from reset.sh -cache: no rules, the default settings and an empty
# gateway cache.
#
#	scripts/slice-e2e/nuget.sh         # A to G
#	scripts/slice-e2e/nuget.sh G       # freshness alone, offline
#	scripts/slice-e2e/nuget.sh smoke   # sync the public OSV bucket and check Last-Modified
#
# G and smoke need neither dotnet nor a prepared mirror or database.
# For A to F the mirror needs go run ./scripts/osv-mirror build for npm and for -ecosystem NuGet.
# E2E_NUGET_UP and E2E_MIRROR move fakeupstream and the mirror.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
UP=${E2E_NUGET_UP:-127.0.0.1:18189}
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
NUGET_ORG=https://api.nuget.org
OSV_BUCKET=https://osv-vulnerabilities.storage.googleapis.com
case "$*" in
"")
	for e in npm NuGet; do
		[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
	done ;;
G|smoke) ;;
*) echo "usage: nuget.sh [G|smoke]" >&2; exit 2 ;;
esac

mirror_pid="" upstream_pid=""
stop_mirror() {
	if [ -n "$mirror_pid" ]; then
		kill "$mirror_pid" 2>/dev/null || true
		wait "$mirror_pid" 2>/dev/null || true
		mirror_pid=""
	fi
}
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	stop_mirror
	[ -z "$upstream_pid" ] || kill "$upstream_pid" 2>/dev/null || true
	[ -z "${OUT:-}" ] || rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

export E2E_NUGET=http://$UP/
OUT=$(mktemp -d "${TMPDIR:-/tmp}/slice-e2e.XXXXXX")
fails=0

start_mirror() {
	: > "$2"
	bin/osv-mirror serve -dir "$1" -addr "$MIRROR" >> "$2" 2>&1 &
	mirror_pid=$!
	for _ in $(seq 1 50); do grep -q '^serving ' "$2" && return; sleep 0.1; done
	cat "$2" >&2
	exit 1
}

explain() {
	api GET /explain -G --data-urlencode "repository=$NREPO" --data-urlencode account=ci-a --data-urlencode package=newtonsoft.json --data-urlencode version=13.0.3 > "$OUT/explain"
	jq -c '{data_as_of, decision: (.decisions[0] | {version, effect, reason, data})}' "$OUT/explain"
}

check_export() {
	local lm asof
	lm=$(curl -sSfI "$1/NuGet/all.zip" | tr -d '\r' | sed -n 's/^[Ll]ast-[Mm]odified: //p')
	echo "the export's Last-Modified: $lm"
	explain
	asof=$(LC_ALL=C jq -er '.data_as_of | fromdateiso8601 | strftime("%a, %d %b %Y %H:%M:%S GMT")' "$OUT/explain")
	check "decant dates the data from the export's Last-Modified" "$asof" "$lm"
}

freshness() {
	local age expected mark
	: > "$OUT/empty.db"
	bin/osv-mirror build -fixtures-only -out "$OUT/mirror" -ecosystem npm
	for age in 48h 0h; do
		say "G. NuGet snapshot age $age"
		scripts/slice-e2e/serve.sh -stop
		stop_mirror
		bin/osv-mirror build -fixtures-only -out "$OUT/mirror" -ecosystem NuGet -age "$age"
		start_mirror "$OUT/mirror" "$E2E_DIR/osv-mirror-$age.log"
		E2E_OSV_DB="$OUT/empty.db" scripts/slice-e2e/serve.sh -fresh -osv "http://$MIRROR"
		scripts/slice-e2e/reset.sh -cache
		mark=$(db "select coalesce(max(rowid), 0) from audit_event")
		check_export "http://$MIRROR"
		check "snapshot age in whole hours" "$(jq -r '(now - (.data_as_of | fromdateiso8601)) / 3600 | floor' "$OUT/explain")" "${age%h}"
		check "NuGet defaults to 11 days" "$(api GET /settings | jq -r .max_data_age.nuget)" 264h0m0s
		check "a clean version is complete at 11 days" "$(jq -r '.decisions[0] | .reason + " " + .data' "$OUT/explain")" "no_findings complete"
		api PUT /settings -d "$(api GET /settings | jq -c '.max_data_age.nuget = "1h0m0s"')" > /dev/null
		check "NuGet's limit is now 1 hour" "$(api GET /settings | jq -r .max_data_age.nuget)" 1h0m0s
		explain
		expected="no_findings complete"
		if [ "$age" = 48h ]; then expected="pass_through_stale stale"; fi
		check "at 1 hour the same version is $expected" "$(jq -r '.decisions[0] | .reason + " " + .data' "$OUT/explain")" "$expected"
		check "one settings_changed event" "$(db "select count(*) from audit_event where rowid > $mark and kind = 'settings_changed'")" 1
	done
	scripts/slice-e2e/reset.sh -cache
}

if [ "${1:-}" = smoke ]; then
	say "Public OSV NuGet export"
	scripts/slice-e2e/serve.sh -stop
	: > "$OUT/empty.db"
	E2E_OSV_DB="$OUT/empty.db" scripts/slice-e2e/serve.sh -fresh
	check "decant reads the OSV bucket itself" "$(jq -r .osv.base_url "$E2E_DIR/config.json")" ""
	check_export "$OSV_BUCKET"
	say "Result: $fails failed checks"
	exit "$fails"
fi

go build -o bin/osv-mirror ./scripts/osv-mirror
if [ "${1:-}" = G ]; then
	freshness
	say "Result: $fails failed checks"
	exit "$fails"
fi

go build -o bin/fakeupstream ./cmd/fakeupstream
start_mirror data/osv-mirror "$E2E_DIR/osv-mirror.log"
# upstream (re)starts fakeupstream with the given flags.
upstream() {
	[ -z "$upstream_pid" ] || { kill "$upstream_pid"; wait "$upstream_pid" 2>/dev/null || true; }
	bin/fakeupstream -proxy "$NUGET_ORG" -addr "$UP" -log "$E2E_DIR/nuget-up.log" "$@" 2> "$E2E_DIR/nuget-up.err" &
	upstream_pid=$!
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/nuget-up.err" && return; sleep 0.1; done
	echo "fakeupstream did not start" >&2
	exit 1
}
: > "$E2E_DIR/nuget-up.log"
upstream
scripts/slice-e2e/serve.sh -stop
scripts/slice-e2e/serve.sh -fresh -osv "http://$MIRROR"
nuget_setup
nuget_settings

begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	logged=$(wc -l < "$E2E_DIR/nuget-up.log")
	served=$(wc -l < "$E2E_DIR/serve.log")
}
# events prints the nuget-public events since the scenario began for packages matching $1.
events() {
	echo "\$ sqlite3 decant.db \"select request_id, kind, consumer_id, package, version, reason, finding_ids from audit_event where rowid > \$mark and package like '$1'\""
	db "select request_id, kind, consumer_id, package, version, reason, coalesce(finding_ids, '') from audit_event where rowid > $mark and repo = '$NREPO' and package like '$1'"
}
# fetched counts the requests fakeupstream got since the scenario began whose path ends with $1.
fetched() { tail -n +$((logged + 1)) "$E2E_DIR/nuget-up.log" | jq -r --arg s "$1" 'select(.path | endswith($s)) | .path' | wc -l | tr -d ' '; }
# answered lists, in order, the statuses decant answered since the scenario began, or since
# rerun, for gateway paths ending with $1. It leaves out the 401 that dotnet needs before it
# sends credentials.
answered() {
	tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep -E "path=[^ ]*$1 " |
		grep -oE 'status=[0-9]+' | cut -d= -f2 | grep -v '^401$' | paste -sd' ' -
}
rerun() { served=$(wc -l < "$E2E_DIR/serve.log"); }
failed() { [ "$status" != 0 ] && echo yes || echo no; }
# printed counts the lines of the last dotnet run that contain $1.
printed() { grep -cF -- "$1" "$OUT/dotnet.out" || true; }
# nget ACCOUNT PATH fetches a nuget-public path with curl and Basic credentials, as dotnet sends
# them after a challenge, prints the status, the request ID and a short body, and keeps the body
# in $OUT/body.
nget() {
	echo "\$ curl -u $1:<token of $1> $GW/$NREPO/$2"
	code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' -u "$1:$(token "$1")" "$GW/$NREPO/$2")
	rid=$(grep -i '^x-request-id:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	size=$(wc -c < "$OUT/body" | tr -d ' ')
	echo "HTTP $code, X-Request-Id $rid, $size body bytes"
	if [ "$size" -lt 1024 ] && ! zipped; then cat "$OUT/body"; echo; fi
}
listed() { jq -r '.versions[]' "$OUT/body" 2>/dev/null | paste -sd' ' -; }
# catalog_hash prints nuget.org's packageHash for package $1 version $2, read from the catalog
# leaf that its registration leaf names.
catalog_hash() {
	curl -sSf --compressed "$(curl -sSf --compressed "$NUGET_ORG/v3/registration5-gz-semver2/$1/$2.json" | jq -r .catalogEntry)" | jq -r .packageHash
}
nuget_thresholds() {
	api PUT /settings -d "$(api GET /settings | jq -c --arg b "$1" --arg w "$2" '.thresholds.nuget = {block_at: $b, warn_at: $w}')" > /dev/null
	echo "NuGet thresholds: $(api GET /settings | jq -c .thresholds.nuget)"
}

say "Setup: dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version), fakeupstream on $UP proxying $NUGET_ORG; OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -)"
echo "crafted rows: $(db "select advisory_id || ' ' || package || ' ' || versions from osv_affected where advisory_id in ('MAL-DECANT-TEST-0004', 'DECANT-TEST-0005')" | paste -sd, -)"

begin "Service index and challenge"
echo "\$ curl $GW/$NREPO/v3/index.json"
code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' "$GW/$NREPO/v3/index.json")
echo "HTTP $code, $(grep -i '^www-authenticate:' "$OUT/headers" | tr -d '\r')"
check "without credentials, a 401 with a Basic challenge" "$code $(grep -i '^www-authenticate:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2-)" '401 Basic realm="decant"'
nget ci-a v3/index.json
check "the service index names two resources, both under the repository" \
	"$(jq -r '.resources[] | .["@type"] + " " + .["@id"]' "$OUT/body" | sort | paste -sd, -)" \
	"PackageBaseAddress/3.0.0 $GW/$NREPO/v3-flatcontainer/,VulnerabilityInfo/6.7.0 $GW/$NREPO/v3/vulnerabilities/index.json"
check "no audit event and no upstream request" "$(db "select count(*) from audit_event where rowid > $mark") $(fetched index.json)" "0 0"

begin "A. Never-seen version"
check "MAL-DECANT-TEST-0004 lists 1.0.1.0, not nuget.org's 1.0.1" "$(db "select versions from osv_affected where advisory_id = 'MAL-DECANT-TEST-0004'")" '{"versions":["1.0.1.0"]}'
dir=$(nuget_project "$NUGW/a" "Ardalis.GuardClauses:[1.0.1]")
dotnetin ci-a "$dir"
check "an exact pin of 1.0.1 fails" "$(failed)" yes
check "with NU1102" "$(printed 'error NU1102: Unable to find package Ardalis.GuardClauses with version (= 1.0.1)')" 1
nget ci-a v3-flatcontainer/ardalis.guardclauses/index.json > /dev/null
echo "version list as served: $(listed | cut -d' ' -f1-6) ..."
check "the version list leaves out 1.0.1 and keeps 1.0.0 and 1.0.2" "$(listed | tr ' ' '\n' | grep -cxE '1\.0\.[0-2]')" 2
check "1.0.1 is withheld" "$(listed | tr ' ' '\n' | grep -cx '1.0.1')" 0
nget ci-a v3-flatcontainer/ardalis.guardclauses/1.0.1/ardalis.guardclauses.1.0.1.nupkg
check "a direct request for the .nupkg gets 403" "$code" 403
check "whose body names the reason, the record and the request ID" "$(grep -c "(malware: MAL-DECANT-TEST-0004), request ID $rid" "$OUT/body")" 1
check "its event names the record" "$(db "select kind || ' ' || reason || ' ' || finding_ids from audit_event where request_id = '$rid'")" 'artifact_refused malware ["MAL-DECANT-TEST-0004"]'
check "upstream never sent ardalis.guardclauses.1.0.1.nupkg" "$(fetched /ardalis.guardclauses.1.0.1.nupkg)" 0
echo "upstream sent the registration and catalog leaves, which Index reads before Decide: $(fetched /ardalis.guardclauses/1.0.1.json) and $(fetched /ardalis.guardclauses.1.0.1.json)"
events ardalis.guardclauses

begin "B. Corrupt file"
upstream -corrupt bytesize.2.1.0.nupkg
echo "fakeupstream restarted with -corrupt bytesize.2.1.0.nupkg"
dir=$(nuget_project "$NUGW/b" "ByteSize:[2.1.0]")
dotnetin ci-a "$dir"
got=$(answered bytesize.2.1.0.nupkg)
check "the restore fails" "$(failed)" yes
check "dotnet prints the 502" "$(printed '502 (Bad Gateway)' | sed 's/^[1-9][0-9]*$/yes/')" yes
echo "decant answered the .nupkg $(echo "$got" | wc -w | tr -d ' ') times: $got"
check "decant answered every .nupkg request with 502" "$(echo "$got" | tr ' ' '\n' | sort -u)" 502
check "upstream served the corrupted .nupkg each time" "$(tail -n +$((logged + 1)) "$E2E_DIR/nuget-up.log" | jq -r 'select(.corrupted) | .path' | sort -u)" /v3-flatcontainer/bytesize/2.1.0/bytesize.2.1.0.nupkg
check "no cache_artifact row for the .nupkg" "$(db "select count(*) from cache_artifact where key like '%bytesize.2.1.0.nupkg'")" 0
check "one integrity_mismatch row per 502" "$(db "select count(*) from audit_event where rowid > $mark and reason = 'integrity_mismatch' and package = 'bytesize'")" "$(echo "$got" | wc -w | tr -d ' ')"
check "no package in the package folder" "$(find "$packages" -iname '*.nupkg' 2>/dev/null | wc -l | tr -d ' ')" 0
nget ci-a v3-flatcontainer/bytesize/2.1.0/bytesize.2.1.0.nupkg
check "a direct request gets 502" "$code" 502
check "with no package bytes" "$( ((size < 1024)) && ! zipped && echo none || echo found)" none
check "and its request ID in the body" "$(grep -c "$rid" "$OUT/body")" 1
upstream
echo "fakeupstream restarted without -corrupt"
rerun
dotnetin ci-a "$dir"
check "the next restore succeeds" "$status" 0
check "decant served the .nupkg" "$(answered bytesize.2.1.0.nupkg)" 200
check "ByteSize resolved" "$(restored "$dir" ByteSize)" 2.1.0
check "the restored .nupkg's SHA-512 is nuget.org's catalog packageHash" \
	"$(openssl dgst -sha512 -binary "$packages/bytesize/2.1.0/bytesize.2.1.0.nupkg" | openssl base64 -A)" "$(catalog_hash bytesize 2.1.0)"
check "one cache_artifact row for the .nupkg" "$(db "select count(*) from cache_artifact where key like '%bytesize.2.1.0.nupkg'")" 1

begin "C. Audit failure"
# Newtonsoft.Json's versions before 13.0.1 carry GHSA-5crp-9r3c-p9vr (high), so its version list
# withholds them and writes a metadata_filtered event, which the trigger fails.
echo "failure_mode: $(api GET /settings | jq -c .failure_mode)"
trigger="CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;"
echo "\$ sqlite3 decant.db \"$trigger\""
db "$trigger"
nget ci-a v3-flatcontainer/newtonsoft.json/index.json
check "a version list request gets 503" "$code" 503
check "the body quotes the request ID" "$(grep -c "$rid" "$OUT/body")" 1
check "and lists no version" "$(grep -c '"versions"' "$OUT/body")" 0
check "no audit row for the request" "$(db "select count(*) from audit_event where request_id = '$rid'")" 0
dir=$(nuget_project "$NUGW/c" "Newtonsoft.Json:13.0.3")
dotnetin ci-a "$dir"
check "a restore fails" "$(failed)" yes
check "on the 503" "$(printed '503 (Service Unavailable)' | sed 's/^[1-9][0-9]*$/yes/')" yes
echo "\$ sqlite3 decant.db \"DROP TRIGGER audit_fail;\""
db "DROP TRIGGER audit_fail;"
nget ci-a v3-flatcontainer/newtonsoft.json/index.json > /dev/null
check "after DROP TRIGGER, the version list lists 13.0.3 and withholds 12.0.3" "$code $(listed | tr ' ' '\n' | grep -cxE '13\.0\.3|12\.0\.3')" "200 1"
check "in one metadata_filtered event" "$(db "select kind from audit_event where request_id = '$rid'")" metadata_filtered

begin "D. Two consumers"
rule '{"target":{"ecosystem":"nuget","name":{"kind":"exact","value":"newtonsoft.json"},"versions":{"exact":["13.0.3"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario D"}'
rule '{"target":{"ecosystem":"nuget","name":{"kind":"exact","value":"newtonsoft.json"},"versions":{"exact":["13.0.3"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"scenario D: ci-b may use 13.0.3"}'
dir=$(nuget_project "$NUGW/d" "Newtonsoft.Json:13.0.3")
dotnetin ci-b "$dir"
check "token B's restore succeeds" "$status" 0
check "token B resolved Newtonsoft.Json" "$(restored "$dir" Newtonsoft.Json)" 13.0.3
dotnetin ci-a "$dir"
check "token A's restore succeeds" "$status" 0
check "with NU1603" "$(printed 'warning NU1603: d depends on Newtonsoft.Json (>= 13.0.3) but Newtonsoft.Json 13.0.3 was not found. Newtonsoft.Json 13.0.4 was resolved instead.')" 1
check "token A resolved the next version" "$(restored "$dir" Newtonsoft.Json)" 13.0.4
check "upstream sent newtonsoft.json.13.0.3.nupkg once" "$(fetched /newtonsoft.json.13.0.3.nupkg)" 1
check "and the version list once, for both tokens" "$(fetched /v3-flatcontainer/newtonsoft.json/index.json)" 1
check "one cache_metadata row for the version list" "$(db "select count(*) from cache_metadata where repo = '$NREPO' and ref = 'v3-flatcontainer/newtonsoft.json/index.json'")" 1
nget ci-a v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg
check "token A's direct request is refused" "$code $(db "select kind || ' ' || consumer_id || ' ' || reason from audit_event where request_id = '$rid'")" "403 artifact_refused ci-a rule_block"
check "the version list token A saw withheld 13.0.3" \
	"$(db "select count(*) from audit_event where rowid > $mark and kind = 'metadata_filtered' and consumer_id = 'ci-a' and package = 'newtonsoft.json' and detail like '%\"13.0.3\"%'" | sed 's/^[1-9][0-9]*$/yes/')" yes
check "token B was served 13.0.3" "$(db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_served' and consumer_id = 'ci-b' and version = '13.0.3'")" 1
events newtonsoft.json

begin "E. Warnings"
nuget_thresholds high medium
rule '{"target":{"ecosystem":"nuget","name":{"kind":"exact","value":"bytesize"},"versions":{"exact":["2.1.1"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"scenario E: ci-b accepts DECANT-TEST-0005"}'
# Besides ByteSize, the project holds the prototype's packages and two whose older versions have
# real advisories: BouncyCastle.Cryptography before 2.3.1 has three moderate ones, so the feed
# lists those versions too, and SharpZipLib has moderate and high ones.
dir=$(nuget_project "$NUGW/e" Newtonsoft.Json:13.0.3 Serilog.Sinks.Console:6.0.0 AWSSDK.S3:4.1.3 Polly:8.8.0 \
	SharpZipLib:1.4.2 BouncyCastle.Cryptography:2.7.0 ByteSize:2.1.1)
dotnetin ci-a "$dir"
check "token A's restore succeeds" "$status" 0
check "with NU1902 for ByteSize and the advisory's osv.dev page" \
	"$(printed "warning NU1902: Package 'ByteSize' 2.1.1 has a known moderate severity vulnerability, https://osv.dev/vulnerability/DECANT-TEST-0005")" 1
check "and no other NU190x warning" "$(grep -c 'warning NU190[0-9]' "$OUT/dotnet.out")" 1
dotnetin ci-b "$dir"
check "token B's restore succeeds" "$status" 0
check "with no NU190x warning" "$(grep -c 'warning NU190[0-9]' "$OUT/dotnet.out" || true)" 0
for a in ci-a ci-b; do
	nget "$a" v3/vulnerabilities/decant.json > /dev/null
	jq -r 'to_entries[] | .key as $id | .value[] | "\($id) \(.versions | ltrimstr("[") | rtrimstr("]")) \(.severity) \(.url)"' "$OUT/body" | sort > "$OUT/feed-$a"
	echo "the feed for $a lists $(wc -l < "$OUT/feed-$a" | tr -d ' ') versions of $(jq 'length' "$OUT/body") packages"
done
# Every version of every stored version list, decided by /api/v1/explain for each account. The
# feed's severity is the top finding's on NuGet's scale, and its URL is that finding's osv.dev
# page.
total=0
: > "$OUT/explain-ci-a"
: > "$OUT/explain-ci-b"
for ref in $(db "select ref from cache_metadata where repo = '$NREPO' and ref like 'v3-flatcontainer/%/index.json'"); do
	id=$(cut -d/ -f2 <<<"$ref")
	blob=$(db "select blob from cache_metadata where repo = '$NREPO' and ref = '$ref'")
	jq -r '.versions[]' "$E2E_DIR/blobs/sha256/${blob:0:2}/$blob" > "$OUT/versions"
	total=$((total + $(wc -l < "$OUT/versions")))
	for a in ci-a ci-b; do
		split -l 200 "$OUT/versions" "$OUT/batch."
		for batch in "$OUT"/batch.*; do
			args=()
			while read -r v; do args+=(--data-urlencode "version=$v"); done < "$batch"
			api GET /explain -G --data-urlencode "repository=$NREPO" --data-urlencode "account=$a" --data-urlencode "package=$id" "${args[@]}" |
				jq -r --arg id "$id" '.decisions[] | select(.effect == "warn") |
					(.findings | reduce .[] as $f (null; if . == null or ({"low":0,"medium":1,"high":2,"critical":3}[$f.severity] // -1) > ({"low":0,"medium":1,"high":2,"critical":3}[.severity] // -1) then $f else . end)) as $top |
					"\($id) \(.version) \({"low":0,"medium":1,"high":2,"critical":3}[$top.severity] // -1) https://osv.dev/vulnerability/\($top.id | @uri)"' >> "$OUT/explain-$a"
			rm -f "$batch"
		done
	done
done
echo "explain decided $total stored versions of $(db "select count(*) from cache_metadata where repo = '$NREPO' and ref like 'v3-flatcontainer/%/index.json'") packages for each account"
for a in ci-a ci-b; do
	sort -o "$OUT/explain-$a" "$OUT/explain-$a"
	echo "$a: explain warns on $(wc -l < "$OUT/explain-$a" | tr -d ' ') versions: $(cut -d' ' -f1,2 "$OUT/explain-$a" | paste -sd, - | cut -c1-300)"
	check "$a's feed lists exactly the versions explain warns on, with the top finding's severity and page" "$(diff "$OUT/feed-$a" "$OUT/explain-$a" && echo same)" same
done
check "token A's feed lists ByteSize 2.1.1" "$(grep -c '^bytesize 2.1.1 1 https://osv.dev/vulnerability/DECANT-TEST-0005$' "$OUT/feed-ci-a")" 1
check "token B's does not" "$(grep -c '^bytesize ' "$OUT/feed-ci-b" || true)" 0
check "both list BouncyCastle.Cryptography's versions before 2.3.1 from the real export" \
	"$(for a in ci-a ci-b; do grep '^bouncycastle.cryptography ' "$OUT/feed-$a" | cut -d' ' -f2 | sort | paste -sd' ' -; done | sort -u)" \
	"2.0.0 2.1.0 2.1.1 2.2.0 2.2.1 2.3.0 2.3.0-beta.260"
feeds=$(answered '/v3/vulnerabilities/[a-z]+\.json' | wc -w | tr -d ' ')
check "one advisory_feed_served event per feed request, $feeds in all" "$(db "select count(*) from audit_event where rowid > $mark and kind = 'advisory_feed_served'")" "$feeds"
echo "advisory_feed_served events:"
db "select consumer_id, json_extract(detail, '$.warned') from audit_event where rowid > $mark and kind = 'advisory_feed_served'" | sort | uniq -c

begin "F. Floating versions"
rule '{"target":{"ecosystem":"nuget","name":{"kind":"exact","value":"newtonsoft.json"},"versions":{"exact":["13.0.3"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario F"}'
dir=$(nuget_project "$NUGW/f-float" "Newtonsoft.Json:13.0.*")
dotnetin ci-a "$dir"
check "13.0.* restores" "$status" 0
check "and resolves" "$(restored "$dir" Newtonsoft.Json)" 13.0.4
dir=$(nuget_project "$NUGW/f-range" "Newtonsoft.Json:[13.0.1,13.0.3]")
dotnetin ci-a "$dir"
check "[13.0.1,13.0.3] restores" "$status" 0
check "and resolves" "$(restored "$dir" Newtonsoft.Json)" 13.0.1
dir=$(nuget_project "$NUGW/f-pin" "Newtonsoft.Json:[13.0.3]")
dotnetin ci-a "$dir"
check "an exact pin of 13.0.3 fails with NU1102" "$(failed) $(printed 'error NU1102: Unable to find package Newtonsoft.Json with version (= 13.0.3)')" "yes 1"
check "upstream never sent newtonsoft.json.13.0.3.nupkg" "$(fetched /newtonsoft.json.13.0.3.nupkg)" 0

freshness
say "Result: $fails failed checks"
[ "$fails" = 0 ]
