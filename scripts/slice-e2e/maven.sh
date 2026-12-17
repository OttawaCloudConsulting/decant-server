#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# maven.sh runs the P28 live scenarios with mvn 3.10.2 and prints a transcript: A to E and G
# through a chain to Maven Central, then F against Maven Central itself. It starts its own
# processes and stops them on exit: osv-mirror serving data/osv-mirror, faults forwarding to
# Maven Central, fakeupstream proxying faults, and decant serve (serve.sh -fresh) with
# npm-public and maven-central, whose upstream is fakeupstream. decant's first Maven OSV poll
# reads the mirror and so takes in MAL-DECANT-TEST-0003, which lists com.github.lalyos:jfiglet
# 0.0.9. For F, decant restarts on the same database with Maven Central as the upstream.
#
# Under the default block_at: high, decant refuses dependencies of maven-dependency-plugin, such
# as commons-io 2.11.0, so every scenario sets Maven's thresholds to block at critical. First a
# fresh local repository is warmed with the plugin through decant. Each mvn run then copies it,
# so no run sees another's downloads. Each scenario starts from reset.sh -cache: no rules, the
# default settings plus Maven's thresholds, and an empty gateway cache.
#
#	scripts/slice-e2e/maven.sh
#
# The mirror needs go run ./scripts/osv-mirror build for npm and for -ecosystem Maven.
# E2E_MAVEN_UP, E2E_FAULTS and E2E_MIRROR move fakeupstream, faults and the mirror.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
UP=${E2E_MAVEN_UP:-127.0.0.1:18187}
FAULTS=${E2E_FAULTS:-127.0.0.1:18188}
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
CENTRAL=https://repo.maven.apache.org/maven2
DEP=org.apache.maven.plugins:maven-dependency-plugin:3.11.0
for e in npm Maven; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

mirror_pid="" faults_pid="" upstream_pid=""
cleanup() {
	scripts/slice-e2e/serve.sh -stop
	for p in $mirror_pid $faults_pid $upstream_pid; do kill "$p" 2>/dev/null || true; done
	[ -z "${OUT:-}" ] || rm -rf "$OUT"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/faults ./scripts/slice-e2e/faults
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
mirror_pid=$!
started() {
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/$1.err" && return; sleep 0.1; done
	echo "$1 did not start" >&2
	exit 1
}
# faults (re)starts faults with the given -fail and -delay flags.
faults() {
	[ -z "$faults_pid" ] || { kill "$faults_pid"; wait "$faults_pid" 2>/dev/null || true; }
	bin/faults -to "$CENTRAL" -addr "$FAULTS" "$@" >> "$E2E_DIR/maven-faults.log" 2> "$E2E_DIR/maven-faults.err" &
	faults_pid=$!
	started maven-faults
}
# upstream (re)starts fakeupstream with the given flags.
upstream() {
	[ -z "$upstream_pid" ] || { kill "$upstream_pid"; wait "$upstream_pid" 2>/dev/null || true; }
	bin/fakeupstream -proxy "http://$FAULTS" -addr "$UP" -log "$E2E_DIR/maven-up.log" "$@" 2> "$E2E_DIR/maven-up.err" &
	upstream_pid=$!
	started maven-up
}
: > "$E2E_DIR/maven-up.log"
faults
upstream
export E2E_MAVEN=http://$UP/
scripts/slice-e2e/serve.sh -stop
scripts/slice-e2e/serve.sh -fresh -osv "http://$MIRROR"
maven_setup
maven_settings

thresholds() {
	api PUT /settings -d "$(api GET /settings | jq -c '.thresholds.maven = {block_at: "critical", warn_at: "medium"}')" > /dev/null
	echo "Maven thresholds: $(api GET /settings | jq -c .thresholds.maven)"
}
begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	thresholds
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	logged=$(wc -l < "$E2E_DIR/maven-up.log")
	served=$(wc -l < "$E2E_DIR/serve.log")
}
# events prints the maven-central events since the scenario began for packages matching $1.
events() {
	echo "\$ sqlite3 decant.db \"select request_id, kind, consumer_id, package, version, reason, finding_ids from audit_event where rowid > \$mark and package like '$1'\""
	db "select request_id, kind, consumer_id, package, version, reason, coalesce(finding_ids, '') from audit_event where rowid > $mark and repo = '$MREPO' and package like '$1'"
}
count_events() { db "select count(*) from audit_event where rowid > $mark and kind = '$1' and package like '$2'"; }
# fetched counts the requests fakeupstream got since the scenario began whose path ends with $1.
fetched() { tail -n +$((logged + 1)) "$E2E_DIR/maven-up.log" | jq -r .path | grep -c -- "$1\$" || true; }
# upstream_statuses lists, in order, the statuses fakeupstream answered for paths ending with $1.
upstream_statuses() { tail -n +$((logged + 1)) "$E2E_DIR/maven-up.log" | jq -r --arg s "$1" 'select(.path | endswith($s)) | .status' | paste -sd' ' -; }
# answered lists, in order, the statuses decant answered since the scenario began, or since
# rerun, for gateway paths ending with $1. It leaves out the 401 that mvn needs before it sends
# credentials.
answered() {
	tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep -E "path=[^ ]*$1 " |
		grep -oE 'status=[0-9]+' | cut -d= -f2 | grep -v '^401$' | paste -sd' ' -
}
rerun() { served=$(wc -l < "$E2E_DIR/serve.log"); }
# fresh copies the warmed local repository for one mvn run and prints its path.
fresh() {
	rm -rf "${MVNW:?}/repo-$1"
	cp -R "$MVNW/warm" "$MVNW/repo-$1"
	echo "$MVNW/repo-$1"
}
resolved() { sed -nE "s/^\[INFO\] +$1:jar:([^:]+):.*/\1/p" "$OUT/mvn.out" | head -1; }
last_updated() { (cd "$1" && find . -name '*.lastUpdated' | sed 's|^\./||' | sort | paste -sd' ' -); }
central_sha1() { curl -sSf -A decant-slice-e2e "$CENTRAL/$1.sha1" | grep -oE '^[0-9a-f]{40}'; }
local_sha1() { shasum -a 1 "$1/$2" | cut -d' ' -f1; }
# saved lists the jars and POMs in local repository $1 below the path $2.
saved() { (cd "$1" && find . -path "./$2*" -type f \( -name '*.jar' -o -name '*.pom' \) | sed 's|^\./||' | sort | paste -sd' ' -); }
# mget ACCOUNT PATH fetches a maven-central path with curl and Basic credentials, prints the
# status, the request ID and a short body, and keeps the body in $OUT/body.
mget() {
	echo "\$ curl -u $1:<token of $1> $GW/$MREPO/$2"
	code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' -u "$1:$(token "$1")" "$GW/$MREPO/$2")
	rid=$(grep -i '^x-request-id:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	size=$(wc -c < "$OUT/body" | tr -d ' ')
	echo "HTTP $code, X-Request-Id $rid, $size body bytes"
	if [ "$size" -lt 1024 ] && ! zipped; then cat "$OUT/body"; fi
}
failed() { [ "$status" != 0 ] && echo yes || echo no; }

say "Setup: $(mvn -v | head -1 | cut -d' ' -f1-3) on Java $(mvn -v | sed -n 's/^Java version: \([^,]*\),.*/\1/p'), fakeupstream on $UP proxying faults on $FAULTS, which forwards to $CENTRAL; OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -); MAL-DECANT-TEST-0003: $(db "select count(*) from osv_affected where advisory_id = 'MAL-DECANT-TEST-0003' and package = 'com.github.lalyos:jfiglet'") row for com.github.lalyos:jfiglet"

say "Default thresholds: Maven's own plugin is refused"
scripts/slice-e2e/reset.sh -cache
mark=$(db "select coalesce(max(rowid), 0) from audit_event")
echo "thresholds: $(api GET /settings | jq -c .thresholds)"
dir=$(mvn_project "$MVNW/warm-project")
mvnin ci-a "$MVNW/defaults" "$dir" "$DEP:list"
check "under block_at: high, a build that runs the plugin fails" "$(failed)" yes
check "on a dependency of the plugin" "$(grep -c 'Failed to read artifact descriptor for commons-io:commons-io:jar:2.11.0' "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
check "which decant refused for a high finding" "$(db "select distinct reason from audit_event where rowid > $mark and kind = 'artifact_refused' and package = 'commons-io:commons-io' and version = '2.11.0'")" severity_high
echo "commons-io 2.11.0's findings: $(db "select distinct finding_ids from audit_event where rowid > $mark and kind = 'artifact_refused' and package = 'commons-io:commons-io'")"
echo "refusals: $(db "select package || ' ' || version || ' ' || reason || ' x' || count(*) from audit_event where rowid > $mark and kind = 'artifact_refused' group by package, version, reason" | paste -sd, -)"

begin "Warm-up: a fresh local repository gets $DEP through decant"
dir=$(mvn_project "$MVNW/warm-project")
mvnin ci-a "$MVNW/warm" "$dir" "$DEP:list"
check "the warm-up exits 0" "$status" 0
echo "warm repository: $(find "$MVNW/warm" -name '*.jar' | wc -l | tr -d ' ') jars, $(find "$MVNW/warm" -name '*.pom' | wc -l | tr -d ' ') POMs, through $(answered '' | wc -w | tr -d ' ') gateway requests"
check "the plugin's closure holds no jfiglet, gson, asm:asm, jsoup or joda-time" \
	"$(for p in com/github/lalyos com/google/code/gson asm/asm org/jsoup joda-time; do saved "$MVNW/warm" $p; done)" ""

begin "A. Never-seen version"
dir=$(mvn_project "$MVNW/a" com.github.lalyos:jfiglet:0.0.9)
repo=$(fresh a)
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "a build that pins jfiglet 0.0.9 fails" "$(failed)" yes
check "mvn names the POM it could not transfer, and the 403" "$(grep -c "Could not transfer artifact com.github.lalyos:jfiglet:pom:0.0.9 from/to decant ($GW/$MREPO/): HTTP Status: 403$" "$OUT/mvn.out")" 1
check "decant answered the .pom once, with a 403" "$(answered jfiglet-0.0.9.pom)" 403
id=$(db "select request_id from audit_event where rowid > $mark and kind = 'artifact_refused' and package = 'com.github.lalyos:jfiglet'")
check "mvn prints neither the reason nor the request ID" "$(grep -cE "decant refused|malware|$id" "$OUT/mvn.out")" 0
rerun
mvnin ci-a "$repo" "$dir" -X "$DEP:list"
check "with -X, the same local repository asks decant again and gets the 403" "$(answered jfiglet-0.0.9.pom)" 403
check "and mvn prints the transport's exception" "$(grep -c "^Caused by: org.eclipse.aether.spi.connector.transport.http.HttpTransporterException: HTTP Status: 403$" "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
id=$(db "select request_id from audit_event where rowid > $mark and kind = 'artifact_refused' order by rowid desc limit 1")
check "but neither the reason nor the request ID" "$(grep -cE "decant refused|malware|$id" "$OUT/mvn.out")" 0
mvnin ci-a "$repo" "$MVNW" "$DEP:get" -Dartifact=com.github.lalyos:jfiglet:0.0.9
check "dependency:get of the pinned version fails" "$(failed)" yes
check "and prints the 403" "$(grep -c "Couldn't download artifact: .*Could not transfer artifact com.github.lalyos:jfiglet:pom:0.0.9 from/to decant ($GW/$MREPO/): HTTP Status: 403 -> \[Help 1\]$" "$OUT/mvn.out")" 1
check "three artifact_refused rows, one per run" "$(count_events artifact_refused %jfiglet)" 3
check "each names the malware record" "$(db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_refused' and reason = 'malware' and finding_ids = '[\"MAL-DECANT-TEST-0003\"]'")" 3
check "upstream never sent jfiglet-0.0.9.pom or jfiglet-0.0.9.jar" "$(fetched /jfiglet-0.0.9.pom)$(fetched /jfiglet-0.0.9.jar)" 00
echo "upstream sent the .pom's sidecar, which Index reads before Decide: $(fetched /jfiglet-0.0.9.pom.sha1) request"
check "nothing of jfiglet saved" "$(saved "$repo" com/github/lalyos)" ""
events %jfiglet

begin "B. Corrupt file"
upstream -corrupt gson-2.10.1.jar
echo "fakeupstream restarted with -corrupt gson-2.10.1.jar"
dir=$(mvn_project "$MVNW/b" com.google.code.gson:gson:2.10.1)
repo=$(fresh b)
mvnin ci-a "$repo" "$dir" "$DEP:list"
jars=$(answered gson-2.10.1.jar)
check "mvn exits 1" "$status" 1
check "mvn prints the 502" "$(grep -c 'gson:jar:2.10.1.*502' "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
check "decant answered every jar request with a 502" "$(echo "$jars" | tr ' ' '\n' | sort -u)" 502
check "upstream served the corrupted jar each time" "$(tail -n +$((logged + 1)) "$E2E_DIR/maven-up.log" | jq -r 'select(.corrupted) | .path' | sort -u)" /com/google/code/gson/gson/2.10.1/gson-2.10.1.jar
check "no cache_artifact row for the jar" "$(db "select count(*) from cache_artifact where key like '%gson-2.10.1.jar'")" 0
check "one integrity_mismatch row per 502" "$(db "select count(*) from audit_event where rowid > $mark and reason = 'integrity_mismatch' and package = 'com.google.code.gson:gson'")" "$(echo "$jars" | wc -w | tr -d ' ')"
check "no jar in the local repository" "$(saved "$repo" com/google/code/gson/gson/2.10.1/gson-2.10.1.jar)" ""
echo "after the failing run, .lastUpdated files: $(last_updated "$repo")"
mget ci-a com/google/code/gson/gson/2.10.1/gson-2.10.1.jar
check "a direct request gets 502" "$code" 502
check "with no jar bytes" "$( ((size < 1024)) && ! zipped && echo none || echo found)" none
check "and its request ID in the body" "$(grep -c "$rid" "$OUT/body")" 1
upstream
echo "fakeupstream restarted without -corrupt; the next run has no -U"
rerun
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "mvn exits 0" "$status" 0
check "mvn asked for the jar again and got it" "$(answered gson-2.10.1.jar)" 200
check "gson resolved" "$(resolved com.google.code.gson:gson)" 2.10.1
check "the jar matches Central's .sha1" "$(local_sha1 "$repo" com/google/code/gson/gson/2.10.1/gson-2.10.1.jar)" "$(central_sha1 com/google/code/gson/gson/2.10.1/gson-2.10.1.jar)"
check "no .lastUpdated file left" "$(last_updated "$repo")" ""
check "one cache_artifact row for the jar" "$(db "select count(*) from cache_artifact where key like '%gson-2.10.1.jar'")" 1

begin "C. Audit failure"
echo "failure_mode: $(api GET /settings | jq -c .failure_mode)"
trigger="CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;"
echo "\$ sqlite3 decant.db \"$trigger\""
db "$trigger"
mget ci-a com/google/code/gson/gson/2.10.1/gson-2.10.1.jar
check "status" "$code" 503
check "body quotes the request ID" "$(grep -c "$rid" "$OUT/body")" 1
check "no jar bytes" "$(zipped && echo found || echo none)" none
check "no audit row for the request" "$(db "select count(*) from audit_event where request_id = '$rid'")" 0
echo "\$ sqlite3 decant.db \"DROP TRIGGER audit_fail;\""
db "DROP TRIGGER audit_fail;"
mget ci-a com/google/code/gson/gson/2.10.1/gson-2.10.1.jar
check "status after DROP TRIGGER" "$code" 200
check "the body is the jar Central lists" "$(shasum -a 1 "$OUT/body" | cut -d' ' -f1)" "$(central_sha1 com/google/code/gson/gson/2.10.1/gson-2.10.1.jar)"
events %gson

begin "D. Two consumers"
rule '{"target":{"ecosystem":"maven","name":{"kind":"exact","value":"com.google.code.gson:gson"},"versions":{"exact":["2.11.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario D"}'
rule '{"target":{"ecosystem":"maven","name":{"kind":"exact","value":"com.google.code.gson:gson"},"versions":{"exact":["2.11.0"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"scenario D: ci-b may use 2.11.0"}'
dir=$(mvn_project "$MVNW/d" com.google.code.gson:gson:2.11.0)
mvnin ci-b "$(fresh d-b)" "$dir" "$DEP:list"
check "token B's build succeeds" "$status" 0
check "token B resolved gson" "$(resolved com.google.code.gson:gson)" 2.11.0
repo=$(fresh d-a)
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "token A's build fails" "$(failed)" yes
check "on the POM" "$(grep -c "Could not transfer artifact com.google.code.gson:gson:pom:2.11.0 from/to decant ($GW/$MREPO/): HTTP Status: 403$" "$OUT/mvn.out")" 1
check "decant refused token A's one request for the POM" \
	"$(db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_refused' and consumer_id = 'ci-a' and reason = 'rule_block' and version = '2.11.0'")" 1
check "and served token B the POM and the jar" "$(db "select count(*) from audit_event where rowid > $mark and consumer_id = 'ci-b' and kind = 'artifact_served' and package = 'com.google.code.gson:gson' and version = '2.11.0'")" 2
check "one refusal in all, token A's" "$(count_events artifact_refused %gson)" 1
check "upstream sent gson-2.11.0.jar once" "$(fetched /gson-2.11.0.jar)" 1
check "and gson-2.11.0.pom once" "$(fetched /gson-2.11.0.pom)" 1
events %gson
block=$(api GET /rules | jq -r '.rules[] | select(.scope.kind == "everyone") | .id')
echo "\$ curl -X DELETE $API/rules/$block"
api DELETE "/rules/$block"
rerun
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "without the block rule, token A's rerun on the same local repository, without -U, succeeds" "$status" 0
check "mvn asked decant for the POM again and got it" "$(answered gson-2.11.0.pom)" 200
check "no .lastUpdated file left" "$(last_updated "$repo")" ""

begin "E. Ranges and tags"
rule '{"target":{"ecosystem":"maven","name":{"kind":"exact","value":"com.google.code.gson:gson"},"versions":{"exact":["2.11.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario E"}'
dir=$(mvn_project "$MVNW/e-range" "com.google.code.gson:gson:[2.10,2.12)")
mvnin ci-a "$(fresh e-range)" "$dir" "$DEP:list"
check "mvn exits 0" "$status" 0
check "[2.10,2.12) resolves" "$(resolved com.google.code.gson:gson)" 2.10.1
check "upstream never sent a gson 2.11.0 file" "$(fetched /gson-2.11.0.pom)$(fetched /gson-2.11.0.jar)" 00
rule '{"target":{"ecosystem":"maven","name":{"kind":"exact","value":"com.google.code.gson:gson"},"versions":{"exact":["2.15.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario E"}'
mget ci-a com/google/code/gson/gson/maven-metadata.xml > /dev/null
cp "$OUT/body" "$OUT/metadata.xml"
echo "maven-metadata.xml as served: HTTP $code, $(grep -oE '<(latest|release)>[^<]*' "$OUT/metadata.xml" | tr '\n' ' ')"
check "maven-metadata.xml lists neither 2.11.0 nor 2.15.0" "$(grep -cE '<version>2\.1[15]\.0</version>' "$OUT/metadata.xml")" 0
check "<latest> and <release> name 2.14.0" "$(grep -oE '<(latest|release)>[^<]*' "$OUT/metadata.xml" | cut -d'>' -f2 | sort -u)" 2.14.0
mget ci-a com/google/code/gson/gson/maven-metadata.xml.sha1 > /dev/null
check "maven-metadata.xml.sha1 is the served document's" "$(cat "$OUT/body")" "$(shasum -a 1 "$OUT/metadata.xml" | cut -d' ' -f1)"
mget ci-a com/google/code/gson/gson/2.15.0/gson-2.15.0.jar.sha1
check "a withheld version's sidecar gets 403" "$code" 403
dir=$(mvn_project "$MVNW/e-release" com.google.code.gson:gson:RELEASE)
mvnin ci-a "$(fresh e-release)" "$dir" "$DEP:list"
check "mvn exits 0" "$status" 0
check "gson:RELEASE resolves" "$(resolved com.google.code.gson:gson)" 2.14.0
mvnin ci-a "$(fresh e-strict)" "$dir" -U -C "$DEP:list"
check "the strict -U -C run exits 0" "$status" 0
check "and resolves" "$(resolved com.google.code.gson:gson)" 2.14.0
check "and prints 0 checksum warnings" "$(grep -ci checksum "$OUT/mvn.out")" 0
check "upstream never sent a gson 2.15.0 file" "$(fetched /gson-2.15.0.pom)$(fetched /gson-2.15.0.jar)" 00
echo "metadata_filtered rows: $(db "select count(*) from audit_event where rowid > $mark and kind = 'metadata_filtered'")"
db "select kind, consumer_id, json_extract(detail, '$.groups[0].versions'), json_extract(detail, '$.groups[1].versions') from audit_event where rowid > $mark and kind = 'metadata_filtered' limit 3"

begin "G. Upstream faults"
dir=$(mvn_project "$MVNW/g-503" org.jsoup:jsoup:1.17.2)
repo=$(fresh g-503)
faults -fail jsoup-1.17.2.pom.sha1=503
echo "faults restarted with -fail jsoup-1.17.2.pom.sha1=503"
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "mvn exits non-zero" "$(failed)" yes
check "upstream answered the cold .pom.sha1 with 503 each time" "$(upstream_statuses jsoup-1.17.2.pom.sha1 | tr ' ' '\n' | sort -u)" 503
check "decant answered each of mvn's four attempts at the .pom with 502" "$(answered jsoup-1.17.2.pom)" "502 502 502 502"
check "the failing run leaves the .pom's .lastUpdated" "$(last_updated "$repo")" org/jsoup/jsoup/1.17.2/jsoup-1.17.2.pom.lastUpdated
faults
echo "faults restarted with no fault; the next run has no -U"
rerun
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "the next run succeeds" "$status" 0
check "mvn asked for the .pom again and got it" "$(answered jsoup-1.17.2.pom)" 200
check "jsoup resolved" "$(resolved org.jsoup:jsoup)" 1.17.2
check "no .lastUpdated file left" "$(last_updated "$repo")" ""

dir=$(mvn_project "$MVNW/g-delay" joda-time:joda-time:2.12.7)
repo=$(fresh g-delay)
faults -delay joda-time-2.12.7.pom.sha1=35s
echo "faults restarted with -delay joda-time-2.12.7.pom.sha1=35s"
start=$(date +%s)
mvnin ci-a "$repo" "$dir" "$DEP:list"
echo "the run took $(($(date +%s) - start)) s"
check "mvn exits non-zero" "$(failed)" yes
check "decant answered each of mvn's four attempts at the .pom with 502" "$(answered joda-time-2.12.7.pom)" "502 502 502 502"
check "each 502 came after decant's 30-second header timeout" \
	"$(tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep 'joda-time-2.12.7.pom status=502' | grep -oE 'ms=[0-9]+' | cut -d= -f2 | awk '$1 >= 30000 && $1 < 35000 {n++} END {print n + 0}')" 4
check "the failing run leaves the .pom's .lastUpdated" "$(last_updated "$repo")" joda-time/joda-time/2.12.7/joda-time-2.12.7.pom.lastUpdated
faults
echo "faults restarted with no fault; the next run has no -U"
rerun
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "the next run succeeds" "$status" 0
check "mvn asked for the .pom again and got it" "$(answered joda-time-2.12.7.pom)" 200
check "joda-time resolved" "$(resolved joda-time:joda-time)" 2.12.7
check "no .lastUpdated file left" "$(last_updated "$repo")" ""

dir=$(mvn_project "$MVNW/g-404" joda-time:joda-time:9.9.9)
repo=$(fresh g-404)
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "a version upstream does not have fails" "$(failed)" yes
check "mvn prints Could not find artifact" "$(grep -c 'Could not find artifact joda-time:joda-time:jar:9.9.9' "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
check "decant answered the .pom and the jar with 404" "$(answered joda-time-9.9.9.pom) $(answered joda-time-9.9.9.jar)" "404 404"
check "the run leaves a .lastUpdated for each" "$(last_updated "$repo")" "joda-time/joda-time/9.9.9/joda-time-9.9.9.jar.lastUpdated joda-time/joda-time/9.9.9/joda-time-9.9.9.pom.lastUpdated"
rerun
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "mvn caches the miss: the next run fails without asking decant" "$(failed) $(answered joda-time-9.9.9.pom)$(answered joda-time-9.9.9.jar)" "yes "

say "F. Unlisted version, against Maven Central"
scripts/slice-e2e/serve.sh -stop
export E2E_MAVEN=$CENTRAL/
scripts/slice-e2e/serve.sh -osv "http://$MIRROR"
check "maven-central reads Maven Central itself" "$(jq -r --arg id "$MREPO" '.repositories[] | select(.id == $id) | .upstream' "$E2E_DIR/config.json")" "$CENTRAL/"
begin "F. asm:asm 2.2.3"
asm_meta=$OUT/asm-maven-metadata.xml
curl -sSf -A decant-slice-e2e -o "$asm_meta" "$CENTRAL/asm/asm/maven-metadata.xml" && asm_got=yes || asm_got=no
check "Central's asm:asm maven-metadata.xml downloads and lists versions" "$asm_got $(grep -c '<version>' "$asm_meta" 2>/dev/null | awk '{print ($1 > 0) ? "listed" : "empty"}')" "yes listed"
check "Central's asm:asm maven-metadata.xml does not list 2.2.3" "$(grep -c '<version>2.2.3</version>' "$asm_meta" 2>/dev/null)" 0
dir=$(mvn_project "$MVNW/f" asm:asm:2.2.3)
repo=$(fresh f)
mvnin ci-a "$repo" "$dir" "$DEP:list"
check "mvn exits 0" "$status" 0
check "asm resolved" "$(resolved asm:asm)" 2.2.3
check "the jar matches Central's .sha1" "$(local_sha1 "$repo" asm/asm/2.2.3/asm-2.2.3.jar)" "$(central_sha1 asm/asm/2.2.3/asm-2.2.3.jar)"
check "artifact_served for the jar names version 2.2.3" "$(db "select version from audit_event where rowid > $mark and kind = 'artifact_served' and package = 'asm:asm' and version = '2.2.3'" | sort -u)" 2.2.3
check "decant read no asm:asm maven-metadata.xml" "$(db "select count(*) from cache_metadata where repo = '$MREPO' and ref like 'asm/asm/maven-metadata.xml%'")" 0
events asm:asm

scripts/slice-e2e/reset.sh -cache
say "Result: $fails failed checks"
[ "$fails" = 0 ]
