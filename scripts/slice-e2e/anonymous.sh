#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# anonymous.sh runs the P36 live scenarios A to H with npm 11.7.0, pip 26.2.1, mvn 3.10.2 and
# dotnet SDK 11.0.100, and prints a transcript. Every client pulls with no credential from an
# allowed range. It starts its own processes and stops them on exit: osv-mirror serving
# data/osv-mirror, one fakeupstream each for registry.npmjs.org, pypi.org,
# files.pythonhosted.org, Maven Central and api.nuget.org, xffproxy listening on E2E_PROXY
# (default [::1]:18190), and decant serve (serve.sh -fresh) with npm-public, pypi-public,
# maven-central, nuget-public and nuget-private, each reading its fakeupstream. decant's first
# OSV poll reads the mirror and so takes in the crafted records of slices 1 to 3:
# MAL-DECANT-TEST-0001 to 0004 for left-pad, pyjokes, com.github.lalyos:jfiglet 0.0.9 and
# Ardalis.GuardClauses 1.0.1.0.
#
# Each scenario starts from reset.sh -cache, Maven's thresholds at block_at: critical (as
# maven.sh sets them), and the four public repositories admitting anonymous consumers from
# ::1/128 and 127.0.0.0/8. nuget-private never admits them. decant listens on 127.0.0.1, so a
# client that talks to it directly has the source 127.0.0.1. In G, the clients talk to xffproxy
# on [::1], which dials decant from 127.0.0.1, so their own address is ::1.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/anonymous.sh [A B C D E F G H]
#
# With no argument it runs every scenario. H stops everything else and runs slice 1 to 3's
# end-to-end scripts, each on a fresh database of its own. The mirror needs
# go run ./scripts/osv-mirror build for npm and for -ecosystem PyPI, Maven and NuGet.
# E2E_UP, E2E_PYPI_UP, E2E_FILES_UP, E2E_MAVEN_UP, E2E_NUGET_UP, E2E_MIRROR and E2E_PROXY move
# the fakeupstreams, the mirror and xffproxy.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
UP=${E2E_UP:-127.0.0.1:18183}
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
PUP=${E2E_PYPI_UP:-127.0.0.1:18185}
FUP=${E2E_FILES_UP:-127.0.0.1:18186}
MUP=${E2E_MAVEN_UP:-127.0.0.1:18187}
NUP=${E2E_NUGET_UP:-127.0.0.1:18189}
PROXY=${E2E_PROXY:-[::1]:18190}
PGW=http://$PROXY
# npm looks up an IPv6 literal such as [::1] as a host name and fails with ENOTFOUND, so npm
# reaches xffproxy as localhost, which it resolves to ::1.
NPGW=http://localhost:${PROXY##*:}
CENTRAL=https://repo.maven.apache.org/maven2
DEP=org.apache.maven.plugins:maven-dependency-plugin:3.11.0
LOCKS=scripts/slice-e2e/lockfiles
PUBLIC="$REPO $PREPO $MREPO $NREPO"
LOOPBACK='["::1/128","127.0.0.0/8"]'
scenarios=${*:-A B C D E F G H}
for e in npm PyPI Maven NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

# stop_all stops decant and every process that start started.
stop_all() {
	local f
	scripts/slice-e2e/serve.sh -stop
	for f in "$E2E_DIR"/anon-*.pid; do
		[ -f "$f" ] || continue
		kill "$(cat "$f")" 2>/dev/null || true
		rm -f "$f"
	done
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/xffproxy ./scripts/slice-e2e/xffproxy
# start NAME CMD... (re)starts CMD in the background as anon-NAME, with its stderr in
# $E2E_DIR/anon-NAME.err, and waits until it says that it listens.
start() {
	local name=anon-$1 pid
	shift
	if [ -f "$E2E_DIR/$name.pid" ]; then
		pid=$(cat "$E2E_DIR/$name.pid")
		kill "$pid" 2>/dev/null || true
		while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done
	fi
	"$@" 2> "$E2E_DIR/$name.err" &
	echo $! > "$E2E_DIR/$name.pid"
	for _ in $(seq 1 50); do grep -qE 'listening|xffproxy: ' "$E2E_DIR/$name.err" && return; sleep 0.1; done
	echo "$name did not start" >&2
	exit 1
}
# The fakeupstreams' request logs are $E2E_DIR/anon-NAME.log. Each function (re)starts one with
# the given flags, such as -corrupt FILE.
npm_up() { start npm bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/anon-npm.log" "$@"; }
pypi_up() { start pypi bin/fakeupstream -proxy https://pypi.org -addr "$PUP" -log "$E2E_DIR/anon-pypi.log"; }
files_up() { start files bin/fakeupstream -proxy https://files.pythonhosted.org -addr "$FUP" -log "$E2E_DIR/anon-files.log" "$@"; }
maven_up() { start maven bin/fakeupstream -proxy "$CENTRAL" -addr "$MUP" -log "$E2E_DIR/anon-maven.log" "$@"; }
nuget_up() { start nuget bin/fakeupstream -proxy https://api.nuget.org -addr "$NUP" -log "$E2E_DIR/anon-nuget.log" "$@"; }
for u in npm pypi files maven nuget; do : >> "$E2E_DIR/anon-$u.log"; done
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
echo $! > "$E2E_DIR/anon-mirror.pid"
npm_up
pypi_up
files_up
maven_up
nuget_up
start proxy bin/xffproxy -listen "$PROXY" -target "$GW"
export E2E_PYPI=http://$PUP/ E2E_PYPI_FILES=http://$FUP/packages/ E2E_MAVEN=http://$MUP/ E2E_NUGET=http://$NUP/ E2E_NUGET_PRIVATE=http://$NUP/
# serve (re)starts decant on the same database with the given serve.sh flags, such as -trusted.
serve() {
	scripts/slice-e2e/serve.sh -stop
	scripts/slice-e2e/serve.sh -upstream "http://$UP" -osv "http://$MIRROR" "$@"
	echo "trusted_proxies: $(jq -c .trusted_proxies "$E2E_DIR/config.json")"
}
scripts/slice-e2e/serve.sh -stop
serve -fresh
# The setups come after serve.sh -fresh, which replaces the tokens that npm_setup writes.
npm_setup
pip_setup
maven_setup
nuget_setup

# Client settings. npm, mvn and dotnet each get one file per way of reaching decant, named after
# the account whose token it holds, or no-token (npm) or anonymous (mvn and dotnet) for none.
# Secrets never print.
npmrc() {
	(umask 077 && printf 'registry=%s\nupdate-notifier=false\ncache=%s/cache\n%s' "$2" "$NPMW" "${3:-}" > "$NPMW/npmrc-$1")
}
npmrc no-token-proxy "$NPGW/$REPO/"
npmrc ci-a-proxy "$NPGW/$REPO/" "//${NPGW#http://}/$REPO/:_authToken=$(token ci-a)"
# M11: the token is keyed to 127.0.0.1, and the registry is at localhost.
npmrc ci-a-localhost "http://localhost:${E2E_GW##*:}/$REPO/" "//$E2E_GW/$REPO/:_authToken=$(token ci-a)"
maven_settings
# mvn_settings NAME URL [ACCOUNT] writes settings-NAME.xml: one mirror for every repository, URL.
# With ACCOUNT, mvn sends that account's token on every request, because the active profile sets
# aether.transport.http.preemptiveAuth.
mvn_settings() {
	local server=""
	[ -z "${3:-}" ] || server=$(printf '  <servers><server><id>decant</id><username>%s</username><password>%s</password></server></servers>\n  <profiles><profile><id>preemptive</id><properties><aether.transport.http.preemptiveAuth>true</aether.transport.http.preemptiveAuth></properties></profile></profiles>\n  <activeProfiles><activeProfile>preemptive</activeProfile></activeProfiles>' "$3" "$(token "$3")")
	(umask 077 && printf '<settings>\n  <mirrors><mirror><id>decant</id><mirrorOf>*</mirrorOf><url>%s</url></mirror></mirrors>\n%s\n</settings>\n' "$2" "$server" > "$MVNW/settings-$1.xml")
}
mvn_settings anonymous "$GW/$MREPO/"
mvn_settings anonymous-proxy "$PGW/$MREPO/"
mvn_settings ci-a-preemptive "$GW/$MREPO/" ci-a
nuget_settings
nuget_config anonymous "$GW/$NREPO/v3/index.json"
nuget_config anonymous-proxy "$PGW/$NREPO/v3/index.json"
nuget_config ci-a-private "$GW/$NPRIVATE/v3/index.json" ci-a

# ranges RANGES sets the anonymous ranges of every public repository and prints them.
ranges() {
	local r
	echo "\$ curl -X PUT $API/repositories/{$(echo "$PUBLIC" | tr ' ' ,)}/anonymous -d '{\"enabled\":true,\"ranges\":$1}'"
	for r in $PUBLIC; do api PUT "/repositories/$r/anonymous" -d "{\"enabled\":true,\"ranges\":$1}" > /dev/null; done
	echo "anonymous access: $(for r in $PUBLIC $NPRIVATE; do echo "$r $(api GET "/repositories/$r/anonymous" | jq -c .)"; done | paste -sd' ' -)"
}
thresholds() { api PUT /settings -d "$(api GET /settings | jq -c '.thresholds.maven = {block_at: "critical", warn_at: "medium"}')" > /dev/null; }
# since marks the audit table, decant's access log and the fakeupstream logs; the helpers below
# read what came after the mark.
since() {
	local u
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	served=$(wc -l < "$E2E_DIR/serve.log")
	for u in npm pypi files maven nuget; do printf -v "logged_$u" %d "$(wc -l < "$E2E_DIR/anon-$u.log")"; done
}
begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	thresholds
	ranges "$LOOPBACK"
	since
}
# consumers prints each consumer that the request events of repository $1 name since the mark:
# its ID, its kind (1 service, 3 anonymous), whether it names a credential, and its source.
consumers() {
	db "select distinct consumer_id || ' ' || consumer_kind || ' ' || iif(credential_id = '', 'no-credential', 'credential') || ' ' || source
		from audit_event where rowid > $mark and repo = '$1' and actor = '' order by 1" | paste -sd, -
}
events() { db "select count(*) from audit_event where rowid > $mark and repo = '$1' and actor = ''"; }
# fetched counts the requests that fakeupstream $1 got since the mark whose path ends with $2.
fetched() {
	local n=logged_$1
	tail -n +$((${!n} + 1)) "$E2E_DIR/anon-$1.log" | jq -r .path | grep -c -- "$2\$" || true
}
corrupted() {
	local n=logged_$1
	tail -n +$((${!n} + 1)) "$E2E_DIR/anon-$1.log" | jq -r 'select(.corrupted) | .path' | sort -u
}
# statuses lists, in order, the statuses decant answered since the mark for gateway paths that
# match the regular expression $1, challenges included.
statuses() {
	tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep -E "path=[^ ]*$1 " |
		grep -oE 'status=[0-9]+' | cut -d= -f2 | paste -sd' ' -
}
challenges() { statuses '' | tr ' ' '\n' | grep -c '^401$' || true; }
uniq_statuses() { statuses "$1" | tr ' ' '\n' | sort -u | paste -sd' ' -; }
failed() { [ "$status" != 0 ] && echo yes || echo no; }
gzipped() { [ "$(head -c 2 "$OUT/body" | xxd -p)" = 1f8b ]; }
# fetch AUTH URL [CURL ARGS...] fetches URL with curl, with no credential (AUTH none) or with an
# account's token (bearer:ACCOUNT or basic:ACCOUNT). It prints the command, the status, the
# request ID, any Location and a short body, and keeps the body in $OUT/body.
fetch() {
	local auth=$1 url=$2 user=${1#*:} shown="" creds=() a
	shift 2
	case $auth in
	bearer:*) creds=(-H "Authorization: Bearer $(token "$user")") shown="-H 'Authorization: Bearer <token of $user>' " ;;
	basic:*) creds=(-u "$user:$(token "$user")") shown="-u $user:<token of $user> " ;;
	esac
	for a in "$@"; do case $a in -*) shown+="$a " ;; *) shown+="'$a' " ;; esac; done
	echo "\$ curl $shown$url"
	code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' ${creds[@]+"${creds[@]}"} "$@" "$url")
	rid=$(grep -i '^x-request-id:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	location=$( (grep -i '^location:' "$OUT/headers" || true) | tr -d '\r' | cut -d' ' -f2)
	size=$(wc -c < "$OUT/body" | tr -d ' ')
	echo "HTTP $code, X-Request-Id $rid, ${location:+Location $location, }$size body bytes"
	if [ "$size" -lt 1024 ] && ! zipped && ! gzipped; then cat "$OUT/body"; echo; fi
}
event() { db "select kind || ' ' || consumer_id || ' ' || reason || ' ' || coalesce(finding_ids, '') from audit_event where request_id = '$1'"; }
project() {
	rm -rf "${NPMW:?}/${1:?}"
	mkdir -p "$NPMW/$1"
	if [ -n "${2:-}" ]; then cp "$LOCKS/$2/package.json" "$LOCKS/$2/package-lock.json" "$NPMW/$1/"; else echo '{"name":"p","version":"1.0.0"}' > "$NPMW/$1/package.json"; fi
	echo "$NPMW/$1"
}
installed() { jq -r .version "$1/node_modules/$2/package.json" 2>/dev/null || echo none; }
npm_request_id() { grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" | head -1 | cut -d' ' -f3; }
fresh() {
	rm -rf "${MVNW:?}/repo-$1"
	cp -R "$MVNW/warm" "$MVNW/repo-$1"
	echo "$MVNW/repo-$1"
}
resolved() { sed -nE "s/^\[INFO\] +$1:jar:([^:]+):.*/\1/p" "$OUT/mvn.out" | head -1; }
saved_wheels() { find "$PIPW/run" -type f -name '*.whl' -exec basename {} \; | sort | paste -sd, -; }
printed() { grep -cF -- "$2" "$OUT/$1.out" || true; }
# file_of prints the path of a file in repository $1 that no crafted record or scenario rule
# covers.
file_of() {
	case $1 in
	"$REPO") echo is-number/-/is-number-6.0.0.tgz ;;
	"$PREPO") echo files/six/six-1.17.0-py2.py3-none-any.whl ;;
	"$MREPO") echo com/google/code/gson/gson/2.10.1/gson-2.10.1.jar ;;
	*) echo v3-flatcontainer/bytesize/2.1.0/bytesize.2.1.0.nupkg ;;
	esac
}

say "Setup: npm $(npm --version), $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(mvn -v | head -1 | cut -d' ' -f1-3), dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version); fakeupstreams on $UP, $PUP, $FUP, $MUP and $NUP; xffproxy on $PROXY; OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -)"
echo "crafted rows: $(db "select advisory_id || ' ' || package || ' ' || versions from osv_affected where advisory_id like 'MAL-DECANT-TEST-%' order by advisory_id" | paste -sd, -)"
begin "Setup: anonymous access, and a local repository warmed through decant with no credential"
check "an anonymous_access_changed event for each public repository" \
	"$(db "select repo from audit_event where kind = 'anonymous_access_changed' order by repo" | paste -sd' ' -)" "$MREPO $REPO $NREPO $PREPO"
dir=$(mvn_project "$MVNW/warm-project")
mvnin anonymous "$MVNW/warm" "$dir" "$DEP:list"
check "the warm-up exits 0" "$status" 0
echo "warm repository: $(find "$MVNW/warm" -name '*.jar' | wc -l | tr -d ' ') jars through $(events "$MREPO") audited requests"
check "every one of them anonymous, from 127.0.0.1" "$(consumers "$MREPO")" "anonymous 3 no-credential 127.0.0.1"
check "and no challenge" "$(challenges)" 0

if [[ $scenarios == *A* ]]; then
	begin "A. Never-seen version"
	dir=$(project a left-pad)
	npmin "$dir" no-token ci
	id=$(npm_request_id)
	check "npm ci of the left-pad lockfile fails" "$(failed)" yes
	check "npm prints the refusal with a request ID" "$(grep -cE "decant refused left-pad@1.3.0 \(malware\), request ID [0-9a-f]{32}$" "$OUT/npm.err")" 1
	check "the request ID is an anonymous refusal naming the record" "$(event "$id")" 'artifact_refused anonymous malware ["MAL-DECANT-TEST-0001"]'
	check "upstream never sent left-pad-1.3.0.tgz" "$(fetched npm /left-pad-1.3.0.tgz)" 0

	pipin no-token download --no-deps -r "$PWD/$LOCKS/pip-pyjokes/requirements.txt"
	id=$(grep -oE "decant-refused=malware-[0-9a-f]{32}" "$OUT/pip.err" | head -1 | cut -d- -f3)
	check "pip download of the pyjokes pin fails" "$(failed)" yes
	check "pip prints the refusal and the request ID" "$(grep -cE "403 Client Error: Forbidden for url: $GW/$PREPO/files/pyjokes/pyjokes-0.8.3-py3-none-any.whl\?decant-refused=malware-[0-9a-f]{32}( |$)" "$OUT/pip.err")" 1
	check "the request ID is an anonymous refusal naming the record" "$(event "$id")" 'artifact_refused anonymous malware ["MAL-DECANT-TEST-0002"]'
	check "no wheel saved" "$(saved_wheels)" ""

	dir=$(mvn_project "$MVNW/a" com.github.lalyos:jfiglet:0.0.9)
	mvnin anonymous "$(fresh a)" "$dir" "$DEP:list"
	check "a build that pins jfiglet 0.0.9 fails" "$(failed)" yes
	check "mvn names the POM it could not transfer, and the 403" "$(printed mvn "Could not transfer artifact com.github.lalyos:jfiglet:pom:0.0.9 from/to decant ($GW/$MREPO/): HTTP Status: 403")" 1
	check "decant answered the .pom once, with a 403" "$(statuses jfiglet-0.0.9.pom)" 403
	check "one anonymous refusal naming the record" \
		"$(db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_refused' and consumer_id = 'anonymous' and finding_ids = '[\"MAL-DECANT-TEST-0003\"]'")" 1
	check "upstream never sent jfiglet-0.0.9.pom or jfiglet-0.0.9.jar" "$(fetched maven /jfiglet-0.0.9.pom)$(fetched maven /jfiglet-0.0.9.jar)" 00

	dir=$(nuget_project "$NUGW/a" "Ardalis.GuardClauses:[1.0.1]")
	dotnetin anonymous "$dir"
	check "an exact pin of Ardalis.GuardClauses 1.0.1 fails" "$(failed)" yes
	check "with NU1102" "$(printed dotnet 'error NU1102: Unable to find package Ardalis.GuardClauses with version (= 1.0.1)')" 1
	check "an anonymous metadata_filtered event withheld 1.0.1" \
		"$(db "select count(*) from audit_event where rowid > $mark and kind = 'metadata_filtered' and consumer_id = 'anonymous' and package = 'ardalis.guardclauses' and detail like '%\"1.0.1\"%'" | sed 's/^[1-9][0-9]*$/yes/')" yes

	echo "Anonymous curl requests for each crafted version's file"
	fetch none "$GW/$REPO/left-pad/-/left-pad-1.3.0.tgz"
	check "npm: 403" "$code $(event "$rid")" '403 artifact_refused anonymous malware ["MAL-DECANT-TEST-0001"]'
	fetch none "$GW/$PREPO/files/pyjokes/pyjokes-0.8.3-py3-none-any.whl"
	check "PyPI: 302 to the refusal" "$code $location $(event "$rid")" "302 ?decant-refused=malware-$rid artifact_refused anonymous malware [\"MAL-DECANT-TEST-0002\"]"
	fetch none "$GW/$MREPO/com/github/lalyos/jfiglet/0.0.9/jfiglet-0.0.9.pom"
	check "Maven: 403" "$code $(event "$rid")" '403 artifact_refused anonymous malware ["MAL-DECANT-TEST-0003"]'
	check "whose body names the reason and the request ID" "$(jq -r .error "$OUT/body")" "decant refused com.github.lalyos:jfiglet 0.0.9 (malware), request ID $rid"
	fetch none "$GW/$NREPO/v3-flatcontainer/ardalis.guardclauses/1.0.1/ardalis.guardclauses.1.0.1.nupkg"
	check "NuGet: 403" "$code $(event "$rid")" '403 artifact_refused anonymous malware ["MAL-DECANT-TEST-0004"]'
	for r in $PUBLIC; do
		check "$r: each of $(events "$r") events is anonymous, from 127.0.0.1" "$(consumers "$r")" "anonymous 3 no-credential 127.0.0.1"
	done
	check "no challenge" "$(challenges)" 0
fi

if [[ $scenarios == *B* ]]; then
	begin "B. Corrupt file"
	npm_up -corrupt is-number-7.0.0.tgz
	files_up -corrupt six-1.16.0-py2.py3-none-any.whl
	maven_up -corrupt gson-2.10.1.jar
	nuget_up -corrupt bytesize.2.1.0.nupkg
	echo "fakeupstreams restarted with -corrupt is-number-7.0.0.tgz, six-1.16.0-py2.py3-none-any.whl, gson-2.10.1.jar and bytesize.2.1.0.nupkg"
	dir=$(project b is-number)
	npmin "$dir" no-token ci --fetch-retries=0
	check "npm ci fails" "$(failed)" yes
	check "npm prints the 502 with a request ID" "$(grep -cE "npm error 502 Bad Gateway - GET $GW/$REPO/is-number/-/is-number-7.0.0.tgz - .*request ID [0-9a-f]{32}" "$OUT/npm.err")" 1
	check "decant answered the tarball with 502" "$(uniq_statuses is-number-7.0.0.tgz)" 502
	check "nothing installed" "$(installed "$dir" is-number)" none

	pipin no-token download --no-deps six==1.16.0
	check "pip download fails" "$(failed)" yes
	check "pip prints the 502s" "$(grep -c 'too many 502 error responses' "$OUT/pip.err" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every wheel request with 502" "$(uniq_statuses six-1.16.0-py2.py3-none-any.whl)" 502
	check "no wheel saved" "$(saved_wheels)" ""

	dir=$(mvn_project "$MVNW/b" com.google.code.gson:gson:2.10.1)
	repo=$(fresh b)
	mvnin anonymous "$repo" "$dir" "$DEP:list"
	check "mvn fails" "$(failed)" yes
	check "mvn prints the 502" "$(grep -c 'gson:jar:2.10.1.*502' "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every jar request with 502" "$(uniq_statuses gson-2.10.1.jar)" 502
	check "no jar saved" "$(find "$repo/com/google/code/gson" -name '*.jar' 2>/dev/null | wc -l | tr -d ' ')" 0

	dir=$(nuget_project "$NUGW/b" "ByteSize:[2.1.0]")
	dotnetin anonymous "$dir"
	check "dotnet restore fails" "$(failed)" yes
	check "dotnet prints the 502" "$(printed dotnet '502 (Bad Gateway)' | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every .nupkg request with 502" "$(uniq_statuses bytesize.2.1.0.nupkg)" 502
	check "no package in the package folder" "$(find "$packages" -iname '*.nupkg' 2>/dev/null | wc -l | tr -d ' ')" 0

	echo "Anonymous curl requests for each corrupted file"
	for f in "$REPO is-number/-/is-number-7.0.0.tgz" "$PREPO files/six/six-1.16.0-py2.py3-none-any.whl" "$MREPO com/google/code/gson/gson/2.10.1/gson-2.10.1.jar" "$NREPO v3-flatcontainer/bytesize/2.1.0/bytesize.2.1.0.nupkg"; do
		fetch none "$GW/${f% *}/${f#* }"
		check "${f% *}: 502 with no file bytes and the request ID" "$code $( ((size < 1024)) && ! zipped && ! gzipped && echo none || echo bytes) $(grep -c "$rid" "$OUT/body")" "502 none 1"
	done
	check "every upstream served the corrupted file" "$(for u in npm files maven nuget; do corrupted $u | xargs -n1 basename; done | paste -sd' ' -)" \
		"is-number-7.0.0.tgz six-1.16.0-py2.py3-none-any.whl gson-2.10.1.jar bytesize.2.1.0.nupkg"
	check "no cache_artifact row for a corrupted file" "$(db "select count(*) from cache_artifact where key like '%is-number-7.0.0.tgz' or key like '%six-1.16.0-py2.py3-none-any.whl' or key like '%gson-2.10.1.jar' or key like '%bytesize.2.1.0.nupkg'")" 0
	check "every integrity_mismatch event is anonymous" "$(db "select distinct consumer_id from audit_event where rowid > $mark and reason = 'integrity_mismatch'")" anonymous
	check "one per 502" "$(db "select count(*) from audit_event where rowid > $mark and reason = 'integrity_mismatch'")" "$(statuses '' | tr ' ' '\n' | grep -c '^502$')"
	for r in $PUBLIC; do check "$r: every event is anonymous, from 127.0.0.1" "$(consumers "$r")" "anonymous 3 no-credential 127.0.0.1"; done
	npm_up
	files_up
	maven_up
	nuget_up
	echo "fakeupstreams restarted without -corrupt"
fi

if [[ $scenarios == *C* ]]; then
	begin "C. Audit failure"
	echo "failure_mode: $(api GET /settings | jq -c .failure_mode)"
	trigger="CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;"
	echo "\$ sqlite3 decant.db \"$trigger\""
	db "$trigger"
	for r in $PUBLIC; do
		fetch none "$GW/$r/$(file_of "$r")"
		check "$r: 503 with no file bytes and the request ID" "$code $(zipped || gzipped && echo bytes || echo none) $(grep -c "$rid" "$OUT/body")" "503 none 1"
		check "$r: no audit row for the request" "$(db "select count(*) from audit_event where request_id = '$rid'")" 0
	done
	echo "\$ sqlite3 decant.db \"DROP TRIGGER audit_fail;\""
	db "DROP TRIGGER audit_fail;"
	for r in $PUBLIC; do
		fetch none "$GW/$r/$(file_of "$r")" > /dev/null
		check "$r: after DROP TRIGGER, 200 with the file, served to anonymous" "$code $(zipped || gzipped && echo bytes || echo none) $(event "$rid")" "200 bytes artifact_served anonymous no_findings "
	done
fi

if [[ $scenarios == *D* ]]; then
	begin "D. Two consumers, one of them anonymous"
	for t in 'npm is-number 7.0.0' 'pypi six 1.16.0' 'maven com.google.code.gson:gson 2.11.0' 'nuget newtonsoft.json 13.0.3'; do
		read -r eco name version <<<"$t"
		rule "{\"target\":{\"ecosystem\":\"$eco\",\"name\":{\"kind\":\"exact\",\"value\":\"$name\"},\"versions\":{\"exact\":[\"$version\"]}},\"scope\":{\"kind\":\"anonymous\"},\"action\":\"block\",\"reason\":\"scenario D\"}"
	done
	dir=$(project d-anonymous)
	npmin "$dir" no-token install is-number
	check "npm with no token installs is-number 6.0.0, the newest it sees" "$status $(installed "$dir" is-number)" "0 6.0.0"
	rm -rf "$NPMW/cache"
	echo "npm cache emptied, so token A's run asks the gateway"
	dir=$(project d-ci-a)
	npmin "$dir" ci-a install is-number
	check "npm with token A installs is-number 7.0.0" "$status $(installed "$dir" is-number)" "0 7.0.0"
	check "upstream sent the is-number packument once" "$(fetched npm /is-number)" 1
	check "one cache_metadata row for it" "$(db "select count(*) from cache_metadata where repo = '$REPO' and ref like 'is-number%'")" 1

	pipin no-token index versions six
	check "pip with no token does not see 1.16.0" "$status $(grep -c '1\.16\.0' "$OUT/pip.out")" "0 0"
	pipin ci-a index versions six
	check "pip with token A sees 1.16.0" "$(grep -cE 'Available versions:.* 1\.16\.0(,|$)' "$OUT/pip.out")" 1
	pipin ci-a download --no-deps six==1.16.0
	check "and downloads it" "$status $(saved_wheels)" "0 six-1.16.0-py2.py3-none-any.whl"
	check "upstream sent simple/six/ once and the JSON API document once" "$(fetched pypi /simple/six/) $(fetched pypi /pypi/six/json)" "1 1"

	dir=$(mvn_project "$MVNW/d" "com.google.code.gson:gson:[2.10,2.12)")
	mvnin anonymous "$(fresh d-anonymous)" "$dir" "$DEP:list"
	check "mvn with no token resolves [2.10,2.12) to 2.10.1" "$status $(resolved com.google.code.gson:gson)" "0 2.10.1"
	mvnin ci-a-preemptive "$(fresh d-ci-a)" "$dir" "$DEP:list"
	check "mvn with token A and preemptiveAuth resolves it to 2.11.0" "$status $(resolved com.google.code.gson:gson)" "0 2.11.0"
	check "upstream sent gson's maven-metadata.xml once" "$(fetched maven /com/google/code/gson/gson/maven-metadata.xml)" 1

	dir=$(nuget_project "$NUGW/d" Newtonsoft.Json:13.0.3)
	dotnetin anonymous "$dir"
	check "dotnet with no token restores" "$status" 0
	check "with NU1603" "$(printed dotnet 'warning NU1603: d depends on Newtonsoft.Json (>= 13.0.3) but Newtonsoft.Json 13.0.3 was not found. Newtonsoft.Json 13.0.4 was resolved instead.')" 1
	fetch basic:ci-a "$GW/$NREPO/v3-flatcontainer/newtonsoft.json/index.json" > /dev/null
	check "token A's version list lists 13.0.3" "$code $(jq -r '.versions[]' "$OUT/body" | grep -cx 13.0.3)" "200 1"
	fetch basic:ci-a "$GW/$NREPO/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"
	check "and token A gets the package" "$code $(event "$rid")" "200 artifact_served ci-a no_findings "
	check "upstream sent the version list once" "$(fetched nuget /v3-flatcontainer/newtonsoft.json/index.json)" 1

	for t in "$REPO is-number 7.0.0" "$PREPO six 1.16.0" "$MREPO com.google.code.gson:gson 2.11.0" "$NREPO newtonsoft.json 13.0.3"; do
		read -r r name version <<<"$t"
		check "$r: what the anonymous consumer saw withheld $version, by the anonymous rule" \
			"$(db "select count(*) from audit_event where rowid > $mark and repo = '$r' and kind = 'metadata_filtered' and consumer_id = 'anonymous' and package = '$name' and detail like '%\"$version\"%' and detail like '%rule_block%'" | sed 's/^[1-9][0-9]*$/yes/')" yes
		check "$r: token A was served $version, from the same address" \
			"$(db "select distinct consumer_id || ' ' || source from audit_event where rowid > $mark and repo = '$r' and kind = 'artifact_served' and package = '$name' and version = '$version'")" "ci-a 127.0.0.1"
	done
fi

if [[ $scenarios == *E* ]]; then
	begin "E. Token holders on an anonymous repository"
	dir=$(project e-npm)
	npmin "$dir" ci-a install is-number
	check "npm with token A installs" "$status" 0
	check "each of its $(events "$REPO") events as itself" "$(consumers "$REPO")" "ci-a 1 credential 127.0.0.1"

	since
	pipin ci-a download --no-deps six
	check "pip with token A downloads" "$status" 0
	check "each of its $(events "$PREPO") events as itself" "$(consumers "$PREPO")" "ci-a 1 credential 127.0.0.1"

	dir=$(mvn_project "$MVNW/e" com.google.code.gson:gson:2.10.1)
	since
	mvnin ci-a "$(fresh e-ci-a)" "$dir" "$DEP:list"
	check "mvn with token A and no preemptiveAuth builds" "$status" 0
	check "each of its $(events "$MREPO") events as anonymous: decant never challenged, so mvn never sent the token" "$(consumers "$MREPO") $(challenges)" "anonymous 3 no-credential 127.0.0.1 0"
	since
	mvnin ci-a-preemptive "$(fresh e-preemptive)" "$dir" "$DEP:list"
	check "mvn with token A and aether.transport.http.preemptiveAuth=true builds" "$status" 0
	check "each of its $(events "$MREPO") events as itself" "$(consumers "$MREPO")" "ci-a 1 credential 127.0.0.1"

	dir=$(nuget_project "$NUGW/e" ByteSize:2.1.0)
	since
	dotnetin ci-a "$dir"
	check "dotnet with token A restores from $NREPO" "$status" 0
	check "each of its $(events "$NREPO") events as anonymous: decant never challenged, so dotnet never sent the token" "$(consumers "$NREPO") $(challenges)" "anonymous 3 no-credential 127.0.0.1 0"
	since
	dotnetin ci-a-private "$dir"
	check "dotnet with token A restores from $NPRIVATE, the same upstream with no anonymous access" "$status" 0
	check "each of its $(events "$NPRIVATE") events as itself" "$(consumers "$NPRIVATE")" "ci-a 1 credential 127.0.0.1"
	echo "decant challenged each of its $(statuses '' | wc -w | tr -d ' ') requests first: $(challenges) answered 401"

	since
	rm -rf "$NPMW/cache"
	dir=$(project e-localhost)
	echo "npmrc: registry http://localhost:${E2E_GW##*:}/$REPO/, token A keyed to //$E2E_GW/$REPO/ (M11)"
	npmin "$dir" ci-a-localhost install is-number
	check "npm installs" "$status" 0
	check "each of its $(events "$REPO") events as anonymous: npm dropped the token, whose host is not the registry's" "$(consumers "$REPO")" "anonymous 3 no-credential 127.0.0.1"
fi

if [[ $scenarios == *F* ]]; then
	begin "F. Outside the ranges"
	ranges '["10.0.0.0/8"]'
	since
	dir=$(project f)
	npmin "$dir" no-token install is-number
	check "npm fails" "$(failed)" yes
	check "with E401" "$(grep -c '^npm error code E401$' "$OUT/npm.err")" 1
	pipin no-token download --no-deps six
	check "pip fails, finding no version" "$(failed) $(grep -c 'No matching distribution found for six' "$OUT/pip.err")" "yes 1"
	check "because decant challenged its index request" "$(statuses /simple/six/)" 401
	dir=$(mvn_project "$MVNW/f" com.google.code.gson:gson:2.10.1)
	mvnin anonymous "$(fresh f)" "$dir" "$DEP:list"
	check "mvn fails" "$(failed)" yes
	check "with 401" "$(printed mvn "Could not transfer artifact com.google.code.gson:gson:pom:2.10.1 from/to decant ($GW/$MREPO/): HTTP Status: 401")" 1
	dir=$(nuget_project "$NUGW/f" ByteSize:2.1.0)
	dotnetin anonymous "$dir"
	check "dotnet fails" "$(failed)" yes
	check "with NU1301 and 401" "$(grep -c 'error NU1301: .*401 (Unauthorized)' "$OUT/dotnet.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every request with the challenge" "$(uniq_statuses '')" 401
	check "and wrote no request event" "$(db "select count(*) from audit_event where rowid > $mark and actor = ''")" 0
fi

if [[ $scenarios == *G* ]]; then
	begin "G. Behind a proxy"
	echo "xffproxy listens on $PROXY and forwards to decant at $GW, appending its peer to X-Forwarded-For. npm's registry is $NPGW/$REPO/, because npm fails to look up [::1]."
	serve -trusted 127.0.0.1/32
	ranges '["::1/128"]'
	since
	dir=$(project g)
	npmin "$dir" no-token-proxy install is-number
	check "npm with no token installs through xffproxy" "$status $(installed "$dir" is-number)" "0 7.0.0"
	echo "pip's index is $PGW/$PREPO/simple/"
	E2E_GW=$PROXY pipin no-token download --no-deps six
	check "pip with no token downloads through xffproxy" "$status $(saved_wheels)" "0 six-1.17.0-py2.py3-none-any.whl"
	dir=$(mvn_project "$MVNW/g" com.google.code.gson:gson:2.10.1)
	mvnin anonymous-proxy "$(fresh g)" "$dir" "$DEP:list"
	check "mvn with no token builds through xffproxy" "$status $(resolved com.google.code.gson:gson)" "0 2.10.1"
	dir=$(nuget_project "$NUGW/g" ByteSize:2.1.0)
	dotnetin anonymous-proxy "$dir"
	check "dotnet with no token restores through xffproxy" "$status" 0
	for r in $PUBLIC; do
		check "$r: each of $(events "$r") events is anonymous, from the client's own ::1" "$(consumers "$r")" "anonymous 3 no-credential ::1"
	done
	check "no challenge" "$(challenges)" 0

	echo "A forged X-Forwarded-For entry, with the ranges set to 10.0.0.0/8"
	ranges '["10.0.0.0/8"]'
	since
	for r in $PUBLIC; do fetch none "$PGW/$r/$(file_of "$r")" -H 'X-Forwarded-For: 10.0.0.1'; done
	check "every forged request gets the challenge" "$(statuses '')" "401 401 401 401"

	say "G. An untrusted proxy"
	serve
	ranges '["127.0.0.1/32","::1/128"]'
	since
	for r in $PUBLIC; do
		fetch none "$GW/$r/$(file_of "$r")" > /dev/null
		check "$r: a direct request with no credential and no header is admitted" "$code $(event "$rid")" "200 artifact_served anonymous no_findings "
	done
	since
	before=$(vars | jq .identity.forwarded_ignored)
	dir=$(project g-untrusted)
	npmin "$dir" no-token-proxy install is-number
	check "npm through xffproxy fails" "$(failed) $(grep -c '^npm error code E401$' "$OUT/npm.err")" "yes 1"
	E2E_GW=$PROXY pipin no-token download --no-deps six
	check "pip through xffproxy fails, finding no version" "$(failed) $(grep -c 'No matching distribution found for six' "$OUT/pip.err")" "yes 1"
	dir=$(mvn_project "$MVNW/g" com.google.code.gson:gson:2.10.1)
	mvnin anonymous-proxy "$(fresh g-untrusted)" "$dir" "$DEP:list"
	check "mvn through xffproxy fails with 401" "$(failed) $(printed mvn "Could not transfer artifact com.google.code.gson:gson:pom:2.10.1 from/to decant ($PGW/$MREPO/): HTTP Status: 401")" "yes 1"
	dir=$(nuget_project "$NUGW/g-untrusted" ByteSize:2.1.0)
	dotnetin anonymous-proxy "$dir"
	check "dotnet through xffproxy fails" "$(failed) $(grep -c 'error NU1301: .*401 (Unauthorized)' "$OUT/dotnet.out" | sed 's/^[1-9][0-9]*$/yes/')" "yes yes"
	ignored=$(($(vars | jq .identity.forwarded_ignored) - before))
	echo "decant answered $(statuses '' | wc -w | tr -d ' ') requests, and identity.forwarded_ignored rose by $ignored"
	check "every request got the challenge" "$(uniq_statuses '')" 401
	check "forwarded_ignored counts each request" "$ignored" "$(statuses '' | wc -w | tr -d ' ')"
	check "and no request event" "$(db "select count(*) from audit_event where rowid > $mark and actor = ''")" 0

	echo "Token A through xffproxy"
	since
	rm -rf "$NPMW/cache"
	dir=$(project g-ci-a)
	npmin "$dir" ci-a-proxy install is-number
	check "npm with token A installs through xffproxy" "$status $(installed "$dir" is-number)" "0 7.0.0"
	for r in $PREPO $MREPO $NREPO; do fetch basic:ci-a "$PGW/$r/$(file_of "$r")"; done
	for r in $PUBLIC; do
		check "$r: token A is itself, from the untrusted proxy's address" "$(consumers "$r")" "ci-a 1 credential 127.0.0.1"
	done
fi

if [[ $scenarios == *H* ]]; then
	say "H. Earlier slices, with their tokens"
	stop_all
	# h NAME CMD... runs CMD with none of this script's repository variables, keeps its transcript
	# in $E2E_DIR/h-NAME.txt, and prints its result and any failed check.
	h() {
		local name=$1 got=0
		shift
		echo "\$ $*"
		env -u E2E_PYPI -u E2E_PYPI_FILES -u E2E_MAVEN -u E2E_NUGET -u E2E_NUGET_PRIVATE "$@" > "$E2E_DIR/h-$name.txt" 2>&1 || got=$?
		grep -E '^FAIL: |^## Result' "$E2E_DIR/h-$name.txt" || true
		echo "(full transcript in $E2E_DIR/h-$name.txt)"
		check "$name exits 0" "$got" 0
	}
	h pip-artifact scripts/slice-e2e/pip-artifact.sh
	check "pip-artifact.sh ran artifact.sh with 0 failed checks" "$(grep -c '^## Result: 0 failed checks$' "$E2E_DIR/artifact-f.txt")" 1
	h serve-npm scripts/slice-e2e/serve.sh -fresh
	h metadata scripts/slice-e2e/metadata.sh
	scripts/slice-e2e/serve.sh -stop
	h serve-pypi env E2E_PYPI=https://pypi.org/ scripts/slice-e2e/serve.sh -fresh
	h pip-metadata env E2E_PYPI=https://pypi.org/ scripts/slice-e2e/pip-metadata.sh
	scripts/slice-e2e/serve.sh -stop
	h maven scripts/slice-e2e/maven.sh
	h nuget scripts/slice-e2e/nuget.sh
fi

say "Result: $fails failed checks"
[ "$fails" = 0 ]
