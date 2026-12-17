#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# people.sh runs the P46 live scenarios A to G with npm 11.7.0, pip 26.2.1, mvn 3.10.2 and
# dotnet SDK 11.0.100, and prints a transcript. People pull with their own personal tokens. It
# starts its own processes and stops them on exit: two Dex containers through dex.sh, dex1 and
# dex2, osv-mirror serving data/osv-mirror, one fakeupstream each for registry.npmjs.org,
# pypi.org, files.pythonhosted.org, Maven Central and api.nuget.org, and decant serve
# (serve.sh -fresh -providers) with dex1 and dex2 as providers and npm-public, pypi-public,
# maven-central and nuget-public, each reading its fakeupstream. No repository admits anonymous
# consumers, so every one requires a credential. decant's first OSV poll reads the mirror and so
# takes in the crafted records of slices 1 to 3: MAL-DECANT-TEST-0001 to 0004 for left-pad,
# pyjokes, com.github.lalyos:jfiglet 0.0.9 and Ardalis.GuardClauses 1.0.1.0.
#
# dex1 holds alice, in its group devs, and dex2 holds bob, in its groups devs and ops. Both
# providers give a person the role developer, and dex2 maps ops to security_analyst, so
# dex1:alice is a Developer in dex1:devs, and dex2:bob a Security analyst in dex2:devs and
# dex2:ops. Each signs in through Dex with curl and a cookie jar, and creates a pull token for
# the four repositories, which every client sends: npm as _authToken, pip as the password of
# __token__, and mvn and dotnet as the password of the username alice or bob. decant reads only
# the password, but mvn and dotnet send no credential without a username. alice also creates an
# api token. Each scenario from B on starts from reset.sh -cache and Maven's thresholds at
# block_at: critical, as maven.sh sets them, so that Maven's own plugins resolve.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/people.sh [A B C D E F G]
#
# With no argument it runs every scenario. F disables bob, then restarts decant on the same
# database with dex1's max_sign_in_age at 1 minute, and waits that minute out. G stops everything
# else and runs slice 1 to 4's end-to-end scripts, anonymous.sh (whose H runs slice 1 to 3's) and
# ratelimit.sh, with E2E_DIR=$E2E_DIR/g. The mirror needs go run ./scripts/osv-mirror build for
# npm and for -ecosystem PyPI, Maven and NuGet. E2E_UP, E2E_PYPI_UP, E2E_FILES_UP, E2E_MAVEN_UP,
# E2E_NUGET_UP, E2E_MIRROR, E2E_DEX1_PORT and E2E_DEX2_PORT move the fakeupstreams, the mirror
# and the Dex containers.
# shellcheck source=scripts/slice-e2e/dex.sh
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh
source scripts/slice-e2e/role-matrix.sh
UP=${E2E_UP:-127.0.0.1:18183}
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
PUP=${E2E_PYPI_UP:-127.0.0.1:18185}
FUP=${E2E_FILES_UP:-127.0.0.1:18186}
MUP=${E2E_MAVEN_UP:-127.0.0.1:18187}
NUP=${E2E_NUGET_UP:-127.0.0.1:18189}
DEX1=${E2E_DEX1_PORT:-5571}
DEX2=${E2E_DEX2_PORT:-5572}
CENTRAL=https://repo.maven.apache.org/maven2
DEP=org.apache.maven.plugins:maven-dependency-plugin:3.11.0
LOCKS=scripts/slice-e2e/lockfiles
REPOS="$REPO $PREPO $MREPO $NREPO"
scenarios=${*:-A B C D E F G}
for e in npm PyPI Maven NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

# stop_all stops decant, every process that start started, and the Dex containers.
stop_all() {
	local f
	scripts/slice-e2e/serve.sh -stop
	for f in "$E2E_DIR"/people-*.pid; do
		[ -f "$f" ] || continue
		kill "$(cat "$f")" 2>/dev/null || true
		rm -f "$f"
	done
	dex_stop_all
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
# start NAME CMD... (re)starts CMD in the background as people-NAME, with its stderr in
# $E2E_DIR/people-NAME.err, and waits until it says that it listens.
start() {
	local name=people-$1 pid
	shift
	if [ -f "$E2E_DIR/$name.pid" ]; then
		pid=$(cat "$E2E_DIR/$name.pid")
		kill "$pid" 2>/dev/null || true
		while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done
	fi
	"$@" 2> "$E2E_DIR/$name.err" &
	echo $! > "$E2E_DIR/$name.pid"
	for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/$name.err" && return; sleep 0.1; done
	echo "$name did not start" >&2
	exit 1
}
# The fakeupstreams' request logs are $E2E_DIR/people-NAME.log. Each function (re)starts one with
# the given flags, such as -corrupt FILE.
npm_up() { start npm bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/people-npm.log" "$@"; }
pypi_up() { start pypi bin/fakeupstream -proxy https://pypi.org -addr "$PUP" -log "$E2E_DIR/people-pypi.log"; }
files_up() { start files bin/fakeupstream -proxy https://files.pythonhosted.org -addr "$FUP" -log "$E2E_DIR/people-files.log" "$@"; }
maven_up() { start maven bin/fakeupstream -proxy "$CENTRAL" -addr "$MUP" -log "$E2E_DIR/people-maven.log" "$@"; }
nuget_up() { start nuget bin/fakeupstream -proxy https://api.nuget.org -addr "$NUP" -log "$E2E_DIR/people-nuget.log" "$@"; }
for u in npm pypi files maven nuget; do : >> "$E2E_DIR/people-$u.log"; done
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
echo $! > "$E2E_DIR/people-mirror.pid"
npm_up
pypi_up
files_up
maven_up
nuget_up
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" alice:devs
dex_start dex2 "$DEX2" "$API/auth/dex2/callback" bob:devs,ops
export E2E_PYPI=http://$PUP/ E2E_PYPI_FILES=http://$FUP/packages/ E2E_MAVEN=http://$MUP/ E2E_NUGET=http://$NUP/
# serve (re)starts decant on the same database with the given serve.sh flags, such as -fresh, and
# both providers, dex1's max_sign_in_age being $dex1_age.
dex1_age=720h
serve() {
	local dex1 dex2
	dex1=$(dex_provider dex1 "{\"default_role\":\"developer\",\"max_sign_in_age\":\"$dex1_age\"}")
	dex2=$(dex_provider dex2 '{"roles_claim":"groups","role_map":{"ops":"security_analyst"},"default_role":"developer"}')
	scripts/slice-e2e/serve.sh -stop
	scripts/slice-e2e/serve.sh -upstream "http://$UP" -osv "http://$MIRROR" -providers "[$dex1,$dex2]" "$@"
	for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && return; sleep 0.1; done
	echo "decant did not read both providers' discovery documents" >&2
	exit 1
}
serve -fresh
# The setups come after serve.sh -fresh, which removes every token file.
npm_setup
pip_setup
maven_setup
nuget_setup

# me prints who the session in person $1's jar is, as name, roles and groups.
me() { curl -s -b "$(matrix_jar "$1")" "$API/me" | jq -r '"\(.name) roles=\(.roles | join(",")) groups=\(.groups | join(","))"'; }
# mint PERSON FILE PURPOSE creates a token with PERSON's session, and keeps its secret in
# $E2E_DIR/token-FILE: a pull token for the four repositories, or an api token. It prints the
# token without its secret.
mint() {
	local body='{"purpose":"api"}'
	[ "$3" = api ] || body=$(jq -nc --arg r "$REPOS" '{purpose: "pull", repositories: ($r | split(" "))}')
	echo "\$ curl -b <jar of $1> -X POST $API/me/tokens -d '$body'"
	curl -sSf -b "$(matrix_jar "$1")" -X POST "$API/me/tokens" -d "$body" > "$OUT/token"
	(umask 077 && jq -r .secret "$OUT/token" > "$E2E_DIR/token-$2")
	jq -c 'del(.secret)' "$OUT/token"
	rm -f "$OUT/token"
}
# Client settings, one file per person and client, named after the token file. Secrets never print.
npmrc() {
	(umask 077 && printf 'registry=%s\nupdate-notifier=false\ncache=%s/cache\n%s' "$2" "$NPMW" "${3:-}" > "$NPMW/npmrc-$1")
}
# person_settings NAME writes the four clients' settings for the token in $E2E_DIR/token-NAME.
person_settings() {
	npmrc "$1" "$GW/$REPO/" "//$E2E_GW/$REPO/:_authToken=$(token "$1")"
	maven_settings "$1"
	nuget_settings "$1"
}
thresholds() { api PUT /settings -d "$(api GET /settings | jq -c '.thresholds.maven = {block_at: "critical", warn_at: "medium"}')" > /dev/null; }
# since marks the audit table, decant's access log and the fakeupstream logs; the helpers below
# read what came after the mark.
since() {
	local u
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	served=$(wc -l < "$E2E_DIR/serve.log")
	for u in npm pypi files maven nuget; do printf -v "logged_$u" %d "$(wc -l < "$E2E_DIR/people-$u.log")"; done
}
begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	thresholds
	since
}
# consumers prints each consumer that the request events of repository $1 name since the mark:
# its ID, its kind (1 service, 2 user, 3 anonymous), whether it names a credential, and its source.
consumers() {
	db "select distinct consumer_id || ' ' || consumer_kind || ' ' || iif(credential_id = '', 'no-credential', 'credential') || ' ' || source
		from audit_event where rowid > $mark and repo = '$1' and actor = '' order by 1" | paste -sd, -
}
events() { db "select count(*) from audit_event where rowid > $mark and repo = '$1' and actor = ''"; }
# strangers counts the request events of repository $1 since the mark whose consumer is not the
# account that owns the token they record.
strangers() {
	db "select count(*) from audit_event a left join identity_token t on t.id = a.credential_id
		where a.rowid > $mark and a.repo = '$1' and a.actor = '' and (t.account_id is null or t.account_id != a.consumer_id)"
}
# as_person checks that every request event of each repository since the mark is person $1's,
# with a token of theirs, from 127.0.0.1.
as_person() {
	local r
	for r in $REPOS; do
		check "$r: each of $(events "$r") events names $1, kind 2 (user), with a credential, from 127.0.0.1" "$(consumers "$r")" "$1 2 credential 127.0.0.1"
		check "$r: and the token it records is $1's own" "$(strangers "$r")" 0
	done
}
# fetched counts the requests that fakeupstream $1 got since the mark whose path ends with $2.
fetched() {
	local n=logged_$1
	tail -n +$((${!n} + 1)) "$E2E_DIR/people-$1.log" | jq -r .path | grep -c -- "$2\$" || true
}
corrupted() {
	local n=logged_$1
	tail -n +$((${!n} + 1)) "$E2E_DIR/people-$1.log" | jq -r 'select(.corrupted) | .path' | sort -u
}
# statuses lists, in order, the statuses decant answered since the mark for gateway paths that
# match the regular expression $1, challenges included. answered leaves out the 401 that mvn and
# dotnet need before they send a credential.
statuses() {
	tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep -E "path=[^ ]*$1 " |
		grep -oE 'status=[0-9]+' | cut -d= -f2 | paste -sd' ' -
}
answered() { statuses "$1" | tr ' ' '\n' | grep -v '^401$' | paste -sd' ' -; }
challenged() {
	tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | grep 'status=401 ' | grep -oE 'path=/[^/]+/' |
		cut -d/ -f2 | sort | uniq -c | awk '{printf "%s%s %s", sep, $2, $1; sep=", "}'
}
uniq_answered() { answered "$1" | tr ' ' '\n' | sort -u | paste -sd' ' -; }
failed() { [ "$status" != 0 ] && echo yes || echo no; }
gzipped() { [ "$(head -c 2 "$OUT/body" | xxd -p)" = 1f8b ]; }
# fetch AUTH URL [CURL ARGS...] fetches URL with curl, with no credential (AUTH none) or with the
# token in $E2E_DIR/token-NAME (bearer:NAME, or basic:NAME, which sends the username NAME). It
# prints the command, the status, the request ID, any Location and a short body, and keeps the
# body in $OUT/body and the headers in $OUT/headers.
fetch() {
	local auth=$1 url=$2 user=${1#*:} shown="" creds=() a
	shift 2
	case $auth in
	bearer:*) creds=(-H "Authorization: Bearer $(token "$user")") shown="-H 'Authorization: Bearer <token-$user>' " ;;
	basic:*) creds=(-u "$user:$(token "$user")") shown="-u $user:<token-$user> " ;;
	esac
	for a in "$@"; do case $a in -*) shown+="$a " ;; *) shown+="'$a' " ;; esac; done
	echo "\$ curl $shown$url"
	code=$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' ${creds[@]+"${creds[@]}"} "$@" "$url")
	rid=$( (grep -i '^x-request-id:' "$OUT/headers" || true) | tr -d '\r' | cut -d' ' -f2)
	location=$( (grep -i '^location:' "$OUT/headers" || true) | tr -d '\r' | cut -d' ' -f2)
	size=$(wc -c < "$OUT/body" | tr -d ' ')
	echo "HTTP $code, ${rid:+X-Request-Id $rid, }${location:+Location $location, }$size body bytes"
	if [ "$size" -lt 1024 ] && ! zipped && ! gzipped; then cat "$OUT/body"; echo; fi
}
challenge() { (grep -i '^www-authenticate:' "$OUT/headers" || true) | tr -d '\r' | cut -d' ' -f2-; }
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
# auth_of prints fetch's credential for person $1 in repository $2: npm sends a bearer token, and
# the others basic.
auth_of() { if [ "$2" = "$REPO" ]; then echo "bearer:$1"; else echo "basic:$1"; fi; }

say "Setup: npm $(npm --version), $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(mvn -v | head -1 | cut -d' ' -f1-3), dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version), Dex $DEX_IMAGE on 127.0.0.1:$DEX1 and :$DEX2; fakeupstreams on $UP, $PUP, $FUP, $MUP and $NUP; OSV from the mirror on $MIRROR"
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -)"
echo "crafted rows: $(db "select advisory_id || ' ' || package || ' ' || versions from osv_affected where advisory_id like 'MAL-DECANT-TEST-%' order by advisory_id" | paste -sd, -)"
echo "providers: $(api GET /providers | jq -c '[.providers[] | {id, issuer, username_claim, groups_claim, roles_claim, role_map, default_role, max_sign_in_age, available}]')"
check "no repository admits anonymous consumers" "$(for r in $REPOS; do api GET "/repositories/$r/anonymous" | jq -r .enabled; done | sort -u)" false
for p in dex1:alice dex2:bob; do
	echo "\$ dex_sign_in ${p%%:*} ${p#*:} $API/auth/${p%%:*}/start <jar of $p>"
	check "$p signs in through ${p%%:*}" "$(matrix_sign_in "$p")" 200
	echo "me: $(me "$p")"
done
check "dex1:alice is a Developer in dex1:devs" "$(me dex1:alice)" "dex1:alice roles=developer groups=dex1:devs"
check "dex2:bob is a Security analyst in dex2:devs and dex2:ops" "$(me dex2:bob)" "dex2:bob roles=security_analyst groups=dex2:devs,dex2:ops"
mint dex1:alice alice pull
mint dex1:alice alice-api api
mint dex2:bob bob pull
person_settings alice
person_settings bob
thresholds
dir=$(mvn_project "$MVNW/warm-project")
mvnin alice "$MVNW/warm" "$dir" "$DEP:list"
check "a local repository warms through decant with alice's token" "$status" 0
echo "warm repository: $(find "$MVNW/warm" -name '*.jar' | wc -l | tr -d ' ') jars"

if [[ $scenarios == *A* ]]; then
	say "A. Sign-in and roles"
	matrix_people
	check "p-developer reads me" "$(me p-developer)" "p-developer roles=developer groups="
	code=$(jq -n --arg p "$(openssl rand -hex 16)" '{name: "p-developer", password: $p}' | curl -s -o "$OUT/body" -w '%{http_code}' -X POST "$API/sign-in" -d @-)
	echo "\$ curl -X POST $API/sign-in -d '{\"name\":\"p-developer\",\"password\":<a wrong one>}'"
	echo "HTTP $code $(cat "$OUT/body")"
	check "a wrong password gets 401" "$code" 401
	echo "people: $(api GET /users | jq -c '[.users[] | {name, roles}]')"
	role_matrix none api p-none=none p-viewer=viewer p-developer=developer p-security-analyst=security_analyst \
		p-policy-admin=policy_admin p-admin=admin dex1:alice=developer dex2:bob=security_analyst
	echo "failed sign-ins counted for 127.0.0.1 in this window: $(db "select failures from identity_sign_in_source where source = '127.0.0.1'"), of 20"
fi

if [[ $scenarios == *B* ]]; then
	begin "B. Never-seen version, with alice's pull token"
	dir=$(project b left-pad)
	npmin "$dir" alice ci
	id=$(npm_request_id)
	check "npm ci of the left-pad lockfile fails" "$(failed)" yes
	check "npm prints the refusal with a request ID" "$(grep -cE "decant refused left-pad@1.3.0 \(malware\), request ID [0-9a-f]{32}$" "$OUT/npm.err")" 1
	check "the request ID is a refusal of dex1:alice's naming the record" "$(event "$id")" 'artifact_refused dex1:alice malware ["MAL-DECANT-TEST-0001"]'
	check "upstream never sent left-pad-1.3.0.tgz" "$(fetched npm /left-pad-1.3.0.tgz)" 0

	pipin alice download --no-deps -r "$PWD/$LOCKS/pip-pyjokes/requirements.txt"
	id=$(grep -oE "decant-refused=malware-[0-9a-f]{32}" "$OUT/pip.err" | head -1 | cut -d- -f3)
	check "pip download of the pyjokes pin fails" "$(failed)" yes
	check "pip prints the refusal and the request ID" "$(grep -cE "403 Client Error: Forbidden for url: $GW/$PREPO/files/pyjokes/pyjokes-0.8.3-py3-none-any.whl\?decant-refused=malware-[0-9a-f]{32}( |$)" "$OUT/pip.err")" 1
	check "the request ID is a refusal of dex1:alice's naming the record" "$(event "$id")" 'artifact_refused dex1:alice malware ["MAL-DECANT-TEST-0002"]'
	check "no wheel saved" "$(saved_wheels)" ""

	dir=$(mvn_project "$MVNW/b" com.github.lalyos:jfiglet:0.0.9)
	mvnin alice "$(fresh b)" "$dir" "$DEP:list"
	check "a build that pins jfiglet 0.0.9 fails" "$(failed)" yes
	check "mvn names the POM it could not transfer, and the 403" "$(printed mvn "Could not transfer artifact com.github.lalyos:jfiglet:pom:0.0.9 from/to decant ($GW/$MREPO/): HTTP Status: 403")" 1
	check "decant answered the .pom once, with a 403, after any challenge" "$(answered jfiglet-0.0.9.pom)" 403
	check "one refusal of dex1:alice's naming the record" \
		"$(db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_refused' and consumer_id = 'dex1:alice' and finding_ids = '[\"MAL-DECANT-TEST-0003\"]'")" 1
	check "upstream never sent jfiglet-0.0.9.pom or jfiglet-0.0.9.jar" "$(fetched maven /jfiglet-0.0.9.pom)$(fetched maven /jfiglet-0.0.9.jar)" 00

	dir=$(nuget_project "$NUGW/b" "Ardalis.GuardClauses:[1.0.1]")
	dotnetin alice "$dir"
	check "an exact pin of Ardalis.GuardClauses 1.0.1 fails" "$(failed)" yes
	check "with NU1102" "$(printed dotnet 'error NU1102: Unable to find package Ardalis.GuardClauses with version (= 1.0.1)')" 1
	check "a metadata_filtered event of dex1:alice's withheld 1.0.1" \
		"$(db "select count(*) from audit_event where rowid > $mark and kind = 'metadata_filtered' and consumer_id = 'dex1:alice' and package = 'ardalis.guardclauses' and detail like '%\"1.0.1\"%'" | sed 's/^[1-9][0-9]*$/yes/')" yes

	echo "curl requests with alice's token for each crafted version's file"
	fetch bearer:alice "$GW/$REPO/left-pad/-/left-pad-1.3.0.tgz"
	check "npm: 403" "$code $(event "$rid")" '403 artifact_refused dex1:alice malware ["MAL-DECANT-TEST-0001"]'
	fetch basic:alice "$GW/$PREPO/files/pyjokes/pyjokes-0.8.3-py3-none-any.whl"
	check "PyPI: 302 to the refusal" "$code $location $(event "$rid")" "302 ?decant-refused=malware-$rid artifact_refused dex1:alice malware [\"MAL-DECANT-TEST-0002\"]"
	fetch basic:alice "$GW/$MREPO/com/github/lalyos/jfiglet/0.0.9/jfiglet-0.0.9.pom"
	check "Maven: 403" "$code $(event "$rid")" '403 artifact_refused dex1:alice malware ["MAL-DECANT-TEST-0003"]'
	fetch basic:alice "$GW/$NREPO/v3-flatcontainer/ardalis.guardclauses/1.0.1/ardalis.guardclauses.1.0.1.nupkg"
	check "NuGet: 403" "$code $(event "$rid")" '403 artifact_refused dex1:alice malware ["MAL-DECANT-TEST-0004"]'
	as_person dex1:alice
	echo "challenges by repository, which mvn and dotnet need before they send the token: $(challenged)"
fi

if [[ $scenarios == *C* ]]; then
	begin "C. Corrupt file and audit failure, with alice's pull token"
	npm_up -corrupt is-number-7.0.0.tgz
	files_up -corrupt six-1.16.0-py2.py3-none-any.whl
	maven_up -corrupt gson-2.10.1.jar
	nuget_up -corrupt bytesize.2.1.0.nupkg
	echo "fakeupstreams restarted with -corrupt is-number-7.0.0.tgz, six-1.16.0-py2.py3-none-any.whl, gson-2.10.1.jar and bytesize.2.1.0.nupkg"
	dir=$(project c is-number)
	npmin "$dir" alice ci --fetch-retries=0
	check "npm ci fails" "$(failed)" yes
	check "npm prints the 502 with a request ID" "$(grep -cE "npm error 502 Bad Gateway - GET $GW/$REPO/is-number/-/is-number-7.0.0.tgz - .*request ID [0-9a-f]{32}" "$OUT/npm.err")" 1
	check "decant answered the tarball with 502" "$(uniq_answered is-number-7.0.0.tgz)" 502
	check "nothing installed" "$(installed "$dir" is-number)" none

	pipin alice download --no-deps six==1.16.0
	check "pip download fails" "$(failed)" yes
	check "pip prints the 502s" "$(grep -c 'too many 502 error responses' "$OUT/pip.err" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every wheel request with 502" "$(uniq_answered six-1.16.0-py2.py3-none-any.whl)" 502
	check "no wheel saved" "$(saved_wheels)" ""

	dir=$(mvn_project "$MVNW/c" com.google.code.gson:gson:2.10.1)
	repo=$(fresh c)
	mvnin alice "$repo" "$dir" "$DEP:list"
	check "mvn fails" "$(failed)" yes
	check "mvn prints the 502" "$(grep -c 'gson:jar:2.10.1.*502' "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every jar request with 502, after any challenge" "$(uniq_answered gson-2.10.1.jar)" 502
	check "no jar saved" "$(find "$repo/com/google/code/gson" -name '*.jar' 2>/dev/null | wc -l | tr -d ' ')" 0

	dir=$(nuget_project "$NUGW/c" "ByteSize:[2.1.0]")
	dotnetin alice "$dir"
	check "dotnet restore fails" "$(failed)" yes
	check "dotnet prints the 502" "$(printed dotnet '502 (Bad Gateway)' | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "decant answered every .nupkg request with 502, after any challenge" "$(uniq_answered bytesize.2.1.0.nupkg)" 502
	check "no package in the package folder" "$(find "$packages" -iname '*.nupkg' 2>/dev/null | wc -l | tr -d ' ')" 0

	echo "curl requests with alice's token for each corrupted file"
	for f in "$REPO is-number/-/is-number-7.0.0.tgz" "$PREPO files/six/six-1.16.0-py2.py3-none-any.whl" "$MREPO com/google/code/gson/gson/2.10.1/gson-2.10.1.jar" "$NREPO v3-flatcontainer/bytesize/2.1.0/bytesize.2.1.0.nupkg"; do
		fetch "$(auth_of alice "${f% *}")" "$GW/${f% *}/${f#* }"
		check "${f% *}: 502 with no file bytes and the request ID" "$code $( ((size < 1024)) && ! zipped && ! gzipped && echo none || echo bytes) $(grep -c "$rid" "$OUT/body")" "502 none 1"
	done
	check "every upstream served the corrupted file" "$(for u in npm files maven nuget; do corrupted $u | xargs -n1 basename; done | paste -sd' ' -)" \
		"is-number-7.0.0.tgz six-1.16.0-py2.py3-none-any.whl gson-2.10.1.jar bytesize.2.1.0.nupkg"
	check "no cache_artifact row for a corrupted file" "$(db "select count(*) from cache_artifact where key like '%is-number-7.0.0.tgz' or key like '%six-1.16.0-py2.py3-none-any.whl' or key like '%gson-2.10.1.jar' or key like '%bytesize.2.1.0.nupkg'")" 0
	check "every integrity_mismatch event is dex1:alice's" "$(db "select distinct consumer_id from audit_event where rowid > $mark and reason = 'integrity_mismatch'")" dex1:alice
	check "one per 502" "$(db "select count(*) from audit_event where rowid > $mark and reason = 'integrity_mismatch'")" "$(statuses '' | tr ' ' '\n' | grep -c '^502$')"
	as_person dex1:alice
	npm_up
	files_up
	maven_up
	nuget_up
	echo "fakeupstreams restarted without -corrupt"

	say "C. Audit failure"
	echo "failure_mode: $(api GET /settings | jq -c .failure_mode)"
	trigger="CREATE TRIGGER audit_fail BEFORE INSERT ON audit_event BEGIN SELECT RAISE(ABORT, 'injected'); END;"
	echo "\$ sqlite3 decant.db \"$trigger\""
	db "$trigger"
	for r in $REPOS; do
		fetch "$(auth_of alice "$r")" "$GW/$r/$(file_of "$r")"
		check "$r: 503 with no file bytes and the request ID" "$code $(zipped || gzipped && echo bytes || echo none) $(grep -c "$rid" "$OUT/body")" "503 none 1"
		check "$r: no audit row for the request" "$(db "select count(*) from audit_event where request_id = '$rid'")" 0
	done
	echo "\$ sqlite3 decant.db \"DROP TRIGGER audit_fail;\""
	db "DROP TRIGGER audit_fail;"
	for r in $REPOS; do
		fetch "$(auth_of alice "$r")" "$GW/$r/$(file_of "$r")" > /dev/null
		check "$r: after DROP TRIGGER, 200 with the file, served to dex1:alice" "$code $(zipped || gzipped && echo bytes || echo none) $(event "$rid")" "200 bytes artifact_served dex1:alice no_findings "
	done
fi

if [[ $scenarios == *D* ]]; then
	begin "D. Two people, one group rule"
	echo "dex1:alice: $(me dex1:alice)"
	echo "dex2:bob: $(me dex2:bob)"
	for t in 'npm is-number 7.0.0' 'pypi six 1.16.0' 'maven com.google.code.gson:gson 2.11.0' 'nuget newtonsoft.json 13.0.3'; do
		read -r eco name version <<<"$t"
		rule "{\"target\":{\"ecosystem\":\"$eco\",\"name\":{\"kind\":\"exact\",\"value\":\"$name\"},\"versions\":{\"exact\":[\"$version\"]}},\"scope\":{\"kind\":\"group\",\"id\":\"dex1:devs\"},\"action\":\"block\",\"reason\":\"scenario D: not for dex1:devs\"}"
	done
	dir=$(project d-alice)
	npmin "$dir" alice install is-number
	check "npm with alice's token installs is-number 6.0.0, the newest she sees" "$status $(installed "$dir" is-number)" "0 6.0.0"
	rm -rf "$NPMW/cache"
	echo "npm cache emptied, so bob's run asks the gateway"
	dir=$(project d-bob)
	npmin "$dir" bob install is-number
	check "npm with bob's token installs is-number 7.0.0" "$status $(installed "$dir" is-number)" "0 7.0.0"
	check "upstream sent the is-number packument once" "$(fetched npm /is-number)" 1

	pipin alice index versions six
	check "pip with alice's token does not see 1.16.0" "$status $(grep -c '1\.16\.0' "$OUT/pip.out")" "0 0"
	pipin alice download --no-deps six==1.16.0
	check "and cannot download it" "$(failed) $(grep -c 'No matching distribution found for six==1.16.0' "$OUT/pip.err")" "yes 1"
	pipin bob index versions six
	check "pip with bob's token sees 1.16.0" "$(grep -cE 'Available versions:.* 1\.16\.0(,|$)' "$OUT/pip.out")" 1
	pipin bob download --no-deps six==1.16.0
	check "and downloads it" "$status $(saved_wheels)" "0 six-1.16.0-py2.py3-none-any.whl"
	check "upstream sent simple/six/ once and the JSON API document once" "$(fetched pypi /simple/six/) $(fetched pypi /pypi/six/json)" "1 1"

	dir=$(mvn_project "$MVNW/d" "com.google.code.gson:gson:[2.10,2.12)")
	mvnin alice "$(fresh d-alice)" "$dir" "$DEP:list"
	check "mvn with alice's token resolves [2.10,2.12) to 2.10.1" "$status $(resolved com.google.code.gson:gson)" "0 2.10.1"
	mvnin bob "$(fresh d-bob)" "$dir" "$DEP:list"
	check "mvn with bob's token resolves it to 2.11.0" "$status $(resolved com.google.code.gson:gson)" "0 2.11.0"
	check "upstream sent gson's maven-metadata.xml once" "$(fetched maven /com/google/code/gson/gson/maven-metadata.xml)" 1

	dir=$(nuget_project "$NUGW/d" Newtonsoft.Json:13.0.3)
	dotnetin alice "$dir"
	check "dotnet with alice's token restores" "$status" 0
	check "with NU1603" "$(printed dotnet 'warning NU1603: d depends on Newtonsoft.Json (>= 13.0.3) but Newtonsoft.Json 13.0.3 was not found. Newtonsoft.Json 13.0.4 was resolved instead.')" 1
	check "and resolves 13.0.4" "$(restored "$dir" Newtonsoft.Json)" 13.0.4
	dotnetin bob "$dir"
	check "dotnet with bob's token restores 13.0.3" "$status $(restored "$dir" Newtonsoft.Json)" "0 13.0.3"
	check "upstream sent the version list once" "$(fetched nuget /v3-flatcontainer/newtonsoft.json/index.json)" 1

	for t in "$REPO is-number 7.0.0" "$PREPO six 1.16.0" "$MREPO com.google.code.gson:gson 2.11.0" "$NREPO newtonsoft.json 13.0.3"; do
		read -r r name version <<<"$t"
		check "$r: what dex1:alice saw withheld $version, by the group rule" \
			"$(db "select count(*) from audit_event where rowid > $mark and repo = '$r' and kind = 'metadata_filtered' and consumer_id = 'dex1:alice' and package = '$name' and detail like '%\"$version\"%' and detail like '%rule_block%'" | sed 's/^[1-9][0-9]*$/yes/')" yes
		check "$r: dex2:bob was served $version, and dex1:alice was not" \
			"$(db "select distinct consumer_id from audit_event where rowid > $mark and repo = '$r' and kind = 'artifact_served' and package = '$name' and version = '$version'")" dex2:bob
		check "$r: each event names the token's owner" "$(strangers "$r")" 0
		check "$r: and the only consumers are the two people" "$(consumers "$r")" "dex1:alice 2 credential 127.0.0.1,dex2:bob 2 credential 127.0.0.1"
	done
fi

if [[ $scenarios == *E* ]]; then
	begin "E. Purposes"
	fetch bearer:alice "$API/me/tokens"
	check "alice's pull token gets 401 on GET /api/v1/me/tokens" "$code" 401
	fetch bearer:alice-api "$API/me/tokens" > /dev/null
	check "her api token reads it" "$code" 200
	fetch bearer:alice-api "$GW/$REPO/is-number"
	check "her api token gets the challenge on a packument request" "$code $(challenge)" '401 Bearer realm="decant"'
	fetch bearer:alice "$GW/$REPO/is-number" > /dev/null
	check "her pull token gets the packument" "$code" 200
fi

# alice_pulls WANT runs each client with alice's pull token: npm install of is-number, pip
# download of six, a mvn build that needs gson 2.10.1 and a dotnet restore of ByteSize 2.1.0. WANT
# is works, or fails, with each client's authentication error.
alice_pulls() {
	local tag=f-$1-$((++pulls))
	rm -rf "$NPMW/cache"
	dir=$(project "$tag")
	npmin "$dir" alice install is-number
	if [ "$1" = works ]; then check "npm installs" "$status $(installed "$dir" is-number)" "0 7.0.0"
	else check "npm fails with E401" "$(failed) $(grep -c '^npm error code E401$' "$OUT/npm.err")" "yes 1"; fi
	pipin alice download --no-deps six
	if [ "$1" = works ]; then check "pip downloads" "$status $(saved_wheels)" "0 six-1.17.0-py2.py3-none-any.whl"
	else check "pip fails with its 401 warning, finding no version" "$(failed) $(grep -c '401 Error, Credentials not correct for' "$OUT/pip.err") $(grep -c 'No matching distribution found for six' "$OUT/pip.err")" "yes 1 1"; fi
	dir=$(mvn_project "$MVNW/$tag" com.google.code.gson:gson:2.10.1)
	mvnin alice "$(fresh "$tag")" "$dir" "$DEP:list"
	if [ "$1" = works ]; then check "mvn builds" "$status $(resolved com.google.code.gson:gson)" "0 2.10.1"
	else check "mvn fails with 401" "$(failed) $(printed mvn "Could not transfer artifact com.google.code.gson:gson:pom:2.10.1 from/to decant ($GW/$MREPO/): HTTP Status: 401")" "yes 1"; fi
	dir=$(nuget_project "$NUGW/$tag" ByteSize:2.1.0)
	dotnetin alice "$dir"
	if [ "$1" = works ]; then check "dotnet restores" "$status $(restored "$dir" ByteSize)" "0 2.1.0"
	else check "dotnet fails with NU1301 and 401" "$(failed) $(grep -c 'error NU1301: .*401 (Unauthorized)' "$OUT/dotnet.out" | sed 's/^[1-9][0-9]*$/yes/')" "yes yes"; fi
}

if [[ $scenarios == *F* ]]; then
	begin "F. Access ends: an Admin disables bob"
	echo "\$ curl -X PATCH $API/users/dex2:bob -d '{\"disabled\":true}'"
	api PATCH /users/dex2:bob -d '{"disabled":true}' | jq -c .
	dir=$(project f-bob)
	npmin "$dir" bob install is-number
	check "npm fails with E401" "$(failed) $(grep -c '^npm error code E401$' "$OUT/npm.err")" "yes 1"
	pipin bob download --no-deps six
	check "pip fails with its 401 warning, finding no version" "$(failed) $(grep -c '401 Error, Credentials not correct for' "$OUT/pip.err") $(grep -c 'No matching distribution found for six' "$OUT/pip.err")" "yes 1 1"
	dir=$(mvn_project "$MVNW/f-bob" com.google.code.gson:gson:2.10.1)
	mvnin bob "$(fresh f-bob)" "$dir" "$DEP:list"
	check "mvn fails with 401" "$(failed) $(printed mvn "Could not transfer artifact com.google.code.gson:gson:pom:2.10.1 from/to decant ($GW/$MREPO/): HTTP Status: 401")" "yes 1"
	dir=$(nuget_project "$NUGW/f-bob" ByteSize:2.1.0)
	dotnetin bob "$dir"
	check "dotnet fails with NU1301 and 401" "$(failed) $(grep -c 'error NU1301: .*401 (Unauthorized)' "$OUT/dotnet.out" | sed 's/^[1-9][0-9]*$/yes/')" "yes yes"
	check "decant answered every request with the challenge" "$(statuses '' | tr ' ' '\n' | sort -u | paste -sd' ' -)" 401
	check "and wrote no request event" "$(db "select count(*) from audit_event where rowid > $mark and actor = ''")" 0
	echo "\$ curl -b <jar of dex2:bob> $API/me"
	check "his session gets 401" "$(curl -s -o /dev/null -w '%{http_code}' -b "$(matrix_jar dex2:bob)" "$API/me")" 401

	say "F. Access ends: dex1's max_sign_in_age at 1 minute"
	dex1_age=1m
	serve
	echo "dex1: $(api GET /providers | jq -c '.providers[] | select(.id == "dex1") | {id, max_sign_in_age, available}')"
	since
	pulls=0
	check "dex1:alice signs in again" "$(matrix_sign_in dex1:alice)" 200
	signed=$(now)
	echo "Within the minute"
	alice_pulls works
	took=$(perl -e "printf '%.0f', $(now) - $signed")
	echo "the four clients finished ${took} s after the sign-in"
	check "within the minute" "$( ((took < 60)) && echo yes || echo no)" yes
	while [ "$(perl -e "print $(now) - $signed > 61 ? 1 : 0")" = 0 ]; do sleep 1; done
	echo "After the minute, $(perl -e "printf '%.0f', $(now) - $signed") s after the sign-in"
	alice_pulls fails
	echo "\$ curl -b <jar of dex1:alice> $API/me"
	check "her session gets 401" "$(curl -s -o /dev/null -w '%{http_code}' -b "$(matrix_jar dex1:alice)" "$API/me")" 401
	check "dex1:alice signs in again" "$(matrix_sign_in dex1:alice)" 200
	echo "After she signs in again"
	alice_pulls works
	as_person dex1:alice
	dex1_age=720h
fi

if [[ $scenarios == *G* ]]; then
	say "G. Earlier slices, with service tokens and anonymous access"
	stop_all
	# g NAME CMD... runs CMD with E2E_DIR=$E2E_DIR/g and none of this script's repository
	# variables, keeps its transcript in $E2E_DIR/g-NAME.txt, and prints its result and any failed
	# check.
	g() {
		local name=$1 got=0
		shift
		echo "\$ E2E_DIR=$E2E_DIR/g $*"
		env -u E2E_PYPI -u E2E_PYPI_FILES -u E2E_MAVEN -u E2E_NUGET E2E_DIR="$E2E_DIR/g" "$@" > "$E2E_DIR/g-$name.txt" 2>&1 || got=$?
		grep -E '^FAIL: |^## Result' "$E2E_DIR/g-$name.txt" || true
		echo "(full transcript in $E2E_DIR/g-$name.txt)"
		check "$name exits 0" "$got" 0
	}
	g anonymous scripts/slice-e2e/anonymous.sh
	g ratelimit scripts/slice-e2e/ratelimit.sh
fi

say "Result: $fails failed checks"
[ "$fails" = 0 ]
