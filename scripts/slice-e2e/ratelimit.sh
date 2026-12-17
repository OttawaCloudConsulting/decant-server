#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ratelimit.sh runs the P37 live scenarios A to C with npm 11.7.0, pip 26.2.1, mvn 3.10.2 and
# dotnet SDK 11.0.100, and prints a transcript. It starts its own processes and stops them on
# exit: osv-mirror serving data/osv-mirror, xffproxy listening on E2E_PROXY (default
# [::1]:18990) for C, and decant serve (serve.sh -fresh) with npm-public, pypi-public,
# maven-central and nuget-public reading registry.npmjs.org, pypi.org, Maven Central and
# nuget.org. Every scenario runs report-only, because synced advisories block some versions of
# the larger projects, and a refusal would end the install. Report-only still decides every
# request.
#
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/ratelimit.sh [A B C]
#
# With no argument it runs every scenario.
#
#   A  Recovery. Each client installs a small project as token A under a consumer limit below
#      its peak, with a warm gateway and an empty client cache, and must meet a 429 and exit 0.
#      Then, with its retries off and the bucket drained, the same install must fail.
#   B  Defaults. With no rate_limits in the configuration, npm-, pip-, maven- and
#      nuget-ci-under-load.sh each run one round, and two npm ci of lockfiles/ci-load run at once
#      from token A, first on a cold gateway and then on a warm one. No response may be a 429.
#   C  Anonymous by source. Two anonymous sources drain separate source buckets.
#
# B stops everything else first, and each child script keeps its own directory. The mirror needs
# go run ./scripts/osv-mirror build for npm and for -ecosystem PyPI, Maven and NuGet.
E2E_DIR=${E2E_DIR:-data/slice-e2e-limits}
E2E_GW=${E2E_GW:-127.0.0.1:18980}
E2E_API=${E2E_API:-127.0.0.1:18981}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:18982}
E2E_MIRROR=${E2E_MIRROR:-127.0.0.1:18984}
PROXY=${E2E_PROXY:-[::1]:18990}
E2E_PYPI=https://pypi.org/
E2E_MAVEN=https://repo.maven.apache.org/maven2/
E2E_NUGET=https://api.nuget.org/
export E2E_DIR E2E_GW E2E_API E2E_DEBUG E2E_MIRROR E2E_PYPI E2E_MAVEN E2E_NUGET
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
LOCKS=scripts/slice-e2e/lockfiles
REPOS="$REPO $PREPO $MREPO $NREPO"
scenarios=${*:-A B C}
for e in npm PyPI Maven NuGet; do
	[ -f "data/osv-mirror/$e/all.zip" ] || { echo "missing data/osv-mirror/$e: go run ./scripts/osv-mirror build -ecosystem $e" >&2; exit 1; }
done

# stop_all stops decant and every process that start started.
stop_all() {
	local f
	scripts/slice-e2e/serve.sh -stop
	for f in "$E2E_DIR"/limits-*.pid; do
		[ -f "$f" ] || continue
		kill "$(cat "$f")" 2>/dev/null || true
		rm -f "$f"
	done
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/xffproxy ./scripts/slice-e2e/xffproxy
# start NAME CMD... (re)starts CMD in the background as limits-NAME, with its output in
# $E2E_DIR/limits-NAME.log, and waits until it says that it serves.
start() {
	local name=limits-$1 pid
	shift
	if [ -f "$E2E_DIR/$name.pid" ]; then
		pid=$(cat "$E2E_DIR/$name.pid")
		kill "$pid" 2>/dev/null || true
		while kill -0 "$pid" 2>/dev/null; do sleep 0.1; done
	fi
	"$@" > "$E2E_DIR/$name.log" 2>&1 &
	echo $! > "$E2E_DIR/$name.pid"
	for _ in $(seq 1 50); do grep -qE '^serving |xffproxy: ' "$E2E_DIR/$name.log" && return; sleep 0.1; done
	echo "$name did not start" >&2
	exit 1
}
mirror_up() { start mirror bin/osv-mirror serve -dir data/osv-mirror -addr "$E2E_MIRROR"; }
# serve (re)starts decant on the same database with the given serve.sh flags, such as -limits,
# and prints the rate_limits it runs with.
serve() {
	scripts/slice-e2e/serve.sh -stop
	scripts/slice-e2e/serve.sh -osv "http://$E2E_MIRROR" "$@" > /dev/null
	echo "decant restarted; rate_limits: $(jq -c '.rate_limits // "none, so the defaults"' "$E2E_DIR/config.json"), trusted_proxies: $(jq -c .trusted_proxies "$E2E_DIR/config.json")"
}
mirror_up
scripts/slice-e2e/serve.sh -stop
serve -fresh
# The setups come after serve.sh -fresh, which replaces the tokens that they write.
npm_setup
pip_setup
maven_setup
nuget_setup
maven_settings
nuget_settings

reportonly() {
	api PUT /settings -d "$(api GET /settings | jq -c --arg r "$REPOS" '.report_only = ($r | split(" ") | map({(.): true}) | add)')" > /dev/null
}
# since marks decant's access log and the gateway counters; the helpers below read what came
# after the mark.
since() {
	served=$(wc -l < "$E2E_DIR/serve.log")
	counted=$(vars | jq -c '.gateway | {limited_consumer, limited_source}')
}
begin() {
	say "$1"
	scripts/slice-e2e/reset.sh -cache
	reportonly
	since
}
# access prints decant's access log lines since the mark, leaving out paths that match $1.
access() {
	tail -n +$((served + 1)) "$E2E_DIR/serve.log" | grep 'gateway request' | { if [ -n "${1:-}" ]; then grep -vE "path=$1 "; else cat; fi; } || true
}
limited() { access "${1:-}" | grep -c 'status=429' || true; }
# retried lists, from the access log since the mark, each path that was asked for again after
# its first 429, challenges left out and later 429s counted, and whether a later try got 200: "<path> <tries after> <got 200>".
retried() {
	access "${1:-}" | sed -E 's/.* path=([^ ]+) status=([0-9]+) .*/\1 \2/' | awk '
		($1 in limited) && $2 != 401 { again[$1]++; if ($2 == 200) ok[$1] = 1; next }
		$2 == 429 { limited[$1] = 1 }
		END { for (p in limited) print p, again[p] + 0, (p in ok) ? "yes" : "no" }' | sort
}
# audited429 counts the 429s since the mark that have an audit_event row.
audited429() {
	local ids
	ids=$(access | grep 'status=429' | grep -oE 'request_id=[0-9a-f]+' | cut -d= -f2 | sed "s/.*/'&'/" | paste -sd, - || true)
	[ -n "$ids" ] || { echo 0; return; }
	db "select count(*) from audit_event where request_id in ($ids)"
}
counters() {
	vars | jq -r --argjson a "$counted" '.gateway | "limited_consumer +\(.limited_consumer - $a.limited_consumer), limited_source +\(.limited_source - $a.limited_source)"'
}
printed() { grep -cF -- "$2" "$OUT/$1.out" || true; }
statuses() { access "${1:-}" | grep -oE 'status=[0-9]+' | cut -d= -f2 | sort | uniq -c | awk '{printf "%s%s x%s", sep, $2, $1; sep=", "}'; }
# peak prints the most gateway requests that decant logged in one second, from access lines on
# stdin.
peak() { cut -d' ' -f2 | uniq -c | sort -rn | head -1 | awk '{print $1 + 0}'; }
# drain ACCOUNT URL asks for URL with ACCOUNT's token until decant answers 429, first in batches
# over one connection and then one request at a time, and prints the 429's Retry-After, request
# ID and body. It leaves the account's consumer bucket empty.
drain() {
	local auth url=$2 n=0 urls=() i
	auth="Authorization: Bearer $(token "$1")"
	for i in $(seq 1 50); do urls+=("$url"); done
	until grep -q 429 <<<"$(curl -s -o /dev/null -w '%{http_code}\n' -H "$auth" "${urls[@]}")"; do
		n=$((n + 50))
		[ "$n" -lt 100000 ] || { echo "drain: no 429 after $n requests" >&2; exit 1; }
	done
	until [ "$(curl -s -o "$OUT/body" -D "$OUT/headers" -w '%{http_code}' -H "$auth" "$url")" = 429 ]; do :; done
	rid=$(grep -i '^x-request-id:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	retry_after=$(grep -i '^retry-after:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2)
	echo "\$ curl -H 'Authorization: Bearer <token of $1>' $url # until 429"
	echo "HTTP 429, Retry-After $retry_after, X-Request-Id $rid"
	cat "$OUT/body"
	echo
	check "the 429 says Retry-After: 1 and names its request ID" "$retry_after $(grep -c "request ID $rid" "$OUT/body")" "1 1"
}
# limits_values JSON prints a consumer limit as "burst B, refill R per second".
limits_values() { jq -r '.consumer | "burst \(.burst), refill \(.per_second) per second"' <<<"$1"; }
# recovered NAME checks the recovery run that just ended: exit 0, at least one 429, and every
# limited path asked again until it got 200.
recovered() {
	check "$1 exits 0" "$status" 0
	echo "decant answered: $(statuses), $(counters)"
	check "$1 met at least one 429" "$(limited | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "every limited path was asked again and got 200" "$(retried | awk '$3 != "yes"' | wc -l | tr -d ' ')" 0
	check "no 429 has an audit_event row" "$(audited429)" 0
}
# failed_closed NAME DRAINED checks the run with retries off that just ended: a failure, at least
# one 429, and no limited path asked for again. DRAINED is the path that drain asked for.
failed_closed() {
	check "$1 fails" "$( [ "$status" != 0 ] && echo yes || echo no)" yes
	echo "decant answered, the drain left out: $(statuses "$2"); counters, the drain's 429s included: $(counters)"
	check "$1 met at least one 429" "$(limited "$2" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "retries are off: no limited path was asked for again" "$(retried "$2" | awk '$2 > 0' | wc -l | tr -d ' ')" 0
	check "no 429 has an audit_event row" "$(audited429)" 0
}

say "Setup: npm $(npm --version), $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2), $(mvn -v | head -1 | cut -d' ' -f1-3), dotnet SDK $(DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 dotnet --version); decant reads the real upstreams; OSV from the mirror on $E2E_MIRROR"

if [[ $scenarios == *A* ]]; then
	# Each client's limit, tuned until it meets a 429 and still exits 0.
	NPM_LIMIT='{"consumer": {"burst": 5, "per_second": 5}}'
	PIP_LIMIT='{"consumer": {"burst": 5, "per_second": 1}}'
	MVN_LIMIT='{"consumer": {"burst": 300, "per_second": 50}}'
	NUGET_LIMIT='{"consumer": {"burst": 5, "per_second": 5}}'

	say "A. Recovery: npm, lockfiles/chalk-debug"
	serve -limits '{"disabled": true}'
	begin "A. npm: warm the gateway with rate_limits disabled"
	dir=$NPMW/a
	rm -rf "$dir"
	mkdir -p "$dir"
	cp "$LOCKS/chalk-debug/package.json" "$LOCKS/chalk-debug/package-lock.json" "$dir/"
	npmin "$dir" ci-a ci --no-audit --no-fund
	check "the warm-up exits 0" "$status" 0
	serve -limits "$NPM_LIMIT"
	say "A. npm with token A under $(limits_values "$NPM_LIMIT"), an empty npm cache, retries on"
	rm -rf "$NPMW/cache" "$dir/node_modules"
	since
	start_at=$(now)
	npmin "$dir" ci-a ci --loglevel http --no-audit --no-fund
	echo "took $(echo "$(now) - $start_at" | bc) s"
	recovered "npm ci"
	check "npm printed its retry lines" "$(grep -cE 'attempt 1 failed with 429$' "$OUT/npm.err" | sed 's/^[1-9][0-9]*$/yes/')" yes
	say "A. npm with retries off and the bucket drained"
	rm -rf "$NPMW/cache" "$dir/node_modules"
	since
	drain ci-a "$GW/$REPO/is-number"
	npmin "$dir" ci-a ci --loglevel http --no-audit --no-fund --fetch-retries=0
	failed_closed "npm ci --fetch-retries=0" "/$REPO/is-number"
	id=$(grep -oE 'request ID [0-9a-f]{32}' "$OUT/npm.err" | head -1 | cut -d' ' -f3 || true)
	check "npm prints the 429 with its request ID" "$(grep -cE "^npm error 429 Too Many Requests - GET $GW/$REPO/.* - decant: too many requests from this consumer; retry later \(request ID [0-9a-f]{32}\)$" "$OUT/npm.err")" 1
	check "the request ID is a 429 in decant's access log" "$(access | grep "request_id=$id " | grep -oE 'status=[0-9]+')" status=429

	say "A. Recovery: pip, lockfiles/pip-requests"
	serve -limits '{"disabled": true}'
	begin "A. pip: warm the gateway with rate_limits disabled"
	req=$PWD/$LOCKS/pip-requests/requirements.txt
	pipin ci-a download -r "$req"
	check "the warm-up exits 0" "$status" 0
	serve -limits "$PIP_LIMIT"
	say "A. pip with token A under $(limits_values "$PIP_LIMIT"), no pip cache, retries on, -vv for urllib3's retry lines"
	since
	start_at=$(now)
	pipin ci-a download -vv -r "$req"
	echo "took $(echo "$(now) - $start_at" | bc) s; pip's retry lines:"
	grep -E '^ *(Incremented Retry for|Retry: )' "$OUT/pip.out" || true
	recovered "pip download"
	check "pip printed its retry lines" "$(grep -cE '^ *Retry: ' "$OUT/pip.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
	check "and saved the 5 wheels" "$(find "$PIPW/run" -name '*.whl' | wc -l | tr -d ' ')" 5
	say "A. pip with retries off and the bucket drained"
	since
	drain ci-a "$GW/$PREPO/simple/six/"
	pipin ci-a download --retries 0 -r "$req"
	failed_closed "pip download --retries 0" "/$PREPO/simple/six/"

	say "A. Recovery: mvn, lockfiles/maven-package"
	serve -limits '{"disabled": true}'
	begin "A. mvn: warm the gateway with rate_limits disabled"
	rm -rf "$MVNW/project"
	cp -R "$LOCKS/maven-package" "$MVNW/project"
	mvnin ci-a "$MVNW/repo-warm" "$MVNW/project" -q package
	check "the warm-up exits 0" "$status" 0
	serve -limits "$MVN_LIMIT"
	say "A. mvn with token A under $(limits_values "$MVN_LIMIT"), an empty local repository, retries on"
	since
	rm -rf "$MVNW/repo-a"
	start_at=$(now)
	mvnin ci-a "$MVNW/repo-a" "$MVNW/project" package
	echo "took $(echo "$(now) - $start_at" | bc) s"
	recovered "mvn package"
	check "mvn printed its retry lines" "$(grep -cE '^\[WARNING\] GET request to .* failed \(attempt 1 of 4\) due to status 429\. Retrying in 1000 ms \(due to Retry-After header with seconds value 1\)\.\.\.$' "$OUT/mvn.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
	say "A. mvn with retries off and the bucket drained"
	since
	rm -rf "$MVNW/repo-a"
	drain ci-a "$GW/$MREPO/com/google/code/gson/gson/2.10.1/gson-2.10.1.pom"
	mvnin ci-a "$MVNW/repo-a" "$MVNW/project" package -Daether.transport.http.retryHandler.count=0
	failed_closed "mvn package -Daether.transport.http.retryHandler.count=0" "/$MREPO/com/google/code/gson/gson/2.10.1/gson-2.10.1.pom"
	check "mvn prints the 429" "$(printed mvn 'HTTP Status: 429' | sed 's/^[1-9][0-9]*$/yes/')" yes

	say "A. Recovery: dotnet, lockfiles/nuget-restore"
	serve -limits '{"disabled": true}'
	begin "A. dotnet: warm the gateway with rate_limits disabled"
	rm -rf "$NUGW/project"
	cp -R "$LOCKS/nuget-restore" "$NUGW/project"
	dotnetin ci-a "$NUGW/project" > /dev/null
	check "the warm-up exits 0" "$status" 0
	serve -limits "$NUGET_LIMIT"
	say "A. dotnet with token A under $(limits_values "$NUGET_LIMIT"), an empty package folder and HTTP cache, retries on"
	since
	start_at=$(now)
	dotnetin ci-a "$NUGW/project"
	echo "took $(echo "$(now) - $start_at" | bc) s"
	recovered "dotnet restore"
	check "dotnet printed its retry lines" "$(printed dotnet 'Response status code does not indicate success: 429 (Too Many Requests).' | sed 's/^[1-9][0-9]*$/yes/')" yes
	say "A. dotnet with retries off and the bucket drained"
	since
	drain ci-a "$GW/$NREPO/v3-flatcontainer/bytesize/index.json"
	NUGET_ENHANCED_MAX_NETWORK_TRY_COUNT=1 dotnetin ci-a "$NUGW/project"
	failed_closed "dotnet restore with NUGET_ENHANCED_MAX_NETWORK_TRY_COUNT=1" "/$NREPO/v3-flatcontainer/bytesize/index.json"
	check "dotnet prints NU1301 and the 429" "$(grep -c 'error NU1301: .*429 (Too Many Requests)' "$OUT/dotnet.out" | sed 's/^[1-9][0-9]*$/yes/')" yes
fi

if [[ $scenarios == *B* ]]; then
	say "B. Defaults"
	stop_all
	# h NAME CMD... runs one child script with none of this script's repository variables or its
	# directory, keeps its transcript in $E2E_DIR/b-NAME.txt, and checks that it exits 0, that its
	# configuration has no rate_limits, and that decant answered none of its requests with 429.
	h() {
		local name=$1 dir=$2 got=0 from=1 lines
		shift 2
		[ ! -f "$dir/serve.log" ] || from=$(($(wc -l < "$dir/serve.log") + 1))
		echo "\$ $*"
		env -u E2E_DIR -u E2E_PYPI -u E2E_MAVEN -u E2E_NUGET -u E2E_NUGET_PRIVATE "$@" > "$E2E_DIR/b-$name.txt" 2>&1 || got=$?
		grep -E '^round 1: ' "$E2E_DIR/b-$name.txt" || tail -5 "$E2E_DIR/b-$name.txt"
		check "$name exits 0" "$got" 0
		check "its configuration has no rate_limits" "$(jq 'has("rate_limits")' "$dir/config.json")" false
		lines=$(tail -n "+$from" "$dir/serve.log" | grep 'gateway request' || true)
		echo "decant answered $(grep -c . <<<"$lines") requests, at most $(peak <<<"$lines") in one second: $(grep -oE 'status=[0-9]+' <<<"$lines" | cut -d= -f2 | sort | uniq -c | awk '{printf "%s%s x%s", sep, $2, $1; sep=", "}')"
		check "none of them 429" "$(grep -c 'status=429' <<<"$lines" || true)" 0
	}
	h npm-ci data/slice-e2e-ci scripts/slice-e2e/npm-ci-under-load.sh 1
	h pip-ci data/slice-e2e-pip-ci scripts/slice-e2e/pip-ci-under-load.sh 1
	h maven-ci data/slice-e2e-maven-ci scripts/slice-e2e/maven-ci-under-load.sh 1
	h nuget-ci data/slice-e2e-nuget-ci scripts/slice-e2e/nuget-ci-under-load.sh 1

	mirror_up
	serve
	check "this decant's configuration has no rate_limits either" "$(jq 'has("rate_limits")' "$E2E_DIR/config.json")" false
	# twice LABEL runs two npm ci of lockfiles/ci-load at once with token A, each in its own
	# project and npm cache.
	twice() {
		local i pids=() s
		for i in 1 2; do
			rm -rf "${NPMW:?}/b$i"
			mkdir -p "$NPMW/b$i/project"
			cp "$LOCKS/ci-load/package.json" "$LOCKS/ci-load/package-lock.json" "$NPMW/b$i/project/"
			(umask 077 && sed "s|^cache=.*|cache=$NPMW/b$i/cache|" "$NPMW/npmrc-ci-a" > "$NPMW/b$i/npmrc")
		done
		echo "\$ npm ci --prefer-online --ignore-scripts --no-audit --no-fund # twice at once, token of ci-a, $1"
		s=$(now)
		for i in 1 2; do
			(cd "$NPMW/b$i/project" && NPM_CONFIG_USERCONFIG="$NPMW/b$i/npmrc" NPM_CONFIG_GLOBALCONFIG=/dev/null \
				npm ci --prefer-online --ignore-scripts --no-audit --no-fund) > "$NPMW/b$i/npm.out" 2>&1 &
			pids+=($!)
		done
		for i in 1 2; do
			status=0
			wait "${pids[$((i - 1))]}" || status=$?
			echo "npm ci $i: $(grep -E '^added ' "$NPMW/b$i/npm.out" || tail -3 "$NPMW/b$i/npm.out")"
			check "npm ci $i exits 0" "$status" 0
		done
		echo "both took $(echo "$(now) - $s" | bc) s; decant answered: $(statuses), at most $(access | peak) in one second, $(counters)"
		check "none of them 429" "$(limited)" 0
	}
	begin "B. Two npm ci at once from token A, on a cold gateway"
	twice "cold gateway"
	since
	say "B. The same, on the warm gateway"
	twice "warm gateway"
fi

if [[ $scenarios == *C* ]]; then
	say "C. Anonymous by source"
	echo "decant has one gateway listener, on $E2E_GW. lo0 holds only 127.0.0.1 and ::1, and a trusted proxy's own"
	echo "address is never a source, so the two sources are ::1, a client of xffproxy on $PROXY, and 10.0.0.1,"
	echo "which the trusted peer 127.0.0.1 names in X-Forwarded-For as an ingress would."
	mirror_up
	start proxy bin/xffproxy -listen "$PROXY" -target "$GW"
	C_LIMIT='{"consumer": {"burst": 5, "per_second": 1}, "source": {"burst": 20, "per_second": 1}}'
	serve -trusted 127.0.0.1/32 -limits "$C_LIMIT"
	begin "C. npm-public admits anonymous consumers from ::1/128 and 10.0.0.0/8"
	echo "anonymous access: $(api PUT "/repositories/$REPO/anonymous" -d '{"enabled":true,"ranges":["::1/128","10.0.0.0/8"]}' | jq -c .)"
	file=$REPO/ms/-/ms-2.1.3.tgz
	# codes N CURL-ARGS... asks for $file N times with no credential and prints the statuses.
	codes() {
		local n=$1 i out=""
		shift
		for i in $(seq 1 "$n"); do out+="$(curl -s -o /dev/null -w '%{http_code}' "$@") "; done
		echo "${out% }"
	}
	# served_ids FROM prints the request IDs of the 200s in decant's access log after line FROM.
	served_ids() { tail -n "+$(($1 + 1))" "$E2E_DIR/serve.log" | grep 'gateway request' | grep 'status=200' | grep -oE 'request_id=[0-9a-f]+' | cut -d= -f2 | sed "s/.*/'&'/" | paste -sd, -; }
	# sources IDS prints the consumer and source of each artifact_served event among IDS, with a count.
	sources() { db "select consumer_id || ' ' || source || ' x' || count(*) from audit_event where kind = 'artifact_served' and request_id in ($1) group by consumer_id, source"; }
	since
	echo "\$ curl -g http://$PROXY/$file # 25 times, no credential, from ::1 through xffproxy"
	got=$(codes 25 -g "http://$PROXY/$file")
	echo "$got"
	check "the source bucket of ::1 passes its burst of 20, past the consumer burst of 5, then refuses" "$got" "$(printf '200 %.0s' $(seq 1 20))429 429 429 429 429"
	check "each of the 20 is the anonymous consumer from ::1" "$(sources "$(served_ids "$served")")" "anonymous ::1 x20"

	dir=$NPMW/c
	rm -rf "$dir" "$NPMW/cache"
	mkdir -p "$dir"
	cp "$LOCKS/chalk-debug/package.json" "$LOCKS/chalk-debug/package-lock.json" "$dir/"
	# npm looks up an IPv6 literal such as [::1] as a host name and fails, so it reaches xffproxy
	# as localhost, which it resolves to ::1.
	printf 'registry=http://localhost:%s/%s/\nupdate-notifier=false\ncache=%s/cache\n' "${PROXY##*:}" "$REPO" "$NPMW" > "$NPMW/npmrc-no-token-proxy"
	npmin "$dir" no-token-proxy ci --no-audit --no-fund --fetch-retries=0
	check "npm with no credential from ::1, whose bucket is empty, fails with E429" "$( [ "$status" != 0 ] && echo yes || echo no) $(grep -c '^npm error code E429$' "$OUT/npm.err")" "yes 1"

	relayed=$(wc -l < "$E2E_DIR/serve.log")
	echo "\$ curl -H 'X-Forwarded-For: 10.0.0.1' $GW/$file # 25 times, no credential, from the trusted peer 127.0.0.1"
	got=$(codes 25 -H 'X-Forwarded-For: 10.0.0.1' "$GW/$file")
	echo "$got"
	check "10.0.0.1 has a full bucket of its own" "$got" "$(printf '200 %.0s' $(seq 1 20))429 429 429 429 429"
	check "each of the 20 is the anonymous consumer from 10.0.0.1" "$(sources "$(served_ids "$relayed")")" "anonymous 10.0.0.1 x20"
	echo "decant answered: $(statuses), $(counters)"
	check "every 429 came from a source bucket, none from a consumer bucket" "$(counters)" "limited_consumer +0, limited_source +$(limited)"
	check "no 429 has an audit_event row" "$(audited429)" 0
fi

say "Result: $fails failed checks"
[ "$fails" = 0 ]
