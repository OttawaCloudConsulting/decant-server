#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# signin.sh runs the P47 live scenarios A to E and prints a transcript: a deployment's first
# start, a lockout and break-glass, a flood of failed sign-ins from one address, sign-ins behind
# a proxy, and a person's pull token that is revoked or expires. It starts its own processes and
# stops them on exit: osv-mirror serving data/osv-mirror, two Dex containers through dex.sh for
# B, xffproxy listening on E2E_PROXY (default [::1]:18190) for D, and decant serve, whose
# npm-public reads registry.npmjs.org.
#
#	scripts/slice-e2e/signin.sh [A B C D E]
#
# With no argument it runs every scenario. A starts decant itself, on a database file that does
# not exist yet. Every later scenario starts decant with serve.sh -fresh and trusted_proxies
# 127.0.0.1/32, so each sign-in names its client in X-Forwarded-For, as an ingress would, and each
# block of attempts below has an address of its own. A source's 20 failed sign-ins per 15 minutes
# are stored in the database, and a request from 127.0.0.1 with no X-Forwarded-For has no
# resolved source, so all such requests share one limit.
#
#   A  First start. decant serve refuses to start without DECANT_BOOTSTRAP_TOKEN, and names it.
#      With it, bootstrap creates the Admin e2e-admin once, and a second bootstrap gets 401. After
#      a restart with the variable still set, decant logs the warning and bootstrap gets 401. No
#      file in cmd/, internal/ or scripts/ names the old admin token's variable.
#   B  Lockout and break-glass. 5 wrong passwords lock carol, and her right one gets 401 until
#      the lock ends. With break_glass_only, dave's right password gets 403, and the break-glass
#      Admin glass signs in. 10 wrong passwords for glass never lock it, and each attempt waits
#      out a delay that doubles up to 60 seconds and raises the alert: a break_glass_used event,
#      the break_glass_sign_ins counter and a WARN line. Then both Dex containers stop, decant
#      restarts, provider_unavailable is 2, and glass signs in. B waits out carol's 15-minute
#      lock, so it takes about 16 minutes.
#   C  Flood. 1,000 wrong passwords for erin from one address: 20 get 401, 980 get 429, and the
#      429s write nothing.
#   D  Behind a proxy. Through xffproxy, every sign-in and role-change event's source is ::1,
#      and a forged X-Forwarded-For neither becomes the source nor moves the source limit.
#   E  A revoked token and an expired one. npm installs with a person's pull token, and fails
#      with its authentication error once the token is revoked, or once it has expired.
#
# The mirror needs go run ./scripts/osv-mirror build. E2E_MIRROR, E2E_PROXY, E2E_DEX1_PORT and
# E2E_DEX2_PORT move the mirror, xffproxy and the Dex containers. Secrets never print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-signin}
export E2E_DIR
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
MIRROR=${E2E_MIRROR:-127.0.0.1:18184}
PROXY=${E2E_PROXY:-[::1]:18190}
DEX1=${E2E_DEX1_PORT:-5581}
DEX2=${E2E_DEX2_PORT:-5582}
scenarios=${*:-A B C D E}
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror/npm: go run ./scripts/osv-mirror build" >&2; exit 1; }

# stop_all stops decant, every process that start started, and the Dex containers.
stop_all() {
	local f
	scripts/slice-e2e/serve.sh -stop
	for f in "$E2E_DIR"/signin-*.pid; do
		[ -f "$f" ] || continue
		kill "$(cat "$f")" 2>/dev/null || true
		rm -f "$f"
	done
	dex_stop_all
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/decant ./cmd/decant
go build -o bin/osv-mirror ./scripts/osv-mirror
go build -o bin/xffproxy ./scripts/slice-e2e/xffproxy
OUT=$(mktemp -d "${TMPDIR:-/tmp}/slice-e2e.XXXXXX")
fails=0
# start NAME CMD... (re)starts CMD in the background as signin-NAME, with its output in
# $E2E_DIR/signin-NAME.log, and waits until it says that it serves.
start() {
	local name=signin-$1 pid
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
start mirror bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR"
: >> "$E2E_DIR/serve.log"

# serve (re)starts decant with serve.sh, the mirror as its OSV source and 127.0.0.1/32 trusted,
# and the given serve.sh flags, such as -fresh.
serve() {
	scripts/slice-e2e/serve.sh -stop
	scripts/slice-e2e/serve.sh -osv "http://$MIRROR" -trusted 127.0.0.1/32 "$@" > /dev/null
}
# person NAME [ROLE] creates the local person NAME through the API, grants ROLE, and sets a random
# password. It writes their sign-in bodies $E2E_DIR/right-NAME.json, with the password, and
# $E2E_DIR/wrong-NAME.json, with another random one.
person() {
	local pw
	pw=$(openssl rand -hex 16)
	api POST /users -d "{\"name\":\"$1\"}" > /dev/null
	[ -z "${2:-}" ] || api PATCH "/users/$1" -d "{\"roles\":[\"$2\"]}" > /dev/null
	(umask 077
		jq -nc --arg n "$1" --arg p "$pw" '{name: $n, password: $p}' > "$E2E_DIR/right-$1.json"
		jq -nc --arg n "$1" --arg p "$(openssl rand -hex 16)" '{name: $n, password: $p}' > "$E2E_DIR/wrong-$1.json")
	jq -nc --arg p "$pw" '{password: $p}' | api PUT "/users/$1/password" -d @-
	echo "person $1${2:+, role $2}, with a random password"
}
# sign_in AS BODY [CURL ARGS...] posts $E2E_DIR/BODY.json to $via/sign-in, $API's by default, as
# the client AS, which the request names in X-Forwarded-For, or with no such header when AS is
# "-". It prints the request and the answer, sets code and took, the seconds until the answer,
# and keeps the body in $OUT/body, the headers in $OUT/headers and the cookie in $OUT/jar.
sign_in() {
	local as=$1 body=$2 res xff=() shown=""
	shift 2
	[ "$as" = - ] || { xff=(-H "X-Forwarded-For: $as"); shown=" -H 'X-Forwarded-For: $as'"; }
	echo "\$ curl$shown -X POST ${via:-$API}/sign-in -d <${body%%-*} password of ${body#*-}>"
	res=$(curl -sS -g --max-time 120 -o "$OUT/body" -D "$OUT/headers" -c "$OUT/jar" -w '%{http_code} %{time_total}' \
		${xff[@]+"${xff[@]}"} -X POST "${via:-$API}/sign-in" -d "@$E2E_DIR/$body.json" "$@")
	read -r code took <<<"$res"
	echo "HTTP $code in ${took}s: $(head -c 300 "$OUT/body")"
}
secs() { printf '%.0f' "$1"; }
# since marks the audit table, decant's log and the identity counters; the helpers below read
# what came after the mark.
since() {
	mark=$(db "select coalesce(max(rowid), 0) from audit_event")
	logged=$(wc -l < "$E2E_DIR/serve.log")
	counted=$(vars | jq -c .identity)
}
# events prints the audit events since the mark, one per line: kind, actor, source and detail.
events() { db "select kind || ' actor=' || actor || ' source=' || source || ' ' || detail from audit_event where rowid > $mark order by rowid"; }
# tally prints the events since the mark as kind and reason with a count, such as
# "sign_in_failed bad_password x5".
tally() {
	db "select kind || iif(json_extract(detail, '$.reason') is null, '', ' ' || json_extract(detail, '$.reason')) || ' x' || count(*)
		from audit_event where rowid > $mark group by kind, json_extract(detail, '$.reason') order by 1" | paste -sd, -
}
sources() { db "select source || ' x' || count(*) from audit_event where rowid > $mark group by source order by source" | paste -sd, -; }
counter() { vars | jq --argjson a "$counted" ".identity.$1 - (\$a.$1 // 0)"; }
# warned prints decant's log lines since the mark that hold $1.
warned() { tail -n "+$((logged + 1))" "$E2E_DIR/serve.log" | grep -F -- "$1" || true; }
reason() { db "select json_extract(detail, '$.reason') from audit_event where rowid > $mark and kind = '$1' order by rowid desc limit 1"; }

if [[ $scenarios == *A* ]]; then
	say "A. First start"
	scripts/slice-e2e/serve.sh -stop
	A=$E2E_DIR/a
	rm -rf "$A"
	mkdir -p "$A"
	cat > "$A/config.json" <<CONFIG
{
  "listen": {"api": "$E2E_API", "gateway": "$E2E_GW", "debug": "$E2E_DEBUG"},
  "database": "$A/decant.db",
  "blob_dir": "$A/blobs",
  "repositories": [{"id": "$REPO", "ecosystem": "npm", "upstream": "https://registry.npmjs.org"}],
  "osv": {"base_url": "http://$MIRROR", "poll_interval": "1h"}
}
CONFIG
	echo "A configuration with one repository, and no database file at $A/decant.db"
	check "the database file does not exist" "$( [ -e "$A/decant.db" ] && echo yes || echo no)" no
	echo "\$ env -u DECANT_BOOTSTRAP_TOKEN decant serve -config $A/config.json"
	status=0
	env -u DECANT_BOOTSTRAP_TOKEN perl -e 'alarm 30; exec @ARGV' bin/decant serve -config "$A/config.json" > "$OUT/a.out" 2>&1 || status=$?
	cat "$OUT/a.out"
	check "decant serve exits 1" "$status" 1
	check "and names the variable" "$(grep -c 'bootstrap is not done, so DECANT_BOOTSTRAP_TOKEN must hold a secret of at least 32 characters' "$OUT/a.out")" 1
	check "the database has no bootstrap row" "$(sqlite3 "$A/decant.db" 'select count(*) from identity_bootstrap')" 0

	# serve_a starts decant on A's configuration with the bootstrap token, and waits for the API.
	serve_a() {
		echo "\$ DECANT_BOOTSTRAP_TOKEN=<64 random hex characters> decant serve -config $A/config.json"
		logged=$(wc -l < "$E2E_DIR/serve.log")
		DECANT_BOOTSTRAP_TOKEN=$(cat "$A/bootstrap-token") bin/decant serve -config "$A/config.json" 2>> "$E2E_DIR/serve.log" &
		echo $! > "$E2E_DIR/decant.pid"
		for _ in $(seq 1 100); do curl -s -o /dev/null "$API/me" && return; sleep 0.1; done
		echo "decant did not answer" >&2
		exit 1
	}
	# bootstrap NAME posts the bootstrap token, NAME and a new password to the bootstrap route, and
	# sets code. The password goes to $A/password-NAME.
	bootstrap() {
		(umask 077 && openssl rand -hex 16 | tr -d '\n' > "$A/password-$1")
		echo "\$ curl -X POST $API/bootstrap -d '{\"token\": <the bootstrap token>, \"name\": \"$1\", \"password\": <a new password>}'"
		code=$(jq -nc --rawfile t "$A/bootstrap-token" --rawfile p "$A/password-$1" --arg n "$1" '{token: $t, name: $n, password: $p}' |
			curl -sS -o "$OUT/body" -w '%{http_code}' -X POST "$API/bootstrap" -d @-)
		echo "HTTP $code: $(cat "$OUT/body")"
	}
	(umask 077 && openssl rand -hex 32 | tr -d '\n' > "$A/bootstrap-token")
	serve_a
	bootstrap e2e-admin
	check "bootstrap creates the Admin" "$code $(jq -c '[.name, .roles]' "$OUT/body")" '201 ["e2e-admin",["admin"]]'
	check "and records bootstrap_completed with its row" "$(sqlite3 "$A/decant.db" "select count(*) from audit_event where kind = 'bootstrap_completed'") $(sqlite3 "$A/decant.db" 'select count(*) from identity_bootstrap')" "1 1"
	echo "\$ curl -X POST $API/sign-in -d '{\"name\": \"e2e-admin\", \"password\": <its password>}'"
	code=$(jq -nc --rawfile p "$A/password-e2e-admin" '{name: "e2e-admin", password: $p}' | curl -s -o "$OUT/body" -w '%{http_code}' -X POST "$API/sign-in" -d @-)
	echo "HTTP $code: $(cat "$OUT/body")"
	check "the Admin signs in" "$code" 200
	bootstrap second-admin
	check "a second bootstrap with the same token gets 401" "$code $(jq -r .error "$OUT/body")" "401 unauthenticated: the bootstrap token is wrong, or bootstrap is done"
	scripts/slice-e2e/serve.sh -stop
	echo "decant stopped; it restarts with the variable still set"
	serve_a
	echo "decant logged: $(warned 'DECANT_BOOTSTRAP_TOKEN is set')"
	check "the warning" "$(warned ' WARN DECANT_BOOTSTRAP_TOKEN is set, and bootstrap is done, so the token no longer works; remove it from the environment' | wc -l | tr -d ' ')" 1
	bootstrap third-admin
	check "bootstrap still gets 401" "$code" 401
	check "and only e2e-admin was created" "$(sqlite3 "$A/decant.db" "select group_concat(id) from identity_account where kind = 'user'")" e2e-admin
	scripts/slice-e2e/serve.sh -stop
	# The pattern is split so that this file does not match it.
	old=DECANT_ADMIN
	old=${old}_TOKEN
	echo "\$ grep -rl $old cmd internal scripts"
	got=$(grep -rl "$old" cmd internal scripts || true)
	echo "${got:-(no file)}"
	check "no file names the admin token's variable" "${got:-none}" none
fi

if [[ $scenarios == *B* ]]; then
	say "B. Lockout and break-glass"
	dex_start dex1 "$DEX1" "$API/auth/dex1/callback" alice:devs
	dex_start dex2 "$DEX2" "$API/auth/dex2/callback" bob:devs
	PROVIDERS="[$(dex_provider dex1 '{"default_role":"developer"}'),$(dex_provider dex2 '{"default_role":"developer"}')]"
	serve -fresh -providers "$PROVIDERS"
	for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && break; sleep 0.1; done
	check "decant read both providers' discovery documents: provider_unavailable" "$(vars | jq .identity.provider_unavailable)" 0
	person carol developer
	person dave developer
	person glass admin
	echo "\$ curl -X PATCH $API/users/glass -d '{\"break_glass\":true}'"
	api PATCH /users/glass -d '{"break_glass":true}' | jq -c '{name, roles, break_glass}'

	say "B. 5 wrong passwords lock carol, from 10.0.2.1"
	since
	got=""
	for _ in 1 2 3 4 5; do sign_in 10.0.2.1 wrong-carol; got+="$code "; done
	check "each gets 401" "$got" "401 401 401 401 401 "
	events
	check "each writes sign_in_failed, and the fifth account_locked" "$(tally)" "account_locked x1,sign_in_failed bad_password x5"
	locked_until=$(db "select locked_until from identity_account where id = 'carol'")
	echo "carol is locked until $(db "select json_extract(detail, '$.locked_until') from audit_event where kind = 'account_locked'")"
	since
	sign_in 10.0.2.1 right-carol
	check "her right password gets 401, without a hash" "$code $(reason sign_in_failed)" "401 locked"
	took_locked=$took

	say "B. Local sign-in limited to break-glass"
	echo "\$ curl -X PUT $API/local-sign-in -d '{\"mode\":\"break_glass_only\"}'"
	api PUT /local-sign-in -d '{"mode":"break_glass_only"}' | jq -c .
	since
	sign_in 10.0.2.1 right-carol
	check "carol, still locked, gets 401" "$code $(reason sign_in_failed)" "401 locked"
	sign_in 10.0.2.2 right-dave
	check "dave's right password gets 403" "$code $(jq -r .error "$OUT/body")" "403 forbidden: local sign-in is limited to break-glass accounts; sign in through a provider"
	check "and records the reason" "$(reason sign_in_failed)" break_glass_only
	since
	sign_in 10.0.2.2 right-glass
	check "the break-glass Admin signs in" "$code $(jq -c .roles "$OUT/body")" '200 ["admin"]'
	events
	check "break_glass_used names glass as the actor" "$(db "select actor || ' ' || source || ' ' || detail from audit_event where rowid > $mark and kind = 'break_glass_used'")" 'glass 10.0.2.2 {"account":"glass"}'
	check "break_glass_sign_ins rises by 1" "$(counter break_glass_sign_ins)" 1
	warned 'break-glass account used'
	check "and decant logs one WARN line" "$(warned ' WARN identity: break-glass account used account=glass source=10.0.2.2 signed_in=true' | wc -l | tr -d ' ')" 1

	say "B. 10 wrong passwords for glass, from 10.0.2.3"
	since
	got="" waits=""
	for _ in $(seq 1 10); do sign_in 10.0.2.3 wrong-glass; got+="$code "; waits+="$(secs "$took") "; done
	check "each gets 401" "$got" "$(printf '401 %.0s' $(seq 1 10))"
	check "each attempt waits, in whole seconds, for a delay that doubles up to 60" "$waits" "0 1 2 4 8 16 32 60 60 60 "
	check "each writes break_glass_used with its reason" "$(db "select count(*) from audit_event where rowid > $mark and kind = 'break_glass_used' and actor = '' and detail = '{\"account\":\"glass\",\"reason\":\"bad_password\"}'")" 10
	check "break_glass_sign_ins rises by 10" "$(counter break_glass_sign_ins)" 10
	warned 'break-glass account used'
	check "and decant logs 10 WARN lines" "$(warned ' WARN identity: break-glass account used account=glass source=10.0.2.3 signed_in=false reason=bad_password' | wc -l | tr -d ' ')" 10
	check "glass is never locked" "$(db "select locked_until from identity_account where id = 'glass'") $(db "select count(*) from audit_event where kind = 'account_locked' and detail like '%\"glass\"%'")" "0 0"

	say "B. Every provider down"
	echo "\$ docker rm -f decant-e2e-dex-dex1 decant-e2e-dex-dex2"
	dex_stop dex1
	dex_stop dex2
	serve -providers "$PROVIDERS"
	echo "decant restarted with dex1 and dex2 as providers, and local sign-in $(api GET /local-sign-in | jq -r .mode)"
	since
	check "provider_unavailable" "$(vars | jq .identity.provider_unavailable)" 2
	echo "\$ curl $API/auth/dex1/start"
	code=$(curl -s -o "$OUT/body" -w '%{http_code}' "$API/auth/dex1/start")
	echo "HTTP $code: $(cat "$OUT/body")"
	check "a sign-in through dex1 gets 503" "$code" 503
	sign_in 10.0.2.3 right-glass
	check "the break-glass Admin signs in, after the 60-second delay that its failures left" "$code $( (($(secs "$took") >= 30)) && echo waited || echo "did not wait")" "200 waited"
	check "break_glass_used names glass" "$(db "select actor || ' ' || source from audit_event where rowid > $mark and kind = 'break_glass_used'")" "glass 10.0.2.3"
	check "break_glass_sign_ins, which the restart reset" "$(vars | jq .identity.break_glass_sign_ins)" 1
	warned 'break-glass account used'
	check "and decant logs the WARN line" "$(warned ' WARN identity: break-glass account used account=glass source=10.0.2.3 signed_in=true' | wc -l | tr -d ' ')" 1

	say "B. carol's lock ends"
	left=$(perl -e "printf '%d', $locked_until / 1e9 - time + 2")
	echo "waiting ${left} s for the lock to end"
	[ "$left" -le 0 ] || sleep "$left"
	since
	sign_in 10.0.2.1 right-carol
	check "carol, no longer locked, gets 403 while local sign-in is break_glass_only" "$code $(reason sign_in_failed)" "403 break_glass_only"
	echo "\$ curl -X PUT $API/local-sign-in -d '{\"mode\":\"all\"}'"
	api PUT /local-sign-in -d '{"mode":"all"}' | jq -c .
	sign_in 10.0.2.1 right-carol
	check "and signs in once it is all" "$code" 200
	echo "carol's right password took ${took_locked}s while she was locked, with no hash, and ${took}s once she was not"
fi

if [[ $scenarios == *C* ]]; then
	say "C. Flood: 1,000 wrong passwords for erin from 10.0.3.1"
	serve -fresh
	person erin developer
	# burst N sends erin's wrong password N times in a row from 10.0.3.1, and appends each
	# answer's status and seconds to $OUT/flood.
	burst() {
		for _ in $(seq 1 "$1"); do
			curl -s -o /dev/null -w '%{http_code} %{time_total}\n' -H 'X-Forwarded-For: 10.0.3.1' -X POST "$API/sign-in" -d "@$E2E_DIR/wrong-erin.json"
		done >> "$OUT/flood"
	}
	# state prints every row of every identity_ table, and audit_event's row count and last rowid.
	state() {
		local t
		for t in $(db "select name from sqlite_master where type = 'table' and name like 'identity\_%' escape '\\' order by name"); do
			echo "$t: $(db "select * from $t" | paste -sd'|' -)"
		done
		echo "audit_event: $(db "select count(*) || ' rows, last rowid ' || max(rowid) from audit_event")"
	}
	since
	: > "$OUT/flood"
	echo "\$ curl -H 'X-Forwarded-For: 10.0.3.1' -X POST $API/sign-in -d <a wrong password of erin> # 20 times in a row"
	burst 20
	state > "$OUT/state-before"
	check "the first 20 get 401" "$(cut -d' ' -f1 "$OUT/flood" | uniq -c | awk '{printf "%s x%s ", $2, $1}')" "401 x20 "
	sign_in 10.0.3.1 wrong-erin
	echo "$code $took" >> "$OUT/flood"
	echo "Retry-After: $(grep -i '^retry-after:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2) s"
	check "the 21st gets 429 with a Retry-After of at most 15 minutes" "$code $(grep -i '^retry-after:' "$OUT/headers" | tr -d '\r' | cut -d' ' -f2 | awk '{print ($1 > 0 && $1 <= 900) ? "ok" : $1}')" "429 ok"
	echo "\$ curl -H 'X-Forwarded-For: 10.0.3.1' -X POST $API/sign-in -d <a wrong password of erin> # 979 more times"
	burst 979
	check "1,000 attempts: 20 get 401, and the other 980 get 429" "$(cut -d' ' -f1 "$OUT/flood" | uniq -c | awk '{printf "%s x%s ", $2, $1}')" "401 x20 429 x980 "
	check "sign_in_limited rises by 980" "$(counter sign_in_limited)" 980
	state > "$OUT/state-after"
	check "the identity_ tables and audit_event hold the same rows after the 980 as before them" "$(diff "$OUT/state-before" "$OUT/state-after" || true)" ""
	check "audit_event gained 21 events" "$(tally)" "account_locked x1,sign_in_failed bad_password x5,sign_in_failed locked x15"
	check "each from 10.0.3.1" "$(sources)" "10.0.3.1 x21"
	# median FROM TO prints the median seconds of attempts FROM to TO, in milliseconds.
	median() { sed -n "$1,$2p" "$OUT/flood" | cut -d' ' -f2 | sort -n | awk '{a[NR] = $1} END {printf "%.1f", a[int((NR + 1) / 2)] * 1000}'; }
	echo "median time per attempt: $(median 1 5) ms for the 5 that hashed, $(median 6 20) ms for the 15 that the lock refused, $(median 21 1000) ms for the 980 that got 429"
fi

if [[ $scenarios == *D* ]]; then
	say "D. Behind a proxy"
	serve -fresh
	start proxy bin/xffproxy -listen "$PROXY" -target "http://$E2E_API"
	echo "xffproxy on $PROXY appends the address of each client, ::1, to X-Forwarded-For, and reaches decant from 127.0.0.1, which decant trusts"
	person frank
	via=http://$PROXY/api/v1
	since
	sign_in - right-frank
	check "frank signs in through xffproxy" "$code" 200
	echo "\$ curl -X PATCH $via/users/frank -d '{\"roles\":[\"developer\"]}' # e2e-admin's api token"
	API=$via api PATCH /users/frank -g -d '{"roles":["developer"]}' | jq -c '{name, roles}'
	sign_in 10.9.9.1 wrong-frank
	check "a wrong password with a forged X-Forwarded-For gets 401" "$code" 401
	(umask 077 && jq -nc --arg p "$(openssl rand -hex 16)" '{name: "nobody", password: $p}' > "$E2E_DIR/wrong-nobody.json")
	got=""
	for k in $(seq 2 20); do sign_in "10.9.9.$k" wrong-nobody > /dev/null; got+="$code "; done
	echo "19 more wrong passwords, for a name that does not exist, each with a forged X-Forwarded-For of its own, 10.9.9.2 to 10.9.9.20: $got"
	check "each gets 401" "$got" "$(printf '401 %.0s' $(seq 2 20))"
	sign_in 10.9.9.99 wrong-nobody
	check "a 21st with a new forged address gets 429" "$code" 429
	sign_in - wrong-nobody
	check "and so does one with no header" "$code" 429
	echo "\$ sqlite3 decant.db 'select source, failures from identity_sign_in_source'"
	db 'select source, failures from identity_sign_in_source'
	check "only the /64 of ::1 holds failures, all 20" "$(db "select source || ' ' || failures from identity_sign_in_source" | paste -sd, -)" "::/64 20"
	events
	check "the events" "$(tally)" "sign_in x1,sign_in_failed bad_password x1,sign_in_failed unknown_account x19,user_roles_changed x1"
	check "every one names ::1" "$(sources)" "::1 x22"
	unset via
fi

if [[ $scenarios == *E* ]]; then
	say "E. A revoked token and an expired one"
	serve -fresh
	NPMW=$(cd "$E2E_DIR" && pwd)/npm
	rm -rf "$NPMW"
	mkdir -p "$NPMW"
	person gina developer
	sign_in 10.0.5.1 right-gina
	cp "$OUT/jar" "$E2E_DIR/jar-gina"
	check "gina signs in" "$code" 200
	# mint NAME [EXPIRES] creates a pull token for npm-public with gina's session, expiring at EXPIRES
	# or by default, writes npmrc-NAME with its secret, and sets id to its ID.
	mint() {
		local body
		body=$(jq -nc --arg r "$REPO" --arg e "${2:-}" '{purpose: "pull", repositories: [$r]} + (if $e == "" then {} else {expires_at: $e} end)')
		echo "\$ curl -b <gina's jar> -H 'X-Forwarded-For: 10.0.5.1' -X POST $API/me/tokens -d '$body'"
		curl -sSf -b "$E2E_DIR/jar-gina" -H 'X-Forwarded-For: 10.0.5.1' -X POST "$API/me/tokens" -d "$body" > "$OUT/token"
		jq -c 'del(.secret)' "$OUT/token"
		id=$(jq -r .id "$OUT/token")
		(umask 077 && printf 'registry=%s/%s/\nupdate-notifier=false\ncache=%s/cache\n//%s/%s/:_authToken=%s\n' \
			"$GW" "$REPO" "$NPMW" "$E2E_GW" "$REPO" "$(jq -r .secret "$OUT/token")" > "$NPMW/npmrc-$1")
		rm -f "$OUT/token"
	}
	# install_is_number NAME runs npm install is-number with npmrc-NAME, from an empty npm cache in a new
	# project.
	install_is_number() {
		rm -rf "$NPMW/cache" "$NPMW/project"
		mkdir -p "$NPMW/project"
		echo '{"name":"p","version":"1.0.0"}' > "$NPMW/project/package.json"
		npmin "$NPMW/project" "$1" install is-number
	}
	installed() { jq -r .version "$NPMW/project/node_modules/is-number/package.json" 2>/dev/null || echo none; }
	# requests prints the distinct statuses of the gateway's answers since the mark, and asked the
	# request events since the mark by consumer, kind and whether they name token $1.
	requests() { tail -n "+$((logged + 1))" "$E2E_DIR/serve.log" | grep 'gateway request' | grep -oE 'status=[0-9]+' | cut -d= -f2 | sort -u | paste -sd' ' -; }
	asked() { db "select consumer_id || ' ' || consumer_kind || ' ' || iif(credential_id = '$1', 'its token', 'another token') || ' x' || count(*) from audit_event where rowid > $mark and actor = '' group by consumer_id, consumer_kind, credential_id = '$1'" | paste -sd, -; }

	mint revoked
	revoked=$id
	since
	install_is_number revoked
	check "npm installs with the token" "$status $(installed)" "0 7.0.0"
	n=$(db "select count(*) from audit_event where rowid > $mark and actor = ''")
	check "each of its $n request events names gina, kind 2 (user), and the token" "$(asked "$revoked")" "gina 2 its token x$n"
	echo "\$ curl -b <gina's jar> -H 'X-Forwarded-For: 10.0.5.1' -X DELETE $API/tokens/$revoked"
	check "gina revokes it" "$(curl -s -o /dev/null -w '%{http_code}' -b "$E2E_DIR/jar-gina" -H 'X-Forwarded-For: 10.0.5.1' -X DELETE "$API/tokens/$revoked")" 204
	db "select kind || ' actor=' || actor || ' source=' || source || ' ' || detail from audit_event where kind = 'token_changed' and detail like '%$revoked%'"
	since
	install_is_number revoked
	check "the next npm install fails with E401" "$( [ "$status" != 0 ] && echo yes || echo no) $(grep -c '^npm error code E401$' "$OUT/npm.err") $(grep -c 'Unable to authenticate, your authentication token seems to be invalid' "$OUT/npm.err")" "yes 1 1"
	check "decant answered with the challenge" "$(requests)" 401
	check "and wrote no request event" "$(asked "$revoked")" ""

	expires=$(perl -MPOSIX=strftime -e 'print strftime("%Y-%m-%dT%H:%M:%SZ", gmtime(time + 40))')
	mint expiring "$expires"
	expiring=$id
	since
	install_is_number expiring
	check "npm installs with a token that expires at $expires" "$status $(installed)" "0 7.0.0"
	n=$(db "select count(*) from audit_event where rowid > $mark and actor = ''")
	check "each of its $n request events names gina and the token" "$(asked "$expiring")" "gina 2 its token x$n"
	left=$(perl -MTime::Local=timegm -e '@t = $ARGV[0] =~ /(\d+)/g; printf "%d", timegm($t[5], $t[4], $t[3], $t[2], $t[1] - 1, $t[0]) - time + 1' "$expires")
	echo "waiting ${left} s for the token to expire"
	[ "$left" -le 0 ] || sleep "$left"
	since
	install_is_number expiring
	check "once it has expired, npm install fails with E401" "$( [ "$status" != 0 ] && echo yes || echo no) $(grep -c '^npm error code E401$' "$OUT/npm.err")" "yes 1"
	check "decant answered with the challenge" "$(requests)" 401
	check "and wrote no request event" "$(asked "$expiring")" ""
fi

say "Result: $fails failed checks"
[ "$fails" = 0 ]
