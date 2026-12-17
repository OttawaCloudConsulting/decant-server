#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# live.sh signs alice in through a real Dex with decant's verifier and checks the claims that it
# answers, then runs the differential check against go-oidc. Dex runs in a container that the
# script removes on exit.
#
#	scripts/oidc-diff/live.sh
#
# E2E_DEX_PORT (default 5556) publishes Dex, and E2E_RP (default 127.0.0.1:5590) is where the
# relying party listens. Secrets and logs go to E2E_DIR, as in scripts/slice-e2e.
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/../slice-e2e/dex.sh"
port=${E2E_DEX_PORT:-5556} rp=${E2E_RP:-127.0.0.1:5590}
fails=0 rp_pid="" jar=$(mktemp)
cleanup() {
	[ -z "$rp_pid" ] || kill "$rp_pid" 2>/dev/null || true
	dex_stop_all
	rm -f "$jar"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

say "Dex $DEX_IMAGE on 127.0.0.1:$port"
dex_start oidc "$port" "http://$rp/callback" alice:devs,admins
issuer=$(cat "$E2E_DIR/dex-oidc/issuer")
echo "issuer $issuer"

say "relying party on $rp with decant's verifier"
go -C scripts/oidc-diff build -o "$(cd "$E2E_DIR" && pwd)/oidc-diff" .
"$E2E_DIR/oidc-diff" -live -issuer "$issuer" -secret-file "$E2E_DIR/dex-oidc/client-secret" -listen "$rp" \
	2>"$E2E_DIR/rp.log" &
rp_pid=$!
until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://$rp/")" = 404 ]; do
	kill -0 "$rp_pid" 2>/dev/null || { cat "$E2E_DIR/rp.log"; exit 1; }
	sleep 0.1
done

say "alice signs in with curl through Dex's login form"
t=$(now)
out=$(dex_sign_in oidc alice "http://$rp/login" "$jar")
echo "$out"
echo "sign-in took $(echo "$(now) - $t" | bc) s"
check "a subject" "$(jq -r '.subject | length > 0' <<<"$out")" true
check "iss is Dex's issuer" "$(jq -r .iss <<<"$out")" "$issuer"
check "aud is decant" "$(jq -r .aud <<<"$out")" decant
# Dex's password database names the user in name; it sends no preferred_username.
check "name" "$(jq -r .name <<<"$out")" alice
check "email" "$(jq -r .email <<<"$out")" alice@example.com
check "groups" "$(jq -c .groups <<<"$out")" '["devs","admins"]'

say "a wrong password gets no claims"
printf 'wrong' >"$E2E_DIR/dex-oidc/password-mallory"
: >"$jar"
out=$(dex_sign_in oidc mallory "http://$rp/login" "$jar")
check "no claims for a wrong password" "$(jq -e .subject <<<"$out" >/dev/null 2>&1 && echo claims || echo none)" none

say "differential check: decant's verifier and go-oidc"
"$E2E_DIR/oidc-diff" || fails=$((fails + 1))

say "$fails failed checks"
[ "$fails" = 0 ]
