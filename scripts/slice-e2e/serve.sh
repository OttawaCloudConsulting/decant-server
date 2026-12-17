#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC1091,SC2153 # lib.sh, which shellcheck reads only with -x, sets E2E_API.
# serve.sh starts decant serve in the background for the slice scenarios, waits for its first
# OSV sync, and makes sure service accounts ci-a and ci-b each have a token in
# $E2E_DIR/token-<account>. A database that is not bootstrapped gets a new bootstrap token, and
# serve.sh bootstraps the local Admin e2e-admin, whose password is $E2E_DIR/admin-password.
# $E2E_DIR/admin-token holds an api token of e2e-admin, which api() in lib.sh sends.
#
#	scripts/slice-e2e/serve.sh [-fresh] [-nowait] [-upstream URL] [-osv URL] [-ttl 5m] [-trusted PREFIXES] [-limits JSON] [-providers JSON]
#	scripts/slice-e2e/serve.sh -stop
#
# -fresh starts from a new copy of E2E_OSV_DB (default data/osv/live.db), which a missing
# database also does. -upstream defaults to https://registry.npmjs.org, -osv to the OSV bucket.
# -nowait returns once the API answers, while the first OSV sync may still run. -trusted sets
# trusted_proxies to its comma-separated prefixes, such as 127.0.0.1/32; by default it is empty.
# -limits writes its JSON as rate_limits, such as '{"consumer": {"burst": 5, "per_second": 5}}' or
# '{"disabled": true}'. Without it, the configuration has no rate_limits, so decant's defaults apply.
# -providers writes its JSON array as oidc_providers, and public_url as http://$E2E_API, so each
# provider's redirect URI is $API/auth/<id>/callback. A provider's client secret comes from the
# variable that its client_secret_env names, or, when that is unset, from
# $E2E_DIR/dex-<id>/client-secret, where dex.sh keeps it. dex_provider in dex.sh prints an entry.
#
# With E2E_PYPI set, decant also serves the repository pypi-public from that index, and maps
# the artifact origin https://files.pythonhosted.org/packages/ to E2E_PYPI_FILES (by default
# itself). Then serve.sh waits for the first PyPI sync too, and each token is granted both
# repositories. It is an environment variable so that artifact.sh's own serve.sh call sees it.
# E2E_MAVEN and E2E_NUGET work the same way for the repositories maven-central and nuget-public
# and their upstreams, and E2E_NUGET_PRIVATE for nuget-private, a second NuGet repository that
# anonymous.sh never opens to anonymous consumers.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
upstream=https://registry.npmjs.org osv="" ttl=5m fresh="" nowait="" trusted="" limits="" providers=""
while [ $# -gt 0 ]; do
	case $1 in
	-fresh) fresh=1 ;;
	-nowait) nowait=1 ;;
	-upstream) upstream=$2; shift ;;
	-osv) osv=$2; shift ;;
	-ttl) ttl=$2; shift ;;
	-trusted) trusted=$(jq -Rc 'split(",")' <<<"$2"); shift ;;
	-limits) limits=$(printf ',\n  "rate_limits": %s' "$(jq -c . <<<"$2")"); shift ;;
	-providers) providers=$(printf ',\n  "public_url": "http://%s",\n  "oidc_providers": %s' "$E2E_API" "$(jq -c . <<<"$2")")
		while IFS='=' read -r id var; do
			[ -n "${!var:-}" ] || [ ! -f "$E2E_DIR/dex-$id/client-secret" ] || export "$var=$(cat "$E2E_DIR/dex-$id/client-secret")"
		done < <(jq -r '.[] | "\(.id)=\(.client_secret_env)"' <<<"$2")
		shift ;;
	-stop)
		if [ -f "$E2E_DIR/decant.pid" ]; then
			kill "$(cat "$E2E_DIR/decant.pid")" 2>/dev/null || true
			while kill -0 "$(cat "$E2E_DIR/decant.pid")" 2>/dev/null; do sleep 0.2; done
			rm -f "$E2E_DIR/decant.pid"
		fi
		exit 0 ;;
	*) echo "usage: serve.sh [-fresh] [-nowait] [-upstream URL] [-osv URL] [-ttl 5m] [-trusted PREFIXES] [-limits JSON] [-providers JSON] | -stop" >&2; exit 2 ;;
	esac
	shift
done

if [ -n "$fresh" ] || [ ! -f "$E2E_DIR/decant.db" ]; then
	rm -rf "$E2E_DIR/decant.db" "$E2E_DIR/decant.db-wal" "$E2E_DIR/decant.db-shm" "$E2E_DIR/blobs" "$E2E_DIR"/token-* \
		"$E2E_DIR/admin-token" "$E2E_DIR/admin-password"
	cp "${E2E_OSV_DB:-data/osv/live.db}" "$E2E_DIR/decant.db"
fi
bootstrap=""
[ "$(db 'select count(*) from identity_bootstrap' 2>/dev/null)" = 1 ] || bootstrap=$(openssl rand -hex 32)
repos="{\"id\": \"$REPO\", \"ecosystem\": \"npm\", \"upstream\": \"$upstream\"}"
granted="\"$REPO\""
if [ -n "$E2E_PYPI" ]; then
	repos="$repos,
    {\"id\": \"$PREPO\", \"ecosystem\": \"pypi\", \"upstream\": \"$E2E_PYPI\",
     \"artifact_origins\": {\"https://files.pythonhosted.org/packages/\": \"$E2E_PYPI_FILES\"}}"
	granted="$granted, \"$PREPO\""
fi
if [ -n "$E2E_MAVEN" ]; then
	repos="$repos,
    {\"id\": \"$MREPO\", \"ecosystem\": \"maven\", \"upstream\": \"$E2E_MAVEN\"}"
	granted="$granted, \"$MREPO\""
fi
if [ -n "$E2E_NUGET" ]; then
	repos="$repos,
    {\"id\": \"$NREPO\", \"ecosystem\": \"nuget\", \"upstream\": \"$E2E_NUGET\"}"
	granted="$granted, \"$NREPO\""
fi
if [ -n "${E2E_NUGET_PRIVATE:-}" ]; then
	repos="$repos,
    {\"id\": \"$NPRIVATE\", \"ecosystem\": \"nuget\", \"upstream\": \"$E2E_NUGET_PRIVATE\"}"
	granted="$granted, \"$NPRIVATE\""
fi
cat > "$E2E_DIR/config.json" <<CONFIG
{
  "listen": {"api": "$E2E_API", "gateway": "$E2E_GW", "debug": "$E2E_DEBUG"},
  "database": "$E2E_DIR/decant.db",
  "gateway_url": "${E2E_GATEWAY_URL:-}",
  "blob_dir": "$E2E_DIR/blobs",
  "repositories": [
    $repos
  ],
  "cache": {"metadata_ttl": "$ttl"},
  "osv": {"base_url": "$osv", "poll_interval": "1h"},
  "trusted_proxies": ${trusted:-[]}$limits$providers
}
CONFIG
go build -o bin/decant ./cmd/decant
DECANT_BOOTSTRAP_TOKEN=$bootstrap ./bin/decant serve -config "$E2E_DIR/config.json" 2>> "$E2E_DIR/serve.log" &
echo $! > "$E2E_DIR/decant.pid"
# up reports whether decant is ready: with -nowait, when the API answers; otherwise, when the
# first OSV sync has completed.
up() {
	if [ -n "$nowait" ]; then
		curl -s -o /dev/null "$API/me"
	else
		[ "$(vars 2>/dev/null | jq -r --arg pypi "$E2E_PYPI" --arg maven "$E2E_MAVEN" --arg nuget "$E2E_NUGET" '.findings_osv_sync_cycles |
			[.npm // 0, if $pypi == "" then 1 else .pypi // 0 end, if $maven == "" then 1 else .maven // 0 end,
			 if $nuget == "" then 1 else .nuget // 0 end] | min')" = 1 ]
	fi
}
for _ in $(seq 1 600); do
	up && break
	kill -0 "$(cat "$E2E_DIR/decant.pid")" 2>/dev/null || { tail -5 "$E2E_DIR/serve.log" >&2; exit 1; }
	sleep 0.5
done
up || { echo "serve.sh: decant not ready within 5 minutes" >&2; exit 1; }
if ! api GET /me > /dev/null 2>&1; then
	if [ -n "$bootstrap" ]; then
		(umask 077 && openssl rand -hex 32 > "$E2E_DIR/admin-password")
		jq -n --arg token "$bootstrap" --rawfile password "$E2E_DIR/admin-password" '{token: $token, name: "e2e-admin", password: ($password | rtrimstr("\n"))}' |
			curl -sSf -X POST "$API/bootstrap" -d @- > /dev/null
	fi
	jar=$(mktemp)
	jq -n --rawfile password "$E2E_DIR/admin-password" '{name: "e2e-admin", password: ($password | rtrimstr("\n"))}' |
		curl -sSf -c "$jar" -X POST "$API/sign-in" -d @- > /dev/null
	(umask 077 && curl -sSf -b "$jar" -X POST "$API/me/tokens" -d '{"purpose":"api"}' | jq -r .secret > "$E2E_DIR/admin-token")
	rm -f "$jar"
fi
for a in ci-a ci-b; do
	[ -s "$E2E_DIR/token-$a" ] && continue
	api POST /service-accounts -d "{\"name\":\"$a\"}" > /dev/null
	(umask 077 && api POST "/service-accounts/$a/tokens" -d "{\"repositories\":[$granted]}" | jq -r .secret > "$E2E_DIR/token-$a")
done
echo "decant serve is up: gateway $GW/$REPO/${E2E_PYPI:+ and $GW/$PREPO/simple/}${E2E_MAVEN:+ and $GW/$MREPO/}${E2E_NUGET:+ and $GW/$NREPO/v3/index.json}, api $API, pid $(cat "$E2E_DIR/decant.pid")"
