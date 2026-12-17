#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# shellcheck disable=SC2154 # lib.sh, which shellcheck reads only with -x, sets status and fails.
# dryrun.sh runs P55's live scenario, the dry-run of a rule change (decision 11 of the sixth
# slice), and prints a transcript. Two people and a service account make the traffic: dex1:alice,
# a Developer who signs in through Dex, carol, a local Developer, and ci-a, whose token serve.sh
# makes. Each person makes a pull token for npm-public, which admits no anonymous consumer, and
# npm 11.7.0 sends it. an1, a local Security analyst, runs each dry-run, and e2e-admin writes and
# deletes the rule.
#
#	scripts/slice-e2e/dryrun.sh
#
# Every install is npm ci of a lockfile that pins one version from the registry, from an empty
# cache, so npm asks decant for the tarball and decant records the artifact event that
# audit_pulled counts. alice and ci-a install ms 2.1.3, and carol ms 2.1.2. A dry-run of a block
# rule for everyone on ms 2.1.3 must list alice's and ci-a's versions, and only theirs, as allow to
# block, decide every consumer-package that audit_pulled holds, and leave the policy generation
# and the rules as they were. The rule is then written: each listed consumer's next install gets
# the predicted effect, a refusal whose artifact_refused event has effect block, and carol's
# install, which the dry-run left out, still gets the effect it had. A dry-run of deleting the
# rule must predict the reverse for the same two, from the versions that the rule refused, and
# deleting it restores each install. A Developer's dry-run gets the gate's 403.
#
# It starts its own processes and stops them on exit: osv-mirror serving data/osv-mirror, one
# fakeupstream for registry.npmjs.org, one Dex container through dex.sh, and decant serve. The
# mirror needs go run ./scripts/osv-mirror build for npm, and serve.sh needs E2E_OSV_DB (default
# data/osv/live.db; an empty file makes the first sync load the whole mirror). E2E_UP,
# E2E_MIRROR and E2E_DEX1_PORT move the fakeupstream, the mirror and Dex. Secrets never print.
E2E_DIR=${E2E_DIR:-data/slice-e2e-dryrun}
E2E_GW=${E2E_GW:-127.0.0.1:19160}
E2E_API=${E2E_API:-127.0.0.1:19161}
E2E_DEBUG=${E2E_DEBUG:-127.0.0.1:19162}
export E2E_DIR E2E_GW E2E_API E2E_DEBUG
# shellcheck source=scripts/slice-e2e/dex.sh disable=SC1091
source "$(dirname "$0")/dex.sh"
# shellcheck source=scripts/slice-e2e/role-matrix.sh disable=SC1091
source scripts/slice-e2e/role-matrix.sh
# shellcheck source=scripts/slice-e2e/phase3-lib.sh disable=SC1091
source scripts/slice-e2e/phase3-lib.sh
E2E_OSV_DB=${E2E_OSV_DB:-data/osv/live.db}
export E2E_OSV_DB
UP=${E2E_UP:-127.0.0.1:19163}
MIRROR=${E2E_MIRROR:-127.0.0.1:19164}
DEX1=${E2E_DEX1_PORT:-5601}
[ -f data/osv-mirror/npm/all.zip ] || { echo "missing data/osv-mirror/npm: go run ./scripts/osv-mirror build" >&2; exit 1; }
[ -f "$E2E_OSV_DB" ] || { echo "missing $E2E_OSV_DB" >&2; exit 1; }

pids=()
stop_all() {
	local p
	scripts/slice-e2e/serve.sh -stop
	for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done
	dex_stop_all
}
trap 'stop_all; [ -z "${OUT:-}" ] || rm -rf "$OUT"' EXIT
trap 'exit 130' INT TERM

go build -o bin/fakeupstream ./cmd/fakeupstream
go build -o bin/osv-mirror ./scripts/osv-mirror
bin/fakeupstream -proxy https://registry.npmjs.org -addr "$UP" -log "$E2E_DIR/upstream.log" 2> "$E2E_DIR/upstream.err" &
pids+=($!)
bin/osv-mirror serve -dir data/osv-mirror -addr "$MIRROR" > "$E2E_DIR/osv-mirror.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do grep -q listening "$E2E_DIR/upstream.err" && curl -s -o /dev/null "http://$MIRROR/" && break; sleep 0.1; done
dex_start dex1 "$DEX1" "$API/auth/dex1/callback" alice:devs
scripts/slice-e2e/serve.sh -fresh -upstream "http://$UP" -osv "http://$MIRROR" -providers "[$(dex_provider dex1 '{"default_role":"developer"}')]"
for _ in $(seq 1 100); do [ "$(vars | jq .identity.provider_unavailable)" = 0 ] && break; sleep 0.1; done
npm_setup

# npmrc ACCOUNT writes the npmrc that sends ACCOUNT's pull token, from $E2E_DIR/token-ACCOUNT.
npmrc() {
	(umask 077 && printf 'registry=%s/%s/\n//%s/%s/:_authToken=%s\nupdate-notifier=false\ncache=%s/cache\n' \
		"$GW" "$REPO" "$E2E_GW" "$REPO" "$(token "$1")" "$NPMW" > "$NPMW/npmrc-$1")
}
# pull_token NAME makes a pull token for npm-public with NAME's session, keeps its secret in
# $E2E_DIR/token-NAME, and prints its ID.
pull_token() {
	curl -sSf -b "$(matrix_jar "$1")" -X POST "$API/me/tokens" -d "{\"purpose\":\"pull\",\"repositories\":[\"$REPO\"]}" > "$OUT/token"
	(umask 077 && jq -r .secret "$OUT/token" > "$E2E_DIR/token-${1##*:}")
	jq -r .id "$OUT/token"
	rm -f "$OUT/token"
}
installs=0
# lockci ACCOUNT NAME VERSION runs npm ci with ACCOUNT's token, from an empty cache, on a lockfile
# that pins NAME@VERSION from the registry, so npm asks decant for the tarball and no packument.
# It keeps the version that it installed, or none, in installed, and the reason that a refusal
# printed in refused.
lockci() {
	local dir=$NPMW/p-$((++installs))
	rm -rf "$NPMW/cache" "$dir"
	mkdir -p "$dir"
	jq -n --arg n "$2" --arg v "$3" '{name: "p", version: "1.0.0", dependencies: {($n): $v}}' > "$dir/package.json"
	jq -n --arg n "$2" --arg v "$3" '{name: "p", version: "1.0.0", lockfileVersion: 3, requires: true,
		packages: {"": {name: "p", version: "1.0.0", dependencies: {($n): $v}},
			("node_modules/" + $n): {version: $v, resolved: "https://registry.npmjs.org/\($n)/-/\($n)-\($v).tgz"}}}' > "$dir/package-lock.json"
	npmin "$dir" "$1" ci --no-audit --no-fund
	installed=$(jq -r '.version' "$dir/node_modules/$2/package.json" 2>/dev/null || echo none)
	refused=$(grep -oE "decant refused $2@$3 \([a-z_]+\)" "$OUT/npm.err" | head -1 | sed -E 's/.*\((.*)\)/\1/' || true)
	echo "installed: $installed${refused:+, refused: $refused}"
}
# effect ACCOUNT prints the effect of ACCOUNT's latest artifact event for ms.
effect() {
	case $(db "select effect from audit_event where consumer_id = '$1' and package = 'ms' and kind like 'artifact_%' order by id desc limit 1") in
	1) echo allow ;; 2) echo warn ;; 3) echo block ;; *) echo none ;;
	esac
}

say "Setup: npm $(npm --version), fakeupstream on $UP, OSV from the mirror on $MIRROR, Dex $DEX_IMAGE on 127.0.0.1:$DEX1"
check "npm-public admits no anonymous consumer" "$(api GET "/repositories/$REPO/anonymous" | jq -r .enabled)" false
check "dex1:alice signs in through dex1" "$(matrix_sign_in dex1:alice)" 200
check "dex1:alice is a Developer" "$(curl -s -b "$(matrix_jar dex1:alice)" "$API/me" | jq -c '[.name, .roles]')" '["dex1:alice",["developer"]]'
for p in carol=developer an1=security_analyst; do
	matrix_person "${p%=*}" "${p#*=}"
	check "${p%=*} signs in, a local ${p#*=}" "$(matrix_sign_in "${p%=*}")" 200
done
echo "alice's pull token: $(pull_token dex1:alice)"
echo "carol's pull token: $(pull_token carol)"
npmrc alice
npmrc carol
MS='{"target":{"ecosystem":"npm","repository":"npm-public","name":{"kind":"exact","value":"ms"},"versions":{"exact":["2.1.3"]}},"scope":{"kind":"everyone"},"action":"block","reason":"dry-run scenario"}'

say "1. Traffic: alice and ci-a install ms 2.1.3, and carol ms 2.1.2"
lockci alice ms 2.1.3
check "alice installs ms 2.1.3" "$status $installed" "0 2.1.3"
lockci ci-a ms 2.1.3
check "ci-a installs ms 2.1.3" "$status $installed" "0 2.1.3"
lockci carol ms 2.1.2
check "carol installs ms 2.1.2" "$status $installed" "0 2.1.2"
echo "audit_pulled:"
db "select consumer_kind, consumer_id, package, version, served, refused from audit_pulled order by consumer_kind, consumer_id" | sed 's/^/  /'

say "2. A dry-run of a block rule for everyone on ms 2.1.3"
dry_run an1 "{\"add\":$MS}"
check "it lists alice's and ci-a's ms 2.1.3, and nothing of carol's" "$(changes)" "ci-a ms@2.1.3 allow>block,dex1:alice ms@2.1.3 allow>block"
check "it counts two changes from allow to block" "$(jq -c .changed "$OUT/body")" '[{"before":"allow","after":"block","versions":2}]'
check "each after decision names the proposed rule" "$(jq -r '[.changes[].after.rule | . == $id] | unique | tostring' --arg id "$(jq -r .add.id "$OUT/body")" "$OUT/body")" "[true]"
listed=$(jq -r '[.changes[].consumer.id] | sort | join(" ")' "$OUT/body")
as carol POST /rules/dry-run "{\"add\":$MS}"
check "a Developer's dry-run gets the gate's 403" "$code $(jq -r .error "$OUT/body" | grep -c 'read_policy permission')" "403 1"

say "3. The rule is written, and each listed consumer's next install gets the predicted effect"
echo "\$ curl -X POST $API/rules -d '$MS' # e2e-admin"
id=$(api POST /rules -d "$MS" | jq -r .id)
echo "rule $id, generation $(api GET /rules | jq .generation)"
for a in $listed; do
	lockci "${a##*:}" ms 2.1.3
	check "$a's npm ci of ms 2.1.3 is refused by the rule" "$([ "$status" != 0 ] && echo yes) $installed $refused" "yes none rule_block"
	check "$a's artifact event has the predicted effect" "$(effect "$a")" block
done
lockci carol ms 2.1.2
check "carol, whom the dry-run left out, still installs ms 2.1.2" "$status $installed" "0 2.1.2"
check "carol's artifact event keeps its effect" "$(effect carol)" allow

say "4. A dry-run of deleting the rule predicts the reverse, and deleting it restores each install"
dry_run an1 "{\"delete\":\"$id\"}"
check "it lists alice's and ci-a's refused ms 2.1.3, and nothing of carol's" "$(changes)" "ci-a ms@2.1.3 block>allow,dex1:alice ms@2.1.3 block>allow"
check "it counts two changes from block to allow" "$(jq -c .changed "$OUT/body")" '[{"before":"block","after":"allow","versions":2}]'
echo "\$ curl -X DELETE $API/rules/$id"
api DELETE "/rules/$id"
for a in $listed; do
	lockci "${a##*:}" ms 2.1.3
	check "$a installs ms 2.1.3 again" "$status $installed" "0 2.1.3"
	check "$a's artifact event has the predicted effect" "$(effect "$a")" allow
done
lockci carol ms 2.1.2
check "carol still installs ms 2.1.2" "$status $installed" "0 2.1.2"

say "Result: $fails failed checks"
[ "$fails" = 0 ]
