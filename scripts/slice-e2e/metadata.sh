#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# metadata.sh runs the P10 live scenarios A to D with npm against a running decant serve
# (scripts/slice-e2e/serve.sh) in front of registry.npmjs.org, and prints a transcript. Each
# scenario starts from reset.sh. npm runs in E2E_NPM (default $E2E_DIR/npm) with its own
# cache and an npmrc per account; secrets never print.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
npm_setup
trap 'rm -rf "$OUT"' EXIT

listed() { jq -r --arg v "$1" 'if index($v) then "listed" else "absent" end' "$OUT/npm.out"; }
events() { db "select count(*) from audit_event where kind = 'metadata_filtered'"; }
delta() { jq -n --argjson a "$after" --argjson b "$before" "\$a.$1 - \$b.$1"; }
counters() { vars | jq -c '{decide: .gateway.decide_calls, reads: .store.reads, fetches: .upstream_fetches, syncs: .findings_osv_sync_cycles.npm}'; }

say "Setup: npm $(npm --version), $(db "select count(*) from osv_advisory") OSV advisories synced at $(db "select datetime(as_of/1e9, 'unixepoch') from osv_state") UTC"

say "A. Re-pointed latest"
scripts/slice-e2e/reset.sh
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario A"}'
npmv ci-a view is-number dist-tags --json
check "latest is re-pointed" "$(jq -r .latest "$OUT/npm.out")" 6.0.0
npmv ci-a view is-number versions --json
check "7.0.0 is withheld" "$(listed 7.0.0)" absent
npmv ci-a view is-number@7.0.0 version
check "npm finds no withheld version to show" "$(grep -c 'No match found for version 7.0.0' "$OUT/npm.err")" 1

say "B. Large metadata"
scripts/slice-e2e/reset.sh
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"renovate"},"versions":{"ranges":[{"introduced":"35.0.0","fixed":"36.0.0"}]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario B"}'
curl -sSf -H 'Accept: application/vnd.npm.install-v1+json' https://registry.npmjs.org/renovate | jq '.versions | keys' > "$OUT/upstream.json"
before=$(counters) events_before=$(events)
echo "counters before: $before"
npmv ci-a view renovate versions --json
after=$(counters)
echo "counters after:  $after"
jq -n --slurpfile up "$OUT/upstream.json" --slurpfile seen "$OUT/npm.out" \
	'($up[0] - $seen[0]) as $hidden | {upstream: ($up[0] | length), listed: ($seen[0] | length), hidden: ($hidden | length),
	all_hidden_in_35: ($hidden | all(startswith("35."))), versions_35_upstream: ($up[0] | map(select(startswith("35."))) | length)}' | tee "$OUT/b.json"
check "at least 300 versions hidden" "$(jq '.hidden >= 300' "$OUT/b.json")" true
check "every hidden version is a 35.x" "$(jq .all_hidden_in_35 "$OUT/b.json")" true
check "Decide calls for the request" "$(delta decide)" 1
check "SQL reads for the request (at most 4)" "$(($(delta reads) <= 4))" 1
echo "SQL reads for the request: $(delta reads), upstream fetches: $(delta fetches)"
check "upstream fetches for the request (one or none)" "$(($(delta fetches) <= 1))" 1
check "new metadata_filtered rows" "$(($(events) - events_before))" 1
db "select detail from audit_event where kind = 'metadata_filtered' order by id desc limit 1" > "$OUT/detail.json"
jq -c '{listed, withheld, passed_through, groups: [.groups[] | {facts: (.facts | {effect, enforced, basis, rule, finding_ids}), versions: (.versions | length)}]}' "$OUT/detail.json"
check "the row lists every hidden version" \
	"$(jq -n --slurpfile up "$OUT/upstream.json" --slurpfile seen "$OUT/npm.out" --slurpfile d "$OUT/detail.json" \
		'($up[0] - $seen[0] | sort) == ([$d[0].groups[] | select(.facts.effect == 3 and .facts.enforced) | .versions[]] | sort)')" true

say "C. Threshold change"
scripts/slice-e2e/reset.sh
before=$(counters)
npmv ci-a view word-wrap versions --json
check "1.2.3 is listed while Medium only warns" "$(listed 1.2.3)" listed
npmv ci-a view word-wrap@1.2.3 deprecated
settings=$(api GET /settings | jq -c '.thresholds[""].block_at = "medium"')
echo "\$ curl -X PUT $API/settings -d '$settings'"
api PUT /settings -d "$settings" | jq -c .thresholds
npmv ci-a view word-wrap versions --json
check "1.2.3 is withheld at block_at medium" "$(listed 1.2.3)" absent
after=$(counters)
check "OSV sync cycles between the two views" "$(delta syncs)" 0

say "D. Two consumers"
scripts/slice-e2e/reset.sh
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"everyone"},"action":"block","reason":"scenario D"}'
rule '{"target":{"ecosystem":"npm","name":{"kind":"exact","value":"is-number"},"versions":{"exact":["7.0.0"]}},"scope":{"kind":"consumer","id":"ci-b"},"action":"allow","reason":"scenario D: ci-b may use 7.0.0"}'
npmv ci-a view is-number versions
check "ci-a does not see 7.0.0" "$(grep -c "'7.0.0'" "$OUT/npm.out")" 0
npmv ci-b view is-number versions
check "ci-b sees 7.0.0" "$(grep -c "'7.0.0'" "$OUT/npm.out")" 1
echo "\$ sqlite3 $E2E_DIR/decant.db \"select repo, replace(ref, char(10), ' | '), gen from cache_metadata where ref like 'is-number' || char(10) || '%'\""
db "select repo, replace(ref, char(10), ' | '), gen from cache_metadata where ref like 'is-number' || char(10) || '%'"
check "cache_metadata rows for is-number" "$(db "select count(*) from cache_metadata where ref like 'is-number' || char(10) || '%'")" 1

say "Extra: no token"
scripts/slice-e2e/reset.sh
npmv no-token view is-number version
check "npm without a token fails" "$(grep -c E401 "$OUT/npm.err")" 1

scripts/slice-e2e/reset.sh
say "Result: $fails failed checks"
[ "$fails" = 0 ]
