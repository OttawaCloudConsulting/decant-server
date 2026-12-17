#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# reset.sh restores the state every slice scenario starts from, through the management API:
# no rules and the default settings. It also empties the scenario npm cache, E2E_NPM/cache.
# With -cache it also empties the gateway cache: the cache_ rows and every blob file. Run it
# only while no request is in flight.
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
if [ "${1:-}" = -cache ]; then
	db "DELETE FROM cache_artifact; DELETE FROM cache_metadata"
	find "$E2E_DIR/blobs/sha256" -type f -delete
fi
DEFAULTS='{"hard_block_classes":["malware"],"thresholds":{"":{"block_at":"high","warn_at":"medium"}},"precedence":["more_specific_target","narrower_scope","block_over_allow","newer_rule"],"failure_mode":{"":"fail_open"},"max_data_age":{"":"24h0m0s","maven":"168h0m0s","nuget":"264h0m0s"},"report_only":{}}'
for id in $(api GET /rules | jq -r '.rules[].id'); do
	api DELETE "/rules/$id"
done
api PUT /settings -d "$DEFAULTS" > /dev/null
rm -rf "${E2E_NPM:-$E2E_DIR/npm}/cache"
echo "reset: $(api GET /rules | jq '.rules | length') rules, settings $( [ "$(api GET /settings | jq -cS .)" = "$(jq -cS . <<<"$DEFAULTS")" ] && echo default || echo CHANGED), npm cache empty$( [ "${1:-}" = -cache ] && echo ", gateway cache empty: $(db "select count(*) from cache_artifact") artifact rows, $(find "$E2E_DIR/blobs/sha256" -type f | wc -l | tr -d ' ') blob files")"
