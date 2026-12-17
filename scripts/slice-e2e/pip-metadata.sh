#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# pip-metadata.sh runs the P18 live scenario G with pip 26.2.1 against a running decant serve
# whose pypi-public reads pypi.org and files.pythonhosted.org with no fakeupstream between, then
# scenario F's metadata half: metadata.sh against the same decant. Each scenario starts from
# reset.sh -cache: no rules, default settings, an empty gateway cache, and pip with no cache.
#
#	E2E_PYPI=https://pypi.org/ scripts/slice-e2e/serve.sh -fresh
#	DECANT_PYTHON=<Python 3.12.0 with pip 26.2.1> scripts/slice-e2e/pip-metadata.sh
# shellcheck source=scripts/slice-e2e/lib.sh
source "$(dirname "$0")/lib.sh"
pip_setup
trap 'rm -rf "$OUT"' EXIT

served() { db "select count(*) from audit_event where rowid > $mark and kind = 'artifact_served'"; }

pypi=$(jq -c --arg id "$PREPO" '.repositories[] | select(.id == $id) | {upstream, artifact_origins}' "$E2E_DIR/config.json")
say "Setup: $("$DECANT_PYTHON" -I -m pip --version | cut -d' ' -f1-2) on Python $("$DECANT_PYTHON" -I -c 'import platform; print(platform.python_version())'), $PREPO: $pypi"
[ "$pypi" = '{"upstream":"https://pypi.org/","artifact_origins":{"https://files.pythonhosted.org/packages/":"https://files.pythonhosted.org/packages/"}}' ] ||
	{ echo "decant must serve $PREPO from pypi.org and files.pythonhosted.org: E2E_PYPI=https://pypi.org/ scripts/slice-e2e/serve.sh -fresh" >&2; exit 1; }
echo "OSV advisories: $(db "select ecosystem || ' ' || count(*) from osv_advisory group by ecosystem" | paste -sd, -)"

say "G. Two real hosts"
scripts/slice-e2e/reset.sh -cache
mark=$(db "select coalesce(max(rowid), 0) from audit_event")
fetches=$(vars | jq .upstream_fetches)
env=$(fresh_venv "$PIPW/venv-g")
pipin ci-a --python "$env/bin/python" install requests
check "pip install requests exits 0" "$status" 0
"$env/bin/python" -I -c 'import importlib.metadata as m; print("\n".join(sorted(d.metadata["Name"] + " " + d.version for d in m.distributions())))' > "$OUT/installed"
echo "installed: $(paste -sd, - < "$OUT/installed")"
check "requests imports" "$("$env/bin/python" -I -c 'import requests; print(requests.__version__)')" "$(grep '^requests ' "$OUT/installed" | cut -d' ' -f2)"
check "one artifact_served row per installed file and its .metadata" "$(served)" $(($(wc -l < "$OUT/installed") * 2))
check "every file decant served is cached" "$(db "select count(*) from cache_artifact where repo = '$PREPO'")" "$(served)"
echo "upstream requests for the install: $(($(vars | jq .upstream_fetches) - fetches)), across pypi.org and files.pythonhosted.org"
echo "Scenario D's predicate, again"
scripts/slice-e2e/reset.sh -cache
pip_two_consumers

say "Extra: no token"
scripts/slice-e2e/reset.sh
pipin no-token download --no-deps six
check "pip without a token finds no version" "$(grep -c 'from versions: none' "$OUT/pip.err")" 1

say "F. npm unchanged: metadata.sh against the same decant"
f_status=0
scripts/slice-e2e/metadata.sh > "$E2E_DIR/metadata-f.txt" 2>&1 || f_status=$?
grep -E '^(ok|FAIL): |^## ' "$E2E_DIR/metadata-f.txt"
echo "(full transcript in $E2E_DIR/metadata-f.txt)"
check "metadata.sh exits 0" "$f_status" 0

scripts/slice-e2e/reset.sh -cache
say "Result: $fails failed checks"
[ "$fails" = 0 ]
