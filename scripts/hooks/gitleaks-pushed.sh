#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Scans the commits being pushed. pre-commit names them in PRE_COMMIT_FROM_REF and
# PRE_COMMIT_TO_REF; with no usable from-ref, it scans every commit no remote has.
set -euo pipefail
to=${PRE_COMMIT_TO_REF:-HEAD}
if [ -n "${PRE_COMMIT_FROM_REF:-}" ] && git cat-file -e "${PRE_COMMIT_FROM_REF}^{commit}" 2>/dev/null; then
	range="${PRE_COMMIT_FROM_REF}..${to}"
else
	range="${to} --not --remotes"
fi
exec gitleaks git --redact --no-banner --log-opts="--diff-merges=first-parent $range" .
