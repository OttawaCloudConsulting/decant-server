#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# E2E_TEMPLATE=/path/to/audit-1x.db scripts/slice-e2e/phase3-ui-load.sh [rounds]
set -eu
export PHASES=rounds SIDES="quiet loaded" UI_TOUR=1
exec "$(dirname "$0")/phase3-load.sh" "${1:-5}"
