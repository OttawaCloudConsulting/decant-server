#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
set -euo pipefail
export LC_ALL=C
number='(0|[1-9][0-9]*)'
identifier="($number|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
pattern="^v${number}[.]${number}[.]$number(-$identifier([.]$identifier)*)?$"
if [[ ! $1 =~ $pattern || ${#1} -gt 129 ]]; then
    echo 'Expected vMAJOR.MINOR.PATCH with an optional prerelease and no build metadata.' >&2
    exit 1
fi
echo "${1#v}"
