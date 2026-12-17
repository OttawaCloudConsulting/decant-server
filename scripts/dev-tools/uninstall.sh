#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# uninstall.sh removes the developer tools that decant's slice work installed on this machine.
# Tools that were already installed, and upgrades of them, are not listed and stay.
#
#	scripts/dev-tools/uninstall.sh [-n]     (-n prints what it would remove and changes nothing)
#
# Any PR that installs a tool adds it to FORMULAE, a binary that `go install` writes to GO_TOOLS,
# or a container image that it pulls to IMAGES, in the same PR. FORMULAE is in removal order: a
# formula comes before the formulae it depends on. A formula is skipped when it is not installed,
# or when an installed formula outside this list still depends on it. Homebrew's autoremove is
# off, so formulae outside this list stay installed. A Go tool is skipped when it is not in GOBIN, or GOPATH's bin when GOBIN is unset.
# An image is skipped when it is absent, when a container still uses it, or when docker is not
# running.
set -euo pipefail
export HOMEBREW_NO_AUTOREMOVE=1

FORMULAE=(
	maven   # slice 3: ComparableVersion cross-check (P24) and mvn end to end (P28)
	openjdk # slice 3: runs maven
)

GO_TOOLS=(
	go-licenses # slice 6: the licence scan that CI's licences job runs (P49)
)

IMAGES=(
	ghcr.io/dexidp/dex:v2.46.1 # slice 5: the OIDC provider of the sign-in scripts (P44)
)

dry=0
[ "${1:-}" = "-n" ] && dry=1

if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
	for img in "${IMAGES[@]}"; do
		if ! docker image inspect "$img" >/dev/null 2>&1; then
			echo "skip $img: not present"
		elif [ "$dry" = 1 ]; then
			echo "would remove $img"
		else
			docker image rm "$img" >/dev/null || echo "skip $img: still used by a container"
		fi
	done
else
	echo "skip images: docker is not running"
fi
if command -v go >/dev/null; then
	gobin=$(go env GOBIN)
	[ -n "$gobin" ] || { gopath=$(go env GOPATH); gobin=${gopath%%:*}/bin; }
	for t in "${GO_TOOLS[@]}"; do
		if [ ! -e "$gobin/$t" ]; then
			echo "skip $t: not in $gobin"
		elif [ "$dry" = 1 ]; then
			echo "would remove $gobin/$t"
		else
			rm "$gobin/$t"
		fi
	done
else
	echo "skip go tools: go not found"
fi
command -v brew >/dev/null || { echo "brew not found; nothing to do" >&2; exit 0; }

for f in "${FORMULAE[@]}"; do
	if ! brew list --formula --versions "$f" >/dev/null 2>&1; then
		echo "skip $f: not installed"
		continue
	fi
	users=$(brew uses --installed --recursive "$f" 2>/dev/null || true)
	for listed in "${FORMULAE[@]}"; do
		users=$(printf '%s\n' "$users" | grep -vx "$listed" || true)
	done
	if [ -n "$users" ]; then
		echo "skip $f: still needed by $(echo "$users" | tr '\n' ' ')"
		continue
	fi
	if [ "$dry" = 1 ]; then
		echo "would remove $f"
	else
		brew uninstall --formula "$f"
	fi
done
