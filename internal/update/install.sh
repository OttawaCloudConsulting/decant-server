#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Replaces the installed Decant.app or AppImage once Decant has quit, reopens it, and removes
# the downloaded and staged update. Decant starts it detached, so it outlives the app.
# Usage: install.sh PID TARGET STAGED WORKDIR OPENER
pid=$1 target=$2 staged=$3 work=$4 opener=$5
log="$(dirname "$work")/update.log"
say() { printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$*" >>"$log"; }

n=0
while kill -0 "$pid" 2>/dev/null; do
    n=$((n + 1))
    if [ "$n" -gt 600 ]; then
        say "Decant (process $pid) did not quit, so the update was not applied."
        exit 1
    fi
    sleep 0.1
done

next="$target.update" old="$target.previous"
# Both paths must be gone: copying onto an existing directory would nest the app inside it.
rm -rf "$next" "$old"
# Copy next to the target, so the two renames below stay on one volume and the swap is atomic.
if [ ! -e "$next" ] && [ ! -e "$old" ] && cp -Rp "$staged" "$next" && mv "$target" "$old"; then
    if mv "$next" "$target"; then
        rm -rf "$old"
        # The work directory holds the download, the staged copy and this script.
        [ -n "$work" ] && [ "$work" != / ] && rm -rf "$work"
        say "Updated $target."
    else
        mv "$old" "$target"
        rm -rf "$next"
        say "Could not move the new app into place. Restored the previous app."
    fi
else
    rm -rf "$next"
    say "Could not copy the new app. Left $target unchanged."
fi
# The helper has nothing left to do, so it becomes the reopened app.
exec "$opener" "$target"
