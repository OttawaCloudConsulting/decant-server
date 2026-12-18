#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs inside a distribution container. scripts/desktop/test-linux.sh starts it.
# Usage: smoke.sh run|fuse|missing APPIMAGE
#   run      Install WebKitGTK, open the app on a virtual display through extract-and-run (no FUSE),
#            and check the window, the gateway and the data directories.
#   fuse     The same, but mount the AppImage with FUSE, as a desktop does.
#   missing  Without WebKitGTK, the app must exit with the install command.
set -euo pipefail
mode=$1 appimage=$2

install() {
    if command -v apt-get >/dev/null; then
        apt-get update -qq >/dev/null
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" >/dev/null
    elif command -v dnf >/dev/null; then
        dnf install -y -q "$@" >/dev/null
    else
        pacman -Sy --noconfirm --needed "$@" >/dev/null
    fi
}
packages() { # debian fedora arch
    if command -v apt-get >/dev/null; then echo "$1"; elif command -v dnf >/dev/null; then echo "$2"; else echo "$3"; fi
}

# shellcheck disable=SC2046
install $(packages "curl dbus xvfb x11-utils" "curl dbus-daemon xorg-x11-server-Xvfb xwininfo" "curl dbus xorg-server-xvfb xorg-xwininfo")
useradd -m tester
cp "$appimage" /home/tester/Decant.AppImage
chown tester /home/tester/Decant.AppImage

if [[ $mode == missing ]]; then
    if out=$(runuser -u tester -- env APPIMAGE_EXTRACT_AND_RUN=1 /home/tester/Decant.AppImage 2>&1); then
        echo "FAIL: the app started without WebKitGTK" >&2
        exit 1
    fi
    want=$(packages "sudo apt install libwebkit2gtk-4.1-0" "sudo dnf install webkit2gtk4.1" "sudo pacman -S webkit2gtk-4.1")
    if [[ $out != *"Decant needs WebKitGTK 4.1"* || $out != *"$want"* ]]; then
        echo "FAIL: unexpected output without WebKitGTK: $out" >&2
        exit 1
    fi
    echo "PASS missing: $want"
    exit 0
fi

# shellcheck disable=SC2046
install $(packages libwebkit2gtk-4.1-0 webkit2gtk4.1 webkit2gtk-4.1)
env=(HOME=/home/tester DISPLAY=:99)
if [[ $mode == fuse ]]; then
    # shellcheck disable=SC2046
    install $(packages fuse3 fuse3 fuse3)
else
    env+=(APPIMAGE_EXTRACT_AND_RUN=1)
fi
Xvfb :99 -screen 0 1280x900x24 >/dev/null 2>&1 &
sleep 2
runuser -u tester -- env "${env[@]}" dbus-run-session -- /home/tester/Decant.AppImage >/tmp/decant.log 2>&1 &
app=$!
for _ in $(seq 120); do
    if [[ $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:4874/npm/ || true) == 404 ]] &&
        DISPLAY=:99 xwininfo -root -tree | grep -q '"Decant Desktop"'; then
        break
    fi
    if ! kill -0 "$app" 2>/dev/null; then
        echo "FAIL: the app exited" >&2
        cat /tmp/decant.log >&2
        exit 1
    fi
    sleep 1
done
fail() {
    echo "FAIL: $*" >&2
    cat /tmp/decant.log >&2
    exit 1
}
DISPLAY=:99 xwininfo -root -tree | grep -q '"Decant Desktop"' || fail "no Decant Desktop window"
[[ $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:4874/npm/) == 404 ]] || fail "the gateway did not answer"
[[ -f /home/tester/.local/share/decant/desktop.db && -d /home/tester/.local/share/decant/blobs ]] || fail "no data in ~/.local/share/decant"
[[ -d /home/tester/.cache/decant/trivy ]] || fail "no ~/.cache/decant/trivy"
if [[ $mode == fuse ]] && ! grep -q 'fuse' /proc/mounts; then
    fail "the AppImage was not mounted with FUSE"
fi
sleep 3
kill -0 "$app" 2>/dev/null || fail "the app exited after opening"
echo "PASS $mode"
