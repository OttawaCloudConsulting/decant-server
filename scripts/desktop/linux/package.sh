#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Runs inside the image from scripts/desktop/linux/Dockerfile. Builds the app from /src and writes
# Decant-Linux-x86_64.AppImage and its .sha256 to /dist. scripts/desktop/build-linux.sh starts it.
# Environment: VERSION (empty for a development build), OWNER (uid:gid for the output files).
set -euo pipefail
name=Decant-Linux-x86_64.AppImage

# Build from a copy, so the container never writes to the checkout.
cp -a /src /build
cd /build
work=$(mktemp -d)
appdir=$work/AppDir
mkdir -p "$appdir/usr/bin" "$appdir/usr/share/applications" "$appdir/usr/share/icons/hicolor/256x256/apps" \
    "$appdir/usr/share/doc/decant" "$appdir/usr/share/decant/skills"

ldflags="-s -w"
if [[ -n ${VERSION:-} ]]; then
    ldflags="$ldflags -X main.releaseVersion=$VERSION"
fi
CGO_ENABLED=1 go build -buildvcs=false -trimpath -tags desktop,production,webkit2_41 -ldflags "$ldflags" \
    -o "$appdir/usr/bin/decant" ./cmd/decant

cp scripts/desktop/linux/AppRun "$appdir/AppRun"
cp scripts/desktop/linux/decant.desktop "$appdir/decant.desktop"
cp scripts/desktop/linux/decant.desktop "$appdir/usr/share/applications/"
desktop-file-validate "$appdir/decant.desktop"
convert cmd/decant/Decant.png -resize 256x256 "$appdir/usr/share/icons/hicolor/256x256/apps/decant.png"
cp "$appdir/usr/share/icons/hicolor/256x256/apps/decant.png" "$appdir/decant.png"
ln -s decant.png "$appdir/.DirIcon"
cp -R LICENSE LICENSES NOTICE THIRD_PARTY_NOTICES.md "$appdir/usr/share/doc/decant/"
bash scripts/image/licences.sh "$appdir/usr/share/doc/decant/licences" "$appdir/usr/bin/decant"
for skill in decant decant-vulnerabilities; do
    mkdir -p "$appdir/usr/share/decant/skills/$skill"
    cp "cmd/decant/skills/$skill/SKILL.md" "$appdir/usr/share/decant/skills/$skill/"
done

# appimagetool is itself an AppImage, unpacked in the image because containers have no FUSE.
ARCH=x86_64 /opt/appimagetool/AppRun --no-appstream --runtime-file /opt/runtime-x86_64 "$appdir" "$work/$name"

# The result must be an ELF file with the AppImage type 2 mark. (appimagetool writes an MD5 digest
# into the runtime's reserved section, so the runtime cannot be compared byte for byte.)
[[ $(head -c 4 "$work/$name" | od -An -tx1 | tr -d ' ') == 7f454c46 ]]
[[ $(dd if="$work/$name" bs=1 skip=8 count=3 status=none | od -An -tx1 | tr -d ' ') == 414902 ]]

# shasum format, "digest  name", as for the macOS files. The updater reads it from the release.
(cd "$work" && sha256sum "$name" >"$name.sha256")
install -m 0755 "$work/$name" /dist/"$name"
install -m 0644 "$work/$name.sha256" /dist/"$name.sha256"
if [[ -n ${OWNER:-} ]]; then
    chown "$OWNER" /dist/"$name" /dist/"$name.sha256"
fi
