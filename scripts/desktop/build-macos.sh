#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build locally with Go, Xcode Command Line Tools and Python 3.11 or later (for the installer).
# The console is checked in.
#
# Usage: scripts/desktop/build-macos.sh [vMAJOR.MINOR.PATCH]
#
# With a version, the app reports it in Settings and the updater compares it with the latest
# release. Without one, the app is a development build that offers every release as an update.
#
# Writes to dist/: Decant.app, Decant-macOS.dmg (the installer), and Decant-macOS.zip (what the
# in-app updater downloads), each with a .sha256 file. Attach the dmg, zip and checksum files to
# the GitHub release.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $(uname -s) != Darwin ]]; then
    echo "Build Decant.app on a Mac with Xcode Command Line Tools installed." >&2
    exit 1
fi
if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [vMAJOR.MINOR.PATCH]" >&2
    exit 2
fi
version=""
ldflags=()
if [[ $# -eq 1 ]]; then
    version=$(scripts/image/version.sh "$1")
    # Info.plist versions are dotted numbers. The prerelease label stays in the binary only.
    plist_version=${version%%-*}
    ldflags=(-ldflags "-X main.releaseVersion=$version")
fi

mkdir -p dist
tmp=$(mktemp -d "$PWD/dist/desktop.XXXXXX")
mount="$tmp/mount"
cleanup() {
    hdiutil detach -quiet -force "$mount" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
app="$tmp/Decant.app"
resources="$app/Contents/Resources"
icons="$tmp/Decant.iconset"
mkdir -p "$app/Contents/MacOS" "$resources" "$icons"
cp scripts/desktop/Info.plist "$app/Contents/"
if [[ -n $version ]]; then
    plutil -replace CFBundleShortVersionString -string "$plist_version" "$app/Contents/Info.plist"
    plutil -replace CFBundleVersion -string "$plist_version" "$app/Contents/Info.plist"
fi
plutil -lint "$app/Contents/Info.plist"

export CGO_ENABLED=1 MACOSX_DEPLOYMENT_TARGET=14.0
export CGO_LDFLAGS="${CGO_LDFLAGS:-} -framework UniformTypeIdentifiers"
for arch in arm64 amd64; do
    GOARCH=$arch go build -buildvcs=false -trimpath -tags desktop,production ${ldflags[@]+"${ldflags[@]}"} -o "$tmp/$arch" ./cmd/decant
done
lipo -create "$tmp/arm64" "$tmp/amd64" -output "$app/Contents/MacOS/Decant"

for size in 16 32 128 256 512; do
    name="$icons/icon_${size}x${size}"
    sips -z "$size" "$size" scripts/desktop/Decant.png --out "$name.png" >/dev/null
    sips -z "$((size*2))" "$((size*2))" scripts/desktop/Decant.png --out "$name@2x.png" >/dev/null
done
iconutil -c icns "$icons" -o "$resources/Decant.icns"
cp -R LICENSE LICENSES NOTICE THIRD_PARTY_NOTICES.md "$resources/"
skills=(decant decant-vulnerabilities)
for skill in "${skills[@]}"; do
    mkdir -p "$resources/skills/$skill"
    cp "cmd/decant/skills/$skill/SKILL.md" "$resources/skills/$skill/"
done
bash scripts/image/licences.sh "$resources/licences" "$tmp/arm64" "$tmp/amd64"
codesign --force --sign - "$app"
codesign --verify --strict "$app"
# Check both slices without launching the Intel build under Rosetta on Apple silicon.
lipo "$app/Contents/MacOS/Decant" -verify_arch arm64
lipo "$app/Contents/MacOS/Decant" -verify_arch x86_64
if [[ $(plutil -extract LSRequiresNativeExecution raw -expect bool -o - "$app/Contents/Info.plist") != true ]]; then
    echo "Decant.app must require native execution." >&2
    exit 1
fi
ditto -c -k --keepParent "$app" "$tmp/Decant-macOS.zip"

# The installer is a disk image whose window shows the app, an Applications shortcut and an
# arrow from one to the other. dmgbuild writes the window layout without Finder, so CI can build it.
python=${PYTHON:-python3}
if ! "$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    echo "Building the installer needs Python 3.11 or later. Set PYTHON to its path." >&2
    exit 1
fi
"$python" -m venv "$tmp/dmgbuild"
"$tmp/dmgbuild/bin/pip" install --quiet --disable-pip-version-check --require-hashes --only-binary :all: \
    -r scripts/desktop/dmg/requirements.txt
mkdir "$mount"
"$tmp/dmgbuild/bin/dmgbuild" -s scripts/desktop/dmg/settings.py -D "app=$app" \
    -D "background=$PWD/scripts/desktop/dmg/background.png" Decant "$tmp/Decant-macOS.dmg"
# Open the image as a user would, and check the app and the window layout on it.
hdiutil attach -quiet -readonly -nobrowse -noautoopen -mountpoint "$mount" "$tmp/Decant-macOS.dmg"
codesign --verify --strict "$mount/Decant.app"
[[ -L $mount/Applications && $(readlink "$mount/Applications") == /Applications ]]
[[ -f $mount/.DS_Store && -f $mount/.VolumeIcon.icns ]]
ls "$mount/.background/"* >/dev/null
hdiutil detach -quiet "$mount"

rm -rf dist/Decant.app dist/Decant-macOS.*
mv "$app" dist/
mv "$tmp/Decant-macOS.zip" "$tmp/Decant-macOS.dmg" dist/
# shasum writes "digest  name". The updater reads that format from the release.
(cd dist && for file in Decant-macOS.zip Decant-macOS.dmg; do shasum -a 256 "$file" >"$file.sha256"; done)
# The finished bundle must hold each skill as the app embeds it.
for skill in "${skills[@]}"; do
    cmp "cmd/decant/skills/$skill/SKILL.md" "dist/Decant.app/Contents/Resources/skills/$skill/SKILL.md"
done
echo "Built dist/Decant.app, dist/Decant-macOS.dmg and dist/Decant-macOS.zip (with .sha256 files)${version:+ for version $version}"
