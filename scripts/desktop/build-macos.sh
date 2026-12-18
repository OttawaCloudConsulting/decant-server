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
#
# Signing. Without these variables the app is signed ad hoc and the dmg is not signed, as in CI,
# which holds no secrets. Gatekeeper then blocks a downloaded copy until the user allows it.
#   DECANT_SIGN_IDENTITY   A Developer ID Application identity in the keychain, such as
#                          "Developer ID Application: Ottawa Cloud Consulting Inc. (TK9UMMPVT4)".
#                          Signs the app with the hardened runtime and a secure timestamp, and
#                          signs the dmg.
#   DECANT_NOTARY_PROFILE  A notarytool keychain profile (xcrun notarytool store-credentials).
#                          Notarizes the app and the dmg and staples the tickets to them, so
#                          Gatekeeper accepts both, even offline. Needs DECANT_SIGN_IDENTITY.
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
identity=${DECANT_SIGN_IDENTITY:-}
notary=${DECANT_NOTARY_PROFILE:-}
if [[ -n $notary && -z $identity ]]; then
    echo "DECANT_NOTARY_PROFILE needs DECANT_SIGN_IDENTITY: Apple notarizes only Developer ID signed code." >&2
    exit 2
fi

# notarize submits a zip or dmg to Apple's notary service, waits for the verdict and fails
# unless Apple accepted it.
notarize() {
    local result status
    if ! result=$(xcrun notarytool submit "$1" --keychain-profile "$notary" --wait --output-format json); then
        echo "notarytool could not submit $1: $result" >&2
        exit 1
    fi
    status=$(plutil -extract status raw -o - - <<<"$result" 2>/dev/null || true)
    if [[ $status != Accepted ]]; then
        echo "Apple did not accept $1 for notarization: $result" >&2
        echo "Read why with: xcrun notarytool log <id> --keychain-profile $notary" >&2
        exit 1
    fi
    echo "Notarized $1: $result"
}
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
if [[ -n $identity ]]; then
    codesign --force --timestamp --options runtime --sign "$identity" "$app"
else
    codesign --force --sign - "$app"
fi
codesign --verify --strict "$app"
# Check both slices without launching the Intel build under Rosetta on Apple silicon.
lipo "$app/Contents/MacOS/Decant" -verify_arch arm64
lipo "$app/Contents/MacOS/Decant" -verify_arch x86_64
if [[ $(plutil -extract LSRequiresNativeExecution raw -expect bool -o - "$app/Contents/Info.plist") != true ]]; then
    echo "Decant.app must require native execution." >&2
    exit 1
fi
if [[ -n $notary ]]; then
    ditto -c -k --keepParent "$app" "$tmp/notarize.zip"
    notarize "$tmp/notarize.zip"
    xcrun stapler staple "$app"
    xcrun stapler validate "$app"
    spctl --assess --type execute --verbose=2 "$app"
fi
# The zip and the dmg are made from here on, so both hold the stapled app.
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
if [[ -n $identity ]]; then
    codesign --force --timestamp --sign "$identity" "$tmp/Decant-macOS.dmg"
    codesign --verify --strict "$tmp/Decant-macOS.dmg"
fi
if [[ -n $notary ]]; then
    notarize "$tmp/Decant-macOS.dmg"
    xcrun stapler staple "$tmp/Decant-macOS.dmg"
    xcrun stapler validate "$tmp/Decant-macOS.dmg"
    spctl --assess --type open --context context:primary-signature --verbose=2 "$tmp/Decant-macOS.dmg"
fi
# Open the image as a user would, and check the app and the window layout on it.
hdiutil attach -quiet -readonly -nobrowse -noautoopen -mountpoint "$mount" "$tmp/Decant-macOS.dmg"
codesign --verify --strict "$mount/Decant.app"
[[ -L $mount/Applications && $(readlink "$mount/Applications") == /Applications ]]
[[ -f $mount/.DS_Store && -f $mount/.VolumeIcon.icns ]]
[[ -f $mount/.background.tiff ]]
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
