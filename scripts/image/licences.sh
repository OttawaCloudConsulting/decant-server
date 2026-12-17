#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copies the licence, notice and patent files of every Go module that is linked into the given
# binaries, and of the Go toolchain, into <out>. It reads the module list from each binary, so
# the result matches what ships. Each module is fetched at the version and checksum that the
# binary records. A module with no licence text fails the build.
#
# usage: licences.sh <out> <binary>...
set -euo pipefail
out=$1
shift

# "path@version<TAB>checksum" of each module in a binary: its dependencies, and its main module
# when that has a released version. A replaced module is listed as its replacement. The main
# module has no checksum.
modules() {
    go version -m "$1" | awk -F'\t' '
        function flush() { if (path != "") print path "@" version "\t" sum; path = "" }
        $2 == "mod" && $4 ~ /^v/ { flush(); path = $3; version = $4; sum = $5 }
        $2 == "dep" { flush(); path = $3; version = $4; sum = $5 }
        $2 == "=>" { path = $3; version = $4; sum = $5 }
        END { flush() }'
}

mkdir -p "$out/go" "$out/modules"
for binary; do modules "$binary"; done | sort -u >"$out/want.tsv"
if grep -qv '^[^@]*@v' "$out/want.tsv"; then
    echo "licences.sh: a module has no version, so its source cannot be fetched:" >&2
    grep -v '^[^@]*@v' "$out/want.tsv" >&2
    exit 1
fi

# The Go licence text is the same for every release of a major version, so the toolchain that
# runs this script stands in for the one that built each binary.
goroot=$(go env GOROOT)
licence=$goroot/LICENSE
# Homebrew keeps the licence one level above its libexec GOROOT.
if [[ ! -f $licence && $goroot == */libexec ]]; then
    licence=$goroot/../LICENSE
fi
cp "$licence" "$goroot/PATENTS" "$out/go/"

# One object per module, with its Path, Version, Dir and Sum on separate lines.
# shellcheck disable=SC2046 # one module per argument
go mod download -json $(cut -f1 "$out/want.tsv") | awk -F'"' '
    $2 == "Path" { path = $4 }
    $2 == "Version" { version = $4 }
    $2 == "Dir" { dir = $4 }
    $2 == "Sum" { print path "@" version "\t" $4 "\t" dir }' >"$out/got.tsv"

# Every module arrived, and with the checksum that the binary records.
if ! join -t $'\t' -v1 <(cut -f1 "$out/want.tsv") <(cut -f1 "$out/got.tsv" | sort) | awk '{ print "licences.sh: not downloaded: " $0; bad = 1 } END { exit bad }' >&2; then
    exit 1
fi
if ! awk -F'\t' 'NR == FNR { want[$1] = $2; next }
    want[$1] != "" && want[$1] != $2 { print "licences.sh: checksum of " $1 " is " $2 ", the binary records " want[$1]; bad = 1 }
    END { exit bad }' "$out/want.tsv" "$out/got.tsv" >&2; then
    exit 1
fi

# Licence files can sit beside the package they cover, so the whole module is searched and each
# file keeps its path. Test data, and the licence texts that licenseclassifier ships as the data
# it matches against, are not licences of the module.
missing=0
while IFS=$'\t' read -r module _ dir; do
    dest="$out/modules/$module"
    mkdir -p "$dest"
    corpus=
    if [[ $module == github.com/google/licenseclassifier/* ]]; then corpus=./assets; fi
    (cd "$dir" && find . \( -name testdata -o -name .github -o -path "$corpus" \) -prune -o \
        -type f \( -iname '*licen[sc]e*' -o -iname '*copying*' -o -iname '*notice*' -o -iname '*patents*' \
        -o -iname '*copyright*' -o -ipath '*/licen[sc]es/*' \) \
        ! -name '*.go' ! -name '*.sh' ! -name '*.py' ! -name '*.yml' ! -name '*.yaml' ! -name '*.json' \
        ! -name '*.xml' ! -name '*.prototext' -exec sh -ec '
            dest=$1
            shift
            for file do
                mkdir -p "$dest/${file%/*}"
                cp "$file" "$dest/$file"
            done
        ' sh "$dest" {} +)
    if [[ -z $(find "$dest" -type f \( -iname '*licen[sc]e*' -o -iname '*copying*' -o -ipath '*/licen[sc]es/*' \) -size +0 -print) ]]; then
        echo "licences.sh: no licence text in $module" >&2
        missing=1
    fi
done <"$out/got.tsv"
want=$(wc -l <"$out/want.tsv")
rm "$out/want.tsv" "$out/got.tsv"
if [[ $missing != 0 ]]; then
    exit 1
fi
chmod -R u=rwX,go=rX "$out"
echo "licences.sh: $want modules"
