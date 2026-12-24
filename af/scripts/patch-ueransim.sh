#!/usr/bin/env bash
# Apply or revert the AKMA patches on UERANSIM, and rebuild nr-ue. Runs on
# the host where UERANSIM is built: the free5GC host or a separate host.
#
# Usage: patch-ueransim.sh apply|revert|status [patch-dir]
#   patch-dir     default: af/ue/ueransim/patches in the repository
#   UERANSIM_DIR  UERANSIM directory (default: ~/UERANSIM)
#
# apply   checks every patch, applies them in order with git apply, puts
#         utf8proc in src/utf8proc when the series uses it, keeps a copy of
#         the original binary as build/nr-ue.orig (once) and rebuilds nr-ue
#         and nr-akma-selftest only, incrementally, in cmake-build-release,
#         with the cmake that configured it.
# revert  reverses the patches in the opposite order, removes src/utf8proc,
#         restores build/nr-ue from build/nr-ue.orig and removes
#         build/nr-akma-selftest.
# status  tells whether the patches are applied.
#
# utf8proc (MIT license) gives the ME the Normalization Form KC of
# 3GPP TS 33.220 Annex B.2.1.2. Its release archive is downloaded once to
# af/build, with wget or curl, and checked against the SHA-256 that GitHub
# publishes for the release asset; UTF8PROC_TGZ=<file> uses a local copy.
#
# To move to a newer set of patches, revert with the old set first.
set -euo pipefail

utf8proc_version=2.12.0
utf8proc_sha256=a393fbef160835fb315bc3e91ba8d86f7a73a7cec9e6198b6c60b848b498bfeb
utf8proc_url="https://github.com/JuliaStrings/utf8proc/releases/download"
utf8proc_url="$utf8proc_url/v$utf8proc_version/utf8proc-$utf8proc_version.tar.gz"

action="${1:?usage: patch-ueransim.sh apply|revert|status [patch-dir]}"
here="$(cd "$(dirname "$0")/.." && pwd)"
patch_dir="$(cd "${2:-$here/ue/ueransim/patches}" && pwd)"
dir="${UERANSIM_DIR:-$HOME/UERANSIM}"
bin="$dir/build/nr-ue"

git -C "$dir" rev-parse --show-toplevel >/dev/null 2>&1 || { echo "$dir is not a git checkout" >&2; exit 1; }
gitapply() { git -C "$dir" apply "$@"; }
mapfile -t patches < <(find "$patch_dir" -maxdepth 1 -name '*.patch' | sort)
[ "${#patches[@]}" -gt 0 ] || { echo "no patch in $patch_dir" >&2; exit 1; }
# Only the files touched by the patches are checked for local changes, so
# that an edited gNB configuration does not block the UE patches.
mapfile -t files < <(for p in "${patches[@]}"; do gitapply --numstat "$p"; done | cut -f3 | sort -u)
gitstatus() { git -C "$dir" status --porcelain "$@" -- "${files[@]}"; }

# series_ok forward|reverse: dry run of the whole series, in order (or in
# the opposite order when reversing), on a scratch copy of the files it
# touches. Later patches of the series depend on earlier ones, so they cannot
# be checked one by one against the tree.
series_ok() {
    local tmp f p rc=0 list=("${patches[@]}") opt=()
    if [ "$1" = reverse ]; then
        opt=(--reverse)
        list=()
        for ((i=${#patches[@]}-1; i>=0; i--)); do list+=("${patches[$i]}"); done
    fi
    tmp="$(mktemp -d)"
    for f in "${files[@]}"; do
        if [ -e "$dir/$f" ]; then
            mkdir -p "$tmp/$(dirname "$f")"
            cp -p "$dir/$f" "$tmp/$f"
        fi
    done
    for p in "${list[@]}"; do
        (cd "$tmp" && git apply "${opt[@]}" "$p") >/dev/null 2>&1 || { rc=1; break; }
    done
    rm -rf "$tmp"
    return "$rc"
}

applied() { series_ok reverse; }

# fetch_utf8proc: the files of utf8proc that the ME compiles, and its license,
# in src/utf8proc. utf8proc.c includes utf8proc_data.c, the Unicode tables.
fetch_utf8proc() {
    local tgz="${UTF8PROC_TGZ:-$here/build/utf8proc-$utf8proc_version.tar.gz}" top="utf8proc-$utf8proc_version" tmp f
    mkdir -p "$(dirname "$tgz")"
    if [ ! -f "$tgz" ]; then
        echo "downloading $utf8proc_url"
        wget -q -O "$tgz.part" "$utf8proc_url" || curl -fsSL -o "$tgz.part" "$utf8proc_url" ||
            { rm -f "$tgz.part"; echo "utf8proc $utf8proc_version not downloaded" >&2; return 1; }
        mv "$tgz.part" "$tgz"
    fi
    echo "$utf8proc_sha256  $tgz" | sha256sum -c --quiet - ||
        { echo "$tgz: SHA-256 differs from the pinned utf8proc $utf8proc_version" >&2; return 1; }
    tmp="$(mktemp -d)"
    tar -xzf "$tgz" -C "$tmp" "$top/utf8proc.c" "$top/utf8proc.h" "$top/utf8proc_data.c" "$top/LICENSE.md"
    mkdir -p "$dir/src/utf8proc"
    # -p keeps the dates of the archive: a copy that did not change compiles no
    # file again.
    for f in utf8proc.c utf8proc.h utf8proc_data.c LICENSE.md; do cp -p "$tmp/$top/$f" "$dir/src/utf8proc/$f"; done
    rm -rf "$tmp"
    echo "utf8proc $utf8proc_version in $dir/src/utf8proc"
}

build() {
    local cache="$dir/cmake-build-release/CMakeCache.txt" cmake_bin=cmake t targets=(nr-ue)
    grep -q "nr-akma-selftest" "$dir/CMakeLists.txt" && targets+=(nr-akma-selftest)
    if [ -f "$cache" ]; then
        # The cmake that configured the tree (UERANSIM needs 3.17 or later).
        cmake_bin="$(sed -n 's/^CMAKE_COMMAND:INTERNAL=//p' "$cache")"
        # One target per run: a changed CMakeLists.txt regenerates the
        # makefiles during the first one.
        for t in "${targets[@]}"; do
            "$cmake_bin" --build "$dir/cmake-build-release" --target "$t"
        done
    else
        make -C "$dir"
    fi
    # Rename into place: works while an nr-ue is running.
    for t in "${targets[@]}"; do
        cp -p "$dir/cmake-build-release/$t" "$dir/build/$t.new"
        mv "$dir/build/$t.new" "$dir/build/$t"
    done
    echo "rebuilt: ${targets[*]} in $dir/build"
}

case "$action" in
status)
    if applied; then echo "UERANSIM: patches applied"; else echo "UERANSIM: patches not applied"; fi
    gitstatus
    ;;
apply)
    if applied; then
        echo "UERANSIM: patches already applied"
    else
        if [ -n "$(gitstatus --untracked-files=no)" ]; then
            echo "$dir has local changes; not applying" >&2
            gitstatus --untracked-files=no >&2
            exit 1
        fi
        series_ok forward || { echo "the patches do not apply to $dir" >&2; exit 1; }
        for p in "${patches[@]}"; do gitapply "$p"; echo "applied $(basename "$p")"; done
    fi
    if grep -q "src/utf8proc" "$dir/CMakeLists.txt"; then
        fetch_utf8proc
    fi
    if [ -f "$bin" ] && [ ! -f "$bin.orig" ]; then
        cp -p "$bin" "$bin.orig"
        echo "original binary kept as build/nr-ue.orig"
    fi
    build
    ;;
revert)
    if applied; then
        for ((i=${#patches[@]}-1; i>=0; i--)); do
            gitapply --reverse "${patches[$i]}"
            echo "reverted $(basename "${patches[$i]}")"
        done
    else
        echo "UERANSIM: patches not applied; nothing to reverse in the source"
    fi
    if [ -d "$dir/src/utf8proc" ]; then
        rm -rf "$dir/src/utf8proc"
        echo "src/utf8proc removed"
    fi
    if [ -f "$bin.orig" ]; then
        cp -p "$bin.orig" "$bin.new"
        mv "$bin.new" "$bin"
        echo "build/nr-ue restored from build/nr-ue.orig"
    fi
    rm -f "$dir/build/nr-akma-selftest"
    ;;
*)
    echo "unknown action $action" >&2
    exit 2
    ;;
esac
