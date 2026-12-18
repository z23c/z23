#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton - Apache License 2.0
#
# build_release.sh — pack stripped runtime binaries + SHA256SUMS.
#
# A stranger must not compile 550K lines of C to run Z23. This script packages
# an already-built node (make && make tor-full) into a directory any node URL
# can later serve. It never invokes docker.
#
# Platforms, and the build that produces each:
#   linux-x86_64     make -j z23 z23-package-verify z23-acme
#                    make tor-full
#   darwin-arm64     make vendor && make tor-full
#                    make -j z23 z23-package-verify z23-acme
#                    (built natively on Apple Silicon with the macOS SDK;
#                     every shipped Mach-O has a macOS 14.0 floor.)
#   windows-x86_64   VENDOR_TARGET=x86_64-w64-mingw32 \
#                        tools/scripts/build_vendor.sh
#                    make ZCL_TARGET=windows-x86_64 -j z23 z23-acme
#                    (cross-linked on Linux with clang + the mingw-w64
#                     sysroot; see the Makefile's release-target block. There
#                     is no Windows z23-package-verify on purpose --
#                     see release_binaries below.)
# Darwin cannot be cross-built on Linux because its SDK is not redistributable;
# the native Apple worker path is documented in docs/work/BOOTSTRAP_PLAN.md.
#
# --front-door stages public-install/: stamped shim copies, install_z23.sh
# (digest must match the checkout pin and any --installer-sha256), bootstrap/<platform>/,
# and, with --release-src, release/<platform>/ only after sha256sum -c --strict
# SHA256SUMS. This stage never writes the checkout; repo shims stay all-zero refusals.
#   z23-bootstrap    make z23-bootstrap        (linux-x86_64 only: the
#                                               bootstrap is POSIX and has no
#                                               Windows build)
#
# Usage:
#   platform/packaging/release/build_release.sh [--bin DIR] [--out DIR] [--platform P]
#   platform/packaging/release/build_release.sh --front-door [--bin DIR] [--out DIR] [--release-src DIR] [--installer-sha256 HEX]
#   platform/packaging/release/build_release.sh --print-runtime-platforms
#   platform/packaging/release/build_release.sh --print-bootstrap-platforms
#   platform/packaging/release/build_release.sh --selftest
#   Normal POSIX runtime requires: --app-source DIR --app-source-sha3 HEX
#                                [--app-verifier /absolute/host/z23-dev]
#   Bundled Linux compiler: --app-toolchain DIR --app-toolchain-sha3 HEX
#   Intentional legacy runtime: --node-only (also required for Windows)
#
# Default --bin is <repo>/build/bin; default --out is
# <repo>/build/release/z23-<platform>. Requires every member of that
# platform's set (release_binaries below) to be already built in --bin, all
# for the SAME platform. --platform asserts which one is expected and refuses
# a mismatch; without it the platform is read from the binary. The z23 and
# zclassic23 members are two names for one set of bytes and are produced here
# from the built node, so only the other members must pre-exist.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
FLOOR_GATE="$REPO_ROOT/build/bin/z23-lint"
NODE_AUDIT="$REPO_ROOT/tools/scripts/check_c23_node_binary.sh"
APP_SOURCE="" APP_SOURCE_SHA3="" TASKS_SHARE="" TASKS_SHARE_SHA256=""
APP_TOOLCHAIN=""
APP_TOOLCHAIN_SHA3=""
NODE_ONLY=0
INSTALLER_SHA256=""
RELEASE_SRC=""
APP_VERIFIER="$REPO_ROOT/build/bin/z23-dev"
APP_MEMBERS="z23-skycombat installed-source.json source.bundle manifest.wire recipe.wire app-build.wire" APP_TASKS_MEMBERS="tasks.z23share tasks-source.root"
APP_TOOLCHAIN_MEMBERS="app-toolchain.json app-toolchain.bundle"
LINUX_DESKTOP_MEMBERS="org.zclassic.SkyCombat.desktop org.zclassic.ZClassic23.desktop org.zclassic.ZClassic23.svg org.zclassic.ZClassic23.xml"
DARWIN_APP_MEMBERS="z23-app-macos Z23Apps-Info.plist"
zcl_tor_write_stamp_sidecar() { "$REPO_ROOT/build/bin/tor-stamp" write-sidecar "$@"; }

die() { printf 'build_release: REFUSE: %s\n' "$*" >&2; exit 1; }
say() { printf 'build_release: %s\n' "$*" >&2; }

assert_no_docker() {
    command -v docker >/dev/null 2>&1 || return 0
    # Presence is fine; invoking it is not. This script has no docker path.
    return 0
}

platform_of_binary() {
    local format archs
    # On Darwin, lipo is the native authority for Mach-O slices. Require one
    # thin arm64 slice: Universal output is not equivalent to the measured
    # artifact contract, and Intel remains unqualified.
    if [ "$(uname -s 2>/dev/null)" = "Darwin" ] && command -v lipo >/dev/null 2>&1; then
        archs="$(lipo -archs "$1" 2>/dev/null || true)"
        case "$archs" in
            arm64) printf 'darwin-arm64'; return 0 ;;
            '') ;;
            *) return 1 ;;
        esac
    fi
    command -v objdump >/dev/null 2>&1 || return 1
    # Apple LLVM objdump prints a useful Mach-O format but exits 1.  The
    # emitted format is still authoritative input to the closed case below.
    format="$(objdump -f "$1" 2>/dev/null |
        sed -n 's/^.*file format //p' | head -1 || true)"
    case "$format" in
        elf64-x86-64) printf 'linux-x86_64' ;;
        pei-x86-64) printf 'windows-x86_64' ;;
        *) return 1 ;;
    esac
}

runtime_platforms() {
    printf '%s\n' linux-x86_64 darwin-arm64 windows-x86_64
}

platform_supported() {
    local known
    for known in $(runtime_platforms); do
        [ "$known" = "$1" ] && return 0
    done
    return 1
}

platform_exe_suffix() {
    case "$1" in
        windows-x86_64) printf '.exe' ;;
        *) printf '' ;;
    esac
}

platform_strip() {
    case "$1" in
        windows-x86_64) printf 'x86_64-w64-mingw32-strip' ;;
        *) printf 'strip' ;;
    esac
}

strip_binary() {
    local platform="$1" src="$2" dst="$3" tool
    case "$platform" in
        darwin-arm64)
            cp -f -- "$src" "$dst" || return 1
            strip -S -x "$dst"
            ;;
        *)
            tool="$(platform_strip "$platform")" || return 1
            "$tool" --strip-unneeded -o "$dst" "$src"
            ;;
    esac
}

assert_platform_minimum_os() {
    local platform="$1" bin="$2" min_os
    [ "$platform" = "darwin-arm64" ] || return 0
    command -v otool >/dev/null 2>&1 \
        || die "otool is required to grade the macOS deployment floor"
    min_os="$(otool -l "$bin" 2>/dev/null |
        awk '/cmd LC_BUILD_VERSION/{seen=1; next}
             seen && $1 == "minos" {print $2; exit}')"
    [ -n "$min_os" ] \
        || die "$bin has no readable LC_BUILD_VERSION minimum OS"
    [ "$min_os" = "14.0" ] \
        || die "$bin requires macOS $min_os; darwin-arm64 contract is 14.0"
}

release_binaries() {
    case "$1" in
        linux-x86_64|darwin-arm64)
            printf '%s\n' z23 zclassic23 \
                z23-package-verify zclassic23-package-verify \
                z23-acme zclassic23-acme
            ;;
        windows-x86_64)
            printf '%s\n' z23.exe zclassic23.exe \
                z23-acme.exe zclassic23-acme.exe
            ;;
        *) return 1 ;;
    esac
}

platform_refusal() {
    local what="$1"
    cat >&2 <<EOF
build_release: REFUSE: no release contract for $what.

Packaged today:
  - linux-x86_64    (native build:  make z23 && make tor-full)
  - darwin-arm64    (native build on Apple Silicon; macOS 14.0 floor)
  - windows-x86_64  (cross build:   make ZCL_TARGET=windows-x86_64 z23)

Not packaged:
  - darwin-x86_64   (no native Intel hardware qualification)

darwin-arm64 artifacts must be cut natively on Apple hardware because the
macOS SDK is not redistributable. The downloaded-source verifier is included
so it can verify exact inputs and report capabilities, but Darwin execution
continues to refuse unless a qualified disposable worker supplies full-
isolation evidence. Runtime packaging is not publication: the public
bootstrap platform list remains separately owner-gated.

Nothing was packaged.
EOF
}

sha256_lines() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$@"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$@"
    else
        die "neither sha256sum nor shasum is available"
    fi
}

sha256_check() {
    local manifest="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c --strict "$manifest"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -c "$manifest"
    else
        die "neither sha256sum nor shasum is available"
    fi
}

sha256_digest() {
    sha256_lines "$1" | awk 'NR == 1 { print $1 }'
}

file_inode() {
    stat -c %i "$1" 2>/dev/null || /usr/bin/stat -f %i "$1"
}

file_nlink() {
    stat -c %h "$1" 2>/dev/null || /usr/bin/stat -f %l "$1"
}

write_sha256sums() {
    local dir="$1" platform="${2:-linux-x86_64}" with_app="${3:-0}" with_kit="${4:-0}" with_docs="${5:-0}"
    local members
    members="$(release_binaries "$platform")" \
        || die "no release member set for platform $platform"
    if [ "$with_app" = 1 ]; then
        case "$platform" in linux-x86_64|darwin-arm64) ;; *) die "app source requires a POSIX release" ;; esac
        members="$members $APP_MEMBERS"; [ -z "$TASKS_SHARE" ] || members="$members $APP_TASKS_MEMBERS"
        [ "$platform" != linux-x86_64 ] || members="$members $LINUX_DESKTOP_MEMBERS"
        [ "$platform" != darwin-arm64 ] || members="$members $DARWIN_APP_MEMBERS"
    fi
    if [ "$with_kit" = 1 ]; then
        [ "$with_app" = 1 ] && [ "$platform" = linux-x86_64 ] \
            || die "app toolchain requires the Linux app release"
        members="$members $APP_TOOLCHAIN_MEMBERS"
    fi
    [ "$with_docs" != 1 ] || members="$members docs.bundle docs.root"
    (
        cd "$dir" || exit 1
        # GNU sha256sum two-space format; sorted so the file is deterministic.
        # shellcheck disable=SC2086
        sha256_lines $members AGENT_CARD.md | sort -k2 >SHA256SUMS
    ) || die "could not write SHA256SUMS in $dir"
}

docs_source_matches() {
    local source="$1" reported="$2"
    [ "${#source}" -eq 64 ] || return 1
    case "$source" in *[!0-9a-f]*) return 1 ;; esac
    [ "$reported" = "source_id=$source" ]
}

docs_run_runtime() {
    if command -v timeout >/dev/null 2>&1; then timeout 120 "$@" </dev/null
    elif command -v gtimeout >/dev/null 2>&1; then gtimeout 120 "$@" </dev/null
    else "$@" </dev/null; fi
}

copy_release_docs() (
    local out="$1" scratch source capture root path target identity reported final checked
    [ -x "$APP_VERIFIER" ] || die "missing host app verifier for docs"
    identity="$(cd "$REPO_ROOT" && tools/dev/source-identity.sh capture)" || die "cannot capture checkout source identity"
    reported="$(docs_run_runtime "$out/z23" ops debug version --field=source_id)" || die "docs-bearing release needs an executable host-compatible runtime"
    docs_source_matches "$identity" "$reported" || die "runtime source identity differs from checkout; rebuild the Linux app runtime"
    git -C "$REPO_ROOT" diff --quiet -- docs && git -C "$REPO_ROOT" diff --cached --quiet -- docs \
        || die "tracked docs have uncommitted changes"
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/z23-docs-scratch.XXXXXX")" || die "cannot stage docs"
    trap 'rm -rf -- "$scratch"' EXIT
    source="$scratch/source"; mkdir -p "$source"
    git -C "$REPO_ROOT" ls-files -z -- docs | while IFS= read -r -d '' path; do
        case "$path" in docs/*.md) ;; *) continue ;; esac
        [ -f "$REPO_ROOT/$path" ] && [ ! -L "$REPO_ROOT/$path" ] || die "invalid docs member: $path"
        target="$source/${path#docs/}"
        mkdir -p "${target%/*}" && cp -- "$REPO_ROOT/$path" "$target" && chmod 644 "$target" || die "cannot stage docs member"
    done
    [ -f "$source/README.md" ] || die "tracked docs lack README.md"
    capture="$("$APP_VERIFIER" zcode workspace source capture "--workspace=$source" --field=source_root </dev/null)" || die "docs capture failed"
    case "$capture" in source_root=*) root="${capture#source_root=}" ;; *) die "docs capture returned no root" ;; esac
    [ "${#root}" -eq 64 ] || die "invalid docs root"
    case "$root" in *[!0-9a-f]*) die "invalid docs root" ;; esac
    "$APP_VERIFIER" zcode workspace source bundle create "--workspace=$source" "--source_root=$root" \
        "--output=$scratch/docs.bundle" </dev/null >/dev/null || die "docs bundle create failed"
    mkdir "$scratch/check-cas" "$scratch/check-docs" || die "cannot prepare runtime docs check"
    checked="$(docs_run_runtime "$out/z23" zcode workspace source bundle checkout "--bundle=$scratch/docs.bundle" \
        "--source_root=$root" "--workspace=$scratch/check-cas" "--destination=$scratch/check-docs" \
        --field=checked_out)" || die "runtime cannot check out the docs bundle"
    [ "$checked" = 'checked_out=true' ] && [ -f "$scratch/check-docs/README.md" ] || die "runtime docs checkout incomplete"
    final="$(cd "$REPO_ROOT" && tools/dev/source-identity.sh capture)" || die "cannot recheck checkout source identity"
    docs_source_matches "$identity" "source_id=$final" || die "checkout source changed during docs packaging"
    cp -- "$scratch/docs.bundle" "$out/docs.bundle" || die "cannot retain docs bundle"
    printf '%s\n' "$root" >"$out/docs.root" || die "cannot retain docs root"
)

copy_agent_card() {
    local out_dir="$1"
    [ -f "$SCRIPT_DIR/AGENT_CARD.md" ] \
        || die "missing $SCRIPT_DIR/AGENT_CARD.md -- required SHA256SUMS member"
    cp -f -- "$SCRIPT_DIR/AGENT_CARD.md" "$out_dir/AGENT_CARD.md"
}

link_or_copy() {
    local src="$1" dst="$2"
    rm -f -- "$dst"
    ln -f -- "$src" "$dst" 2>/dev/null || cp -f -- "$src" "$dst"
}

helper_alias_of() {
    printf 'zclassic23-%s\n' "${1#z23-}"
}

verify_app_source() {
    local dir="$1" image="$2"
    [ -x "$APP_VERIFIER" ] || die "missing host app verifier: $APP_VERIFIER"
    "$APP_VERIFIER" app source verify --app=skycombat \
        "--artifact_dir=$dir" "--projection_sha3=$APP_SOURCE_SHA3" \
        "--image_file=$image" --json </dev/null >/dev/null \
        || die "app source byte/record verification refused: $dir"
}

app_source_options() {
    [ "$NODE_ONLY" -eq 0 ] || { [ -z "$APP_SOURCE" ] && [ -z "$APP_SOURCE_SHA3" ] && [ -z "$TASKS_SHARE" ] && [ -z "$TASKS_SHARE_SHA256" ] || die "--node-only conflicts with app inputs"; }
    [ "$FRONT_DOOR" -eq 0 ] || { [ -z "$APP_SOURCE" ] && [ -z "$APP_SOURCE_SHA3" ] && [ -z "$TASKS_SHARE" ] && [ -z "$TASKS_SHARE_SHA256" ] || die "app inputs conflict with --front-door"; }; if [ -n "$TASKS_SHARE" ] || [ -n "$TASKS_SHARE_SHA256" ]; then [ -n "$TASKS_SHARE" ] && [ "${#TASKS_SHARE_SHA256}" -eq 64 ] || die "--tasks-share and --tasks-share-sha256 must be supplied together"; case "$TASKS_SHARE_SHA256" in *[!0-9a-f]*) die "Tasks share digest must be lowercase64 hex" ;; esac; fi
    if [ -z "$APP_SOURCE" ] && [ -z "$APP_SOURCE_SHA3" ]; then return 0; fi
    [ -n "$APP_SOURCE" ] && [ "${#APP_SOURCE_SHA3}" -eq 64 ] \
        || die "--app-source and --app-source-sha3 must be supplied together"
    case "$APP_SOURCE_SHA3" in *[!0-9a-f]*) die "app projection digest must be lowercase64 hex" ;; esac
    APP_SOURCE="$(cd "$APP_SOURCE" && pwd -P)" || die "app source directory unavailable"
}

require_app_mode() {
    case "$1" in
        linux-x86_64|darwin-arm64)
            [ "$NODE_ONLY" -eq 1 ] || { [ -n "$APP_SOURCE" ] && [ -n "$APP_SOURCE_SHA3" ]; } \
                || die "normal POSIX release requires --app-source DIR --app-source-sha3 HEX; use --node-only only for an intentional non-app release"
            ;;
        windows-x86_64)
            [ "$NODE_ONLY" -eq 1 ] && [ -z "$APP_SOURCE" ] \
                || die "Windows release supports only explicit --node-only"
            ;;
        *) die "no app packaging policy for $1" ;;
    esac
}

verify_app_toolchain() {
    local dir="$1" name maximum bytes
    for name in $APP_TOOLCHAIN_MEMBERS; do
        [ -f "$dir/$name" ] && [ ! -L "$dir/$name" ] || die "missing regular toolchain member: $name"
        maximum=67108864
        [ "$name" != app-toolchain.json ] || maximum=4096
        bytes="$(wc -c <"$dir/$name" | tr -d ' ')"
        [ "$bytes" -gt 0 ] && [ "$bytes" -le "$maximum" ] || die "toolchain member exceeds its bounds: $name"
    done
    [ -x "$APP_VERIFIER" ] || die "missing host app verifier: $APP_VERIFIER"
    "$APP_VERIFIER" app toolchain verify "--artifact_dir=$dir" "--descriptor_sha3=$APP_TOOLCHAIN_SHA3" \
        --json </dev/null >/dev/null || die "app toolchain byte/tree verification refused"
}

app_toolchain_options() {
    if [ -z "$APP_TOOLCHAIN" ] && [ -z "$APP_TOOLCHAIN_SHA3" ]; then return 0; fi
    [ "$NODE_ONLY" -eq 0 ] && [ -n "$APP_SOURCE" ] || die "app toolchain requires app source"
    [ -n "$APP_TOOLCHAIN" ] && [ "${#APP_TOOLCHAIN_SHA3}" -eq 64 ] || die "app toolchain requires a directory and descriptor digest"
    case "$APP_TOOLCHAIN_SHA3" in *[!0-9a-f]*) die "toolchain descriptor digest must be lowercase64 hex" ;; esac
    APP_TOOLCHAIN="$(cd "$APP_TOOLCHAIN" && pwd -P)" || die "app toolchain directory unavailable"
}

copy_app_toolchain() {
    local out="$1" name
    [ -n "$APP_TOOLCHAIN" ] || return 0
    [ "$(cd "$out" && pwd -P)" != "$APP_TOOLCHAIN" ] || die "release output must differ from toolchain input"
    for name in $APP_TOOLCHAIN_MEMBERS; do
        cp -f -- "$APP_TOOLCHAIN/$name" "$out/$name" || die "could not copy $name"
        chmod 444 "$out/$name"
    done
    verify_app_toolchain "$out"
}

copy_app_source() {
    local out="$1" name
    [ -n "$APP_SOURCE" ] || return 0
    [ "$(cd "$out" && pwd -P)" != "$APP_SOURCE" ] || die "release output must differ from app source"
    # Exact actual-record image bytes: no strip, rebuild, or game alias.
    cp -f -- "$APP_SOURCE/image" "$out/z23-skycombat" || die "could not copy game image"
    chmod 755 "$out/z23-skycombat"
    for name in installed-source.json source.bundle manifest.wire recipe.wire app-build.wire; do
        cp -f -- "$APP_SOURCE/$name" "$out/$name" || die "could not copy $name"
        chmod 644 "$out/$name"
    done
    verify_app_source "$out" "$out/z23-skycombat"
}

copy_tasks_share() {
    local out="$1" verified root name; [ -z "$TASKS_SHARE" ] && return 0
    [ -f "$TASKS_SHARE" ] && [ ! -L "$TASKS_SHARE" ] && [ "$(sha256_digest "$TASKS_SHARE")" = "$TASKS_SHARE_SHA256" ] || die "Tasks share file or digest refused"
    verified="$(docs_run_runtime "$out/z23" zcode package bundle verify "--file=$TASKS_SHARE")" || die "Tasks share verification refused"; name="$(printf '%s\n' "$verified" | sed -n 's/.*"name":"\([^"]*\)".*/\1/p')"; root="$(printf '%s\n' "$verified" | sed -n 's/.*"package_root":"\([0-9a-f][0-9a-f]*\)".*/\1/p')"; [ "${name##*/}" = "ztasks" ] && [ "${#root}" -eq 64 ] || die "Tasks share identity refused"
    cp -- "$TASKS_SHARE" "$out/tasks.z23share" && printf '%s\n' "$root" >"$out/tasks-source.root" || die "could not retain Tasks share identity"
}
package_from_bin() {
    local bin_dir="$1" out_dir="$2" want_platform="${3-}"
    local src="" exe="" platform="" strip_tool="" members="" member="" source_name="" candidate=""
    [ -d "$bin_dir" ] || die "binary dir missing: $bin_dir"
    # One build/bin may hold a host node and a cross-built node. --platform
    # selects; without it an ambiguous directory is a refusal.
    if [ -n "$want_platform" ]; then
        exe="$(platform_exe_suffix "$want_platform")"
        if [ -f "$bin_dir/z23$exe" ]; then
            src="$bin_dir/z23$exe"
        elif [ -f "$bin_dir/zclassic23$exe" ]; then
            src="$bin_dir/zclassic23$exe"
        else
            die "no z23$exe/zclassic23$exe in $bin_dir for $want_platform"
        fi
    else
        for candidate in z23 z23.exe zclassic23 zclassic23.exe; do
            [ -f "$bin_dir/$candidate" ] || continue
            case "$candidate" in *.exe) exe=".exe" ;; *) exe="" ;; esac
            if [ -n "$src" ]; then
                case "$src" in
                    *.exe) [ "$exe" = ".exe" ] || die "$bin_dir holds nodes for more than one platform — pass --platform" ;;
                    *) [ -z "$exe" ] || die "$bin_dir holds nodes for more than one platform — pass --platform" ;;
                esac
                continue
            fi
            src="$bin_dir/$candidate"
        done
        [ -n "$src" ] \
            || die "no z23/zclassic23 in $bin_dir — build first: make && make tor-full"
        case "$src" in *.exe) exe=".exe" ;; *) exe="" ;; esac
    fi
    platform="$(platform_of_binary "$src")" || platform=""
    [ -n "$platform" ] \
        || { platform_refusal "the object format of $src"; exit 1; }
    platform_supported "$platform" \
        || { platform_refusal "$platform"; exit 1; }
    if [ -n "$want_platform" ] && [ "$want_platform" != "$platform" ]; then
        die "--platform $want_platform requested but $src is $platform"
    fi
    [ "$exe" = "$(platform_exe_suffix "$platform")" ] \
        || die "$src is $platform but is named with suffix '$exe'"

    members="$(release_binaries "$platform")" \
        || die "no release member set for platform $platform"
    # This script strips and checksums. It never builds. A pre-rename tree
    # may hold the helper only under its zclassic23- name.
    for member in $members; do
        case "$member" in
            "z23$exe"|"zclassic23$exe"|zclassic23-*) continue ;;
        esac
        source_name="${member%$exe}"
        [ -f "$bin_dir/$member" ] || [ -f "$bin_dir/$(helper_alias_of "$member")" ] \
            || die "no $member in $bin_dir — build first: make $source_name"
    done

    strip_tool="$(platform_strip "$platform")"
    require_app_mode "$platform"
    if [ -n "$APP_SOURCE" ]; then
        case "$platform" in linux-x86_64|darwin-arm64) ;; *) die "app source requires a POSIX release" ;; esac
        verify_app_source "$APP_SOURCE" "$APP_SOURCE/image"
        [ "$(platform_of_binary "$APP_SOURCE/image")" = "$platform" ] \
            || die "game image platform differs from node release"
        assert_platform_minimum_os "$platform" "$APP_SOURCE/image"
        if [ "$platform" = darwin-arm64 ]; then
            [ -f "$bin_dir/z23-app-macos" ] || die "no z23-app-macos in $bin_dir — build first: make z23-app-macos"
            [ "$(platform_of_binary "$bin_dir/z23-app-macos")" = "$platform" ] \
                || die "z23-app-macos platform differs from node release"
            assert_platform_minimum_os "$platform" "$bin_dir/z23-app-macos"
        fi
    fi
    if [ -n "$APP_TOOLCHAIN" ]; then
        [ "$platform" = linux-x86_64 ] || die "app toolchain requires the Linux app release"
        verify_app_toolchain "$APP_TOOLCHAIN"
    fi
    command -v "$strip_tool" >/dev/null 2>&1 || die "$strip_tool not found"
    [ -x "$FLOOR_GATE" ] || make -C "$REPO_ROOT" build/bin/z23-lint >&2 \
        || die "missing $FLOOR_GATE and make build/bin/z23-lint failed"
    [ -x "$NODE_AUDIT" ] || die "missing $NODE_AUDIT"

    mkdir -p "$out_dir"
    out_dir="$(cd "$out_dir" && pwd -P)" || die "cannot resolve release output"
    if [ -n "$APP_SOURCE" ]; then
        [ "$(cd "$out_dir" && pwd -P)" != "$APP_SOURCE" ] || die "release output must differ from app source"
    fi
    [ -z "$APP_TOOLCHAIN" ] || [ "$out_dir" != "$APP_TOOLCHAIN" ] || die "release output must differ from toolchain input"
    for member in $APP_MEMBERS $APP_TASKS_MEMBERS $LINUX_DESKTOP_MEMBERS $DARWIN_APP_MEMBERS $APP_TOOLCHAIN_MEMBERS docs.bundle docs.root; do rm -f -- "$out_dir/$member"; done
    for member in $members; do rm -f "$out_dir/$member"; done
    rm -f "$out_dir/AGENT_CARD.md" "$out_dir/SHA256SUMS"
    strip_binary "$platform" "$src" "$out_dir/z23$exe" || die "strip failed"
    chmod 755 "$out_dir/z23$exe"
    link_or_copy "$out_dir/z23$exe" "$out_dir/zclassic23$exe"
    chmod 755 "$out_dir/zclassic23$exe"
    for member in $members; do
        case "$member" in
            "z23$exe"|"zclassic23$exe"|zclassic23-*) continue ;;
        esac
        candidate="$bin_dir/$member"
        [ -f "$candidate" ] || candidate="$bin_dir/$(helper_alias_of "$member")"
        strip_binary "$platform" "$candidate" "$out_dir/$member" \
            || die "strip failed for $member"
        chmod 755 "$out_dir/$member"
        link_or_copy "$out_dir/$member" "$out_dir/$(helper_alias_of "$member")"
        chmod 755 "$out_dir/$(helper_alias_of "$member")"
    done
    for member in $members; do
        assert_platform_minimum_os "$platform" "$out_dir/$member"
    done
    copy_agent_card "$out_dir"; copy_app_source "$out_dir"; copy_tasks_share "$out_dir"
    copy_app_toolchain "$out_dir"
    if [ -n "$APP_SOURCE" ] && [ "$platform" = linux-x86_64 ]; then
        for member in $LINUX_DESKTOP_MEMBERS; do
            cp -f -- "$REPO_ROOT/platform/packaging/linux/$member" "$out_dir/$member" \
                || die "could not copy $member"
            chmod 644 "$out_dir/$member"
        done
    fi
    if [ -n "$APP_SOURCE" ] && [ "$platform" = darwin-arm64 ]; then
        strip_binary "$platform" "$bin_dir/z23-app-macos" "$out_dir/z23-app-macos" \
            || die "strip failed for z23-app-macos"
        chmod 755 "$out_dir/z23-app-macos"
        codesign --force --sign - --timestamp=none "$out_dir/z23-app-macos" \
            || die "could not ad-hoc sign z23-app-macos"
        codesign --verify --strict "$out_dir/z23-app-macos" \
            || die "z23-app-macos signature verification failed"
        assert_platform_minimum_os "$platform" "$out_dir/z23-app-macos"
        bash "$NODE_AUDIT" "$out_dir/z23-app-macos" \
            || die "z23-app-macos failed the C23 Mach-O audit"
        cp -f -- "$REPO_ROOT/platform/packaging/macos/Z23Apps-Info.plist" "$out_dir/Z23Apps-Info.plist" \
            || die "could not copy Z23Apps-Info.plist"
        chmod 644 "$out_dir/Z23Apps-Info.plist"
        plutil -lint "$out_dir/Z23Apps-Info.plist" >/dev/null \
            || die "Z23Apps-Info.plist is invalid"
    fi
    local with_app=0 with_kit=0 with_docs=0
    [ -z "$APP_SOURCE" ] || with_app=1
    [ -z "$APP_TOOLCHAIN" ] || with_kit=1
    if [ "$with_app" = 1 ] && [ "$platform" = linux-x86_64 ]; then copy_release_docs "$out_dir"; with_docs=1; fi
    write_sha256sums "$out_dir" "$platform" "$with_app" "$with_kit" "$with_docs"

    # The glibc floor is ELF-only. A PE must not take that audit: it would
    # pass having graded nothing. check_c23_node_binary.sh grades the real format.
    case "$platform" in
        linux-x86_64)
            ZCL_SYMBOL_FLOOR_BIN="$out_dir/z23" "$FLOOR_GATE" check-ci-symbol-floor \
                || die "stripped z23 exceeds documented glibc/GLIBCXX symbol floor"
            ZCL_C23_MAX_GLIBC=GLIBC_2.38 bash "$NODE_AUDIT" "$out_dir/z23" \
                || die "stripped z23 failed the C23 node ABI audit"
            ZCL_SYMBOL_FLOOR_BIN="$out_dir/z23-acme" "$FLOOR_GATE" check-ci-symbol-floor \
                || die "certificate worker exceeds documented glibc/GLIBCXX symbol floor"
            ZCL_C23_MAX_GLIBC=GLIBC_2.38 bash "$NODE_AUDIT" \
                "$out_dir/z23-acme" \
                || die "certificate worker failed the C23 binary ABI audit"
            ;;
        darwin-arm64)
            for member in $members; do
                bash "$NODE_AUDIT" "$out_dir/$member" \
                    || die "$member failed the C23 Mach-O audit"
            done
            ;;
        *)
            bash "$NODE_AUDIT" "$out_dir/z23$exe" \
                || die "stripped z23$exe failed the C23 node ABI audit"
            bash "$NODE_AUDIT" "$out_dir/z23-acme$exe" \
                || die "certificate worker$exe failed the C23 binary ABI audit"
            ;;
    esac
    (cd "$out_dir" && sha256_check SHA256SUMS >/dev/null) \
        || die "SHA256SUMS does not match packaged files"

    # Tor stamp sidecar is evidence beside the manifest, not a SHA256SUMS member.
    if [ ! -x "$REPO_ROOT/build/bin/tor-stamp" ]; then
        make -C "$REPO_ROOT" tor-stamp >/dev/null || die "tor-stamp is not built"
    fi
    zcl_tor_write_stamp_sidecar "$out_dir/z23$exe" || true

    say "packed $out_dir for $platform ($(printf '%s, ' $members)AGENT_CARD.md, SHA256SUMS)"
}

# Front door. Never writes the checkout. Paths match https_server_install.c:
# install.sh, install_z23.sh, bootstrap/<platform>/, release/<platform>/.
# Refuse a symlink --out and any symlink under it before a write. A release
# manifest is closed grammar before either sha256sum -c. Empty --release-src
# refuses; a real one must name z23, AGENT_CARD.md, and one verify and acme.
bootstrap_platforms() {
    printf '%s\n' linux-x86_64
}

bootstrap_member() {
    printf 'z23-bootstrap%s' "$(platform_exe_suffix "$1")"
}

bootstrap_var_name() {
    printf 'BOOT_%s' "$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')"
}

posix_shim_platforms() {
    sed -n 's/^PUBLISHED_PLATFORMS="\(.*\)"[[:space:]]*$/\1/p' "$1" | tr -s ' ' '\n' \
        | sed '/^$/d'
}

windows_shim_platforms() {
    sed -n "s/^[[:space:]]*'\([a-z0-9][a-z0-9_.-]*\)'[[:space:]]*=[[:space:]]*'[0-9a-f]\{64\}'.*$/\1/p" "$1"
}

stamp_posix_shim() {
    local src="$1" dst="$2" digest_dir="$3"
    local platform var digest tmp
    cp -f -- "$src" "$dst" || die "could not copy $src"
    for platform in $(posix_shim_platforms "$src"); do
        digest="$(cat "$digest_dir/$platform" 2>/dev/null || true)"
        [ -n "$digest" ] \
            || die "install.sh publishes $platform but no bootstrap was packaged for it"
        var="$(bootstrap_var_name "$platform")"
        grep -q "^$var=" "$dst" \
            || die "install.sh publishes $platform but has no $var= row"
        tmp="$dst.stamp"
        sed "s|^$var=.*$|$var=$digest|" "$dst" >"$tmp" || die "stamp failed for $platform"
        mv -f -- "$tmp" "$dst"
        grep -q "^$var=$digest\$" "$dst" \
            || die "stamping $var into $dst did not take"
    done
    sh -n "$dst" || die "the stamped $dst is not valid POSIX sh"
}

stamp_windows_shim() {
    local src="$1" dst="$2" digest_dir="$3"
    local platform digest tmp
    cp -f -- "$src" "$dst" || die "could not copy $src"
    for platform in $(windows_shim_platforms "$src"); do
        digest="$(cat "$digest_dir/$platform" 2>/dev/null || true)"
        [ -n "$digest" ] \
            || die "install.ps1 publishes $platform but no bootstrap was packaged for it"
        tmp="$dst.stamp"
        sed "s|^\([[:space:]]*'$platform'[[:space:]]*=[[:space:]]*'\)[0-9a-f]\{64\}'|\1$digest'|" \
            "$dst" >"$tmp" || die "stamp failed for $platform"
        mv -f -- "$tmp" "$dst"
        grep -q "'$platform'[[:space:]]*=[[:space:]]*'$digest'" "$dst" \
            || die "stamping $platform into $dst did not take"
    done
}

POSIX_SHIM="$REPO_ROOT/platform/packaging/install/install.sh"
WINDOWS_SHIM="$REPO_ROOT/platform/packaging/install/install.ps1"

hex64() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
}

out_nosym() {
    local root="$1" cur="$2" step
    while [ "$root" != "/" ] && { [ "$root" != "${root%/}" ] || [ "$root" != "${root%/.}" ]; }; do
        root="${root%/}"; root="${root%/.}"
    done
    while [ "$cur" != "/" ] && { [ "$cur" != "${cur%/}" ] || [ "$cur" != "${cur%/.}" ]; }; do
        cur="${cur%/}"; cur="${cur%/.}"
    done
    case "$root" in .|..|./*|../*|*/.|*/..|*/./*|*/../*) die "--out has a dot component: $root" ;; esac
    case "$cur" in .|..|./*|../*|*/.|*/..|*/./*|*/../*) die "refusing dot component under --out: $cur" ;; esac
    step="$cur"
    while [ -n "$step" ] && [ "$step" != "/" ]; do
        [ ! -L "$step" ] || die "refusing symlink under --out: $step"
        case "$step" in */*) step="${step%/*}" ;; *) break ;; esac
        while [ "$step" != "/" ] && [ "$step" != "${step%/}" ]; do step="${step%/}"; done
    done
}

release_manifest_ok() {
    local dir="$1" line hash name z=0 card=0 verify=0 acme=0
    [ -f "$dir/SHA256SUMS" ] && [ ! -L "$dir/SHA256SUMS" ] \
        || die "release source has no SHA256SUMS"
    while IFS= read -r line || [ -n "$line" ]; do
        hash="${line%% *}"
        name="${line#"$hash  "}"
        { [ "$line" = "$hash  $name" ] && hex64 "$hash"; } \
            || die "release manifest line is not 64 lowercase hex and a basename"
        case "$name" in
            /*|*"/"*|*".."*|.*|SHA256SUMS|*[!A-Za-z0-9._-]*)
                die "release manifest names an unsafe member: $name" ;;
        esac
        [ -f "$dir/$name" ] && [ ! -L "$dir/$name" ] \
            || die "release member missing or not a regular file: $name"
        case "$name" in
            z23) z=1 ;;
            AGENT_CARD.md) card=1 ;;
            z23-package-verify|zclassic23-package-verify) verify=1 ;;
            z23-acme|zclassic23-acme) acme=1 ;;
        esac
    done <"$dir/SHA256SUMS"
    [ "$z" = 1 ] && [ "$card" = 1 ] && [ "$verify" = 1 ] && [ "$acme" = 1 ] \
        || die "release manifest is missing a required payload member"
}

stage_front_door_installer() {
    local out="$1" src="$REPO_ROOT/tools/scripts/install_z23.sh"
    local got want manifest
    [ -f "$src" ] && [ ! -L "$src" ] || die "missing installer $src"
    out_nosym "$out" "$out/install_z23.sh"
    cp -f -- "$src" "$out/install_z23.sh" || die "could not stage install_z23.sh"
    chmod 755 "$out/install_z23.sh"
    got="$(sha256_digest "$out/install_z23.sh")"
    want="$(sha256_digest "$src")"
    [ "$got" = "$want" ] || die "staged install_z23.sh does not match the source pin"
    hex64 "$got" || die "installer digest is not 64 lowercase hex"
    if [ -n "$INSTALLER_SHA256" ]; then
        [ "$got" = "$INSTALLER_SHA256" ] || die "install_z23.sh does not match --installer-sha256"
    fi
    manifest="$(mktemp "${TMPDIR:-/tmp}/z23-installer-sum.XXXXXX")" || die "mktemp failed"
    printf '%s  install_z23.sh\n' "$got" >"$manifest" \
        || { rm -f -- "$manifest"; die "could not write the installer manifest"; }
    (cd "$out" && sha256_check "$manifest" >/dev/null) \
        || { rm -f -- "$manifest"; die "install_z23.sh failed sha256sum -c --strict"; }
    rm -f -- "$manifest"
    cmp -s -- "$src" "$out/install_z23.sh" \
        || die "staged install_z23.sh bytes differ from the checkout pin"
}

stage_front_door_release() {
    local out="$1" src="${2-}" platform="" name rel line member
    [ -n "$src" ] || return 0
    [ -d "$src" ] && [ ! -L "$src" ] || die "release source is not a directory: $src"
    release_manifest_ok "$src"
    (cd "$src" && sha256_check SHA256SUMS >/dev/null) \
        || die "release source failed sha256sum -c --strict SHA256SUMS"
    name="$(basename -- "$src")"
    case "$name" in
        z23-*) platform="${name#z23-}" ;;
        *) platform="$name" ;;
    esac
    platform_supported "$platform" \
        || die "release source platform has no release contract: $platform"
    rel="$out/release/$platform"
    out_nosym "$out" "$out/release"
    out_nosym "$out" "$rel"
    rm -rf -- "$rel"
    mkdir -p -- "$rel" || die "could not create $rel"
    while IFS= read -r line || [ -n "$line" ]; do
        member="${line#*  }"
        cp -f -- "$src/$member" "$rel/$member" || die "could not stage $member"
    done <"$src/SHA256SUMS"
    cp -f -- "$src/SHA256SUMS" "$rel/SHA256SUMS" || die "could not stage SHA256SUMS"
    release_manifest_ok "$rel"
    (cd "$rel" && sha256_check SHA256SUMS >/dev/null) \
        || die "staged release failed sha256sum -c --strict SHA256SUMS"
}

front_door_verify_summary() {
    local out="$1" platform member boot inst manifest rel
    [ -f "$out/install_z23.sh" ] && [ ! -L "$out/install_z23.sh" ] \
        || die "front door is missing install_z23.sh"
    inst="$(sha256_digest "$out/install_z23.sh")"
    hex64 "$inst" || die "installer digest is not 64 lowercase hex"
    say "front-door verify: installer_sha256=$inst"
    say "front-door verify: staged_installer=$out/install_z23.sh"
    for platform in $(bootstrap_platforms); do
        member="$(bootstrap_member "$platform")"
        [ -f "$out/bootstrap/$platform/$member" ] \
            || die "front door is missing bootstrap for $platform"
        (cd "$out/bootstrap/$platform" && sha256_check SHA256SUMS >/dev/null) \
            || die "bootstrap failed sha256sum -c --strict SHA256SUMS for $platform"
        boot="$(sha256_digest "$out/bootstrap/$platform/$member")"
        hex64 "$boot" || die "bootstrap digest is not 64 lowercase hex"
        say "front-door verify: bootstrap_sha256=$boot"
        say "front-door verify: staged_bootstrap=$out/bootstrap/$platform"
        rel="$out/release/$platform"
        if [ -f "$rel/SHA256SUMS" ]; then
            release_manifest_ok "$rel"
            (cd "$rel" && sha256_check SHA256SUMS >/dev/null) \
                || die "release failed sha256sum -c --strict SHA256SUMS for $platform"
            manifest="$(sha256_digest "$rel/SHA256SUMS")"
            hex64 "$manifest" || die "manifest digest is not 64 lowercase hex"
            say "front-door verify: manifest_sha256=$manifest"
            say "front-door verify: staged_release=$rel"
        fi
    done
    say "front-door verify: ready $out"
}

package_front_door() {
    local bin_dir="$1" out_dir="$2" release_src="${3-}"
    local platform member src got strip_tool digests
    [ -d "$bin_dir" ] || die "binary dir missing: $bin_dir"
    [ -f "$POSIX_SHIM" ] || die "missing $POSIX_SHIM"
    [ -f "$WINDOWS_SHIM" ] || die "missing $WINDOWS_SHIM"
    out_dir="${out_dir%/}"
    out_nosym "$out_dir" "$out_dir"
    out_nosym "$out_dir" "$out_dir/bootstrap"
    out_nosym "$out_dir" "$out_dir/release"
    out_nosym "$out_dir" "$out_dir/install_z23.sh"
    out_nosym "$out_dir" "$out_dir/install.sh"
    out_nosym "$out_dir" "$out_dir/install.ps1"
    mkdir -p "$out_dir" || die "could not create $out_dir"
    digests="$out_dir/.digests"
    rm -rf "$digests"
    mkdir -p "$digests"

    for platform in $(bootstrap_platforms); do
        member="$(bootstrap_member "$platform")"
        src="$bin_dir/$member"
        [ -f "$src" ] \
            || die "no $member in $bin_dir — build first: make z23-bootstrap"
        got="$(platform_of_binary "$src")" || got=""
        [ "$got" = "$platform" ] \
            || die "$src is ${got:-a format with no release contract}, not $platform"
        strip_tool="$(platform_strip "$platform")"
        command -v "$strip_tool" >/dev/null 2>&1 || die "$strip_tool not found"
        out_nosym "$out_dir" "$out_dir/bootstrap/$platform"
        mkdir -p "$out_dir/bootstrap/$platform"
        rm -f "$out_dir/bootstrap/$platform/$member" \
              "$out_dir/bootstrap/$platform/SHA256SUMS"
        "$strip_tool" --strip-unneeded -o "$out_dir/bootstrap/$platform/$member" "$src" \
            || die "strip failed for $member"
        chmod 755 "$out_dir/bootstrap/$platform/$member"
        (cd "$out_dir/bootstrap/$platform" && sha256_lines "$member" >SHA256SUMS) \
            || die "could not write SHA256SUMS for $platform"
        (cd "$out_dir/bootstrap/$platform" && sha256_check SHA256SUMS >/dev/null) \
            || die "SHA256SUMS does not match the packaged bootstrap for $platform"
        cut -d' ' -f1 <"$out_dir/bootstrap/$platform/SHA256SUMS" >"$digests/$platform"
    done

    stamp_posix_shim "$POSIX_SHIM" "$out_dir/install.sh" "$digests"
    stamp_windows_shim "$WINDOWS_SHIM" "$out_dir/install.ps1" "$digests"
    rm -rf "$digests"
    stage_front_door_installer "$out_dir"
    stage_front_door_release "$out_dir" "$release_src"
    front_door_verify_summary "$out_dir"
}

selftest_app_source() {
    local tmp="$1" name platform members rows rc=0
    mkdir -p "$tmp/app-sums"
    cp "$tmp/sums/"* "$tmp/app-sums/"
    for name in $APP_MEMBERS $LINUX_DESKTOP_MEMBERS $DARWIN_APP_MEMBERS; do printf 'inert %s\n' "$name" >"$tmp/app-sums/$name"; done
    for platform in linux-x86_64 darwin-arm64; do
        case "$platform" in
            linux-x86_64) members="$APP_MEMBERS $LINUX_DESKTOP_MEMBERS"; rows=17 ;;
            darwin-arm64) members="$APP_MEMBERS $DARWIN_APP_MEMBERS"; rows=15 ;;
        esac
        write_sha256sums "$tmp/app-sums" "$platform" 1
        [ "$(wc -l <"$tmp/app-sums/SHA256SUMS")" -eq "$rows" ] || die "selftest: wrong $platform app member count"
        (cd "$tmp/app-sums" && sha256_check SHA256SUMS >/dev/null) || die "selftest: $platform app checksums failed"
        for name in $members; do
            mv "$tmp/app-sums/$name" "$tmp/app-sums/$name.held"
            rc=0; (write_sha256sums "$tmp/app-sums" "$platform" 1) >/dev/null 2>&1 || rc=$?
            [ "$rc" -ne 0 ] || die "selftest: missing $platform app member accepted: $name"
            mv "$tmp/app-sums/$name.held" "$tmp/app-sums/$name"
            write_sha256sums "$tmp/app-sums" "$platform" 1
            printf 'tamper\n' >>"$tmp/app-sums/$name"
            rc=0; (cd "$tmp/app-sums" && sha256_check SHA256SUMS >/dev/null 2>&1) || rc=$?
            [ "$rc" -ne 0 ] || die "selftest: tampered $platform app member accepted: $name"
            printf 'inert %s\n' "$name" >"$tmp/app-sums/$name"
        done
    done
    rc=0; (write_sha256sums "$tmp/app-sums" windows-x86_64 1) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: app source allowed on Windows"
    rc=0; (APP_SOURCE="$tmp/app-sums"; APP_SOURCE_SHA3=""; app_source_options) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: app source missing pin accepted"
    # Wrapper refusal propagation only, not a successful native verification.
    [ -x /usr/bin/false ] || die "selftest: executable /usr/bin/false is required"
    rc=0; (APP_VERIFIER=/usr/bin/false; verify_app_source "$tmp/app-sums" "$tmp/app-sums/z23-skycombat") \
        >/dev/null 2>"$tmp/app-verifier.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: native verifier failure ignored"
    grep -q 'app source byte/record verification refused' "$tmp/app-verifier.err" \
        || die "selftest: verifier refusal did not reach the executable"
    rc=0; (NODE_ONLY=0; APP_SOURCE=""; APP_SOURCE_SHA3=""; require_app_mode linux-x86_64) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: default POSIX release silently omitted app source"
    (NODE_ONLY=1; APP_SOURCE=""; APP_SOURCE_SHA3=""; app_source_options; require_app_mode linux-x86_64; require_app_mode windows-x86_64) \
        || die "selftest: explicit node-only compatibility refused"
    rc=0; (NODE_ONLY=0; APP_SOURCE=""; APP_SOURCE_SHA3=""; require_app_mode windows-x86_64) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: implicit Windows node-only accepted"
    rc=0; (NODE_ONLY=1; APP_SOURCE="$tmp/app-sums"; app_source_options) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: conflicting node/app modes accepted"
}

selftest_app_toolchain() {
    local tmp="$1" name rc
    mkdir -p "$tmp/kit-sums"
    cp "$tmp/app-sums/"* "$tmp/kit-sums/"
    for name in $APP_TOOLCHAIN_MEMBERS; do printf 'inert %s\n' "$name" >"$tmp/kit-sums/$name"; done
    write_sha256sums "$tmp/kit-sums" linux-x86_64 1 1
    [ "$(wc -l <"$tmp/kit-sums/SHA256SUMS")" -eq 19 ] || die "selftest: kit release must have nineteen rows"
    (cd "$tmp/kit-sums" && sha256_check SHA256SUMS >/dev/null) || die "selftest: kit checksums failed"
    for name in $APP_TOOLCHAIN_MEMBERS; do
        mv "$tmp/kit-sums/$name" "$tmp/kit-sums/$name.held"
        rc=0; (write_sha256sums "$tmp/kit-sums" linux-x86_64 1 1) >/dev/null 2>&1 || rc=$?
        [ "$rc" -ne 0 ] || die "selftest: incomplete kit packaged"
        mv "$tmp/kit-sums/$name.held" "$tmp/kit-sums/$name"
    done
    rc=0; (write_sha256sums "$tmp/kit-sums" darwin-arm64 1 1) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: unsupported kit platform accepted"
    rc=0; (write_sha256sums "$tmp/kit-sums" linux-x86_64 0 1) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: kit without app source accepted"
    rc=0; (APP_TOOLCHAIN="$tmp/kit-sums"; APP_TOOLCHAIN_SHA3=""; app_toolchain_options) >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: unpinned kit accepted"
    rc=0; (APP_VERIFIER=/usr/bin/false; verify_app_toolchain "$tmp/kit-sums") >"$tmp/kit-verify.out" 2>&1 || rc=$?
    [ "$rc" -ne 0 ] && grep -q 'byte/tree verification refused' "$tmp/kit-verify.out" \
        || die "selftest: native kit verifier refusal ignored"
    awk 'BEGIN { for (i=0; i<4097; i++) printf "x" }' >"$tmp/kit-sums/app-toolchain.json"
    rc=0; (verify_app_toolchain "$tmp/kit-sums") >"$tmp/kit-bound.out" 2>&1 || rc=$?
    [ "$rc" -ne 0 ] && grep -q 'exceeds its bounds' "$tmp/kit-bound.out" \
        || die "selftest: oversized kit descriptor accepted"
}

selftest() {
    local tmp rc name host_fixture host_platform
    local identity mismatch
    bash -n "$0" || die "selftest: bash -n refused this script"
    identity="$(printf '%064d' 1)"; mismatch="$(printf '%064d' 2)"
    docs_source_matches "$identity" "source_id=$identity" || die "selftest: matching docs source refused"
    if docs_source_matches "$identity" "source_id=$mismatch" || docs_source_matches "$identity" "" || \
       docs_source_matches "UNKNOWN" "source_id=UNKNOWN"; then die "selftest: invalid docs source admitted"; fi
    tmp="$(mktemp -d /tmp/zcl-build-release-selftest.XXXXXX)" || die "mktemp failed"
    trap 'rm -rf "$tmp"' EXIT
    printf 'int main(void) { return 0; }\n' >"$tmp/native-fixture.c"
    local host_compiler="${HOST_CC:-${CC:-cc}}"
    local -a host_argv=("$host_compiler")
    if ! command -v -- "$host_compiler" >/dev/null 2>&1; then
        [[ "$host_compiler" != *$'\n'* ]] || die "selftest: multiline host compiler command"
        read -r -a host_argv <<<"$host_compiler"
        [[ -n "${host_argv[0]:-}" ]] || die "selftest: empty host compiler command"
    fi
    "${host_argv[@]}" -o "$tmp/native-fixture" "$tmp/native-fixture.c" \
        || die "selftest: could not compile native object-format fixture"
    host_fixture="$tmp/native-fixture"
    host_platform="$(platform_of_binary "$host_fixture")" \
        || die "selftest: cannot classify native fixture $host_fixture"

    # Missing binaries refuse (subshell: die() must not kill the suite).
    mkdir -p "$tmp/empty"
    rc=0
    (NODE_ONLY=1; package_from_bin "$tmp/empty" "$tmp/out") >/dev/null 2>"$tmp/missing.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: missing-bin must exit 1, got $rc"
    grep -q 'no z23/zclassic23' "$tmp/missing.err" \
        || die "selftest: missing-bin must name the refusal"

    # The compiled host fixture reaches the missing-verifier check after format detection.
    mkdir -p "$tmp/no-verifier"
    cp -f -- "$host_fixture" "$tmp/no-verifier/z23"
    chmod 755 "$tmp/no-verifier/z23"
    rc=0
    (NODE_ONLY=1; package_from_bin "$tmp/no-verifier" "$tmp/out") \
        >/dev/null 2>"$tmp/verifier.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: missing verifier must exit 1, got $rc"
    grep -q 'no z23-package-verify' "$tmp/verifier.err" \
        || die "selftest: missing verifier must name the refusal"

    # A release without the certificate renewal worker is the exact bug this
    # task closes: a node that can obtain a certificate but ships with no
    # way to ever renew it. This refusal occurs before strip/audit work too.
    mkdir -p "$tmp/no-acme"
    cp -f -- "$host_fixture" "$tmp/no-acme/z23"
    chmod 755 "$tmp/no-acme/z23"
    cp -f -- "$host_fixture" "$tmp/no-acme/zclassic23-package-verify"
    chmod 755 "$tmp/no-acme/zclassic23-package-verify"
    rc=0
    (NODE_ONLY=1; package_from_bin "$tmp/no-acme" "$tmp/out") \
        >/dev/null 2>"$tmp/acme.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: missing z23-acme must exit 1, got $rc"
    grep -q 'no z23-acme' "$tmp/acme.err" \
        || die "selftest: missing z23-acme must name the refusal"

    # Apple Silicon is a measured runtime target. Intel Darwin remains an
    # explicit refusal until native hardware earns the same contract.
    rc=0
    platform_supported "darwin-x86_64" && rc=1
    [ "$rc" -eq 0 ] || die "selftest: platform_supported must reject darwin-x86_64"
    platform_supported "darwin-arm64" \
        || die "selftest: platform_supported must accept darwin-arm64"
    platform_supported "linux-x86_64" \
        || die "selftest: platform_supported must accept linux-x86_64"
    platform_supported "windows-x86_64" \
        || die "selftest: platform_supported must accept windows-x86_64"
    platform_refusal "darwin-x86_64" >"$tmp/darwin.err" 2>&1 || true
    grep -q 'linux-x86_64' "$tmp/darwin.err" \
        || die "selftest: platform refusal must name what IS packaged"
    grep -q 'windows-x86_64' "$tmp/darwin.err" \
        || die "selftest: platform refusal must name what IS packaged"
    grep -q 'darwin-arm64' "$tmp/darwin.err" \
        || die "selftest: platform refusal must name measured Apple Silicon support"
    grep -qi 'darwin-x86_64' "$tmp/darwin.err" \
        || die "selftest: platform refusal must name the thing refused"

    [ "$(platform_of_binary "$host_fixture")" = "$host_platform" ] \
        || die "selftest: platform_of_binary must recognise its native fixture"
    rc=0
    platform_of_binary "$SCRIPT_DIR/build_release.sh" >/dev/null 2>&1 && rc=1
    [ "$rc" -eq 0 ] \
        || die "selftest: platform_of_binary must refuse a non-object file"
    if command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        printf 'int main(void){return 0;}\n' >"$tmp/pe.c"
        if x86_64-w64-mingw32-gcc -o "$tmp/pe.exe" "$tmp/pe.c" 2>/dev/null; then
            [ "$(platform_of_binary "$tmp/pe.exe")" = "windows-x86_64" ] \
                || die "selftest: platform_of_binary must recognise an x86-64 PE"
            [ "$(platform_exe_suffix "$(platform_of_binary "$tmp/pe.exe")")" = ".exe" ] \
                || die "selftest: a windows-x86_64 release must use the .exe suffix"
        fi
    else
        say "selftest: no mingw toolchain here; PE recognition UNOBSERVED (not a pass)"
    fi
    [ -z "$(platform_exe_suffix linux-x86_64)" ] \
        || die "selftest: a linux-x86_64 release must use no suffix"

    # The member sets are the manifest contract. Assert each one exactly --
    # a set that silently grew or shrank is a SHA256SUMS that stopped being a
    # complete statement about the release directory.
    [ "$(release_binaries linux-x86_64 | tr '\n' ' ')" \
        = "z23 zclassic23 z23-package-verify zclassic23-package-verify z23-acme zclassic23-acme " ] \
        || die "selftest: the linux-x86_64 member set changed"
    [ "$(release_binaries windows-x86_64 | tr '\n' ' ')" \
        = "z23.exe zclassic23.exe z23-acme.exe zclassic23-acme.exe " ] \
        || die "selftest: the windows-x86_64 member set changed"
    [ "$(release_binaries darwin-arm64 | tr '\n' ' ')" \
        = "z23 zclassic23 z23-package-verify zclassic23-package-verify z23-acme zclassic23-acme " ] \
        || die "selftest: the darwin-arm64 member set changed"
    # Every member name must carry the platform's suffix, or SHA256SUMS names
    # files the platform cannot run.
    for name in $(release_binaries windows-x86_64); do
        case "$name" in *.exe) ;; *) die "selftest: Windows member $name lacks .exe" ;; esac
    done
    for name in $(release_binaries linux-x86_64); do
        case "$name" in *.exe) die "selftest: Linux member $name carries .exe" ;; esac
    done
    for name in $(release_binaries darwin-arm64); do
        case "$name" in *.exe) die "selftest: Darwin member $name carries .exe" ;; esac
    done

    # Seven names including AGENT_CARD.md, then sha256sum -c --strict.
    mkdir -p "$tmp/sums"
    printf 'alpha\n' >"$tmp/sums/z23"
    printf 'alpha\n' >"$tmp/sums/zclassic23"
    printf 'verifier\n' >"$tmp/sums/z23-package-verify"
    printf 'verifier\n' >"$tmp/sums/zclassic23-package-verify"
    printf 'acme\n' >"$tmp/sums/z23-acme"
    printf 'acme\n' >"$tmp/sums/zclassic23-acme"
    printf 'card\n' >"$tmp/sums/AGENT_CARD.md"
    write_sha256sums "$tmp/sums"
    [ -s "$tmp/sums/SHA256SUMS" ] || die "selftest: SHA256SUMS empty"
    [ "$(wc -l <"$tmp/sums/SHA256SUMS")" -eq 7 ] \
        || die "selftest: SHA256SUMS must name exactly seven files, not more or fewer"
    grep -q '  z23$' "$tmp/sums/SHA256SUMS" || die "selftest: SHA256SUMS missing z23"
    grep -q '  zclassic23$' "$tmp/sums/SHA256SUMS" \
        || die "selftest: SHA256SUMS missing zclassic23"
    for name in z23-package-verify zclassic23-package-verify z23-acme zclassic23-acme; do
        grep -q "  $name\$" "$tmp/sums/SHA256SUMS" \
            || die "selftest: SHA256SUMS missing $name"
    done
    grep -q '  AGENT_CARD.md$' "$tmp/sums/SHA256SUMS" \
        || die "selftest: SHA256SUMS missing AGENT_CARD.md"
    # A new-name member that is absent must refuse the manifest outright:
    # the closed set is a complete statement or it is not written.
    for name in z23-package-verify z23-acme; do
        mv -- "$tmp/sums/$name" "$tmp/sums/$name.held"
        rc=0
        (write_sha256sums "$tmp/sums") >/dev/null 2>&1 || rc=$?
        [ "$rc" -ne 0 ] || die "selftest: SHA256SUMS written despite missing $name"
        mv -- "$tmp/sums/$name.held" "$tmp/sums/$name"
    done
    write_sha256sums "$tmp/sums"
    (cd "$tmp/sums" && sha256_check SHA256SUMS >/dev/null) \
        || die "selftest: SHA256SUMS must verify the files it names"
    printf 'tamper\n' >"$tmp/sums/z23"
    rc=0
    (cd "$tmp/sums" && sha256_check SHA256SUMS >/dev/null 2>"$tmp/bad.err") || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: tampered z23 must fail SHA256SUMS"
    printf 'alpha\n' >"$tmp/sums/z23"
    (cd "$tmp/sums" && sha256_check SHA256SUMS >/dev/null) \
        || die "selftest: restored z23 must pass SHA256SUMS again"

    # AGENT_CARD.md tamper must fail --strict, and restoring the bytes must pass.
    rc=0
    (cd "$tmp/sums" && sha256_check SHA256SUMS >/dev/null 2>"$tmp/precard.err") \
        || rc=$?
    [ "$rc" -eq 0 ] || die "selftest: SHA256SUMS must pass before the card-tamper probe"
    printf 'TAMPERED-CARD-BYTES\n' >"$tmp/sums/AGENT_CARD.md"
    rc=0
    (cd "$tmp/sums" && sha256_check SHA256SUMS \
        >"$tmp/card-tamper.out" 2>"$tmp/card-tamper.err") || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: tampered AGENT_CARD.md must fail SHA256SUMS (direction 1 of 2)"
    grep -q 'AGENT_CARD.md: FAILED' "$tmp/card-tamper.out" \
        || die "selftest: SHA256SUMS failure must name AGENT_CARD.md, not just fail generically"
    printf 'card\n' >"$tmp/sums/AGENT_CARD.md"
    (cd "$tmp/sums" && sha256_check SHA256SUMS >/dev/null) \
        || die "selftest: restored AGENT_CARD.md must pass SHA256SUMS again (direction 2 of 2)"

    mkdir -p "$tmp/link"
    printf 'payload-bytes\n' >"$tmp/link/z23"
    link_or_copy "$tmp/link/z23" "$tmp/link/zclassic23"
    [ -f "$tmp/link/zclassic23" ] || die "selftest: link_or_copy produced no file"
    cmp -s "$tmp/link/z23" "$tmp/link/zclassic23" \
        || die "selftest: link_or_copy result has different bytes than the source"
    [ "$(sha256_digest "$tmp/link/z23")" \
        = "$(sha256_digest "$tmp/link/zclassic23")" ] \
        || die "selftest: link_or_copy result hashes differently than the source"
    if [ "$(file_inode "$tmp/link/z23")" = "$(file_inode "$tmp/link/zclassic23")" ]; then
        [ "$(file_nlink "$tmp/link/z23")" -ge 2 ] \
            || die "selftest: same inode but link count did not increase"
    else
        say "selftest: link_or_copy fell back to a copy on this filesystem (still correct)"
    fi
    printf 'verifier\n' >"$tmp/link/z23-package-verify"
    link_or_copy "$tmp/link/z23-package-verify" "$tmp/link/zclassic23-package-verify"
    printf 'acme\n' >"$tmp/link/z23-acme"
    link_or_copy "$tmp/link/z23-acme" "$tmp/link/zclassic23-acme"
    printf 'card\n' >"$tmp/link/AGENT_CARD.md"
    write_sha256sums "$tmp/link"
    [ "$(wc -l <"$tmp/link/SHA256SUMS")" -eq 7 ] \
        || die "selftest: hardlinked pair did not still produce a seven-line SHA256SUMS"
    (cd "$tmp/link" && sha256_check SHA256SUMS >/dev/null) \
        || die "selftest: SHA256SUMS must verify a hardlinked pair too"

    # A missing AGENT_CARD.md refuses. A present card is copied byte for byte.
    mkdir -p "$tmp/card/nocard" "$tmp/card/withcard"
    rc=0
    ( SCRIPT_DIR="$tmp/card/nocard" copy_agent_card "$tmp/card/nocard" ) \
        >/dev/null 2>"$tmp/nocard.err" || rc=$?
    [ "$rc" -ne 0 ] || die "selftest: copy_agent_card must fail when the card is absent"
    grep -q 'AGENT_CARD.md' "$tmp/nocard.err" \
        || die "selftest: missing-card refusal must name the missing file"
    [ ! -e "$tmp/card/nocard/AGENT_CARD.md" ] \
        || die "selftest: copy_agent_card invented a file that was never there"
    mkdir -p "$tmp/card/srcdir"
    printf '# card\n' >"$tmp/card/srcdir/AGENT_CARD.md"
    ( SCRIPT_DIR="$tmp/card/srcdir" copy_agent_card "$tmp/card/withcard" )
    cmp -s "$tmp/card/srcdir/AGENT_CARD.md" "$tmp/card/withcard/AGENT_CARD.md" \
        || die "selftest: copy_agent_card did not copy the real card bytes"

    # Front door: stamp a copy, never the checkout. Fixture shims only.
    [ "$(bootstrap_platforms | tr '\n' ' ')" = "linux-x86_64 " ] \
        || die "selftest: the bootstrap platform set changed"
    [ "$(bootstrap_member linux-x86_64)" = "z23-bootstrap" ] \
        || die "selftest: the Linux bootstrap member name changed"
    [ "$(bootstrap_member windows-x86_64)" = "z23-bootstrap.exe" ] \
        || die "selftest: a Windows bootstrap member would need the .exe suffix"
    [ "$(bootstrap_var_name linux-x86_64)" = "BOOT_LINUX_X86_64" ] \
        || die "selftest: the shim variable name for linux-x86_64 changed"

    # Checked-in shims claim only platforms this cutter produces, and carry the sentinel.
    local shim_platform known
    for shim_platform in $(posix_shim_platforms "$POSIX_SHIM") \
                         $(windows_shim_platforms "$WINDOWS_SHIM"); do
        known=0
        for name in $(bootstrap_platforms); do
            [ "$name" = "$shim_platform" ] && known=1
        done
        [ "$known" -eq 1 ] \
            || die "selftest: a shim publishes $shim_platform, which no bootstrap is produced for"
    done

    mkdir -p "$tmp/fd/bin"
    cp -f -- "$host_fixture" "$tmp/fd/bin/z23-bootstrap"
    chmod 755 "$tmp/fd/bin/z23-bootstrap"

    # Missing bootstrap: refuse by name, before anything is written.
    mkdir -p "$tmp/fd/emptybin"
    rc=0
    (package_front_door "$tmp/fd/emptybin" "$tmp/fd/out-missing") \
        >/dev/null 2>"$tmp/fd-missing.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: a missing bootstrap must exit 1, got $rc"
    grep -q 'no z23-bootstrap in' "$tmp/fd-missing.err" \
        || die "selftest: the missing-bootstrap refusal must name the member"

    if [ "$host_platform" = "linux-x86_64" ]; then
    # The happy path, over fixture shims.
    mkdir -p "$tmp/fd/shims"
    cp -f -- "$POSIX_SHIM" "$tmp/fd/shims/install.sh"
    cp -f -- "$WINDOWS_SHIM" "$tmp/fd/shims/install.ps1"
    ( POSIX_SHIM="$tmp/fd/shims/install.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out" ) >/dev/null 2>&1 \
        || die "selftest: the front-door stage refused a complete input"
    [ -f "$tmp/fd/out/bootstrap/linux-x86_64/z23-bootstrap" ] \
        || die "selftest: no bootstrap was packaged at bootstrap/<triple>/"
    (cd "$tmp/fd/out/bootstrap/linux-x86_64" && sha256_check SHA256SUMS >/dev/null) \
        || die "selftest: the packaged bootstrap does not match its own manifest"
    local cut_sha
    cut_sha="$(sha256_digest "$tmp/fd/out/bootstrap/linux-x86_64/z23-bootstrap")"
    grep -q "^BOOT_LINUX_X86_64=$cut_sha\$" "$tmp/fd/out/install.sh" \
        || die "selftest: the cut shim does not name the bytes that were packaged"
    if grep -q '^BOOT_LINUX_X86_64="\$BOOT_ZERO"$' "$tmp/fd/out/install.sh"; then
        die "selftest: the cut shim still carries the sentinel"
    fi
    sh -n "$tmp/fd/out/install.sh" \
        || die "selftest: the cut shim is not valid POSIX sh"
    cmp -s "$POSIX_SHIM" "$tmp/fd/shims/install.sh" \
        || die "selftest: the front-door stage modified the shim it read"
    cmp -s "$WINDOWS_SHIM" "$tmp/fd/shims/install.ps1" \
        || die "selftest: the front-door stage modified the PowerShell shim it read"
    grep -q '^BOOT_LINUX_X86_64="\$BOOT_ZERO"$' "$POSIX_SHIM" \
        || die "selftest: the checked-in shim no longer carries the sentinel"
    cmp -s "$REPO_ROOT/tools/scripts/install_z23.sh" "$tmp/fd/out/install_z23.sh" \
        || die "selftest: staged install_z23.sh does not match the checkout pin"
    # public_install_relpath: /install_z23.sh, /bootstrap/<platform>/..., /release/<platform>/...
    [ -f "$tmp/fd/out/install_z23.sh" ] \
        && [ -f "$tmp/fd/out/bootstrap/linux-x86_64/z23-bootstrap" ] \
        || die "selftest: staged tree misses install_z23.sh or bootstrap/<platform>/"
    mkdir -p "$tmp/fd/rel/linux-x86_64"
    cp -f -- "$tmp/sums/SHA256SUMS" "$tmp/sums/AGENT_CARD.md" \
        "$tmp/sums/z23" "$tmp/sums/zclassic23" \
        "$tmp/sums/z23-package-verify" "$tmp/sums/zclassic23-package-verify" \
        "$tmp/sums/z23-acme" "$tmp/sums/zclassic23-acme" \
        "$tmp/fd/rel/linux-x86_64/"
    ( POSIX_SHIM="$tmp/fd/shims/install.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-full" "$tmp/fd/rel/linux-x86_64" ) \
        >"$tmp/fd/full.out" 2>"$tmp/fd/full.err" \
        || die "selftest: front-door release staging refused a verified payload"
    [ -f "$tmp/fd/out-full/release/linux-x86_64/SHA256SUMS" ] \
        && [ -f "$tmp/fd/out-full/release/linux-x86_64/AGENT_CARD.md" ] \
        && [ -f "$tmp/fd/out-full/install_z23.sh" ] \
        && [ -f "$tmp/fd/out-full/bootstrap/linux-x86_64/z23-bootstrap" ] \
        || die "selftest: staged public-install paths do not match the server"
    (cd "$tmp/fd/out-full/release/linux-x86_64" && sha256_check SHA256SUMS >/dev/null) \
        || die "selftest: staged release failed strict SHA256SUMS"
    grep -q '^build_release: front-door verify: manifest_sha256=[0-9a-f]\{64\}$' "$tmp/fd/full.err" \
        || die "selftest: summary omitted manifest_sha256"
    grep -q '^build_release: front-door verify: installer_sha256=[0-9a-f]\{64\}$' "$tmp/fd/full.err" \
        || die "selftest: summary omitted installer_sha256"
    grep -q '^build_release: front-door verify: bootstrap_sha256=[0-9a-f]\{64\}$' "$tmp/fd/full.err" \
        || die "selftest: summary omitted bootstrap_sha256"
    grep -q 'staged_release=' "$tmp/fd/full.err" \
        && grep -q 'staged_installer=' "$tmp/fd/full.err" \
        && grep -q 'staged_bootstrap=' "$tmp/fd/full.err" \
        || die "selftest: summary omitted a staged path"
    printf 'tamper\n' >>"$tmp/fd/rel/linux-x86_64/z23"
    rc=0
    ( POSIX_SHIM="$tmp/fd/shims/install.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-tamper" "$tmp/fd/rel/linux-x86_64" ) \
        >/dev/null 2>"$tmp/fd/tamper.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: a tampered release payload was staged"
    grep -q 'sha256sum -c --strict SHA256SUMS' "$tmp/fd/tamper.err" \
        || die "selftest: tampered release refusal must name the strict check"
    rc=0
    ( INSTALLER_SHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
      POSIX_SHIM="$tmp/fd/shims/install.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-pin" ) \
        >/dev/null 2>"$tmp/fd/pin.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: a wrong installer pin was accepted"
    grep -q 'does not match --installer-sha256' "$tmp/fd/pin.err" \
        || die "selftest: installer pin refusal must name the pin"
    ln -s "$tmp" "$tmp/fd/out-sym"
    rc=0
    ( POSIX_SHIM="$tmp/fd/shims/install.sh" WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-sym" ) >/dev/null 2>"$tmp/fd/sym.err" || rc=$?
    [ "$rc" -eq 1 ] && grep -q symlink "$tmp/fd/sym.err" \
        || die "selftest: a symlink --out was accepted"

    # A claimed platform with no bootstrap refuses. A name with nothing behind it is a 404.
    sed 's|^PUBLISHED_PLATFORMS=.*$|PUBLISHED_PLATFORMS=" linux-x86_64 darwin-aarch64 "|' \
        "$POSIX_SHIM" >"$tmp/fd/shims/claims-more.sh"
    rc=0
    ( POSIX_SHIM="$tmp/fd/shims/claims-more.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-overclaim" ) \
        >/dev/null 2>"$tmp/fd-overclaim.err" || rc=$?
    [ "$rc" -eq 1 ] \
        || die "selftest: a shim claiming an unproduced platform must refuse (rc=$rc)"
    grep -q 'install.sh publishes darwin-aarch64' "$tmp/fd-overclaim.err" \
        || die "selftest: the over-claim refusal must name the platform"

    sed '/^BOOT_LINUX_X86_64=/d' "$POSIX_SHIM" >"$tmp/fd/shims/no-row.sh"
    rc=0
    ( POSIX_SHIM="$tmp/fd/shims/no-row.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/install.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-norow" ) \
        >/dev/null 2>"$tmp/fd-norow.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: a claimed platform with no digest row must refuse"
    grep -q 'has no BOOT_LINUX_X86_64= row' "$tmp/fd-norow.err" \
        || die "selftest: the missing-row refusal must name the row"

    local zero_sha row
    zero_sha="$(printf '0%.0s' $(seq 64))"
    row="\$BootPins = @{\\n    'windows-x86_64' = '$zero_sha'\\n}"
    sed "s|^[\$]BootPins = @{}\$|$row|" "$WINDOWS_SHIM" \
        >"$tmp/fd/shims/win-row.ps1"
    [ "$(windows_shim_platforms "$tmp/fd/shims/win-row.ps1")" = "windows-x86_64" ] \
        || die "selftest: a \$BootPins row must be read back as a claimed platform"
    [ -z "$(windows_shim_platforms "$WINDOWS_SHIM")" ] \
        || die "selftest: the checked-in PowerShell shim must claim no platform"
    rc=0
    ( POSIX_SHIM="$tmp/fd/shims/install.sh" \
      WINDOWS_SHIM="$tmp/fd/shims/win-row.ps1" \
      package_front_door "$tmp/fd/bin" "$tmp/fd/out-win" ) \
        >/dev/null 2>"$tmp/fd-win.err" || rc=$?
    [ "$rc" -eq 1 ] \
        || die "selftest: a Windows row with no Windows bootstrap must refuse (rc=$rc)"
    grep -q 'install.ps1 publishes windows-x86_64' "$tmp/fd-win.err" \
        || die "selftest: the Windows over-claim refusal must name the platform"
    else
        say "selftest: Linux bootstrap cut is not eligible on $host_platform (runtime checks passed)"
    fi

    selftest_app_source "$tmp"
    selftest_app_toolchain "$tmp"
    rc=0
    ("$0" --release-src "") >/dev/null 2>"$tmp/empty-src.err" || rc=$?
    [ "$rc" -eq 1 ] && grep -q -- '--release-src is empty' "$tmp/empty-src.err" \
        || die "selftest: empty --release-src was not refused"
    say "selftest PASS"
    trap - EXIT
    rm -rf "$tmp"
}

BIN_DIR="$REPO_ROOT/build/bin"
OUT_DIR=""
WANT_PLATFORM=""
FRONT_DOOR=0

while [ $# -gt 0 ]; do
    case "$1" in
        --selftest) selftest; exit 0 ;;
        --front-door) FRONT_DOOR=1; shift ;;
        --release-src)
            [ $# -ge 2 ] || die "--release-src needs a directory"
            [ -n "$2" ] || die "--release-src is empty"
            RELEASE_SRC="$2"; shift 2 ;;
        --installer-sha256)
            [ $# -ge 2 ] || die "--installer-sha256 needs a digest"
            INSTALLER_SHA256="$2"
            hex64 "$INSTALLER_SHA256" || die "--installer-sha256 must be 64 lowercase hex"
            shift 2
            ;;
        --node-only) NODE_ONLY=1; shift ;;
        # Queries, so a gate can ask this script what it produces instead of
        # keeping a second copy of the answer.
        --print-runtime-platforms) runtime_platforms; exit 0 ;;
        --print-bootstrap-platforms) bootstrap_platforms; exit 0 ;;
        --bin) [ $# -ge 2 ] || die "--bin needs a directory"; BIN_DIR="$2"; shift 2 ;;
        --out) [ $# -ge 2 ] || die "--out needs a directory"; OUT_DIR="$2"; shift 2 ;;
        --app-source) [ $# -ge 2 ] || die "--app-source needs a directory"; APP_SOURCE="$2"; shift 2 ;;
        --tasks-share) [ $# -ge 2 ] || die "--tasks-share needs a file"; TASKS_SHARE="$2"; shift 2 ;; --tasks-share-sha256) [ $# -ge 2 ] || die "--tasks-share-sha256 needs a digest"; TASKS_SHARE_SHA256="$2"; shift 2 ;;
        --app-source-sha3) [ $# -ge 2 ] || die "--app-source-sha3 needs a digest"; APP_SOURCE_SHA3="$2"; shift 2 ;;
        --app-toolchain) [ $# -ge 2 ] || die "--app-toolchain needs a directory"; APP_TOOLCHAIN="$2"; shift 2 ;;
        --app-toolchain-sha3) [ $# -ge 2 ] || die "--app-toolchain-sha3 needs a digest"; APP_TOOLCHAIN_SHA3="$2"; shift 2 ;;
        --app-verifier) [ $# -ge 2 ] || die "--app-verifier needs a host executable"; APP_VERIFIER="$2"; shift 2 ;;
        --platform)
            [ $# -ge 2 ] || die "--platform needs a name"
            WANT_PLATFORM="$2"
            platform_supported "$WANT_PLATFORM" \
                || { platform_refusal "$WANT_PLATFORM"; exit 1; }
            shift 2
            ;;
        -h|--help)
            sed -n '2,51p' "$0"
            exit 0
            ;;
        *) die "unknown argument: $1" ;;
    esac
done

app_source_options
app_toolchain_options

if [ "$FRONT_DOOR" -eq 1 ]; then
    [ -z "$WANT_PLATFORM" ] \
        || die "--front-door packages every platform with a bootstrap; --platform selects nothing"
    [ -n "$OUT_DIR" ] || OUT_DIR="$REPO_ROOT/build/release/front-door"
    assert_no_docker
    package_front_door "$BIN_DIR" "$OUT_DIR" "$RELEASE_SRC"
    exit 0
fi
[ -z "$RELEASE_SRC" ] && [ -z "$INSTALLER_SHA256" ] \
    || die "--release-src and --installer-sha256 require --front-door"

if [ -z "$OUT_DIR" ]; then
    default_platform="$WANT_PLATFORM"
    if [ -z "$default_platform" ]; then
        for candidate in z23 z23.exe zclassic23 zclassic23.exe; do
            [ -f "$BIN_DIR/$candidate" ] || continue
            default_platform="$(platform_of_binary "$BIN_DIR/$candidate")" \
                || default_platform=""
            [ -n "$default_platform" ] && break
        done
    fi
    [ -n "$default_platform" ] \
        || die "cannot tell what platform $BIN_DIR holds — pass --platform or --out"
    OUT_DIR="$REPO_ROOT/build/release/z23-$default_platform"
fi

assert_no_docker
package_from_bin "$BIN_DIR" "$OUT_DIR" "$WANT_PLATFORM"
