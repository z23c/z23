#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton - Apache License 2.0
# Prove offline vendor mode refuses a cache miss before invoking a downloader.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/zcl-vendor-offline-selftest.XXXXXX")"
# The native child changes directory before invoking the vendor script. Use
# the same physical spelling for compiler paths and the resulting checkout.
SANDBOX="$(cd "$SANDBOX" && pwd -P)"
real_make="$(command -v make)"
bg_pids=()
bg_names=()

stop_bg_tasks()
{
    local p live=0
    [ "${#bg_pids[@]}" -gt 0 ] || return 0
    for p in "${bg_pids[@]}"; do kill -TERM -- "-$p" 2>/dev/null || :; done
    for _ in {1..150}; do
        live=0
        for p in "${bg_pids[@]}"; do kill -0 -- "-$p" 2>/dev/null && live=1; done
        [ "$live" -eq 0 ] && break
        sleep 0.02
    done
    for p in "${bg_pids[@]}"; do kill -0 -- "-$p" 2>/dev/null && kill -KILL -- "-$p" 2>/dev/null || :; done
    for _ in {1..50}; do
        live=0
        for p in "${bg_pids[@]}"; do kill -0 -- "-$p" 2>/dev/null && live=1; done
        [ "$live" -eq 0 ] && break
        sleep 0.01
    done
    if [ "$live" -ne 0 ]; then
        printf 'build_vendor_offline_selftest: background group remained active; preserving %s\n' "$SANDBOX" >&2
        return 1
    fi
    wait "${bg_pids[@]}" 2>/dev/null || :
}
wait_bg_tasks()
{
    local first="${1:-0}" i log status failed_name=
    for ((i = first; i < ${#bg_pids[@]}; i++)); do
        status=0
        wait "${bg_pids[$i]}" || status=$?
        log="$SANDBOX/${bg_names[$i]}.log"
        [ ! -s "$log" ] || cat "$log"
        [ "$status" -eq 0 ] || [ -n "$failed_name" ] || failed_name="${bg_names[$i]}"
    done
    bg_pids=("${bg_pids[@]:0:first}")
    bg_names=("${bg_names[@]:0:first}")
    [ -z "$failed_name" ] || fail "parallel selftest group failed: $failed_name"
}
cleanup()
{
    status=$?
    trap - EXIT HUP INT TERM
    if stop_bg_tasks; then
        rm -rf "$SANDBOX"
    else
        [ "$status" -ne 0 ] || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# A populated shared vendor archive cache would satisfy the archive these cases
# delete. Every case below sees an empty private one unless it opts in.
export VENDOR_ARCHIVE_CACHE="$SANDBOX/vendor-archive-cache"
mkdir -p "$VENDOR_ARCHIVE_CACHE"

fail()
{
    printf 'build_vendor_offline_selftest: FAIL: %s\n' "$*" >&2
    exit 1
}

start_bg_task()
{
    local name="$1"
    shift
    set -m
    "$@" >"$SANDBOX/$name.log" 2>&1 &
    bg_pids+=("$!")
    set +m
    bg_names+=("$name")
}

start_bg_case()
{
    local name="$1" fn="$2" work="$SANDBOX/w-$1"
    shift 2
    mkdir -p "$work/archive-cache"
    cp -R -P "$SANDBOX/bin" "$SANDBOX/build" "$SANDBOX/platform" "$SANDBOX/tools" "$SANDBOX/vendor" "$work/"
    : > "$work/vendor-key.trace"
    PATH="$SANDBOX/bin:$PATH" \
        VENDOR_ARCHIVE_CACHE="$work/archive-cache" \
        VENDOR_LOCK_KEY_TRACE="$work/vendor-key.trace" \
        start_bg_task "$name" "$fn" "$work" "$@"
}

start_bg_task vendor-lock-selftest bash "$ROOT/tools/scripts/vendor_lock_selftest.sh"

mkdir -p "$SANDBOX/tools/scripts" "$SANDBOX/tools/dev" "$SANDBOX/vendor/.cache" \
    "$SANDBOX/vendor/lib" "$SANDBOX/vendor/include" "$SANDBOX/bin" "$SANDBOX/compiler-id-cache"
# Preserve this Bash and GNU identity utilities without exposing host compilers.
[ -x "$BASH" ] || fail 'the active Bash executable is unavailable'
ln -s "$BASH" "$SANDBOX/bin/bash"
for tool in sha256sum readlink sort find xargs; do
    selected="$(command -v "$tool")" || fail "required identity tool not found: $tool"
    case "$selected" in /*) ;; *) fail "identity tool is not an absolute path: $tool" ;; esac
    ln -s "$selected" "$SANDBOX/bin/$tool"
done
cp "$ROOT/tools/scripts/build_vendor.sh" \
    "$ROOT/tools/scripts/vendor_provenance_lib.sh" \
    "$ROOT/tools/scripts/source_identity_lib.sh" "$SANDBOX/tools/scripts/"
for dependency in platform/modules/platform/src/clock.c platform/modules/platform/include/platform/clock.h \
    platform/modules/util/include/util/log_macros.h platform/modules/base/include/base/log_macros.h \
    platform/modules/base/include/base/format_attribute.h platform/modules/base/include/base/log_level.h \
    platform/modules/platform/src/private_acl_internal.c platform/modules/platform/src/private_acl_internal.h \
    platform/modules/base/src/safe_alloc.c platform/modules/base/include/base/safe_alloc.h; do
    mkdir -p "$SANDBOX/$(dirname "$dependency")"; cp "$ROOT/$dependency" "$SANDBOX/$dependency"
done
cp "$ROOT/tools/vendor_lock.c" "$SANDBOX/tools/"
cp "$ROOT/tools/dev/build-epoch-key.sh" "$SANDBOX/tools/dev/build-epoch-key-real.sh"
export VENDOR_LOCK_KEY_TRACE="$SANDBOX/vendor-key.trace" VENDOR_CID_CACHE="$SANDBOX/compiler-id-cache"
cat > "$SANDBOX/tools/dev/build-epoch-key.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "${1:-}" >> "$VENDOR_LOCK_KEY_TRACE"
if [ "${1:-}" = compiler-id ] && [ "$#" -eq 4 ] && [ -n "${VENDOR_CID_CACHE:-}" ]; then
    cid_resolve() {
        local r=""
        case "$1" in *[[:space:]]*) return 1 ;; /*) r="$1" ;; */*) [ -f "$2/$1" ] && r="$2/$1" || r="$1" ;; *) r="$(command -v -- "$1" 2>/dev/null || true)" ;; esac
        [ -f "$r" ] && printf '%s' "$r"
    }
    if ! compgen -e CCACHE_ >/dev/null && ! compgen -e SCCACHE_ >/dev/null &&
        cc_r="$(cid_resolve "$2" "$4")" && cxx_r="$(cid_resolve "$3" "$4")" &&
        cc_p="$(readlink -f -- "$cc_r" 2>/dev/null)" && cxx_p="$(readlink -f -- "$cxx_r" 2>/dev/null)" &&
        [[ "$2:$3:$cc_p:$cxx_p" != *ccache* && "$2:$3:$cc_p:$cxx_p" != *sccache* ]] &&
        exe_sha="$(sha256sum -- "$cc_r" "$cxx_r" 2>/dev/null)" &&
        exe_1="${exe_sha%%$'\n'*}" && exe_2="${exe_sha#*$'\n'}" &&
        [[ "$exe_1" != "$exe_sha" && "$exe_2" != *$'\n'* && "${exe_1%%[[:space:]]*}" =~ ^[0-9a-f]{64}$ && "${exe_2%%[[:space:]]*}" =~ ^[0-9a-f]{64}$ ]] &&
        cid_raw="$(printf '%s\0' "$2" "$3" "$cc_p" "$cxx_p" "$exe_sha" "${PATH+S:$PATH}" "${HOME+S:$HOME}" \
            "${CPATH+S:$CPATH}" "${C_INCLUDE_PATH+S:$C_INCLUDE_PATH}" "${CPLUS_INCLUDE_PATH+S:$CPLUS_INCLUDE_PATH}" \
            "${COMPILER_PATH+S:$COMPILER_PATH}" "${GCC_EXEC_PREFIX+S:$GCC_EXEC_PREFIX}" "${LIBRARY_PATH+S:$LIBRARY_PATH}" \
            "${SDKROOT+S:$SDKROOT}" "${LD_LIBRARY_PATH+S:$LD_LIBRARY_PATH}" "${SOURCE_DATE_EPOCH+S:$SOURCE_DATE_EPOCH}" | sha256sum)"; then
        cid_key="${cid_raw%%[[:space:]]*}"
        if [[ "$cid_key" =~ ^[0-9a-f]{64}$ ]]; then
            mkdir -p "$VENDOR_CID_CACHE"; cid_cache="$VENDOR_CID_CACHE/$cid_key"
            [ ! -s "$cid_cache" ] || exec cat "$cid_cache"
            tries=0
            while ! mkdir "$cid_cache.l" 2>/dev/null; do
                [ ! -s "$cid_cache" ] || exec cat "$cid_cache"
                tries=$((tries + 1)); [ "$tries" -lt 100 ] || exec "${0%/*}/build-epoch-key-real.sh" "$@"; sleep 0.05
            done
            trap 'rmdir "$cid_cache.l" 2>/dev/null || :' EXIT
            if [ ! -s "$cid_cache" ]; then
                temporary="$cid_cache.$$"
                "${0%/*}/build-epoch-key-real.sh" "$@" > "$temporary" && mv -f "$temporary" "$cid_cache" || { rc=$?; rm -f "$temporary"; exit "$rc"; }
            fi
            rmdir "$cid_cache.l" 2>/dev/null || :; trap - EXIT; exec cat "$cid_cache"
        fi
    fi
fi
exec "${0%/*}/build-epoch-key-real.sh" "$@"
EOF
: > "$VENDOR_LOCK_KEY_TRACE"
for tool in curl wget; do
    printf '%s\n' '#!/usr/bin/env bash' \
        'printf "%s\\n" "$0 $*" >>"$DOWNLOADER_CONTACT_LOG"' \
        'exit 97' > "$SANDBOX/bin/$tool"
    chmod +x "$SANDBOX/bin/$tool"
done

contact_log="$SANDBOX/downloader-contact.log"
: > "$contact_log"
if output="$(cd "$SANDBOX" && \
        DOWNLOADER_CONTACT_LOG="$contact_log" \
        PATH="$SANDBOX/bin:$PATH" ZCL_VENDOR_OFFLINE=1 \
        tools/scripts/build_vendor.sh libz.a 2>&1)"; then
    fail 'missing archive unexpectedly built in offline mode'
fi
[[ "$output" == *'offline cache miss or checksum failure: zlib-1.3.1.tar.gz'* ]] ||
    fail 'cache-miss refusal did not name the missing pinned archive'
[ ! -s "$contact_log" ] || fail 'offline mode invoked a downloader'
[[ "$(awk '{ n++ } END { print n + 0 }' "$VENDOR_LOCK_KEY_TRACE")" == 1 ]] ||
    fail 'lock handoff repeated compiler identity derivation'

fixture_host_cc="${HOSTCC:-${HOST_CC:-cc}}"
case "$(uname -s 2>/dev/null)" in
    MSYS*|MINGW*|CYGWIN*) fixture_host_cc="${HOSTCC:-${HOST_CC:-${ZCL_BOOTSTRAP_CC:-/usr/bin/cc}}}" ;;
esac
[[ "$fixture_host_cc" =~ ^[A-Za-z0-9_./:+,=%-]+([[:space:]]+[A-Za-z0-9_./:+,=%-]+)*$ ]] ||
    fail 'fixture HOSTCC contains unsupported shell syntax'
read -r -a fixture_host_argv <<<"$fixture_host_cc"
case "${fixture_host_argv[0]}" in
    /*) ;;
    */*) fixture_host_argv[0]="$ROOT/${fixture_host_argv[0]}" ;;
    *) fixture_host_argv[0]="$(command -v -- "${fixture_host_argv[0]}")" ||
           fail 'fixture host compiler unavailable' ;;
esac
[[ "${fixture_host_argv[0]}" == /* && -f "${fixture_host_argv[0]}" &&
   -x "${fixture_host_argv[0]}" ]] || fail 'fixture host compiler unavailable'
{
    printf '%s\n' '#!/usr/bin/env bash'
    printf 'exec'
    printf ' %q' "${fixture_host_argv[@]}"
    printf ' "$@"\n'
} > "$SANDBOX/tools/native-cc"
chmod +x "$SANDBOX/tools/native-cc"
fixture_machine="$("${fixture_host_argv[@]}" -dumpmachine)"
ln -s "$(command -v ar)" "$SANDBOX/bin/$fixture_machine-ar"

{
    printf 'HOST_CC ?= cc\nvendor-ready:\n'
    sed -n '/^vendor-ready: /{n;p;}' "$ROOT/Makefile"
} > "$SANDBOX/host-selector.mk"
mkdir -p "$SANDBOX/env-check/tools/scripts"
cp "$SANDBOX/host-selector.mk" "$SANDBOX/env-check/Makefile"
printf '%s\n' '#!/bin/sh' 'test "${HOST_CC+x}" != x' > "$SANDBOX/env-check/tools/scripts/build_vendor.sh"
chmod +x "$SANDBOX/env-check/tools/scripts/build_vendor.sh"
(cd "$SANDBOX/env-check" && env -u HOST_CC -u HOSTCC make vendor-ready) ||
    fail 'implicit Make HOST_CC default was exported to the vendor script'

case_compiler_selftest()
{
    local w="$1"
    "${HOST_CC:-cc}" -std=c23 -Wall -Wextra -Werror -pedantic \
        "$ROOT/tools/dev/vendor_compiler_selftest.c" -o "$w/vendor-compiler-selftest"
    # The external compiler fixture stays outside its synthetic HOME and runs uncached.
    mkdir -p "$w/fixture-home"
    env -u VENDOR_CID_CACHE HOME="$w/fixture-home" TMPDIR="$SANDBOX" "$w/vendor-compiler-selftest" "$w" "$fixture_machine"
}

case_host_selector()
{
    local w="$1" mode="$2" output
    cp "$SANDBOX/host-selector.mk" "$w/host-selector.mk"
    printf '%s\n' '#!/bin/sh' 'exit 97' > "$w/bin/cc"
    chmod +x "$w/bin/cc"
    if [ "$mode" = cross ]; then
        printf '%s\n' '#!/bin/sh' '[ "$1" = -dumpmachine ] && { echo aarch64-apple-darwin; exit 0; }' \
            'exec "$(dirname "$0")/native-cc" "$@"' > "$w/tools/target-cc"
        chmod +x "$w/tools/target-cc"
        ln -s "$(command -v ar)" "$w/bin/aarch64-apple-darwin-ar"
        if output="$(cd "$w" && env -u HOSTCC PATH="$w/bin:$PATH" \
            VENDOR_CC="$w/tools/target-cc" VENDOR_AR=aarch64-apple-darwin-ar ZCL_VENDOR_OFFLINE=1 \
            make -f host-selector.mk HOST_CC="$w/tools/native-cc" \
            ZCL_CROSS_TRIPLE=aarch64-apple-darwin vendor-ready 2>&1)"; then
            printf 'cross compiler fixture unexpectedly built missing archive\n' >&2; return 1
        fi
    elif [ "$mode" = override ]; then
        if output="$(cd "$w" && HOSTCC="$w/tools/native-cc" PATH="$w/bin:$PATH" \
            VENDOR_CC="$w/tools/native-cc" VENDOR_AR="$fixture_machine-ar" ZCL_VENDOR_OFFLINE=1 \
            make -f host-selector.mk HOST_CC=cc vendor-ready 2>&1)"; then
            printf 'host override fixture unexpectedly built missing archive\n' >&2; return 1
        fi
    else
        if output="$(cd "$w" && env -u HOSTCC PATH="$w/bin:$PATH" \
            VENDOR_CC="$w/tools/native-cc" VENDOR_AR="$fixture_machine-ar" ZCL_VENDOR_OFFLINE=1 \
            make -f host-selector.mk HOST_CC="$w/tools/native-cc" vendor-ready 2>&1)"; then
            printf 'host compiler fixture unexpectedly built missing archive\n' >&2; return 1
        fi
    fi
    [[ "$output" == *'vendor/tor_stub.c missing (tracked source expected)'* ]] ||
        { printf 'host-selector (%s) failed: %s\n' "$mode" "$output" >&2; return 1; }
}

# Run each fixture in its own job-control process group so orphaned workers
# remain observable after the driver exits, without inspecting other processes.
run_failed_vendor_group() (
    set -m || return 1
    [[ $- == *m* ]] || return 1
    local w="$1" workers="$2" log="$3" driver= status=0
    cd "$w" || return 1
    trap 'exit 143' HUP INT TERM
    trap 'if [ -n "$driver" ] && kill -0 -- "-$driver" 2>/dev/null; then
        kill -KILL -- "-$driver" 2>/dev/null || :
        for _ in {1..100}; do
            kill -0 -- "-$driver" 2>/dev/null || break
            sleep 0.01
        done
        if kill -0 -- "-$driver" 2>/dev/null; then
            echo "fixture worker group did not terminate" >&2
            exit 1
        fi
    fi' EXIT
    VENDOR_FORCE=1 ZCL_VENDOR_OFFLINE=1 VENDOR_MAX_PARALLEL="$workers" \
        "$w/tools/scripts/build_vendor.sh" libcrypto.a libevent.a libz.a \
        >"$log" 2>&1 &
    driver=$!
    wait "$driver" || status=$?
    if kill -0 -- "-$driver" 2>/dev/null; then
        printf '%s\n' "vendor worker remained active after failure" >&2
        return 1
    fi
    driver=
    [ "$status" -ne 0 ]
)

case_failed_group()
{
    local w="$1" mode="$2" workers="$3" log="$1/$2-failure.log"
    rm -rf "$w/vendor/.cache" "$VENDOR_ARCHIVE_CACHE"
    mkdir -p "$w/vendor/.cache" "$VENDOR_ARCHIVE_CACHE"
    run_failed_vendor_group "$w" "$workers" "$log" ||
        { printf 'offline %s driver succeeded or left a worker active\n' "$mode" >&2; return 1; }
    grep -q 'offline cache miss or checksum failure: openssl' "$log" ||
        { printf '%s driver did not report the OpenSSL cache miss\n' "$mode" >&2; return 1; }
    ! grep -q 'libevent 2.1.12' "$log" ||
        { printf '%s libevent started after its OpenSSL dependency failed\n' "$mode" >&2; return 1; }
}

case_failcc_tor_stub()
{
    local w="$1" good before bad
    cp "$ROOT/vendor/tor_stub.c" "$w/vendor/"
    printf '%s\n' '#!/usr/bin/env bash' 'case " $* " in *" -c "*) echo "stub-cc: boom" >&2; exit 1;; esac' 'exec cc "$@"' > "$w/bin/failcc"
    chmod +x "$w/bin/failcc"
    good="$(cd "$w" && env VENDOR_FORCE=1 tools/scripts/build_vendor.sh libtor_stub.a 2>&1)" &&
        [[ "$good" == *'built   libtor_stub.a'* ]] ||
        { printf 'host tor_stub build failed\n' >&2; return 1; }
    before="$(cksum "$w/vendor/lib/.provenance/libtor_stub.a.stamp" "$w/vendor/lib/libtor_stub.a")"
    if bad="$(cd "$w" && env VENDOR_FORCE=1 VENDOR_CC="$w/bin/failcc" tools/scripts/build_vendor.sh libtor_stub.a 2>&1)"; then
        printf 'failing compiler exited 0\n' >&2; return 1
    fi
    [[ "$bad" == *'stub-cc: boom'* && "$bad" == *'FAILED build_tor_stub libtor_stub.a'* && "$bad" == *'full log: '*'log.build_tor_stub'* && "$bad" == *'step failed: '* && "$bad" != *'built   libtor_stub.a'* && "$(cksum "$w/vendor/lib/.provenance/libtor_stub.a.stamp" "$w/vendor/lib/libtor_stub.a")" == "$before" ]] ||
        { printf 'failed build printed built, hid the step error, or touched archive/stamp\n' >&2; return 1; }
}

case_read_only_vendor() (
    cd "$1" || exit 1
    export ZCL_VENDOR_OFFLINE=1
    # This case inherited a copy of the initial cache-miss fixture's lock.
    rm -f vendor/.build.lock || exit 1
    cp "$ROOT/vendor/tor_stub.c" vendor/ || exit 1
    VENDOR_LOCK_DIR="$1/bootstrap.lock" VENDOR_FORCE=1 \
        tools/scripts/build_vendor.sh libtor_stub.a || exit 1
    rm -rf vendor/.build || exit 1
    trap 'chmod -R u+w vendor' EXIT

    archive=vendor/lib/libtor_stub.a
    for state in current tampered missing; do
        case "$state" in
            tampered)
                chmod u+w "$archive" && printf x >>"$archive" || exit 1 ;;
            missing)
                chmod u+w vendor/lib && rm -f "$archive" || exit 1 ;;
        esac
        chmod -R a-w vendor || exit 1
        for mode in build verify; do
            args=(libtor_stub.a)
            [[ "$mode" != verify ]] || args=(--check-provenance "${args[@]}")
            if tools/scripts/build_vendor.sh "${args[@]}"; then
                [[ "$state" == current ]] || exit 1
            else
                [[ "$state" != current ]] || exit 1
            fi
            [[ ! -e vendor/.build && ! -e vendor/.build.lock ]] || exit 1
        done
    done
    printf '%s\n' 'read_only_vendor: PASS current_verified=true tampered_refused=true missing_refused=true'
)

# Build, restore and corrupt an offline archive bundle in a private cache.
case_zlib_cache()
{
    local w="$1" output bundle
    cd "$w"
    export DOWNLOADER_CONTACT_LOG="$w/contact.log"
    : > "$DOWNLOADER_CONTACT_LOG"
    cp "$zlib_tarball" vendor/.cache/
    PATH="$w/bin:$PATH" ZCL_VENDOR_OFFLINE=1 \
        tools/scripts/build_vendor.sh libz.a >/dev/null 2>&1 ||
        fail 'offline build from the cached tarball failed'
    [ -n "$(find "$VENDOR_ARCHIVE_CACHE/zlib" -name bundle.tar 2>/dev/null)" ] ||
        fail 'a verified build did not populate the archive cache'
    rm -rf vendor/lib/libz.a vendor/lib/.provenance \
        vendor/.cache/zlib-1.3.1.tar.gz vendor/include/zlib.h
    output="$(PATH="$w/bin:$PATH" ZCL_VENDOR_OFFLINE=1 \
        tools/scripts/build_vendor.sh libz.a 2>&1)" ||
        fail 'populated cache did not restore in offline mode'
    [[ "$output" == *'restored libz.a (vendor archive cache)'* ]] ||
        fail 'offline restore was not served from the archive cache'
    [ -f vendor/lib/libz.a ] || fail 'restore left no archive'
    [ ! -s "$DOWNLOADER_CONTACT_LOG" ] || fail 'offline cache restore invoked a downloader'
    ZCL_VENDOR_OFFLINE=1 tools/scripts/build_vendor.sh \
        --check-provenance libz.a >/dev/null 2>&1 ||
        fail 'restored archive failed the provenance stamp check'
    rm -rf vendor/lib/libz.a vendor/lib/.provenance
    for bundle in "$VENDOR_ARCHIVE_CACHE"/zlib/*/bundle.tar; do printf x >>"$bundle"; done
    if ZCL_VENDOR_OFFLINE=1 tools/scripts/build_vendor.sh libz.a >/dev/null 2>&1; then
        fail 'corrupt cache bundle was accepted'
    fi
}

case_zlib_compiler_isolation()
{
    local w="$1" leak="$1/leak" submake
    cd "$w"
    mkdir -p "$leak"
    cp "$zlib_tarball" vendor/.cache/
    cp "$ROOT/vendor/tor_stub.c" vendor/
    printf '%s\n' '#!/usr/bin/env bash' "printf '%s\\n' \"\$*\" >> '$leak/vendor-cc.log'" \
        "exec '$(command -v cc)' \"\$@\"" > "$leak/vendor-cc"
    printf '%s\n' '#!/usr/bin/env bash' "printf '%s\\n' \"\$*\" >> '$leak/foreign-cc.log'" \
        'exit 97' > "$leak/foreign-cc"
    printf '%s\n' '#!/usr/bin/env bash' \
        "printf 'MAKEFLAGS=[%s] args=[%s]\\n' \"\${MAKEFLAGS-<unset>}\" \"\$*\" >> '$leak/make.log'" \
        "exec '$real_make' \"\$@\"" > "$w/bin/make"
    chmod +x "$leak/vendor-cc" "$leak/foreign-cc" "$w/bin/make"
    printf '%s\n\t%s\n' 'probe:' 'VENDOR_MAX_PARALLEL=2 tools/scripts/build_vendor.sh libz.a libtor_stub.a' \
        > parent.mk
    DOWNLOADER_CONTACT_LOG="$w/contact.log" PATH="$w/bin:$PATH" make --no-print-directory -f parent.mk -j4 JOBS=4 \
        CC="$leak/foreign-cc" VENDOR_CC="$leak/vendor-cc" ZCL_VENDOR_OFFLINE=1 probe > "$leak/vendor.log" 2>&1 ||
        fail "parallel compiler isolation probe failed: $(tail -n 3 "$leak/vendor.log" | tr '\n' ' ')"
    [ ! -s "$w/contact.log" ] || fail 'offline compiler isolation probe invoked a downloader'
    submake="$(awk '/ libz\.a\]$/ { print; exit }' "$leak/make.log" 2>/dev/null || true)"
    [ ! -s "$leak/foreign-cc.log" ] ||
        fail "a parent make's command-line compiler reached a vendor sub-make: $(head -n 1 "$leak/foreign-cc.log")"
    [ -s "$leak/vendor-cc.log" ] && [[ "$submake" == 'MAKEFLAGS=[] args=[-j2 '* ]] ||
        fail "the vendor compiler did not build zlib alone with its share of the jobs: sub-make '${submake:-not run}'; build_vendor.sh said: $(tail -n 3 "$leak/vendor.log" | tr '\n' ' ')"
}

start_bg_case compiler-selftest case_compiler_selftest
start_bg_case host-selected case_host_selector selected
start_bg_case host-override case_host_selector override
start_bg_case cross-selected case_host_selector cross
start_bg_case failed-parallel case_failed_group parallel 3
start_bg_case failed-serial case_failed_group serial 1
start_bg_case failcc-tor-stub case_failcc_tor_stub
start_bg_case read-only-vendor case_read_only_vendor
zlib_tarball="$ROOT/vendor/.cache/zlib-1.3.1.tar.gz"
if [ -f "$zlib_tarball" ]; then
    start_bg_case zlib-cache case_zlib_cache
    start_bg_case zlib-compiler-isolation case_zlib_compiler_isolation
fi

eval "$(sed -n '/^vendor_machine_key()/,/^}/p' "$ROOT/tools/scripts/build_vendor.sh")"
while read -r row; do
    want="${row##* }"
    for spelling in ${row% *}; do
        [ "$(vendor_machine_key "$spelling")" = "$want" ] ||
            fail "machine key of $spelling is '$(vendor_machine_key "$spelling")', not '$want'"
    done
done <<'MACHINES'
x86_64-unknown-linux-gnu x86_64-pc-linux-gnu x86_64-linux-gnu x86_64-redhat-linux x86_64-suse-linux x86_64-linux
aarch64-unknown-linux-android24 aarch64-linux-android24
aarch64-linux-android aarch64-linux-android
arm-none-eabi arm-eabi
aarch64-apple-darwin aarch64-darwin
x86_64-w64-mingw32 x86_64-mingw32
x86_64-linux-gnux32 x86_64-linux-gnux32
riscv64-elf riscv64-unknown-elf riscv64-elf
MACHINES

if ZCL_VENDOR_OFFLINE=invalid "$ROOT/tools/scripts/build_vendor.sh" \
        --check-provenance >/dev/null 2>&1; then
    fail 'invalid offline policy value was accepted'
fi

# Exercise the production Make include boundaries with missing vendor inputs.
probe_mk="$SANDBOX/bootstrap.mk"
{
    printf '%s\n' 'VENDOR_LIBS := vendor/lib/missing.a' 'BIN_DIR := build/bin'
    awk '/^ZCL_TOR_PROVENANCE_GOALS :=/ { copying=1 }
         copying { print }
         /^ZCL_HOTSWAP_LOOP_ONLY :=/ { copying=0 }' "$ROOT/Makefile"
    awk '/^VENDOR_BOOTSTRAP_MK :=/ { copying=1 }
         /^# Generated view headers/ { copying=0 }
         copying { print }' "$ROOT/Makefile"
    printf '%s\n' 'ZCL_TOR := full' 'TOR_MISSING_ARCHIVES := vendor/tor/libtor.a'
    awk '/^ZCL_TOR_SKIP_GOALS :=/ { copying=1 }
         /^# The stub is reachable/ { copying=0 }
         copying { print }' "$ROOT/Makefile"
    cat <<'MAKE'
.DEFAULT_GOAL := z23
.PHONY: z23 windows-headless-run windows-headless-run-selftest
z23 audit dep-audit build/bin/dep_audit print-node-c23-srcs help doctor doctor-build timings agent-dev-status \
print-CFLAGS print-DEV-CFLAGS print-LDFLAGS print-DEV-LDFLAGS print-build-flags \
windows-headless-run windows-headless-run-selftest build/bin/z23-headless-run.exe $(ZCL_TOR_PROVENANCE_GOALS):
	@printf 'lean=%s\n' '$(ZCL_HOTSWAP_LOOP_ONLY)'
$(VENDOR_BOOTSTRAP_MK):
	@mkdir -p build/identity
	@printf '%s\n' contacted > vendor-contact
	@printf '%s\n' '# vendor boundary established' > $@
$(TOR_BOOTSTRAP_MK):
	@mkdir -p build/identity
	@printf '%s\n' contacted > tor-contact
	@printf '%s\n' '# Tor boundary established' > $@
MAKE
} > "$probe_mk"

check_bootstrap()
{
    local fixture="$1" expected="$2" service
    shift 2
    mkdir -p "$fixture"
    if ! make --no-print-directory -C "$fixture" -f "$probe_mk" "$@" \
            > "$fixture/output" 2>&1; then
        cat "$fixture/output" >&2
        fail "bootstrap selection probe failed: $*"
    fi
    if [ "$expected" = skip ]; then
        grep -q '^lean=1$' "$fixture/output" ||
            fail "bootstrap helper entered authoritative node parse: $*"
    elif grep -q '^lean=1$' "$fixture/output"; then
        fail "$expected goal entered lean helper parse: $*"
    fi
    for service in vendor tor; do
        if [ "$expected" = require ]; then
            [ -s "$fixture/$service-contact" ] ||
                fail "node goals skipped $service bootstrap: $*"
        else
            [ ! -e "$fixture/$service-contact" ] ||
                fail "nonlink goals invoked $service bootstrap: $*"
        fi
    done
}

# Keep the long-running vendor cases tracked while draining each probe batch.
bootstrap_first=${#bg_pids[@]}
probe_number=0
probe_bootstrap()
{
    probe_number=$((probe_number + 1))
    local name="bootstrap-$probe_number"
    start_bg_task "$name" check_bootstrap "$SANDBOX/$name" "$@"
    (( ${#bg_pids[@]} - bootstrap_first < 16 )) || wait_bg_tasks "$bootstrap_first"
}

for goal in windows-headless-run windows-headless-run-selftest \
        build/bin/z23-headless-run.exe build/bin/z23-tor-provenance \
        tools/tor-provenance z23-tor-provenance dep-audit build/bin/dep_audit; do
    probe_bootstrap skip "$goal"
    probe_bootstrap require "$goal" z23
done
for goal in print-node-c23-srcs help doctor doctor-build timings agent-dev-status \
    print-CFLAGS print-DEV-CFLAGS print-LDFLAGS print-DEV-LDFLAGS print-build-flags; do
    probe_bootstrap query "$goal"
    probe_bootstrap require "$goal" z23
done
probe_bootstrap skip windows-headless-run windows-headless-run-selftest
probe_bootstrap skip windows-headless-run-selftest dep-audit
probe_bootstrap require BIN_DIR=custom-bin build/bin/dep_audit
probe_bootstrap require audit
probe_bootstrap require dep-audit audit
probe_bootstrap require z23
probe_bootstrap require
wait_bg_tasks "$bootstrap_first"

wait_bg_tasks
printf '%s\n' \
    'build_vendor_offline_selftest: PASS downloader_contacted=false cache_miss_refused=true launcher_vendor_and_tor_skipped=true source_query_vendor_and_tor_skipped=true mixed_goals_bootstrap=true'
