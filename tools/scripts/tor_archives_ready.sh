#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton - Apache License 2.0
# Establish the four vendored Tor archives the node link consumes, so that a
# plain `make` produces a node that can actually reach the onion network.
#
# Prefer a verified local bundle, then an independent-inode donor copy,
# then a pinned source build. Intact legacy policy requires clean/rebuild.
#
# `make ZCL_TOR=stub ...` explicitly requests a banner and a tor=stub binary.
# It refuses -tor, onion flags and fleet-node mode; packaging refuses it.
#
# Exit status is the contract: 0 means "the archives this build will link are
# now established, or the stub was explicitly requested"; non-zero means the
# caller must not proceed to link a node.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# ROOT names the archive tree. SCRIPT_ROOT supplies the verifier and pin.
SCRIPT_ROOT="$ROOT"
selftest_tool_root=
cd "$ROOT"

# shellcheck source=tools/scripts/tor_provenance_lib.sh
. "$SCRIPT_ROOT/tools/scripts/tor_provenance_lib.sh"
zcl_tor_prepare_environment tor-ready || exit $?

# The Makefile's ZCL_TOR_TREE: one host tree, or one tree per cross triple.
TRIPLE="${ZCL_CROSS_TRIPLE:-}"
if [ -n "$TRIPLE" ]; then
    TOR_TREE="vendor/cross/$TRIPLE/tor"
else
    TOR_TREE="vendor/tor"
fi

ARCHIVES=(
    "$TOR_TREE/libtor.a"
    "$TOR_TREE/src/ext/ed25519/donna/libed25519_donna.a"
    "$TOR_TREE/src/ext/ed25519/ref10/libed25519_ref10.a"
    "$TOR_TREE/src/ext/keccak-tiny/libkeccak-tiny.a"
)

# Match build_tor_full.sh's compiler resolution through zcl_tor_effective_cc;
# guessing CC independently can make a rebuilt manifest fail readiness.
tor_ambient_compiler() {
    zcl_tor_effective_cc "$ROOT/$TOR_TREE" "$TRIPLE"
}

# Source builds use the superproject index, including a staged Tor upgrade.
# A Git-free source carrier supplies the committed vendor source manifest.
tor_expected_pin() {
    if [ -e "$SCRIPT_ROOT/.git" ] &&
       git -C "$SCRIPT_ROOT" rev-parse --verify -q ':vendor/tor' >/dev/null 2>&1; then
        git -C "$SCRIPT_ROOT" rev-parse --verify ':vendor/tor'
    else
        sed -n 's/^source_revision=//p' "$SCRIPT_ROOT/vendor/provenance/tor.manifest"
    fi
}

have_all() {
    archives_all_present || return 1
    local tool_root="${selftest_tool_root:-$SCRIPT_ROOT}"
    # Bind archives to their Tor commit, compiler and configure flags
    # (tools/tor_provenance.c); mismatches are not ready.
    if [ "${1:-}" = probe ]; then
        local bin
        bin="$(zcl_tor_provenance_bin "$SCRIPT_ROOT")"
        [ -x "$bin" ] || return 1
        # Make's parse-time zcc bootstrap can compile even with -q; disable it.
        make -q -s -C "$SCRIPT_ROOT" "${bin#"$SCRIPT_ROOT"/}" ZCL_USE_CCACHE=0 >/dev/null 2>&1 || return 1
    else
        zcl_tor_provenance_ensure_bin "$tool_root" || return 1
    fi
    local cc cid pin
    pin="$(tor_expected_pin)" && [[ "$pin" =~ ^[0-9a-f]{40}$ ]] || return 1
    cc="$(tor_ambient_compiler)"
    command -v "${cc%% *}" >/dev/null 2>&1 || return 1
    # Match build_tor_full.sh's probe directory too: Apple Clang's verbose
    # preprocessing output includes its compilation directory.
    cid="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$cc" 2>/dev/null)" || return 1
    "$(zcl_tor_provenance_bin "$tool_root")" check "$ROOT/$TOR_TREE" --tor-commit "$pin" --compiler-id "$cid" >/dev/null 2>&1 || \
        tor_alias_check "$cc" "$pin" "$tool_root"
}

# Copied trees lack the producer's Makefile, so compiler names can differ
# (e.g. cc versus gcc). Retry aliases only when they resolve to the same inode.
tor_same_compiler_file() {
    # Darwin's compiler aliases can be hardlinks: realpath keeps their
    # different names. Require one device/inode, never merely equal bytes.
    [ "$1" -ef "$2" ]
}

tor_alias_check() {
    local primary_cc="$1" pin="$2" tool_root="$3" primary_path cand cand_path tried cid
    primary_path="$(command -v "${primary_cc%% *}" 2>/dev/null)" || return 1
    primary_path="$(realpath -- "$primary_path" 2>/dev/null)" || return 1
    tried=" $primary_cc "
    for cand in gcc cc clang "${CC:-}" "${VENDOR_CC:-}"; do
        [ -n "$cand" ] || continue
        case "$tried" in *" $cand "*) continue ;; esac
        tried="$tried$cand "
        cand_path="$(command -v "$cand" 2>/dev/null)" || continue
        cand_path="$(realpath -- "$cand_path" 2>/dev/null)" || continue
        tor_same_compiler_file "$cand_path" "$primary_path" || continue
        cid="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$cand" 2>/dev/null)" || continue
        "$(zcl_tor_provenance_bin "$tool_root")" check "$ROOT/$TOR_TREE" --tor-commit "$pin" --compiler-id "$cid" >/dev/null 2>&1 && return 0
    done
    return 1
}

# The one loud line. Nothing else in a build says "this binary cannot see the
# onion network", so this has to be unmissable and greppable.
STUB_BANNER='tor-ready: ZCL_TOR=stub — LINKING THE OFFLINE TOR STUB. This binary is stamped tor=stub: it cannot reach the onion network, it refuses -tor and fleet-node mode at runtime, and no ship or install step will accept it. Drop ZCL_TOR=stub (or run `make tor-full`) for a real-Tor node.'

# Derive the primary checkout this worktree shares a git object store with.
# Same derivation worktree-prime already uses.
primary_checkout() {
    local gcd
    gcd="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
    case "$gcd" in
        */.git) printf '%s\n' "${gcd%/.git}" ;;
        *) printf '' ;;
    esac
}

# Copy with independent inodes: hardlinks violate dependency admission and
# move the donor's ctime, invalidating sealed source identities. Reflinks
# may share blocks; ordinary copies (also BSD cp, which lacks --reflink)
# remain the cross-filesystem fallback.
tor_copy_independent() {
    cp -a --reflink=auto -- "$1" "$2" 2>/dev/null || cp -p "$1" "$2"
}

link_from() {
    local src="$1" a linked=0 carried_mk=
    local -a created=()
    [ -n "$src" ] || return 1
    src="$(cd -- "$src" 2>/dev/null && pwd -P)" || return 1
    [ "$src" != "$(pwd -P)" ] || return 1
    for a in "${ARCHIVES[@]}"; do
        [ -s "$src/$a" ] || return 1
    done
    [ -s "$src/$TOR_TREE/.provenance" ] || return 1
    # Initialize the gitlink first: source identity rejects a nonempty
    # uninitialized submodule. Shared git objects make this offline.
    case "$(git submodule status "$TOR_TREE" 2>/dev/null)" in
        -*) git -c core.autocrlf=false submodule update --init "$TOR_TREE" >/dev/null 2>&1 || return 1 ;;
    esac
    for a in "${ARCHIVES[@]}"; do
        [ -s "$ROOT/$a" ] && continue
        mkdir -p "$ROOT/${a%/*}"
        [ -e "$ROOT/$a" ] || [ -L "$ROOT/$a" ] || created+=("$ROOT/$a")
        tor_copy_independent "$src/$a" "$ROOT/$a" || return 1
        linked=$((linked + 1))
    done
    # Carry the donor's manifest, never invent one; have_all verifies it.
    [ -e "$ROOT/$TOR_TREE/.provenance" ] || [ -L "$ROOT/$TOR_TREE/.provenance" ] || created+=("$ROOT/$TOR_TREE/.provenance")
    tor_copy_independent "$src/$TOR_TREE/.provenance" "$ROOT/$TOR_TREE/.provenance" || return 1
    # Carry the donor's Makefile too when this tree has none. Its CC = line names the producer for
    # zcl_tor_effective_cc and check-tor-provenance (proof_dependencies.def lists it as a required
    # input); without it the copied bundle resolves cc and refuses its own manifest. have_all still
    # decides, and a refusal removes it with the archives.
    if [ -z "$TRIPLE" ] && [ -f "$src/$TOR_TREE/Makefile" ] && [ ! -e "$ROOT/$TOR_TREE/Makefile" ] && [ ! -L "$ROOT/$TOR_TREE/Makefile" ]; then
        created+=("$ROOT/$TOR_TREE/Makefile"); carried_mk=1
        tor_copy_independent "$src/$TOR_TREE/Makefile" "$ROOT/$TOR_TREE/Makefile" || return 1
    fi
    have_all || { rm -f -- "${created[@]}"; return 1; }
    echo "tor-ready: copied $linked vendored Tor archive(s) from $src (independent inodes; real-Tor link, no rebuild${carried_mk:+; Makefile carried})"
    return 0
}

usage() { echo "usage: $0 [ready|link-only] [DONOR] | check | probe | --selftest" >&2; exit 2; }

# True when every archive is present (non-empty), independent of whether it verifies -- used to tell
# "no archives at all" (a stub tree, or one that never built Tor) apart from "archives present but
# wrong" (corruption, or a stale build).
archives_all_present() {
    local a
    for a in "${ARCHIVES[@]}"; do
        [ -s "$ROOT/$a" ] || return 1
    done
    return 0
}

manifest_present() {
    [ -s "$ROOT/$TOR_TREE/.provenance" ]
}

do_check() {
    if have_all; then
        echo "tor-ready: PASS real Tor archives present tree=$TOR_TREE"
        return 0
    fi
    echo "tor-ready: FAIL no real Tor archives under $TOR_TREE" >&2
    return 1
}

legacy_policy_rebuild_allowed() {
    local cc cid pin actual
    cc="$(tor_ambient_compiler)" || return 1
    cid="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$cc" 2>/dev/null)" || return 1
    if [ -e "$ROOT/vendor/tor/.git" ]; then
        pin="$(git -C "$ROOT" rev-parse HEAD:vendor/tor 2>/dev/null)" || return 1
        actual="$(git -C "$ROOT/vendor/tor" rev-parse HEAD 2>/dev/null)" || return 1
        [ "$actual" = "$pin" ] || return 1
    else
        pin="$(tor_expected_pin)" && [[ "$pin" =~ ^[0-9a-f]{40}$ ]] || return 1
    fi
    "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" check-legacy-policy-rebuild \
        "$ROOT/$TOR_TREE" "$pin" "$cid"
}

rebuild_legacy_policy() {
    VENDOR_TARGET="$TRIPLE" "$ROOT/tools/scripts/build_tor_full.sh" --clean-rebuild || return 1
    have_all
}

do_ready() {
    if [ "${ZCL_TOR:-full}" = stub ]; then
        echo "$STUB_BANNER" >&2
        echo "$STUB_BANNER"
        return 0
    fi
    if [ "${ZCL_TOR:-full}" != full ]; then
        echo "tor-ready: ZCL_TOR must be 'full' (default) or 'stub', not '${ZCL_TOR}'" >&2
        return 2
    fi
    if have_all; then
        echo "tor-ready: real Tor archives already present ($TOR_TREE)"
        return 0
    fi
    # Only an intact, pinned legacy bundle may reach a clean/rebuild. Every
    # other existing mismatch refuses, without copying donors or relabeling.
    if manifest_present && archives_all_present; then
        if legacy_policy_rebuild_allowed; then
            [ "${1:-}" != link-only ] || return 1
            rebuild_legacy_policy
            return $?
        fi
        # The independent provenance gate remains the judge of this probe.
        echo "tor-ready: WARN (best-effort probe; judged by check-tor-provenance) $TOR_TREE has a provenance manifest that does not match its archives here -- run 'make check-tor-provenance' for the exact mismatch, or 'make tor-full' to rebuild intentionally" >&2
        return 1
    fi
    local donor="${2:-}"
    [ -n "$donor" ] || donor="$(primary_checkout)"
    if [ "${1:-}" != no-link ] && link_from "$donor"; then
        return 0
    fi
    if [ "${1:-}" = link-only ]; then
        return 1
    fi
    echo "tor-ready: building the pinned embedded Tor from source (one time, cached under $TOR_TREE)"
    VENDOR_TARGET="$TRIPLE" "$ROOT/tools/scripts/build_tor_full.sh"
    have_all || {
        echo "tor-ready: build_tor_full.sh returned success but $TOR_TREE still has no archives" >&2
        return 1
    }
    return 0
}

[ "$#" -le 2 ] || usage
# Pure argv regressions, also runnable without building Tor or provenance tools.
tor_configure_args_selftest() {
    local recorded label marker literal
    recorded="--disable-asciidoc 'LIBS=-liphlpapi -lbcrypt -lws2_32' '--with-openssl-dir=/path with spaces'"
    zcl_tor_configure_args_match "$recorded" --disable-asciidoc \
        'LIBS=-liphlpapi -lbcrypt -lws2_32' '--with-openssl-dir=/path with spaces' || return 1
    zcl_tor_configure_args_match '--disable-asciidoc --disable-asciidoc' \
        --disable-asciidoc || return 1
    for label in missing changed malformed embedded conflicting multiline feature package; do
        case "$label" in
            missing) recorded='--other'; literal=--disable-asciidoc ;;
            changed) recorded="'LIBS=-lwrong'"; literal=LIBS=-lright ;;
            malformed) recorded="'unterminated"; literal=--disable-asciidoc ;;
            embedded) recorded="'OTHER= --disable-asciidoc '"; literal=--disable-asciidoc ;;
            conflicting) recorded='LIBS=-lright LIBS=-lwrong'; literal=LIBS=-lright ;;
            multiline) recorded=$'\047VALUE=line one\nline two\047'; literal=$'VALUE=line one\nline two' ;;
            feature) recorded='--disable-asciidoc --enable-asciidoc'; literal=--disable-asciidoc ;;
            package) recorded='--with-openssl-dir=/vendor --without-openssl-dir'; literal=--with-openssl-dir=/vendor ;;
        esac
        if zcl_tor_configure_args_match "$recorded" "$literal"; then
            echo "tor_archives_ready: configure argv selftest FAILED — $label admitted" >&2
            return 1
        fi
    done
    marker="$(mktemp "${TMPDIR:-/tmp}/z23-tor-args-marker.XXXXXX")" || return 1
    rm -f -- "$marker" || return 1
    literal='VALUE=$(touch '"$marker"');`touch '"$marker"'`;*?'
    if ! zcl_tor_configure_args_match "'$literal'" "$literal" || [ -e "$marker" ]; then
        rm -f -- "$marker"
        return 1
    fi
    echo 'tor_archives_ready: configure argv selftest PASS'
}

case "${1:-ready}" in
    ready) do_ready ready "${2:-}" ;;
    link-only) do_ready link-only "${2:-}" ;;
    check) do_check ;;
    probe) have_all probe ;;
    --selftest)
        tor_configure_args_selftest || exit 1
        # The banner must name the knob, the stamp, and the way out. A future
        # edit that drops any of the three makes the refusal unactionable.
        for needle in 'ZCL_TOR=stub' 'tor=stub' 'make tor-full' 'refuses -tor'; do
            case "$STUB_BANNER" in
                *"$needle"*) ;;
                *) echo "tor_archives_ready: selftest FAILED — banner lost '$needle'" >&2; exit 1 ;;
            esac
        done
        # ZCL_TOR only accepts the two spellings.
        if ZCL_TOR=yes "$0" ready >/dev/null 2>&1; then
            echo "tor_archives_ready: selftest FAILED — ZCL_TOR=yes was accepted" >&2
            exit 1
        fi
        # Verify copies have independent inodes and link count 1.
        fixture="$(mktemp -d "${TMPDIR:-/tmp}/zcl-tor-copy.XXXXXX")"
        # Match the recipe's pwd -P canonicalization, including on macOS.
        fixture="$(cd "$fixture" && pwd -P)"
        cleanup_fixture() { rm -rf -- "$fixture"; }
        trap cleanup_fixture EXIT
        fake_primary="$fixture/primary"
        fake_wt="$fixture/worktree"
        mkdir -p "$fake_primary" "$fake_wt"
        zcl_tor_provenance_ensure_bin "$SCRIPT_ROOT" || exit 1
        known_good="$(zcl_tor_provenance_bin "$SCRIPT_ROOT")"
        (
            wrong="$fixture/wrong-format-helper"
            printf '#!/bin/sh\nexit 126\n' >"$wrong"
            chmod +x "$wrong"
            touch -t 209901010000 "$wrong"
            zcl_tor_provenance_bin() { printf '%s\n' "$wrong"; }
            make() {
                if [ "$1" = "-B" ]; then cp "$known_good" "$wrong"; fi
                return 0
            }
            if ! zcl_tor_provenance_ensure_bin "$SCRIPT_ROOT" ||
               ! "$wrong" --selftest >/dev/null; then
                echo "tor_archives_ready: selftest FAILED — stale host-incompatible helper was reused" >&2
                exit 1
            fi
        )
        mkdir -p "$fake_primary/$TOR_TREE"
        printf 'CFLAGS = -g -O2\nfixture-object:\n\t$(CC) $(CFLAGS) -x c -c -o "$(OBJECT)" -\n' >"$fake_primary/$TOR_TREE/Makefile"
        "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" map-build-path "$fake_primary/$TOR_TREE" "$fake_primary" || exit 1
        for a in "${ARCHIVES[@]}"; do
            mkdir -p "$fake_primary/${a%/*}"
            printf 'void dynhost_stream_init(void) {}\n' |
                make -s -C "$fake_primary/$TOR_TREE" fixture-object OBJECT="$fixture/patch.o" || exit 1
            ar rcs "$fake_primary/$a" "$fixture/patch.o" || exit 1
        done
        # Fixture and have_all derive the same compiler identity from the
        # missing-Makefile fallback; copied bytes retain producer provenance.
        selftest_pin="$(tor_expected_pin)"
        selftest_cc="$(zcl_tor_effective_cc "$fake_primary/$TOR_TREE" "$TRIPLE")"
        selftest_cid="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$selftest_cc" 2>/dev/null)" || {
            echo "tor_archives_ready: selftest FAILED — could not derive a fixture compiler id" >&2
            exit 1
        }
        printf '/* #undef HAVE_BACKTRACE */\n' >"$fake_primary/$TOR_TREE/orconfig.h"
        "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" write "$fake_primary/$TOR_TREE" \
            "$selftest_pin" "$selftest_cid" \
            "$(printf 'selftest-configure-args' | sha256sum | awk '{print $1}')" >/dev/null || {
            echo "tor_archives_ready: selftest FAILED — could not write fixture provenance manifest" >&2
            exit 1
        }
        # Consumer fallback (and Mac's subsequent donor probe) has no Makefile.
        rm -f -- "$fake_primary/$TOR_TREE/Makefile"
        # Exercise the real Make freshness query against private copies.
        probe_root="$fixture/probe-root"
        (
            mkdir -p "$probe_root/build/bin" "$probe_root/input" "$probe_root/$TOR_TREE"
            cp "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" "$probe_root/build/bin/z23-tor-provenance"
            touch -t 200101010000 "$probe_root/build/bin/z23-tor-provenance"
            cp -R "$fake_primary/$TOR_TREE/." "$probe_root/$TOR_TREE/"
            : > "$probe_root/input/source.c"; : > "$probe_root/input/header.h"
            touch -t 200001010000 "$probe_root/input/source.c" "$probe_root/input/header.h"
            cat > "$probe_root/Makefile" <<'PROBE_MAKE'
build/bin/z23-tor-provenance: input/source.c input/header.h
	@echo rebuilt > rebuilt
PROBE_MAKE
            SCRIPT_ROOT="$probe_root"
            ROOT="$probe_root"
            zcl_tor_compiler_identity_for_cc() { printf '%s\n' "$selftest_cid"; }
            mkdir -p "$probe_root/vendor/provenance"
            printf 'source_revision=%s\n' "$selftest_pin" > "$probe_root/vendor/provenance/tor.manifest"
            have_all probe || exit 1
            # An index pin takes precedence over a matching carrier manifest.
            unset GIT_INDEX_FILE GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR
            git init -q "$probe_root" || exit 1
            other_pin="$(printf '%040x' 2)"
            git -C "$probe_root" update-index --add --cacheinfo "160000,$other_pin,vendor/tor" || exit 1
            if have_all probe; then exit 1; fi
            git -C "$probe_root" update-index --cacheinfo "160000,$selftest_pin,vendor/tor" || exit 1
            have_all probe || exit 1
            mv "$probe_root/build/bin/z23-tor-provenance" "$probe_root/helper.saved"
            if have_all probe; then exit 1; fi
            [ ! -e "$probe_root/rebuilt" ] || exit 1
            mv "$probe_root/helper.saved" "$probe_root/build/bin/z23-tor-provenance"
            touch -t 200201010000 "$probe_root/input/header.h"
            if have_all probe; then exit 1; fi
            [ ! -e "$probe_root/rebuilt" ] || exit 1
            touch -t 200001010000 "$probe_root/input/header.h"
            printf corrupt >> "$probe_root/$TOR_TREE/libtor.a"
            if have_all probe; then exit 1; fi
            [ ! -e "$probe_root/rebuilt" ] || exit 1
        ) || {
            echo 'tor_archives_ready: selftest FAILED — non-building readiness probe' >&2
            exit 1
        }
        # Reuse the qualified private helper and its Make fixture for donor cases.
        selftest_tool_root="$probe_root"
        for input in tools/tor_provenance.c contexts/commons/packages/zsha256/src/zsha256.c; do
            mkdir -p "$selftest_tool_root/${input%/*}"
            cp -p "$SCRIPT_ROOT/$input" "$selftest_tool_root/$input"
        done
        (
            ROOT="$fake_wt"
            cd "$fake_wt"
            link_from "$fake_primary" >/dev/null
        )
        for a in "${ARCHIVES[@]}"; do
            dst="$fake_wt/$a"; src="$fake_primary/$a"
            [ -s "$dst" ] || { echo "tor_archives_ready: selftest FAILED — link_from did not populate $a" >&2; exit 1; }
            cmp -s "$src" "$dst" || { echo "tor_archives_ready: selftest FAILED — $a differs from the source archive" >&2; exit 1; }
            nlink="$(ls -l "$dst" | awk '{print $2}')"
            [ "$nlink" = 1 ] || { echo "tor_archives_ready: selftest FAILED — $a has link count $nlink, want 1 (shared inode)" >&2; exit 1; }
            [ "$(ls -i "$dst" | awk '{print $1}')" != "$(ls -i "$src" | awk '{print $1}')" ] || { echo "tor_archives_ready: selftest FAILED — $a shares an inode with the primary checkout" >&2; exit 1; }
        done
        # link_from must carry the SOURCE's manifest byte-for-byte, never write a fresh one.
        cmp -s "$fake_primary/$TOR_TREE/.provenance" "$fake_wt/$TOR_TREE/.provenance" || { echo "tor_archives_ready: selftest FAILED — link_from did not carry the source's .provenance manifest byte-for-byte" >&2; exit 1; }
        # A donor without a Makefile leaves the consumer as before: nothing is invented for it.
        [ ! -e "$fake_wt/$TOR_TREE/Makefile" ] || { echo "tor_archives_ready: selftest FAILED — link_from invented a Makefile for a Makefile-less donor" >&2; exit 1; }
        # The selected donor is independent of the shared Git primary.
        (
            ROOT="$fixture/explicit donor"
            mkdir -p "$ROOT"
            cd "$ROOT"
            primary_checkout() { printf '%s\n' "$fixture/unavailable"; }
            ln -s "$fake_primary" ./-donor
            cp() { [ "${1:-}" != -a ] || return 1; printf 'portable copy\n' >> "$fixture/portable-copies"; command cp "$@"; }
            do_ready link-only -donor >/dev/null
            cmp "$fake_primary/$TOR_TREE/.provenance" "$ROOT/$TOR_TREE/.provenance"
            [ "$(wc -l < "$fixture/portable-copies")" -eq 5 ]
        ) || {
            echo 'tor_archives_ready: selftest FAILED — explicit donor was ignored' >&2
            exit 1
        }
        (
            ROOT="$fixture/default donor"
            mkdir -p "$ROOT"
            cd "$ROOT"
            primary_checkout() { printf '%s\n' "$fake_primary"; }
            do_ready link-only >/dev/null
        ) || {
            echo 'tor_archives_ready: selftest FAILED — primary donor fallback changed' >&2
            exit 1
        }
        # Execute the actual priming recipe against a recording helper.
        prime="$fixture/prime"
        mkdir -p "$prime/tools/scripts" "$fake_primary/vendor/lib"
        printf 'fixture vendor archive\n' > "$fake_primary/vendor/lib/libfixture.a"
        awk '/^worktree-prime:/ { copying=1 } /^worktree-prime-selftest:/ { copying=0 } copying { print }' "$SCRIPT_ROOT/Makefile" > "$prime/Makefile"
        mkdir -p "$prime/build/bin"
        printf '#!/bin/sh\nexit 0\n' > "$prime/build/bin/copy-vendor-include"
        chmod +x "$prime/build/bin/copy-vendor-include"
        printf '#!/bin/sh\nprintf "%%s\\n" "$@" > donor-arguments\n' > "$prime/tools/scripts/tor_archives_ready.sh"
        chmod +x "$prime/tools/scripts/"*.sh
        ln -s "$fake_primary" "$prime/-donor"
        make -s -C "$prime" worktree-prime SRC=-donor BIN_DIR=build/bin >/dev/null
        printf 'link-only\n%s\n' "$fake_primary" > "$prime/expected-arguments"
        cmp "$prime/expected-arguments" "$prime/donor-arguments" || {
            echo 'tor_archives_ready: selftest FAILED — priming recipe lost explicit donor' >&2
            exit 1
        }
        # Exercise legacy manifests and a missing manifest on the copied tree.
        # Each legacy manifest is an older producer's complete record:
        # rebuild-eligible, never ready.
        for legacy in '/^source_patch=/d; /^build_path_policy=/d|pre-patch' \
                      '/^fatal_handler_policy=/d; /^source_patch=/d; /^build_path_policy=/d|old policy'; do
            sed "${legacy%|*}" "$fake_primary/$TOR_TREE/.provenance" >"$fake_wt/$TOR_TREE/.provenance"
            "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" check-legacy-policy-rebuild \
                "$fake_wt/$TOR_TREE" "$selftest_pin" "$selftest_cid" >/dev/null || {
                echo "tor-ready: selftest FAILED intact ${legacy#*|} bundle refused" >&2
                exit 1
            }
            if (ROOT="$fake_wt"; cd "$fake_wt" && have_all) >/dev/null 2>&1; then
                echo "tor_archives_ready: selftest FAILED — ${legacy#*|} manifest passed readiness" >&2
                exit 1
            fi
        done
        printf 'corrupt' >>"$fake_wt/$TOR_TREE/libtor.a"
        if "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" check-legacy-policy-rebuild \
            "$fake_wt/$TOR_TREE" "$selftest_pin" "$selftest_cid" >/dev/null 2>&1; then
            echo 'tor-ready: selftest FAILED corrupt legacy bundle was eligible' >&2
            exit 1
        fi
        cp -p "$fake_primary/$TOR_TREE/libtor.a" "$fake_wt/$TOR_TREE/libtor.a"
        printf 'fatal_handler_policy=wrong\n' >>"$fake_wt/$TOR_TREE/.provenance"
        if "$(zcl_tor_provenance_bin "$SCRIPT_ROOT")" check-legacy-policy-rebuild \
            "$fake_wt/$TOR_TREE" "$selftest_pin" "$selftest_cid" >/dev/null 2>&1; then
            echo 'tor-ready: selftest FAILED explicit wrong policy was eligible' >&2
            exit 1
        fi
        rm -f "$fake_wt/$TOR_TREE/.provenance"
        if (ROOT="$fake_wt"; cd "$fake_wt" && have_all) >/dev/null 2>&1; then
            echo "tor_archives_ready: selftest FAILED — have_all() passed with archives present and no manifest" >&2
            exit 1
        fi
        # link_from must REFUSE a donor that has real archives but no
        # provenance manifest at all -- never propagate a manifest-less
        # donor's bytes into a worktree that then LOOKS established. Build a
        # second, empty worktree and a donor that is a copy of fake_primary
        # minus its .provenance file.
        fake_primary_nomanifest="$fixture/primary_nomanifest"
        fake_wt2="$fixture/worktree2"
        mkdir -p "$fake_primary_nomanifest" "$fake_wt2"
        for a in "${ARCHIVES[@]}"; do
            mkdir -p "$fake_primary_nomanifest/${a%/*}"
            cp -a -- "$fake_primary/$a" "$fake_primary_nomanifest/$a"
        done
        if (ROOT="$fake_wt2"; cd "$fake_wt2" && link_from "$fake_primary_nomanifest") >/dev/null 2>&1; then
            echo "tor_archives_ready: selftest FAILED — link_from accepted a manifest-less donor" >&2
            exit 1
        fi
        if [ -s "$fake_wt2/$TOR_TREE/.provenance" ]; then
            echo "tor_archives_ready: selftest FAILED — link_from wrote a manifest of its own for a manifest-less donor" >&2
            exit 1
        fi
        # A donor whose manifest cannot verify must leave no copied bundle,
        # the carried Makefile included.
        bad_donor="$fixture/bad-donor"
        cp -R "$fake_primary" "$bad_donor"
        printf 'CC = %s\n' "$selftest_cc" >"$bad_donor/$TOR_TREE/Makefile"
        printf corrupt >> "$bad_donor/$TOR_TREE/libtor.a"
        if (ROOT="$fake_wt2"; cd "$fake_wt2" && link_from "$bad_donor") >/dev/null 2>&1; then
            echo 'tor_archives_ready: selftest FAILED — invalid donor accepted' >&2; exit 1
        fi
        for a in "${ARCHIVES[@]}" "$TOR_TREE/.provenance" "$TOR_TREE/Makefile"; do
            if [ -e "$fake_wt2/$a" ]; then
                echo "tor_archives_ready: selftest FAILED — invalid donor left $a behind" >&2; exit 1
            fi
        done
        # A separate partially populated tree must retain its own archive.
        preserved="$fixture/preserved"
        mkdir -p "$preserved/$TOR_TREE"
        printf 'existing archive\n' > "$preserved/$TOR_TREE/libtor.a"
        cp "$preserved/$TOR_TREE/libtor.a" "$fixture/preserved.expected"
        if (ROOT="$preserved"; cd "$preserved" && link_from "$bad_donor") >/dev/null 2>&1; then
            echo 'tor_archives_ready: selftest FAILED — invalid partial bundle accepted' >&2; exit 1
        fi
        cmp -s "$fixture/preserved.expected" "$preserved/$TOR_TREE/libtor.a" || {
            echo 'tor_archives_ready: selftest FAILED — pre-existing archive changed' >&2; exit 1
        }
        for a in "${ARCHIVES[@]:1}" "$TOR_TREE/.provenance" "$TOR_TREE/Makefile"; do
            [ ! -e "$preserved/$a" ] || {
                echo "tor_archives_ready: selftest FAILED — invalid donor left $a behind" >&2; exit 1
            }
        done
        # Run the priming sequence with a fixture-only build stub.
        recovery="$fixture/recovery"
        mkdir -p "$recovery/tools/scripts"
        printf '#!/bin/sh\n: > "%s"\nexit 1\n' "$fixture/build-reached" > "$recovery/tools/scripts/build_tor_full.sh"
        chmod +x "$recovery/tools/scripts/build_tor_full.sh"
        (ROOT="$recovery"; cd "$recovery"; do_ready link-only "$bad_donor" || :; do_ready ready "$bad_donor") >/dev/null 2>&1 || :
        if [ ! -e "$fixture/build-reached" ]; then
            echo 'tor_archives_ready: selftest FAILED — rejected donor blocked the build step' >&2; exit 1
        fi
        echo 'tor_archives_ready: rejected donor cleanup and build fallback PASS'
        # Exercise the same-file predicate even on hosts whose installed
        # compilers are not aliases. Equal bytes in a different inode are
        # deliberately insufficient; only actual aliases may be retried.
        compiler_fixture="$fixture/compiler-aliases"
        mkdir -p "$compiler_fixture"
        printf 'fixture compiler bytes\n' > "$compiler_fixture/primary"
        chmod 0755 "$compiler_fixture/primary"
        ln "$compiler_fixture/primary" "$compiler_fixture/hardlink"
        ln -s primary "$compiler_fixture/symlink"
        cp "$compiler_fixture/primary" "$compiler_fixture/distinct"
        if ! tor_same_compiler_file "$compiler_fixture/primary" "$compiler_fixture/hardlink" ||
           ! tor_same_compiler_file "$compiler_fixture/primary" "$compiler_fixture/symlink"; then
            echo "tor_archives_ready: selftest FAILED — a hardlink or symlink compiler alias was rejected" >&2
            exit 1
        fi
        if tor_same_compiler_file "$compiler_fixture/primary" "$compiler_fixture/distinct" ||
           tor_same_compiler_file "$compiler_fixture/primary" "$compiler_fixture/missing"; then
            echo "tor_archives_ready: selftest FAILED — a distinct or missing compiler was accepted as an alias" >&2
            exit 1
        fi
        # A copied bundle can record gcc while its consumer discovers the same binary as cc.
        gcc_path="$(command -v gcc 2>/dev/null || true)"
        cc_path="$(command -v cc 2>/dev/null || true)"
        if [ -n "$gcc_path" ] && [ -n "$cc_path" ] && \
           tor_same_compiler_file "$gcc_path" "$cc_path"; then
            fake_wt3="$fixture/worktree3"
            cp -R "$fake_primary" "$fake_wt3" || exit 1
            alias_cid="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" gcc 2>/dev/null)" || {
                echo "tor_archives_ready: selftest FAILED — could not derive the gcc alias compiler id" >&2
                exit 1
            }
            "$known_good" rewrite-compiler-id "$fake_wt3/$TOR_TREE" "$alias_cid" >/dev/null || exit 1
            if ! (ROOT="$fake_wt3"; cd "$fake_wt3" && unset CC VENDOR_CC; have_all) >/dev/null 2>&1; then
                echo "tor_archives_ready: selftest FAILED — have_all() rejected a manifest recorded under a same-binary compiler alias" >&2
                exit 1
            fi
        else
            echo "tor_archives_ready: selftest SKIP — gcc and cc are not the same binary on this host, cannot exercise the alias path"
        fi

        # Check compiler bytes and environment independence directly.
        probe_cc="$(command -v cc 2>/dev/null || command -v gcc 2>/dev/null || true)"
        if [ -n "$probe_cc" ]; then
            probe_cc="$(realpath -- "$probe_cc" 2>/dev/null || printf '%s' "$probe_cc")"
            id_plain="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$probe_cc" 2>/dev/null)" || {
                echo "tor_archives_ready: selftest FAILED — could not derive a compiler-bytes id for $probe_cc" >&2
                exit 1
            }
            # (a) The SAME compiler binary, reached through unrelated
            # CPATH/LD_LIBRARY_PATH/COMPILER_PATH values (a stand-in for "an
            # interactive shell vs. a systemd unit"), must verify identically.
            id_other_env="$(CPATH="$fixture/nonexistent-cpath" \
                LD_LIBRARY_PATH="$fixture/nonexistent-ldpath" \
                COMPILER_PATH="$fixture/nonexistent-compilerpath" \
                zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$probe_cc" 2>/dev/null)" || {
                echo "tor_archives_ready: selftest FAILED — could not derive a compiler-bytes id under a different environment" >&2
                exit 1
            }
            if [ "$id_plain" != "$id_other_env" ]; then
                echo "tor_archives_ready: selftest FAILED — the same compiler binary produced different compiler-bytes ids under different CPATH/LD_LIBRARY_PATH/COMPILER_PATH ($id_plain != $id_other_env)" >&2
                exit 1
            fi
            # (b) A genuinely different compiler BINARY -- a tiny wrapper
            # script that execs the real compiler counts, since its own bytes
            # differ -- must MISMATCH, never collide with (a)'s tolerance.
            wrapper_dir="$fixture/wrapper-bin"
            mkdir -p "$wrapper_dir"
            wrapper="$wrapper_dir/wrapper-cc"
            {
                printf '#!/bin/sh\n'
                printf 'exec %q "$@"\n' "$probe_cc"
            } > "$wrapper"
            chmod +x "$wrapper"
            id_wrapper="$(zcl_tor_compiler_identity_for_cc "$SCRIPT_ROOT" "$wrapper" 2>/dev/null)" || {
                echo "tor_archives_ready: selftest FAILED — could not derive a compiler-bytes id for the wrapper fixture" >&2
                exit 1
            }
            if [ "$id_plain" = "$id_wrapper" ]; then
                echo "tor_archives_ready: selftest FAILED — a different compiler binary (wrapper script) produced the SAME compiler-bytes id as $probe_cc" >&2
                exit 1
            fi
            # link_from carries a donor Makefile, whose CC = line names the
            # producer for zcl_tor_effective_cc and check-tor-provenance, when
            # the tree has none. The wrapper stands for a consumer that would
            # otherwise resolve another compiler: the carried manifest verifies
            # under it, while the manifest itself, an explicit VENDOR_CC and a
            # tree's own Makefile still decide.
            printf 'CC = %s\n' "$selftest_cc" >"$fake_primary/$TOR_TREE/Makefile"
            carried="$fixture/worktree-carried"
            mkdir -p "$carried"
            carried_have_all() { (ROOT="$carried"; cd "$carried"; export CC="$wrapper" VENDOR_CC="${1:-}"; have_all) >/dev/null 2>&1; }
            (ROOT="$carried"; cd "$carried"; export CC="$wrapper"; unset VENDOR_CC; link_from "$fake_primary") >/dev/null ||
                { echo 'tor_archives_ready: selftest FAILED — link_from refused a donor with a producer Makefile' >&2; exit 1; }
            cmp -s "$fake_primary/$TOR_TREE/Makefile" "$carried/$TOR_TREE/Makefile" ||
                { echo 'tor_archives_ready: selftest FAILED — link_from did not carry the donor Makefile byte-for-byte' >&2; exit 1; }
            carried_have_all || { echo 'tor_archives_ready: selftest FAILED — a carried producer did not verify under another CC' >&2; exit 1; }
            printf corrupt >>"$carried/$TOR_TREE/libtor.a"
            if carried_have_all; then echo 'tor_archives_ready: selftest FAILED — a carried Makefile admitted a corrupt archive' >&2; exit 1; fi
            cp -p "$fake_primary/$TOR_TREE/libtor.a" "$carried/$TOR_TREE/libtor.a"
            if carried_have_all "$wrapper"; then echo 'tor_archives_ready: selftest FAILED — a carried producer overrode an explicit VENDOR_CC' >&2; exit 1; fi
            carried_have_all "$selftest_cc" || { echo 'tor_archives_ready: selftest FAILED — VENDOR_CC naming the producer was refused' >&2; exit 1; }
            own_mk="$fixture/worktree-own-makefile"
            mkdir -p "$own_mk/$TOR_TREE"
            printf 'CC = %s\n' "$wrapper" >"$own_mk/$TOR_TREE/Makefile"
            if (ROOT="$own_mk"; cd "$own_mk"; unset VENDOR_CC; link_from "$fake_primary") >/dev/null 2>&1; then
                echo 'tor_archives_ready: selftest FAILED — a tree with its own Makefile accepted foreign archives' >&2; exit 1
            fi
            [ "$(cat "$own_mk/$TOR_TREE/Makefile")" = "CC = $wrapper" ] ||
                { echo 'tor_archives_ready: selftest FAILED — link_from replaced a pre-existing Makefile' >&2; exit 1; }
        else
            echo "tor_archives_ready: selftest SKIP — no cc/gcc on this host, cannot exercise the compiler-bytes-id regression"
        fi

        cleanup_fixture
        trap - EXIT
        echo "tor_archives_ready: selftest PASS"
        ;;
    *) usage ;;
esac
