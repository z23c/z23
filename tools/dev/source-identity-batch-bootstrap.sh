#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
# Build the optional native source-identity batch helper without making source
# capture depend on compiler availability. The caller retains its exact legacy
# implementation when this script prints no path.

set -uo pipefail

SCRIPT_DIR="$(cd "${0%/*}" && pwd)" || exit 0
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)" || exit 0
SRC="$SCRIPT_DIR/source_identity_batch.c"
SHA256="$REPO_ROOT/contexts/commons/packages/zsha256/src/zsha256.c"
SHA256_HEADER="$REPO_ROOT/contexts/commons/packages/zsha256/include/zsha256/zsha256.h"
ALLOC="$REPO_ROOT/platform/modules/base/src/safe_alloc.c"
ALLOC_HEADER="$REPO_ROOT/platform/modules/base/include/base/safe_alloc.h"
HEX_HEADER="$REPO_ROOT/platform/modules/base/include/base/hex.h"
BIN="${ZCL_BIN_DIR:-$REPO_ROOT/build/bin}/source-identity-batch"
INPUTS=("$0" "$SRC" "$SHA256" "$SHA256_HEADER" "$ALLOC" "$ALLOC_HEADER"
        "$HEX_HEADER")

# Pass named inputs by argv. The source identity selftest interposes
# stdin-mode SHA-256 on preimage markers present in the helper's sources.
if command -v sha256sum >/dev/null 2>&1; then
    set -- sha256sum
elif command -v shasum >/dev/null 2>&1; then
    set -- shasum -a 256
else
    exit 0
fi

# Require exactly one digest per input, in order, before trusting the helper.
INPUT_ID="$("$@" -- "${INPUTS[@]}" | {
    # Only EOF may end the list. A NUL or the 64 KiB limit makes read succeed.
    if LC_ALL=C IFS= read -r -d '' -n 65536 records; then exit 1; fi
    for input in "${INPUTS[@]}"; do
        line="${records%%$'\n'*}"
        records="${records#*$'\n'}"
        digest="${line%% *}"
        [[ "$digest" =~ ^[0-9a-f]{64}$ ]] &&
            { [ "$line" = "$digest  $input" ] || [ "$line" = "$digest *$input" ]; } ||
            exit 1
        printf 'file\0%s\0%s\0' "${input#"$REPO_ROOT"/}" "$digest" ||
            exit 1
    done
    [ -z "$records" ] || exit 1
} | "$@" | awk '{print $1}')" || exit 0
[[ "$INPUT_ID" =~ ^[0-9a-f]{64}$ ]] || exit 0
EXPECTED_IDENTITY="zcl.source_identity_batch.v1 $INPUT_ID"

fresh=1
for input in "${INPUTS[@]}"; do
    [ -f "$input" ] || exit 0
    if [ ! -x "$BIN" ] || [ ! "$BIN" -nt "$input" ]; then
        fresh=0
    fi
done
if [ "$fresh" = 1 ] &&
   [ "$("$BIN" identity 2>/dev/null)" = "$EXPECTED_IDENTITY" ]; then
    printf '%s\n' "$BIN"
    exit 0
fi

# Source capture runs in the POSIX build shell. Select its host compiler on
# MSYS2, where PATH's cc normally targets the native UCRT product instead.
HOST_SYSTEM="$(uname -s 2>/dev/null || printf unknown)"
case "$HOST_SYSTEM" in
    MSYS*|MINGW*|CYGWIN*)
        BOOTSTRAP_CC="${ZCL_BOOTSTRAP_CC:-/usr/bin/cc}"
        ;;
    *) BOOTSTRAP_CC="${ZCL_BOOTSTRAP_CC:-cc}" ;;
esac
FLAGS=(-std=c23 -O2 -Wall -Wextra -Werror -pedantic
       -D_POSIX_C_SOURCE=200809L)
if [ "$HOST_SYSTEM" = Darwin ]; then
    FLAGS+=(-D_DARWIN_C_SOURCE -Dst_mtim=st_mtimespec
            -Dst_ctim=st_ctimespec)
fi
mkdir -p "${BIN%/*}" 2>/dev/null || exit 0
tmp="$BIN.build.$$"
trap 'rm -f "$tmp" 2>/dev/null' EXIT HUP INT TERM
if ! "$BOOTSTRAP_CC" "${FLAGS[@]}" \
        -DZCL_SOURCE_IDENTITY_BATCH_INPUT_ID=\"$INPUT_ID\" \
        -I"$REPO_ROOT/contexts/commons/packages/zsha256/include" \
        -I"$REPO_ROOT/platform/modules/base/include" \
        -o "$tmp" "$SRC" "$SHA256" "$ALLOC" >/dev/null 2>&1; then
    exit 0
fi
chmod 0755 "$tmp" 2>/dev/null || exit 0
if [ "$("$tmp" identity 2>/dev/null)" != "$EXPECTED_IDENTITY" ]; then
    exit 0
fi
mv -f "$tmp" "$BIN" 2>/dev/null || exit 0
for input in "${INPUTS[@]}"; do
    [ "$BIN" -nt "$input" ] || exit 0
done
[ "$("$BIN" identity 2>/dev/null)" = "$EXPECTED_IDENTITY" ] || exit 0
printf '%s\n' "$BIN"
