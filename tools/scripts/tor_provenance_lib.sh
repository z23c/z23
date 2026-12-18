# Copyright 2026 Rhett Creighton - Apache License 2.0
# shellcheck shell=bash
# tor_provenance_lib — get to a working z23-tor-provenance binary before Make
# has built anything.
#
# tor_archives_ready.sh's have_all() runs on the FIRST parse of a plain
# `make`, via $(TOR_BOOTSTRAP_MK) (Makefile:1878) -- before the Makefile has
# built a single binary. z23-tor-provenance cannot be assumed to exist yet at
# that point, so this compiles it directly with the same flags as its
# Makefile rule ($(TOR_PROVENANCE_BIN)) whenever the binary is missing or
# older than either of its two sources. Sourced, never executed.

# Shared by the source builder and the read-only prerequisite report.
zcl_tor_autotools_ready() {
    [ -x "$1/configure" ] || return 1
    local generated
    for generated in Makefile.in orconfig.h.in ar-lib config.guess config.sub compile missing install-sh; do
        [ -s "$1/$generated" ] || return 1
    done
}

# Print missing executables, one per line; libtool has two platform spellings.
zcl_tor_missing_autotools() {
    local tool
    for tool in autoconf automake aclocal autoheader; do
        command -v "$tool" >/dev/null 2>&1 || printf '%s\n' "$tool"
    done
    # Either spelling satisfies autoreconf; naming both in one token keeps the
    # doctor's note and build_tor_full.sh's failure line identical.
    command -v libtoolize >/dev/null 2>&1 || command -v glibtoolize >/dev/null 2>&1 ||
        printf '%s\n' 'libtoolize(glibtoolize)'
}

zcl_tor_provenance_bin() {
    printf '%s/build/bin/z23-tor-provenance\n' "$1"
}

# The compiler probe must observe the same deployment target as the build.
# Apple Clang changes its effective target when this variable is set.
zcl_tor_prepare_environment() {
    [ "$(uname -s 2>/dev/null || echo unknown)" = Darwin ] || return 0
    MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"
    if [ "$MACOSX_DEPLOYMENT_TARGET" != 14.0 ]; then
        echo "$1: Darwin requires MACOSX_DEPLOYMENT_TARGET=14.0" >&2; return 2
    fi
    export MACOSX_DEPLOYMENT_TARGET
}

# The compiler that actually built (or would build) libtor.a under
# <build-dir> -- shared between build_tor_full.sh, which records this in the
# provenance manifest it writes, and tor_archives_ready.sh's have_all(),
# which re-derives it to check that record. Two independent derivations of
# "the ambient compiler" drifted apart once: the host build lets Tor's own
# `configure` run AC_PROG_CC and resolve to `gcc`, while a guess of
# `${CC:-cc}` resolves to the literal string `cc` -- the SAME binary on most
# systems, but compiler identity here is bound to the exact command string
# (see tools/dev/build-epoch-key.sh's compiler-id preimage), so a freshly
# rebuilt, byte-accurate manifest still failed its own readiness check. One
# derivation, called from both sides, so they can never again disagree about
# what "the compiler" was.
zcl_tor_effective_cc() {
    local build_dir="$1" triple="${2:-}" cc
    if [ -n "${VENDOR_CC:-}" ]; then printf '%s\n' "$VENDOR_CC"; return 0; fi
    if [ -n "$triple" ]; then cc="$triple-gcc"
        if [ "${triple#*android}" != "$triple" ] || { ! command -v "$cc" >/dev/null 2>&1 && command -v "$triple-clang" >/dev/null 2>&1; }; then cc="$triple-clang"; fi
        printf '%s\n' "$cc"; return 0; fi
    cc="$(awk -F'=' '/^CC[ \t]*=/{ sub(/^[ \t]*/, "", $2); print $2; exit }' "$build_dir/Makefile" 2>/dev/null || true)"
    printf '%s\n' "${cc:-${CC:-cc}}"
}

# The ONE derivation of "what compiler identity does the Tor provenance
# manifest bind" -- called by build_tor_full.sh (the writer) and every
# reader (tor_archives_ready.sh's have_all()/tor_alias_check(),
# build/bin/z23-lint check-tor-provenance). Two independent re-derivations of a
# compiler identity have drifted before (see zcl_tor_effective_cc's comment
# above); this closes the other half of that gap by giving both writer and
# readers the same function, not just the same effective-CC string.
#
# Bytes-only, via build-epoch-key.sh's `compiler-bytes-id` mode: the
# resolved compiler binary's sha256, its `--version` first line, and its
# target triple. Deliberately NOT `compiler-id` (used for cached-object
# epochs elsewhere) -- that mode binds CPATH/LD_LIBRARY_PATH/COMPILER_PATH/
# CCACHE_*/SCCACHE_* and more, so the identical compiler yields a different
# id launched from a systemd unit than from an interactive shell. Tor
# provenance must survive that launch-shape difference; the cached-object
# epoch legitimately must not (those variables DO change resolved object
# bytes via header/library search).
zcl_tor_compiler_identity_for_cc() {
    local root="$1" cc="$2"
    (cd "$root" && "$root/tools/dev/build-epoch-key.sh" compiler-bytes-id "$cc")
}

# Skip Make and --selftest when every closure input is a regular file older than the binary and the stamp is that binary's sha256.
zcl_tor_provenance_ensure_bin() {
    local root="$1" bin rel src fresh pre stamp host_cc="${HOSTCC:-${HOST_CC:-cc}}"
    local -a srcs=(tools/tor_provenance.c contexts/commons/packages/zsha256/src/zsha256.c
        platform/modules/platform/src/path_replace.c tools/tor_compiler_id.h tools/tor_build_path_policy.h
        contexts/commons/packages/zsha256/include/zsha256/zsha256.h platform/modules/base/include/base/hex.h
        platform/modules/platform/include/platform/file_sync.h platform/modules/platform/include/platform/path_replace.h
        platform/modules/platform/include/platform/windows_path.h platform/modules/platform/src/windows_path_internal.h Makefile)
    bin="$(zcl_tor_provenance_bin "$root")"
    [ -s "$root/tools/tor_provenance.c" ] && [ -s "$root/contexts/commons/packages/zsha256/src/zsha256.c" ] || {
        echo "tor-provenance: missing source $root/tools/tor_provenance.c or zsha256.c" >&2; return 1; }
    fresh=0
    if [ -x "$bin" ] && [ ! -L "$bin" ]; then
        fresh=1
        for src in "${srcs[@]}"; do
            [ -f "$root/$src" ] && [ ! -L "$root/$src" ] && [ -s "$root/$src" ] && [ "$bin" -nt "$root/$src" ] || fresh=0
        done
    fi
    rel="${bin#"$root"/}"; stamp="$bin.selftest-ok"
    if [ "$fresh" -ne 1 ] && ! make -s -C "$root" "$rel" CC="$host_cc"; then
        echo "tor-provenance: could not build $bin via make -C $root $rel" >&2; return 1; fi
    if command -v sha256sum >/dev/null 2>&1; then pre="$(sha256sum -- "$bin")" || return 1
    elif command -v shasum >/dev/null 2>&1; then pre="$(shasum -a 256 -- "$bin")" || return 1; else pre=""; fi
    pre="${pre%% *}"
    [ -n "$pre" ] && [ -f "$stamp" ] && [ ! -L "$stamp" ] && { printf '%s\n' "$pre" | cmp -s - "$stamp" || printf '%s' "$pre" | cmp -s - "$stamp"; } && return 0
    if ! "$bin" --selftest >/dev/null 2>&1; then
        rm -f -- "$stamp"
        if ! make -B -s -C "$root" "$rel" CC="$host_cc" || ! "$bin" --selftest >/dev/null 2>&1; then
            rm -f -- "$stamp"; echo "tor-provenance: $bin cannot execute on the build host" >&2; return 1; fi
    fi
}

# Decode config.status's quoted argv as data, never shell source. Unknown or
# conflicting observations force configure to run again with the original argv.
zcl_tor_configure_args_match() {
    local recorded="$1" arguments_file option argument key argument_key matched
    shift
    local -a recorded_argv=()
    # xargs cannot decode multiline shell words; do not reuse that representation.
    [[ "$recorded" != *$'\n'* ]] || return 1
    arguments_file="$(mktemp "${TMPDIR:-/tmp}/z23-tor-config-args.XXXXXX")" || return 1
    if ! printf '%s\n' "$recorded" |
        xargs printf '%s\0' >"$arguments_file" 2>/dev/null; then
        rm -f -- "$arguments_file"
        return 1
    fi
    # read -d is available in Bash 3.2, unlike mapfile. Check redirection even
    # when this function is called in an if condition (which disables errexit).
    if ! {
        while IFS= read -r -d '' argument; do
            recorded_argv+=("$argument")
        done
        :
    } <"$arguments_file"; then
        rm -f -- "$arguments_file"
        return 1
    fi
    rm -f -- "$arguments_file" || return 1
    for option in "$@"; do
        key="${option%%=*}"
        case "$key" in
            --enable-*) key="feature:${key#--enable-}" ;;
            --disable-*) key="feature:${key#--disable-}" ;;
            --with-*) key="package:${key#--with-}" ;;
            --without-*) key="package:${key#--without-}" ;;
        esac
        matched=false
        for argument in ${recorded_argv[@]+"${recorded_argv[@]}"}; do
            argument_key="${argument%%=*}"
            case "$argument_key" in
                --enable-*) argument_key="feature:${argument_key#--enable-}" ;;
                --disable-*) argument_key="feature:${argument_key#--disable-}" ;;
                --with-*) argument_key="package:${argument_key#--with-}" ;;
                --without-*) argument_key="package:${argument_key#--without-}" ;;
            esac
            [ "$argument_key" = "$key" ] || continue
            [ "$argument" = "$option" ] || return 1
            matched=true
        done
        "$matched" || return 1
    done
}
