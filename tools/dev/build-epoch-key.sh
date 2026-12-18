#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton - Apache License 2.0
#
# Produce fail-closed compiler/profile keys for Make's cached object epochs.
# Binds compiler/tool bytes, profile name, effective flags, and build-system-id
# (root Makefile + epoch drivers). Source edits reuse the stable epoch via make
# depfiles; BUILD_IDENTITY_STAMP rebuilds clientversion.o and publication
# re-verifies the exact source record.
set -euo pipefail
WORK=""
cleanup() { [ -z "$WORK" ] || rm -rf -- "$WORK"; }
trap cleanup EXIT
trap 'exit 2' HUP INT TERM
fail() { printf 'build-epoch-key: %s\n' "$*" >&2; exit 2; }
sha256_file() { sha256sum < "$1" | awk '{print $1}'; }

is_sha256()
{
    [[ "${1:-}" =~ ^[0-9a-f]{64}$ ]]
}

# Make's compiler commands are a whitespace-separated argv (normally
# `cc`, `ccache cc`, or `sccache cc`).  Accept only tokens whose shell
# interpretation is identical to `read -a`: quotes, escapes, expansions,
# comments, globs, redirects, assignments in argv[0], and control syntax
# all fail closed instead of being fingerprinted differently from Make.
# Top-level (not mode-local) because both `compiler-id` and
# `compiler-bytes-id` validate a CC command string the same way.
safe_command()
{
    local label="$1" command="$2"
    [[ "$command" =~ ^[[:space:]]*[A-Za-z0-9_./:+,=%-]+([[:space:]]+[A-Za-z0-9_./:+,=%-]+)*[[:space:]]*$ ]] ||
        fail "$label contains unsupported shell syntax"
}

MODE="${1:-}"
shift || true

case "$MODE" in
compiler-id|compiler-id-shell)
    if [ "$MODE" = compiler-id ]; then
        FAST_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; FAST_BIN="${ZCL_BIN_DIR:-$FAST_ROOT/build/bin}/compiler-id-fast"
        if [ -x "$FAST_BIN" ]; then rc=0; "$FAST_BIN" --verify-sources "$FAST_ROOT" compiler-id "$@" || rc=$?; [ "$rc" -ne 86 ] && exit "$rc"; fi
        FAST_SRCS=(tools/compiler_id_fast.h tools/compiler_id_fast.c tools/compiler_id_fast_cache.c tools/compiler_id_fast_walk.c contexts/commons/packages/zsha256/src/zsha256.c contexts/commons/packages/zsha256/include/zsha256/zsha256.h platform/modules/base/src/safe_alloc.c platform/modules/base/include/base/safe_alloc.h platform/modules/base/include/base/hex.h platform/modules/base/include/base/serialize_le.h)
        FAST_CC="${ZCL_BOOTSTRAP_CC:-cc}"; FAST_OSF=""; case "$(uname -s 2>/dev/null)" in MSYS*|MINGW*|CYGWIN*) FAST_CC="${ZCL_BOOTSTRAP_CC:-/usr/bin/cc}" ;; Darwin) FAST_OSF=-D_DARWIN_C_SOURCE ;; esac
        FAST_ID="$({ for f in "${FAST_SRCS[@]}"; do [ -f "$FAST_ROOT/$f" ] || exit 1; printf '%s\0' "$f"; cat "$FAST_ROOT/$f"; done; } | sha256sum 2>/dev/null | awk '{print $1}')" || FAST_ID=""
        if is_sha256 "$FAST_ID" && mkdir -p "${FAST_BIN%/*}" 2>/dev/null && "$FAST_CC" -std=c23 -O2 -Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L ${FAST_OSF:+$FAST_OSF} -DZCL_COMPILER_ID_FAST_INPUT_ID="\"$FAST_ID\"" -I"$FAST_ROOT/tools" -I"$FAST_ROOT/contexts/commons/packages/zsha256/include" -I"$FAST_ROOT/platform/modules/base/include" -o "$FAST_BIN.build.$$" "$FAST_ROOT/tools/compiler_id_fast.c" "$FAST_ROOT/tools/compiler_id_fast_cache.c" "$FAST_ROOT/tools/compiler_id_fast_walk.c" "$FAST_ROOT/contexts/commons/packages/zsha256/src/zsha256.c" "$FAST_ROOT/platform/modules/base/src/safe_alloc.c" -lpthread >/dev/null 2>&1 && chmod 0755 "$FAST_BIN.build.$$" 2>/dev/null && mv -f "$FAST_BIN.build.$$" "$FAST_BIN" 2>/dev/null; then
            exec "$FAST_BIN" --verify-sources "$FAST_ROOT" compiler-id "$@"
        fi; rm -f "$FAST_BIN.build.$$" 2>/dev/null || true
    fi
    CC_COMMAND="${1:-}"
    CXX_COMMAND="${2:-${1:-}}"
    REPO_ROOT="${3:-}"
    [ -n "$CC_COMMAND" ] || fail 'compiler-id requires the effective CC command'
    # Cross-tree scope (ZRC-0007 probe-before-build): the identity must be
    # comparable across checkouts and generations of one tree, so the scope
    # root is a REQUIRED input, never a cwd default. A caller running in the
    # wrong directory with a silent cwd default would mint a well-formed
    # digest scoped to the wrong root; refusing without one makes that a
    # loud error instead.
    [ -n "$REPO_ROOT" ] || fail 'compiler-id requires the repository root scope'
    ROOT_CANON="$(readlink -f -- "$REPO_ROOT" 2>/dev/null || true)"
    REPO_ROOT_TRIMMED="${REPO_ROOT%/}"
    [ -n "$ROOT_CANON" ] && [ -n "$REPO_ROOT_TRIMMED" ] && [ -d "$ROOT_CANON" ] ||
        fail "compiler-id repository root is not a directory: $REPO_ROOT"

    # A wrapper addressed through the repository (Make's `build/bin/zcc cc`,
    # spelled via $(CURDIR) at parse time) resolves to a different absolute
    # path in every checkout and generation of the same tree. Strip exactly
    # one leading root prefix. Resolve an absolute executable first so a
    # third symlink spelling of the same tree has the same key; then retain
    # the literal-prefix fallback for an executable that does not exist yet.
    # Anything outside the root keeps its absolute spelling below.
    strip_repo_root()
    {
        local var_name="$1" value root stripped executable resolved
        value="${!var_name}"
        executable="${value%% *}"
        if [[ "$executable" == /* ]]; then
            resolved="$(readlink -f -- "$executable" 2>/dev/null || true)"
            if [[ "$resolved" == "$ROOT_CANON/"* ]]; then
                printf -v "$var_name" '%s%s' \
                    "${resolved#"$ROOT_CANON/"}" "${value#"$executable"}"
                return 0
            fi
        fi
        for root in "$ROOT_CANON" "$REPO_ROOT_TRIMMED"; do
            # Quoted-prefix removal is a literal string match (unlike case
            # patterns, where glob characters in a root path would match
            # more than the root itself). A non-prefix leaves the value
            # unchanged, which the inequality detects.
            stripped="${value#"$root"/}"
            if [ "$stripped" != "$value" ]; then
                printf -v "$var_name" '%s' "$stripped"
                return 0
            fi
        done
        return 0
    }
    strip_repo_root CC_COMMAND
    strip_repo_root CXX_COMMAND
    # v5 scope grounds relative tool addresses: a CC/CXX argv[0] spelled
    # relative to the scope root (including one stripped above) executes the
    # file under the root no matter where the caller runs — Make derives at
    # parse time with cwd=root, but selftest probes re-derive from fixture
    # directories. A relative spelling absent under the root keeps today's
    # cwd-relative meaning and fails loudly if it resolves to nothing.
    # Callers that mean cwd-relative must pass an absolute path or run at
    # the root; a slash-containing relative address unambiguously means
    # scope-relative. Bare tool names (no slash) stay POSIX PATH lookups:
    # grounding those against the root would let any same-named file under
    # the tree hijack the common `CC=cc` spelling.
    ground_argv_tool()
    {
        local -n argv_ref="$1"
        case "${argv_ref[0]}" in
            /*) return 0 ;;
            */*)
                [ -f "$ROOT_CANON/${argv_ref[0]}" ] ||
                    return 0
                argv_ref[0]="$ROOT_CANON/${argv_ref[0]}"
                ;;
        esac
        return 0
    }

    safe_command CC "$CC_COMMAND"
    safe_command CXX "$CXX_COMMAND"
    read -r -a CC_ARGV <<< "$CC_COMMAND"
    read -r -a CXX_ARGV <<< "$CXX_COMMAND"
    [ "${#CC_ARGV[@]}" -gt 0 ] || fail 'CC parsed to an empty argv'
    [ "${#CXX_ARGV[@]}" -gt 0 ] || fail 'CXX parsed to an empty argv'
    case "${CC_ARGV[0]}" in -*|*=*) fail 'CC argv[0] is not an executable token' ;; esac
    case "${CXX_ARGV[0]}" in -*|*=*) fail 'CXX argv[0] is not an executable token' ;; esac
    ground_argv_tool CC_ARGV
    ground_argv_tool CXX_ARGV
    command -v "${CC_ARGV[0]}" >/dev/null 2>&1 ||
        fail "compiler command not found: ${CC_ARGV[0]}"
    command -v "${CXX_ARGV[0]}" >/dev/null 2>&1 ||
        fail "C++ compiler command not found: ${CXX_ARGV[0]}"

    # GNU Make exports scheduling/control state to recipes but not uniformly to
    # parse-time $(shell ...). GCC -v echoes MAKEFLAGS even though it does not
    # affect generated code. Normalize those orchestration-only variables so a
    # -j change cannot impersonate a toolchain replacement.
    unset MAKEFLAGS MFLAGS MAKELEVEL

    WORK="$(mktemp -d "${TMPDIR:-/tmp}/zcl-build-compiler.XXXXXX")" ||
        fail 'could not create compiler fingerprint workspace'
    PREIMAGE="$WORK/compiler.preimage"
    : > "$PREIMAGE"
    # v6 binds CCACHE_* only when ccache is the compile command and SCCACHE_*
    # only when sccache is (see cache_env_families below), and records which
    # families it bound: v5 bound both for every compiler, so the resident
    # watcher's checkout-local CCACHE_DIR gave `build/bin/zcc cc` (zcc never
    # reads it) a different identity inside the watcher than in a shell.
    # v5 scopes the identity to a repository root: a tool resolved under that
    # root is bound by its root-relative address (not its absolute path), and
    # a CC/CXX command spelled through the root is stripped to the same
    # relative spelling — so two checkouts/generations of one tree with
    # identical bytes key identically (ZRC-0007 probe-before-build). v4 scoped
    # a compile wrapper's configuration file to the wrapper that is argv[0]
    # of CC (see the wrapper section below); v3 removed only the incidental
    # current directory in Clang's verbose preprocessing diagnostics. Each
    # bump retires every identity and memo entry recorded under the older
    # rule, including copied Tor provenance manifests: the preimage's record
    # SET changed, not just a value inside it, so every developer's epochs
    # recompile once. That is the correct price for an identity that no
    # longer moves when an unrelated file does.
    # v7 inventories implicit C++ headers in C++ mode as well as C headers.
    printf 'zcl.build_compiler_identity.v7\0cc_command\0%s\0cxx_command\0%s\0' \
        "$CC_COMMAND" "$CXX_COMMAND" \
        >> "$PREIMAGE"

    # These variables can redirect headers, compiler subprograms, libraries,
    # or an SDK without changing argv.  Bind unset-vs-set and the exact value.
    for env_name in CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH COMPILER_PATH \
            GCC_EXEC_PREFIX LIBRARY_PATH SDKROOT LD_LIBRARY_PATH \
            SOURCE_DATE_EPOCH; do
        if [[ -v "$env_name" ]]; then
            printf 'environment\0%s\0set\0%s\0' "$env_name" "${!env_name}" \
                >> "$PREIMAGE"
        else
            printf 'environment\0%s\0unset\0' "$env_name" >> "$PREIMAGE"
        fi
    done
    # A compile cache's environment reaches the emitted bytes only when that
    # cache is the command that runs (CCACHE_BASEDIR, CCACHE_SLOPPINESS and
    # CCACHE_COMPILERCHECK all can), so every CCACHE_* is bound exactly when
    # ccache runs, and every SCCACHE_* exactly when sccache does. The command
    # that runs is argv[0], or for the in-tree zcc wrapper the token after it:
    # zcc executes argv[1..] verbatim (tools/zcc.c run_argv, exec_direct and
    # its -E probe all run pl->argv[0], the token after zcc) and reads no
    # CCACHE_*, SCCACHE_* or ZCL_USE_CCACHE variable itself (that one only
    # picks, at Make parse time, the wrapper that CC then spells). A token is
    # classified by both its spelling and its resolved file, so
    # /usr/lib/ccache/gcc is ccache. Anything else -- an `env VAR=...`
    # spelling, a zcc outside this root, an unresolvable or unknown program
    # -- binds both families, as every compiler did before v6: this rule may
    # over-bind, never under-bind.
    cache_env_name_family()
    {
        case "$1" in
            ccache|ccache[0-9]*) printf 'ccache\n' ;;
            sccache|sccache[0-9]*) printf 'sccache\n' ;;
            *)
                if [[ "$1" =~ ^([A-Za-z0-9_]+-){0,4}(cc|c\+\+|gcc|g\+\+|clang|clang\+\+|c89|c99)(-[0-9][0-9.]*)?$ ]]; then
                    printf 'compiler\n'
                else
                    printf 'unknown\n'
                fi
                ;;
        esac
    }
    cache_env_token_family()
    {
        local token="$1" resolved spelled real
        if [[ "$token" == */* ]]; then
            resolved="$(readlink -f -- "$token" 2>/dev/null || true)"
        else
            resolved="$(command -v -- "$token" 2>/dev/null || true)"
            [ -z "$resolved" ] ||
                resolved="$(readlink -f -- "$resolved" 2>/dev/null || true)"
        fi
        if [ -z "$resolved" ] || [ ! -f "$resolved" ]; then
            printf 'unknown\n'
            return 0
        fi
        if [ "${resolved##*/}" = zcc ] && [[ "$resolved" == "$ROOT_CANON/"* ]]; then
            printf 'zcc\n'
            return 0
        fi
        spelled="$(cache_env_name_family "${token##*/}")"
        real="$(cache_env_name_family "${resolved##*/}")"
        if [ "$spelled" = ccache ] || [ "$real" = ccache ]; then
            printf 'ccache\n'
        elif [ "$spelled" = sccache ] || [ "$real" = sccache ]; then
            printf 'sccache\n'
        elif [ "$spelled" = compiler ] && [ "$real" = compiler ]; then
            printf 'compiler\n'
        else
            printf 'unknown\n'
        fi
    }
    # The family of the command one argv actually runs (zcc is skipped).
    cache_env_argv_family()
    {
        local -n family_argv="$1"
        local i family=unknown
        for ((i = 0; i < ${#family_argv[@]}; i++)); do
            family="$(cache_env_token_family "${family_argv[$i]}")"
            [ "$family" = zcc ] || break
            family=unknown
        done
        printf '%s\n' "$family"
    }
    bind_ccache=0
    bind_sccache=0
    for cache_env_family in "$(cache_env_argv_family CC_ARGV)" \
            "$(cache_env_argv_family CXX_ARGV)"; do
        case "$cache_env_family" in
            ccache) bind_ccache=1 ;;
            sccache) bind_sccache=1 ;;
            compiler) ;;
            *) bind_ccache=1; bind_sccache=1 ;;
        esac
    done
    printf 'cache-environment\0ccache\0%d\0sccache\0%d\0' \
        "$bind_ccache" "$bind_sccache" >> "$PREIMAGE"
    while IFS= read -r env_name; do
        case "$env_name" in
            CCACHE_*) [ "$bind_ccache" = 1 ] || continue ;;
            SCCACHE_*) [ "$bind_sccache" = 1 ] || continue ;;
            *) continue ;;
        esac
        printf 'environment\0%s\0set\0%s\0' "$env_name" "${!env_name}" \
            >> "$PREIMAGE"
    done < <(compgen -e | LC_ALL=C sort -u)

    # Content-hash ONLY: a tool is identified by its bytes, never by its
    # filesystem metadata. build/bin/zcc (this repo's in-tree compile cache,
    # itself an admitted CC_ARGV token on every native build) is legitimately
    # rebuilt byte-for-byte-identical mid-session -- a nested `make` re-runs
    # tools/dev/zcc_bootstrap.sh's own freshness check on every reparse, and
    # that check's second-granularity `-nt` comparison can call an unchanged
    # source tree "stale" and recompile it. Binding mtime/ctime/inode/device
    # here (as an earlier revision did, via `stat -Lc ...`) turned that
    # harmless, content-preserving rebuild into a false "compiler/toolchain
    # changed during build" failure: the epoch's BUILD_COMPILER_ID is snapshot
    # once at Make parse time, verified again later against a re-fingerprint
    # of the SAME bytes -- but with a new mtime/inode -- and the two stopped
    # matching even though nothing about the produced object code did.
    # Reproduced directly: rebuild build/bin/zcc from unmodified sources
    # (identical sha256) and the OLD stat-based fingerprint changed; this
    # digest-only one does not. A real toolchain swap is still caught in
    # full: any byte difference changes the digest.
    declare -A SEEN_TOOL=()
    fingerprint_tool()
    {
        local label="$1" requested="$2" resolved digest tool_address
        [ -n "$requested" ] || return 0
        if [[ "$requested" == */* ]]; then
            # Same scope grounding as argv[0] above: a relative tool
            # address resolves against the scope root first, so a
            # derivation from any working directory fingerprints the
            # same bytes. Falls back to cwd-relative, then to the
            # explicit-absence record below.
            if [[ "$requested" != /* ]] &&
                [ -f "$ROOT_CANON/$requested" ]; then
                resolved="$(readlink -f -- "$ROOT_CANON/$requested" 2>/dev/null || true)"
            else
                resolved="$(readlink -f -- "$requested" 2>/dev/null || true)"
            fi
        else
            resolved="$(command -v -- "$requested" 2>/dev/null || true)"
            [ -n "$resolved" ] &&
                resolved="$(readlink -f -- "$resolved" 2>/dev/null || true)"
        fi
        # A token the driver named but that resolves to nothing (clang answers
        # `-print-prog-name=cc1` with the bare name; both drivers answer
        # `-print-file-name=libdl.so` with the bare name) is a REAL fact about
        # this toolchain, and it used to leave an invisible hole in the
        # preimage: an identical hole appears when the resolution itself fails
        # transiently, so a short preimage still hashed to a well-formed
        # digest. Bind the absence explicitly instead. Only the requested
        # spelling is bound; nothing about the resolver's mood is.
        if [ -z "$resolved" ] || [ ! -f "$resolved" ]; then
            printf 'tool\0%s\0%s\0absent\0' "$label" "$requested" >> "$PREIMAGE"
            return 0
        fi
        case "${SEEN_TOOL[$resolved]+seen}" in seen) return 0 ;; esac
        SEEN_TOOL["$resolved"]=1
        digest="$(sha256_file "$resolved")" ||
            fail "could not hash compiler tool: $resolved"
        # A tool is identified by its bytes; its ADDRESS is bound
        # root-relative when it lives under the scope root, absolute
        # otherwise. Absolute spellings always lead with `/` and relative
        # ones never do, so the two shapes cannot collide. A host tool
        # (/usr/bin/cc) keeps the exact v4 record bytes.
        tool_address="$resolved"
        case "$resolved" in
            "$ROOT_CANON/"*) tool_address="${resolved#"$ROOT_CANON/"}" ;;
        esac
        printf 'tool\0%s\0%s\0%s\0' \
            "$label" "$tool_address" "$digest" \
            >> "$PREIMAGE"
    }

    fingerprint_search_targets()
    {
        local target record='' digest expected targets_fd
        : > "$WORK/unhashed-targets"
        while IFS= read -r -d '' target; do
            [ -f "$target" ] || continue
            case "${SEEN_TOOL[$target]+seen}" in seen) continue ;; esac
            SEEN_TOOL["$target"]=1
            printf '%s\0' "$target" >> "$WORK/unhashed-targets"
        done < "$WORK/search-targets"
        # Keep one digest per exact target, in original traversal order, while
        # avoiding a shell, hash process, and awk process for every SDK file.
        xargs -0 -r sha256sum -z -- < "$WORK/unhashed-targets" \
            > "$WORK/target-digests" || fail 'could not hash compiler search targets'
        exec {targets_fd}< "$WORK/unhashed-targets"
        while IFS= read -r -d '' record; do
            IFS= read -r -d '' expected <&"$targets_fd" || fail 'extra search-target digest'
            digest="${record:0:64}"
            target="${record:66}"
            case "${record:64:2}" in
                '  '|' *') : ;;
                *) fail 'invalid search-target digest mode' ;;
            esac
            is_sha256 "$digest" &&
                [ "$target" = "$expected" ] || fail 'invalid search-target digest record'
            printf 'tool\0search-symlink-target\0%s\0%s\0' "$target" "$digest" >> "$PREIMAGE"
        done < "$WORK/target-digests"
        [ -z "$record" ] || fail 'unterminated search-target digest'
        if IFS= read -r -d '' expected <&"$targets_fd"; then
            fail 'missing search-target digest'
        fi
        exec {targets_fd}<&-
    }

    # Fingerprint wrappers and explicit compiler argv programs.
    for token in "${CC_ARGV[@]}"; do
        case "$token" in -*) continue ;; esac
        fingerprint_tool argv "$token"
    done
    for token in "${CXX_ARGV[@]}"; do
        case "$token" in -*) continue ;; esac
        fingerprint_tool cxx-argv "$token"
    done

    # Clang -E -v prints its cc1 argv, including default debug/coverage
    # compilation directories even though this probe produces no object.
    # Bind real search paths unchanged; normalize only these complete argv
    # fields when their value is this probe's cwd. A quoted field (spaces in
    # cwd) and an unquoted field must yield identical canonical bytes.
    # Explicit directory flags retain their diagnostic values too: the same
    # override must not normalize differently when it happens to equal one
    # caller's cwd. The original CC/CXX argv is independently bound above.
    PROBE_CWD_LOGICAL="$(pwd -L)"
    PROBE_CWD_PHYSICAL="$(pwd -P)"
    canonical_probe_directory()
    {
        local output_name="$1"
        local probe_text="${!output_name}"
        shift
        local directory field before token explicit forwarded
        for field in fdebug-compilation-dir fcoverage-compilation-dir; do
            explicit=0
            forwarded=0
            for token in "$@"; do
                if [ "$forwarded" -eq 1 ]; then
                    forwarded=0
                    continue
                fi
                case "$token" in
                    -Xclang) forwarded=1; continue ;;
                    -Xclang=*) continue ;;
                    -"$field"|-"$field"=*)
                        explicit=1; break ;;
                esac
            done
            [ "$explicit" -eq 0 ] || continue
            # The driver emits its default before forwarded -Xclang fields.
            # Normalize that first occurrence only; a later explicit cc1
            # override can equal cwd and must still retain its value.
            for directory in "$PROBE_CWD_LOGICAL" "$PROBE_CWD_PHYSICAL"; do
                before=" -$field=$directory "
                if [[ "$probe_text" == *"$before"* ]]; then
                    probe_text="${probe_text/"$before"/" -$field=<compiler-probe> "}"
                    break
                fi
                before=" \"-$field=$directory\" "
                if [[ "$probe_text" == *"$before"* ]]; then
                    probe_text="${probe_text/"$before"/" -$field=<compiler-probe> "}"
                    break
                fi
            done
        done
        printf -v "$output_name" '%s' "$probe_text"
    }

    # A stable non-zero rc IS part of some drivers' identity, so rc stays
    # hashed. A non-zero rc whose output carries a resource-exhaustion shape is
    # something else entirely: the host could not fork/exec the child, and
    # recording that as "the compiler's identity" is exactly how a saturated
    # box mints a different-but-well-formed digest for an unchanged toolchain.
    # Refuse instead; the caller re-derives or the build stops.
    probe_output_is_transient()
    {
        case "$1" in
            *'Resource temporarily unavailable'*|*'Cannot allocate memory'*| \
            *'fork:'*|*'cannot execute'*) return 0 ;;
        esac
        return 1
    }

    probe()
    {
        local label="$1" output rc
        shift
        set +e
        output="$("${CC_ARGV[@]}" "$@" </dev/null 2>&1)"
        rc=$?
        set -e
        if [ "$rc" -ne 0 ] && probe_output_is_transient "$output"; then
            fail "compiler probe $label failed transiently rc=$rc: $output"
        fi
        if [ "$label" = c-include-search ]; then
            canonical_probe_directory output "${CC_ARGV[@]}"
        fi
        printf 'probe\0%s\0%d\0%s\0' "$label" "$rc" "$output" \
            >> "$PREIMAGE"
    }

    probe version --version
    probe machine -dumpmachine
    probe compiler-version -dumpfullversion -dumpversion
    probe search-dirs -print-search-dirs
    probe c-include-search -E -x c -v -
    probe c-builtins -dM -E -x c -

    # A compile wrapper's configuration can reach the emitted object bytes
    # only when that wrapper is the command actually being run. Binding every
    # known wrapper's config file unconditionally made an unrelated file a
    # member of this host's compiler identity: CC here is `build/bin/zcc cc`
    # (this repo's in-tree compile cache, which never consults ccache), yet
    # the hourly host disk-GC timer's `ccache -M 20G` rewrote
    # $HOME/.ccache/ccache.conf mid-build and six landing proofs died with
    # "compiler/toolchain changed during build". Bind a wrapper's config only
    # when that wrapper is argv[0] of CC.
    bind_wrapper_config_files()
    {
        local wrapper_config_path
        for wrapper_config_path in "$@"; do
            [ -n "$wrapper_config_path" ] || continue
            [ -f "$wrapper_config_path" ] &&
                fingerprint_tool wrapper-config-file "$wrapper_config_path"
        done
        return 0
    }

    wrapper_base="$(basename -- "${CC_ARGV[0]}")"
    case "$wrapper_base" in
        ccache)
            set +e
            wrapper_config="$("${CC_ARGV[0]}" --show-config 2>&1)"
            rc=$?
            set -e
            printf 'wrapper-config\0ccache\0%d\0%s\0' "$rc" "$wrapper_config" \
                >> "$PREIMAGE"
            bind_wrapper_config_files \
                "${CCACHE_CONFIGPATH:-}" \
                "${HOME:-}/.config/ccache/ccache.conf" \
                "${HOME:-}/.ccache/ccache.conf"
            ;;
        sccache)
            # sccache has no stable show-config command; its admitted SCCACHE_*
            # environment is bound above and its conventional config file is
            # hashed here. Never bind live cache statistics/counters.
            printf 'wrapper-config\0sccache\0environment-plus-file\0' \
                >> "$PREIMAGE"
            bind_wrapper_config_files \
                "${SCCACHE_CONF:-}" \
                "${HOME:-}/.config/sccache/config"
            ;;
    esac

    probe_cxx()
    {
        local label="$1" output rc
        shift
        set +e
        output="$("${CXX_ARGV[@]}" "$@" </dev/null 2>&1)"
        rc=$?
        set -e
        if [ "$rc" -ne 0 ] && probe_output_is_transient "$output"; then
            fail "C++ compiler probe $label failed transiently rc=$rc: $output"
        fi
        if [ "$label" = include-search ]; then
            canonical_probe_directory output "${CXX_ARGV[@]}"
        fi
        printf 'cxx-probe\0%s\0%d\0%s\0' "$label" "$rc" "$output" \
            >> "$PREIMAGE"
    }
    probe_cxx version --version
    probe_cxx machine -dumpmachine
    probe_cxx include-search -E -x c++ -v -
    probe_cxx builtins -dM -E -x c++ -

    # GCC/Clang drivers dispatch to these programs. Hash the resolved bytes,
    # not just a marketing version line, so an in-place toolchain replacement
    # cannot silently reuse old cached objects.
    # Audited 2026-09-11 on gcc 14.2.0 and clang 20.1.8: every name below
    # returns rc=0 on both drivers (an unknown program is answered with the
    # bare name, never a non-zero exit). A non-zero rc here is therefore a
    # failure to RUN the driver, not a fact about the toolchain, and dropping
    # the record silently shortened the preimage. Refuse instead.
    driver_error="$WORK/driver-query.error"
    for program in cc1 cc1plus collect2 lto1 as ld; do
        set +e
        resolved="$("${CC_ARGV[@]}" "-print-prog-name=$program" 2>"$driver_error")"
        rc=$?
        set -e
        [ "$rc" -eq 0 ] ||
            fail "driver could not report program $program rc=$rc: $(cat "$driver_error" 2>/dev/null)"
        fingerprint_tool "driver-$program" "$resolved"
    done

    # Bind every linker implementation the Make profile may auto-select and
    # the runtime/startup archives selected by the drivers.
    for program in ld ld.lld mold; do
        resolved="$(command -v -- "$program" 2>/dev/null || true)"
        [ -n "$resolved" ] && fingerprint_tool "linker-$program" "$resolved"
    done
    # GCC accepts arbitrary -fuse-ld=<name> values and searches for ld.<name>
    # in its program path. Fingerprint every available linker-shaped executable
    # in the admitted driver/PATH search, not only today's bfd/lld/mold names.
    # Linker-shaped means exactly `ld` or `ld.<name>`: the one spelling the
    # driver can select. A bare ld* glob also swept ldd, ldconfig and
    # ldattach, which no driver ever runs, so the identity moved with whether
    # PATH held /usr/sbin: a resident worker unit (minimal PATH) and a login
    # shell on one host keyed different epochs of the same toolchain, and
    # every worker gate rebuild started from an empty object tree.
    set +e
    search_dirs_output="$("${CC_ARGV[@]}" -print-search-dirs 2>"$driver_error")"
    rc=$?
    set -e
    [ "$rc" -eq 0 ] ||
        fail "driver could not report search dirs rc=$rc: $(cat "$driver_error" 2>/dev/null)"
    program_dirs="$(printf '%s\n' "$search_dirs_output" |
        sed -n 's/^programs: *=//p')"
    # An empty programs list silently deleted the whole ld* sweep below, so a
    # failed/garbled query looked identical to a toolchain with no linkers.
    [ -n "$program_dirs" ] ||
        fail 'driver reported no program search dirs'
    IFS=: read -r -a linker_dirs <<< "${program_dirs}:${PATH:-}"
    declare -A seen_linker_dirs=()
    for linker_dir in "${linker_dirs[@]}"; do
        [ -n "$linker_dir" ] || linker_dir=.
        [ -d "$linker_dir" ] || continue
        # Repeated PATH entries cannot add tools to this first-seen inventory.
        # Keep literal spellings and their original traversal order intact.
        case "${seen_linker_dirs[$linker_dir]+seen}" in seen) continue ;; esac
        seen_linker_dirs["$linker_dir"]=1
        while IFS= read -r -d '' resolved; do
            [ -x "$resolved" ] && fingerprint_tool arbitrary-linker "$resolved"
        done < <(find "$linker_dir" -maxdepth 1 \( -type f -o -type l \) \
            \( -name 'ld' -o -name 'ld.*' \) -print0 2>/dev/null |
            LC_ALL=C sort -z)
    done
    for asset in libgcc.a libgcc_s.so libgcc_s.so.1 libstdc++.a libstdc++.so \
            libc.so libm.so libpthread.so libdl.so Scrt1.o crt1.o crti.o \
            crtn.o crtbegin.o crtbeginS.o crtend.o crtendS.o; do
        set +e
        resolved="$("${CXX_ARGV[@]}" "-print-file-name=$asset" 2>"$driver_error")"
        rc=$?
        set -e
        # Same audit as the program loop above: rc=0 for every asset on both
        # drivers, with a bare name for the ones they cannot place (now bound
        # as an explicit `absent` record by fingerprint_tool).
        [ "$rc" -eq 0 ] ||
            fail "driver could not report asset $asset rc=$rc: $(cat "$driver_error" 2>/dev/null)"
        fingerprint_tool "driver-asset-$asset" "$resolved"
    done

    # Header/search-root bytes are too expensive to hash on every Make parse,
    # but their complete host metadata inventory is cheap and ABA-sensitive:
    # an edit/revert changes ctime even when bytes and mtime are restored.  The
    # include-search probes above bind order and compiler preprocessing state.
    : > "$WORK/search-roots"
    collect_search_roots()
    {
        local -n argv_ref="$1"
        local output in_list=0 line root probe_rc=0
        # This probe carries the bulk of the preimage: every file under every
        # include search root. A `|| true` here turned one failed fork into a
        # silently EMPTY inventory -- a different, well-formed digest for an
        # unchanged toolchain, which is precisely what the gate then reported
        # as "compiler/toolchain changed during build". Fail closed.
        set +e
        output="$("${argv_ref[@]}" -E -x "$2" -v - </dev/null 2>&1)"
        probe_rc=$?
        set -e
        [ "$probe_rc" -eq 0 ] ||
            fail "compiler include-search probe failed rc=$probe_rc: $output"
        while IFS= read -r line; do
            # Native Windows drivers emit CRLF even when captured by MSYS Bash.
            line="${line%$'\r'}"
            case "$line" in
                '#include <...> search starts here:') in_list=1; continue ;;
                'End of search list.') in_list=0; continue ;;
            esac
            [ "$in_list" -eq 1 ] || continue
            root="${line# }"
            root="${root% (framework directory)}"
            [ -d "$root" ] && printf '%s\0' "$root" >> "$WORK/search-roots"
        done <<< "$output"
    }
    collect_search_roots CC_ARGV c
    collect_search_roots CXX_ARGV c++
    for env_name in CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH COMPILER_PATH \
            LIBRARY_PATH SDKROOT; do
        [[ -v "$env_name" ]] || continue
        IFS=: read -r -a env_roots <<< "${!env_name}"
        for root in "${env_roots[@]}"; do
            [ -n "$root" ] || root=.
            [ -d "$root" ] && printf '%s\0' "$root" >> "$WORK/search-roots"
        done
    done
    LC_ALL=C sort -zu "$WORK/search-roots" -o "$WORK/search-roots"
    # A working driver always names at least one system include root. Zero
    # roots means the probe answered but said nothing usable (a stub/degraded
    # driver): hashing that short preimage would mint an identity with no
    # header authority behind it at all.
    [ -s "$WORK/search-roots" ] ||
        fail 'compiler reported no include search roots'
    # Qualify multi-operand NUL output before tolerating dangling-link errors.
    # An unsupported readlink option must never become an empty target scan.
    physical_work="$(cd "$WORK" && pwd -P)"
    printf '%s\0%s\0' "$physical_work" "$physical_work" > "$WORK/link-expected"
    readlink -fz -- "$WORK" "$WORK" > "$WORK/link-probe" &&
        cmp -s "$WORK/link-expected" "$WORK/link-probe" ||
        fail 'readlink must support ordered multi-operand NUL resolution'
    while IFS= read -r -d '' root; do
        resolved="$(readlink -f -- "$root" 2>/dev/null || true)"
        [ -n "$resolved" ] && [ -d "$resolved" ] || continue
        printf 'search-root\0%s\0%s\0' "$root" "$resolved" >> "$PREIMAGE"
        find_error="$WORK/search-root-find.error"
        : > "$find_error"
        set +e
        LC_ALL=C find -L "$resolved" \( -type f -o -type l \) \
            -printf '%P\0%D:%i:%s:%T@:%C@:%m:%y:%l\0' \
            2> "$find_error" |
            LC_ALL=C sort -z >> "$PREIMAGE"
        pipeline_rc=("${PIPESTATUS[@]}")
        set -e
        [ "${pipeline_rc[1]}" -eq 0 ] ||
            fail "could not sort compiler search root inventory: $resolved"
        if [ "${pipeline_rc[0]}" -ne 0 ]; then
            # GNU find returns 1 after pruning a link that re-enters an
            # ancestor. That ancestor is already fully inventoried, and the
            # link is bound below. Every other incomplete walk still fails.
            [ "${pipeline_rc[0]}" -eq 1 ] && [ -s "$find_error" ] &&
                [ -z "$(LC_ALL=C grep -v \
                    '^find: File system loop detected;.*$' "$find_error")" ] ||
                fail "could not inventory compiler search root: $resolved"
        fi
        # Resolve the same ordered, NUL-delimited links in bounded argv batches.
        # SDKs contain thousands of links: one shell/process per link dominates
        # native proof preparation. No inventory or target digest is reused.
        find "$resolved" -type l -print0 > "$WORK/search-links" ||
            fail "could not inventory compiler search links: $resolved"
        link_rc=0
        xargs -0 -r readlink -fz -- < "$WORK/search-links" \
            > "$WORK/search-targets" 2>/dev/null || link_rc=$?
        # readlink omits unresolvable links, as the scalar walk did. Their link
        # spelling/metadata remains in the complete inventory above. xargs 123
        # means a child returned 1..125; launcher/signal failures still refuse.
        [ "$link_rc" -eq 0 ] || [ "$link_rc" -eq 123 ] ||
            fail "could not resolve compiler search links: $resolved"
        fingerprint_search_targets
        printf '\0search-root-end\0' >> "$PREIMAGE"
    done < "$WORK/search-roots"

    COMPILER_DIGEST="$(sha256_file "$PREIMAGE")"
    # Opt-in diagnosis. Two opaque 64-hex strings cannot say WHICH recorded
    # input moved; the NUL-separated preimage can. Off by default (it is a
    # multi-megabyte copy), never fatal, and named by its own digest so two
    # derivations land side by side ready to diff.
    if [ -n "${ZCL_BUILD_EPOCH_DIAG_DIR:-}" ]; then
        if mkdir -p -- "$ZCL_BUILD_EPOCH_DIAG_DIR" 2>/dev/null; then
            cp -f -- "$PREIMAGE" \
                "$ZCL_BUILD_EPOCH_DIAG_DIR/$COMPILER_DIGEST.preimage" \
                2>/dev/null || true
        fi
    fi
    printf '%s\n' "$COMPILER_DIGEST"
    ;;

compiler-bytes-id)
    # A compiler identity bound ONLY to bytes that actually produced object
    # code: the resolved compiler binary's own sha256, its `--version` first
    # line, and its target triple (`-dumpmachine`). Deliberately excludes
    # every ambient environment variable the `compiler-id` mode above binds
    # (CPATH, LD_LIBRARY_PATH, COMPILER_PATH, CCACHE_*/SCCACHE_*, ...): those
    # vary between an interactive shell and a systemd unit running the exact
    # same compiler, which made `compiler-id` disagree with itself across the
    # two launch shapes for the SAME toolchain. Callers that need identity
    # to survive that launch-shape difference (Tor provenance: see
    # tools/scripts/tor_provenance_lib.sh's zcl_tor_compiler_identity_for_cc)
    # use this mode instead. Callers that need the full cached-object epoch
    # (which legitimately wants search-root/env sensitivity, since those DO
    # change generated object bytes via header/library resolution) keep using
    # `compiler-id`.
    CC_COMMAND="${1:-}"
    [ -n "$CC_COMMAND" ] || fail 'compiler-bytes-id requires the effective CC command'
    safe_command CC "$CC_COMMAND"
    read -r -a CC_ARGV <<< "$CC_COMMAND"
    [ "${#CC_ARGV[@]}" -gt 0 ] || fail 'CC parsed to an empty argv'
    case "${CC_ARGV[0]}" in -*|*=*) fail 'CC argv[0] is not an executable token' ;; esac

    if [[ "${CC_ARGV[0]}" == */* ]]; then
        RESOLVED_CC="$(readlink -f -- "${CC_ARGV[0]}" 2>/dev/null || true)"
    else
        RESOLVED_CC="$(command -v -- "${CC_ARGV[0]}" 2>/dev/null || true)"
        [ -n "$RESOLVED_CC" ] && RESOLVED_CC="$(readlink -f -- "$RESOLVED_CC" 2>/dev/null || true)"
    fi
    [ -n "$RESOLVED_CC" ] && [ -f "$RESOLVED_CC" ] ||
        fail "compiler command not found or not a regular file: ${CC_ARGV[0]}"

    CC_DIGEST="$(sha256_file "$RESOLVED_CC")" ||
        fail "could not hash compiler binary: $RESOLVED_CC"

    set +e
    CC_VERSION_LINE="$("${CC_ARGV[@]}" --version 2>/dev/null | head -n 1)"
    CC_TRIPLE="$("${CC_ARGV[@]}" -dumpmachine 2>/dev/null)"
    set -e

    # Neutralize the two bytes this manifest field's own parser refuses
    # (tools/tor_provenance.c's contains_control_or_eq: '=', CR, LF) and
    # collapse embedded newlines -- --version can emit more than one line,
    # and only the first is bound above, but stray control bytes from a
    # hostile/odd compiler must not corrupt the manifest line format either.
    sanitize_field()
    {
        local s="$1"
        s="${s//$'\r'/}"
        s="${s//$'\n'/ }"
        s="${s//=/_}"
        printf '%s' "$s"
    }
    CC_VERSION_LINE="$(sanitize_field "$CC_VERSION_LINE")"
    CC_TRIPLE="$(sanitize_field "$CC_TRIPLE")"

    printf 'sha256:%s version:%s triple:%s\n' "$CC_DIGEST" "$CC_VERSION_LINE" "$CC_TRIPLE"
    ;;

key)
    COMPILER_ID="${1:-}"
    PROFILE="${2:-}"
    COMPILE_FLAGS="${3:-}"
    LINK_FLAGS="${4:-}"
    BUILD_SYSTEM="${5:-}"
    is_sha256 "$COMPILER_ID" || fail 'key requires a compiler fingerprint'
    [ -n "$PROFILE" ] || fail 'key requires a nonempty profile name'
    case "$PROFILE" in *$'\n'*|*$'\r'*) fail 'profile contains a control line' ;; esac
    case "$COMPILE_FLAGS $LINK_FLAGS" in
        *@*) fail 'response-file syntax is forbidden in compile/link flags' ;;
    esac

    # -MMD deliberately leaves system headers out of each TU depfile. Their
    # authority therefore comes from compiler-id's probed search roots and
    # metadata inventory. A compile-only flag that redirects those roots, or
    # loads an indirect specs/plugin program, would sit outside that inventory.
    # Refuse it here rather than minting an epoch with an incomplete authority.
    read -r -a COMPILE_ARGV <<< "$COMPILE_FLAGS"
    for flag in "${COMPILE_ARGV[@]}"; do
        case "$flag" in
            -isystem|-isystem*|*=-isystem*| \
            -idirafter|-idirafter*|*=-idirafter*| \
            --sysroot|--sysroot=*|*=--sysroot*| \
            -isysroot|-isysroot*|*=-isysroot*| \
            -iframework|-iframework*|*=-iframework*| \
            -F|-F*|*=-F*| \
            -nostdinc|-nostdinc++|*=-nostdinc|*=-nostdinc++| \
            -iprefix|-iprefix*|*=-iprefix*| \
            -iwithprefix|-iwithprefix*|*=-iwithprefix*| \
            -iwithprefixbefore|-iwithprefixbefore*|*=-iwithprefixbefore*| \
            -B|-B*|*=-B*| \
            -resource-dir|-resource-dir=*|*=-resource-dir=*| \
            --gcc-toolchain|--gcc-toolchain=*|*=--gcc-toolchain=*| \
            -gcc-toolchain|-gcc-toolchain=*|*=-gcc-toolchain=*| \
            -specs|--specs|-specs=*|--specs=*|*=-specs=*|*=--specs=*| \
            -fplugin|-fplugin=*|-fpass-plugin=*|*=-fplugin=*|*=-fpass-plugin=*| \
            -load|-load=*|-plugin|-plugin=*|-wrapper|-wrapper=*| \
            -include-pch|-include-pch*|-include-pth|-include-pth*| \
            -fmodule*|-fprebuilt-module-path=*|-fmodules-cache-path=*| \
            -Xclang|-Xpreprocessor|-Xassembler|-Wp,*|-Wa,*| \
            *=-load*|*=-plugin*|*=-wrapper*|*=-include-pch*| \
            *=-include-pth*|*=-fmodule*|*=-Xclang|*=-Xpreprocessor| \
            *=-Xassembler|*=-Wp,*|*=-Wa,*)
                fail "compile flags contain un-inventoried search/tool modifier: $flag"
                ;;
        esac
    done
    is_sha256 "$BUILD_SYSTEM" || fail 'key requires a build-system fingerprint'

    # The checkout's own absolute root reaches these strings only as a
    # spelling of "this tree": -ffile-prefix-map=$(CURDIR)=... maps it OUT
    # of every object, and CC/CXX name the in-tree wrapper under it, whose
    # bytes compiler-id already fingerprints. Keying on the spelling gave
    # every checkout and every proof generation of one tree its own epoch
    # for byte-identical objects, so a warm-started generation's seeded
    # objects sat under the donor's epoch name where its own make never
    # looked. Canonicalize exactly this tree's root, the way the test-cache
    # toolkey already does; any other absolute path stays in the key.
    SCOPE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)" ||
        fail 'could not resolve the checkout root'
    [ "$SCOPE_ROOT" != / ] || fail 'checkout root resolved to /'
    COMPILE_FLAGS="${COMPILE_FLAGS//"$SCOPE_ROOT"/<repo-root>}"
    LINK_FLAGS="${LINK_FLAGS//"$SCOPE_ROOT"/<repo-root>}"

    HASH_LINE="$(printf '%s\0' 'zcl.build_compile_epoch.v3' \
        'compiler_id_sha256' "$COMPILER_ID" 'profile' "$PROFILE" \
        'compile_flags' "$COMPILE_FLAGS" 'link_flags' "$LINK_FLAGS" \
        'build_system_sha256' "$BUILD_SYSTEM" | sha256sum)" ||
        fail 'could not hash the compile epoch preimage'
    HASH_PATTERN='^([0-9a-f]{64}) [ *]-$'
    [[ "$HASH_LINE" =~ $HASH_PATTERN ]] ||
        fail 'compile epoch hash returned malformed output'
    printf '%s\n' "${BASH_REMATCH[1]}"
    ;;

build-system-id)
    # Make and lease revalidation share this list. Flags, per-object rules,
    # zcc inputs, epoch drivers and the publisher affect every compile.
    # The standalone Windows rules are additional inputs only for builds
    # that request them or inherit a parent identity that includes them.
    SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    ROOT="$(cd "$SELF_DIR/../.." && pwd)"
    ZCC_BOOTSTRAP_CATALOG="$SELF_DIR/zcc-bootstrap-inputs.list"
    BUILD_SYSTEM_FILES=(
        "$ROOT/Makefile"
        "$SELF_DIR/build-epoch-key.sh"
        "$SELF_DIR/compile-epoch-object.sh"
        "$SELF_DIR/build-epoch-session.sh"
        "$SELF_DIR/build-epoch-open-file-identity.sh"
        "$SELF_DIR/publish_build_alias.c"
        "$SELF_DIR/publish_build_alias.h"
        "$ROOT/tools/compiler_id_fast.h" "$ROOT/tools/compiler_id_fast.c" "$ROOT/tools/compiler_id_fast_cache.c" "$ROOT/tools/compiler_id_fast_walk.c"
    )
    case "${ZCL_EPOCH_WINDOWS_ACCEPTANCE-0}" in
        0) ;;
        1) BUILD_SYSTEM_FILES+=("$ROOT/platform/modules/platform/tests/windows_acceptance_rules.mk") ;;
        *) fail 'invalid Windows acceptance rule selection' ;;
    esac
    while IFS= read -r input || [ -n "$input" ]; do
        case "$input" in
            license=*) ;;
            *) [[ "$input" =~ ^[A-Za-z0-9_./-]+$ ]] ||
                   fail 'zcc bootstrap input catalog is malformed'
               BUILD_SYSTEM_FILES+=("$ROOT/$input") ;;
        esac
    done < "$ZCC_BOOTSTRAP_CATALOG"
    WORK="$(mktemp -d "${TMPDIR:-/tmp}/zcl-build-system.XXXXXX")" ||
        fail 'could not create build-system fingerprint workspace'
    for f in "${BUILD_SYSTEM_FILES[@]}"; do
        [ -f "$f" ] || fail "build-system input is missing: $f"
    done
    sha256sum -z -- "${BUILD_SYSTEM_FILES[@]}" > "$WORK/input-digests" ||
        fail 'could not hash all build-system inputs'
    {
        printf 'zcl.build_system_id.v1\0'
        for f in "${BUILD_SYSTEM_FILES[@]}"; do
            IFS= read -r -d '' record || fail "missing build-system digest: $f"
            digest="${record:0:64}"
            is_sha256 "$digest" &&
                { [ "$record" = "$digest  $f" ] || [ "$record" = "$digest *$f" ]; } ||
                fail "invalid build-system digest: $f"
            printf 'file\0%s\0%s\0' "${f#"$ROOT"/}" "$digest"
        done
        if IFS= read -r -d '' record || [ -n "$record" ]; then
            fail 'unexpected trailing build-system digest data'
        fi
    } < "$WORK/input-digests" > "$WORK/build-system.preimage"
    digest="$(sha256_file "$WORK/build-system.preimage")" && is_sha256 "$digest" ||
        fail 'could not hash the build-system preimage'
    printf '%s\n' "$digest"
    ;;

*)
    fail 'usage: build-epoch-key.sh compiler-id CC [CXX] ROOT | compiler-bytes-id CC | key COMPILER PROFILE COMPILE_FLAGS LINK_FLAGS BUILD_SYSTEM_ID | build-system-id'
    ;;
esac
