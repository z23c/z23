#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton - Apache License 2.0
# Prove that ordinary development profiles cannot acquire release-only LTO.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
profiles="$(make -s --no-print-directory -C "$ROOT" dev-loop-profile-flags)"

fail()
{
    printf 'check-dev-loop-profiles: FAIL: %s\n' "$*" >&2
    exit 1
}

scratch="$(mktemp "${TMPDIR:-/tmp}/zcl-dev-profile.XXXXXX")" ||
    fail 'cannot allocate expanded-recipe scratch file'
selector_fixture="$(mktemp -d "${TMPDIR:-/tmp}/zcl-build-selector.XXXXXX")" ||
    fail 'cannot allocate standalone selector fixture'
reloc_fixture="$(mktemp -d "${TMPDIR:-/tmp}/zcl-reloc-base.XXXXXX")" ||
    fail 'cannot allocate relocatable-base fixture'
trap 'rm -f "$scratch"; rm -rf "$selector_fixture" "$reloc_fixture"' EXIT HUP INT TERM

# Record parse-time helpers. The Windows compiler cache is independent of
# node authority. Source queries need the exact generated source name.
cat > "$selector_fixture/refuse" <<'SELECTOR_REFUSE'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$SELECTOR_CALLS"
if [ -n "$QUERY_RECORD" ]; then
    case "${0##*/} $*" in
        'check-toolchain ') exit 0 ;;
        'source-identity capture-record') printf '%s\n' "$QUERY_RECORD"; exit 0 ;;
    esac
fi
exit 1
SELECTOR_REFUSE
chmod +x "$selector_fixture/refuse"
for selector_helper in check-toolchain source-identity build-epoch-key \
    build-epoch-session zcc_bootstrap build_vendor tor_archives_ready; do
    cp "$selector_fixture/refuse" "$selector_fixture/$selector_helper"
done
sed -e "s|tools/dev/check-toolchain.sh|$selector_fixture/check-toolchain|g" \
    -e "s|tools/dev/source-identity.sh|$selector_fixture/source-identity|g" \
    -e "s|tools/dev/build-epoch-key.sh|$selector_fixture/build-epoch-key|g" \
    -e "s|tools/dev/build-epoch-session.sh|$selector_fixture/build-epoch-session|g" \
    -e "s|tools/scripts/build_vendor.sh|$selector_fixture/build_vendor|g" \
    -e "s|tools/scripts/tor_archives_ready.sh|$selector_fixture/tor_archives_ready|g" \
    -e "s|\$(CURDIR)/tools/dev/zcc_bootstrap.sh|$selector_fixture/zcc_bootstrap|g" \
    "$ROOT/Makefile" > "$selector_fixture/Makefile"
selector_epoch="$selector_fixture/build/node-obj/epochs/$(printf '%064d' 0)"
mkdir -p "$selector_epoch"
printf '%s\n' 'preserve interrupted node generation' > \
    "$selector_epoch/.unverified"
selector_marker="$(cat "$selector_epoch/.unverified")"
query_record=
selector_plan()
{
    SELECTOR_CALLS="$selector_fixture/calls" QUERY_RECORD="$query_record" MAKEFLAGS= \
    make -nB --no-print-directory -C "$ROOT" -f "$selector_fixture/Makefile" \
        BUILD_DIR="$selector_fixture/build" ZCL_DEV_LINKER= ZCL_USE_CCACHE=1 "$@" \
        > "$selector_fixture/plan" 2>&1
}
for selector_goal in windows-acceptance-fixtures \
    windows-acceptance-compile \
    build/tests/windows/mesh_terminal_worker.exe \
    build/tests/windows/database_lifetime.exe known-mixed; do
    : > "$selector_fixture/calls"
    if [ "$selector_goal" = known-mixed ]; then
        set -- build/tests/windows/mesh_terminal_worker.exe \
            build/tests/windows/database_lifetime.exe
    else
        set -- "$selector_goal"
    fi
    selector_plan "$@" || fail "standalone plan refused: $selector_goal"
    [ "$(cat "$selector_fixture/calls")" = 'zcc_bootstrap ' ] ||
        fail "standalone plan must call only the compiler cache: $selector_goal"
    : > "$selector_fixture/calls"
    selector_plan ZCL_USE_CCACHE=0 "$@" && [ ! -s "$selector_fixture/calls" ] ||
        fail "uncached standalone plan invoked a helper: $selector_goal"
    [ "$(cat "$selector_epoch/.unverified")" = \
        "$selector_marker" ] || fail 'standalone parse mutated interrupted node state'
done
# A dry run still remakes included view headers. Keep the selector fixture read-only.
printf '\n%s\n' '$(info selected $(BUILD_SOURCE_RECORD) $(or $(IRONWOOD_DEV_KEY),$(IRONWOOD_PARAMS_KEY)) $(filter $(IRONWOOD_PARAMS_GEN),$(NODE_C23_SRCS)))' \
    >> "$selector_fixture/Makefile"
source_id="$(printf '%064d' 1)"
mutation="$(printf '%064d' 2)"
generated="$(printf '%s\n' "$source_id" "$mutation" | sha256sum | cut -c1-64)"
for query in direct with-catalog; do
    set -- -o build/identity/view-inputs-ready.mk print-node-c23-srcs
    expected=check-toolchain
    if [ "$query" = with-catalog ]; then
        set -- "$@" build/tests/windows/mesh_terminal_worker.exe build/tests/windows/database_lifetime.exe
        expected="zcc_bootstrap $expected"
    fi
    query_record=invalid
    if selector_plan "$@" || ! grep -q 'exact source capture failed' "$selector_fixture/plan"; then
        fail "source query accepted or misdiagnosed an invalid record: $query"
    fi
    : > "$selector_fixture/calls"
    query_record="$source_id 1 $mutation"
    selector_plan "$@" || fail "source query refused: $query"
    [ "$(awk '{print $1}' "$selector_fixture/calls" | paste -sd ' ' -)" = "$expected source-identity" ] ||
        fail "source query reached unexpected helpers: $query"
    grep -Eq "^selected $query_record $generated build/gen/iw_[0-9a-f]{64}\.c$" "$selector_fixture/plan" ||
        fail "source query lost the record, development key or generated input: $query"
    [ "$(cat "$selector_epoch/.unverified")" = "$selector_marker" ] ||
        fail "source query mutated interrupted node state: $query"
done
query_record=
for selector_case in node mixed fixtures-mixed compile-mixed unknown default; do
    : > "$selector_fixture/calls"
    case "$selector_case" in
        node) set -- z23 ;;
        mixed) set -- print-node-c23-srcs z23 ;;
        fixtures-mixed) set -- windows-acceptance-fixtures z23 ;;
        compile-mixed) set -- windows-acceptance-compile z23 ;;
        unknown) set -- build/tests/windows/not_a_catalog_row.exe ;;
        default) set -- ;;
    esac
    if selector_plan "$@"; then
        fail "node authority refusal was bypassed: $selector_case"
    fi
    grep -q '^check-toolchain ' "$selector_fixture/calls" ||
        fail "node authority checks disappeared: $selector_case"
    grep -q '^zcc_bootstrap ' "$selector_fixture/calls" ||
        fail "compiler bootstrap recording failed: $selector_case"
    grep -q 'C23 toolchain check failed' "$selector_fixture/plan" ||
        fail "unexpected authority refusal: $selector_case"
done
printf '%s\n' 'check-dev-loop-profiles: standalone catalog/query selector PASS'

# The standalone fixture room cannot substitute for the full node contract.
# Check its owning recipe, rather than accepting these commands elsewhere.
awk '
    /^windows-acceptance: windows-acceptance-fixtures$/ { fixtures = 1 }
    /^windows-acceptance:$/ { body = 1; next }
    body && /^[^\t]/ { body = 0 }
    body && /\$\(MAKE\).* z23/ { node = 1 }
    body && /code have/ { queries++ }
    body && /"ok":true/ { ok = 1 }
    body && /data_schema/ { schema = 1 }
    body && /budget_exceeded/ { budget = 1 }
    END { exit fixtures && node && queries == 2 && ok && schema && budget ? 0 : 1 }
' "$ROOT/Makefile" || fail 'full Windows acceptance lost its node/codeindex contract'

profile_line()
{
    local name="$1"
    printf '%s\n' "$profiles" | awk -F '\t' -v wanted="$name" \
        '$1 == wanted { print; found = 1 } END { if (!found) exit 1 }'
}

# A relocatable base must not carry .bss as file bytes: mold -r wrote the 1.3 GB
# .bss of the proof graph as zeros (1551 MB base against 207 MB). Link a 32 MiB
# zero-initialised array with the exact command both base rules use (the
# Makefile prints it) and require a small object. RELOC_BASE_CHECK_LINKER forces
# a linker for the red run only; it is passed as the Makefile variable.
reloc_print_row()
{
    local row="$1"
    # The quoted expansion is one assignment word, or nothing when unset
    # (an empty array would abort under set -u on bash 3.2).
    make -s --no-print-directory -C "$ROOT" dev-loop-profile-flags \
        ${RELOC_BASE_CHECK_LINKER:+"ZCL_RELOC_LINKER=$RELOC_BASE_CHECK_LINKER"} |
        awk -F '\t' -v row="$row" '$1 == row { print $2 }'
}

# Print why the compiler cannot make a relocatable link at all, or nothing.
reloc_probe()
{
    local cc="$1" cmd="$2"
    printf '%s\n' 'int zcl_probe(void) { return 0; }' > "$reloc_fixture/probe.c"
    # shellcheck disable=SC2086 # the printed commands are word lists
    $cc -c -o "$reloc_fixture/probe.o" "$reloc_fixture/probe.c" \
        > "$reloc_fixture/probe.log" 2>&1 ||
        { echo "cannot compile with $cc"; return 0; }
    # shellcheck disable=SC2086
    $cmd -o "$reloc_fixture/probe-out.o" "$reloc_fixture/probe.o" \
        > "$reloc_fixture/probe.log" 2>&1 ||
        { echo "cannot link with: $cmd"; return 0; }
    return 0
}

check_reloc_base_compact()
{
    local cmd cc why limit=1048576 size
    cmd="$(reloc_print_row RELOC_LINK)" ||
        fail 'cannot read the relocatable base link command'
    cc="$(reloc_print_row RELOC_CC)" ||
        fail 'cannot read the relocatable base compiler'
    [ -n "$cmd" ] && [ -n "$cc" ] ||
        fail 'Makefile prints no relocatable base link command or compiler'
    why="$(reloc_probe "$cc" "$cmd")"
    if [ -n "$why" ] && [ -n "${RELOC_BASE_CHECK_LINKER:-}" ]; then
        fail "RELOC_BASE_CHECK_LINKER is set but unusable: $why"
    fi
    if [ -n "$why" ]; then
        printf 'check-dev-loop-profiles: SKIP relocatable base check: %s\n' \
            "$why"
        return 0
    fi
    printf '%s\n' \
        'static char zcl_pad[32u << 20];' \
        'char *zcl_pad_get(void) { return zcl_pad; }' \
        > "$reloc_fixture/pad.c"
    # shellcheck disable=SC2086 # the printed commands are word lists
    $cc -c -o "$reloc_fixture/pad.o" "$reloc_fixture/pad.c" ||
        fail 'cannot compile the relocatable base fixture'
    # shellcheck disable=SC2086
    $cmd -o "$reloc_fixture/base.o" "$reloc_fixture/pad.o" ||
        fail "relocatable base link failed: $cmd"
    size="$(wc -c < "$reloc_fixture/base.o" | tr -d ' ')" ||
        fail 'cannot size the relocatable base fixture'
    [ "$size" -lt "$limit" ] ||
        fail "relocatable base link wrote .bss into the file: $size bytes from a 32 MiB zero array (limit $limit) using: $cmd"
    printf 'check-dev-loop-profiles: relocatable base compact (%s bytes)\n' \
        "$size"
}
check_reloc_base_compact

for name in DEV_LIVE DEV_RESTART INTEGRATION; do
    line="$(profile_line "$name")" || fail "missing $name profile"
    case " $line " in
        *' -flto'*|*' -fuse-linker-plugin'*)
            fail "$name contains release-only LTO flags: $line"
            ;;
    esac
done

release="$(profile_line RELEASE)" || fail 'missing RELEASE profile'
case " $release " in
    *' -flto'*) ;;
    *) fail 'RELEASE no longer carries whole-program LTO' ;;
esac

if ! command -v mold >/dev/null 2>&1 &&
   ! command -v ld.lld >/dev/null 2>&1 &&
   command -v ld.gold >/dev/null 2>&1; then
    restart="$(profile_line DEV_RESTART)" ||
        fail 'missing DEV_RESTART profile for linker selection'
    case " $restart " in
        *' -fuse-ld=gold '*) ;;
        *) fail 'installed gold linker is not selected for DEV_RESTART' ;;
    esac
    case " $release " in
        *' -fuse-ld=gold '*)
            fail 'development linker leaked into RELEASE'
            ;;
    esac
fi

require_make_pattern()
{
    git -C "$ROOT" grep --threads=1 -q -e "$1" -- Makefile || fail "$2"
}
require_make_pattern '\$(DEV_RESTART_CFLAGS) \$(DEV_RESTART_LDFLAGS)' 'incremental dev link is not owned by DEV_RESTART'
require_make_pattern '^$(DEV_RESTART_BASE_RELOC):' 'generation-frozen dev relocatable base is missing'
require_make_pattern '^$(TEST_RESTART_BASE_RELOC):' 'generation-frozen proof relocatable base is missing'
require_make_pattern "printf 'DEV_BASE_RELOC=" 'restart plan does not bind the dev relocatable base'
require_make_pattern "printf 'TEST_BASE_RELOC=" 'restart plan does not bind the proof relocatable base'
git -C "$ROOT" grep -q -- '-Wl,--allow-multiple-definition' -- \
    tools/dev/devloop_restart_build.c ||
    fail 'overlay objects are not ordered ahead of the frozen base'
require_make_pattern '^dev-bin z23-dev zclassic23-dev dev-proof-producer: \$(Z23_DEV_BIN) \$(Z23_DEV_BIN_ALIAS)' \
    'dev-bin does not require both canonical and migration-alias outputs'
require_make_pattern '^$(Z23_DEV_BIN_ALIAS): $(Z23_DEV_BIN)$' 'development migration alias does not depend on the canonical output'
require_make_pattern 'Z23_DEV_UNSHIPPABLE_BIN = \$(BIN_DIR)/z23.dev' 'unsippable compiler-speed binary name z23.dev is missing'
require_make_pattern '^dev: \$(Z23_DEV_UNSHIPPABLE_BIN)' 'make dev does not produce the unsippable z23.dev artifact'
awk '
    /^\$\(Z23_DEV_BIN\): \$\(Z23_DEV_UNSHIPPABLE_BIN\)$/ { target = 1; next }
    target && /^[^\t]/ { target = 0 }
    target && index($0, "$(if $(ZCL_HOST_WINDOWS),cp -f \"$<\" \"$@\",ln -f \"$<\" \"$@\")") { regular = 1 }
    END { exit regular ? 0 : 1 }
' "$ROOT/Makefile" ||
    fail 'z23-dev does not copy on Windows and hard-link z23.dev on POSIX'
if git -C "$ROOT" grep -qF 'ln -sfn z23.dev' -- Makefile; then
    fail 'z23-dev is a symlink: dev proof opens it with O_NOFOLLOW (ELOOP)'
fi
require_make_pattern 'ship: REFUSE: ZCL_PROFILE=dev' 'make ship does not refuse the dev profile'
require_make_pattern 'deploy: REFUSE: ZCL_PROFILE=dev' 'make deploy does not refuse the dev profile'
require_make_pattern '\$(HOTSWAP_ACTION_PLAN) \$(DEV_PACKAGE_VERIFIER_TARGET)' 'dev-bin does not use the platform-qualified package verifier prerequisite'
require_make_pattern '\$(DEV_RESTART_PLAN_TARGET)' 'dev-bin does not use the platform-qualified restart-plan prerequisite'
require_make_pattern '^DEV_RESTART_PLAN_TARGET = \$(DEV_RESTART_PLAN)' 'non-Windows dev-bin does not bootstrap its restart plan'
require_make_pattern '^DEV_RESTART_PLAN_TARGET =$' 'Windows dev-bin does not omit the unavailable proof restart plan'
require_make_pattern '^dev-proof-bundle:.*dev-bin' 'proof bundle does not serialize its development prerequisites through dev-bin'
require_make_pattern '^dev-proof-bundle:.*\$(DEV_RESTART_PLAN)' 'explicit proof bundle does not bootstrap the complete restart plan'
if git -C "$ROOT" grep -q '^dev-proof-bundle:.*dev-package-verifier-ensure' -- Makefile; then
    fail 'proof bundle races dev-bin through a duplicate package-verifier bootstrap'
fi
require_make_pattern '^DEV_PACKAGE_VERIFIER_TARGET = dev-package-verifier' 'non-Windows dev-bin does not bootstrap the fixed development package verifier'
require_make_pattern '^DEV_PACKAGE_VERIFIER_TARGET =$' 'Windows dev-bin does not preserve the package-verifier refusal boundary'
require_make_pattern '^test-parallel-fast-active-locked:.*dev-package-verifier-ensure' 'locked focused test profile does not use the non-LTO package verifier'
require_make_pattern '^test-parallel-locked:.*dev-package-verifier-ensure' 'integration test profile does not use the non-LTO package verifier'
require_make_pattern '^dev-package-verifier-ensure:' 'test profile package-verifier bootstrap is missing'
require_make_pattern 'want=.*\$(BUILD_SOURCE_ID).*\$(BUILD_MUTATION)' 'test profile package-verifier bootstrap is not source-identity bound'
require_make_pattern '^dev-package-verifier:.*\$(DEV_PACKAGE_VERIFY_BIN)' 'nested dev profile does not own the development package verifier'
require_make_pattern '^$(DEV_PACKAGE_VERIFY_BIN):' 'development package verifier target is missing'
require_make_pattern '\$(CC) \$(DEV_RESTART_CFLAGS) \$(DEV_RESTART_LDFLAGS).*' 'development package verifier is not owned by DEV_RESTART'
require_make_pattern 'NODE_C23_PACKAGE_VERIFY_LINK_RSP = .*$(BUILD_INVOCATION_ID)' 'release package verifier response file is not invocation-local'
require_make_pattern '\$(file >\$(NODE_C23_PACKAGE_VERIFY_LINK_RSP),\$(NODE_C23_PACKAGE_VERIFY_OBJ) \$(NODE_C23_PACKAGE_VERIFY_NODE_OBJS))' \
    'release package verifier response file does not own its complete object graph'
require_make_pattern '"@\$(NODE_C23_PACKAGE_VERIFY_LINK_RSP)"' 'release package verifier does not link through its shared-object response file'
require_make_pattern 'rm -f .*\$(NODE_C23_PACKAGE_VERIFY_LINK_RSP)' 'release package verifier does not remove its invocation-local response file'
require_make_pattern '\$(BUILD_EPOCH_SESSION_TOOL) verify "\$(NODE_C23_SESSION)" "\$(NODE_C23_LEASE)"' \
    'release object-graph links do not verify their build epoch before publication'
# The restart plan is the only thing in an ordinary `make z23-dev` that builds
# the fast-test object tree — TEST_PARALLEL_FAST_LINK_RSP and
# TEST_RESTART_BASE_RELOC are made from all of those objects — and that goal
# links no test binary, so nothing else in it reaches the aggregate verify.
# Publishing an object into a shared epoch writes `<epoch>/.unverified` first
# and only that verify clears it, so a plan that skips it leaves the marker
# behind on a build that finished perfectly well. The next make invocation
# reads the marker as a dead writer's leftovers and quarantines and deletes
# the entire epoch directory. MEASURED on this host with a warm compile cache:
# a no-op `make -j8 z23-dev` cost 27 s and recompiled 3 263 objects with the
# marker present, and 13 s with zero recompiles without it. Assert the verify
# is inside this recipe, not merely somewhere in the Makefile.
awk '/^\$\(DEV_RESTART_PLAN\):/ { inrule = 1; next }
     inrule && /^[^\t]/ { inrule = 0 }
     inrule && /BUILD_EPOCH_SESSION_TOOL\) verify "\$\(TEST_FAST_SESSION\)"/ {
         found = 1
     }
     END { exit found ? 0 : 1 }' "$ROOT/Makefile" ||
    fail 'the dev restart plan builds fast-test objects without verifying their epoch, so every later make deletes and rebuilds that whole object tree'
if git -C "$ROOT" grep -Fq '$(BUILD_IDENTITY_STAMP) tools/package_verify.c $(ALL_SRCS)' -- \
        Makefile; then
    fail 'release package verifier recompiles the complete source tree'
fi
git -C "$ROOT" grep -q 'z23-package-verify-dev' -- \
    engine/services/src/build_fabric_worker.c ||
    fail 'fixed worker does not resolve the development package verifier'
git -C "$ROOT" grep -q 'PKGL_DEV_WORKER_NAME "z23-package-verify-dev"' -- \
    contexts/commons/services/src/package_lifecycle_install.c ||
    fail 'package lifecycle does not resolve the development package verifier'
require_make_pattern '\$(CC) \$(DEV_RESTART_CFLAGS) -Wno-deprecated-declarations' 'development adapter runner is not owned by DEV_RESTART'
require_make_pattern '\$(DEV_LIVE_CFLAGS) -fPIC' 'resident module compiler is not owned by DEV_LIVE'
git -C "$ROOT" grep -q 'resident action plan contains release-only LTO flags' -- \
    tools/dev/devloop_hotswap_build.c ||
    fail 'resident action-plan LTO refusal is missing'
require_make_pattern '^ifeq ($(strip $(MAKECMDGOALS)),)' 'default build does not have an explicit epoch-profile selection'
awk '$0 == "ifeq ($(strip $(MAKECMDGOALS)),)" {
         n = 0
         while (getline > 0 && n < 8) {
             n++
             if ($0 == "ZCL_EPOCH_PROFILES := node-c23") { found = 1; break }
             if ($0 ~ /^else ifeq/) break
         }
     }
     END { exit found ? 0 : 1 }' "$ROOT/Makefile" ||
    fail 'default z23 build fingerprints profiles it cannot consume'
require_make_pattern '^ZCL_NODE_ONLY_BUILD := .*),1)$' 'default z23 build does not select the node-only dependency scope'
awk '$0 == "else ifeq ($(strip $(MAKECMDGOALS)),)" {
         if (getline > 0 && $0 == "ZCL_DEPFILE_PROFILES := node-c23")
             found = 1
     }
     END { exit found ? 0 : 1 }' "$ROOT/Makefile" ||
    fail 'default z23 build imports unrelated dependency graphs'
require_make_pattern '^-include \$(DEV_OBJS:\.o=\.d) \$(DEV_PACKAGE_VERIFY_OBJ:\.o=\.d)$' \
    'dev depfile profile omits the package verifier main (a header change leaves tools/package_verify.o stale and the relinked verifier aborts)'
require_make_pattern '^else ifneq (\$(filter fast-compile dev-build-only dev-package-verifier rank-pair,\$(ZCL_DEPFILE_SINGLE_GOAL)),)$' \
    'the dev-package-verifier sub-make does not select the dev depfile profile by name'

# Isolate these diagnostic Makes from the parent jobserver. Invoked under
# `make pre-push-ci`, an inherited MAKEFLAGS/MAKELEVEL recursive make prints
# directory banners onto stdout even with --no-print-directory, and those
# banners are not profile paths.
profile_dirs="$(MAKEFLAGS= make -s --no-print-directory -C "$ROOT" --eval \
    'print-dev-profile-dirs: ; @printf "%s\n" "$(DEV_OBJ_DIR)" "$(TEST_FAST_OBJ_DIR)"' \
    print-dev-profile-dirs)" ||
    fail 'cannot derive development profile directories'
while IFS= read -r profile_dir; do
    case "$profile_dir" in
        build/dev-obj/epochs/*|build/test-obj/epochs/*)
            mkdir -p "$ROOT/$profile_dir" ||
                fail "cannot create derived profile directory $profile_dir"
            ;;
        ''|make*|gen_templates:*)
            # Directory banners, jobserver warnings, and template generation
            # are transport chatter, not a derived profile path.
            ;;
        *) fail "unexpected development profile directory: $profile_dir" ;;
    esac
done <<<"$profile_dirs"

MAKEFLAGS= make -s -nB --no-print-directory -C "$ROOT" dev-bin >"$scratch" ||
    fail 'cannot expand the complete dev-bin recipe graph'
if grep -Eq -- '(^|[[:space:]])-flto|(^|[[:space:]])-fuse-linker-plugin' \
        "$scratch"; then
    fail 'expanded dev-bin dependency graph invokes release-only LTO'
fi

printf '%s\n' \
    'check-dev-loop-profiles: PASS — DEV_LIVE/DEV_RESTART/INTEGRATION are non-LTO; RELEASE retains LTO'
