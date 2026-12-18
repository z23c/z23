#!/usr/bin/env bash
# Hermetic regression tests for stale/missing/mismatched vendor stamps.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=tools/scripts/vendor_provenance_lib.sh
. "$SCRIPT_DIR/vendor_provenance_lib.sh"

die() {
    printf 'test_vendor_provenance: FAIL: %s\n' "$*" >&2
    exit 1
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
lib="$tmp/lib"
mkdir -p "$lib"

# Only compilers may see -dumpmachine. On Perl it starts the debugger.
tool_log="$tmp/tool.log"
fake_tool="$tmp/fake-tool"
fake_compiler="$tmp/fake-compiler"
cat >"$fake_tool" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$VP_TEST_TOOL_LOG"
case "${0##*/}:$1" in
    fake-tool:--version) printf '\nfake-tool 1.0\n' ;;
    fake-compiler:--version) printf 'fake-cc 1.0\n' ;;
    fake-compiler:-dumpmachine) printf 'fake-target-linux-gnu\n' ;;
    *) exit 97 ;;
esac
EOF
cp "$fake_tool" "$fake_compiler"
chmod +x "$fake_tool" "$fake_compiler"
tool_identity="$(VP_TEST_TOOL_LOG="$tool_log" \
    vp_tool_identity_sha "$fake_tool")" || die "generic tool identity failed"
[[ "$(cat "$tool_log")" == "--version" ]] ||
    die "generic tool received compiler-only identity probe"
[[ "$tool_identity" == "$(vp_sha256_text "command=$fake_tool
version=fake-tool 1.0
executable_sha256=$(vp_sha256_file "$fake_tool")")" ]] ||
    die "generic tool identity did not capture the first non-empty version line"

# A wrapper can change CPU/sysroot flags without changing either probe.
compiler_probe() {
    : >"$tool_log" || die "could not reset compiler log"
    VP_TEST_TOOL_LOG="$tool_log" vp_compiler_identity_sha "$fake_compiler" ||
        die "$1 identity failed"
    [[ "$(cat "$tool_log")" == $'--version\n-dumpmachine' ]] ||
        die "$1 received unexpected probes"
}
compiler_identity="$(compiler_probe compiler)"
printf '%s\n' '# same probes, different injected flags' >>"$fake_compiler"
changed_compiler_identity="$(compiler_probe "changed compiler wrapper")"
[[ "$changed_compiler_identity" != "$compiler_identity" ]] ||
    die "compiler wrapper byte change did not invalidate toolchain identity"

fixture_descriptor() {
    printf 'schema=%s\narchive=lib%s.a\ncomponent=%s\nversion=%s' "$VP_SCHEMA" "$1" "$1" "$2"
}
descriptor_a="$(fixture_descriptor fixture 1.0)
source_url=https://example.invalid/fixture-1.0.tar.gz
source_sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
recipe_revision=fixture-r1
recipe_flags_sha256=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
toolchain_sha256=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
dependencies_sha256=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

printf 'archive-v1' >"$lib/libfixture.a"
vp_write_stamp "$lib" libfixture.a "$descriptor_a" ||
    die "could not write fixture stamp"
vp_verify_stamp "$lib" libfixture.a "$descriptor_a" ||
    die "fresh archive/stamp did not verify"

printf 'tampered' >>"$lib/libfixture.a"
if vp_verify_stamp "$lib" libfixture.a "$descriptor_a"; then
    die "stale archive bytes passed their old stamp"
fi

printf 'archive-v1' >"$lib/libfixture.a"
vp_write_stamp "$lib" libfixture.a "$descriptor_a" ||
    die "could not restore fixture stamp"
descriptor_b="${descriptor_a/recipe_revision=fixture-r1/recipe_revision=fixture-r2}"
if vp_verify_stamp "$lib" libfixture.a "$descriptor_b"; then
    die "changed recipe revision passed an old stamp"
fi

rm -f "$(vp_stamp_path "$lib" libfixture.a)"
if vp_verify_stamp "$lib" libfixture.a "$descriptor_a"; then
    die "missing stamp passed"
fi

# Dependency invalidation: a parent descriptor binds the complete dependency
# stamp hash. Rebuilding the dependency changes that hash and stales the parent.
stamp_dependency() {
    printf 'dep-v%s' "$1" >"$lib/libdep.a"
    vp_write_stamp "$lib" libdep.a "$(fixture_descriptor dep "$1")" ||
        die "could not stamp dependency version $1"
}
stamp_dependency 1
dep_sha="$(vp_stamp_sha256 "$lib" libdep.a)"
parent_descriptor="$(fixture_descriptor parent 1)
dependencies_sha256=$dep_sha"
printf 'parent-v1' >"$lib/libparent.a"
vp_write_stamp "$lib" libparent.a "$parent_descriptor" ||
    die "could not stamp parent"
vp_verify_stamp "$lib" libparent.a "$parent_descriptor" ||
    die "fresh dependency-bound parent did not verify"
stamp_dependency 2
new_dep_sha="$(vp_stamp_sha256 "$lib" libdep.a)"
new_parent_descriptor="${parent_descriptor/dependencies_sha256=$dep_sha/dependencies_sha256=$new_dep_sha}"
if vp_verify_stamp "$lib" libparent.a "$new_parent_descriptor"; then
    die "parent passed after its dependency provenance changed"
fi

# Committed archive integrity manifest: exact bytes pass; tampering fails.
printf 'committed-secp-fixture' >"$lib/libsecp256k1.a"
manifest="$tmp/libsecp256k1.manifest"
cat >"$manifest" <<EOF
schema=zclassic23.committed-vendor-manifest.v1
archive=libsecp256k1.a
archive_sha256=$(vp_sha256_file "$lib/libsecp256k1.a")
archive_size=$(wc -c <"$lib/libsecp256k1.a" | tr -d ' ')
source_status=legacy-import-source-unresolved
replacement_policy=source-proof-required
EOF
vp_verify_locked_manifest "$lib/libsecp256k1.a" "$manifest" \
    libsecp256k1.a || die "valid committed manifest did not verify"
printf 'x' >>"$lib/libsecp256k1.a"
if vp_verify_locked_manifest "$lib/libsecp256k1.a" "$manifest" \
        libsecp256k1.a; then
    die "tampered committed archive passed its manifest"
fi

repo_root="$(cd "$SCRIPT_DIR/../.." && pwd)"
vendor_builder="$repo_root/tools/scripts/build_vendor.sh"

# Optional host packages must not choose a different LevelDB recipe.  That
# once let hosts with CMake and hosts without it produce distinct, individually
# valid archives—and therefore different node action identities—from the same
# source commit.  The vendor graph now has one fixed direct-C++ route.
grep -Eq "leveldb\\)[[:space:]]+printf '%s' [\"']route=direct-cxx11;" \
        "$vendor_builder" ||
    die "LevelDB provenance does not declare the fixed direct-C++ route"
grep -Fq 'LEVELDB_PLATFORM="LEVELDB_PLATFORM_POSIX; env_posix.cc"' \
        "$vendor_builder" &&
grep -Fq 'LEVELDB_PLATFORM="LEVELDB_PLATFORM_WINDOWS; env_windows.cc"' \
        "$vendor_builder" &&
grep -Fq '$LEVELDB_PLATFORM; crc32c=off' "$vendor_builder" ||
    die "LevelDB provenance does not bind both platform source routes"
if grep -q 'command -v cmake' "$vendor_builder"; then
    die "LevelDB vendor route still depends on optional host CMake presence"
fi

# Cross-tree vendor archive cache. A restore must hand back the archive, its
# stamp and the headers the build installed; a corrupt, foreign or escaping
# bundle, a different key, and the hermetic/forced modes must all miss.
cache_src="$tmp/cache-vendor-src"
cache_dst="$tmp/cache-vendor-dst"
export VENDOR_ARCHIVE_CACHE="$tmp/cache-store"
mkdir -p "$cache_src/lib" "$cache_src/include" "$cache_dst/lib"
printf 'archive-bytes' >"$cache_src/lib/libz.a"
printf 'header-bytes' >"$cache_src/include/zlib.h"
# A parallel SQLite build installs its header during the same zlib build.
printf 'sibling-bytes' >"$cache_src/include/sqlite3.h"
printf 'config-bytes' >"$cache_src/include/zconf.h"
cache_desc="schema=test
archive=libz.a"
vp_write_stamp "$cache_src/lib" libz.a "$cache_desc"
vp_cache_save "$cache_src" zlib key1 lib/libz.a lib/.provenance/libz.a.stamp
bundle="$VENDOR_ARCHIVE_CACHE/zlib/key1/bundle.tar"
tar -tf "$bundle" >"$tmp/members" || die "missing zlib bundle"
if grep -Fxq 'include/sqlite3.h' "$tmp/members"; then
    die "zlib cache saved a concurrent SQLite header"
fi
vp_cache_restore "$cache_dst" zlib key2 libz.a &&
    die "vendor cache restored an entry saved under a different key"
check_zlib_restore() {
    for member in lib/libz.a include/zlib.h include/zconf.h; do
        cmp -s "$cache_src/$member" "$cache_dst/$member" ||
            die "restored $member differs"
    done
    vp_verify_stamp "$cache_dst/lib" libz.a "$cache_desc" ||
        die "restored stamp does not verify"
}
vp_cache_restore "$cache_dst" zlib key1 libz.a || die "vendor cache did not restore"
check_zlib_restore
vp_verify_stamp "$cache_dst/lib" libz.a "$cache_desc-changed" &&
    die "restored stamp verified against a different descriptor"
# Corrupt the stored bundle: the digest check must refuse it.
rm -rf "$cache_dst/lib" "$cache_dst/include"; mkdir -p "$cache_dst/lib"
printf 'x' >>"$bundle"
vp_cache_restore "$cache_dst" zlib key1 libz.a &&
    die "vendor cache restored a corrupt bundle"
[ ! -e "$cache_dst/lib/libz.a" ] || die "corrupt bundle was extracted"
# A bundle whose members escape lib/ and include/ is refused even with a
# matching digest.
mkdir -p "$VENDOR_ARCHIVE_CACHE/zlib/key3"
printf 'evil' >"$tmp/evil"
tar -C "$tmp" -cf "$VENDOR_ARCHIVE_CACHE/zlib/key3/bundle.tar" evil
vp_sha256_file "$VENDOR_ARCHIVE_CACHE/zlib/key3/bundle.tar" \
    >"$VENDOR_ARCHIVE_CACHE/zlib/key3/bundle.sha256"
vp_cache_restore "$cache_dst" zlib key3 libz.a &&
    die "vendor cache extracted a member outside lib/ and include/"

# A valid digest cannot compensate for a missing companion header.
check_zlib_absent() {
    for member in lib/libz.a lib/.provenance/libz.a.stamp include/zlib.h include/zconf.h; do
        [ ! -e "$cache_dst/$member" ] || die "refused $1 bundle installed $member"
    done
}
incomplete="$VENDOR_ARCHIVE_CACHE/zlib/incomplete"
mkdir -p "$incomplete"
tar -C "$cache_src" -cf "$incomplete/bundle.tar" lib/libz.a \
    lib/.provenance/libz.a.stamp include/zlib.h
vp_sha256_file "$incomplete/bundle.tar" >"$incomplete/bundle.sha256"
vp_cache_restore "$cache_dst" zlib incomplete libz.a &&
    die "vendor cache restored zlib without zconf.h"
check_zlib_absent incomplete

# Old timestamp-based bundles can have a valid digest and a foreign header.
# Reject the whole bundle before writing, or restore only the zlib files.
legacy="$VENDOR_ARCHIVE_CACHE/zlib/legacy"
mkdir -p "$legacy" "$cache_dst/include"
printf 'live-sqlite' >"$tmp/live-sqlite"
cp "$tmp/live-sqlite" "$cache_dst/include/sqlite3.h"
tar -C "$cache_src" -cf "$legacy/bundle.tar" lib/libz.a \
    lib/.provenance/libz.a.stamp include/zlib.h include/zconf.h include/sqlite3.h
vp_sha256_file "$legacy/bundle.tar" >"$legacy/bundle.sha256"
if vp_cache_restore "$cache_dst" zlib legacy libz.a; then
    check_zlib_restore
else
    check_zlib_absent mixed
fi
cmp -s "$tmp/live-sqlite" "$cache_dst/include/sqlite3.h" ||
    die "legacy zlib bundle replaced the live SQLite header"
vp_cache_enabled || die "vendor cache disabled by default"
ZCL_USE_CCACHE=0 vp_cache_enabled && die "vendor cache ignored ZCL_USE_CCACHE=0"
VENDOR_FORCE=1 vp_cache_enabled && die "vendor cache ignored VENDOR_FORCE=1"
VENDOR_NO_CACHE=1 vp_cache_enabled && die "vendor cache ignored VENDOR_NO_CACHE=1"
unset VENDOR_ARCHIVE_CACHE

# The default RGFW build excludes optional X11 headers and loader sonames.
presentation="$repo_root/contexts/explorer/modules/presentation"
modules="$repo_root/platform/modules"
presentation_cc() {
    mode=$1
    shift
    cc -std=c23 -I"$presentation/include" -I"$modules/base/include" \
        -I"$modules/util/include" -I"$modules/platform/include" \
        -I"$repo_root/vendor/x11/include" "$mode" "$presentation/src/presentation.c" \
        "$presentation/src/presentation_pages.c" "$@"
}
presentation_cc -MM "$presentation/src/presentation_bitmap.c" >"$tmp/presentation.d" ||
    die "could not derive presentation dependencies"
if grep -Eq 'X11/extensions/(Xrandr|XInput2)\.h' "$tmp/presentation.d"; then
    die "optional X11 extension header entered the presentation compile closure"
fi
presentation_cc -E >"$tmp/presentation.i" || die "could not preprocess presentation source"
if grep -Eq 'libXrandr|libXi\.so' "$tmp/presentation.i"; then
    die "optional X11 extension loader entered the presentation object source"
fi

printf 'test_vendor_provenance: OK\n'
