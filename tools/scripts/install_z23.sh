#!/usr/bin/env bash
# Copyright 2026 Rhett Creighton - Apache License 2.0
#
# install_z23.sh — fetch a packaged Z23 runtime, verify SHA256SUMS fail-closed,
# install to ~/.local, install the user service, and print ONE next command.
# Generations live at <prefix>/lib/z23/generations/<z23-sha256> with atomic
# current and last-good links. Reuse a directory only when SHA256SUMS match.
# Failed readiness rolls back, or clears a first activation. --rollback verifies
# then swaps links. --uninstall removes only the install and refuses /, $HOME,
# the datadir, app data, and any symlinked ancestor.
#
# Source is the first argument or Z23_RELEASE_SOURCE (URL or local directory).
# Any node that serves z23, the package-verify and acme helpers (or the
# zclassic23-* twins), and SHA256SUMS is valid. Nothing is copied until
# SHA256SUMS --strict passes. A remote digest comes from --manifest-sha256 or
# two agreeing --attest pins (see "Release pin" below).
#
# Usage:
#   install_z23.sh --source=<url> --manifest-sha256=<sha256-of-SHA256SUMS>
#   install_z23.sh --source=<url> --attest=baked=<pin> --attest=dns=<pin> \
#                  --attest-unreachable=repo=<reason>
#   install_z23.sh --source=<local-dir>|--selftest|--rollback|--uninstall
#   install_z23.sh --apps --source=<url-or-dir> [--manifest-sha256=<pin>]
#                  [--app-datadir=<dir>]  (no node service; Linux share files)
#   install_z23.sh --generation-status=<generation-dir>
#                  print generation name, SHA256SUMS z23, on-disk z23, provenance
#
# Env:
#   Z23_RELEASE_MANIFEST_SHA256
#                        expected SHA-256 of a remote SHA256SUMS (required
#                        for http(s); obtain independently of the mirror)
#   Z23_INSTALL_PREFIX   default $HOME/.local
#   Z23_UNIT_DIR         default $HOME/.config/systemd/user
#   Z23_LAUNCHD_DIR      default $HOME/Library/LaunchAgents
#   Z23_DATADIR          default $HOME/.zclassic-c23
#   Z23_SKIP_SYSTEMD=1   skip all service installation (tests/archives)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { printf 'install_z23: REFUSE: %s\n' "$*" >&2; exit 1; }
say() { printf 'install_z23: %s\n' "$*" >&2; }

NEXT_COMMAND="z23 status"
APPS_ONLY=0
APP_PROFILE=""
APP_PROFILE_EXPLICIT=0
DO_UNINSTALL=0
DO_ROLLBACK=0

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum <"$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 <"$1" | awk '{print $1}'
    else
        die "no SHA-256 tool (sha256sum or shasum) is available"
    fi
}
sha256_check_manifest() {
    local manifest="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$(dirname "$manifest")" && sha256sum -c --strict "$(basename "$manifest")")
    elif command -v shasum >/dev/null 2>&1; then
        # validate_manifest_contract already proves the exact strict grammar
        # has no GNU --strict switch, so it only has to check the bytes here.
        (cd "$(dirname "$manifest")" && shasum -a 256 -c "$(basename "$manifest")")
    else
        die "no SHA-256 tool (sha256sum or shasum) is available"
    fi
}
# Per-file ceilings and deadlines. An untrusted mirror cannot stream without bound.
REMOTE_MANIFEST_MAX_BYTES=2048
REMOTE_NODE_MAX_BYTES=$((64 * 1024 * 1024))
REMOTE_VERIFIER_MAX_BYTES=$((128 * 1024 * 1024))
REMOTE_ACME_MAX_BYTES=$((32 * 1024 * 1024))
REMOTE_CONNECT_TIMEOUT_SECONDS=10
REMOTE_MANIFEST_MAX_TIME_SECONDS=30
REMOTE_PAYLOAD_MAX_TIME_SECONDS=300
CURL_MINIMUM_VERSION="8.4.0"
# Release pin: the mirror is not the authority for SHA256SUMS. Two of three
# origins (baked, dns, repo) must agree. Disagreement or fewer than two
# answers refuses. Unreachable is not disagreement. This file judges alone.
#   --attest=<origin>=z23-pin-v1:<manifest-sha256>:<installer-sha256>
#   --attest-unreachable=<origin>=<reason>
ATTEST_ORIGINS_KNOWN=" baked dns repo "
ATTEST_PIN_UNSET=0000000000000000000000000000000000000000000000000000000000000000
ATTEST_SEEN=" "
ATTEST_OK=""
ATTEST_OK_COUNT=0
ATTEST_DOWN=""
ATTESTED_MANIFEST_SHA256=""
# zcl-identity-parser-allow: shipped alone, so the two-digest pin stays inline.
attest_is_sha256() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
    return 0
}
# z23-pin-v1:<64 hex>:<64 hex>, one argv element, no spaces.
attest_valid_pin() {
    local rest manifest installer
    # A gatherer must report it as an unreachable source, never attest it.
    case "$1" in
        "z23-pin-v1:$ATTEST_PIN_UNSET:$ATTEST_PIN_UNSET") return 1 ;;
    esac
    rest="${1#z23-pin-v1:}"
    [ "$rest" != "$1" ] || return 1
    manifest="${rest%%:*}"
    [ "$manifest" != "$rest" ] || return 1
    installer="${rest#*:}"
    case "$installer" in *:*) return 1 ;; esac
    # Length checks stay inline: this script is fetched and run standalone.
    [ "${#manifest}" -eq 64 ] && [ "${#installer}" -eq 64 ] || return 1
    case "$manifest" in *[!0-9a-f]*) return 1 ;; esac
    case "$installer" in *[!0-9a-f]*) return 1 ;; esac
    return 0
}
attest_claim_origin() {
    case "$ATTEST_ORIGINS_KNOWN" in
        *" $1 "*) ;;
        *) die "unknown attestation origin: $1" ;;
    esac
    case "$ATTEST_SEEN" in
        *" $1 "*) die "attestation origin named twice: $1" ;;
    esac
    ATTEST_SEEN="$ATTEST_SEEN$1 "
}
attest_record() {
    attest_claim_origin "$1"
    attest_valid_pin "$2" \
        || die "attestation from $1 is not a z23-pin-v1:<sha256>:<sha256> record"
    ATTEST_OK="$ATTEST_OK$1 $2"$'\n'
    ATTEST_OK_COUNT=$((ATTEST_OK_COUNT + 1))
}
attest_record_unreachable() {
    attest_claim_origin "$1"
    case "$2" in
        ''|*[!a-z0-9-]*) die "unreachable reason for $1 must be lowercase-dash text" ;;
    esac
    ATTEST_DOWN="$ATTEST_DOWN$1 $2"$'\n'
}
# Sets ATTESTED_MANIFEST_SHA256 in this shell, or dies. Not a subshell.
attest_resolve_manifest() {
    local origin pin reason first_origin="" first_pin="" unreachable="" rest
    while read -r origin reason; do
        [ -n "$origin" ] || continue
        unreachable="$unreachable${unreachable:+, }$origin=$reason"
    done <<<"$ATTEST_DOWN"
    while read -r origin pin; do
        [ -n "$origin" ] || continue
        if [ -z "$first_pin" ]; then
            first_origin="$origin"
            first_pin="$pin"
            continue
        fi
        [ "$pin" = "$first_pin" ] && continue
        say "attested pin $first_origin=$first_pin"
        say "attested pin $origin=$pin"
        die "release pin disagreement between $first_origin and $origin — refusing to install either"
    done <<<"$ATTEST_OK"
    if [ "$ATTEST_OK_COUNT" -lt 2 ]; then
        die "release pin quorum: $ATTEST_OK_COUNT of 3 sources answered, two independent sources are required (unreachable: ${unreachable:-none})"
    fi
    [ "$ATTEST_OK_COUNT" -ge 3 ] \
        || say "release pin agreed by $ATTEST_OK_COUNT of 3 sources (unreachable: ${unreachable:-none})"
    rest="${first_pin#z23-pin-v1:}"
    ATTESTED_MANIFEST_SHA256="${rest%%:*}"
}
INSTALL_STAGE=""
INSTALL_STAGE_PARENT=""
INSTALL_DOCS_SOURCE=""

cleanup_macos_incoming() {
    if [ -n "${MACOS_INCOMING:-}" ]; then
        case "$MACOS_INCOMING" in
            "${MACOS_GENERATIONS:-/invalid}"/.incoming.??????)
                find -P "$MACOS_INCOMING" -xdev -type d -exec chmod u+w {} +
                find "$MACOS_INCOMING" -xdev -depth -delete
                ;;
            *)
                printf 'install_z23: REFUSE: internal macOS generation cleanup path escaped its parent\n' >&2
                return 1
                ;;
        esac
        MACOS_INCOMING=""
    fi
}
cleanup_install_stage() {
    cleanup_macos_incoming
    [ -n "$INSTALL_STAGE" ] || return 0
    case "$INSTALL_STAGE" in
        "$INSTALL_STAGE_PARENT"/zcl-install-z23.??????) ;;
        *)
            printf 'install_z23: REFUSE: internal cleanup path escaped the install staging directory\n' >&2
            return 1
            ;;
    esac
    [ ! -e "$INSTALL_STAGE" ] \
        || find "$INSTALL_STAGE" -xdev -depth -delete
    INSTALL_STAGE=""
    INSTALL_DOCS_SOURCE=""
}
prepare_bundled_docs() {
    local stage="$1" scratch root result rc timeout_cmd=""
    local -a runner=("$stage/z23")
    local -a args
    [ -n "$(manifest_digest_of "$stage" docs.bundle)" ] || return 0
    [ "$(wc -c <"$stage/docs.root" | tr -d ' ')" -eq 65 ] && \
        LC_ALL=C grep -Ex '[0-9a-f]{64}' "$stage/docs.root" >/dev/null || die "invalid verified docs root"
    IFS= read -r root <"$stage/docs.root" || die "cannot read verified docs root"
    scratch="$(mktemp -d "$stage/docs-scratch.XXXXXX")" || die "cannot stage verified docs"
    scratch="$(cd "$scratch" && pwd -P)" || die "cannot resolve docs scratch"
    mkdir -m 700 "$scratch/docs" || die "cannot prepare docs checkout"
    if command -v timeout >/dev/null 2>&1; then timeout_cmd=timeout
    elif command -v gtimeout >/dev/null 2>&1; then timeout_cmd=gtimeout
    fi
    [ -z "$timeout_cmd" ] || runner=("$timeout_cmd" 120 "$stage/z23")
    args=("--bundle=$stage/docs.bundle" "--source_root=$root" "--destination=$scratch/docs")
    rc=0
    result="$("${runner[@]}" zcode workspace source bundle materialize \
        "${args[@]}" --json </dev/null)" || rc=$?
    case "$rc:$result" in
        0:*'"ok":true'*'"checked_out":true'*) result=checked_out=true ;;
        2:*'"code":"UNKNOWN_COMMAND"'*'"evidence":"zcode.workspace.source.bundle.materialize"'*|2:*'"code":"DISPOSABLE_PATH_UNSUPPORTED"'*)
            mkdir -m 700 "$scratch/cas" || die "cannot prepare docs checkout"
            result="$("${runner[@]}" zcode workspace source bundle checkout "${args[@]}" \
                "--workspace=$scratch/cas" --field=checked_out </dev/null)" || die "verified docs checkout failed" ;;
        *) die "verified docs materialization failed" ;;
    esac
    [ "$result" = 'checked_out=true' ] && [ -f "$scratch/docs/README.md" ] || die "verified docs checkout incomplete"
    [ -z "$(find "$scratch/docs" -type f ! -name '*.md' -print -quit)" ] || die "verified docs contain non-Markdown files"
    INSTALL_DOCS_SOURCE="$scratch/docs"
}
RELEASE_MEMBERS_LEGACY="AGENT_CARD.md z23 zclassic23 zclassic23-package-verify zclassic23-acme"
RELEASE_MEMBERS="AGENT_CARD.md z23 zclassic23 z23-package-verify zclassic23-package-verify z23-acme zclassic23-acme"
APP_SOURCE_MEMBERS="z23-skycombat installed-source.json source.bundle manifest.wire recipe.wire app-build.wire" APP_TASKS_MEMBERS="tasks.z23share tasks-source.root"
APP_DESKTOP_MEMBERS="org.zclassic.SkyCombat.desktop org.zclassic.ZClassic23.desktop org.zclassic.ZClassic23.svg org.zclassic.ZClassic23.xml"
APP_MACOS_MEMBERS="z23-app-macos Z23Apps-Info.plist"
APP_TOOLCHAIN_MEMBERS="app-toolchain.json app-toolchain.bundle"
REMOTE_CARD_MAX_BYTES=$((64 * 1024))

payload_max_bytes() {
    case "$1" in
        z23|zclassic23) printf '%s\n' "$REMOTE_NODE_MAX_BYTES" ;;
        z23-package-verify|zclassic23-package-verify)
            printf '%s\n' "$REMOTE_VERIFIER_MAX_BYTES" ;;
        z23-acme|zclassic23-acme) printf '%s\n' "$REMOTE_ACME_MAX_BYTES" ;;
        AGENT_CARD.md) printf '%s\n' "$REMOTE_CARD_MAX_BYTES" ;;
        docs.root|tasks-source.root) printf '%s\n' 65 ;;
        docs.bundle|z23-skycombat|z23-tasks|source.bundle|tasks.z23share|app-toolchain.bundle) printf '%s\n' "$((64 * 1024 * 1024))" ;;
        z23-app-macos) printf '%s\n' "$((4 * 1024 * 1024))" ;;
        Z23Apps-Info.plist) printf '%s\n' 65536 ;;
        installed-source.json|app-toolchain.json) printf '%s\n' 4096 ;;
        manifest.wire) printf '%s\n' "$((1024 * 1024))" ;;
        recipe.wire) printf '%s\n' "$((256 * 1024))" ;;
        app-build.wire) printf '%s\n' 240 ;;
        org.zclassic.SkyCombat.desktop|org.zclassic.ZClassic23.desktop|org.zclassic.ZClassic23.svg|org.zclassic.ZClassic23.xml)
            printf '%s\n' 65536 ;;
        *) return 1 ;;
    esac
}
manifest_members() {
    awk '{print $2}' "$1/SHA256SUMS"
}
manifest_alias_source() {
    local dir="$1" name="$2" source_name
    case "$name" in
        zclassic23|zclassic23-package-verify|zclassic23-acme) source_name="z23${name#zclassic23}" ;;
        *) return 0 ;;
    esac
    [ -z "$(manifest_digest_of "$dir" "$source_name")" ] || printf '%s\n' "$source_name"
}
RELEASE_NAMES_CURRENT=$'AGENT_CARD.md\nz23\nz23-acme\nz23-package-verify\nzclassic23\nzclassic23-acme\nzclassic23-package-verify'
RELEASE_NAMES_LEGACY=$'AGENT_CARD.md\nz23\nzclassic23\nzclassic23-acme\nzclassic23-package-verify'
RELEASE_NAMES_APP=$'AGENT_CARD.md\napp-build.wire\ninstalled-source.json\nmanifest.wire\nrecipe.wire\nsource.bundle\nz23\nz23-acme\nz23-package-verify\nz23-skycombat\nzclassic23\nzclassic23-acme\nzclassic23-package-verify'
RELEASE_NAMES_APP_DESKTOP=$'AGENT_CARD.md\napp-build.wire\ninstalled-source.json\nmanifest.wire\norg.zclassic.SkyCombat.desktop\norg.zclassic.ZClassic23.desktop\norg.zclassic.ZClassic23.svg\norg.zclassic.ZClassic23.xml\nrecipe.wire\nsource.bundle\nz23\nz23-acme\nz23-package-verify\nz23-skycombat\nzclassic23\nzclassic23-acme\nzclassic23-package-verify'

RELEASE_NAMES_APP_TOOLCHAIN="$(printf '%s\n' "$RELEASE_NAMES_APP_DESKTOP" app-toolchain.json app-toolchain.bundle | LC_ALL=C sort)"
RELEASE_NAMES_APP_MACOS="$(printf '%s\n' "$RELEASE_NAMES_APP" z23-app-macos Z23Apps-Info.plist | LC_ALL=C sort)"

validate_manifest_contract() {
    local manifest="$1" bytes lines matching names dir name twin tasks_count
    [ -f "$manifest" ] || die "SHA256SUMS missing after fetch"
    bytes="$(wc -c <"$manifest" | tr -d ' ')"
    [ "$bytes" -le "$REMOTE_MANIFEST_MAX_BYTES" ] \
        || die "SHA256SUMS exceeds $REMOTE_MANIFEST_MAX_BYTES bytes"
    lines="$(wc -l <"$manifest" | tr -d ' ')"
    matching="$(LC_ALL=C grep -Ec \
        '^[0-9a-f]{64}  (AGENT_CARD\.md|docs\.(root|bundle)|z23|zclassic23|z23-package-verify|zclassic23-package-verify|z23-acme|zclassic23-acme|z23-skycombat|z23-tasks|z23-app-macos|Z23Apps-Info\.plist|installed-source\.json|source\.bundle|manifest\.wire|recipe\.wire|app-build\.wire|app-toolchain\.(json|bundle)|tasks\.z23share|tasks-source\.root|org\.zclassic\.SkyCombat\.desktop|org\.zclassic\.ZClassic23\.(desktop|svg|xml))$' \
        "$manifest" || true)"
    { [ "$lines" -eq 5 ] || [ "$lines" -eq 7 ] || [ "$lines" -eq 9 ] || [ "$lines" -eq 13 ] || [ "$lines" -eq 15 ] || [ "$lines" -eq 17 ] || [ "$lines" -eq 19 ] || [ "$lines" -eq 21 ] || [ "$lines" -eq 23 ]; } && [ "$matching" -eq "$lines" ] \
        || die "SHA256SUMS must contain a supported exact release set with an optional complete docs pair"
    names="$(awk '{print $2}' "$manifest" | LC_ALL=C sort)"
    local docs_count
    docs_count="$(printf '%s\n' "$names" | grep -Ec '^docs\.(bundle|root)$' || true)"
    [ "$docs_count" -eq 0 ] || [ "$docs_count" -eq 2 ] || die "docs bundle and root must appear together"
    if [ "$docs_count" -eq 2 ]; then
        [ "$(printf '%s\n' "$names" | grep -xc 'docs.bundle')" -eq 1 ] && \
        [ "$(printf '%s\n' "$names" | grep -xc 'docs.root')" -eq 1 ] || die "duplicate docs member"
        names="$(printf '%s\n' "$names" | grep -Ev '^docs\.(bundle|root)$')"
    fi
    tasks_count="$(printf '%s\n' "$names" | grep -Ec '^(tasks\.z23share|tasks-source\.root)$' || true)"
    if [ "$tasks_count" -ne 0 ]; then
        [ "$tasks_count" -eq 2 ] && [ "$(printf '%s\n' "$names" | grep -xc tasks.z23share)" -eq 1 ] && [ "$(printf '%s\n' "$names" | grep -xc tasks-source.root)" -eq 1 ] || die "Tasks share and root must appear together exactly once"
        names="$(printf '%s\n' "$names" | grep -Ev '^(tasks\.z23share|tasks-source\.root)$')"; [ "$names" != "$RELEASE_NAMES_CURRENT" ] && [ "$names" != "$RELEASE_NAMES_LEGACY" ] || die "Tasks share requires an app payload"
    fi
    if [ -n "$(manifest_digest_of "$(dirname "$manifest")" z23-tasks)" ]; then
        [ "$tasks_count" -eq 0 ] || die "binary Tasks and signed share are mutually exclusive"; [ "$(printf '%s\n' "$names" | grep -xc z23-tasks)" -eq 1 ] && [ -z "$(manifest_digest_of "$(dirname "$manifest")" z23-skycombat)" ] || die "binary Tasks must replace the game"
        names="$(printf '%s\n' "$names" | sed 's/^z23-tasks$/z23-skycombat/' | LC_ALL=C sort)"
    fi
    [ "$names" = "$RELEASE_NAMES_CURRENT" ] || [ "$names" = "$RELEASE_NAMES_LEGACY" ] || [ "$names" = "$RELEASE_NAMES_APP" ] || [ "$names" = "$RELEASE_NAMES_APP_MACOS" ] || [ "$names" = "$RELEASE_NAMES_APP_DESKTOP" ] || [ "$names" = "$RELEASE_NAMES_APP_TOOLCHAIN" ] \
        || die "SHA256SUMS must name each required release member exactly once"
    dir="$(dirname "$manifest")"
    for name in zclassic23 zclassic23-package-verify zclassic23-acme; do
        twin="$(manifest_alias_source "$dir" "$name")"
        [ -n "$twin" ] || continue
        [ "$(manifest_digest_of "$dir" "$twin")" = "$(manifest_digest_of "$dir" "$name")" ] \
            || die "SHA256SUMS gives $twin and $name different digests — refusing to guess which one is real"
    done
}
validate_payload_sizes() {
    local dir="$1" name bytes maximum
    for name in $(manifest_members "$dir"); do
        [ -f "$dir/$name" ] || die "verified payload missing $name"
        maximum="$(payload_max_bytes "$name")"
        bytes="$(wc -c <"$dir/$name" | tr -d ' ')"
        [ "$bytes" -le "$maximum" ] \
            || die "$name exceeds its $maximum-byte release ceiling"
    done
}
manifest_digest_of() {
    awk -v want="$2" '$2 == want { print $1; exit }' "$1/SHA256SUMS"
}
# Alias rows must copy the verified z23-named twin. A split digest already refused.
materialize_alias() {
    local dir="$1" name="$2" source_name="$3"
    [ -f "$dir/$source_name" ] \
        || die "release members are out of order: $name precedes $source_name"
    ln -f -- "$dir/$source_name" "$dir/$name" 2>/dev/null \
        || cp -f -- "$dir/$source_name" "$dir/$name" \
        || die "could not materialize $name from the identical $source_name"
}
materialize_aliases() {
    local dir="$1" name source_name
    while read -r _ name; do
        source_name="$(manifest_alias_source "$dir" "$name")"
        [ -z "$source_name" ] || materialize_alias "$dir" "$name" "$source_name"
    done <"$dir/SHA256SUMS"
}
curl_bounded() {
    local url="$1" dest="$2" maximum_bytes="$3" maximum_seconds="$4"
    local started="$SECONDS" remaining="$maximum_seconds" elapsed rc attempt=1
    while :; do
        if curl --connect-timeout "$REMOTE_CONNECT_TIMEOUT_SECONDS" \
            --max-time "$remaining" --max-filesize "$maximum_bytes" \
            -fsSL "$url" -o "$dest"; then
            return 0
        else
            rc=$?
        fi
        [ "$rc" -eq 18 ] && [ "$attempt" -lt 3 ] || return "$rc"
        elapsed=$((SECONDS - started))
        [ "$elapsed" -ge 0 ] || return "$rc"
        remaining=$((maximum_seconds - elapsed - 1))
        [ "$remaining" -gt 0 ] || return "$rc"
        rm -f -- "$dest" || return 1
        attempt=$((attempt + 1))
        say "download interrupted; retrying from the beginning (attempt $attempt of 3)"
    done
}
require_bounded_curl() {
    local first version major minor
    first="$(curl --version 2>/dev/null | sed -n '1p')" \
        || die "curl $CURL_MINIMUM_VERSION or newer is required for bounded remote fetches"
    version="${first#curl }"
    [ "$version" != "$first" ] || die "could not parse curl version; $CURL_MINIMUM_VERSION or newer is required"
    version="${version%% *}"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || die "could not parse curl version '$version'; $CURL_MINIMUM_VERSION or newer is required"
    IFS=. read -r major minor _ <<<"$version"
    if [ "$major" -lt 8 ] || { [ "$major" -eq 8 ] && [ "$minor" -lt 4 ]; }; then
        die "curl $version is too old; $CURL_MINIMUM_VERSION or newer is required for bounded remote fetches"
    fi
}
fetch_into() {
    local src="$1" dest="$2" expected_manifest_sha256="$3"
    mkdir -p "$dest"
    case "$src" in
        http://*|https://*)
            attest_is_sha256 "$expected_manifest_sha256" \
                || die "remote source requires --manifest-sha256=<64 lowercase hex>, obtained independently of the mirror"
            command -v curl >/dev/null 2>&1 || die "curl is required to fetch $src"
            require_bounded_curl
            curl_bounded "$src/SHA256SUMS" "$dest/SHA256SUMS" \
                "$REMOTE_MANIFEST_MAX_BYTES" \
                "$REMOTE_MANIFEST_MAX_TIME_SECONDS" \
                || die "could not fetch $src/SHA256SUMS"
            [ -s "$dest/SHA256SUMS" ] || die "empty SHA256SUMS from $src"
            local got_manifest_sha256 name
            got_manifest_sha256="$(sha256_file "$dest/SHA256SUMS")"
            [ "$got_manifest_sha256" = "$expected_manifest_sha256" ] \
                || die "remote SHA256SUMS digest mismatch — refusing to fetch payloads"
            validate_manifest_contract "$dest/SHA256SUMS"

            while read -r _ name; do
                [ -z "$(manifest_alias_source "$dest" "$name")" ] || continue
                curl_bounded "$src/$name" "$dest/$name" \
                    "$(payload_max_bytes "$name")" \
                    "$REMOTE_PAYLOAD_MAX_TIME_SECONDS" \
                    || die "could not fetch $src/$name"
            done <"$dest/SHA256SUMS"
            materialize_aliases "$dest"
            ;;
        *)
            [ -d "$src" ] || die "source is not a directory or http(s) URL: $src"
            [ -f "$src/SHA256SUMS" ] || die "SHA256SUMS missing in $src"
            [ "$(wc -c <"$src/SHA256SUMS" | tr -d ' ')" -le "$REMOTE_MANIFEST_MAX_BYTES" ] \
                || die "SHA256SUMS exceeds $REMOTE_MANIFEST_MAX_BYTES bytes before copy"
            cp -f -- "$src/SHA256SUMS" "$dest/SHA256SUMS"
            validate_manifest_contract "$dest/SHA256SUMS"
            # An independently obtained digest binds a local directory too:
            if [ -n "$expected_manifest_sha256" ]; then
                local got_local_sha256
                got_local_sha256="$(sha256_file "$dest/SHA256SUMS")"
                [ "$got_local_sha256" = "$expected_manifest_sha256" ] \
                    || die "SHA256SUMS digest mismatch in $src — refusing to install"
            fi
            local name
            while read -r _ name; do
                [ -z "$(manifest_alias_source "$dest" "$name")" ] || continue
                [ -f "$src/$name" ] || die "listed file missing: $src/$name"
                [ "$(wc -c <"$src/$name" | tr -d ' ')" -le "$(payload_max_bytes "$name")" ] \
                    || die "$name exceeds its release ceiling before copy"
                cp -f -- "$src/$name" "$dest/$name"
            done <"$dest/SHA256SUMS"
            materialize_aliases "$dest"
            # Sidecar is extra evidence, not a SHA256SUMS member.
            if [ -f "$src/z23.tor-stamp" ]; then
                cp -f -- "$src/z23.tor-stamp" "$dest/z23.tor-stamp" \
                    || die "could not copy z23.tor-stamp from $src"
            fi
            ;;
    esac
}
# tor: full is required. Stub, timeout, a missing line, or a bad exit refuses.
# A foreign binary may use a sidecar bound to the verified z23 digest.
TOR_STUB_REFUSAL='refusing to package a tor=stub binary: it cannot reach the onion network; rebuild with make tor-full'
verify_release_not_tor_stub() {
    local dir="$1" node="$1/z23" sidecar="$1/z23.tor-stamp"
    local stamp="" sidecar_binary_sha256="" rc=0 budget out err timeout_cmd="" line
    [ -f "$node" ] || die "tor_stamp_unreadable: $TOR_STUB_REFUSAL (the release at $dir has no z23)"

    refuse_tor_stamp() {
        local reason="$1" detail="$2"
        die "$reason: $TOR_STUB_REFUSAL ($detail)"
    }

    # Read every line: tor: and binary_sha256 may arrive in either order.
    stamp_from_text() {
        stamp=""
        sidecar_binary_sha256=""
        while IFS= read -r line || [ -n "$line" ]; do
            line="${line%$'\r'}"
            case "$line" in
                'tor: full') stamp=full ;;
                'tor: stub') stamp=stub ;;
                'binary_sha256: '*) sidecar_binary_sha256="${line#binary_sha256: }" ;;
            esac
        done
        return 0
    }

    # Sidecar is only for a binary this host cannot execute. It must bind the
    # z23 digest SHA256SUMS already verified; an unbound "tor: full" is refused.
    read_sidecar_stamp() {
        [ -f "$sidecar" ] || refuse_tor_stamp tor_stamp_sidecar_missing \
            "the release at $dir is not executable here and carries no z23.tor-stamp sidecar"
        stamp=""
        stamp_from_text <"$sidecar"
        case "$stamp" in
            full)
                local expected_sha256
                expected_sha256="$(manifest_digest_of "$dir" z23)"
                [ -n "$expected_sha256" ] || refuse_tor_stamp tor_stamp_unbound \
                    "the release at $dir has no z23 row in SHA256SUMS to bind the sidecar to"
                [ -n "$sidecar_binary_sha256" ] || refuse_tor_stamp tor_stamp_unbound \
                    "the release at $dir sidecar has no binary_sha256 line, so nothing binds it to this payload"
                [ "$sidecar_binary_sha256" = "$expected_sha256" ] || refuse_tor_stamp tor_stamp_unbound \
                    "the release at $dir sidecar's binary_sha256 does not match the checksummed z23 payload"
                return 0
                ;;
            stub)
                refuse_tor_stamp tor_stamp_stub \
                    "the release at $dir sidecar reports tor: stub"
                ;;
            *)
                refuse_tor_stamp tor_stamp_unreadable \
                    "the release at $dir sidecar is not an exact tor: full/stub line"
                ;;
        esac
    }

    chmod u+x "$node" 2>/dev/null || true

    budget="${Z23_INSTALL_TOR_STAMP_TIMEOUT:-10}"
    case "$budget" in
        ''|*[!0-9]*|0) budget=10 ;;
    esac

    out="$(mktemp "$dir/.tor-stamp-out.XXXXXX")" \
        || die "tor_stamp_unreadable: $TOR_STUB_REFUSAL (could not stage a stamp capture at $dir)"
    err="$(mktemp "$dir/.tor-stamp-err.XXXXXX")" \
        || die "tor_stamp_unreadable: $TOR_STUB_REFUSAL (could not stage a stamp capture at $dir)"

    if command -v timeout >/dev/null 2>&1; then
        timeout_cmd=timeout
    elif command -v gtimeout >/dev/null 2>&1; then
        timeout_cmd=gtimeout
    fi

    rc=0
    if [ -n "$timeout_cmd" ]; then
        "$timeout_cmd" "$budget" "$node" -version </dev/null >"$out" 2>"$err" \
            || rc=$?
    else
        "$node" -version </dev/null >"$out" 2>"$err" &
        local pid=$!
        local waited=0
        while [ "$waited" -lt "$budget" ]; do
            if ! kill -0 "$pid" 2>/dev/null; then
                wait "$pid" || rc=$?
                break
            fi
            sleep 1
            waited=$((waited + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            rc=124
        fi
    fi

    if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
        rm -f -- "$out" "$err"
        refuse_tor_stamp tor_stamp_timeout \
            "the release at $dir did not print a tor stamp before the ${budget}s deadline"
    fi

    if [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] ||
       grep -qiE 'Exec format error|cannot execute binary file' "$err"; then
        rm -f -- "$out" "$err"
        if [ "$APPS_ONLY" = 1 ]; then
            die "apps_runtime_unavailable: this app release cannot run here; choose a compatible release"
        fi
        read_sidecar_stamp
        return 0
    fi

    stamp_from_text <"$out"
    case "$stamp" in
        stub)
            rm -f -- "$out" "$err"
            refuse_tor_stamp tor_stamp_stub \
                "the release at $dir reports tor: stub"
            ;;
        full)
            if [ "$rc" -ne 0 ]; then
                rm -f -- "$out" "$err"
                refuse_tor_stamp tor_stamp_unreadable \
                    "the release at $dir printed tor: full but -version exited $rc"
            fi
            rm -f -- "$out" "$err"
            return 0
            ;;
        *)
            rm -f -- "$out" "$err"
            if [ "$rc" -ne 0 ]; then
                refuse_tor_stamp tor_stamp_unreadable \
                    "the release at $dir -version exited $rc with no tor stamp"
            fi
            refuse_tor_stamp tor_stamp_missing \
                "the release at $dir printed no tor: stamp, so nothing proves it links real Tor"
            ;;
    esac
}
verify_strict() {
    local dir="$1"
    validate_payload_sizes "$dir"
    sha256_check_manifest "$dir/SHA256SUMS" >/dev/null \
        || die "SHA256SUMS mismatch — refusing to install"
    verify_release_not_tor_stub "$dir"
}
atomic_relative_link() {
    local target="$1" link="$2" tmp="$2.new.$$"
    rm -f -- "$tmp"
    ln -s "$target" "$tmp" || return 1
    if mv -fT -- "$tmp" "$link" 2>/dev/null; then
        return 0
    fi
    mv -fh -- "$tmp" "$link"
}
# Create directories without loosening an existing mode or the caller umask.
install_directories() (
    umask go-w
    mkdir -p "$@"
)

# Docs come from Z23_INSTALL_DOCS_DIR, the fetched tree, or the checkout.
install_docs() {
    local prefix="$1" share="$1/share/z23" src old="" stage
    src="${Z23_INSTALL_DOCS_DIR:-${INSTALL_DOCS_SOURCE:-$SCRIPT_DIR/../../docs}}"
    if [ ! -f "$src/README.md" ]; then
        say "no docs tree at $src; z23 wiki will report DOCS_UNAVAILABLE" >&2
        return 0
    fi
    install_directories "$share"
    [ ! -e "$share/docs" ] || [ -L "$share/docs" ] \
        || die "$share/docs exists and is not an installer-managed link"
    [ ! -L "$share/docs" ] || old="$(readlink "$share/docs")"
    stage="$(mktemp -d "$share/docs.XXXXXX")" || die "could not stage the docs tree"
    (cd "$src" && find . -type f -name "*.md" -exec sh -c \
        "d=\$1; shift; for f; do mkdir -p \"\$d/\${f%/*}\" && cp -- \"\$f\" \"\$d/\$f\" || exit 1; done" \
        sh "$stage" {} +) || die "could not copy the docs tree"
    chmod 755 "$stage"
    atomic_relative_link "${stage##*/}" "$share/docs" \
        || die "could not link the installed docs tree"
    case "$old" in
        docs.??????) find "$share/$old" -xdev -depth -delete ;;
    esac
}
has_app_source() {
    local app; for app in skycombat tasks; do [ -n "$(manifest_digest_of "$1" "z23-$app")" ] && return 0; done; return 1
}
app_payload_members() {
    if [ -n "$(manifest_digest_of "$1" z23-tasks)" ]; then printf '%s\n' "z23-tasks ${APP_SOURCE_MEMBERS#z23-skycombat }"; else printf '%s\n' "$APP_SOURCE_MEMBERS"; fi
    if [ -n "$(manifest_digest_of "$1" tasks.z23share)" ]; then printf '%s\n' "$APP_TASKS_MEMBERS"; fi
    local entry name members
    for entry in "z23-app-macos:$APP_MACOS_MEMBERS" "org.zclassic.ZClassic23.desktop:$APP_DESKTOP_MEMBERS" \
                 "app-toolchain.json:$APP_TOOLCHAIN_MEMBERS" "docs.bundle:"$'docs.bundle\ndocs.root'; do
        name=${entry%%:*}; members=${entry#*:}
        [ -z "$(manifest_digest_of "$1" "$name")" ] || printf '%s\n' "$members"
    done
}
# Copy every app member named by the verified manifest, then re-hash it.
install_app_members() {
    local stage="$1" dest="$2" name
    for name in $(app_payload_members "$stage"); do
        case "$name" in
        z23-*) install -m 555 "$stage/$name" "$dest/$name" || die "could not install $name" ;;
        *) install -m 444 "$stage/$name" "$dest/$name" || die "could not install $name" ;;
        esac
        [ "$(sha256_file "$dest/$name")" = "$(manifest_digest_of "$stage" "$name")" ] \
            || die "installed app member differs: $name"
    done
}
verify_tasks_share() {
    local stage="$1" dest="$2" verified actual expected name; [ -n "$(manifest_digest_of "$stage" tasks.z23share)" ] || return 0
    verified="$("$stage/z23" zcode package bundle verify "--file=$dest/tasks.z23share")" || die "Tasks share verification refused"
    name="$(printf '%s\n' "$verified" | sed -n 's/.*"name":"\([^"]*\)".*/\1/p')"; actual="$(printf '%s\n' "$verified" | sed -n 's/.*"package_root":"\([0-9a-f][0-9a-f]*\)".*/\1/p')"; expected="$(sed -n '1p' "$dest/tasks-source.root")"; [ "${name##*/}" = "ztasks" ] && [ "$actual" = "$expected" ] || die "Tasks share identity differs from its retained root"
}
install_app_source_linux() {
    local stage="$1" prefix="$2" root id dest incoming name app="${3:-skycombat}"
    has_app_source "$stage" || return 0
    root="$prefix/share/z23/apps"
    [ ! -L "$root" ] || die "apps installation directory must not be a symlink"
    install_directories "$root"
    id="$(sha256_file "$stage/SHA256SUMS")"
    dest="$root/$id"
    if [ -e "$dest" ] || [ -L "$dest" ]; then
        [ -d "$dest" ] && [ ! -L "$dest" ] || die "app source generation is not a real directory"
        for name in $(app_payload_members "$stage") SHA256SUMS; do
            cmp -s "$stage/$name" "$dest/$name" || die "app source generation collision: $id"
        done
        verify_tasks_share "$stage" "$dest"
    else
        incoming="$(mktemp -d "$root/.incoming.XXXXXX")" || die "cannot stage app source"
        install_app_members "$stage" "$incoming"
        verify_tasks_share "$stage" "$incoming"
        install -m 444 "$stage/SHA256SUMS" "$incoming/SHA256SUMS"
        [ ! -e "$dest" ] && [ ! -L "$dest" ] || die "app source destination appeared"
        mv -Tn -- "$incoming" "$dest" || die "cannot commit app source generation"
        [ ! -e "$incoming" ] || die "app source destination appeared; staging retained"
        chmod 555 "$dest"
    fi
    [ "$(sha256_file "$prefix/bin/z23")" = "$(manifest_digest_of "$dest" z23)" ] \
        || die "installed node is outside the retained app release manifest"
    [ ! -e "$root/$app" ] || [ -L "$root/$app" ] || die "$app source selector is not an installer-managed link"
    atomic_relative_link "../share/z23/apps/$app/z23-$app" "$prefix/bin/z23-$app" || die "cannot link the installed $app app"
    atomic_relative_link "$id" "$root/$app" || die "cannot select installed app source"
    if [ -n "$(manifest_digest_of "$stage" tasks.z23share)" ]; then [ ! -e "$root/tasks" ] || [ -L "$root/tasks" ] || die "Tasks source selector is not installer-managed"; atomic_relative_link "$id" "$root/tasks" || die "cannot select installed Tasks source"; fi
}
desktop_exec_argument() {
    case "$1" in *$'\n'*|*$'\r'*|*$'\t'*) return 1 ;; esac
    printf '"'
    printf '%s' "$1" | sed -e 's/\\/\\\\\\\\/g' -e 's/"/\\\\"/g' \
        -e 's/`/\\\\`/g' -e 's/\$/\\\\$/g' -e 's/%/%%/g'
    printf '"'
}
desktop_install_file() {
    local source="$1" dest="$2" tmp
    [ ! -L "$dest" ] && { [ ! -e "$dest" ] || [ -f "$dest" ]; } || return 1
    tmp="$(mktemp "$dest.new.XXXXXX")" || return 1
    if install -m 644 "$source" "$tmp" && mv -fT -- "$tmp" "$dest"; then return 0; fi
    rm -f -- "$tmp"
    return 1
}
app_library_desktop_text() {
    printf '[Desktop Entry]\nType=Application\nName=My Apps\nComment=Open your installed and saved apps\nExec=%s app library %s\nIcon=org.zclassic.ZClassic23\nTerminal=false\nStartupNotify=true\nX-Z23-Generated-App-Library=1\n' "$1" "$2"
}
app_mime_cache_merge() {
    local dir="$1" cache="$1/mimeinfo.cache" tmp before
    [ ! -L "$cache" ] && { [ ! -e "$cache" ] || [ -f "$cache" ]; } || return 1
    tmp="$(mktemp "$dir/.z23-mime-cache.XXXXXX")" || return 1
    before="$(mktemp "$dir/.z23-mime-before.XXXXXX")" || { rm -f -- "$tmp"; return 1; }
    if [ -e "$cache" ]; then
        [ "$(wc -c <"$cache")" -le 1048576 ] && [ "$(tail -c 1 "$cache" | od -An -tx1 | tr -d " \n")" = 0a ] && cat "$cache" >"$before" || { rm -f -- "$tmp" "$before"; return 1; }
    else
        printf '[MIME Cache]\n' >"$before"
    fi
    if ! LC_ALL=C awk '
      BEGIN { section=0; target=0; bad=0 }
      /^\[MIME Cache\]$/ { if (++section != 1) bad=1; print; next }
      /^$/ { print; next }
      /^#/ { print; next }
      {
        if (section != 1 || $0 !~ /^[^=[:cntrl:] \t]+\/[^=\/[:cntrl:] \t]+=[^=[:cntrl:]]*$/) { bad=1; next }
        split($0,a,"="); if (seen[a[1]]++) bad=1
        if (a[1] == "application/x-z23-share") {
          target=1; n=split(a[2],v,";"); found=0
          for (i=1;i<=n;i++) if (v[i] == "org.zclassic.ZClassic23.desktop") found=1
          if (a[2] != "" && substr(a[2],length(a[2]),1) != ";") { bad=1; next }
          if (!found) $0=$0 "org.zclassic.ZClassic23.desktop;"
        }
        print
      }
      END { if (section != 1 || bad) exit 1; if (!target) print "application/x-z23-share=org.zclassic.ZClassic23.desktop;" }
    ' "$before" >"$tmp"; then rm -f -- "$tmp" "$before"; return 1; fi
    if [ -e "$cache" ]; then
        [ ! -L "$cache" ] && cmp -s "$before" "$cache" || { rm -f -- "$tmp" "$before"; return 1; }
    else
        [ ! -L "$cache" ] && [ ! -e "$cache" ] || { rm -f -- "$tmp" "$before"; return 1; }
    fi
    chmod 644 "$tmp" && mv -fT -- "$tmp" "$cache" || { rm -f -- "$tmp" "$before"; return 1; }
    rm -f -- "$before"
}
install_app_desktop() {
    local prefix="$1" data="${XDG_DATA_HOME:-$HOME/.local/share}"
    local app="${2:-skycombat}" source="$prefix/share/z23/apps/${2:-skycombat}" exe arg line desktop tmp name count
    case "$data" in /*) ;; *) return 1 ;; esac
    case "$prefix/bin/z23" in *=*) return 1 ;; esac
    exe="$(desktop_exec_argument "$prefix/bin/z23")" || return 1
    case "$prefix/bin/z23" in
        *%*)
            [ -x /usr/bin/env ] || return 1
            exe="/usr/bin/env -- $exe" ;;
    esac
    arg="$(desktop_exec_argument "--datadir=${APP_PROFILE:-$HOME/.local/share/z23-app-data}")" || return 1
    desktop="$data/applications/org.zclassic.ZClassic23.Library.desktop"
    if ! grep -qsx 'X-Z23-App-Library=1' "$source/org.zclassic.ZClassic23.desktop" && \
        [ -f "$desktop" ] && [ ! -L "$desktop" ] && \
        app_library_desktop_text "$exe" "$arg" | cmp -s - "$desktop"; then
        rm -f -- "$desktop" || return 1
    fi
    [ -f "$source/org.zclassic.ZClassic23.desktop" ] || {
        say "this app release has no desktop assets; use the printed app command or app receive --file=PATH --preview"
        return 0
    }
    command -v update-mime-database >/dev/null 2>&1 || {
        say "share-file registration unavailable: install shared-mime-info; use app receive --file=PATH --preview meanwhile"
        return 0
    }
    install_directories "$data/applications" "$data/icons/hicolor/scalable/apps" "$data/mime/packages" || return 1
    for name in org.zclassic.ZClassic23.desktop org.zclassic.SkyCombat.desktop; do
        desktop="$data/applications/$name"
        [ "$app:$name" != tasks:org.zclassic.SkyCombat.desktop ] || desktop="$data/applications/org.zclassic.Tasks.desktop"
        tmp="$(mktemp "$data/applications/.z23-desktop.XXXXXX")" || return 1
        count=0
        while IFS= read -r line || [ -n "$line" ]; do
            case "$name:$line" in
                org.zclassic.SkyCombat.desktop:Name=*) [ "$app" != tasks ] || line=Name=Tasks ;;
                org.zclassic.SkyCombat.desktop:Comment=*) [ "$app" != tasks ] || line='Comment=Open Tasks' ;;
                org.zclassic.SkyCombat.desktop:Categories=*) [ "$app" != tasks ] || line='Categories=Office;' ;;
                org.zclassic.SkyCombat.desktop:Exec=*) line="Exec=$exe app open $app $arg"; count=$((count + 1)) ;;
                org.zclassic.ZClassic23.desktop:Exec=*) line="Exec=$exe app receive --preview $arg --file=%f"; count=$((count + 1)) ;;
            esac
            printf '%s\n' "$line"
        done <"$source/$name" >"$tmp"
        if [ "$count" -ne 1 ] || ! desktop_install_file "$tmp" "$desktop"; then
            rm -f -- "$tmp"
            return 1
        fi
        rm -f -- "$tmp"
    done
    if grep -qx 'X-Z23-App-Library=1' "$source/org.zclassic.ZClassic23.desktop"; then
        tmp="$(mktemp "$data/applications/.z23-library.XXXXXX")" || return 1
        app_library_desktop_text "$exe" "$arg" >"$tmp"
        if ! desktop_install_file "$tmp" "$data/applications/org.zclassic.ZClassic23.Library.desktop"; then rm -f -- "$tmp"; return 1; fi
        rm -f -- "$tmp"
    fi
    desktop_install_file "$source/org.zclassic.ZClassic23.svg" \
        "$data/icons/hicolor/scalable/apps/org.zclassic.ZClassic23.svg" || return 1
    desktop_install_file "$source/org.zclassic.ZClassic23.xml" \
        "$data/mime/packages/org.zclassic.ZClassic23.xml" || return 1
    update-mime-database "$data/mime" || return 1
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$data/applications" || return 1
    else
        app_mime_cache_merge "$data/applications" || return 1
    fi
    [ "$app" = tasks ] && name=Tasks || name="Sky Combat"
    say "$name added to your applications; share files registered for Open With Z23; your default application is unchanged"
}
macos_generation_matches() {
    local stage="$1" generation="$2" name
    for name in $(manifest_members "$stage") SHA256SUMS; do
        cmp -s "$stage/$name" "$generation/$name" || return 1
    done
    if [ -n "$(manifest_digest_of "$generation" z23-app-macos)" ]; then
        "$generation/z23-app-macos" --check-bundle "$generation" || return 1
    fi
    [ -L "$generation/zclassic23" ] \
        && [ "$(readlink "$generation/zclassic23")" = z23 ]
}
macos_commit_generation() {
    local stage="$1" candidate="$2" generations="$3"
    mv -n -- "$candidate" "$generations/" || [ -d "$candidate" ] \
        || die "could not commit macOS release generation"
    if [ -e "$candidate" ] || [ -L "$candidate" ]; then
        [ -d "$MACOS_GENERATION" ] && [ ! -L "$MACOS_GENERATION" ] && \
            macos_generation_matches "$stage" "$MACOS_GENERATION" \
            || die "macOS generation $MACOS_GENERATION_ID does not match its verified manifest"
        verify_tasks_share "$stage" "$MACOS_GENERATION"
    else
        chmod 555 "$MACOS_GENERATION"
    fi
    cleanup_macos_incoming
}
install_helper() {
    local stage="$1" dest="$2" helper="$3" mode="$4" src
    src="$stage/z23-$helper"
    [ -f "$src" ] || src="$stage/zclassic23-$helper"
    [ -f "$src" ] || die "verified payload missing z23-$helper"
    install -m "$mode" "$src" "$dest/z23-$helper" \
        || die "could not install z23-$helper"
    rm -f -- "$dest/zclassic23-$helper"
    ln -s "z23-$helper" "$dest/zclassic23-$helper" \
        || die "could not link zclassic23-$helper to z23-$helper"
}
# Generation name, the SHA256SUMS z23 row, and the on-disk z23 bytes must agree.
generation_provenance() {
    local generation="$1" name recorded actual
    name="$(basename -- "$generation")"
    [ -f "$generation/SHA256SUMS" ] \
        || die "generation has no retained SHA256SUMS: $generation"
    [ -f "$generation/z23" ] \
        || die "generation has no z23 binary: $generation"
    recorded="$(manifest_digest_of "$generation" z23)"
    actual="$(sha256_file "$generation/z23")"
    printf 'generation: %s\n' "$name"
    printf 'sha256sums_z23: %s\n' "$recorded"
    printf 'installed_z23_sha256: %s\n' "$actual"
    if [ "$name" = "$recorded" ] && [ "$recorded" = "$actual" ]; then
        printf 'provenance: consistent\n'
        return 0
    fi
    printf 'provenance: mismatch\n'
    return 1
}
MACOS_GENERATION=""
MACOS_GENERATION_ID=""
MACOS_GENERATIONS=""
MACOS_INCOMING=""
MACOS_PREVIOUS_TARGET=""
MACOS_PLIST=""
MACOS_LAUNCHD_DOMAIN=""
MACOS_LAUNCHD_SESSION=""
MACOS_ACTIVE_PREFIX=""
MACOS_ACTIVATION_PENDING=0

install_payload_macos_generation() {
    local stage="$1" prefix="$2" root generations name helper candidate app="${3:-skycombat}"
    [ -z "$(manifest_digest_of "$stage" app-toolchain.json)" ] \
        || die "the bundled app compiler is supported only by the Linux release"
    root="$prefix/lib/z23"
    generations="$root/generations"
    MACOS_GENERATIONS="$generations"
    # Directory name is the z23 digest recorded in SHA256SUMS, not the digest of that file.
    MACOS_GENERATION_ID="$(manifest_digest_of "$stage" z23)"
    MACOS_GENERATION="$generations/$MACOS_GENERATION_ID"
    install_directories "$generations" "$prefix/bin" "$prefix/share/z23"

    if [ -e "$MACOS_GENERATION" ] || [ -L "$MACOS_GENERATION" ]; then
        [ -d "$MACOS_GENERATION" ] && [ ! -L "$MACOS_GENERATION" ] \
            || die "macOS generation path is not a directory: $MACOS_GENERATION"
        macos_generation_matches "$stage" "$MACOS_GENERATION" \
            || die "macOS generation $MACOS_GENERATION_ID does not match its verified manifest"
        verify_tasks_share "$stage" "$MACOS_GENERATION"
    else
        MACOS_INCOMING="$(mktemp -d "$generations/.incoming.XXXXXX")" \
            || die "could not stage macOS release generation"
        candidate="$MACOS_INCOMING/$MACOS_GENERATION_ID"
        mkdir -m 700 "$candidate" || die "could not create macOS generation candidate"
        install -m 555 "$stage/z23" "$candidate/z23"
        install_helper "$stage" "$candidate" package-verify 555
        install_helper "$stage" "$candidate" acme 555
        install -m 444 "$stage/AGENT_CARD.md" "$candidate/AGENT_CARD.md"
        # Keep SHA256SUMS so a later check can bind the directory name.
        install -m 444 "$stage/SHA256SUMS" "$candidate/SHA256SUMS"
        if has_app_source "$stage"; then install_app_members "$stage" "$candidate"; fi
        verify_tasks_share "$stage" "$candidate"
        if [ -n "$(manifest_digest_of "$stage" z23-app-macos)" ]; then
            "$candidate/z23-app-macos" --assemble "$candidate" \
                || die "could not assemble the verified macOS app bundle"
            "$candidate/z23-app-macos" --check-bundle "$candidate" \
                || die "macOS app bundle differs from the verified release"
        fi
        ln -s z23 "$candidate/zclassic23" \
            || die "could not create the macOS generation node alias"
        macos_commit_generation "$stage" "$candidate" "$generations"
    fi

    atomic_relative_link ../lib/z23/current/z23 "$prefix/bin/z23" \
        || die "could not link the current macOS z23 generation"
    atomic_relative_link z23 "$prefix/bin/zclassic23" \
        || die "could not link the current macOS node alias"
    for helper in package-verify acme; do
        atomic_relative_link "../lib/z23/current/zclassic23-$helper" \
            "$prefix/bin/z23-$helper" \
            || die "could not link the current macOS z23-$helper"
        atomic_relative_link "z23-$helper" "$prefix/bin/zclassic23-$helper" \
            || die "could not link the macOS zclassic23-$helper alias"
    done
    atomic_relative_link ../../lib/z23/current/AGENT_CARD.md \
        "$prefix/share/z23/AGENT_CARD.md" \
        || die "could not link the current verified agent card"
    if has_app_source "$stage"; then
        [ ! -L "$prefix/share/z23/apps" ] || die "apps installation directory must not be a symlink"
        install_directories "$prefix/share/z23/apps"
        [ ! -e "$prefix/share/z23/apps/$app" ] || [ -L "$prefix/share/z23/apps/$app" ] || die "$app selector not installer-managed"
        atomic_relative_link "../lib/z23/current/z23-$app" "$prefix/bin/z23-$app" \
            || die "cannot link the current macOS $app app"
        atomic_relative_link ../../../lib/z23/current "$prefix/share/z23/apps/$app" \
            || die "cannot link the current macOS $app source"
        if [ -n "$(manifest_digest_of "$stage" tasks.z23share)" ]; then [ ! -e "$prefix/share/z23/apps/tasks" ] || [ -L "$prefix/share/z23/apps/tasks" ] || die "Tasks source selector is not installer-managed"; atomic_relative_link ../../../lib/z23/current "$prefix/share/z23/apps/tasks" || die "cannot link macOS Tasks source"; fi
    fi
    install_docs "$prefix"
}
linux_materialize_public() {
    local stage="$1" prefix="$2" app="${3:-skycombat}" name
    sha256_check_manifest "$stage/SHA256SUMS" >/dev/null \
        || die "refusing to publish an unverified generation"
    install -m 755 "$stage/z23" "$prefix/bin/z23" || die "could not install z23"
    rm -f -- "$prefix/bin/zclassic23"
    ln -s z23 "$prefix/bin/zclassic23" || die "could not link zclassic23 to z23"
    for name in package-verify acme; do
        if [ -n "$(manifest_digest_of "$stage" "z23-$name")" ] \
            || [ -n "$(manifest_digest_of "$stage" "zclassic23-$name")" ]; then
            install_helper "$stage" "$prefix/bin" "$name" 755
        fi
    done
    if [ -n "$(manifest_digest_of "$stage" AGENT_CARD.md)" ]; then
        install -m 644 "$stage/AGENT_CARD.md" "$prefix/share/z23/AGENT_CARD.md" \
            || die "could not install the agent card"
    fi
    if has_app_source "$stage"; then install_app_source_linux "$stage" "$prefix" "$app"
    else rm -f -- "$prefix/bin/z23-skycombat" "$prefix/bin/z23-tasks"; fi
}
linux_generation_accepts() {
    local stage="$1" generation="$2" name
    cmp -s "$stage/SHA256SUMS" "$generation/SHA256SUMS" || return 1
    for name in z23 AGENT_CARD.md z23-package-verify z23-acme zclassic23-package-verify zclassic23-acme; do
        if [ -f "$stage/$name" ] || [ -L "$stage/$name" ]; then
            cmp -s "$stage/$name" "$generation/$name" || return 1
        fi
    done
    [ -L "$generation/zclassic23" ] && [ "$(readlink "$generation/zclassic23")" = z23 ]
}
# generations/<64 hex> must be a real directory whose SHA256SUMS verify.
verified_generation_dir() {
    local id="${2#generations/}" dir="$1/lib/z23/generations/${2#generations/}" p
    [ "$2" = "generations/$id" ] && attest_is_sha256 "$id" || return 1
    p="$1/lib/z23/generations"; while [ "${p%/*}" != "$p" ] && [ "$p" != / ]; do [ ! -L "$p" ] || return 1; p="${p%/*}"; done; [ -z "$p" ] || [ "$p" = / ] || [ ! -L "$p" ] || return 1
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$dir/SHA256SUMS" ] && [ ! -L "$dir/SHA256SUMS" ] || return 1
    (validate_manifest_contract "$dir/SHA256SUMS" && sha256_check_manifest "$dir/SHA256SUMS") >/dev/null 2>&1 || return 1
    printf '%s\n' "$dir"
}
restart_active_service() {
    local platform="${Z23_INSTALL_TEST_PLATFORM:-$(uname -s)}" domain="gui/$(id -u)"
    [ "${Z23_SKIP_SYSTEMD:-0}" = 1 ] || [ "$APPS_ONLY" = 1 ] && return 0
    if [ "$platform" = Darwin ]; then
        command -v launchctl >/dev/null 2>&1 || return 0
        launchctl print "$domain/org.z23.zclassic" >/dev/null 2>&1 || domain="user/$(id -u)"
        launchctl print "$domain/org.z23.zclassic" >/dev/null 2>&1 || return 0
        launchctl kickstart -k "$domain/org.z23.zclassic" >/dev/null 2>&1 || return 1
        return 0
    fi
    command -v systemctl >/dev/null 2>&1 || return 0
    systemctl --user is-active --quiet z23.service || return 0
    systemctl --user restart z23.service >/dev/null 2>&1 || return 1
}
linux_restore_public() {
    local prefix="$1" dir app=skycombat
    [ -n "$MACOS_PREVIOUS_TARGET" ] || return 1
    [ "$MACOS_PREVIOUS_TARGET" != "generations/$MACOS_GENERATION_ID" ] || return 1
    dir="$(verified_generation_dir "$prefix" "$MACOS_PREVIOUS_TARGET")" || return 1
    macos_switch_current "$prefix" "$MACOS_PREVIOUS_TARGET" || return 1
    [ -n "$(manifest_digest_of "$dir" z23-tasks)" ] && app=tasks
    linux_materialize_public "$dir" "$prefix" "$app"
}
linux_clear_failed_activation() {
    local root="$1/lib/z23"
    rm -f -- "$root/current"
    if [ -L "$root/last-good" ] && [ "$(readlink "$root/last-good")" = "generations/$MACOS_GENERATION_ID" ]; then
        rm -f -- "$root/last-good"
    fi
    rm -f -- "$1/bin/z23" "$1/bin/zclassic23" "$1/bin/z23-package-verify" \
        "$1/bin/zclassic23-package-verify" "$1/bin/z23-acme" "$1/bin/zclassic23-acme" \
        "$1/bin/z23-skycombat" "$1/bin/z23-tasks" "$1/share/z23/AGENT_CARD.md"
    [ "${Z23_SKIP_SYSTEMD:-0}" = 1 ] || [ "$APPS_ONLY" = 1 ] || systemctl --user stop z23.service >/dev/null 2>&1 || true
}
linux_ready_or_rollback() {
    local prefix="$1" why="$2"
    if [ "$(sha256_file "$prefix/bin/z23")" != "$MACOS_GENERATION_ID" ]; then why="binary"; fi
    if [ "${Z23_INSTALL_TEST_READY_FAIL:-0}" = 1 ]; then why="binary"; fi
    [ -n "$why" ] || return 0
    say "candidate Linux generation failed $why readiness; rolling back"
    if linux_restore_public "$prefix"; then
        if [ "${LINUX_WAS_ACTIVE:-0}" = 1 ]; then systemctl --user restart z23.service >/dev/null 2>&1 || say "restored Linux generation could not be restarted"; else restart_active_service || say "restored Linux generation could not be restarted"; fi
        die "candidate Linux generation was rolled back"
    fi
    linux_clear_failed_activation "$prefix"
    die "candidate Linux generation failed $why readiness"
}
linux_install_generation() {
    local stage="$1" prefix="$2" app="${3:-skycombat}" root generations candidate
    LINUX_WAS_ACTIVE=0; [ "${Z23_SKIP_SYSTEMD:-0}" = 1 ] || [ "$APPS_ONLY" = 1 ] || { command -v systemctl >/dev/null 2>&1 && systemctl --user is-active --quiet z23.service && LINUX_WAS_ACTIVE=1; }
    root="$prefix/lib/z23"
    generations="$root/generations"
    MACOS_GENERATIONS="$generations"
    MACOS_GENERATION_ID="$(manifest_digest_of "$stage" z23)"
    attest_is_sha256 "$MACOS_GENERATION_ID" \
        || die "release z23 digest is not a generation id"
    MACOS_GENERATION="$generations/$MACOS_GENERATION_ID"
    install_directories "$generations" "$prefix/bin" "$prefix/share/z23"
    if [ -e "$MACOS_GENERATION" ] || [ -L "$MACOS_GENERATION" ]; then
        [ -d "$MACOS_GENERATION" ] && [ ! -L "$MACOS_GENERATION" ] \
            || die "Linux generation path is not a directory: $MACOS_GENERATION"
        if linux_generation_accepts "$stage" "$MACOS_GENERATION"; then
            verify_tasks_share "$stage" "$MACOS_GENERATION"
        else
            chmod -R u+w "$MACOS_GENERATION" \
                || die "could not replace stale Linux generation $MACOS_GENERATION_ID"
            rm -rf -- "$MACOS_GENERATION" \
                || die "could not remove stale Linux generation $MACOS_GENERATION_ID"
        fi
    fi
    if [ ! -e "$MACOS_GENERATION" ]; then
        MACOS_INCOMING="$(mktemp -d "$generations/.incoming.XXXXXX")" \
            || die "could not stage Linux release generation"
        candidate="$MACOS_INCOMING/$MACOS_GENERATION_ID"
        mkdir -m 700 "$candidate" || die "could not create Linux generation candidate"
        install -m 555 "$stage/z23" "$candidate/z23" || die "could not install generation z23"
        install_helper "$stage" "$candidate" package-verify 555
        install_helper "$stage" "$candidate" acme 555
        install -m 444 "$stage/AGENT_CARD.md" "$candidate/AGENT_CARD.md"
        install -m 444 "$stage/SHA256SUMS" "$candidate/SHA256SUMS"
        if has_app_source "$stage"; then install_app_members "$stage" "$candidate"; fi
        ln -s z23 "$candidate/zclassic23" \
            || die "could not create the Linux generation node alias"
        for name in $(manifest_members "$stage"); do
            if [ ! -e "$candidate/$name" ] && [ ! -L "$candidate/$name" ]; then
                install -m 444 "$stage/$name" "$candidate/$name" \
                    || die "could not install generation member $name"
            fi
        done
        verify_tasks_share "$stage" "$candidate"
        macos_commit_generation "$stage" "$candidate" "$generations"
    fi
    activate_macos_generation_without_service "$prefix"
    linux_materialize_public "$stage" "$prefix" "$app"
    linux_ready_or_rollback "$prefix" ""
    install_docs "$prefix"
}
install_payload() {
    linux_install_generation "$@"
}
linux_service_ready() {
    command -v systemctl >/dev/null 2>&1 || return 1
    if systemctl --user is-active --quiet z23.service; then
        systemctl --user restart z23.service >/dev/null 2>&1 || return 1
    else
        systemctl --user enable --now z23.service >/dev/null 2>&1 || return 1
    fi
    systemctl --user is-active --quiet z23.service
}
rollback_generation() {
    local prefix="${Z23_INSTALL_PREFIX:-$HOME/.local}" root cur good platform app=skycombat dir
    platform="${Z23_INSTALL_TEST_PLATFORM:-$(uname -s)}"
    root="$prefix/lib/z23"
    case "$prefix" in /*) ;; *) die "--rollback requires an absolute installation prefix" ;; esac
    [ -L "$root/current" ] && [ -L "$root/last-good" ] \
        || die "no current and last-good generations under $root"
    cur="$(readlink "$root/current")"
    good="$(readlink "$root/last-good")"
    [ "$cur" != "$good" ] || die "current generation is already last-good"
    dir="$(verified_generation_dir "$prefix" "$good")" || die "last-good generation failed verification"
    verified_generation_dir "$prefix" "$cur" >/dev/null || die "current generation failed verification"
    macos_last_good_valid "$root" || die "last-good generation failed provenance checks"
    MACOS_GENERATION="$dir"
    atomic_relative_link "$good" "$root/current" \
        || die "could not roll current back to last-good"
    atomic_relative_link "$cur" "$root/last-good" \
        || die "could not record the previous current as last-good"
    if [ "$platform" != Darwin ]; then
        [ -n "$(manifest_digest_of "$dir" z23-tasks)" ] && app=tasks
        linux_materialize_public "$dir" "$prefix" "$app"
    fi
    restart_active_service || die "could not restart the active z23 service"
    say "rolled back current to $good"
    generation_provenance "$MACOS_GENERATION"
}
uninstall_note() { printf 'removed: %s\n' "$1"; }

# Refuse when any existing component of an absolute path is a symlink.
uninstall_refuse_symlink() {
    local rest="${1#/}" part cur=""
    case "$1" in /*) ;; *) die "refusing non-absolute uninstall path: $1" ;; esac
    while [ -n "$rest" ]; do
        part="${rest%%/*}"
        [ -n "$part" ] || die "refusing an empty uninstall path component"
        cur="$cur/$part"
        [ ! -L "$cur" ] || die "refusing to uninstall through symlink $cur"
        [ "$rest" = "$part" ] && break
        rest="${rest#*/}"
    done
}
uninstall_real_path() {
    local p="$1" tail=""
    [ -n "$p" ] || die "refusing to uninstall an empty prefix"
    while [ "$p" != / ] && [ "${p%/}" != "$p" ]; do p="${p%/}"; done
    while [ ! -d "$p" ] && [ "$p" != / ]; do tail="/${p##*/}$tail"; p="${p%/*}"; [ -n "$p" ] || p=/; done
    [ ! -d "$p" ] || p="$(cd -P -- "$p" && pwd)" || die "could not canonicalize $p"
    printf '%s\n' "${p%/}$tail"
}
uninstall_inside() {
    local a="$1" b="$2"
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" != / ] && [ "$b" != / ] || return 0
    case "$a" in "$b"|"$b"/*) die "refusing to uninstall $a overlapping $b" ;; esac
    case "$b" in "$a"/*) die "refusing to uninstall $a overlapping $b" ;; esac
}
uninstall_z23() {
    local prefix datadir data appdata platform name share unit plist target old home_real
    if [ "${Z23_INSTALL_PREFIX+x}" = x ]; then prefix="$Z23_INSTALL_PREFIX"; else prefix="$HOME/.local"; fi
    [ -n "$prefix" ] || die "refusing to uninstall an empty prefix"
    case "$prefix" in /*) ;; *) die "--uninstall requires an absolute installation prefix" ;; esac
    for target in "$prefix" "$prefix/bin" "$prefix/lib" "$prefix/lib/z23" \
        "$prefix/share" "$prefix/share/z23" "$prefix/share/applications" "$prefix/lib/z23/generations"; do
        uninstall_refuse_symlink "$target"
    done
    prefix="$(uninstall_real_path "$prefix")"
    home_real="$(uninstall_real_path "$HOME")"
    for target in "$prefix" "$prefix/bin" "$prefix/lib" "$prefix/lib/z23" \
        "$prefix/share" "$prefix/share/z23" "$prefix/share/applications" "$prefix/lib/z23/generations"; do
        uninstall_refuse_symlink "$target"
    done
    [ "$prefix" != / ] && [ "$prefix" != "$home_real" ] || die "refusing to uninstall $prefix"
    datadir="${Z23_DATADIR:-$HOME/.zclassic-c23}"
    case "${XDG_DATA_HOME:-}" in /*) data="$XDG_DATA_HOME" ;; *) data="$HOME/.local/share" ;; esac
    appdata="$data/z23-app-data"
    datadir="$(uninstall_real_path "$datadir")"
    appdata="$(uninstall_real_path "$appdata")"
    uninstall_inside "$prefix" "$datadir"
    uninstall_inside "$prefix" "$appdata"
    for target in "$data/applications" "$data/icons/hicolor/scalable/apps" "$data/mime/packages"; do
        uninstall_refuse_symlink "$target"
    done
    platform="${Z23_INSTALL_TEST_PLATFORM:-$(uname -s)}"
    if [ "${Z23_SKIP_SYSTEMD:-0}" = 1 ]; then
        say "service stop skipped"
    elif [ "$platform" = Darwin ]; then
        plist="${Z23_LAUNCHD_DIR:-$HOME/Library/LaunchAgents}/org.z23.zclassic.plist"
        if [ -f "$plist" ] && command -v launchctl >/dev/null 2>&1; then
            uninstall_refuse_symlink "$plist"
            launchctl bootout "gui/$(id -u)/org.z23.zclassic" >/dev/null 2>&1 \
                || launchctl bootout "user/$(id -u)/org.z23.zclassic" >/dev/null 2>&1 \
                || say "launchd job was not loaded"
            rm -f -- "$plist" || die "could not remove $plist"
            uninstall_note "$plist"
        else
            say "no installed launchd service"
        fi
    else
        unit="${Z23_UNIT_DIR:-$HOME/.config/systemd/user}/z23.service"
        if [ -f "$unit" ] && command -v systemctl >/dev/null 2>&1; then
            uninstall_refuse_symlink "$unit"
            systemctl --user disable --now z23.service || die "could not stop z23.service"
            rm -f -- "$unit" || die "could not remove $unit"
            systemctl --user daemon-reload || die "could not reload user systemd"
            uninstall_note "$unit"
        else
            say "no installed user service"
        fi
    fi
    for name in z23 zclassic23 z23-package-verify zclassic23-package-verify \
        z23-acme zclassic23-acme z23-skycombat z23-tasks; do
        target="$prefix/bin/$name"
        if [ -f "$target" ] || [ -L "$target" ]; then
            rm -f -- "$target" || die "could not remove $target"
            uninstall_note "$target"
        elif [ -e "$target" ]; then
            die "refusing to remove non-file $target"
        fi
    done
    target="$prefix/lib/z23/generations"
    if [ -d "$target" ] && [ ! -L "$target" ]; then
        chmod -R u+w "$target" || die "could not make $target removable"
        rm -rf -- "$target" || die "could not remove $target"
        uninstall_note "$target"
    fi
    for name in current last-good; do
        target="$prefix/lib/z23/$name"
        if [ -L "$target" ]; then
            rm -f -- "$target" || die "could not remove $target"
            uninstall_note "$target"
        elif [ -e "$target" ]; then
            die "refusing to remove non-symlink $target"
        fi
    done
    rmdir "$prefix/lib/z23" 2>/dev/null || true
    share="$prefix/share/z23"
    if [ -d "$share" ] && [ ! -L "$share" ]; then
        if [ -f "$share/AGENT_CARD.md" ] || [ -L "$share/AGENT_CARD.md" ]; then
            rm -f -- "$share/AGENT_CARD.md" || die "could not remove the agent card"
            uninstall_note "$share/AGENT_CARD.md"
        fi
        if [ -L "$share/docs" ]; then
            old="$(readlink "$share/docs")"
            rm -f -- "$share/docs" || die "could not remove the docs link"
            case "$old" in
                docs.??????)
                    [ ! -L "$share/$old" ] || die "refusing to remove symlinked $share/$old"
                    rm -rf -- "$share/$old" || die "could not remove $share/$old" ;;
            esac
            uninstall_note "$share/docs"
        fi
        if [ -d "$share/apps" ] && [ ! -L "$share/apps" ]; then
            chmod -R u+w "$share/apps" || die "could not make $share/apps removable"
            rm -rf -- "$share/apps" || die "could not remove installed app payloads"
            uninstall_note "$share/apps"
        fi
        rmdir "$share" 2>/dev/null || true
    fi
    for name in org.zclassic.ZClassic23.desktop org.zclassic.SkyCombat.desktop \
        org.zclassic.Tasks.desktop org.zclassic.ZClassic23.Library.desktop; do
        target="$data/applications/$name"
        if [ -f "$target" ] || [ -L "$target" ]; then
            rm -f -- "$target" || die "could not remove $target"
            uninstall_note "$target"
        fi
    done
    for target in "$data/icons/hicolor/scalable/apps/org.zclassic.ZClassic23.svg" \
        "$data/mime/packages/org.zclassic.ZClassic23.xml"; do
        if [ -f "$target" ] || [ -L "$target" ]; then
            rm -f -- "$target" || die "could not remove $target"
            uninstall_note "$target"
        fi
    done
    printf 'user data preserved: %s\n' "$datadir"
    printf 'user data preserved: %s/z23-app-data\n' "$data"
    say "uninstalled Z23 from $prefix; user data was preserved"
}
xml_escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}
select_macos_launchd_context() {
    local uid gui_service=0 user_service=0
    command -v launchctl >/dev/null 2>&1 || die "launchctl is required for the native macOS service install"
    uid="$(id -u)"
    launchctl print "gui/$uid/org.z23.zclassic" >/dev/null 2>&1 && gui_service=1
    launchctl print "user/$uid/org.z23.zclassic" >/dev/null 2>&1 && user_service=1
    [ "$gui_service$user_service" != 11 ] \
        || die "z23 service exists in both GUI and Background launchd domains; refusing ambiguous activation"
    if [ "$gui_service" = 1 ]; then
        MACOS_LAUNCHD_DOMAIN="gui/$uid"
        MACOS_LAUNCHD_SESSION="Aqua"
    elif [ "$user_service" = 1 ]; then
        MACOS_LAUNCHD_DOMAIN="user/$uid"
        MACOS_LAUNCHD_SESSION="Background"
    elif launchctl print "gui/$uid" >/dev/null 2>&1; then
        MACOS_LAUNCHD_DOMAIN="gui/$uid"
        MACOS_LAUNCHD_SESSION="Aqua"
    elif launchctl print "user/$uid" >/dev/null 2>&1; then
        MACOS_LAUNCHD_DOMAIN="user/$uid"
        MACOS_LAUNCHD_SESSION="Background"
    else
        die "no accessible launchd GUI or Background user domain"
    fi
}
write_launchd_plist() {
    local prefix="$1" datadir="$2" launchd_dir="$3"
    local plist_tmp bin_xml datadir_xml
    command -v plutil >/dev/null 2>&1 \
        || die "plutil is required for the native macOS service install"
    mkdir -p "$launchd_dir" "$datadir"
    MACOS_PLIST="$launchd_dir/org.z23.zclassic.plist"
    plist_tmp="$(mktemp "$launchd_dir/.org.z23.zclassic.XXXXXX")" \
        || die "could not stage the launchd plist"
    bin_xml="$(xml_escape "$prefix/bin/z23")"
    datadir_xml="$(xml_escape "$datadir")"
    cat >"$plist_tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
         "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>org.z23.zclassic</string>
    <key>ProgramArguments</key>
    <array>
        <string>$bin_xml</string>
        <string>-datadir=$datadir_xml</string>
        <string>-operator-lane=canonical</string>
        <string>-listen</string>
        <string>-tor</string>
        <string>-onion-persist</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>LimitLoadToSessionType</key><string>$MACOS_LAUNCHD_SESSION</string>
    <key>KeepAlive</key><true/>
    <!-- Match the canonical node service's bounded shutdown grace. -->
    <key>ExitTimeOut</key><integer>300</integer>
    <key>ProcessType</key><string>Background</string>
    <key>ThrottleInterval</key><integer>5</integer>
    <key>StandardOutPath</key><string>$datadir_xml/z23.stdout.log</string>
    <key>StandardErrorPath</key><string>$datadir_xml/z23.stderr.log</string>
    <key>WorkingDirectory</key><string>$datadir_xml</string>
    <key>Nice</key><integer>0</integer>
    <key>LowPriorityIO</key><false/>
</dict>
</plist>
EOF
    if ! plutil -lint "$plist_tmp" >/dev/null; then
        rm -f -- "$plist_tmp"
        die "plutil rejected the generated launchd service"
    fi
    mv -f -- "$plist_tmp" "$MACOS_PLIST" \
        || die "could not commit the launchd plist"
}
macos_switch_current() {
    local prefix="$1" target="$2" root="$prefix/lib/z23"
    atomic_relative_link "$target" "$root/current"
}
# lsof's txt path can outlive the directory entry; compare device:inode.
macos_lsof_first_vnode() {
    lsof -a -p "$1" -d "$2" -FDi 2>/dev/null |
        awk '
            /^f/ { if (seen) exit; seen = 1; next }
            seen && /^D0x[0-9A-Fa-f]+$/ { device = substr($0, 2); next }
            seen && /^i[1-9][0-9]*$/ { inode = substr($0, 2); next }
            END {
                if (device != "" && inode != "") print device ":" inode
                else exit 1
            }'
}
macos_launchd_start_and_qualify() {
    local prefix="$1" datadir="$2" domain service pid confirmed_pid
    local pinned_digest expected_vnode mapped_vnode
    local timeout_ms heartbeat_ms
    domain="$MACOS_LAUNCHD_DOMAIN"
    [ -n "$domain" ] || return 1
    service="$domain/org.z23.zclassic"
    timeout_ms="${Z23_LAUNCHD_READY_TIMEOUT_MS:-120000}"
    heartbeat_ms="${Z23_LAUNCHD_READY_HEARTBEAT_MS:-250}"
    command -v launchctl >/dev/null 2>&1 || return 1
    command -v lsof >/dev/null 2>&1 || return 1

    if launchctl print "$service" >/dev/null 2>&1; then
        launchctl bootout "$service" >/dev/null || return 1
    fi
    launchctl bootstrap "$domain" "$MACOS_PLIST" >/dev/null || return 1
    launchctl kickstart -k "$service" >/dev/null || return 1
    "$prefix/bin/z23" core node bootwait -datadir="$datadir" \
        --timeout_ms="$timeout_ms" --heartbeat_ms="$heartbeat_ms" \
        >/dev/null || return 1
    pid="$(launchctl print "$service" 2>/dev/null |
        awk '$1 == "pid" && $2 == "=" {print $3; exit}')"
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    attest_is_sha256 "$MACOS_GENERATION_ID" || return 1
    exec 9<"$MACOS_GENERATION/z23" || return 1
    expected_vnode="$(macos_lsof_first_vnode "$$" 9)" || {
        exec 9<&-
        return 1
    }
    mapped_vnode="$(macos_lsof_first_vnode "$pid" txt)" || {
        exec 9<&-
        return 1
    }
    pinned_digest="$(sha256_file /dev/fd/9)" || {
        exec 9<&-
        return 1
    }
    exec 9<&-
    [ "$mapped_vnode" = "$expected_vnode" ] || return 1
    [ "$pinned_digest" = "$MACOS_GENERATION_ID" ] || return 1
    confirmed_pid="$(launchctl print "$service" 2>/dev/null |
        awk '$1 == "pid" && $2 == "=" {print $3; exit}')"
    [ "$confirmed_pid" = "$pid" ]
}
macos_restore_previous() {
    local prefix="$1" domain service root="$prefix/lib/z23"
    domain="$MACOS_LAUNCHD_DOMAIN"
    [ -n "$domain" ] || return 1
    service="$domain/org.z23.zclassic"
    launchctl bootout "$service" >/dev/null 2>&1 || true
    if [ -n "$MACOS_PREVIOUS_TARGET" ]; then
        verified_generation_dir "$prefix" "$MACOS_PREVIOUS_TARGET" >/dev/null && macos_switch_current "$prefix" "$MACOS_PREVIOUS_TARGET" || return 1
        launchctl bootstrap "$domain" "$MACOS_PLIST" >/dev/null || return 1
        launchctl kickstart -k "$service" >/dev/null || return 1
    else
        rm -f -- "$root/current" "$MACOS_PLIST"
    fi
}
macos_abort_pending_activation() {
    [ "$MACOS_ACTIVATION_PENDING" -eq 1 ] || return 0
    MACOS_ACTIVATION_PENDING=0
    macos_restore_previous "$MACOS_ACTIVE_PREFIX"
}
macos_activation_signal() {
    local status="$1"
    macos_abort_pending_activation || true
    exit "$status"
}
activate_macos_generation() {
    local prefix="$1" datadir="$2" root="$prefix/lib/z23"
    select_macos_launchd_context
    MACOS_PREVIOUS_TARGET=""
    if [ -L "$root/current" ]; then
        MACOS_PREVIOUS_TARGET="$(readlink "$root/current")"
    elif [ -e "$root/current" ]; then
        die "macOS current generation is not a symbolic link"
    fi

    write_launchd_plist "$prefix" "$datadir" \
        "${Z23_LAUNCHD_DIR:-$HOME/Library/LaunchAgents}"
    if [ -n "$MACOS_PREVIOUS_TARGET" ]; then
        atomic_relative_link "$MACOS_PREVIOUS_TARGET" "$root/last-good" \
            || die "could not preserve the last-good macOS generation"
    fi
    macos_switch_current "$prefix" "generations/$MACOS_GENERATION_ID" \
        || die "could not activate the candidate macOS generation"
    MACOS_ACTIVE_PREFIX="$prefix"
    MACOS_ACTIVATION_PENDING=1
    trap 'macos_abort_pending_activation' EXIT
    trap 'macos_activation_signal 129' HUP
    trap 'macos_activation_signal 130' INT
    trap 'macos_activation_signal 143' TERM

    if macos_launchd_start_and_qualify "$prefix" "$datadir"; then
        if [ -z "$MACOS_PREVIOUS_TARGET" ]; then
            atomic_relative_link "generations/$MACOS_GENERATION_ID" \
                "$root/last-good" \
                || die "could not record the first last-good macOS generation"
        fi
        MACOS_ACTIVATION_PENDING=0
        trap - EXIT HUP INT TERM
        return 0
    fi

    say "candidate macOS generation failed launchd readiness or running-image qualification; rolling back"
    MACOS_ACTIVATION_PENDING=0
    macos_restore_previous "$prefix" \
        || die "candidate failed and the previous macOS generation could not be restored"
    trap - EXIT HUP INT TERM
    die "candidate macOS generation was rolled back"
}
macos_last_good_valid() {
    local root="$1" target id dir name
    [ -L "$root/last-good" ] || return 1
    target="$(readlink "$root/last-good")"
    id="${target#generations/}"
    [ "$target" = "generations/$id" ] && attest_is_sha256 "$id" || return 1
    dir="$root/generations/$id"
    [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
    (validate_manifest_contract "$dir/SHA256SUMS") >/dev/null 2>&1 || return 1
    [ "$(manifest_digest_of "$dir" z23)" = "$id" ] || return 1
    for name in $(manifest_members "$dir"); do
        case "$name" in docs.root|docs.bundle) continue ;; esac
        [ -f "$dir/$name" ] && [ "$(sha256_file "$dir/$name")" = "$(manifest_digest_of "$dir" "$name")" ] || return 1
    done
    [ -L "$dir/zclassic23" ] && [ "$(readlink "$dir/zclassic23")" = z23 ] || return 1
    if [ -n "$(manifest_digest_of "$dir" z23-app-macos)" ]; then
        [ -x "$MACOS_GENERATION/z23-app-macos" ] && \
            "$MACOS_GENERATION/z23-app-macos" --check-bundle "$dir" >/dev/null 2>&1 || return 1
    fi
}
activate_macos_generation_without_service() {
    local prefix="$1" root="$prefix/lib/z23" previous="" candidate="generations/$MACOS_GENERATION_ID"
    MACOS_PREVIOUS_TARGET=""
    if [ -L "$root/current" ]; then
        previous="$(readlink "$root/current")"
        MACOS_PREVIOUS_TARGET="$previous"
    elif [ -e "$root/current" ]; then
        die "macOS current generation is not a symbolic link"
    fi
    if [ -n "$previous" ] && [ "$previous" != "$candidate" ]; then
        atomic_relative_link "$previous" "$root/last-good" \
            || die "could not preserve the last-good macOS generation"
    fi
    macos_switch_current "$prefix" "$candidate" \
        || die "could not select the installed macOS generation"
}
record_successful_last_good() {
    local root="$1/lib/z23" candidate="generations/$MACOS_GENERATION_ID"
    if [ -z "$MACOS_PREVIOUS_TARGET" ] || { [ "$MACOS_PREVIOUS_TARGET" = "$candidate" ] \
        && ! macos_last_good_valid "$root"; }; then
        atomic_relative_link "$candidate" "$root/last-good" \
            || die "could not record the first last-good generation"
    fi
}
write_unit() {
    local prefix="$1" unit_dir="$2"
    local bin="$prefix/bin/zclassic23"
    mkdir -p "$unit_dir"
    cat >"$unit_dir/z23.service" <<EOF
[Unit]
Description=Z23 node
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
# First-boot onion: -tor -onion-persist so a stranger is reachable, and
# Type=notify holds activating until READY=1. READY waits for onion
# DESCRIPTOR PUBLICATION (not hostname-only) so cold-boot clients do not
# dial before HSDirs have the descriptor.
ExecStart=$bin -datadir=%h/.zclassic-c23 -listen -tor -onion-persist
# Restart=always (not on-failure): a new node clean-exits once to install the
# checkpoint bundle (install-on-next-boot). on-failure would drop that boot.
Restart=always
RestartSec=5
TimeoutStartSec=14400
NotifyAccess=main

[Install]
WantedBy=default.target
EOF
    if [ "${Z23_SKIP_SYSTEMD:-0}" != "1" ]; then
        systemctl --user daemon-reload 2>/dev/null || true
    fi
}
legacy_profile_absent() {
    local path="$1" part current="" rest
    case "$path" in /*) rest="${path#/}" ;; *) return 1 ;; esac
    while [ -n "$rest" ]; do
        part="${rest%%/*}"
        [ -n "$part" ] && [ "$part" != . ] && [ "$part" != .. ] || return 1
        current="$current/$part"
        [ ! -L "$current" ] || return 1
        [ -e "$current" ] || return 0
        [ -d "$current" ] && [ -x "$current" ] || return 1
        [ "$rest" != "$part" ] || break
        rest="${rest#*/}"
    done
    [ ! -e "$current/desktop-profile" ] && [ ! -L "$current/desktop-profile" ]
}
app_profile_schema_supports() {
    local keys
    keys="$("$1/z23" discover schema "$2" --json | sed -n 's/.*"allowed_keys":"\([^"]*\)".*/\1/p')" || return 1
    case ",$keys," in *,app_profile,*) return 0 ;; *) return 1 ;; esac
}
app_profile_select() {
    local stage="$1" result rc=0 state
    if [ "$APP_PROFILE_EXPLICIT" = 1 ]; then
        result="$("$stage/z23" ops host app-profile check "--path=$APP_DATADIR" --field=plan_id </dev/null)" || rc=$?
        case "$rc:$result" in
            0:plan_id=*) APP_EXPECTED="${result#plan_id=}" ;;
            2:*'"code":"UNKNOWN_COMMAND"'*'"evidence":"ops.host.app-profile"'*) die "this release cannot select an app profile" ;;
            *) die "app profile selection refused; choose an existing private directory" ;;
        esac
        APP_PROFILE="$APP_DATADIR"
        return
    fi
    result="$("$stage/z23" ops host app-profile get --field=profile </dev/null)" || rc=$?
    if [ "$rc" = 0 ]; then
        case "$result" in profile=*) APP_PROFILE="${result#profile=}" ;; *) die "invalid app profile response" ;; esac
    else
        case "$rc:$result" in 2:*'"code":"UNKNOWN_COMMAND"'*'"evidence":"ops.host.app-profile"'*) ;; *) die "app profile lookup refused; select the intended directory with --app-datadir=PATH" ;; esac
        case "${XDG_STATE_HOME:-}" in /*) state="$XDG_STATE_HOME" ;; *) state="$HOME/.local/state" ;; esac
        legacy_profile_absent "$state/z23/apps" || die "this release cannot validate an existing or unsafe app profile"
        APP_PROFILE="$HOME/.local/share/z23-app-data"
    fi
}
install_from_source() {
    local src="$1" expected_manifest_sha256="$2"
    [ -n "$src" ] || die "no source: pass --source=<url-or-dir> or set Z23_RELEASE_SOURCE"
    local prefix="${Z23_INSTALL_PREFIX:-$HOME/.local}" install_platform app=skycombat result
    local unit_dir="${Z23_UNIT_DIR:-$HOME/.config/systemd/user}"
    local install_tmp="${TMPDIR:-/tmp}"
    [ -d "$install_tmp" ] || die "temporary directory does not exist: $install_tmp"
    INSTALL_STAGE_PARENT="$(cd "$install_tmp" && pwd -P)"
    INSTALL_STAGE="$(mktemp -d "$INSTALL_STAGE_PARENT/zcl-install-z23.XXXXXX")" \
        || die "mktemp failed"
    trap 'cleanup_install_stage' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    fetch_into "$src" "$INSTALL_STAGE" "$expected_manifest_sha256"
    verify_strict "$INSTALL_STAGE"
    prepare_bundled_docs "$INSTALL_STAGE"
    [ -z "$(manifest_digest_of "$INSTALL_STAGE" z23-tasks)" ] || app=tasks
    if [ "$APPS_ONLY" = 1 ]; then
        has_app_source "$INSTALL_STAGE" || die "--apps requires an app-capable release"
        case "$prefix" in /*) ;; *) die "--apps requires an absolute installation prefix" ;; esac
    fi
    install_platform="${Z23_INSTALL_TEST_PLATFORM:-$(uname -s)}"
    if [ -n "$(manifest_digest_of "$INSTALL_STAGE" z23-app-macos)" ] && [ "$install_platform" != Darwin ]; then
        die "the macOS app launcher requires a Darwin installation"
    fi
    if [ "$APPS_ONLY" = 1 ]; then
        app_profile_select "$INSTALL_STAGE"
        if [ "$install_platform" = Darwin ]; then
            if [ -x "$INSTALL_STAGE/z23-app-macos" ] && "$INSTALL_STAGE/z23-app-macos" --supports-desktop-profile >/dev/null 2>&1; then
                app_profile_schema_supports "$INSTALL_STAGE" app.library && app_profile_schema_supports "$INSTALL_STAGE" app.receive || die "this runtime cannot use the desktop app profile"
            elif [ "$APP_PROFILE_EXPLICIT" = 1 ] || [ "$APP_PROFILE" != "$HOME/.local/share/z23-app-data" ]; then
                die "this macOS launcher cannot use the saved custom app profile"
            fi
        fi
        printf -v NEXT_COMMAND '%q app open %s --datadir=%q' \
            "$prefix/bin/z23" "$app" "$APP_PROFILE"
    fi
    if [ "$APPS_ONLY" = 1 ] && [ "$app" = tasks ] && [ "$APP_PROFILE" = "$HOME/.local/share/z23-app-data" ] && [ ! -d "$HOME/.local/share" ]; then
        [ ! -L "$HOME/.local" ] && [ ! -L "$HOME/.local/share" ] || die "Tasks profile parent must not be a symlink"
        install_directories "$HOME/.local/share" || die "could not prepare Tasks profile parent"
    fi
    if [ "$install_platform" = Darwin ]; then
        install_payload_macos_generation "$INSTALL_STAGE" "$prefix" "$app"
        # Provenance reads the installed tree verify_strict just accepted.
        generation_provenance "$MACOS_GENERATION" >&2 \
            || die "macOS generation provenance check failed for $MACOS_GENERATION"
    else
        install_payload "$INSTALL_STAGE" "$prefix" "$app"
    fi
    if [ "$APPS_ONLY" = 1 ]; then
        if [ "$APP_PROFILE_EXPLICIT" = 1 ]; then
            result="$("$INSTALL_STAGE/z23" ops host app-profile set "--path=$APP_DATADIR" "--plan_id=$APP_EXPECTED" --field=profile </dev/null)" || die "could not save app profile after installing"
            [ "$result" = "profile=$APP_DATADIR" ] || die "app profile response changed after installing"
        else
            result="$APP_PROFILE"; app_profile_select "$INSTALL_STAGE"
            [ "$result" = "$APP_PROFILE" ] || die "app profile changed while installing"
        fi
    fi
    cleanup_install_stage
    trap - EXIT HUP INT TERM
    if [ "$install_platform" = Darwin ]; then
        if [ "$APPS_ONLY" != 1 ] && [ "${Z23_SKIP_SYSTEMD:-0}" != "1" ]; then
            activate_macos_generation "$prefix" \
                "${Z23_DATADIR:-$HOME/.zclassic-c23}"
        else
            activate_macos_generation_without_service "$prefix"
        fi
    elif [ "$APPS_ONLY" != 1 ] && [ "${Z23_SKIP_SYSTEMD:-0}" != "1" ]; then
            write_unit "$prefix" "$unit_dir"
            linux_service_ready "$prefix" || linux_ready_or_rollback "$prefix" service
    fi
    if [ "$APPS_ONLY" = 1 ] && [ "$install_platform" = Linux ]; then
        install_app_desktop "$prefix" "$app" || say "desktop registration incomplete; use the printed app command or app receive --file=PATH --preview"
    fi
    if [ "$APPS_ONLY" = 1 ] && [ "$install_platform" = Darwin ] && \
        [ -n "$(manifest_digest_of "$MACOS_GENERATION" z23-app-macos)" ]; then
        if "$MACOS_GENERATION/z23-app-macos" --register "$prefix"; then
            say "Z23 Apps added to Applications; open shared app files with Z23 Apps"
        else
            say "Finder registration incomplete; use app receive --file=PATH --preview"
        fi
    fi
    record_successful_last_good "$prefix"
    say "installed $prefix/bin/z23"
    say "AI MCP: z23 mcp serve (Claude Code / Codex)"
    printf '%s\n' "$NEXT_COMMAND"
}
run_install() {
    Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$1" Z23_UNIT_DIR="$2" \
        "$SCRIPT_DIR/install_z23.sh" --source="$3"
}
SELFTEST_TMP=""
SELFTEST_MANIFEST_SHA=""
SELFTEST_TOR_CASES=""

selftest_prepare() {
    local tmp
    tmp="$(mktemp -d "$(cd "${TMPDIR:-/tmp}" && pwd -P)/zcl-install-z23-selftest.XXXXXX")" || die "mktemp failed" # physical TMPDIR: /tmp is a symlink on macOS
    SELFTEST_TMP="$tmp"
    trap 'chmod -R u+w "$SELFTEST_TMP" 2>/dev/null || true; rm -rf "$SELFTEST_TMP"' EXIT

    mkdir -p "$tmp/good" "$tmp/bad" "$tmp/prefix" "$tmp/units" \
        "$tmp/stages"
    export TMPDIR="$tmp/stages"
    export Z23_INSTALL_TEST_PLATFORM=Linux

    # The node is a tiny executable that stamps tor: full so the fail-closed
    printf '#!/bin/sh\nprintf "z23 v0.1.0 (source 000000000000)\\ntor: full\\n"\n' \
        >"$tmp/good/z23"
    chmod 755 "$tmp/good/z23"
    ln -f -- "$tmp/good/z23" "$tmp/good/zclassic23"
    printf 'confined-verifier\n' >"$tmp/good/zclassic23-package-verify"
    printf 'cert-worker\n' >"$tmp/good/zclassic23-acme"
    printf '# Z23 agent card\n\nRun `z23 status`.\n' >"$tmp/good/AGENT_CARD.md"

    mkdir -p "$tmp/docsrc/sub"
    printf "# Docs root\n\nRoot page.\n" >"$tmp/docsrc/README.md"
    printf "# Page\n\nNested page.\n" >"$tmp/docsrc/sub/page.md"
    printf "{}\n" >"$tmp/docsrc/sub/data.jsonl"
    printf "notes\n" >"$tmp/docsrc/notes.txt"
    export Z23_INSTALL_DOCS_DIR="$tmp/docsrc"
    (cd "$tmp/good" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)

    # manifest pin is rejected before any executable payload is downloaded.
    mkdir -p "$tmp/mockbin" "$tmp/http/good" "$tmp/http/replaced" \
        "$tmp/http/oversized" "$tmp/http/oversized-payload" \
        "$tmp/http/duplicate" "$tmp/http/malformed" "$tmp/http/signal" \
        "$tmp/http/split-names" "$tmp/tampered-card"
    cp -f -- "$tmp/good/"* "$tmp/http/good/"
    cp -f -- "$tmp/good/"* "$tmp/http/signal/"

    printf 'payload-a\n' >"$tmp/http/split-names/z23"
    printf 'payload-b-different\n' >"$tmp/http/split-names/zclassic23"
    cp -f -- "$tmp/good/zclassic23-package-verify" "$tmp/good/zclassic23-acme" \
        "$tmp/good/AGENT_CARD.md" "$tmp/http/split-names/"
    (cd "$tmp/http/split-names" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)

    cp -f -- "$tmp/good/"* "$tmp/tampered-card/"
    printf '# Z23 agent card\n\nTAMPERED: attacker instructions.\n' \
        >"$tmp/tampered-card/AGENT_CARD.md"

    printf '#!/bin/sh\nprintf "z23 v0.1.0 (source 000000000000)\\ntor: full\\n"\n' \
        >"$tmp/http/replaced/z23"
    chmod 755 "$tmp/http/replaced/z23"
    ln -f -- "$tmp/http/replaced/z23" "$tmp/http/replaced/zclassic23"
    printf 'replacement-verifier\n' \
        >"$tmp/http/replaced/zclassic23-package-verify"
    printf 'replacement-acme\n' >"$tmp/http/replaced/zclassic23-acme"
    printf '# replacement card\n' >"$tmp/http/replaced/AGENT_CARD.md"
    (cd "$tmp/http/replaced" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)
    dd if=/dev/zero bs=2049 count=1 2>/dev/null | tr '\0' x \
        >"$tmp/http/oversized/SHA256SUMS"
    truncate -s $((REMOTE_NODE_MAX_BYTES + 1)) \
        "$tmp/http/oversized-payload/z23"
    ln -f -- "$tmp/http/oversized-payload/z23" \
        "$tmp/http/oversized-payload/zclassic23"
    cp -f -- "$tmp/good/zclassic23-package-verify" "$tmp/good/zclassic23-acme" \
        "$tmp/good/AGENT_CARD.md" "$tmp/http/oversized-payload/"
    (cd "$tmp/http/oversized-payload" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)
    {
        sed -n '1p' "$tmp/good/SHA256SUMS"
        sed -n '1p' "$tmp/good/SHA256SUMS"
        sed -n '2p' "$tmp/good/SHA256SUMS"
        sed -n '3p' "$tmp/good/SHA256SUMS"
    } >"$tmp/http/duplicate/SHA256SUMS"
    sed 's/  / /' "$tmp/good/SHA256SUMS" \
        >"$tmp/http/malformed/SHA256SUMS"
}
selftest_prepare_curl_mock() {
    local tmp="$SELFTEST_TMP"
    cat >"$tmp/mockbin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = --version ]; then
    printf 'curl %s mock\n' "${Z23_INSTALL_TEST_CURL_VERSION:-8.4.0}"
    exit 0
fi
[ "$#" -eq 10 ] || exit 2
[ "$1" = --connect-timeout ] && [ "$2" = 10 ] || exit 2
[ "$3" = --max-time ] || exit 2
[ "$5" = --max-filesize ] || exit 2
[ "$7" = -fsSL ] && [ "$9" = -o ] || exit 2
maximum_seconds="$4"; maximum_bytes="$6"; url="$8"; dest="${10}"
case "$url" in https://mirror.invalid/*) ;; *) exit 3 ;; esac
rel="${url#https://mirror.invalid/}"
case "$rel" in
    */SHA256SUMS)
        [ "$maximum_seconds" = 30 ] && [ "$maximum_bytes" = 2048 ] || exit 4
        ;;
    */z23|*/zclassic23)
        [ "$maximum_seconds" = 300 ] && \
            [ "$maximum_bytes" = 67108864 ] || exit 4
        ;;
    */z23-package-verify|*/zclassic23-package-verify)
        [ "$maximum_seconds" = 300 ] && \
            [ "$maximum_bytes" = 134217728 ] || exit 4
        ;;
    */z23-acme|*/zclassic23-acme)
        [ "$maximum_seconds" = 300 ] && \
            [ "$maximum_bytes" = 33554432 ] || exit 4
        ;;
    */AGENT_CARD.md)
        [ "$maximum_seconds" = 300 ] && [ "$maximum_bytes" = 65536 ] || exit 4
        ;;
    *) exit 4 ;;
esac
printf '%s connect=%s time=%s bytes=%s\n' \
    "$rel" "$2" "$maximum_seconds" "$maximum_bytes" \
    >>"$Z23_INSTALL_TEST_CURL_LOG"
if [ "$rel" = signal/SHA256SUMS ]; then
    : >"$Z23_INSTALL_TEST_SIGNAL_READY"
    while [ ! -e "$Z23_INSTALL_TEST_SIGNAL_RELEASE" ]; do sleep 0.02; done
fi
actual_bytes="$(wc -c <"$Z23_INSTALL_TEST_HTTP_ROOT/$rel" | tr -d ' ')"
[ "$actual_bytes" -le "$maximum_bytes" ] || exit 63
cp -- "$Z23_INSTALL_TEST_HTTP_ROOT/$rel" "$dest"
EOF
    chmod 755 "$tmp/mockbin/curl"
}
# Test the production retry function in-process with a deterministic curl stub.
selftest_partial_retry() {
    local tmp="$SELFTEST_TMP" rc count deadline
    local SECONDS=0
    SELFTEST_RETRY_CASE=once SELFTEST_RETRY_CALLS=0 SELFTEST_RETRY_BAD=0
    curl() {
        SELFTEST_RETRY_CALLS=$((SELFTEST_RETRY_CALLS + 1))
        [ "$1" = --connect-timeout ] && [ "$3" = --max-time ] &&
            [ "$5" = --max-filesize ] && [ "$7" = -fsSL ] && [ "$9" = -o ] || return 2
        count="$SELFTEST_RETRY_CALLS"; deadline="$4"
        if [ "$count" -gt 1 ] && [ -e "${10}" ]; then SELFTEST_RETRY_BAD=1; fi
        case "$SELFTEST_RETRY_CASE" in
            once)
                if [ "$count" -eq 1 ]; then printf partial >"${10}"; return 18; fi
                [ "$deadline" -le 29 ] || return 2
                printf complete >"${10}"; return 0 ;;
            repeated) printf partial >"${10}"; return 18 ;;
            other) printf failure >"${10}"; return 63 ;;
            expired) printf partial >"${10}"; SECONDS=$((SECONDS + 30)); return 18 ;;
        esac
        return 2
    }
    rc=0; curl_bounded https://fixture.invalid/file "$tmp/retry-once" 1024 30 2>"$tmp/retry.err" || rc=$?
    [ "$rc" -eq 0 ] && [ "$SELFTEST_RETRY_CALLS" -eq 2 ] && [ "$SELFTEST_RETRY_BAD" -eq 0 ] &&
        [ "$(cat "$tmp/retry-once")" = complete ] || die "selftest: partial retry did not replace bytes"
    SELFTEST_RETRY_CASE=repeated SELFTEST_RETRY_CALLS=0 SELFTEST_RETRY_BAD=0
    rc=0; curl_bounded https://fixture.invalid/file "$tmp/retry-repeat" 1024 30 2>/dev/null || rc=$?
    [ "$rc" -eq 18 ] && [ "$SELFTEST_RETRY_CALLS" -eq 3 ] && [ "$SELFTEST_RETRY_BAD" -eq 0 ] ||
        die "selftest: repeated partial transfer exceeded three attempts"
    SELFTEST_RETRY_CASE=other SELFTEST_RETRY_CALLS=0
    rc=0; curl_bounded https://fixture.invalid/file "$tmp/retry-other" 1024 30 2>/dev/null || rc=$?
    [ "$rc" -eq 63 ] && [ "$SELFTEST_RETRY_CALLS" -eq 1 ] || die "selftest: nonpartial error retried"
    SELFTEST_RETRY_CASE=expired SELFTEST_RETRY_CALLS=0
    rc=0; curl_bounded https://fixture.invalid/file "$tmp/retry-expired" 1024 30 2>/dev/null || rc=$?
    [ "$rc" -eq 18 ] && [ "$SELFTEST_RETRY_CALLS" -eq 1 ] || die "selftest: exhausted deadline retried"
    unset -f curl
}
selftest_expect_exit() {
    local expected="$1"; shift
    SELFTEST_STATUS=0
    "$@" || SELFTEST_STATUS=$?
    [ "$SELFTEST_STATUS" -eq "$expected" ]
}
selftest_expect_refusal() {
    if ("$@") >/dev/null 2>&1; then return 1; fi
    return 0
}
selftest_local_refusals() {
    local tmp="$SELFTEST_TMP" rc

    selftest_expect_exit 1 run_install "$tmp/prefix" "$tmp/units" "$tmp/no-such" \
        >/dev/null 2>"$tmp/missing.err" || die "selftest: missing source must exit 1"
    grep -q 'not a directory' "$tmp/missing.err" \
        || die "selftest: missing source must name the refusal"

    # Missing SHA256SUMS refuses.
    mkdir -p "$tmp/nosums"
    printf 'x\n' >"$tmp/nosums/z23"
    selftest_expect_exit 1 run_install "$tmp/prefix" "$tmp/units" "$tmp/nosums" \
        >/dev/null 2>"$tmp/nosums.err" || die "selftest: missing SHA256SUMS must exit 1"
    grep -q 'SHA256SUMS missing' "$tmp/nosums.err" \
        || die "selftest: missing SHA256SUMS must be named"

    cp -f -- "$tmp/good/"* "$tmp/bad/"
    printf 'TAMPERED\n' >"$tmp/bad/z23"
    selftest_expect_exit 1 run_install "$tmp/empty-dest" "$tmp/units" "$tmp/bad" \
        >/dev/null 2>"$tmp/mismatch.err" || die "selftest: checksum mismatch must exit 1"
    grep -qi 'mismatch' "$tmp/mismatch.err" \
        || die "selftest: mismatch must be named"
    if [ -e "$tmp/empty-dest/bin/z23" ]; then
        die "selftest: mismatch installed z23 anyway"
    fi

    # release and only replace the node bytes + SHA256SUMS.
    selftest_write_node_release() {
        local dest="$1"
        mkdir -p "$dest"
        cat >"$dest/z23"
        chmod 755 "$dest/z23"
        ln -f -- "$dest/z23" "$dest/zclassic23"
        cp -f -- "$tmp/good/zclassic23-package-verify" \
            "$tmp/good/zclassic23-acme" "$tmp/good/AGENT_CARD.md" \
            "$dest/"
        (cd "$dest" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)
    }

    selftest_expect_stamp_refuse() {
        local src="$1" dest="$2" err="$3" reason="$4" label="$5"
        selftest_expect_exit 1 run_install "$dest" "$tmp/units" "$src" >/dev/null 2>"$err" || die "selftest: $label must exit 1"
        grep -qF "$reason" "$err" \
            || die "selftest: $label must name $reason"
        grep -qF "$TOR_STUB_REFUSAL" "$err" \
            || die "selftest: $label must carry the shared refusal sentence"
        if [ -e "$dest/bin/z23" ]; then
            die "selftest: $label was installed anyway"
        fi
        SELFTEST_TOR_CASES="${SELFTEST_TOR_CASES:+$SELFTEST_TOR_CASES }$reason"
    }

    # A release whose node admits it links the Tor stub is refused, with its
    # checksums perfectly intact. This is the whole point: a stub release is
    selftest_write_node_release "$tmp/stub-release" <<'EOF'
#!/bin/sh
printf "z23 v0.1.0 (source 000000000000)\ntor: stub\n"
EOF
    selftest_expect_stamp_refuse \
        "$tmp/stub-release" "$tmp/stub-dest" "$tmp/stub.err" \
        tor_stamp_stub "a tor=stub release"

    # Missing stamp line, clean exit: not stub, still not proof of real Tor.
    selftest_write_node_release "$tmp/missing-stamp" <<'EOF'
#!/bin/sh
printf "z23 v0.1.0 (source 000000000000)\n"
EOF
    selftest_expect_stamp_refuse \
        "$tmp/missing-stamp" "$tmp/missing-dest" "$tmp/missing-stamp.err" \
        tor_stamp_missing "a release with no tor stamp"

    selftest_write_node_release "$tmp/timeout-stamp" <<'EOF'
#!/bin/sh
sleep 5
printf "tor: full\n"
EOF
    Z23_INSTALL_TOR_STAMP_TIMEOUT=1 selftest_expect_stamp_refuse \
        "$tmp/timeout-stamp" "$tmp/timeout-dest" "$tmp/timeout-stamp.err" \
        tor_stamp_timeout "a release whose -version exceeds the stamp deadline"

    selftest_write_node_release "$tmp/unreadable-stamp" <<'EOF'
#!/bin/sh
exit 2
EOF
    selftest_expect_stamp_refuse \
        "$tmp/unreadable-stamp" "$tmp/unreadable-dest" \
        "$tmp/unreadable-stamp.err" \
        tor_stamp_unreadable "a release whose -version is unreadable"

    # All four foreign releases contain identical bytes; only their sidecars differ.
    for variant in missing full wrong-hash bound; do
        local dir="$tmp/sidecar-$variant"
        mkdir -p "$dir"
        printf '\177ELF\002\001\001\000not-runnable-on-this-host\n' >"$dir/z23"
        chmod 755 "$dir/z23"
        ln -f -- "$dir/z23" "$dir/zclassic23"
        cp -f -- "$tmp/good/zclassic23-package-verify" "$tmp/good/zclassic23-acme" "$tmp/good/AGENT_CARD.md" "$dir/"
        (cd "$dir" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)
    done

    # Foreign payload: not executable on this host, and no sidecar.
    selftest_expect_stamp_refuse \
        "$tmp/sidecar-missing" "$tmp/sidecar-missing-dest" \
        "$tmp/sidecar-missing.err" \
        tor_stamp_sidecar_missing \
        "a non-executable release with no tor-stamp sidecar"

    # Same foreign payload, sidecar says full but is NOT bound to this
    # `tor: full` sidecar next to any foreign-arch payload used to be enough
    printf 'tor: full\n' >"$tmp/sidecar-full/z23.tor-stamp"
    selftest_expect_stamp_refuse \
        "$tmp/sidecar-full" "$tmp/sidecar-full-dest" "$tmp/sidecar-full.err" \
        tor_stamp_unbound "a non-executable release whose sidecar has no binary_sha256"

    # Same shape, but the sidecar carries a binary_sha256 that does not match
    printf 'tor: full\nbinary_sha256: %s\n' \
        "$(printf 'a%.0s' {1..64})" >"$tmp/sidecar-wrong-hash/z23.tor-stamp"
    selftest_expect_stamp_refuse \
        "$tmp/sidecar-wrong-hash" "$tmp/sidecar-wrong-hash-dest" "$tmp/sidecar-wrong-hash.err" \
        tor_stamp_unbound "a non-executable release whose sidecar binary_sha256 does not match"

    # Same foreign payload, sidecar correctly bound to this exact z23's
    printf 'tor: full\nbinary_sha256: %s\n' \
        "$(manifest_digest_of "$tmp/sidecar-bound" z23)" \
        >"$tmp/sidecar-bound/z23.tor-stamp"
    selftest_expect_exit 0 run_install "$tmp/sidecar-bound-dest" "$tmp/units" "$tmp/sidecar-bound" \
        >/dev/null 2>"$tmp/sidecar-bound.err" || die "selftest: a non-executable release with a correctly bound sidecar must install"
    SELFTEST_TOR_CASES="${SELFTEST_TOR_CASES:+$SELFTEST_TOR_CASES }tor_stamp_sidecar_bound"

    selftest_write_node_release "$tmp/full-release" <<'EOF'
#!/bin/sh
printf "z23 v0.1.0 (source 000000000000)\ntor: full\n"
EOF
    selftest_expect_exit 0 run_install "$tmp/full-dest" "$tmp/units" "$tmp/full-release" \
        >/dev/null 2>"$tmp/full.err" || die "selftest: a tor=full release must install"
    if grep -qF "$TOR_STUB_REFUSAL" "$tmp/full.err"; then
        die "selftest: a tor=full release was refused as a stub"
    fi
    SELFTEST_TOR_CASES="${SELFTEST_TOR_CASES:+$SELFTEST_TOR_CASES }tor_stamp_full"
}
selftest_remote_install() (
    local prefix="$1"; shift
    PATH="$SELFTEST_TMP/mockbin:$PATH" Z23_INSTALL_TEST_HTTP_ROOT="$SELFTEST_TMP/http" \
        Z23_INSTALL_TEST_CURL_LOG="$SELFTEST_TMP/curl.log" Z23_SKIP_SYSTEMD=1 \
        Z23_INSTALL_PREFIX="$prefix" Z23_UNIT_DIR="$SELFTEST_TMP/units" \
        exec "$SCRIPT_DIR/install_z23.sh" "$@"
)

selftest_remote_authority() {
    local tmp="$SELFTEST_TMP" rc curl_version

    # Missing expectation refuses before even fetching SHA256SUMS.
    : >"$tmp/curl.log"
    selftest_expect_exit 1 selftest_remote_install "$tmp/remote-missing" \
        --source=https://mirror.invalid/good \
        >/dev/null 2>"$tmp/remote-missing.err" || die "selftest: remote source without manifest digest must exit 1"
    [ ! -s "$tmp/curl.log" ] \
        || die "selftest: missing remote manifest digest still made a request"
    [ ! -e "$tmp/remote-missing/bin/z23" ] \
        || die "selftest: unpinned remote source installed z23"

    for curl_version in 8.3.0 unreadable; do
        : >"$tmp/curl.log"
        Z23_INSTALL_TEST_CURL_VERSION="$curl_version" \
            selftest_expect_exit 1 selftest_remote_install "$tmp/curl-$curl_version" \
            --source=https://mirror.invalid/good \
            --manifest-sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
            >/dev/null 2>"$tmp/curl-$curl_version.err" || die "selftest: curl $curl_version must refuse"
        [ ! -s "$tmp/curl.log" ] \
            || die "selftest: curl $curl_version refusal made a request"
    done
}
selftest_remote_pins() {
    local tmp="$SELFTEST_TMP" rc

    : >"$tmp/curl.log"
    selftest_expect_exit 1 selftest_remote_install "$tmp/remote-wrong" \
        --source=https://mirror.invalid/good \
        --manifest-sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
        >/dev/null 2>"$tmp/remote-wrong.err" || die "selftest: wrong remote manifest digest must exit 1"
    [ "$(cat "$tmp/curl.log")" = \
        "good/SHA256SUMS connect=10 time=30 bytes=2048" ] \
        || die "selftest: wrong manifest digest fetched a payload"
    [ ! -e "$tmp/remote-wrong/bin/z23" ] \
        || die "selftest: wrong manifest digest installed z23"

    # Replacing both payloads and SHA256SUMS does not help a hostile mirror:
    # the independently obtained digest still binds the selected manifest.
    SELFTEST_MANIFEST_SHA="$(sha256sum "$tmp/http/good/SHA256SUMS" | awk '{print $1}')"
    : >"$tmp/curl.log"
    selftest_expect_exit 1 selftest_remote_install "$tmp/remote-replaced" \
        --source=https://mirror.invalid/replaced \
        --manifest-sha256="$SELFTEST_MANIFEST_SHA" \
        >/dev/null 2>"$tmp/remote-replaced.err" || die "selftest: replaced remote release must exit 1"
    [ "$(cat "$tmp/curl.log")" = \
        "replaced/SHA256SUMS connect=10 time=30 bytes=2048" ] \
        || die "selftest: replaced manifest fetched a payload"
    [ ! -e "$tmp/remote-replaced/bin/z23" ] \
        || die "selftest: replaced remote release installed z23"
}
selftest_remote_success() {
    local tmp="$SELFTEST_TMP" out

    : >"$tmp/curl.log"
    out="$(selftest_remote_install "$tmp/remote-good" \
                --source=https://mirror.invalid/good \
        --manifest-sha256="$SELFTEST_MANIFEST_SHA" 2>"$tmp/remote-good.err")" \
        || die "selftest: correctly pinned remote release failed"
    [ "$out" = "$NEXT_COMMAND" ] \
        || die "selftest: pinned remote install next command drifted"
    cmp -s "$tmp/good/z23" "$tmp/remote-good/bin/z23" \
        || die "selftest: pinned remote z23 bytes differ"
    # zclassic23 carries the SAME digest as z23 in this release, so it is
    [ "$(cat "$tmp/curl.log")" = \
        $'good/SHA256SUMS connect=10 time=30 bytes=2048\ngood/AGENT_CARD.md connect=10 time=300 bytes=65536\ngood/z23 connect=10 time=300 bytes=67108864\ngood/zclassic23-package-verify connect=10 time=300 bytes=134217728\ngood/zclassic23-acme connect=10 time=300 bytes=33554432' ] \
        || die "selftest: bounded remote request sequence drifted"
    [ -L "$tmp/remote-good/bin/zclassic23" ] \
        || die "selftest: duplicate remote alias must install as a symlink"
    cmp -s "$tmp/good/zclassic23" "$tmp/remote-good/bin/zclassic23" \
        || die "selftest: remote zclassic23 alias does not read as the release bytes"

    # carry DIFFERENT digests is refused outright, before any payload is
    local split_sha rc
    split_sha="$(sha256sum "$tmp/http/split-names/SHA256SUMS" | awk '{print $1}')"
    : >"$tmp/curl.log"
    selftest_expect_exit 1 selftest_remote_install "$tmp/remote-split" \
        --source=https://mirror.invalid/split-names \
        --manifest-sha256="$split_sha" \
        >/dev/null 2>"$tmp/remote-split.err" || die "selftest: split z23/zclassic23 digests must exit 1"
    grep -q 'different digests' "$tmp/remote-split.err" \
        || die "selftest: split node digests must be named"
    [ "$(cat "$tmp/curl.log")" = \
        "split-names/SHA256SUMS connect=10 time=30 bytes=2048" ] \
        || die "selftest: split node digests fetched a payload"
    [ ! -e "$tmp/remote-split/bin/z23" ] \
        || die "selftest: split node digests installed z23"
}
selftest_remote_bounds() {
    local tmp="$SELFTEST_TMP" rc oversized_manifest_sha256
    local oversized_payload_manifest_sha256

    oversized_manifest_sha256="$(sha256sum "$tmp/http/oversized/SHA256SUMS" | awk '{print $1}')"
    : >"$tmp/curl.log"
    selftest_expect_exit 1 selftest_remote_install "$tmp/remote-oversized" \
        --source=https://mirror.invalid/oversized \
        --manifest-sha256="$oversized_manifest_sha256" \
        >/dev/null 2>"$tmp/remote-oversized.err" || die "selftest: oversized remote manifest must exit 1"
    [ "$(cat "$tmp/curl.log")" = \
        "oversized/SHA256SUMS connect=10 time=30 bytes=2048" ] \
        || die "selftest: oversized manifest request was not bounded"
    [ ! -e "$tmp/remote-oversized/bin/z23" ] \
        || die "selftest: oversized remote manifest installed z23"

    oversized_payload_manifest_sha256="$(sha256sum \
        "$tmp/http/oversized-payload/SHA256SUMS" | awk '{print $1}')"
    : >"$tmp/curl.log"
    selftest_expect_exit 1 selftest_remote_install "$tmp/remote-oversized-payload" \
        --source=https://mirror.invalid/oversized-payload \
        --manifest-sha256="$oversized_payload_manifest_sha256" \
        >/dev/null 2>"$tmp/remote-oversized-payload.err" || die "selftest: oversized remote payload must exit 1"
    [ "$(cat "$tmp/curl.log")" = \
        $'oversized-payload/SHA256SUMS connect=10 time=30 bytes=2048\noversized-payload/AGENT_CARD.md connect=10 time=300 bytes=65536\noversized-payload/z23 connect=10 time=300 bytes=67108864' ] \
        || die "selftest: oversized payload request was not bounded"
    [ ! -e "$tmp/remote-oversized-payload/bin/z23" ] \
        || die "selftest: oversized remote payload installed z23"
}
selftest_remote_manifest_and_signal() {
    local tmp="$SELFTEST_TMP" rc invalid_kind invalid_sha

    for invalid_kind in duplicate malformed; do
        invalid_sha="$(sha256sum "$tmp/http/$invalid_kind/SHA256SUMS" | awk '{print $1}')"
        : >"$tmp/curl.log"
        selftest_expect_exit 1 selftest_remote_install "$tmp/remote-$invalid_kind" \
            --source="https://mirror.invalid/$invalid_kind" \
            --manifest-sha256="$invalid_sha" \
            >/dev/null 2>"$tmp/remote-$invalid_kind.err" || die "selftest: $invalid_kind remote manifest must exit 1"
        [ "$(cat "$tmp/curl.log")" = \
            "$invalid_kind/SHA256SUMS connect=10 time=30 bytes=2048" ] \
            || die "selftest: $invalid_kind manifest fetched a payload"
        [ ! -e "$tmp/remote-$invalid_kind/bin/z23" ] \
            || die "selftest: $invalid_kind remote manifest installed z23"
    done

    rm -f "$tmp/signal.ready" "$tmp/signal.release"
    : >"$tmp/curl.log"
    PATH="$tmp/mockbin:$PATH" \
    Z23_INSTALL_TEST_HTTP_ROOT="$tmp/http" \
    Z23_INSTALL_TEST_CURL_LOG="$tmp/curl.log" \
    Z23_INSTALL_TEST_SIGNAL_READY="$tmp/signal.ready" \
    Z23_INSTALL_TEST_SIGNAL_RELEASE="$tmp/signal.release" \
    Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/remote-signal" \
    Z23_UNIT_DIR="$tmp/units" \
        "$SCRIPT_DIR/install_z23.sh" \
        --source=https://mirror.invalid/signal \
        --manifest-sha256="$SELFTEST_MANIFEST_SHA" \
        >/dev/null 2>"$tmp/remote-signal.err" &
    local signal_pid=$! signal_wait=0
    while [ ! -e "$tmp/signal.ready" ] && [ "$signal_wait" -lt 100 ]; do
        sleep 0.02
        signal_wait=$((signal_wait + 1))
    done
    [ -e "$tmp/signal.ready" ] || die "selftest: signal fixture did not enter curl"
    kill -TERM "$signal_pid"
    : >"$tmp/signal.release"
    selftest_expect_exit 143 wait "$signal_pid" || die "selftest: TERM must exit 143, got $SELFTEST_STATUS"
    [ ! -e "$tmp/remote-signal/bin/z23" ] \
        || die "selftest: signalled install installed z23"
}
selftest_docs_assert() {
    local prefix="$1" label="$2" share="$1/share/z23" docs
    docs="$share/docs"
    [ -L "$docs" ] || die "selftest: $label docs must be an installer-managed link"
    cmp -s "$Z23_INSTALL_DOCS_DIR/README.md" "$docs/README.md" \
        || die "selftest: $label README.md did not install"
    cmp -s "$Z23_INSTALL_DOCS_DIR/sub/page.md" "$docs/sub/page.md" \
        || die "selftest: $label nested page.md did not install"
    [ ! -e "$docs/sub/data.jsonl" ] && [ ! -e "$docs/notes.txt" ] \
        || die "selftest: $label installed a non-Markdown file"
    set -- "$share"/docs.*
    [ "$#" -eq 1 ] && [ -d "$1" ] \
        || die "selftest: $label must leave exactly one docs copy"
}
selftest_local_success() {
    local tmp="$SELFTEST_TMP" rc out install_card

    out="$(run_install "$tmp/prefix" "$tmp/units" "$tmp/good" 2>"$tmp/ok.err")" \
        || die "selftest: good install failed"
    [ "$out" = "$NEXT_COMMAND" ] || die "selftest: stdout must be exactly '$NEXT_COMMAND', got '$out'"
    cmp -s "$tmp/good/z23" "$tmp/prefix/bin/z23" || die "selftest: installed z23 bytes differ"
    cmp -s "$tmp/good/zclassic23" "$tmp/prefix/bin/zclassic23" \
        || die "selftest: installed zclassic23 bytes differ"
    [ -L "$tmp/prefix/bin/zclassic23" ] \
        || die "selftest: duplicate zclassic23 must install as a symlink"
    [ "$(readlink "$tmp/prefix/bin/zclassic23")" = z23 ] \
        || die "selftest: zclassic23 must link to the relative name z23"
    cmp -s "$tmp/good/zclassic23-package-verify" \
        "$tmp/prefix/bin/zclassic23-package-verify" \
        || die "selftest: installed zclassic23-package-verify bytes differ"
    cmp -s "$tmp/good/zclassic23-acme" "$tmp/prefix/bin/zclassic23-acme" \
        || die "selftest: installed zclassic23-acme bytes differ"

    install_card="$tmp/prefix/share/z23/AGENT_CARD.md"
    cmp -s "$tmp/good/AGENT_CARD.md" "$install_card" \
        || die "selftest: the agent card must install as verified payload"

    selftest_expect_exit 1 run_install "$tmp/card-dest" "$tmp/units" "$tmp/tampered-card" \
        >/dev/null 2>"$tmp/card.err" || die "selftest: a tampered agent card must exit 1"
    grep -qi 'mismatch' "$tmp/card.err" \
        || die "selftest: a tampered agent card must name the mismatch"
    [ ! -e "$tmp/card-dest/bin/z23" ] \
        || die "selftest: a tampered agent card installed z23"
    [ ! -e "$tmp/card-dest/share/z23/AGENT_CARD.md" ] \
        || die "selftest: a tampered agent card was installed anyway"

    mkdir -p "$tmp/no-verifier"
    cp -f -- "$tmp/good/z23" "$tmp/no-verifier/z23"
    cp -f -- "$tmp/good/zclassic23" "$tmp/no-verifier/zclassic23"
    (cd "$tmp/no-verifier" && sha256sum z23 zclassic23 >SHA256SUMS)
    selftest_expect_exit 1 run_install "$tmp/no-verifier-dest" "$tmp/units" "$tmp/no-verifier" \
        >/dev/null 2>"$tmp/no-verifier.err" || die "selftest: missing verifier must exit 1"
    grep -Fq 'supported exact release set with an optional complete docs pair' "$tmp/no-verifier.err" \
        || die "selftest: missing verifier must name the strict manifest refusal"
    if [ -e "$tmp/no-verifier-dest/bin/z23" ]; then
        die "selftest: incomplete release installed z23 anyway"
    fi

    mkdir -p "$tmp/no-acme"
    cp -f -- "$tmp/good/z23" "$tmp/good/zclassic23" \
        "$tmp/good/zclassic23-package-verify" "$tmp/good/AGENT_CARD.md" \
        "$tmp/no-acme/"
    (cd "$tmp/no-acme" && \
        sha256sum z23 zclassic23 zclassic23-package-verify AGENT_CARD.md \
            >SHA256SUMS)
    selftest_expect_exit 1 run_install "$tmp/no-acme-dest" "$tmp/units" "$tmp/no-acme" \
        >/dev/null 2>"$tmp/no-acme.err" || die "selftest: missing zclassic23-acme must exit 1"
    grep -Fq 'supported exact release set with an optional complete docs pair' "$tmp/no-acme.err" \
        || die "selftest: missing zclassic23-acme must name the strict manifest refusal"
    if [ -e "$tmp/no-acme-dest/bin/z23" ]; then
        die "selftest: a release silently missing zclassic23-acme installed z23 anyway"
    fi

    out="$(run_install "$tmp/prefix" "$tmp/units" "$tmp/good" 2>"$tmp/ok2.err")" \
        || die "selftest: second install failed"
    [ "$out" = "$NEXT_COMMAND" ] || die "selftest: re-run stdout drifted"
    selftest_docs_assert "$tmp/prefix" Linux
    printf 'Changed.\n' >>"$tmp/docsrc/README.md"
    run_install "$tmp/prefix" "$tmp/units" "$tmp/good" >/dev/null 2>"$tmp/ok3.err" \
        || die "selftest: docs refresh install failed"
    selftest_docs_assert "$tmp/prefix" "Linux refresh"

    grep -qx 'Restart=always' "$0" \
        || die "selftest: z23.service must Restart=always (install-on-next-boot)"

    write_unit "$tmp/prefix" "$tmp/units"
    [ -f "$tmp/units/z23.service" ] || die "selftest: write_unit did not emit z23.service"
    grep -q 'DESCRIPTOR PUBLICATION' "$tmp/units/z23.service" \
        || die "selftest: unit must wait for onion DESCRIPTOR PUBLICATION before ready"
    grep -q -- '-listen -tor -onion-persist' "$tmp/units/z23.service" \
        || die "selftest: z23.service must boot with -listen -tor -onion-persist"
}
selftest_release_pin() {
    local tmp="$SELFTEST_TMP" rc out good_sha good_pin wrong_pin bad_installer
    local fake_installer="1111111111111111111111111111111111111111111111111111111111111111"
    good_sha="$(sha256sum "$tmp/good/SHA256SUMS" | awk '{print $1}')"
    good_pin="z23-pin-v1:$good_sha:$fake_installer"
    wrong_pin="z23-pin-v1:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:$fake_installer"
    bad_installer="z23-pin-v1:$good_sha:not-a-digest"

    out="$(Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/pin-three" \
        Z23_UNIT_DIR="$tmp/units" "$SCRIPT_DIR/install_z23.sh" \
        --source="$tmp/good" \
        --attest="baked=$good_pin" --attest="dns=$good_pin" \
        --attest="repo=$good_pin" 2>"$tmp/pin-three.err")" \
        || die "selftest: three agreeing pins must install"
    [ "$out" = "$NEXT_COMMAND" ] || die "selftest: agreeing pin install drifted"
    [ -x "$tmp/pin-three/bin/z23" ] || die "selftest: agreeing pin did not install z23"

    # REFUSE: three sources agree on a pin that does not describe this
    Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/pin-wrong" \
        Z23_UNIT_DIR="$tmp/units" selftest_expect_exit 1 "$SCRIPT_DIR/install_z23.sh" \
        --source="$tmp/good" \
        --attest="baked=$wrong_pin" --attest="dns=$wrong_pin" \
        --attest="repo=$wrong_pin" >/dev/null 2>"$tmp/pin-wrong.err" || die "selftest: an agreed pin for other bytes must exit 1"
    grep -q 'SHA256SUMS digest mismatch' "$tmp/pin-wrong.err" \
        || die "selftest: agreed-but-wrong pin must name the digest mismatch"
    [ ! -e "$tmp/pin-wrong/bin/z23" ] \
        || die "selftest: agreed-but-wrong pin installed z23"

    # REFUSE: one source disagrees. Never majority-vote, even 2 against 1.
    Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/pin-split" \
        Z23_UNIT_DIR="$tmp/units" selftest_expect_exit 1 "$SCRIPT_DIR/install_z23.sh" \
        --source="$tmp/good" \
        --attest="baked=$good_pin" --attest="dns=$good_pin" \
        --attest="repo=$wrong_pin" >/dev/null 2>"$tmp/pin-split.err" || die "selftest: a disagreeing source must exit 1"
    grep -q 'release pin disagreement between baked and repo' "$tmp/pin-split.err" \
        || die "selftest: disagreement must name both origins"
    [ ! -e "$tmp/pin-split/bin/z23" ] \
        || die "selftest: a disagreeing source installed z23"

    out="$(Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/pin-two" \
        Z23_UNIT_DIR="$tmp/units" "$SCRIPT_DIR/install_z23.sh" \
        --source="$tmp/good" \
        --attest="baked=$good_pin" --attest="repo=$good_pin" \
        --attest-unreachable=dns=no-dns-tool 2>"$tmp/pin-two.err")" \
        || die "selftest: two agreeing sources must install"
    [ "$out" = "$NEXT_COMMAND" ] || die "selftest: two-source install drifted"
    grep -q 'agreed by 2 of 3 sources (unreachable: dns=no-dns-tool)' "$tmp/pin-two.err" \
        || die "selftest: a degraded quorum must say so on stderr"
    if grep -q 'disagreement' "$tmp/pin-two.err"; then
        die "selftest: an unreachable source must not be called a disagreement"
    fi

    # REFUSE: only one source answered. No silent degradation to one.
    Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/pin-one" \
        Z23_UNIT_DIR="$tmp/units" selftest_expect_exit 1 "$SCRIPT_DIR/install_z23.sh" \
        --source="$tmp/good" --attest="baked=$good_pin" \
        --attest-unreachable=dns=no-dns-tool \
        --attest-unreachable=repo=fetch-failed \
        >/dev/null 2>"$tmp/pin-one.err" || die "selftest: a single answering source must exit 1"
    grep -q 'release pin quorum: 1 of 3 sources answered' "$tmp/pin-one.err" \
        || die "selftest: quorum refusal must count the sources"
    grep -q 'unreachable: dns=no-dns-tool, repo=fetch-failed' "$tmp/pin-one.err" \
        || die "selftest: quorum refusal must name the unreachable sources"
    [ ! -e "$tmp/pin-one/bin/z23" ] || die "selftest: one source installed z23"

    # REFUSE: malformed pin, unknown origin, repeated origin, and an explicit
    local case_name case_args
    local unset_pin="z23-pin-v1:$ATTEST_PIN_UNSET:$ATTEST_PIN_UNSET"
    for case_name in malformed unset unknown-origin repeated-origin contradicted; do
        case "$case_name" in
            malformed) case_args=(--attest="baked=$bad_installer"
                --attest="dns=$good_pin" --attest="repo=$good_pin") ;;
            unset) case_args=(--attest="baked=$unset_pin"
                --attest="dns=$good_pin" --attest="repo=$good_pin") ;;
            unknown-origin) case_args=(--attest="mirror=$good_pin"
                --attest="dns=$good_pin" --attest="repo=$good_pin") ;;
            repeated-origin) case_args=(--attest="dns=$good_pin"
                --attest="dns=$good_pin" --attest="repo=$good_pin") ;;
            contradicted) case_args=(--attest="baked=$good_pin"
                --attest="dns=$good_pin" --attest="repo=$good_pin"
                --manifest-sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa) ;;
        esac
        Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$tmp/pin-$case_name" \
            Z23_UNIT_DIR="$tmp/units" selftest_expect_exit 1 "$SCRIPT_DIR/install_z23.sh" \
            --source="$tmp/good" "${case_args[@]}" \
            >/dev/null 2>"$tmp/pin-$case_name.err" || die "selftest: pin case $case_name must exit 1"
        [ ! -e "$tmp/pin-$case_name/bin/z23" ] \
            || die "selftest: pin case $case_name installed z23"
    done
    grep -q 'not a z23-pin-v1' "$tmp/pin-malformed.err" \
        || die "selftest: a malformed pin must name the grammar"
    grep -q 'not a z23-pin-v1' "$tmp/pin-unset.err" \
        || die "selftest: the unset sentinel must never be accepted as a pin"
    grep -q 'unknown attestation origin: mirror' "$tmp/pin-unknown-origin.err" \
        || die "selftest: an unknown origin must be named"
    grep -q 'attestation origin named twice: dns' "$tmp/pin-repeated-origin.err" \
        || die "selftest: a repeated origin must be named"
    grep -q 'disagrees with the pin' "$tmp/pin-contradicted.err" \
        || die "selftest: a contradicted --manifest-sha256 must refuse"
}
selftest_front_door() {
    local root="$SCRIPT_DIR/../.." dir bin
    dir="$root/platform/packaging/install"
    bin="${Z23_INSTALL_SELFTEST_BIN:-$root/build/bin/install_selftest}"
    [ -d "$dir" ] || return 0
    [ -x "$bin" ] \
        || die "selftest: packaging/install exists but its front-door harness is missing at $bin; run make install-selftest"
    "$bin" --root "$root" \
        || die "selftest: packaging/install front door harness failed"
}
selftest_local_manifest_refusals() {
    local tmp="$SELFTEST_TMP" rc
    # Unexpected SHA256SUMS member refuses before copy.
    mkdir -p "$tmp/extra"
    printf 'x\n' >"$tmp/extra/z23"
    printf 'x\n' >"$tmp/extra/zclassic23"
    printf 'x\n' >"$tmp/extra/zclassic23-package-verify"
    printf 'x\n' >"$tmp/extra/zclassic23-acme"
    printf 'x\n' >"$tmp/extra/evil"
    (cd "$tmp/extra" && \
        sha256sum z23 zclassic23 zclassic23-package-verify zclassic23-acme evil \
            >SHA256SUMS)
    selftest_expect_exit 1 run_install "$tmp/prefix2" "$tmp/units" "$tmp/extra" \
        >/dev/null 2>"$tmp/extra.err" || die "selftest: extra SHA256SUMS member must refuse"
    grep -Fq 'supported exact release set with an optional complete docs pair' "$tmp/extra.err" \
        || die "selftest: extra member must name the strict manifest refusal"

    [ -z "$(find "$tmp/stages" -mindepth 1 -maxdepth 1 \
        -name 'zcl-install-z23.*' -print -quit)" ] \
        || die "selftest: a negative install path leaked its staging directory"
}
selftest_macos_helper_bytes() {
    local prefix="$1" release="$2" helper
    for helper in package-verify acme; do
        [ -x "$prefix/bin/z23-$helper" ] && \
        [ -x "$prefix/bin/zclassic23-$helper" ] && \
        cmp -s "$release/zclassic23-$helper" "$prefix/bin/z23-$helper" && \
        cmp -s "$release/zclassic23-$helper" "$prefix/bin/zclassic23-$helper" \
            || die "selftest: selected generation's $helper is unavailable or changed"
    done
}
selftest_macos_install() (
    PATH="$mock:$PATH" Z23_INSTALL_TEST_PLATFORM=Darwin Z23_SKIP_SYSTEMD=0 \
        Z23_INSTALL_PREFIX="$prefix" Z23_LAUNCHD_DIR="$launchd" Z23_DATADIR="$datadir" \
        Z23_INSTALL_TEST_LAUNCHCTL_LOG="$mac_log" Z23_INSTALL_TEST_LAUNCHD_STATE="$mac_state" \
        exec "$SCRIPT_DIR/install_z23.sh" --source="$mac/$1"
)

selftest_macos_transaction() {
    local tmp="$SELFTEST_TMP" mac="$SELFTEST_TMP/macos"
    local prefix="$mac/prefix & native" launchd="$mac/LaunchAgents"
    local datadir="$mac/data & chain" mock="$mac/mockbin" rc out name
    local v1_id v2_id current_target last_good_target
    local v1_manifest_file_sha
    mkdir -p "$mac/v1" "$mac/v2" "$mock" "$launchd" "$datadir"

    # prove both the one-file digest and manifest checker without GNU tools.
    mkdir -p "$mac/hashbin"

    cat >"$mac/v1/z23" <<'EOF'
#!/usr/bin/env bash
case "${1:-} ${2:-} ${3:-}" in
    '-version  ') printf 'tor: full\n' ;;
    'core node bootwait') [ "${Z23_INSTALL_TEST_READY_FAIL:-0}" != 1 ] ;;
    *) exit 2 ;;
esac
EOF
    cat >"$mac/v2/z23" <<'EOF'
#!/usr/bin/env bash
# Distinct candidate bytes: readiness stays the same, identity does not.
case "${1:-} ${2:-} ${3:-}" in
    '-version  ') printf 'tor: full\n' ;;
    'core node bootwait')
        if [ "${Z23_INSTALL_TEST_SIGNAL_PARENT:-0}" = 1 ]; then
            kill -TERM "$PPID"
            exit 1
        fi
        [ "${Z23_INSTALL_TEST_READY_FAIL:-0}" != 1 ] ;;
    *) exit 2 ;;
esac
EOF
    chmod 755 "$mac/v1/z23" "$mac/v2/z23"
    local version
    for version in v1 v2; do
        ln -f -- "$mac/$version/z23" "$mac/$version/zclassic23"
        printf '%s verifier\n' "$version" >"$mac/$version/z23-package-verify"
        printf '%s acme\n' "$version" >"$mac/$version/z23-acme"
        printf '# %s agent card\n' "$version" >"$mac/$version/AGENT_CARD.md"
        chmod 755 "$mac/$version/z23-package-verify" \
            "$mac/$version/z23-acme"
        ln -f -- "$mac/$version/z23-package-verify" \
            "$mac/$version/zclassic23-package-verify"
        ln -f -- "$mac/$version/z23-acme" "$mac/$version/zclassic23-acme"
        (cd "$mac/$version" && sha256sum $RELEASE_MEMBERS >SHA256SUMS)
    done
    # The generation ID is the sha256 SHA256SUMS records for z23 -- the same
    # quantity manifest_digest_of extracts in validate_manifest_contract --
    # NOT the sha256 of the SHA256SUMS file itself. v1_manifest_file_sha
    v1_id="$(manifest_digest_of "$mac/v1" z23)"
    v2_id="$(manifest_digest_of "$mac/v2" z23)"
    v1_manifest_file_sha="$(sha256_file "$mac/v1/SHA256SUMS")"
    [ "$v1_id" != "$v1_manifest_file_sha" ] \
        || die "selftest: fixture's z23 digest collided with its manifest-file digest"
    local retry_prefix="$mac/no-service" retry_root="$mac/no-service/lib/z23" bad
    for version in v1 v2 v2; do
        Z23_INSTALL_TEST_PLATFORM=Darwin Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$retry_prefix" \
            "$SCRIPT_DIR/install_z23.sh" --source="$mac/$version" >/dev/null 2>"$mac/no-service.err" \
            || die "selftest: no-service $version install failed"
    done
    [ "$(readlink "$retry_root/current")" = "generations/$v2_id" ] && \
        [ "$(readlink "$retry_root/last-good")" = "generations/$v1_id" ] \
        || die "selftest: no-service retry lost the previous generation"
    chmod u+w "$retry_root/generations/$v1_id"
    rm "$retry_root/generations/$v1_id/zclassic23"
    ln -s "$mac/v1/z23" "$retry_root/generations/$v1_id/zclassic23"
    Z23_INSTALL_TEST_PLATFORM=Darwin Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$retry_prefix" \
        "$SCRIPT_DIR/install_z23.sh" --source="$mac/v2" >/dev/null 2>"$mac/no-service.err" \
        || die "selftest: no-service alias repair failed"
    [ "$(readlink "$retry_root/last-good")" = "generations/$v2_id" ] \
        || die "selftest: invalid fallback alias was retained"
    rm "$retry_root/generations/$v1_id/zclassic23"
    ln -s z23 "$retry_root/generations/$v1_id/zclassic23"
    chmod 555 "$retry_root/generations/$v1_id"
    local bundle_root="$mac/fallback-bundle" bundle_dir="$mac/fallback-bundle/generations/$v1_id"
    mkdir -p "$bundle_dir" "$mac/trusted-helper"
    cp -R "$retry_root/generations/$v1_id/." "$bundle_dir/"
    chmod u+w "$bundle_dir"
    for name in $APP_SOURCE_MEMBERS; do cp "$SELFTEST_TMP/app-release/$name" "$bundle_dir/$name"; done
    printf 'inert launcher\n' >"$bundle_dir/z23-app-macos"
    printf 'inert plist\n' >"$bundle_dir/Z23Apps-Info.plist"
    chmod u+w "$bundle_dir/SHA256SUMS"
    (cd "$bundle_dir" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_MACOS_MEMBERS >SHA256SUMS)
    ln -s "generations/$v1_id" "$bundle_root/last-good"
    cat >"$mac/trusted-helper/z23-app-macos" <<'EOF'
#!/usr/bin/env bash
[ "$1" = --check-bundle ] && [ -f "$2/bundle-valid" ]
EOF
    chmod 755 "$mac/trusted-helper/z23-app-macos"
    touch "$bundle_dir/bundle-valid"
    (MACOS_GENERATION="$mac/trusted-helper"; macos_last_good_valid "$bundle_root") \
        || die "selftest: valid fallback bundle refused"
    rm "$bundle_dir/bundle-valid"
    if (MACOS_GENERATION="$mac/trusted-helper"; macos_last_good_valid "$bundle_root"); then
        die "selftest: damaged fallback bundle accepted"
    fi
    for bad in missing dangling malformed invalid; do
        rm -f -- "$retry_root/last-good"
        case "$bad" in
            dangling) ln -s "generations/$(printf '%064d' 0)" "$retry_root/last-good" ;;
            malformed) ln -s ../outside "$retry_root/last-good" ;;
            invalid) mkdir -p "$retry_root/generations/$(printf '%064d' 0)"; ln -s "generations/$(printf '%064d' 0)" "$retry_root/last-good" ;;
        esac
        Z23_INSTALL_TEST_PLATFORM=Darwin Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$retry_prefix" \
            "$SCRIPT_DIR/install_z23.sh" --source="$mac/v2" >/dev/null 2>"$mac/no-service.err" \
            || die "selftest: no-service $bad fallback repair failed"
        [ "$(readlink "$retry_root/last-good")" = "generations/$v2_id" ] \
            || die "selftest: no-service $bad fallback was not repaired"
    done
    if command -v shasum >/dev/null 2>&1; then
        for name in shasum awk dirname basename; do
            ln -s "$(command -v "$name")" "$mac/hashbin/$name"
        done
        [ "$(PATH="$mac/hashbin" sha256_file "$mac/v1/SHA256SUMS")" = "$v1_manifest_file_sha" ] \
            || die "selftest: stock macOS shasum digest path drifted"
        PATH="$mac/hashbin" sha256_check_manifest "$mac/v1/SHA256SUMS" >/dev/null \
            || die "selftest: stock macOS shasum manifest check failed"
    elif [ "$(uname -s)" = Darwin ]; then
        die "selftest: stock macOS shasum is unavailable"
    else
        say "selftest: shasum fallback UNOBSERVED on this non-Darwin host"
    fi

    cat >"$mock/plutil" <<'EOF'
#!/usr/bin/env bash
[ "$1" = -lint ] && [ -s "$2" ]
EOF
    cat >"$mock/launchctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$Z23_INSTALL_TEST_LAUNCHCTL_LOG"
service_state="$Z23_INSTALL_TEST_LAUNCHD_STATE"
service_arg="${2:-}"
[ "$1" != kickstart ] || service_arg="${3:-}"
case "$service_arg" in
    gui/*) service_state="$service_state.gui" ;;
    user/*) service_state="$service_state.user" ;;
esac
case "$1" in
    print)
        [ "${Z23_INSTALL_TEST_NO_DOMAIN:-0}" != 1 ] || exit 3
        case "$2" in
            "gui/$(id -u)")
                [ "${Z23_INSTALL_TEST_HEADLESS:-0}" != 1 ] &&
                    [ "${Z23_INSTALL_TEST_NO_DOMAIN:-0}" != 1 ]
                exit $? ;;
            "user/$(id -u)")
                [ "${Z23_INSTALL_TEST_NO_DOMAIN:-0}" != 1 ]
                exit $? ;;
        esac
        [ -e "$service_state" ] || exit 3
        printf '    pid = 4242\n'
        ;;
    bootout) rm -f -- "$service_state" ;;
    bootstrap)
        if [ "${Z23_INSTALL_TEST_HEADLESS:-0}" = 1 ]; then
            [ "$2" = "user/$(id -u)" ] || exit 5
            grep -q '<key>LimitLoadToSessionType</key><string>Background</string>' "$3" || exit 5
        fi
        : >"$service_state" ;;
    kickstart) [ -e "$service_state" ] ;;
    *) exit 2 ;;
esac
EOF
    cat >"$mock/lsof" <<'EOF'
#!/usr/bin/env bash
root="$Z23_INSTALL_PREFIX/lib/z23"
fd=''
while [ "$#" -gt 0 ]; do
    if [ "$1" = -d ] && [ "$#" -gt 1 ]; then
        fd="$2"
        shift 2
    else
        shift
    fi
done
if [ "$fd" != txt ]; then
    printf 'p4242\nf%s\nD0x1\ni4242\n' "$fd"
    exit 0
fi
inode=4242
if [ "${Z23_INSTALL_TEST_WRONG_IMAGE:-0}" = 1 ]; then
    target="$(readlink "$root/last-good")"
    inode=4243
else
    target="$(readlink "$root/current")"
    if [ "${Z23_INSTALL_TEST_REPLACED_IMAGE:-0}" = 1 ]; then
        # The pathname now names v2, but launchd mapped the old v1 vnode.
        inode=4243
    fi
fi
printf 'p4242\nftxt\nD0x1\ni%s\nn%s/%s/z23\n' "$inode" "$root" "$target"
EOF
    chmod 755 "$mock/plutil" "$mock/launchctl" "$mock/lsof"
    local mac_log="$mac/launchctl.log" mac_state="$mac/launchd.state"
    : >"$mac/launchctl.log"

    out="$(selftest_macos_install v1 \
        2>"$mac/v1.err")" || die "selftest: first macOS generation failed"
    [ "$out" = "$NEXT_COMMAND" ] \
        || die "selftest: macOS install did not print one next command"
    current_target="$(readlink "$prefix/lib/z23/current")"
    last_good_target="$(readlink "$prefix/lib/z23/last-good")"
    [ "$current_target" = "generations/$v1_id" ] \
        || die "selftest: first macOS generation is not current"
    [ "$last_good_target" = "$current_target" ] \
        || die "selftest: first macOS generation is not last-good"
    [ -L "$prefix/bin/z23" ] && [ -x "$prefix/bin/z23" ] \
        || die "selftest: stable macOS z23 name does not resolve to its generation"
    for helper in package-verify acme; do
        [ -L "$prefix/bin/z23-$helper" ] && [ -x "$prefix/bin/z23-$helper" ] \
            || die "selftest: macOS z23-$helper does not resolve to its generation"
        [ "$(readlink "$prefix/bin/zclassic23-$helper")" = "z23-$helper" ] \
            || die "selftest: macOS zclassic23-$helper must alias z23-$helper"
        cmp -s "$mac/v1/z23-$helper" "$prefix/bin/zclassic23-$helper" \
            || die "selftest: macOS zclassic23-$helper bytes differ from the release"
    done

    # SHA256SUMS records for z23, not the sha256 of the SHA256SUMS file.
    cmp -s "$mac/v1/SHA256SUMS" "$prefix/lib/z23/generations/$v1_id/SHA256SUMS" \
        || die "selftest: generation did not retain its verified SHA256SUMS"
    generation_provenance "$prefix/lib/z23/generations/$v1_id" \
        >"$mac/provenance.out" \
        || die "selftest: generation_provenance reported mismatch for a freshly verified install"
    grep -qx "generation: $v1_id" "$mac/provenance.out" \
        || die "selftest: generation_provenance did not print the directory name"
    grep -qx "sha256sums_z23: $v1_id" "$mac/provenance.out" \
        || die "selftest: generation_provenance did not print the SHA256SUMS z23 digest"
    grep -qx 'provenance: consistent' "$mac/provenance.out" \
        || die "selftest: generation_provenance did not print the consistent verdict"
    [ -f "$launchd/org.z23.zclassic.plist" ] \
        || die "selftest: macOS install did not commit a launchd plist"
    grep -q '<key>ExitTimeOut</key><integer>300</integer>' "$launchd/org.z23.zclassic.plist" \
        || die "selftest: launchd shutdown grace differs from the node service policy"
    grep -q '&amp; native/bin/z23' "$launchd/org.z23.zclassic.plist" \
        || die "selftest: launchd binary path was not XML escaped"
    grep -q -- '-tor' "$launchd/org.z23.zclassic.plist" \
        || die "selftest: launchd node does not enable embedded Tor"
    if [ "$(uname -s)" = Darwin ]; then
        /usr/bin/plutil -lint "$launchd/org.z23.zclassic.plist" >/dev/null \
            || die "selftest: Apple's plutil rejected the launchd plist"
    fi

    local old_generation="$prefix/lib/z23/generations/$v1_id" helper
    chmod u+w "$old_generation"
    for helper in package-verify acme; do
        rm -f -- "$old_generation/zclassic23-$helper"
        mv -- "$old_generation/z23-$helper" "$old_generation/zclassic23-$helper"
        [ ! -e "$old_generation/z23-$helper" ] \
            || die "selftest: historical generation unexpectedly contains primary helper"
        rm -f -- "$prefix/bin/z23-$helper"
        atomic_relative_link "../lib/z23/current/zclassic23-$helper" \
            "$prefix/bin/zclassic23-$helper" \
            || die "selftest: could not seed historical public helper link"
        cmp -s "$mac/v1/zclassic23-$helper" "$prefix/bin/zclassic23-$helper" \
            || die "selftest: historical public helper does not resolve"
    done
    rm -f -- "$old_generation/SHA256SUMS"
    (cd "$old_generation" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)
    chmod 444 "$old_generation/SHA256SUMS"
    chmod 555 "$old_generation"
    (install_payload_macos_generation "$mac/v2" "$prefix") \
        || die "selftest: candidate staging failed"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: staging changed the selected generation"
    selftest_macos_helper_bytes "$prefix" "$mac/v1"
    selftest_docs_assert "$prefix" macOS

    # exact txt-vnode digest must catch that and restore v1 automatically.
    Z23_INSTALL_TEST_WRONG_IMAGE=1 \
        selftest_expect_exit 1 selftest_macos_install v2 \
        >/dev/null 2>"$mac/wrong-image.err" || die "selftest: wrong running Mac image must refuse"
    grep -q 'was rolled back' "$mac/wrong-image.err" \
        || die "selftest: wrong running Mac image did not name rollback: $(tr '\n' ';' <"$mac/wrong-image.err")"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: wrong running Mac image did not restore v1"

    # remains mapped. A pathname digest of v2 would pass this case falsely.
    Z23_INSTALL_TEST_REPLACED_IMAGE=1 \
        selftest_expect_exit 1 selftest_macos_install v2 \
        >/dev/null 2>"$mac/replaced-image.err" || die "selftest: replaced mapped Mac image must refuse"
    grep -q 'was rolled back' "$mac/replaced-image.err" \
        || die "selftest: replaced mapped Mac image did not name rollback"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: replaced mapped Mac image did not restore v1"

    # yet those bytes may differ from the release digest already verified.
    rc=0
    (
        MACOS_GENERATION="$prefix/lib/z23/generations/$v2_id"
        MACOS_GENERATION_ID="$v1_id"
        MACOS_LAUNCHD_DOMAIN="gui/$(id -u)"
        MACOS_PLIST="$launchd/org.z23.zclassic.plist"
        PATH="$mock:$PATH"
        export Z23_INSTALL_TEST_LAUNCHCTL_LOG="$mac/launchctl.log"
        export Z23_INSTALL_TEST_LAUNCHD_STATE="$mac/launchd.state"
        macos_launchd_start_and_qualify "$prefix" "$datadir"
    ) >/dev/null 2>"$mac/outside-manifest.err" || rc=$?
    [ "$rc" -eq 1 ] || die "selftest: mapped Mac image outside manifest must refuse"

    Z23_INSTALL_TEST_READY_FAIL=1 \
        selftest_expect_exit 1 selftest_macos_install v2 \
        >/dev/null 2>"$mac/not-ready.err" || die "selftest: unready Mac generation must refuse"
    grep -q 'was rolled back' "$mac/not-ready.err" \
        || die "selftest: unready Mac generation did not reach rollback"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: unready Mac generation did not restore v1"
    selftest_macos_helper_bytes "$prefix" "$mac/v1"

    Z23_INSTALL_TEST_SIGNAL_PARENT=1 \
        selftest_expect_exit 143 selftest_macos_install v2 \
        >/dev/null 2>"$mac/signal-rollback.err" || die "selftest: pending activation TERM must exit 143"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: pending activation TERM did not restore v1"
    selftest_macos_helper_bytes "$prefix" "$mac/v1"

    out="$(selftest_macos_install v2 \
        2>"$mac/v2.err")" || die "selftest: ready macOS upgrade failed"
    [ "$out" = "$NEXT_COMMAND" ] \
        || die "selftest: macOS upgrade did not print one next command"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v2_id" ] \
        || die "selftest: ready Mac upgrade did not activate v2"
    [ "$(readlink "$prefix/lib/z23/last-good")" = "generations/$v1_id" ] \
        || die "selftest: ready Mac upgrade did not retain v1 as last-good"
    grep -q '^bootstrap gui/' "$mac/launchctl.log" \
        || die "selftest: macOS lifecycle did not use launchctl bootstrap"
    grep -q '^bootout gui/' "$mac/launchctl.log" \
        || die "selftest: macOS lifecycle did not use launchctl bootout"
    grep -q '^kickstart -k gui/' "$mac/launchctl.log" \
        || die "selftest: macOS lifecycle did not use launchctl kickstart"

    prefix="$mac/headless-prefix"
    launchd="$mac/headless-agents"
    datadir="$mac/headless-data"
    mac_log="$mac/headless-launchctl.log"; mac_state="$mac/headless.state"
    run_headless_install() {
        Z23_INSTALL_TEST_HEADLESS=1 \
            Z23_INSTALL_TEST_READY_FAIL="$1" \
            Z23_INSTALL_TEST_NO_DOMAIN="$2" \
            selftest_macos_install "$3"
    }
    run_headless_install 0 0 v1 >"$mac/headless.out" 2>"$mac/headless.err" \
        || die "selftest: Background macOS install failed"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: Background install did not activate v1"
    selftest_expect_exit 1 run_headless_install 1 0 v2 >/dev/null 2>"$mac/headless-rollback.err" || die "selftest: unready Background generation must refuse"
    grep -q 'was rolled back' "$mac/headless-rollback.err" \
        || die "selftest: unready Background generation did not reach rollback"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: Background rollback did not restore v1"
    grep -q '^bootstrap user/' "$mac/headless-launchctl.log" \
        || die "selftest: Background bootstrap did not use user domain"
    grep -q '^bootout user/' "$mac/headless-launchctl.log" \
        || die "selftest: Background rollback did not use user domain"
    grep -q '^kickstart -k user/' "$mac/headless-launchctl.log" \
        || die "selftest: Background activation did not use user domain"
    : >"$mac/headless-launchctl.log"
    selftest_expect_exit 1 run_headless_install 0 1 v2 >/dev/null 2>"$mac/no-domain.err" || die "selftest: missing launchd domains must refuse"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v1_id" ] \
        || die "selftest: missing domain changed the current generation"
    if grep -Eq '^(bootstrap|bootout|kickstart) ' "$mac/headless-launchctl.log"; then
        die "selftest: missing domain attempted service mutation"
    fi

    : >"$mac/headless-launchctl.log"
    Z23_INSTALL_TEST_HEADLESS=0 Z23_INSTALL_TEST_READY_FAIL=0 \
        Z23_INSTALL_TEST_NO_DOMAIN=0 \
        selftest_macos_install "v2" \
        >"$mac/gui-login.out" 2>"$mac/gui-login.err" \
        || die "selftest: upgrade after GUI login failed"
    [ -e "$mac/headless.state.user" ] && [ ! -e "$mac/headless.state.gui" ] \
        || { cat "$mac/headless-launchctl.log" >&2; die "selftest: GUI login upgrade duplicated the existing user-domain service"; }
    grep -q '^bootstrap user/' "$mac/headless-launchctl.log" \
        || die "selftest: GUI login upgrade did not retain the existing user domain"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v2_id" ] \
        || die "selftest: GUI login upgrade did not activate v2"
    say "selftest: GUI login upgrade retained one user-domain service"

    : >"$mac/headless.state.gui"
    : >"$mac/headless-launchctl.log"
    Z23_INSTALL_TEST_HEADLESS=0 Z23_INSTALL_TEST_READY_FAIL=0 \
        Z23_INSTALL_TEST_NO_DOMAIN=0 \
        selftest_expect_exit 1 selftest_macos_install "v1" \
        >"$mac/dual-domain.out" 2>"$mac/dual-domain.err" || die "selftest: dual-domain services must refuse"
    grep -q 'refusing ambiguous activation' "$mac/dual-domain.err" \
        || die "selftest: dual-domain refusal did not name ambiguity"
    [ "$(readlink "$prefix/lib/z23/current")" = "generations/$v2_id" ] \
        || die "selftest: dual-domain refusal changed current generation"
    [ -e "$mac/headless.state.user" ] && [ -e "$mac/headless.state.gui" ] \
        || die "selftest: dual-domain refusal changed existing service state"
    if grep -Eq '^(bootstrap|bootout|kickstart) ' "$mac/headless-launchctl.log"; then
        die "selftest: dual-domain refusal attempted service mutation"
    fi
    say "selftest: dual-domain ambiguity refused without service mutation"
}
# Tamper SHA256SUMS so it no longer names the z23 bytes beside it. verify_strict must refuse.
selftest_macos_tampered_manifest() {
    local mac="$SELFTEST_TMP/macos-tamper" prefix bogus_sha rc=0

    prefix="$mac/prefix"
    mkdir -p "$mac/release" "$prefix"
    printf '#!/usr/bin/env bash\ntrue\n' >"$mac/release/z23"
    chmod 755 "$mac/release/z23"
    ln -f -- "$mac/release/z23" "$mac/release/zclassic23"
    printf 'verifier\n' >"$mac/release/zclassic23-package-verify"
    printf 'acme\n' >"$mac/release/zclassic23-acme"
    printf '# agent card\n' >"$mac/release/AGENT_CARD.md"
    chmod 755 "$mac/release/zclassic23-package-verify" \
        "$mac/release/zclassic23-acme"
    (cd "$mac/release" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)

    # Tamper: rewrite the z23 and zclassic23 rows' digests (they are the same
    # only what SHA256SUMS CLAIMS about them changes, which is exactly the
    bogus_sha="$(printf 'b%.0s' {1..64})"
    local sums="$mac/release/SHA256SUMS" line hex64
    hex64='????????????????????????????????????????????????????????????????'
    while IFS= read -r line; do
        case "$line" in
            ${hex64}"  z23")
                printf '%s  z23\n' "$bogus_sha" ;;
            ${hex64}"  zclassic23")
                printf '%s  zclassic23\n' "$bogus_sha" ;;
            *)
                printf '%s\n' "$line" ;;
        esac
    done <"$sums" >"$sums.tmp" && mv -f -- "$sums.tmp" "$sums"
    grep -qx "${bogus_sha}  z23" "$mac/release/SHA256SUMS" \
        || die "selftest: tamper fixture setup did not edit the z23 row"
    grep -qx "${bogus_sha}  zclassic23" "$mac/release/SHA256SUMS" \
        || die "selftest: tamper fixture setup did not edit the zclassic23 row"

    Z23_INSTALL_TEST_PLATFORM=Darwin Z23_SKIP_SYSTEMD=1 \
        Z23_INSTALL_PREFIX="$prefix" \
        selftest_expect_exit 1 "$SCRIPT_DIR/install_z23.sh" --source="$mac/release" \
        >/dev/null 2>"$mac/tamper.err" || die "selftest: tampered SHA256SUMS must refuse to install"
    grep -q 'SHA256SUMS mismatch' "$mac/tamper.err" \
        || die "selftest: tampered SHA256SUMS refusal did not name the mismatch"

    # Refuses BY NAME: no generation is created under the tampered digest,
    # verify_strict refuses first.
    [ ! -e "$prefix/lib/z23/generations/$bogus_sha" ] \
        || die "selftest: a generation was created under the tampered digest"
    [ ! -d "$prefix/lib/z23/generations" ] \
        || [ -z "$(ls -A "$prefix/lib/z23/generations" 2>/dev/null)" ] \
        || die "selftest: a tampered manifest still produced a generation directory"
}
selftest_current_release() {
    local tmp="$SELFTEST_TMP" rc out name helper sha
    local cur="$tmp/good-new"

    mkdir -p "$cur" "$tmp/http/good-new"
    cp -f -- "$tmp/good/z23" "$cur/z23"
    ln -f -- "$cur/z23" "$cur/zclassic23"
    printf 'confined-verifier\n' >"$cur/z23-package-verify"
    ln -f -- "$cur/z23-package-verify" "$cur/zclassic23-package-verify"
    printf 'cert-worker\n' >"$cur/z23-acme"
    ln -f -- "$cur/z23-acme" "$cur/zclassic23-acme"
    cp -f -- "$tmp/good/AGENT_CARD.md" "$cur/"
    (cd "$cur" && sha256sum $RELEASE_MEMBERS >SHA256SUMS)
    [ "$(wc -l <"$cur/SHA256SUMS")" -eq 7 ] \
        || die "selftest: the current release fixture is not seven rows"

    out="$(run_install "$tmp/cur-prefix" "$tmp/units" "$tmp/good" 2>"$tmp/cur-legacy.err")" \
        || die "selftest: legacy release failed to install under the new installer"
    for helper in package-verify acme; do
        [ -L "$tmp/cur-prefix/bin/zclassic23-$helper" ] \
            || die "selftest: a legacy release must still install zclassic23-$helper as a link"
        cmp -s "$tmp/good/zclassic23-$helper" "$tmp/cur-prefix/bin/z23-$helper" \
            || die "selftest: a legacy release must supply z23-$helper's bytes"
    done
    out="$(run_install "$tmp/cur-prefix" "$tmp/units" "$cur" 2>"$tmp/cur.err")" \
        || die "selftest: current release failed to install"
    [ "$out" = "$NEXT_COMMAND" ] \
        || die "selftest: current release stdout must be exactly '$NEXT_COMMAND', got '$out'"
    for helper in package-verify acme; do
        [ -f "$tmp/cur-prefix/bin/z23-$helper" ] && [ ! -L "$tmp/cur-prefix/bin/z23-$helper" ] \
            || die "selftest: z23-$helper must install as a real file"
        cmp -s "$cur/z23-$helper" "$tmp/cur-prefix/bin/z23-$helper" \
            || die "selftest: installed z23-$helper bytes differ"
        [ "$(readlink "$tmp/cur-prefix/bin/zclassic23-$helper")" = "z23-$helper" ] \
            || die "selftest: zclassic23-$helper must link to the relative name z23-$helper"
        cmp -s "$cur/zclassic23-$helper" "$tmp/cur-prefix/bin/zclassic23-$helper" \
            || die "selftest: zclassic23-$helper does not read as the release bytes"
    done

    for name in z23 zclassic23 z23-package-verify zclassic23-package-verify \
        z23-acme zclassic23-acme; do
        mkdir -p "$tmp/cur-missing-$name"
        cp -f -- "$cur/"* "$tmp/cur-missing-$name/"
        rm -f "$tmp/cur-missing-$name/$name"
        (cd "$tmp/cur-missing-$name" && grep -v "  $name\$" "$cur/SHA256SUMS" >SHA256SUMS)
        selftest_expect_exit 1 run_install "$tmp/cur-missing-$name-dest" "$tmp/units" \
            "$tmp/cur-missing-$name" >/dev/null 2>"$tmp/cur-missing-$name.err" || die "selftest: a current release missing $name must exit 1"
        grep -Fq 'supported exact release set with an optional complete docs pair' "$tmp/cur-missing-$name.err" \
            || die "selftest: a current release missing $name must name the strict manifest refusal"
        if [ -e "$tmp/cur-missing-$name-dest/bin/z23" ]; then
            die "selftest: a current release missing $name installed z23 anyway"
        fi
    done

    mkdir -p "$tmp/cur-split"
    cp -f -- "$cur/"* "$tmp/cur-split/"
    rm -f "$tmp/cur-split/zclassic23-acme"
    printf 'a-different-acme\n' >"$tmp/cur-split/zclassic23-acme"
    (cd "$tmp/cur-split" && sha256sum $RELEASE_MEMBERS >SHA256SUMS)
    selftest_expect_exit 1 run_install "$tmp/cur-split-dest" "$tmp/units" "$tmp/cur-split" \
        >/dev/null 2>"$tmp/cur-split.err" || die "selftest: split z23-acme/zclassic23-acme digests must exit 1"
    grep -q 'different digests' "$tmp/cur-split.err" \
        || die "selftest: split helper twins must name the digest disagreement"

    cp -f -- "$cur/"* "$tmp/http/good-new/"
    sort -r -k2 "$cur/SHA256SUMS" >"$tmp/http/good-new/SHA256SUMS"
    sha="$(sha256sum "$tmp/http/good-new/SHA256SUMS" | awk '{print $1}')"
    : >"$tmp/curl.log"
    selftest_remote_install "$tmp/cur-remote" \
        --source=https://mirror.invalid/good-new --manifest-sha256="$sha" \
        >/dev/null 2>"$tmp/cur-remote.err" \
        || die "selftest: pinned current release failed to install remotely"
    [ "$(sort "$tmp/curl.log" | wc -l | tr -d ' ')" -eq 5 ] \
        || die "selftest: a current release must fetch manifest, card and three primaries only"
    for name in zclassic23 zclassic23-package-verify zclassic23-acme; do
        ! grep -q "good-new/$name " "$tmp/curl.log" \
            || die "selftest: remote fetch requested duplicate $name"
    done
    for helper in package-verify acme; do
        cmp -s "$cur/z23-$helper" "$tmp/cur-remote/bin/zclassic23-$helper" \
            || die "selftest: remote zclassic23-$helper does not read as the release bytes"
    done
}
selftest_install_directory_modes() {
    local root="$SELFTEST_TMP/install-directory-modes" before
    mkdir -p "$root/existing"
    chmod 775 "$root/existing"
    before="$(umask)"
    (umask 002; install_directories "$root/existing/new/deep")
    [ "$(umask)" = "$before" ] || die "selftest: installer changed caller umask"
    [ -n "$(find "$root/existing" -prune -type d -perm 0775 -print)" ] \
        || die "selftest: installer changed existing directory permissions"
    [ -n "$(find "$root/existing/new" -prune -type d -perm 0755 -print)" ] \
        || die "selftest: newly created parent is not 0755 under umask 002"
    [ -n "$(find "$root/existing/new/deep" -prune -type d -perm 0755 -print)" ] \
        || die "selftest: newly created leaf is not 0755 under umask 002"
    (umask 077; install_directories "$root/private/deep")
    [ -n "$(find "$root/private" -prune -type d -perm 0700 -print)" ] \
        || die "selftest: installer widened a restrictive parent mask"
    [ -n "$(find "$root/private/deep" -prune -type d -perm 0700 -print)" ] \
        || die "selftest: installer widened a restrictive leaf mask"
}
selftest_install_ancestors() {
    local prefix="$1" name
    shift
    for name in . "$@"; do
        [ -d "$prefix/$name" ] || die "selftest: missing install ancestor $name"
        [ -z "$(find "$prefix/$name" -prune -type d \( -perm -0020 -o -perm -0002 \) -print)" ] \
            || die "selftest: writable install ancestor $name"
    done
}
selftest_app_source() {
    local tmp="$SELFTEST_TMP" app="$SELFTEST_TMP/app-release" prefix="$SELFTEST_TMP/app-prefix" name id rc
    mkdir -p "$app"
    cp "$tmp/good-new/"* "$app/"
    for name in $APP_SOURCE_MEMBERS; do printf 'inert %s\n' "$name" >"$app/$name"; done
    (cd "$app" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS >SHA256SUMS)
    validate_manifest_contract "$app/SHA256SUMS"
    (umask 002; run_install "$prefix" "$tmp/units" "$app") >/dev/null || die "selftest: extended install failed"
    id="$(sha256_file "$app/SHA256SUMS")"
    selftest_install_ancestors "$prefix" bin share share/z23 share/z23/apps "share/z23/apps/$id"
    [ "$(readlink "$prefix/share/z23/apps/skycombat")" = "$id" ] || die "selftest: app selector is not manifest-bound"
    for name in $APP_SOURCE_MEMBERS SHA256SUMS; do
        cmp -s "$app/$name" "$prefix/share/z23/apps/$id/$name" || die "selftest: retained app member differs: $name"
    done
    cmp -s "$app/z23-skycombat" "$prefix/bin/z23-skycombat" || die "selftest: game image bytes changed"
    [ "$(sha256_file "$prefix/bin/z23")" = "$(manifest_digest_of "$prefix/share/z23/apps/$id" z23)" ] \
        || die "selftest: retained manifest lost node binding"
    run_install "$prefix" "$tmp/units" "$app" >/dev/null || die "selftest: repeated identical app install failed"
    for name in $APP_SOURCE_MEMBERS; do
        grep -v "  $name\$" "$app/SHA256SUMS" >"$app/missing"
        selftest_expect_refusal validate_manifest_contract "$app/missing" || die "selftest: missing app row accepted: $name"
    done
    cp "$app/SHA256SUMS" "$app/extra"
    printf '%064d  unlisted\n' 0 >>"$app/extra"
    selftest_expect_refusal validate_manifest_contract "$app/extra" || die "selftest: extra app row accepted"
    printf 'tamper\n' >>"$app/source.bundle"
    selftest_expect_refusal verify_strict "$app" || die "selftest: app bundle tamper accepted"
    printf 'inert source.bundle\n' >"$app/source.bundle"
    # Existing macOS generation identity remains z23's digest. A different
    (install_payload_macos_generation "$tmp/good-new" "$tmp/app-mac-prefix") || die "selftest: base generation failed"
    selftest_expect_refusal install_payload_macos_generation "$app" "$tmp/app-mac-prefix" || die "selftest: same node/different app set collision accepted"
    (umask 002; install_payload_macos_generation "$app" "$tmp/app-mac-fresh") || die "selftest: fresh app generation failed"
    local node_id="$(manifest_digest_of "$app" z23)"
    selftest_install_ancestors "$tmp/app-mac-fresh" bin lib lib/z23 lib/z23/generations \
        "lib/z23/generations/$node_id" share share/z23 share/z23/apps
    for name in $APP_SOURCE_MEMBERS SHA256SUMS; do
        cmp -s "$app/$name" "$tmp/app-mac-fresh/lib/z23/generations/$node_id/$name" \
            || die "selftest: macOS app generation differs: $name"
    done
    local MACOS_GENERATIONS="$tmp/app-mac-fresh/lib/z23/generations" MACOS_GENERATION_ID="$node_id"
    local MACOS_GENERATION="$MACOS_GENERATIONS/$node_id" MACOS_INCOMING incoming
    MACOS_INCOMING="$(mktemp -d "$MACOS_GENERATIONS/.incoming.XXXXXX")"; incoming="$MACOS_INCOMING"
    mkdir -p "$incoming/$node_id/read-only"; : >"$incoming/$node_id/read-only/file"
    chmod 555 "$incoming/$node_id/read-only"
    macos_commit_generation "$app" "$incoming/$node_id" "$MACOS_GENERATIONS"
    [ ! -e "$incoming" ] && macos_generation_matches "$app" "$MACOS_GENERATION" \
        || die "selftest: overlapping winner reuse or cleanup failed"
}
selftest_macos_app_manifest() {
    local app="$SELFTEST_TMP/mac-app-manifest" name rc
    mkdir -p "$app"
    cp "$SELFTEST_TMP/app-release/"* "$app/"
    for name in $APP_MACOS_MEMBERS; do printf 'inert %s\n' "$name" >"$app/$name"; done
    (cd "$app" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_MACOS_MEMBERS >SHA256SUMS)
    validate_manifest_contract "$app/SHA256SUMS"
    verify_strict "$app"
    for name in $APP_MACOS_MEMBERS; do
        grep -v "  $name\$" "$app/SHA256SUMS" >"$app/missing"
        selftest_expect_refusal validate_manifest_contract "$app/missing" || die "selftest: partial macOS app set accepted"
        printf 'tamper\n' >>"$app/$name"
        selftest_expect_refusal verify_strict "$app" || die "selftest: macOS app member tampering accepted"
        printf 'inert %s\n' "$name" >"$app/$name"
    done
}
selftest_tasks_manifest() {
    local app="$SELFTEST_TMP/tasks-app-manifest" name rc; mkdir -p "$app"; cp "$SELFTEST_TMP/app-release/"* "$app/"
    for name in $APP_DESKTOP_MEMBERS $APP_TASKS_MEMBERS; do printf 'inert %s\n' "$name" >"$app/$name"; done; (cd "$app" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_DESKTOP_MEMBERS $APP_TASKS_MEMBERS >SHA256SUMS)
    validate_manifest_contract "$app/SHA256SUMS"; verify_strict "$app"
    (cd "$app" && sha256sum $RELEASE_MEMBERS $APP_TASKS_MEMBERS >node-only); rc=0; (validate_manifest_contract "$app/node-only") >/dev/null 2>&1 || rc=$?; [ "$rc" -ne 0 ] || die "selftest: node-only Tasks share accepted"
    grep -v '  z23-skycombat$' "$app/SHA256SUMS" >"$app/binary"; printf 'inert\n' >"$app/z23-tasks"; (cd "$app" && sha256sum z23-tasks >>binary); rc=0; (validate_manifest_contract "$app/binary") >/dev/null 2>&1 || rc=$?; [ "$rc" -ne 0 ] || die "selftest: binary Tasks plus share accepted"
    for name in $APP_TASKS_MEMBERS; do grep -v "  $name\$" "$app/SHA256SUMS" >"$app/missing"; rc=0; (validate_manifest_contract "$app/missing") >/dev/null 2>&1 || rc=$?; [ "$rc" -ne 0 ] || die "selftest: partial Tasks app set accepted"; done
}
selftest_app_toolchain() {
    local tmp="$SELFTEST_TMP" app="$SELFTEST_TMP/kit-release" prefix="$SELFTEST_TMP/kit-prefix" name id rc
    mkdir -p "$app"
    cp "$tmp/app-release/"* "$app/"
    for name in $APP_DESKTOP_MEMBERS $APP_TOOLCHAIN_MEMBERS; do
        printf 'inert %s\n' "$name" >"$app/$name"
    done
    (cd "$app" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_DESKTOP_MEMBERS $APP_TOOLCHAIN_MEMBERS >SHA256SUMS)
    validate_manifest_contract "$app/SHA256SUMS"
    verify_strict "$app"
    run_install "$prefix" "$tmp/kit-units" "$app" >/dev/null || die "selftest: kit payload install failed"
    id="$(sha256_file "$app/SHA256SUMS")"
    for name in $APP_TOOLCHAIN_MEMBERS; do
        cmp -s "$app/$name" "$prefix/share/z23/apps/$id/$name" || die "selftest: retained kit bytes differ"
        [ ! -x "$prefix/share/z23/apps/$id/$name" ] || die "selftest: inert kit member is executable"
        grep -v "  $name\$" "$app/SHA256SUMS" >"$app/missing"
        selftest_expect_refusal validate_manifest_contract "$app/missing" || die "selftest: partial toolchain set accepted"
    done
    rc=0; (install_payload_macos_generation "$app" "$tmp/kit-mac-refusal") >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] && [ ! -e "$tmp/kit-mac-refusal" ] || die "selftest: unsupported kit mutated a Mac install"
    printf 'tamper\n' >>"$app/app-toolchain.bundle"
    selftest_expect_refusal verify_strict "$app" || die "selftest: toolchain tampering accepted"
    awk 'BEGIN { for (i=0; i<4097; i++) printf "x" }' >"$app/app-toolchain.json"
    selftest_expect_refusal validate_payload_sizes "$app" || die "selftest: oversized toolchain descriptor accepted"
    printf 'inert app-toolchain.json\n' >"$app/app-toolchain.json"
    dd if=/dev/zero of="$app/app-toolchain.bundle" bs=1 count=0 seek=67108865 2>/dev/null
    selftest_expect_refusal validate_payload_sizes "$app" || die "selftest: oversized toolchain bundle accepted"
}
# A Tor sidecar may stage a foreign node. An apps install must still refuse to run it.
selftest_app_runtime_refusal() {
    local app="$1" prefix="$2" home="$3" data="$4" mock="$5" tmp="$6"
    local foreign="$tmp/app-unrunnable" kind name rc selector
    cp "$prefix/bin/z23" "$tmp/app-runtime-before"
    selector="$(readlink "$prefix/share/z23/apps/skycombat")"
    for name in org.zclassic.ZClassic23.desktop org.zclassic.SkyCombat.desktop; do
        cp "$data/applications/$name" "$tmp/before-$name"
    done
    for kind in foreign missing-interpreter; do
        mkdir -p "$foreign-$kind"
        cp -R "$app/." "$foreign-$kind/"
        rm -f "$foreign-$kind/z23" "$foreign-$kind/zclassic23"
        if [ "$kind" = foreign ]; then
            printf '\177ELF\002\001\001\000not-runnable-on-this-host\n' >"$foreign-$kind/z23"
        else
            printf '#!/nonexistent/z23-selftest-interpreter\n' >"$foreign-$kind/z23"
        fi
        cp "$foreign-$kind/z23" "$foreign-$kind/zclassic23"
        chmod 755 "$foreign-$kind/z23" "$foreign-$kind/zclassic23"
        (cd "$foreign-$kind" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_DESKTOP_MEMBERS >SHA256SUMS)
        printf 'tor: full\nbinary_sha256: %s\n' "$(manifest_digest_of "$foreign-$kind" z23)" \
            >"$foreign-$kind/z23.tor-stamp"
        rc=0
        HOME="$home" XDG_DATA_HOME="$data" PATH="$mock:$PATH" \
            Z23_INSTALL_TEST_PLATFORM=Linux Z23_INSTALL_PREFIX="$prefix" \
            Z23_APPS_SERVICE_LOG="$tmp/app-services" Z23_APPS_DESKTOP_LOG="$tmp/app-desktop" \
            "$SCRIPT_DIR/install_z23.sh" --apps --source="$foreign-$kind" \
            >"$tmp/app-$kind.out" 2>&1 || rc=$?
        [ "$rc" -ne 0 ] && grep -F 'apps_runtime_unavailable' "$tmp/app-$kind.out" >/dev/null && \
            grep -F 'choose a compatible release' "$tmp/app-$kind.out" >/dev/null \
            || die "selftest: --apps accepted $kind or omitted the remedy"
        cmp -s "$prefix/bin/z23" "$tmp/app-runtime-before" && \
            [ "$(readlink "$prefix/share/z23/apps/skycombat")" = "$selector" ] \
            || die "selftest: --apps changed the existing binary or selector on $kind refusal"
        for name in org.zclassic.ZClassic23.desktop org.zclassic.SkyCombat.desktop; do
            cmp -s "$data/applications/$name" "$tmp/before-$name" \
                || die "selftest: --apps changed $name on $kind refusal"
        done
    done
}
selftest_desktop_argv() {
    local label="$1" entry="$2" file="$3" tries=0; shift 3
    rm -f -- "$tmp/app-argv"
    Z23_APPS_ARGV="$tmp/app-argv" gio launch "$entry" ${file:+"$file"} >/dev/null || die "selftest: $label launcher refused the installed entry"
    while [ ! -f "$tmp/app-argv" ] && [ "$tries" -lt 50 ]; do sleep 0.02; tries=$((tries + 1)); done
    printf '%s\n' "$@" >"$tmp/app-expected-argv"
    cmp -s "$tmp/app-expected-argv" "$tmp/app-argv" || die "selftest: $label launcher changed argument boundaries"
}
selftest_app_mode() {
    local tmp="$SELFTEST_TMP" app="$SELFTEST_TMP/app-desktop-release"
    local home="$tmp/app home" data="$tmp/app home/data" mock="$tmp/app-mode-tools"
    local prefix="$tmp/app home/quote\" apostrophe' backslash\\ dollar\$ tick\` space%literal" name platform rc desktop missing_tool
    mkdir -p "$app" "$home" "$data/applications" "$mock"
    cp "$tmp/app-release/"* "$app/"
    for name in $APP_DESKTOP_MEMBERS; do
        cp "$SCRIPT_DIR/../../platform/packaging/linux/$name" "$app/$name"
    done
    cat >"$app/z23" <<'EOF'
#!/bin/sh
if [ "$1 $2 $3" = 'ops host app-profile' ]; then
    echo '{"error":{"code":"UNKNOWN_COMMAND","evidence":"ops.host.app-profile"}}'; exit 2
fi
printf '%s\n' "$@" >"$Z23_APPS_ARGV"
printf 'z23 v0.1.0 (source 000000000000)\ntor: full\n'
EOF
    cp "$app/z23" "$app/zclassic23"
    chmod 755 "$app/z23" "$app/zclassic23"
    (cd "$app" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_DESKTOP_MEMBERS >SHA256SUMS)
    validate_manifest_contract "$app/SHA256SUMS"
    for name in systemctl launchctl; do
        cat >"$mock/$name" <<'EOF'
#!/bin/sh
printf 'unexpected service operation\n' >>"$Z23_APPS_SERVICE_LOG"
exit 88
EOF
        chmod 755 "$mock/$name"
    done
    for name in update-mime-database update-desktop-database; do
        cat >"$mock/$name" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" >>"$Z23_APPS_DESKTOP_LOG"
EOF
        chmod 755 "$mock/$name"
    done
    printf '[Default Applications]\napplication/x-z23-share=other.desktop;\n' >"$data/applications/mimeapps.list"
    cp "$data/applications/mimeapps.list" "$tmp/default-before"
    for platform in Linux Darwin; do
        HOME="$home" XDG_DATA_HOME="$data" PATH="$mock:$PATH" \
            Z23_SKIP_SYSTEMD=0 Z23_INSTALL_TEST_PLATFORM="$platform" \
            Z23_APPS_SERVICE_LOG="$tmp/app-services" Z23_APPS_DESKTOP_LOG="$tmp/app-desktop" \
            Z23_APPS_ARGV="$tmp/app-argv" Z23_INSTALL_PREFIX="$prefix-$platform" \
            Z23_UNIT_DIR="$home/units" Z23_LAUNCHD_DIR="$home/launchd" \
            "$SCRIPT_DIR/install_z23.sh" --apps --source="$app" >"$tmp/app-next-$platform" \
            || die "selftest: --apps install failed on $platform"
        grep -F 'app open skycombat --datadir=' "$tmp/app-next-$platform" >/dev/null \
            || die "selftest: --apps omitted the app next step"
    done
    [ ! -e "$tmp/app-services" ] && [ ! -e "$home/units" ] && [ ! -e "$home/launchd" ] \
        || die "selftest: --apps touched service installation"
    cmp -s "$tmp/default-before" "$data/applications/mimeapps.list" \
        || die "selftest: --apps changed the default application"
    desktop="$data/applications/org.zclassic.ZClassic23.desktop"
    grep -F '%%literal-Linux/bin/z23" app receive --preview ' "$desktop" >/dev/null \
        || die "selftest: desktop executable is not an escaped absolute path"
    grep -F -- '--file=%f' "$desktop" >/dev/null || die "selftest: desktop lost its file argument"
    cmp -s "$app/org.zclassic.ZClassic23.xml" "$data/mime/packages/org.zclassic.ZClassic23.xml" \
        || die "selftest: installed MIME bytes changed"
    cmp -s "$app/org.zclassic.ZClassic23.svg" "$data/icons/hicolor/scalable/apps/org.zclassic.ZClassic23.svg" \
        || die "selftest: installed icon bytes changed"
    [ -s "$tmp/app-desktop" ] || die "selftest: desktop databases were not updated"
    selftest_app_runtime_refusal "$app" "$prefix-Linux" "$home" "$data" "$mock" "$tmp"
    grep -F '" app open skycombat ' "$data/applications/org.zclassic.SkyCombat.desktop" >/dev/null \
        || die "selftest: installed app menu entry omitted native Open"
    "$SCRIPT_DIR/install_z23.sh" --help >"$tmp/app-help"
    grep -F -- '--apps' "$tmp/app-help" >/dev/null || die "selftest: help omitted --apps"
    for missing_tool in update-mime-database; do
        (
            command() {
                if [ "$#" -eq 2 ] && [ "$1" = -v ] && [ "$2" = "$missing_tool" ]; then return 1; fi
                builtin command "$@"
            }
            HOME="$home" XDG_DATA_HOME="$tmp/absent-$missing_tool" PATH="$mock:$PATH" \
                install_app_desktop "$prefix-Linux"
        ) >"$tmp/absent.out" 2>&1 || { cat "$tmp/absent.out" >&2; die "selftest: missing desktop tool lost CLI fallback"; }
        grep -q 'registration unavailable' "$tmp/absent.out" \
            || die "selftest: missing desktop tool did not report fallback"
        if grep -q 'share files registered' "$tmp/absent.out" || [ -e "$tmp/absent-$missing_tool" ]; then
            die "selftest: missing desktop tool claimed or changed registration"
        fi
    done
    local cache_dir="$tmp/cache-test" cache="$tmp/cache-test/mimeinfo.cache"
    mkdir -p "$cache_dir"
    printf '%s\n' '[MIME Cache]' 'application/x-weird!#$&^=Friendly Unicode é.desktop;' 'application/x-other=other.desktop;' 'application/x-z23-share=friend desktop.desktop;' >"$cache"
    app_mime_cache_merge "$cache_dir" || die "selftest: cache merge refused valid input"
    grep -Fqx 'application/x-weird!#$&^=Friendly Unicode é.desktop;' "$cache" || die "selftest: foreign MIME or desktop ID changed"
    grep -qx 'application/x-other=other.desktop;' "$cache" || die "selftest: other association changed"
    grep -qx 'application/x-z23-share=friend desktop.desktop;org.zclassic.ZClassic23.desktop;' "$cache" || die "selftest: foreign handler lost"
    cp "$cache" "$tmp/cache-once"
    app_mime_cache_merge "$cache_dir" && cmp -s "$cache" "$tmp/cache-once" || die "selftest: cache merge not idempotent"
    printf '[MIME Cache]\napplication/x-z23-share=a.desktop;\napplication/x-z23-share=b.desktop;\n' >"$cache"
    cp "$cache" "$tmp/cache-bad"
    if app_mime_cache_merge "$cache_dir" || ! cmp -s "$cache" "$tmp/cache-bad"; then die "selftest: ambiguous cache changed"; fi
    rm "$cache"; ln -s "$tmp/cache-bad" "$cache"
    if app_mime_cache_merge "$cache_dir" || [ ! -L "$cache" ]; then die "selftest: cache symlink accepted"; fi
    rm "$cache"
    (
        command() {
            if [ "$#" -eq 2 ] && [ "$1" = -v ] && [ "$2" = update-desktop-database ]; then return 1; fi
            builtin command "$@"
        }
        HOME="$home" XDG_DATA_HOME="$tmp/no-desktop-db" PATH="$mock:$PATH" Z23_APPS_DESKTOP_LOG="$tmp/app-desktop" install_app_desktop "$prefix-Linux"
    ) >"$tmp/no-desktop-db.out" 2>&1 || die "selftest: no desktop database helper"
    grep -qx 'application/x-z23-share=org.zclassic.ZClassic23.desktop;' "$tmp/no-desktop-db/applications/mimeinfo.cache" || die "selftest: missing fallback cache"
    [ -f "$tmp/no-desktop-db/applications/org.zclassic.SkyCombat.desktop" ] || die "selftest: app entry missing"
    [ ! -e "$tmp/no-desktop-db/applications/mimeapps.list" ] || die "selftest: default file created"
    if [ "$(uname -s)" = Linux ] && command -v gio >/dev/null 2>&1; then
        if command -v desktop-file-validate >/dev/null 2>&1; then
            desktop-file-validate "$desktop" "$data/applications/org.zclassic.SkyCombat.desktop" \
                || die "selftest: invalid installed desktop entry"
        fi
        : >"$home/received share %name.z23share"
        selftest_desktop_argv desktop "$desktop" "$home/received share %name.z23share" app receive --preview \
            "--datadir=$home/.local/share/z23-app-data" "--file=$home/received share %name.z23share"
        selftest_desktop_argv game "$data/applications/org.zclassic.SkyCombat.desktop" "" app open skycombat "--datadir=$home/.local/share/z23-app-data"
        selftest_desktop_argv 'My Apps' "$data/applications/org.zclassic.ZClassic23.Library.desktop" "" app library "--datadir=$home/.local/share/z23-app-data"
    else
        say "selftest: real Linux GIO desktop launch UNOBSERVED on this host"
    fi
    local legacy="$tmp/app-legacy-release"
    cp "$data/applications/org.zclassic.ZClassic23.Library.desktop" "$tmp/generated-library"
    mkdir -p "$legacy"
    cp "$app/"* "$legacy/"
    sed '/^X-Z23-App-Library=1$/d' "$app/org.zclassic.ZClassic23.desktop" >"$legacy/org.zclassic.ZClassic23.desktop"
    (cd "$legacy" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS $APP_DESKTOP_MEMBERS >SHA256SUMS)
    HOME="$home" XDG_DATA_HOME="$tmp/legacy-data" PATH="$mock:$PATH" Z23_SKIP_SYSTEMD=1 \
        Z23_INSTALL_TEST_PLATFORM=Linux Z23_INSTALL_PREFIX="$tmp/legacy-prefix" \
        Z23_APPS_DESKTOP_LOG="$tmp/app-desktop" Z23_APPS_ARGV="$tmp/app-argv" \
        "$SCRIPT_DIR/install_z23.sh" --apps --source="$legacy" >"$tmp/legacy-install.out" 2>&1 \
        || { cat "$tmp/legacy-install.out" >&2; die "selftest: legacy app release install failed"; }
    [ ! -e "$tmp/legacy-data/applications/org.zclassic.ZClassic23.Library.desktop" ] \
        || die "selftest: legacy payload advertised unavailable app.library"
    for name in generated foreign; do
        if [ "$name" = foreign ]; then
            printf '[Desktop Entry]\nName=My custom launcher\n' >"$data/applications/org.zclassic.ZClassic23.Library.desktop"
            cp "$data/applications/org.zclassic.ZClassic23.Library.desktop" "$tmp/foreign-library"
        fi
        HOME="$home" XDG_DATA_HOME="$data" PATH="$mock:$PATH" Z23_SKIP_SYSTEMD=1 \
            Z23_INSTALL_TEST_PLATFORM=Linux Z23_INSTALL_PREFIX="$prefix-Linux" \
            Z23_APPS_DESKTOP_LOG="$tmp/app-desktop" Z23_APPS_ARGV="$tmp/app-argv" \
            "$SCRIPT_DIR/install_z23.sh" --apps --source="$legacy" >"$tmp/legacy-downgrade.out" 2>&1 \
            || { cat "$tmp/legacy-downgrade.out" >&2; die "selftest: same-profile legacy downgrade failed"; }
        if [ "$name" = generated ]; then
            [ ! -e "$data/applications/org.zclassic.ZClassic23.Library.desktop" ] \
                || die "selftest: downgrade left generated unavailable library entry"
        else
            cmp -s "$tmp/foreign-library" "$data/applications/org.zclassic.ZClassic23.Library.desktop" \
                || die "selftest: downgrade changed foreign library entry"
        fi
    done
    for missing_tool in update-mime-database update-desktop-database; do
        cp "$tmp/generated-library" "$data/applications/org.zclassic.ZClassic23.Library.desktop"
        (
            command() {
                if [ "$#" -eq 2 ] && [ "$1" = -v ] && [ "$2" = "$missing_tool" ]; then return 1; fi
                builtin command "$@"
            }
            HOME="$home" XDG_DATA_HOME="$data" PATH="$mock:$PATH" Z23_APPS_DESKTOP_LOG="$tmp/app-desktop" install_app_desktop "$prefix-Linux"
        ) >"$tmp/legacy-missing-tool.out" 2>&1 || die "selftest: missing-tool downgrade refused"
        [ ! -e "$data/applications/org.zclassic.ZClassic23.Library.desktop" ] \
            || die "selftest: missing-tool downgrade retained unsupported library entry"
    done
    for name in $APP_DESKTOP_MEMBERS; do
        grep -v "  $name\$" "$app/SHA256SUMS" >"$app/missing"
        selftest_expect_refusal validate_manifest_contract "$app/missing" || die "selftest: partial desktop manifest accepted"
    done
    printf 'tampered\n' >>"$app/org.zclassic.ZClassic23.desktop"
    selftest_expect_refusal verify_strict "$app" || die "selftest: desktop tampering accepted"
    rc=0
    HOME="$home" PATH="$mock:$PATH" Z23_APPS_SERVICE_LOG="$tmp/app-services" \
        Z23_SKIP_SYSTEMD=0 Z23_INSTALL_PREFIX="$tmp/app-node-refusal" \
        "$SCRIPT_DIR/install_z23.sh" --apps --source="$tmp/good-new" >/dev/null 2>&1 || rc=$?
    [ "$rc" -ne 0 ] && [ ! -e "$tmp/app-node-refusal" ] && [ ! -e "$tmp/app-services" ] \
        || die "selftest: --apps accepted or mutated a node-only installation"
}
selftest_linux_generations() {
    local tmp="$SELFTEST_TMP"
    local prefix="$tmp/linux-gen" home="$tmp/linux-home"
    local v1="$tmp/linux-v1" v2="$tmp/linux-v2" id1 id2 out data
    local root="$prefix/lib/z23"
    mkdir -p "$v1" "$v2" "$home"
    cp -a "$tmp/good/." "$v1/"
    cp -a "$tmp/good/." "$v2/"
    printf '#!/bin/sh\nprintf "z23 v0.2.0 (source 000000000000)\\ntor: full\\n"\n' >"$v2/z23"
    chmod 755 "$v2/z23"
    ln -f -- "$v2/z23" "$v2/zclassic23"
    (cd "$v2" && sha256sum $RELEASE_MEMBERS_LEGACY >SHA256SUMS)
    id1="$(manifest_digest_of "$v1" z23)"
    id2="$(manifest_digest_of "$v2" z23)"
    [ "$id1" != "$id2" ] || die "selftest: Linux generation fixtures collided"
    out="$(run_install "$prefix" "$tmp/units" "$v1" 2>"$tmp/linux-v1.err")" \
        || die "selftest: Linux generation v1 failed"
    [ "$out" = "$NEXT_COMMAND" ] || die "selftest: Linux generation stdout drifted"
    grep -q 'z23 mcp serve' "$tmp/linux-v1.err" \
        || die "selftest: install omitted the AI MCP hint"
    [ "$(readlink "$root/current")" = "generations/$id1" ] \
        || die "selftest: v1 is not current"
    [ "$(readlink "$root/last-good")" = "generations/$id1" ] \
        || die "selftest: v1 is not last-good"
    [ -f "$prefix/bin/z23-package-verify" ] && [ ! -L "$prefix/bin/z23-package-verify" ] \
        || die "selftest: Linux helper must stay a real file"
    run_install "$prefix" "$tmp/units" "$v2" >/dev/null \
        || die "selftest: Linux generation v2 failed"
    [ "$(readlink "$root/current")" = "generations/$id2" ] \
        || die "selftest: v2 is not current"
    [ "$(readlink "$root/last-good")" = "generations/$id1" ] \
        || die "selftest: v1 was not retained as last-good"
    cmp -s "$v2/z23" "$prefix/bin/z23" || die "selftest: public z23 is not v2"
    out="$(Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$prefix" Z23_INSTALL_TEST_PLATFORM=Linux \
        "$SCRIPT_DIR/install_z23.sh" --rollback)" || die "selftest: --rollback failed"
    grep -qx 'provenance: consistent' <<<"$out" \
        || die "selftest: --rollback did not print consistent provenance"
    grep -qx "generation: $id1" <<<"$out" \
        || die "selftest: --rollback provenance is not v1"
    [ "$(readlink "$root/current")" = "generations/$id1" ] \
        || die "selftest: --rollback did not restore v1"
    [ "$(readlink "$root/last-good")" = "generations/$id2" ] \
        || die "selftest: --rollback did not retain v2 as last-good"
    cmp -s "$v1/z23" "$prefix/bin/z23" || die "selftest: --rollback public bytes are not v1"
    Z23_INSTALL_TEST_READY_FAIL=1 run_install "$prefix" "$tmp/units" "$v2" \
        >/dev/null 2>"$tmp/linux-rollback.err" \
        && die "selftest: unready Linux generation must refuse"
    grep -q 'was rolled back' "$tmp/linux-rollback.err" \
        || die "selftest: unready Linux generation did not roll back"
    [ "$(readlink "$root/current")" = "generations/$id1" ] \
        || die "selftest: automatic rollback did not restore v1"
    cmp -s "$v1/z23" "$prefix/bin/z23" \
        || die "selftest: automatic rollback public bytes are not v1"
    data="$home/.local/share"
    mkdir -p "$home/.zclassic-c23" "$data/z23-app-data" "$data/applications"
    printf 'keep-datadir\n' >"$home/.zclassic-c23/KEEP"
    printf 'keep-appdata\n' >"$data/z23-app-data/KEEP"
    printf '[Desktop Entry]\nName=Z23\n' >"$data/applications/org.zclassic.ZClassic23.desktop"
    out="$(HOME="$home" XDG_DATA_HOME="$data" Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$prefix" \
        Z23_INSTALL_TEST_PLATFORM=Linux "$SCRIPT_DIR/install_z23.sh" --uninstall \
        2>"$tmp/linux-uninstall.err")" || { cat "$tmp/linux-uninstall.err" >&2; die "selftest: --uninstall failed"; }
    grep -q 'service stop skipped' "$tmp/linux-uninstall.err" \
        || die "selftest: uninstall did not skip the service when asked"
    grep -qx "user data preserved: $home/.zclassic-c23" <<<"$out" \
        || die "selftest: uninstall did not name the preserved datadir"
    grep -qx "user data preserved: $data/z23-app-data" <<<"$out" \
        || die "selftest: uninstall did not name preserved app data"
    [ "$(cat "$home/.zclassic-c23/KEEP")" = keep-datadir ] \
        || die "selftest: uninstall removed the datadir sentinel"
    [ "$(cat "$data/z23-app-data/KEEP")" = keep-appdata ] \
        || die "selftest: uninstall removed the app-data sentinel"
    [ ! -e "$prefix/bin/z23" ] && [ ! -e "$prefix/lib/z23" ] \
        || die "selftest: uninstall left binaries or generations"
    [ ! -e "$data/applications/org.zclassic.ZClassic23.desktop" ] \
        || die "selftest: uninstall left a Z23 desktop entry"
    fresh="$tmp/linux-first-fail"
    Z23_INSTALL_TEST_READY_FAIL=1 run_install "$fresh" "$tmp/units" "$v1" >/dev/null 2>"$tmp/linux-first-fail.err" && die "selftest: unready first Linux generation must refuse"
    [ ! -e "$fresh/lib/z23/last-good" ] && [ ! -e "$fresh/lib/z23/current" ] && [ ! -e "$fresh/bin/z23" ] || die "selftest: failed first activation left last-good or public binaries"
    linkpref="$tmp/linux-link-prefix"; mkdir -p "$linkpref" "$tmp/linux-link-outside"; ln -s "$tmp/linux-link-outside" "$linkpref/lib"; printf 'keep\n' >"$tmp/linux-link-outside/KEEP"
    HOME="$home" Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$linkpref" Z23_INSTALL_TEST_PLATFORM=Linux selftest_expect_refusal "$SCRIPT_DIR/install_z23.sh" --uninstall || die "selftest: uninstall accepted a symlinked lib"
    [ "$(cat "$tmp/linux-link-outside/KEEP")" = keep ] || die "selftest: symlink uninstall escaped"
    refuse_home="$tmp/linux-refuse-home"; mkdir -p "$refuse_home"; printf 'keep-home\n' >"$refuse_home/KEEP"
    HOME="$refuse_home" Z23_INSTALL_PREFIX="$refuse_home" Z23_SKIP_SYSTEMD=1 selftest_expect_refusal "$SCRIPT_DIR/install_z23.sh" --uninstall || die "selftest: uninstall accepted HOME"
    [ "$(cat "$refuse_home/KEEP")" = keep-home ] || die "selftest: HOME uninstall removed files"
    Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX=/ selftest_expect_refusal "$SCRIPT_DIR/install_z23.sh" --uninstall || die "selftest: uninstall accepted /"
    HOME="$home" XDG_DATA_HOME="$data" Z23_SKIP_SYSTEMD=1 Z23_INSTALL_PREFIX="$home/.zclassic-c23" selftest_expect_refusal "$SCRIPT_DIR/install_z23.sh" --uninstall || die "selftest: uninstall accepted the datadir"
    [ "$(cat "$home/.zclassic-c23/KEEP")" = keep-datadir ] || die "selftest: datadir uninstall removed the sentinel"
    stale_a="$tmp/linux-stale-a"; stale_b="$tmp/linux-stale-b"; stale_prefix="$tmp/linux-stale-prefix"; mkdir -p "$stale_a" "$stale_b"
    cp -a "$v1/." "$stale_a/"; cp -a "$v1/." "$stale_b/"
    ln -f -- "$stale_a/zclassic23-package-verify" "$stale_a/z23-package-verify"; ln -f -- "$stale_a/zclassic23-acme" "$stale_a/z23-acme"
    ln -f -- "$stale_b/zclassic23-package-verify" "$stale_b/z23-package-verify"; ln -f -- "$stale_b/zclassic23-acme" "$stale_b/z23-acme"
    for name in $APP_SOURCE_MEMBERS; do printf 'app-a %s\n' "$name" >"$stale_a/$name"; printf 'app-b %s\n' "$name" >"$stale_b/$name"; done
    (cd "$stale_a" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS >SHA256SUMS)
    (cd "$stale_b" && sha256sum $RELEASE_MEMBERS $APP_SOURCE_MEMBERS >SHA256SUMS)
    cmp -s "$stale_a/z23" "$stale_b/z23" && ! cmp -s "$stale_a/SHA256SUMS" "$stale_b/SHA256SUMS" || die "selftest: stale fixtures are not same-binary different manifests"
    run_install "$stale_prefix" "$tmp/units" "$stale_a" >/dev/null || die "selftest: stale-a install failed"
    run_install "$stale_prefix" "$tmp/units" "$stale_b" >/dev/null || die "selftest: same z23 with a new manifest did not install"
    stale_id="$(manifest_digest_of "$stale_a" z23)"
    cmp -s "$stale_b/SHA256SUMS" "$stale_prefix/lib/z23/generations/$stale_id/SHA256SUMS" && cmp -s "$stale_b/installed-source.json" "$stale_prefix/lib/z23/generations/$stale_id/installed-source.json" || die "selftest: same z23 reused a stale generation"
}
selftest() {
    export Z23_INSTALL_TOR_STAMP_TIMEOUT=10
    SELFTEST_TOR_CASES=""
    selftest_prepare
    export XDG_STATE_HOME="$SELFTEST_TMP/profile-state"
    selftest_prepare_curl_mock
    selftest_partial_retry
    selftest_local_refusals
    selftest_remote_authority
    selftest_remote_pins
    selftest_remote_success
    selftest_remote_bounds
    selftest_remote_manifest_and_signal
    selftest_local_success
    selftest_current_release
    selftest_install_directory_modes
    selftest_app_source
    selftest_macos_app_manifest; selftest_tasks_manifest
    selftest_app_toolchain
    selftest_app_mode
    selftest_local_manifest_refusals
    selftest_release_pin
    selftest_macos_transaction
    selftest_macos_tampered_manifest
    selftest_linux_generations
    selftest_front_door

    say "selftest PASS $SELFTEST_TOR_CASES"
    trap - EXIT
    chmod -R u+w "$SELFTEST_TMP" 2>/dev/null || true
    rm -rf "$SELFTEST_TMP"
    SELFTEST_TMP=""
}
SOURCE="${Z23_RELEASE_SOURCE:-}"
EXPECTED_MANIFEST_SHA256="${Z23_RELEASE_MANIFEST_SHA256:-}"
ATTEST_ARG=""
while [ $# -gt 0 ]; do
    case "$1" in
        --apps) APPS_ONLY=1; shift ;;
        --uninstall) DO_UNINSTALL=1; shift ;;
        --rollback) DO_ROLLBACK=1; shift ;;
        --app-datadir=*) [ "$APP_PROFILE_EXPLICIT" = 0 ] || die "--app-datadir may be supplied once"; APP_PROFILE_EXPLICIT=1; APP_DATADIR="${1#--app-datadir=}"; shift ;;
        --selftest) selftest; exit 0 ;;
        --generation-status=*)
            generation_provenance "${1#--generation-status=}"
            exit $?
            ;;
        --source=*) SOURCE="${1#--source=}"; shift ;;
        --source)
            [ $# -ge 2 ] || die "--source needs a url or directory"
            SOURCE="$2"
            shift 2
            ;;
        --attest=*)
            ATTEST_ARG="${1#--attest=}"
            case "$ATTEST_ARG" in
                *=*) ;;
                *) die "--attest needs <origin>=<pin>" ;;
            esac
            attest_record "${ATTEST_ARG%%=*}" "${ATTEST_ARG#*=}"
            shift
            ;;
        --attest-unreachable=*)
            ATTEST_ARG="${1#--attest-unreachable=}"
            case "$ATTEST_ARG" in
                *=*) ;;
                *) die "--attest-unreachable needs <origin>=<reason>" ;;
            esac
            attest_record_unreachable "${ATTEST_ARG%%=*}" "${ATTEST_ARG#*=}"
            shift
            ;;
        --manifest-sha256=*) EXPECTED_MANIFEST_SHA256="${1#*=}"; shift ;;
        --manifest-sha256)
            [ $# -ge 2 ] || die "--manifest-sha256 needs a SHA-256 digest"
            EXPECTED_MANIFEST_SHA256="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,/^# Env:/p' "$0"
            exit 0
            ;;
        --*) die "unknown argument: $1" ;;
        *)
            if [ -z "$SOURCE" ]; then
                SOURCE="$1"
                shift
            else
                die "unexpected extra argument: $1"
            fi
            ;;
    esac
done

[ "$APP_PROFILE_EXPLICIT" = 0 ] || [ "$APPS_ONLY" = 1 ] || die "--app-datadir requires --apps"
if [ "$DO_UNINSTALL" = 1 ] || [ "$DO_ROLLBACK" = 1 ]; then
    [ "$DO_UNINSTALL" = 0 ] || [ "$DO_ROLLBACK" = 0 ] || die "pass only one of --uninstall and --rollback"
    [ "$APPS_ONLY" = 0 ] || die "--apps cannot be combined with --uninstall or --rollback"
    if [ "$DO_UNINSTALL" = 1 ]; then uninstall_z23; else rollback_generation; fi
    exit 0
fi

if [ "$ATTEST_OK_COUNT" -gt 0 ] || [ -n "$ATTEST_DOWN" ]; then
    attest_resolve_manifest
    if [ -n "$EXPECTED_MANIFEST_SHA256" ] \
        && [ "$EXPECTED_MANIFEST_SHA256" != "$ATTESTED_MANIFEST_SHA256" ]; then
        die "--manifest-sha256 disagrees with the pin the attesting sources agreed on"
    fi
    EXPECTED_MANIFEST_SHA256="$ATTESTED_MANIFEST_SHA256"
fi

install_from_source "$SOURCE" "$EXPECTED_MANIFEST_SHA256"
