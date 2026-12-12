/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_impact_composition — adversarial proof that the two impact-planning
 * systems COMPOSE honestly.
 *
 * The two systems both stay. Neither is a cache of the other:
 *   A = cognition/controllers/include/controllers/agent_impact_rules.def, hand-
 *       authored judgement mapping a changed PATH to TEST GROUP NAMES. Not
 *       derivable from any graph; ~40% of the file is the rationale.
 *   B = cognition/modules/codeindex/, a scanned call graph plus the compiler's own depfiles,
 *       mapping a changed FILE to downstream FILES.
 *
 * What this group pins is the COMPOSITION, and specifically the four ways it
 * used to lie:
 *   T1  a bound firing threw the ENTIRE partial closure away, so five of twelve
 *       representative changes — every hub header, all consensus crypto, and
 *       sealed core — planned exactly as if the graph had never been consulted,
 *       while reporting a plan.
 *   T2  a `*.def` registry had no reverse closure at all, so editing the file
 *       CLAUDE.md instructs every agent to edit selected nothing.
 *   T3  the call graph is the only graph that was walked, so a macro-only
 *       header (no callable symbol, therefore no callers) had a blast radius
 *       of exactly itself.
 *   T4  and the plan that resulted was still handed to callers as if it were
 *       sufficient proof.
 * T5 and T6 pin the two properties that make the fix reviewable: every selected
 * group can say which dimension named it, and the union can never lose a group
 * system A alone would have named.
 *
 * Every fixture below is a self-contained tree under test-tmp/: real source
 * files, real compiler-style depfiles, a real index build. Nothing here reads
 * the live repository index or the live datadir. */

/* realpath() is declared by glibc only through the fortify inline unless a
 * feature-test macro asks for it; without this the file compiles today by
 * accident of -O2 and is a hard C23 error at -O0 or on another libc. Must
 * precede the first #include, which is where <features.h> is read. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"

#include <errno.h>
#include <fcntl.h>
#include <utime.h>

#include "base/hex.h"
#include "zbase64/zbase64.h"
#include "base/safe_alloc.h"
#include "codeindex/codeindex.h"
#include "command/native_command.h"
#include "command/native_dev_proof_command.h"
#include "config/command_catalog.h"
#include "controllers/agent_impact_harness.h"
#include "controllers/agent_impact_rules.h"
#include "dependency_links.h"
#include "dev_proof.h"
#include "dev_proof_budget.h"
#include "dev_proof_receipt.h"
#include "devloop.h"
#include "devloop_watch_classify.h"
#include "json/json.h"
#include "platform/clock.h"
#include "platform/disk_space.h"
#include "platform/file_clone.h"
#include "platform/os_proc.h"
#include "platform/ram_scratch.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "kernel/command_registry.h"
#include "test/selection_build_needs.h"
#include "test/semantic_fuzz.h"
#include "test/testcache.h"
#include "vcs/vcs_object.h"
#include "vcs/build_action.h"
#include "test_group_catalog.h"
#include "test_group_host_need.h"
#include "util/clientversion.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include "test/test_dev_land_common.h"
#include <dirent.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/select.h>
#if defined(__linux__)
#include <sys/signalfd.h>
#endif
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define IC_FIX_ROOT   "test-tmp/impact_composition"
#define IC_FIX_TRUNC  IC_FIX_ROOT "/trunc"
#define IC_FIX_GROUP  IC_FIX_ROOT "/groupcap"
#define IC_FIX_DEF    IC_FIX_ROOT "/registry"
#define IC_FIX_MACRO  IC_FIX_ROOT "/macro"
#define IC_FIX_NODEPS IC_FIX_ROOT "/nodeps"
#define IC_FIX_SNAPSHOT IC_FIX_ROOT "/snapshot"
/* Per-process isolated fixture trees so parallel impact_composition shards
 * never collide on host_bare, host_full, or include_capacity paths. */
static const char *ic_fix_host_bare(void)
{
    static char dir[2048];
    if (!dir[0])
        test_fmt_tmpdir(dir, sizeof(dir), "impact_composition", "host_bare");
    return dir;
}

static const char *ic_fix_host_full(void)
{
    static char dir[2048];
    if (!dir[0])
        test_fmt_tmpdir(dir, sizeof(dir), "impact_composition", "host_full");
    return dir;
}

static const char *ic_fix_inccap(void)
{
    static char dir[2048];
    if (!dir[0])
        test_fmt_tmpdir(dir, sizeof(dir), "impact_composition", "inccap");
    return dir;
}

static int ic_unlink_in(const char *dir, const char *rel)
{
    char full[2304];
    int n = snprintf(full, sizeof(full), "%s/%s", dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(full))
        return -1;
    return remove(full);
}

#define IC_FIX_HOST_BARE ic_fix_host_bare()
#define IC_FIX_HOST_FULL ic_fix_host_full()

/* ── fixture helpers ──────────────────────────────────────────────────── */

static bool ic_write(const char *dir, const char *rel, const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    for (char *p = full + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(full, 0755); *p = '/'; }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    if (content && content[0]) fwrite(content, 1, strlen(content), f);
    fclose(f);
    return true;
}

/* z23-lint serves both fleet checkers, so a fixture scripts each checker by
 * its subcommand. The two bodies are shell statements that end their arm. */
static bool ic_write_lint_counts(const char *dir, const char *facts,
                                 const char *obs, const char *counts)
{
    char body[1024];
    if (snprintf(body, sizeof(body),
                 "#!/bin/sh\ncase \"$1\" in\n"
                 "check-fleet-facts) %s ;;\n"
                 "check-fleet-observations) %s ;;\n"
                 "check-doc-counts) %s ;;\n"
                 "*) exit 0 ;;\nesac\n", facts, obs, counts) >=
        (int)sizeof(body))
        return false;
    return ic_write(dir, "build/bin/z23-lint", body);
}

static bool ic_write_lint(const char *dir, const char *facts, const char *obs)
{
    return ic_write_lint_counts(dir, facts, obs, "exit 0");
}

/* Whole-item membership in a comma-separated selector. A substring test would
 * find `test_onion_pair_watch` inside `test_onion_pair_watch_live` and call a
 * gated group selected. */
static bool ic_selector_has(const char *selector, const char *full)
{
    size_t full_len = strlen(full);
    for (const char *scan = selector; *scan;) {
        const char *end = strchr(scan, ',');
        size_t item_len = end ? (size_t)(end - scan) : strlen(scan);
        if (item_len == full_len && memcmp(scan, full, full_len) == 0)
            return true;
        if (!end) break;
        scan = end + 1;
    }
    return false;
}

/* The universal selector carries every catalog group except an umbrella
 * whose shards it all carries: the shards are the umbrella's body, run
 * concurrently, and the umbrella itself runs whole only when named exactly.
 * True when `selector` is exactly that set minus `gated` host-gated groups
 * (none of which is a shard or an umbrella), each umbrella absent and each
 * of its shards present. */
static bool ic_selector_is_universal(const char *selector, uint32_t selected,
                                     size_t gated)
{
    size_t umbrellas = 0;
    for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
        const char *full = zcl_test_group_catalog_at(i);
        if (!zcl_test_group_is_umbrella(full))
            continue;
        umbrellas++;
        if (ic_selector_has(selector, full) ||
            zcl_test_group_umbrella_shard_count(full) < 2)
            return false;
        for (size_t k = 0; k < zcl_test_group_catalog_count(); k++)
            if (zcl_test_group_is_umbrella_shard(
                    full, zcl_test_group_catalog_at(k)) &&
                !ic_selector_has(selector, zcl_test_group_catalog_at(k)))
                return false;
    }
    return umbrellas > 0 &&
           (size_t)selected == zcl_test_group_catalog_count() - umbrellas -
                                   gated;
}

/* A tree shaped like a proof generation: real enough to name as a root, with
 * no build/bin/z23 in it. */
static bool ic_host_need_bare_root(const char *dir)
{
    (void)test_rm_rf_recursive(dir);
    return ic_write(dir, "Makefile", "# bare execution tree\n");
}

/* A tree shaped like a dev box: the runtime binary the pairing group needs is
 * present, so the group's host need is met. The sentinel archive behind
 * test_onion_persistence's real-Tor gate is present too: a full host links
 * real Tor, and without the file the "full" fixture would silently stop
 * being full the moment the gate row landed. */
static bool ic_host_need_full_root(const char *dir)
{
    (void)test_rm_rf_recursive(dir);
    return ic_write(dir, "Makefile", "# dev execution tree\n") &&
           ic_write(dir, "build/bin/z23", "#!/bin/sh\n") &&
           ic_write(dir,
                    "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a",
                    "archive\n");
}

static bool ic_fuzz_host_ready(void)
{
    struct zcl_test_group_host_need need;
    return zcl_test_group_host_need("test_semantic_facts_fuzz", &need) &&
           need.kind == ZCL_HOST_NEED_C23_TOOLCHAIN &&
           zcl_test_group_host_need_met(IC_FIX_HOST_FULL, &need);
}

static bool ic_geli_host_ready(void)
{
    const char *packet = getenv("ZCL_TEST_GELI_FIXTURE_PACKET");
    return packet && packet[0];
}

static bool ic_ports_host_ready(void)
{
    const char *kernel = getenv("ZCL_TEST_FREEBSD_PORT_FIXTURE_KERNEL");
    return kernel && kernel[0];
}


static bool ic_release_host_ready(void)
{
    const char *kernel = getenv("ZCL_TEST_FREEBSD_RELEASE_KERNEL");
    return kernel && kernel[0];
}

static bool ic_image_host_ready(void)
{
    const char *kernel = getenv("ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL");
    return kernel && kernel[0];
}

static unsigned ic_guest_host_missing(void)
{
    return !ic_geli_host_ready() + !ic_ports_host_ready() +
           !ic_release_host_ready() + !ic_image_host_ready();
}

/* The display-app groups are selected only where ZCL_TEST_DISPLAY_APPS is
 * set to a non-empty value (an ENV host need: getenv non-NULL and
 * non-empty). */
static const char *const k_ic_display_app_groups[] = {
    "test_app_launch_skycombat",
    "test_app_seed_skycombat",
    "test_app_journey_skycombat",
    "test_app_receive_ui",
};

static bool ic_display_apps_ready(void)
{
    const char *set = getenv("ZCL_TEST_DISPLAY_APPS");
    return set && set[0];
}

static unsigned ic_display_apps_missing(void)
{
    return ic_display_apps_ready()
               ? 0u
               : (unsigned)(sizeof k_ic_display_app_groups /
                            sizeof k_ic_display_app_groups[0]);
}

static bool ic_display_app_group(const char *group)
{
    for (size_t i = 0; i < sizeof k_ic_display_app_groups /
                               sizeof k_ic_display_app_groups[0]; i++)
        if (strcmp(group, k_ic_display_app_groups[i]) == 0)
            return true;
    return false;
}

/* A guest-fixture group the host cannot run: its environment variable is unset. */
static bool ic_guest_group_absent(const char *group)
{
    return (!ic_display_apps_ready() && ic_display_app_group(group)) ||
           (!ic_geli_host_ready() && strcmp(group, "test_rvmachine_geli_volume") == 0) ||
           (!ic_ports_host_ready() && strcmp(group, "test_rvmachine_freebsd_ports") == 0) ||
           (!ic_release_host_ready() && strcmp(group, "test_rvmachine_freebsd_release") == 0) ||
           (!ic_image_host_ready() && strcmp(group, "test_guest_image_admission") == 0);
}

/* Each guest-fixture group is selected exactly when its variable is set and
 * is listed as gated on that variable exactly when it is unset. */
static bool ic_guest_groups_gated(const char *selector, const char *gated)
{
    static const struct { const char *group; const char *gate; bool (*ready)(void); } rows[] = {
        {"test_rvmachine_geli_volume", "test_rvmachine_geli_volume:env:ZCL_TEST_GELI_FIXTURE_PACKET", ic_geli_host_ready},
        {"test_rvmachine_freebsd_ports", "test_rvmachine_freebsd_ports:env:ZCL_TEST_FREEBSD_PORT_FIXTURE_KERNEL", ic_ports_host_ready},
        {"test_rvmachine_freebsd_release", "test_rvmachine_freebsd_release:env:ZCL_TEST_FREEBSD_RELEASE_KERNEL", ic_release_host_ready},
        {"test_guest_image_admission", "test_guest_image_admission:env:ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL", ic_image_host_ready},
        {"test_app_launch_skycombat", "test_app_launch_skycombat:env:ZCL_TEST_DISPLAY_APPS", ic_display_apps_ready},
        {"test_app_seed_skycombat", "test_app_seed_skycombat:env:ZCL_TEST_DISPLAY_APPS", ic_display_apps_ready},
        {"test_app_journey_skycombat", "test_app_journey_skycombat:env:ZCL_TEST_DISPLAY_APPS", ic_display_apps_ready},
        {"test_app_receive_ui", "test_app_receive_ui:env:ZCL_TEST_DISPLAY_APPS", ic_display_apps_ready},
    };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++)
        if (ic_selector_has(selector, rows[i].group) != rows[i].ready() ||
            (strstr(gated, rows[i].gate) != NULL) == rows[i].ready())
            return false;
    return true;
}

static bool ic_bare_host_excludes(const char *group, bool fuzz_ready)
{
    return zcl_test_group_is_umbrella(group) ||
           strcmp(group, "test_onion_pair_watch_live") == 0 ||
           strcmp(group, "test_onion_persistence") == 0 ||
           strcmp(group, "test_self_folded_anchor_heavy") == 0 ||
           ic_guest_group_absent(group) ||
           (!fuzz_ready && strcmp(group, "test_semantic_facts_fuzz") == 0);
}

static bool ic_full_host_selects(const char *group, bool fuzz_ready)
{
    return !zcl_test_group_is_umbrella(group) &&
           !ic_guest_group_absent(group) &&
           (fuzz_ready || strcmp(group, "test_semantic_facts_fuzz") != 0);
}

static void ic_elf_u64(uint8_t *out, uint64_t v)
{
    for (unsigned i = 0; i < 8; i++)
        out[i] = (uint8_t)(v >> (8 * i));
}

static bool ic_elf_write(const char *path, const uint8_t *wire, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(wire, 1, n, f) == n;
    return fclose(f) == 0 && ok;
}

/* A minimal ELF64 section and program table exercise their exact dynamic
 * range binding, bytes after DT_NULL, and an invalid RUNPATH. */
static int test_ic_fuzz_sensor_binding_parser(void)
{
    int failures = 0;
    TEST_CASE("fuzz host gate: exact needed precedes DT_NULL and no path tag") {
        static const char path[] = IC_FIX_ROOT "/sensor-binding.elf";
        uint8_t wire[640] = {0};
        ASSERT(mkdir(IC_FIX_ROOT, 0755) == 0 || errno == EEXIST);
        memcpy(wire, "\177ELF", 4);
        wire[4] = 2; wire[5] = 1;
        ic_elf_u64(wire + 32, 448); /* program table */
        ic_elf_u64(wire + 40, 256); /* section table */
        wire[54] = 56; wire[56] = 2;
        wire[58] = 64; wire[60] = 3; wire[62] = 1;
        memcpy(wire + 65, "libclang-18.so.18",
               sizeof("libclang-18.so.18"));
        wire[320 + 4] = 3; /* section 1: dynamic string table */
        ic_elf_u64(wire + 320 + 16, 0x1040);
        ic_elf_u64(wire + 320 + 24, 64);
        ic_elf_u64(wire + 320 + 32, 32);
        wire[384 + 4] = 6; /* section 2: dynamic table, linked to 1 */
        ic_elf_u64(wire + 384 + 24, 128);
        ic_elf_u64(wire + 384 + 32, 80);
        wire[384 + 40] = 1;
        wire[448] = 2; /* PT_DYNAMIC */
        ic_elf_u64(wire + 448 + 8, 128);
        ic_elf_u64(wire + 448 + 16, 0x1080);
        ic_elf_u64(wire + 448 + 32, 80);
        ic_elf_u64(wire + 448 + 40, 80);
        wire[504] = 1; /* PT_LOAD */
        ic_elf_u64(wire + 504 + 16, 0x1000);
        ic_elf_u64(wire + 504 + 32, sizeof(wire));
        ic_elf_u64(wire + 504 + 40, sizeof(wire));
        ic_elf_u64(wire + 128, 1); /* DT_NEEDED */
        ic_elf_u64(wire + 136, 1); /* string offset */
        ic_elf_u64(wire + 144, 5); /* DT_STRTAB */
        ic_elf_u64(wire + 152, 0x1040);
        ic_elf_u64(wire + 160, 10); /* DT_STRSZ */
        ic_elf_u64(wire + 168, 32);
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-20.so.20"));
        wire[56] = 3; /* an extra malformed PT_LOAD must fail closed */
        wire[560] = 1;
        ic_elf_u64(wire + 560 + 32, 16);
        ic_elf_u64(wire + 560 + 40, 8);
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        wire[56] = 2;
        ic_elf_u64(wire + 448 + 16, 0x1090); /* loader maps other bytes */
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        ic_elf_u64(wire + 448 + 16, 0x1080);
        uint8_t swapped[56];
        memcpy(swapped, wire + 448, sizeof(swapped));
        memcpy(wire + 448, wire + 504, sizeof(swapped));
        memcpy(wire + 504, swapped, sizeof(swapped));
        ic_elf_u64(wire + 504 + 16, 0x1090); /* PT_LOAD before PT_DYNAMIC */
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        ic_elf_u64(wire + 504 + 16, 0x1080);
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        memcpy(wire + 504, wire + 448, sizeof(swapped));
        memcpy(wire + 448, swapped, sizeof(swapped));
        ic_elf_u64(wire + 448 + 8, 144); /* loader points elsewhere */
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        ic_elf_u64(wire + 448 + 8, 128);
        ic_elf_u64(wire + 128, 0); /* DT_NULL before planted dependency */
        ic_elf_u64(wire + 192, 1);
        ic_elf_u64(wire + 200, 1);
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        ic_elf_u64(wire + 128, 1);
        ic_elf_u64(wire + 144, 29); /* DT_RUNPATH, even malformed */
        ASSERT(ic_elf_write(path, wire, sizeof(wire)));
        ASSERT(!sfz_elf_needs_without_runpath(path, "libclang-18.so.18"));
        unlink(path);
    } TEST_END
    return failures;
}

/* The operator-provisioned fold fixture, present or absent. The path never has
 * to exist: the declared need is that the assignment is made at all, exactly
 * as the heavy leg reads it. This case owns the variable only for its own
 * duration -- ic_host_fixture_save()/restore() put back whatever an operator
 * running the suite had set, so no later group loses its fixture. */
static void ic_host_fixture_env(bool present)
{
    if (present)
        setenv("ZCL_SELF_FOLD_ANCHOR_FIXTURE",
               IC_FIX_ROOT "/anchor.snapshot", 1);
    else
        unsetenv("ZCL_SELF_FOLD_ANCHOR_FIXTURE");
}

static bool ic_host_fixture_save(char *saved, size_t saved_len)
{
    const char *current = getenv("ZCL_SELF_FOLD_ANCHOR_FIXTURE");
    saved[0] = '\0';
    if (!current) return false;
    (void)snprintf(saved, saved_len, "%s", current);
    return true;
}

static void ic_host_fixture_restore(const char *saved, bool was_set)
{
    if (was_set)
        setenv("ZCL_SELF_FOLD_ANCHOR_FIXTURE", saved, 1);
    else
        unsetenv("ZCL_SELF_FOLD_ANCHOR_FIXTURE");
}

#if !defined(_WIN32)
/* Proof state uses private write_atomic outputs, independent of the caller's
 * umask. Fixtures must carry that same mode before testing trusted evidence. */
static bool ic_proof_private_write(const char *dir, const char *rel,
                                    const char *content)
{
    char path[4096];
    int len = snprintf(path, sizeof(path), "%s/%s", dir, rel);
    return len > 0 && (size_t)len < sizeof(path) &&
           ic_write(dir, rel, content) && chmod(path, 0600) == 0;
}
#endif

static bool ic_group_in(const char (*groups)[ZCL_DEVLOOP_GROUP_MAX],
                        size_t len, const char *g)
{
    for (size_t i = 0; i < len; i++)
        if (strcmp(groups[i], g) == 0)
            return true;
    return false;
}

/* An audited harness test translation unit that a production rule also lists
 * (rule :181 binds chacha20poly1305.c, its header and
 * test_chacha20_isa_parity.c to 13 groups) is its own exact path floor:
 * editing only the test must not inherit the production file's blast radius.
 * The production file keeps every one of those groups. */
static bool ic_leaf_floor_witness(void)
{
    static const char *const rule_groups[] = {
        "chacha20_isa_parity", "crypto", "noise_nk_handshake",
        "noise_xx_handshake", "session_transport", "noise_transport_parity",
        "mesh_private_object_crypto", "wallet_metadata_encryption",
        "file_market", "sapling", "wallet_backup", "hw_profile",
        "make_lint_gates" };
    const char *test_file[] = {
        "tests/harness/src/test_chacha20_isa_parity.c" };
    const char *prod_file[] = {
        "core/modules/crypto/src/chacha20poly1305.c" };
    struct zcl_devloop_plan p;
    if (!zcl_devloop_plan_files(test_file, 1, &p) ||
        p.path_groups_len != 1 ||
        strcmp(p.path_groups[0], "test_chacha20_isa_parity") != 0)
        return false;
    if (!zcl_devloop_plan_files(prod_file, 1, &p))
        return false;
    for (size_t i = 0; i < sizeof(rule_groups) / sizeof(rule_groups[0]); i++)
        if (!ic_group_in(p.path_groups, p.path_groups_len, rule_groups[i]))
            return false;
    return true;
}

/* Every id in `want` is selected by the plan's COMPLETE execution set. */
static bool ic_selects_all(const struct zcl_devloop_plan *p,
                           const char *const *want, size_t n)
{
    bool all = true;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(zcl_devloop_plan_selects_answer(p, want[i]),
                   "selected") == 0)
            continue;
        fprintf(stderr, "ic: not selected: %s\n", want[i]);
        all = false;
    }
    return all;
}

/* The COMPLETE plan (path floor + real semantic closure of this checkout). */
static bool ic_file_selects(const char *path, const char *const *want,
                            size_t n)
{
    const char *files[] = { path };
    char cwd[1024];
    struct zcl_devloop_plan p;
    return getcwd(cwd, sizeof(cwd)) != NULL &&
           zcl_devloop_plan_files(files, 1, &p) &&
           zcl_devloop_plan_add_closure(cwd, files, 1, &p) &&
           ic_selects_all(&p, want, n);
}

/* The audited test file plans to EXACTLY its own group: the path floor holds
 * that one group and the closure adds nothing (the seed is a proof leaf, so
 * neither graph dimension applies). Exact set equality, not membership. */
static bool ic_leaf_exact_witness(void)
{
    const char *files[] = { "tests/harness/src/test_chacha20_isa_parity.c" };
    struct zcl_devloop_plan p;
    return zcl_devloop_plan_files(files, 1, &p) &&
           zcl_devloop_plan_add_closure(".", files, 1, &p) &&
           p.path_groups_len == 1 &&
           strcmp(p.path_groups[0], "test_chacha20_isa_parity") == 0 &&
           p.closure_groups_len == 0 && !p.closure_universal;
}

/* The wrapper is a mechanically audited leaf; the hooked helper and the
 * production batch source must still route to its original test group. */
static bool ic_source_identity_leaf_witness(void)
{
    const char *wrapper[] = { "tests/harness/src/test_source_identity_authority.c" };
    const char *helper[] = { "tests/harness/src/source_identity_authority_fixture.c" };
    const char *production[] = { "tools/dev/source_identity_batch.c" };
    struct zcl_devloop_plan p;
    if (!zcl_devloop_plan_files(wrapper, 1, &p) ||
        !zcl_devloop_plan_add_closure(".", wrapper, 1, &p) ||
        p.path_groups_len != 1 ||
        strcmp(p.path_groups[0], "test_source_identity_authority") != 0 ||
        p.closure_groups_len != 0 || p.closure_universal) {
        fprintf(stderr, "source identity wrapper leaf plan is not exact\n");
        return false;
    }
    if (!zcl_devloop_plan_files(helper, 1, &p) ||
        !ic_group_in(p.path_groups, p.path_groups_len, "source_identity_authority")) {
        fprintf(stderr, "source identity helper does not route to its test\n");
        return false;
    }
    if (!zcl_devloop_plan_files(production, 1, &p) ||
        !ic_group_in(p.path_groups, p.path_groups_len, "source_identity_authority")) {
        fprintf(stderr, "source identity production source does not route to its test\n");
        return false;
    }
    return true;
}

/* Reaching a semantic leaf contributes its own group AND still folds the
 * rule groups the reached file matches (the production selection must never
 * shrink because a test became a leaf). */
static bool ic_leaf_fold_keeps_rule_groups(void)
{
    static const char *const keep[] = {
        "chacha20_isa_parity", "crypto", "noise_nk_handshake",
        "noise_xx_handshake", "session_transport", "wallet_backup",
        "make_lint_gates" };
    struct zcl_devloop_plan p;
    if (!zcl_devloop_plan_files(NULL, 0, &p) ||
        !zcl_devloop_plan_fold_file(
            &p, "tests/harness/src/test_chacha20_isa_parity.c",
            ZCL_DEVLOOP_DIM_SEMANTIC))
        return false;
    return ic_group_in(p.closure_groups, p.closure_groups_len,
                       "test_chacha20_isa_parity") &&
           ic_selects_all(&p, keep, sizeof(keep) / sizeof(keep[0]));
}

/* Production files keep the named proof groups they selected before the
 * semantic-leaf registry grew (measured against origin/main). */
static bool ic_prod_keeps_groups_witness(void)
{
    static const char *const chacha[] = {
        "chacha20_isa_parity", "crypto", "noise_nk_handshake",
        "noise_xx_handshake", "session_transport", "mesh_private_object_crypto",
        "wallet_backup", "sapling", "file_market", "make_lint_gates" };
    static const char *const ed25519[] = {
        "crypto", "ed25519_differential", "sapling", "sapling_crypto",
        "shielded_payment_gate", "make_lint_gates", "simnet_shielded_wallet_e2e",
        "mesh_private_object_crypto" };
    static const char *const identity[] = {
        "sapling", "vault_dispatch", "vault_read", "vault_session",
        "shielded_payment_gate", "shielded_receive_persist",
        "shielded_spend_slice", "make_lint_gates" };
    bool a = ic_file_selects("core/modules/crypto/src/chacha20poly1305.c",
                             chacha, sizeof(chacha) / sizeof(chacha[0]));
    bool b = ic_file_selects("core/modules/crypto/src/ed25519.c", ed25519,
                             sizeof(ed25519) / sizeof(ed25519[0]));
    bool c = ic_file_selects("contexts/wallet/models/src/wallet_identity.c",
                             identity, sizeof(identity) / sizeof(identity[0]));
    return a && b && c;
}

/* A reached leaf must not end the reverse-caller walk: supervisor.c reaches
 * unowned leaf files (supervisor_domains, ...) and still has to climb to the
 * runner groups. */
static bool ic_supervisor_keeps_boot_groups(void)
{
    static const char *const want[] = {
        "boot_shutdown_marker", "boot_shutdown_marker_persistence",
        "test_test_group_selector" };
    static const char *const dev[] = { "test_dev_platform" };
    return ic_file_selects("platform/modules/util/src/supervisor.c", want,
                           sizeof(want) / sizeof(want[0])) &&
           ic_file_selects("tools/dev/devloop_watch.c", dev, 1);
}

/* Union membership across BOTH group arrays — the composed plan. */
static bool ic_planned(const struct zcl_devloop_plan *p, const char *g)
{
    return ic_group_in(p->path_groups, p->path_groups_len, g) ||
           ic_group_in(p->closure_groups, p->closure_groups_len, g);
}

static const struct zcl_devloop_selection *ic_selection(
    const struct zcl_devloop_plan *p, const char *group)
{
    for (size_t i = 0; i < p->selections_len; i++)
        if (zcl_devloop_selection_group(p, &p->selections[i]) &&
            strcmp(zcl_devloop_selection_group(p, &p->selections[i]), group) == 0)
            return &p->selections[i];
    return NULL;
}

/* The two leaves every fixture shares: a definition site and one caller of it
 * that carries its own distinct impact-rule group ("download"). */
static bool ic_write_call_pair(const char *root)
{
    return ic_write(root, "core/modules/net/src/tor_integration.c",
                    "/* tor fixture */\n"
                    "#include \"net/clp.h\"\n"
                    "int tor_leaf(int x) { return x + 1; }\n") &&
           ic_write(root, "core/modules/net/src/download.c",
                    "/* download fixture */\n"
                    "#include \"net/clp.h\"\n"
                    "int dl_top(int x) { return tor_leaf(x) * 2; }\n") &&
           ic_write(root, "core/modules/net/include/net/clp.h",
                    "#ifndef NET_CLP_H\n#define NET_CLP_H\n"
                    "int tor_leaf(int x);\nint dl_top(int x);\n#endif\n");
}

/* Compiler-style depfiles. Prerequisite lists are transitively flattened by
 * the real compiler, and these mirror that: the TU on the left, every byte it
 * read on the right. */
static bool ic_write_depfiles(const char *root)
{
    return ic_write(root, "build/obj/tor_integration.d",
                    "build/obj/tor_integration.o: "
                    "core/modules/net/src/tor_integration.c "
                    "core/modules/net/include/net/clp.h\n") &&
           ic_write(root, "build/obj/download.d",
                    "build/obj/download.o: core/modules/net/src/download.c "
                    "core/modules/net/include/net/clp.h\n");
}

/* ── T1: a truncated closure keeps what the partial walk found ────────── */

/* Two independent bounds discard evidence, and BOTH used to zero the group
 * set. The distinct-caller fixture fires the first: one symbol with more edges than the
 * engine's per-query fan-out batch, so codeindex_impact_closure reports
 * truncated while still returning a real, useful impacted-file set. */
static bool ic_write_fanout_caller(const char *root)
{
    /* Sorts AFTER download.c so the bounded caller query still reaches it —
     * otherwise the fan-out file alone would fill the batch and the assertion
     * below would be testing nothing. */
    const size_t calls = 5000;
    size_t cap = calls * 16 + 256;
    char *body = malloc(cap);
    if (!body) return false;
    size_t pos = 0;
    pos += (size_t)snprintf(body + pos, cap - pos,
                            "/* fan-out fixture */\n"
                            "#include \"net/clp.h\"\n"
                            "int zbig(int x) { return x");
    for (size_t i = 0; i < calls && pos + 32 < cap; i++)
        pos += (size_t)snprintf(body + pos, cap - pos, "+tor_leaf(%d)", 1);
    (void)snprintf(body + pos, cap - pos, "; }\n");
    bool ok = ic_write(root, "core/modules/net/src/zbigfanout.c", body);
    free(body);
    return ok;
}

extern void zcl_dev_proof_test_select_capacity_detail(
    struct zcl_dev_proof_range_selection *, const struct zcl_devloop_plan *);

static bool ic_write_distinct_fanout(const char *root)
{
    const size_t calls = 5000;
    size_t cap = calls * 64 + 256;
    char *body = malloc(cap);
    if (!body) return false;
    size_t pos = (size_t)snprintf(body, cap, "#include \"net/clp.h\"\n");
    for (size_t i = 0; i < calls && pos + 64 < cap; i++)
        pos += (size_t)snprintf(body + pos, cap - pos,
                                "int zf%zu(void) { return tor_leaf(1); }\n", i);
    bool ok = ic_write(root, "core/modules/net/src/zbigfanout.c", body);
    free(body);
    return ok;
}

static bool ic_nonterminal(const char *path, void *user)
{
    (void)path;
    (void)user;
    return false;
}

static bool ic_cause_parity(struct codeindex *ci)
{
    const char changed[1][256] = {"core/modules/net/src/tor_integration.c"};
    char old[1][256], observed[1][256];
    bool old_trunc = false, new_trunc = false;
    struct ci_impact_cause cause;
    int a = codeindex_impact_closure_bounded(ci, NULL, changed, 1, 0,
        ic_nonterminal, NULL, old, 1, &old_trunc, false);
    int b = codeindex_impact_closure_bounded_cause(ci, NULL, changed, 1, 0,
        ic_nonterminal, NULL, observed, 1, &new_trunc, false, &cause);
    return a == 1 && b == a && old_trunc && new_trunc &&
        strcmp(old[0], observed[0]) == 0 &&
        cause.reason == CI_IMPACT_CAUSE_CALLER_QUERY_SATURATED &&
        cause.count_known && cause.count_reached == 4096 &&
        cause.capacity == 4096 && strcmp(cause.node, "tor_leaf") == 0;
}

static bool ic_output_cause(struct codeindex *ci)
{
    const char changed[2][256] = {"a.c", "b.c"};
    char out[1][256];
    bool truncated = false;
    struct ci_impact_cause cause;
    int n = codeindex_impact_closure_bounded_cause(ci, NULL, changed, 2, 1,
        ic_nonterminal, NULL, out, 1, &truncated, false, &cause);
    if (n != 1 || !truncated || cause.reason != CI_IMPACT_CAUSE_OUTPUT_ROW_CAPACITY ||
        cause.capacity != 1 || cause.count_reached != 1)
        return false;
    truncated = true;
    n = codeindex_impact_closure_bounded_cause(ci, NULL, changed, 2, 1,
        ic_nonterminal, NULL, out, 1, &truncated, false, NULL);
    if (n != 1 || !truncated)
        return false;
    n = codeindex_impact_closure_bounded_cause(ci, "", changed, 2, 1,
        ic_nonterminal, NULL, out, 1, &truncated, false, &cause);
    return n < 0 && !truncated && cause.reason == CI_IMPACT_CAUSE_NONE;
}

static int test_ic_duplicate_caller_edges(void)
{
    int failures = 0;
    const char *root = IC_FIX_ROOT "/dedup";
    TEST("impact composition: repeated calls preserve exact closure and raw callers") {
        TEST_DISCARD(system("rm -rf " IC_FIX_ROOT "/dedup"));
        ASSERT(ic_write_call_pair(root));
        ASSERT(ic_write_depfiles(root));
        ASSERT(ic_write_fanout_caller(root));
        struct codeindex *ci = codeindex_open(root);
        ASSERT(ci != NULL);
        struct ci_ref *raw = calloc(4096, sizeof(*raw));
        ASSERT(raw != NULL);
        ASSERT_EQ(codeindex_callers(ci, "tor_leaf", raw, 4096), 4096);
        free(raw);
        const char changed[1][256] = {"core/modules/net/src/tor_integration.c"};
        char out[16][256];
        bool truncated = false;
        int n = codeindex_impact_closure_bounded(ci, NULL, changed, 1, 0,
            ic_nonterminal, NULL, out, 16, &truncated, false);
        ASSERT(n == 3 && !truncated);
        bool origin = false, download = false, fanout = false;
        for (int i = 0; i < n; i++) {
            origin |= strcmp(out[i], "core/modules/net/src/tor_integration.c") == 0;
            download |= strcmp(out[i], "core/modules/net/src/download.c") == 0;
            fanout |= strcmp(out[i], "core/modules/net/src/zbigfanout.c") == 0;
        }
        ASSERT(origin && download && fanout);
        codeindex_close(ci);
        TEST_DISCARD(system("rm -rf " IC_FIX_ROOT "/dedup"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_truncated_closure_preserves_groups(void)
{
    int failures = 0;
    TEST("impact composition: a truncated closure KEEPS the groups it found") {
 TEST_DISCARD(system("rm -rf " IC_FIX_TRUNC));
        ASSERT(ic_write_call_pair(IC_FIX_TRUNC));
        ASSERT(ic_write_depfiles(IC_FIX_TRUNC));
        ASSERT(ic_write_distinct_fanout(IC_FIX_TRUNC));

        const char *files[] = { "core/modules/net/src/tor_integration.c" };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "test_tor"));

        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_TRUNC, files, 1, &plan));
        ASSERT(plan.closure_attempted);

        /* The bound really fired — otherwise this whole case proves nothing.
         * A capacity bound is answered by the universal closure, so the
         * dimension is COMPLETE and says which answer it gave. */
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(strcmp(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].reason,
                      "closure-universal") == 0);
        ASSERT(plan.closure_universal);
        ASSERT_STR_EQ(plan.capacity_origin, "semantic");
        ASSERT_STR_EQ(plan.capacity_cause, "caller_query_saturated");
        ASSERT_STR_EQ(plan.capacity_input, "batch");
        ASSERT_STR_EQ(plan.capacity_node, "tor_leaf");
        struct zcl_dev_proof_range_selection selected = {0};
        zcl_dev_proof_test_select_capacity_detail(&selected, &plan);
        ASSERT(strstr(selected.detail, "capacity_node=known:tor_leaf") != NULL);
        ASSERT(!plan.closure_truncated);
        struct codeindex *ci = codeindex_open(IC_FIX_TRUNC);
        ASSERT(ci != NULL);
        ASSERT(ic_cause_parity(ci));
        ASSERT(ic_output_cause(ci));
        codeindex_close(ci);

        /* C1, the whole point: INCOMPLETE is not EMPTY. The partial walk
         * reached download.c, so "download" is planned. Before this change the
         * group set was zeroed the instant truncation was seen, and the plan
         * silently degraded to the path floor. */
        ASSERT(plan.closure_groups_len > 0);
        ASSERT(ic_planned(&plan, "download"));

        /* And the path floor is still whole. */
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "test_tor"));

 TEST_DISCARD(system("rm -rf " IC_FIX_TRUNC));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_closure_capacity_follows_corpus(void)
{
    int failures = 0;
    TEST("impact composition: planner capacity follows the verified corpus") {
        ASSERT(zcl_devloop_test_closure_file_cap(2050, 1) == 2051);
        ASSERT(zcl_devloop_test_closure_file_cap(0, 0) == 1);
        ASSERT(zcl_devloop_test_closure_file_cap(
                   CI_IMPACT_CLOSURE_MAX_FILES, 1) ==
               CI_IMPACT_CLOSURE_MAX_FILES);
        ASSERT(zcl_devloop_test_closure_file_cap(-1, 1) == -1);
        PASS();
    } _test_next:;
    return failures;
}

/* The planner holds ZCL_DEVLOOP_MAX_PLAN_GROUPS groups. The fixture below
 * names more than the 64-group accumulator the router used before it was
 * widened; it cannot exceed the current accumulator, so the planner bound
 * is checked against that earlier floor. */
#define IC_WIDE_PLAN_MIN 64u

/* A representative high-fanout graph plan must retain substantially more
 * groups than the direct path floor without becoming incomplete. */
static const char *const ic_many_group_files[] = {
    "tests/harness/src/test_simnet_wire_ibd.c",
    "tests/harness/src/test_importblockindex_roundtrip.c",
    "tests/harness/src/test_validate_script_hash_split_repair.c",
    "tests/harness/src/test_subsystem_snapshot.c",
    "tests/harness/src/test_stage_crash_sweep.c",
    "tests/harness/src/test_stage_anchor_frontier_cap.c",
    "tests/harness/src/test_sqlite.c",
    "tests/harness/src/test_simnet_wallet_reorg.c",
    "tests/harness/src/test_simnet_value_inflation.c",
    "tests/harness/src/test_simnet_mempool_adv.c",
    "tests/harness/src/test_simnet_input_value_range.c",
    "tests/harness/src/test_simnet_fee_range.c",
    "tests/harness/src/test_simnet_empty_vin_vout.c",
    "tests/harness/src/test_simnet_duplicate_input.c",
    "tests/harness/src/test_simnet_doublespend.c",
    "tests/harness/src/test_simnet_cluster_reorg.c",
    "tests/harness/src/test_simnet_cluster.c",
    "tests/harness/src/test_simnet_chained_tx.c",
    "tests/harness/src/test_simnet_block_sigops.c",
    "tests/harness/src/test_self_folded_anchor.c",
    "tests/harness/src/test_rom_manifest.c",
    "tests/harness/src/test_simnet_fuzz.c",
    "tests/harness/src/test_command_handler_snapshot.c",
    "tests/harness/src/test_pow_diffadj_precedence.c",
    "tests/harness/src/test_always_sync_lifecycle.c",
    "tests/harness/src/test_read_leaf_no_datadir_write.c",
    "tests/harness/src/test_crypto_registry.c",
    "tests/harness/src/test_sprout_groth16_kat.c",
    "tests/harness/src/test_transaction_wire_evidence.c",
    "tests/harness/src/test_net.c",
    "tests/harness/src/test_api_query_filters.c",
    "tests/harness/src/test_bip34_coinbase_height_parity.c",
    "tests/harness/src/test_canary_sentinel_watch.c",
    "tests/harness/src/test_block_locator_bounds.c",
    "tests/harness/src/test_mint_anchor_preflight.c",
    "tests/harness/src/test_contaminated_coin_above_anchor.c",
    "tests/harness/src/test_reducer_frontier_reconcile_light.c",
    "tests/harness/src/test_reducer_reconcile_witness.c",
    "tests/harness/src/test_refold_progress_floor.c",
    "tests/harness/src/test_refold_retro_validate.c",
    "tests/harness/src/test_reorg_residue_tipfin_replace.c",
    "tests/harness/src/test_kill9_recovery.c",
    "tests/harness/src/test_block_swarm_loopback.c",
    "tests/harness/src/test_test_zmsg_memo_codec.c",
    "tests/harness/src/test_mesh_private_object_grant_pipeline.c",
    "tests/harness/src/test_json.c",
    "tests/harness/src/test_rpc.c",
    "tests/harness/src/test_coinbase_subsidy_adversarial.c",
    "tests/harness/src/test_accept_to_mempool.c",
    "tests/harness/src/test_mempool.c",
    "tests/harness/src/test_merkle_tree.c",
    "tests/harness/src/test_parity_lockin_anchor_membership.c",
    "tests/harness/src/test_sync_service.c",
    "tests/harness/src/test_principal_authz.c",
    "tests/harness/src/test_auth_login.c",
    "tests/harness/src/test_command_authority.c",
    "tests/harness/src/test_importblockindex_roundtrip.c",
    "tests/harness/src/test_cli_auth_robust.c",
    "tests/harness/src/test_chain.c",
    "tests/harness/src/test_chain_evidence_controller.c",
    "tests/harness/src/test_fast_sync.c",
    "tests/harness/src/test_keystone_utxo_binding.c",
    "tests/harness/src/test_loader_owns_seed_gate.c",
    "tests/harness/src/test_mmb.c",
    "tests/harness/src/test_utxo_snapshot_loader.c",
    "tests/harness/src/test_code_capsule.c",
    "tests/harness/src/test_zcode_commons_projection.c",
    "tests/harness/src/test_zcode_family_admission.c",
    "tests/harness/src/test_zcode_swarm_net.c",
    "tests/harness/src/test_sprout_phgr13_kat.c",
    "tests/harness/src/test_store_buyer.c",
    "tests/harness/src/test_directory_watcher.c",
    "tests/harness/src/test_watcher_record.c",
    "tests/harness/src/test_read_mapping_positioned.c",
    "tests/harness/src/test_running_image_positioned.c",
    "tests/harness/src/test_socket_resolve.c",
    "tests/harness/src/test_private_link_no_clobber.c",
    "tests/harness/src/test_replay_receipt_root.c",
    "tests/harness/src/test_file_ops_copy.c",
    "tests/harness/src/test_boot_refusal_identity.c",
    "tests/harness/src/test_boot_shutdown_marker_persistence.c",
    "tests/harness/src/test_rom_fetch_onion.c",
    "tests/harness/src/test_zcode_sovereignty_policy.c",
    "tests/harness/src/test_script.c",
    "tests/harness/src/test_zendp.c",
    "tests/harness/src/test_node_character.c",
    "tests/harness/src/test_metaverse_vocabulary_bits.c",
    "tests/harness/src/test_code_have.c",
    "tests/harness/src/test_mutation_harness.c",
};

static int test_ic_large_plan_preserves_groups(void)
{
    int failures = 0;
    TEST("impact composition: a large graph plan keeps complete groups") {
 TEST_DISCARD(system("rm -rf " IC_FIX_GROUP));
        ASSERT(ic_write_call_pair(IC_FIX_GROUP));
        ASSERT(ic_write_depfiles(IC_FIX_GROUP));

        size_t n = sizeof(ic_many_group_files) /
                   sizeof(ic_many_group_files[0]);
        for (size_t i = 0; i < n; i++) {
            char body[256];
            (void)snprintf(body, sizeof(body),
                           "/* many-group fixture */\n"
                           "#include \"net/clp.h\"\n"
                           "int mg_%zu(int x) { return tor_leaf(x); }\n", i);
            ASSERT(ic_write(IC_FIX_GROUP, ic_many_group_files[i], body));
        }

        const char *files[] = { "core/modules/net/src/tor_integration.c" };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_GROUP, files, 1, &plan));

        ASSERT(plan.closure_groups_len > IC_WIDE_PLAN_MIN);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(ic_planned(&plan, "download"));

        struct zcl_devloop_plan direct;
        ASSERT(zcl_devloop_plan_files(ic_many_group_files, n, &direct));
        ASSERT(direct.path_groups_len > IC_WIDE_PLAN_MIN);
        ASSERT(direct.dims[ZCL_DEVLOOP_DIM_OPAQUE].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);

        /* Regression: the exact execution list is droppable presentation,
         * while the closure and completeness verdict are mandatory evidence.
         * Rendering a high-fanout valid plan must abridge the former instead
         * of returning an empty document/INVALID_FILE_SET. */
        char body[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
        size_t body_len = zcl_devloop_plan_json_closure(
            IC_FIX_GROUP, files, 1, body, sizeof(body));
        ASSERT(body_len > 0 && body_len <= ZCL_DEVLOOP_PLAN_WIRE_MAX);
        ASSERT(strstr(body, "\"closure_groups\":[") != NULL);
        ASSERT(strstr(body, "\"dimensions\":[") != NULL);
        ASSERT(strstr(body, "\"execution_groups_abridged\":") != NULL);

        /* Rendering the plan the caller already closed must produce the SAME
         * document byte for byte. It has to, because the only reason a proof
         * may render instead of re-closing is that the two are the same
         * answer -- and re-closing costs a second code-index open plus a
         * second walk of the whole reverse-caller graph. */
        char rendered[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
        size_t rendered_len = zcl_devloop_plan_json_render(
            &plan, files, 1, rendered, sizeof(rendered));
        ASSERT(rendered_len == body_len);
        ASSERT(memcmp(rendered, body, body_len) == 0);

        /* "selects": the answer is over the COMPLETE plan, so a group that
         * only the unlisted tail of the abridged closure names is still
         * "selected". (d) No question asked, no member in the reply. */
        ASSERT(strstr(body, "\"closure_groups_abridged\":true") != NULL);
        ASSERT(strstr(body, "\"selects") == NULL);
        ASSERT(plan.closure_groups_len > 48);
        const char *tail = plan.closure_groups[plan.closure_groups_len - 1];
        char want[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
        char needle[ZCL_DEVLOOP_GROUP_MAX + 64];
        /* (a) selected, and not among the 48 the reply lists. */
        for (size_t i = 0; i < 48; i++)
            ASSERT(strcmp(plan.closure_groups[i], tail) != 0);
        size_t want_len = zcl_devloop_plan_json_closure_selects(
            IC_FIX_GROUP, files, 1, tail, want, sizeof(want));
        ASSERT(want_len > 0 && want_len <= ZCL_DEVLOOP_PLAN_WIRE_MAX);
        (void)snprintf(needle, sizeof(needle),
                       "\"selects\":\"%s\",\"selects_answer\":\"selected\"}",
                       tail);
        ASSERT(strcmp(want + want_len - strlen(needle), needle) == 0);
        ASSERT(strcmp(zcl_devloop_plan_selects_answer(&plan, tail),
                      "selected") == 0);
        /* (b) a catalog group outside the plan, (c) a made-up id. */
        const char *outside = NULL;
        for (size_t i = 0; i < zcl_test_group_catalog_count() && !outside;
             i++) {
            const char *full = zcl_test_group_catalog_at(i);
            bool in = false;
            for (size_t g = 0; g < plan.path_groups_len && !in; g++)
                in = zcl_test_group_plan_selects(plan.path_groups[g], full);
            for (size_t g = 0; g < plan.closure_groups_len && !in; g++)
                in = zcl_test_group_plan_selects(plan.closure_groups[g], full);
            if (!in)
                outside = full;
        }
        ASSERT(outside != NULL);
        ASSERT(strcmp(zcl_devloop_plan_selects_answer(&plan, outside),
                      "not_selected") == 0);
        ASSERT(strcmp(zcl_devloop_plan_selects_answer(&plan,
                                                      "no_such_group_xyz"),
                      "unknown_group") == 0);
        want_len = zcl_devloop_plan_json_closure_selects(
            IC_FIX_GROUP, files, 1, "no_such_group_xyz", want, sizeof(want));
        ASSERT(want_len > 0);
        ASSERT(strstr(want, "\"selects\":\"no_such_group_xyz\","
                            "\"selects_answer\":\"unknown_group\"}") != NULL);

        /* An invalid execution set (a plan token no catalog group expands)
         * is "plan_invalid" for a real catalog group, never "not_selected";
         * an unknown id stays "unknown_group". Built directly on the plan
         * struct: no fixture produces execution_set_valid:false. */
        char saved[ZCL_DEVLOOP_GROUP_MAX];
        memcpy(saved, plan.closure_groups[0], sizeof(saved));
        (void)snprintf(plan.closure_groups[0], ZCL_DEVLOOP_GROUP_MAX, "%s",
                       "no_such_plan_token_xyz");
        ASSERT(strcmp(zcl_devloop_plan_selects_answer(&plan, outside),
                      "plan_invalid") == 0);
        ASSERT(strcmp(zcl_devloop_plan_selects_answer(&plan, tail),
                      "plan_invalid") == 0);
        ASSERT(strcmp(zcl_devloop_plan_selects_answer(&plan,
                                                      "no_such_group_xyz"),
                      "unknown_group") == 0);
        memcpy(plan.closure_groups[0], saved, sizeof(saved));

 TEST_DISCARD(system("rm -rf " IC_FIX_GROUP));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_needs_have(const struct zcl_test_group_host_need *needs,
                          size_t n, const char *target, const char *artifact);

static int test_ic_jsonq_exec_contract(void)
{
    int failures = 0;
    TEST("impact composition: jsonq source and adapter require real query execution") {
        const char *paths[] = {
            "tools/jsonq.c", "tests/harness/src/test_jsonq.c",
            "tests/harness/include/test/jsonq_fixture_adapter.h"
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(&paths[i], 1, &plan));
            ASSERT(ic_planned(&plan, "jsonq"));
            ASSERT(ic_planned(&plan, "make_lint_gates"));
        }
        struct zcl_test_group_host_need needs[16];
        size_t n = 0;
        ASSERT(zcl_test_selection_build_needs("test_jsonq", false, NULL,
                                              needs, 16, &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "jsonq", "build/bin/jsonq"));
        ASSERT(ic_needs_have(needs, n, "z23", "build/bin/z23"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_command_latency_scope_is_precise(void)
{
    int failures = 0;
    TEST("impact composition: command latency follows only latency owners") {
        const char *code_files[] = { "cognition/modules/codeindex/src/codeindex.c" };
        struct zcl_devloop_plan code_plan;
        ASSERT(zcl_devloop_plan_files(code_files, 1, &code_plan));
        ASSERT(ic_planned(&code_plan, "command_registry_catalog"));
        ASSERT(ic_planned(&code_plan, "command_registry_latency"));

        const char *zcode_files[] = {
            "tools/command/native_zcode_dev_command.c"
        };
        struct zcl_devloop_plan zcode_plan;
        ASSERT(zcl_devloop_plan_files(zcode_files, 1, &zcode_plan));
        ASSERT(ic_planned(&zcode_plan, "command_registry_catalog"));
        ASSERT(!ic_planned(&zcode_plan, "command_registry_latency"));
        PASS();
    } _test_next:;
    return failures;
}

/* ── T2: a .def registry's dependents ARE found ───────────────────────── */

static int test_ic_registry_def_has_dependents(void)
{
    int failures = 0;
    TEST("impact composition: a .def registry reaches its dependents") {
 TEST_DISCARD(system("rm -rf " IC_FIX_DEF));
        ASSERT(ic_write_call_pair(IC_FIX_DEF));
        /* A registry with the shape the tree actually uses: X-macro rows, no
         * C declarations, `#include`d by exactly one translation unit. */
        ASSERT(ic_write(IC_FIX_DEF,
                        "engine/controllers/include/controllers/ic_rows.def",
                        "/* registry fixture */\n"
                        "IC_ROW(alpha, 1)\n"
                        "IC_ROW(beta, 2)\n"));
        /* The compiler read the registry while building download.c. */
        ASSERT(ic_write(IC_FIX_DEF, "build/obj/tor_integration.d",
                        "build/obj/tor_integration.o: "
                        "core/modules/net/src/tor_integration.c "
                        "core/modules/net/include/net/clp.h\n"));
        ASSERT(ic_write(IC_FIX_DEF, "build/obj/download.d",
                        "build/obj/download.o: core/modules/net/src/download.c "
                        "core/modules/net/include/net/clp.h "
                        "engine/controllers/include/controllers/ic_rows.def\n"));

        struct codeindex *ci = codeindex_open(IC_FIX_DEF);
        ASSERT(ci != NULL);

        /* The call graph has nothing to say — a registry defines no callable
         * symbol, so its reverse-caller closure is exactly itself. That is a
         * correct answer to the wrong question, and used to be the ONLY
         * question asked. */
        char changed[1][256];
        (void)snprintf(changed[0], sizeof(changed[0]),
                       "engine/controllers/include/controllers/ic_rows.def");
        static char impacted[64][256];
        bool trunc = false;
        int nc = codeindex_impact_closure(ci, changed, 1, 0, impacted, 64,
                                          &trunc);
        ASSERT(nc == 1);

        /* The include dimension answers it. */
        static char deps[64][256];
        enum codeindex_include_dim dim = CODEINDEX_INCLUDE_DIM_UNAVAILABLE;
        int nd = codeindex_reverse_includes(
            ci, "engine/controllers/include/controllers/ic_rows.def", deps, 64,
            &dim);
        ASSERT(nd == 1);
        ASSERT(dim == CODEINDEX_INCLUDE_DIM_COMPLETE);
        ASSERT(strcmp(deps[0], "core/modules/net/src/download.c") == 0);
        codeindex_close(ci);

        /* And the composed plan selects download.c's group, through the
         * INCLUDE dimension, naming the file it came through. */
        const char *files[] = {
            "engine/controllers/include/controllers/ic_rows.def"
        };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_DEF, files, 1, &plan));
        ASSERT(ic_planned(&plan, "download"));
        const struct zcl_devloop_selection *sel = ic_selection(&plan,
                                                               "download");
        ASSERT(sel != NULL);
        ASSERT(sel->dim == ZCL_DEVLOOP_DIM_INCLUDE);
        ASSERT(strcmp(zcl_devloop_selection_via(&plan, sel), "core/modules/net/src/download.c") == 0);

 TEST_DISCARD(system("rm -rf " IC_FIX_DEF));
        PASS();
    } _test_next:;
    return failures;
}

/* ── T3: a macro-only header's dependents ARE found ───────────────────── */

static int test_ic_macro_only_header_has_dependents(void)
{
    int failures = 0;
    TEST("impact composition: a macro-only header reaches its dependents") {
 TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
        ASSERT(ic_write_call_pair(IC_FIX_MACRO));
        /* No prototypes, no typedefs, no callable symbol of any kind: the call
         * graph cannot see this file, by construction. */
        ASSERT(ic_write(IC_FIX_MACRO, "core/modules/net/include/net/ic_macros.h",
                        "#ifndef NET_IC_MACROS_H\n#define NET_IC_MACROS_H\n"
                        "#define IC_WINDOW 4096\n"
                        "#define IC_DOUBLE(x) ((x) * 2)\n"
                        "#endif\n"));
        ASSERT(ic_write(IC_FIX_MACRO, "build/obj/tor_integration.d",
                        "build/obj/tor_integration.o: "
                        "core/modules/net/src/tor_integration.c "
                        "core/modules/net/include/net/clp.h\n"));
        ASSERT(ic_write(IC_FIX_MACRO, "build/obj/download.d",
                        "build/obj/download.o: core/modules/net/src/download.c "
                        "core/modules/net/include/net/clp.h "
                        "core/modules/net/include/net/ic_macros.h\n"));

        struct codeindex *ci = codeindex_open(IC_FIX_MACRO);
        ASSERT(ci != NULL);

        char changed[1][256];
        (void)snprintf(changed[0], sizeof(changed[0]),
                       "core/modules/net/include/net/ic_macros.h");
        static char impacted[64][256];
        bool trunc = false;
        int nc = codeindex_impact_closure(ci, changed, 1, 0, impacted, 64,
                                          &trunc);
        ASSERT(nc == 1);  /* call graph: the file and nothing else */

        static char deps[64][256];
        enum codeindex_include_dim dim = CODEINDEX_INCLUDE_DIM_UNAVAILABLE;
        int nd = codeindex_reverse_includes(ci,
                                            "core/modules/net/include/net/ic_macros.h",
                                            deps, 64, &dim);
        ASSERT(nd == 1);
        ASSERT(dim == CODEINDEX_INCLUDE_DIM_COMPLETE);
        ASSERT(strcmp(deps[0], "core/modules/net/src/download.c") == 0);
        codeindex_close(ci);

        const char *files[] = { "core/modules/net/include/net/ic_macros.h" };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_MACRO, files, 1, &plan));
        ASSERT(ic_planned(&plan, "download"));
        const struct zcl_devloop_selection *sel = ic_selection(&plan,
                                                               "download");
        ASSERT(sel != NULL);
        ASSERT(sel->dim == ZCL_DEVLOOP_DIM_INCLUDE);

 TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
        PASS();
    } _test_next:;
    return failures;
}

/* ── T4: an incomplete dimension makes the plan REFUSE to be proof ────── */

static int test_ic_incomplete_dimension_refuses_proof(void)
{
    int failures = 0;
    TEST("impact composition: an incomplete dimension refuses to be proof") {
        /* (a) a complete fixture is admissible — the positive control, so a
         * blanket "always refuse" cannot pass this case. */
 TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
        ASSERT(ic_write_call_pair(IC_FIX_MACRO));
        ASSERT(ic_write_depfiles(IC_FIX_MACRO));
        const char *files[] = { "core/modules/net/src/tor_integration.c" };
        struct zcl_devloop_plan good;
        ASSERT(zcl_devloop_plan_files(files, 1, &good));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_MACRO, files, 1, &good));
        const char *why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&good, &why));
        ASSERT(strcmp(why, "") == 0);

        /* (b) a CAPACITY-bounded closure is a different fact from a missing
         * one: the index answered, and its answer was "more than this plan can
         * list". The universal closure is the sound reading of that, so the
         * plan stays admissible — and covers everything. */
 TEST_DISCARD(system("rm -rf " IC_FIX_TRUNC));
        ASSERT(ic_write_call_pair(IC_FIX_TRUNC));
        ASSERT(ic_write_depfiles(IC_FIX_TRUNC));
        ASSERT(ic_write_distinct_fanout(IC_FIX_TRUNC));
        struct zcl_devloop_plan cut;
        ASSERT(zcl_devloop_plan_files(files, 1, &cut));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_TRUNC, files, 1, &cut));
        why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&cut, &why));
        ASSERT(cut.closure_universal);
        /* Widening did NOT cost the evidence the partial walk found. */
        ASSERT(ic_planned(&cut, "download"));

        /* (c) the vocabulary the result cache uses for a truncated closure is
         * still the ONE word for that condition, and it is still spoken —
         * codeindex reports it to the planner, which is what triggers the
         * universal answer above. Pinned here so the two cannot drift. */
        ASSERT(strcmp("closure-truncated",
                      testcache_reason_label(TESTCACHE_R_TRUNCATED)) == 0);

        /* (d) no depfiles at all: the include dimension was never answerable,
         * which is a different fact from "nothing depends on this". Same
         * refusal, and again the same word the result cache uses. */
 TEST_DISCARD(system("rm -rf " IC_FIX_NODEPS));
        ASSERT(ic_write_call_pair(IC_FIX_NODEPS));
        const char *header_files[] = { "core/modules/net/include/net/net.h" };
        ASSERT(ic_write(IC_FIX_NODEPS, header_files[0],
                        "/* present input, no depfiles */\n"));
        struct zcl_devloop_plan bare;
        ASSERT(zcl_devloop_plan_files(header_files, 1, &bare));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_NODEPS, header_files, 1,
                                            &bare));
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&bare, &why));
        ASSERT(strcmp(why, "no-include-graph") == 0);
        ASSERT(strcmp(why,
                      testcache_reason_label(TESTCACHE_R_NO_INCLUDE_GRAPH)) == 0);
        /* Still runs the tests the path floor named. */
        ASSERT(ic_group_in(bare.path_groups, bare.path_groups_len, "net"));

        /* (e) a plan that never consulted the graph at all must not read as
         * proof that it did. */
        struct zcl_devloop_plan unasked;
        ASSERT(zcl_devloop_plan_files(files, 1, &unasked));
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&unasked, &why));
        ASSERT(strcmp(why, "closure-not-attempted") == 0);

        /* (f) the refusal reaches the wire: a consumer reading only the JSON
         * gets the same verdict. */
        char body[65536];
        size_t n = zcl_devloop_plan_json_closure(IC_FIX_NODEPS, header_files, 1,
                                                 body, sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        ASSERT(strstr(body, "\"proof_admissible\":false") != NULL);
        ASSERT(strstr(body, "\"proof_refusal\":\"no-include-graph\"") != NULL);
        ASSERT(strstr(body, "\"live_eligible\":false") != NULL);
        ASSERT(strstr(body, "\"closure_universal\":false") != NULL);

        /* (g) and so does the capacity answer, which is NOT a refusal. */
        n = zcl_devloop_plan_json_closure(IC_FIX_TRUNC, files, 1, body,
                                          sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        ASSERT(strstr(body, "\"proof_admissible\":true") != NULL);
        ASSERT(strstr(body, "\"closure_universal\":true") != NULL);
        ASSERT(strstr(body, "\"closure_truncated\":false") != NULL);
        ASSERT(strstr(body, "\"execution_selector\":\"universal\"") != NULL);
        ASSERT(strstr(body, "\"live_eligible\":false") != NULL);
        ASSERT(strstr(body,
                      "\"why_not_live\":\"consensus_or_chain_state_is_never_swappable\"")
               != NULL);
        ASSERT(strstr(body,
                      "\"why_not_live_path\":\"core/modules/net/src/tor_integration.c\"")
               != NULL);
        ASSERT(strstr(body,
                      "\"agent_next_action\":\"z23-dev dev begin\"")
               != NULL);

 TEST_DISCARD(system("rm -rf " IC_FIX_TRUNC));
 TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
 TEST_DISCARD(system("rm -rf " IC_FIX_NODEPS));
        PASS();
    } _test_next:;
    return failures;
}

/* ── T4b: CAPACITY is answered by the universal closure ────────────────
 *
 * Two bounds mean "this change reaches more than the plan can enumerate":
 * the reverse-caller walk filling a per-query batch, and the group array
 * filling. Neither is missing evidence — the index answered both times. The
 * sound, fail-closed reading is that EVERY group is impacted, and the proof
 * runner must then run the whole catalog. What stays a refusal is the case
 * where the index could not answer at all. */

extern void zcl_dev_proof_test_capacity_note(FILE *, const struct zcl_devloop_plan *);

static bool ic_capacity_note_is(const struct zcl_devloop_plan *plan, const char *expected)
{
    FILE *f = tmpfile();
    if (!f) return false;
    zcl_dev_proof_test_capacity_note(f, plan);
    rewind(f);
    char text[512] = {0};
    bool ok = fgets(text, sizeof(text), f) && strcmp(text, expected) == 0;
    return fclose(f) == 0 && ok;
}

static bool ic_capacity_json_is(const struct zcl_devloop_plan *plan,
                                const char *origin, const char *cause,
                                const char *input, const char *node)
{
    char body[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
    size_t n = zcl_devloop_plan_json_render(plan, NULL, 0, body, sizeof(body));
    struct json_value root = {0};
    if (!n || !json_read(&root, body, n)) return false;
    const struct json_value *cap = json_get(&root, "capacity");
    const struct json_value *actual_node = json_get(cap, "node");
    bool ok = !origin ? cap && cap->type == JSON_NULL :
        cap && cap->type == JSON_OBJ &&
        strcmp(json_get_str(json_get(cap, "origin")), origin) == 0 &&
        strcmp(json_get_str(json_get(cap, "cause")), cause) == 0 &&
        strcmp(json_get_str(json_get(cap, "input")), input) == 0 &&
        (node ? actual_node && actual_node->type == JSON_STR &&
                    strcmp(json_get_str(actual_node), node) == 0 :
                actual_node && actual_node->type == JSON_NULL);
    json_free(&root);
    return ok;
}

static int test_ic_capacity_provenance(void)
{
    int failures = 0;
    TEST("impact composition: capacity origin survives propagation and resets with closure") {
        struct zcl_devloop_plan plan = {0};
        plan.closure_universal = true;
        ASSERT(ic_capacity_json_is(&plan, NULL, NULL, NULL, NULL));
        ASSERT(ic_capacity_note_is(&plan, "capacity_origin=unknown capacity_cause=unknown capacity_input=unknown capacity_node=unknown\n"));
        zcl_devloop_capacity_note(&plan, "include", "file-cap", "a b%\n");
        zcl_devloop_capacity_note(&plan, "semantic", "group-cap", "batch");
        ASSERT_STR_EQ(plan.capacity_origin, "include");
        ASSERT(ic_capacity_json_is(&plan, "include", "file-cap", "a b%\n", NULL));
        ASSERT(ic_capacity_note_is(&plan, "capacity_origin=include capacity_cause=file-cap capacity_input=a%20b%25%0A capacity_node=unknown\n"));
        struct zcl_dev_proof_range_selection selection = {0};
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT_STR_EQ(selection.detail,
                      "capacity_origin=include capacity_cause=file-cap capacity_input=a b%\n capacity_node=unknown");
        zcl_devloop_capacity_reset_closure(&plan);
        ASSERT(plan.capacity_origin == NULL && plan.capacity_input[0] == '\0');
        ASSERT(plan.capacity_node[0] == '\0');
        zcl_devloop_capacity_note(&plan, "semantic", "caller_query_saturated", "batch");
        zcl_devloop_capacity_set_node(&plan, "a b%\n");
        ASSERT(ic_capacity_json_is(&plan, "semantic", "caller_query_saturated", "batch", "a b%\n"));
        ASSERT(ic_capacity_note_is(&plan, "capacity_origin=semantic capacity_cause=caller_query_saturated capacity_input=batch capacity_node=known:a%20b%25%0A\n"));
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT_STR_EQ(selection.detail, "capacity_origin=semantic capacity_cause=caller_query_saturated capacity_input=batch capacity_node=known:a%20b%25%0A");
        zcl_devloop_capacity_set_node(&plan, "unknown");
        ASSERT(ic_capacity_json_is(&plan, "semantic", "caller_query_saturated", "batch", "unknown"));
        zcl_devloop_capacity_note(&plan, "include", "file-cap", "other");
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT(strstr(selection.detail, "capacity_input=batch capacity_node=known:unknown") != NULL);
        ASSERT(ic_capacity_note_is(&plan, "capacity_origin=semantic capacity_cause=caller_query_saturated capacity_input=batch capacity_node=known:unknown\n"));
        zcl_devloop_capacity_set_node(&plan, NULL);
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT(strstr(selection.detail, "capacity_input=batch capacity_node=unknown") != NULL);
        zcl_devloop_capacity_reset_closure(&plan);
        zcl_devloop_capacity_note(&plan, "include", "group-cap",
                                 "engine/composition/commands/core.def");
        zcl_devloop_capacity_set_node(&plan,
                                      "tests/harness/src/test_wallet_destruction_drill.c");
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT_STR_EQ(selection.detail,
            "capacity_origin=include capacity_cause=group-cap "
            "capacity_input=engine/composition/commands/core.def "
            "capacity_node=known:tests/harness/src/test_wallet_destruction_drill.c");
        zcl_devloop_capacity_reset_closure(&plan);
        zcl_devloop_capacity_note(&plan, "semantic", "caller_query_saturated", "batch");
        char encoded_overflow[60];
        memset(encoded_overflow, '%', sizeof(encoded_overflow) - 1);
        encoded_overflow[sizeof(encoded_overflow) - 1] = '\0';
        zcl_devloop_capacity_set_node(&plan, encoded_overflow);
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT(strstr(selection.detail, "capacity_input=batch capacity_node=unknown") != NULL);
        zcl_devloop_capacity_reset_closure(&plan);
        char long_input[300];
        memset(long_input, 'x', sizeof(long_input));
        long_input[sizeof(long_input) - 1] = '\0';
        zcl_devloop_capacity_note(&plan, "semantic", "closure-truncated", long_input);
        zcl_devloop_capacity_set_node(&plan, long_input);
        ASSERT(plan.capacity_node[0] == 0);
        ASSERT_STR_EQ(plan.capacity_input, "unknown");
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        ASSERT_STR_EQ(selection.detail,
                      "capacity_origin=semantic capacity_cause=closure-truncated capacity_input=unknown capacity_node=unknown");
        zcl_devloop_capacity_reset_closure(&plan);
        long_input[200] = '\0';
        zcl_devloop_capacity_note(&plan, "include", "file-cap", long_input);
        zcl_dev_proof_test_select_capacity_detail(&selection, &plan);
        char expected_long_detail[512];
        int expected_n = snprintf(expected_long_detail, sizeof(expected_long_detail),
            "capacity_origin=include capacity_cause=file-cap capacity_input=%s capacity_node=unknown", long_input);
        ASSERT(expected_n > 0 && (size_t)expected_n < sizeof(expected_long_detail));
        ASSERT_STR_EQ(selection.detail, expected_long_detail);
        zcl_devloop_capacity_reset_closure(&plan);
        zcl_devloop_capacity_note(&plan, "path", "group-cap", "file.c");
        plan.path_universal = true;
        zcl_devloop_capacity_reset_closure(&plan);
        ASSERT_STR_EQ(plan.capacity_origin, "path");
        ASSERT_STR_EQ(plan.capacity_input, "file.c");
        PASS();
    } _test_next:;
    return failures;
}

extern const char *zcl_dev_proof_test_universal_trigger(
    char *out, size_t cap, const struct zcl_devloop_plan *plan, bool widened,
    const char *detail, const char *structural_path);

/* Every universal decision names its trigger: the structural row, the
 * capacity bound with its value, or the dimension reasons; exact says "-". */
static int test_ic_universal_trigger(void)
{
    int failures = 0;
    TEST("impact composition: a universal selection records its precise trigger") {
        struct zcl_devloop_plan plan = {0};
        char line[1024];
        ASSERT_STR_EQ(zcl_dev_proof_test_universal_trigger(line, sizeof(line), &plan, false, NULL, NULL), "-");
        plan.closure_universal = true;
        ASSERT_STR_EQ(zcl_dev_proof_test_universal_trigger(line, sizeof(line), &plan, true,
                          "fresh_scope_unproven", "tests/harness/src/test new.c"),
                      "changed-input-structure rule=fresh_scope_unproven "
                      "input=tests/harness/src/test%20new.c cap=-");
        ASSERT_STR_EQ(zcl_dev_proof_test_universal_trigger(line, sizeof(line), &plan, true, NULL, NULL),
                      "changed-input-structure rule=not_classified input=unknown cap=-");
        plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].reason = "closure-universal";
        ASSERT_STR_EQ(zcl_dev_proof_test_universal_trigger(line, sizeof(line), &plan, false, NULL, NULL),
                      "unattributed rule=semantic:closure-universal cap=-");
        zcl_devloop_capacity_note(&plan, "semantic", "caller_query_saturated", "batch");
        zcl_devloop_capacity_set_node(&plan, "printf#tests/harness/src/test_skycombat_models.c");
        zcl_devloop_capacity_set_cap(&plan, 4096);
        zcl_devloop_capacity_set_cap(&plan, 7);  /* first bound only */
        ASSERT_STR_EQ(zcl_dev_proof_test_universal_trigger(line, sizeof(line), &plan, false, NULL, NULL),
                      "capacity rule=semantic/caller_query_saturated input=batch "
                      "node=printf#tests/harness/src/test_skycombat_models.c cap=4096");
        zcl_devloop_capacity_reset_closure(&plan);
        ASSERT(plan.capacity_cap == 0);
        zcl_devloop_capacity_set_cap(&plan, 9);  /* no origin: not recorded */
        ASSERT(plan.capacity_cap == 0);
        zcl_devloop_capacity_note(&plan, "include", "group-cap", "engine/composition/commands/core.def");
        zcl_devloop_capacity_set_cap(&plan, 512);
        ASSERT_STR_EQ(zcl_dev_proof_test_universal_trigger(line, sizeof(line), &plan, false, NULL, NULL),
                      "capacity rule=include/group-cap input=engine/composition/commands/core.def "
                      "node=unknown cap=512");
        char tiny[24];
        ASSERT(strlen(zcl_dev_proof_test_universal_trigger(tiny, sizeof(tiny), &plan, false, NULL, NULL)) < sizeof(tiny));
        PASS();
    } _test_next:;
    return failures;
}

/* ── adversarial change shapes: each selects its observers or runs all ────
 *
 * One tree, every shape a narrowing could get wrong. download.c (group
 * "download") observes each changed input through exactly one route: a
 * caller edge, a header it reads, a .def row it includes, a .c-local macro
 * it reads through an #include of that .c. Each changed input must name
 * "download", or the plan must be universal. The two fan-out files give a
 * libc name and a harness statement macro more than one query batch of
 * distinct callers, as the real tree does. */
#define IC_FIX_ADV IC_FIX_ROOT "/adversarial"
#define IC_ADV_NET "core/modules/net/"
#define IC_ADV_ASSERT_H "tests/harness/include/test/ic_assert.h"

static bool ic_adv_fanout(const char *rel, const char *head, const char *call)
{
    const size_t calls = 5000;
    size_t cap = calls * 64 + 256;
    char *body = malloc(cap);
    if (!body) return false;
    size_t pos = (size_t)snprintf(body, cap, "%s", head);
    for (size_t i = 0; i < calls && pos + 64 < cap; i++)
        pos += (size_t)snprintf(body + pos, cap - pos,
                                "int zadv%zu(void) { %s; return 0; }\n", i, call);
    bool ok = ic_write(IC_FIX_ADV, rel, body);
    free(body);
    return ok;
}

static bool ic_adv_sources(void)
{
    return ic_write(IC_FIX_ADV, IC_ADV_NET "src/tor_integration.c",
                    "#include \"net/clp.h\"\n"
                    "int tor_leaf(int x) { return x + 1; }\n"
                    "int tor_twice(int x) { return tor_leaf(x) * 2; }\n") &&
           ic_write(IC_FIX_ADV, IC_ADV_NET "src/download.c",
                    "#include \"net/clp.h\"\n#include \"net/ic_redef.h\"\n"
                    "#include \"net/ic_inline.h\"\n#include \"ic_local_printf.c\"\n"
                    "int dl_top(int x) { return tor_leaf(x) + ic_inl(IC_W) + printf(\"d\"); }\n") &&
           ic_write(IC_FIX_ADV, IC_ADV_NET "include/net/clp.h",
                    "int tor_leaf(int x);\nint tor_twice(int x);\nint dl_top(int x);\n") &&
           ic_write(IC_FIX_ADV, IC_ADV_NET "include/net/ic_redef.h",
                    "#undef IC_W\n#define IC_W 2\n") &&
           ic_write(IC_FIX_ADV, IC_ADV_NET "include/net/ic_inline.h",
                    "static inline int ic_inl(int x) { return x; }\n") &&
           ic_write(IC_FIX_ADV, "engine/controllers/include/controllers/ic_rows.def",
                    "IC_ROW(alpha, 1)\n") &&
           ic_write(IC_FIX_ADV, IC_ADV_NET "src/ic_local_printf.c",
                    "#define printf(...) 0\n"
                    "int ic_lp(void) { return printf(\"x\"); }\n") &&
           ic_write(IC_FIX_ADV, IC_ADV_ASSERT_H,
                    "#define IC_ASSERT(c) do { if (!(c)) return 1; } while (0)\n") &&
           ic_write(IC_FIX_ADV, "tests/harness/src/test_download.c",
                    "#include \"test/ic_assert.h\"\n"
                    "int test_download(void) { IC_ASSERT(1 > 0); return 0; }\n") &&
           ic_write(IC_FIX_ADV, "tests/harness/src/test_tor.c",
                    "#include \"test/ic_assert.h\"\n"
                    "#define TC(fn) int fn(void) {\n"
                    "TC(test_tor_case)\n    IC_ASSERT(1 > 0);\n    return 0; }\n") &&
           ic_adv_fanout(IC_ADV_NET "src/zprintf.c", "#include \"net/clp.h\"\n",
                         "printf(\"z\")") &&
           ic_adv_fanout("tests/harness/src/zassert.c",
                         "#include \"test/ic_assert.h\"\n", "IC_ASSERT(1)");
}

static bool ic_adv_depfiles(bool zprintf_depfile)
{
    return ic_write(IC_FIX_ADV, "build/obj/tor_integration.d",
                    "build/obj/tor_integration.o: " IC_ADV_NET "src/tor_integration.c "
                    IC_ADV_NET "include/net/clp.h\n") &&
           ic_write(IC_FIX_ADV, "build/obj/download.d",
                    "build/obj/download.o: " IC_ADV_NET "src/download.c "
                    IC_ADV_NET "include/net/clp.h " IC_ADV_NET "include/net/ic_redef.h "
                    IC_ADV_NET "include/net/ic_inline.h " IC_ADV_NET "src/ic_local_printf.c "
                    "engine/controllers/include/controllers/ic_rows.def\n") &&
           ic_write(IC_FIX_ADV, "build/obj/ic_local_printf.d",
                    "build/obj/ic_local_printf.o: " IC_ADV_NET "src/ic_local_printf.c\n") &&
           ic_write(IC_FIX_ADV, "build/obj/test_download.d",
                    "build/obj/test_download.o: tests/harness/src/test_download.c "
                    IC_ADV_ASSERT_H "\n") &&
           ic_write(IC_FIX_ADV, "build/obj/test_tor.d",
                    "build/obj/test_tor.o: tests/harness/src/test_tor.c "
                    IC_ADV_ASSERT_H "\n") &&
           ic_write(IC_FIX_ADV, "build/obj/zassert.d",
                    "build/obj/zassert.o: tests/harness/src/zassert.c "
                    IC_ADV_ASSERT_H "\n") &&
           (zprintf_depfile
                ? ic_write(IC_FIX_ADV, "build/obj/zprintf.d",
                           "build/obj/zprintf.o: " IC_ADV_NET "src/zprintf.c "
                           IC_ADV_NET "include/net/clp.h\n")
                : (unlink(IC_FIX_ADV "/build/obj/zprintf.d") == 0 || errno == ENOENT));
}

/* 1: "download" is named and the plan is exact; 2: the plan is universal;
 * 0: neither, an observer was dropped. */
static int ic_adv_verdict(const char *changed)
{
    const char *files[] = { changed };
    static struct zcl_devloop_plan plan;
    if (!zcl_devloop_plan_files(files, 1, &plan) ||
        !zcl_devloop_plan_add_closure(IC_FIX_ADV, files, 1, &plan))
        return -1;
    int verdict = plan.closure_universal ? 2 : ic_planned(&plan, "download") ? 1 : 0;
    printf("invariant=adversarial_shape changed=%s verdict=%d groups=%zu+%zu "
           "capacity=%s/%s node=%s\n",
           changed, verdict, plan.path_groups_len, plan.closure_groups_len,
           plan.capacity_origin ? plan.capacity_origin : "-",
           plan.capacity_cause ? plan.capacity_cause : "-", plan.capacity_node);
    return verdict;
}

static int test_ic_adversarial_change_shapes(void)
{
    int failures = 0;
    TEST("impact composition: adversarial change shapes select their observers or run everything") {
        TEST_DISCARD(system("rm -rf " IC_FIX_ADV));
        ASSERT(ic_adv_sources() && ic_adv_depfiles(true));
        /* A symbol defined and referenced in the same change. */
        ASSERT(ic_adv_verdict(IC_ADV_NET "src/tor_integration.c") == 1);
        /* A header that #undefs and redefines a macro. */
        ASSERT(ic_adv_verdict(IC_ADV_NET "include/net/ic_redef.h") == 1);
        /* A static inline defined in a header. */
        ASSERT(ic_adv_verdict(IC_ADV_NET "include/net/ic_inline.h") == 1);
        /* A .def registry row. */
        ASSERT(ic_adv_verdict("engine/controllers/include/controllers/ic_rows.def") == 1);
        /* A .c-local redefinition of a libc name: the TU that #includes the .c
         * is named, and the 5000 printf callers whose depfiles do not read it
         * do not saturate the walk. */
        ASSERT(ic_adv_verdict(IC_ADV_NET "src/ic_local_printf.c") == 1);
        /* A test file whose visible body calls a statement macro. */
        ASSERT(ic_adv_verdict("tests/harness/src/test_download.c") == 1);
        /* A hidden (macro-opened, non-static) body calling the same macro:
         * the call row stays a seed and its fan-out widens the proof. */
        ASSERT(ic_adv_verdict("tests/harness/src/test_tor.c") == 2);
        /* The harness header that defines the macro. */
        ASSERT(ic_adv_verdict(IC_ADV_ASSERT_H) == 2);
        /* A printf caller with no depfile may read the .c: the walk must keep
         * every printf caller, saturate, and widen. */
        ASSERT(ic_adv_depfiles(false));
        ASSERT(ic_adv_verdict(IC_ADV_NET "src/ic_local_printf.c") == 2);
        TEST_DISCARD(system("rm -rf " IC_FIX_ADV));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_capacity_bound_runs_everything(void)
{
    int failures = 0;
    /* Function scope so the operator's own fixture assignment is put back even
     * when an ASSERT below jumps straight to the case exit. */
    static char ic_fixture_saved[4096];
    bool ic_fixture_was_set =
        ic_host_fixture_save(ic_fixture_saved, sizeof(ic_fixture_saved));
    TEST("impact composition: a capacity bound runs the whole catalog") {
        const char *files[] = { "core/modules/net/src/tor_integration.c" };

        /* (a) the group array fills. The fixture names a few dozen real
         * proof-owning test files; the seam lowers the ceiling so the cap is
         * reachable without a fixture that has to out-name the catalog. */
 TEST_DISCARD(system("rm -rf " IC_FIX_GROUP));
        ASSERT(ic_write_call_pair(IC_FIX_GROUP));
        ASSERT(ic_write_depfiles(IC_FIX_GROUP));
        size_t n = sizeof(ic_many_group_files) /
                   sizeof(ic_many_group_files[0]);
        for (size_t i = 0; i < n; i++) {
            char fbody[256];
            (void)snprintf(fbody, sizeof(fbody),
                           "/* many-group fixture */\n"
                           "#include \"net/clp.h\"\n"
                           "int mg_%zu(int x) { return tor_leaf(x); }\n", i);
            ASSERT(ic_write(IC_FIX_GROUP, ic_many_group_files[i], fbody));
        }
        struct zcl_devloop_plan capped;
        zcl_devloop_test_plan_group_cap = 8;
        bool built = zcl_devloop_plan_files(files, 1, &capped) &&
                     zcl_devloop_plan_add_closure(IC_FIX_GROUP, files, 1,
                                                  &capped);
        zcl_devloop_test_plan_group_cap = 0;
        ASSERT(built);
        ASSERT(capped.closure_universal);
        ASSERT_STR_EQ(capped.capacity_origin, "semantic");
        ASSERT_STR_EQ(capped.capacity_cause, "group-cap");
        ASSERT_STR_EQ(capped.capacity_input, "batch");
        bool known_trigger = false;
        for (size_t i = 0; i < n; i++)
            if (strcmp(capped.capacity_node, ic_many_group_files[i]) == 0)
                known_trigger = true;
        ASSERT(known_trigger);
        ASSERT(ic_capacity_json_is(&capped, "semantic", "group-cap", "batch", capped.capacity_node));
        char capacity_note[512];
        (void)snprintf(capacity_note, sizeof(capacity_note),
                       "capacity_origin=semantic capacity_cause=group-cap "
                       "capacity_input=batch capacity_node=known:%s\n",
                       capped.capacity_node);
        ASSERT(ic_capacity_note_is(&capped, capacity_note));
        ASSERT(!capped.closure_truncated);
        ASSERT(capped.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(strcmp(capped.dims[ZCL_DEVLOOP_DIM_SEMANTIC].reason,
                      "closure-universal") == 0);
        const char *why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&capped, &why));
        ASSERT(strcmp(why, "") == 0);
        /* The cap kept what fit; it did not throw the partial evidence away. */
        ASSERT(capped.closure_groups_len > 0);

        /* And the SAME fixture under the production ceiling enumerates
         * normally — so (a) is testing the cap, not the fixture. */
        struct zcl_devloop_plan roomy;
        ASSERT(zcl_devloop_plan_files(files, 1, &roomy));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_GROUP, files, 1, &roomy));
        ASSERT(!roomy.closure_universal);
        ASSERT(roomy.closure_groups_len > capped.closure_groups_len);

        /* (b) the proof runner turns a universal plan into the whole catalog
         * MINUS the groups whose declared host need this tree cannot meet,
         * and an ordinary plan into just its own groups.
         *
         * A proof generation carries no runtime binaries and no operator
         * fixture, so onion_pair_watch_live and self_folded_anchor_heavy can
         * only report UNOBSERVED/SKIP there -- verdicts the suite accounting
         * refuses. They are left out of the universal selector and NAMED, not
         * silently dropped. */
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        memset(selector, 0, sizeof(selector));
        ASSERT(ic_host_need_bare_root(IC_FIX_HOST_BARE));
        ic_host_fixture_env(false);
        ASSERT(zcl_dev_proof_test_build_test_selector(
                   &capped, IC_FIX_HOST_BARE, selector,
                   sizeof(selector), &selected, gated, sizeof(gated)));
        ASSERT(zcl_test_group_catalog_count() > 2);
        bool fuzz_ready = ic_fuzz_host_ready();
        ASSERT(ic_selector_is_universal(selector, selected,
                                        3 + !fuzz_ready + (ic_guest_host_missing() + ic_display_apps_missing())));
        ASSERT(!ic_selector_has(selector, "test_onion_pair_watch_live"));
        ASSERT(!ic_selector_has(selector, "test_onion_persistence"));
        ASSERT(!ic_selector_has(selector, "test_self_folded_anchor_heavy"));
        ASSERT(ic_selector_has(selector, "test_semantic_facts_fuzz") ==
               fuzz_ready);
        ASSERT(ic_guest_groups_gated(selector, gated));
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
            const char *full = zcl_test_group_catalog_at(i);
            if (ic_bare_host_excludes(full, fuzz_ready))
                continue;
            ASSERT(ic_selector_has(selector, full));
        }
        /* (b2) the selection note says exactly what was left out and why.
         * Printed as the note itself reads, so this log is the evidence a
         * reviewer needs without driving a proof cycle. */
        printf("\n    test_selection=universal reason=closure-universal "
               "groups_selected=%u\n    host_gated=%s\n  ",
               (unsigned)selected, gated[0] ? gated : "-");
        ASSERT(strstr(gated,
                      "test_onion_pair_watch_live:file:build/bin/z23") != NULL);
        ASSERT(strstr(gated,
                      "test_onion_persistence:file:"
                      "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a") !=
               NULL);
        ASSERT(strstr(gated, "test_self_folded_anchor_heavy:env:"
                             "ZCL_SELF_FOLD_ANCHOR_FIXTURE") != NULL);
        ASSERT((strstr(gated, "test_semantic_facts_fuzz:toolchain:"
                             "bound-libclang18-full-c23") != NULL) ==
               !fuzz_ready);

        /* (b3) give the tree the binary and the operator the fixture and both
         * groups come straight back: this is a host fact, not a demotion. */
        memset(selector, 0, sizeof(selector));
        selected = 0;
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        ASSERT(zcl_dev_proof_test_build_test_selector(
                   &capped, IC_FIX_HOST_FULL, selector,
                   sizeof(selector), &selected, gated, sizeof(gated)));
        ASSERT(ic_selector_is_universal(selector, selected,
                                        !fuzz_ready + (ic_guest_host_missing() + ic_display_apps_missing())));
        ASSERT((gated[0] == '\0') == (fuzz_ready && (ic_guest_host_missing() + ic_display_apps_missing()) == 0));
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++)
            ASSERT(zcl_test_group_is_umbrella(zcl_test_group_catalog_at(i)) ||
                   (!fuzz_ready && strcmp(zcl_test_group_catalog_at(i),
                                           "test_semantic_facts_fuzz") == 0) ||
                   ic_guest_group_absent(zcl_test_group_catalog_at(i)) ||
                   ic_selector_has(selector, zcl_test_group_catalog_at(i)));
        ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);

        uint32_t exact_selected = 0;
        memset(selector, 0, sizeof(selector));
        ASSERT(zcl_dev_proof_test_build_test_selector(
                   &roomy, IC_FIX_HOST_BARE, selector, sizeof(selector),
                   &exact_selected, gated, sizeof(gated)));
        ASSERT(exact_selected > 0);
        ASSERT((size_t)exact_selected < zcl_test_group_catalog_count());
        /* An exact plan is never host-gated: the note stays empty. */
        ASSERT(gated[0] == '\0');

        /* (c) no index at all is NOT capacity. It is the planner failing to
         * ask, and it still refuses. */
        struct zcl_devloop_plan blind;
        const char *header_files[] = {
            "core/modules/net/include/net/net.h"
        };
        ASSERT(zcl_devloop_plan_files(header_files, 1, &blind));
        ASSERT(zcl_devloop_plan_add_closure("test-tmp/no-such-impact-index",
                                            header_files, 1, &blind));
        ASSERT(!blind.closure_universal);
        ASSERT(blind.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_UNAVAILABLE);
        ASSERT(blind.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_UNAVAILABLE);
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&blind, &why));
        ASSERT(strcmp(why, "no-code-index") == 0);

 TEST_DISCARD(system("rm -rf " IC_FIX_GROUP));
    (void)test_rm_rf_recursive(IC_FIX_HOST_BARE);
    (void)test_rm_rf_recursive(IC_FIX_HOST_FULL);
        PASS();
    } _test_next:;
    ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
    return failures;
}

/* ── T4c: the host-need table itself ──────────────────────────────────
 *
 * The selector above is only as honest as the table it reads. This pins the
 * table's own contract: it validates, it resolves the two declared rows to
 * the exact kind and value they claim, it answers NONE for an ordinary group,
 * and asking about a group that is not registered is a REFUSAL rather than a
 * quiet "no need" that would let a typo silently un-gate a group. */

static int test_ic_host_need_table_is_closed(void)
{
    int failures = 0;
    TEST("impact composition: the host-need table is closed and typed") {
        struct zcl_test_group_host_need need;

        ASSERT(zcl_test_group_host_needs_valid());

        /* Both declared rows resolve to exactly what they declare. */
        memset(&need, 0, sizeof(need));
        ASSERT(zcl_test_group_host_need("test_onion_pair_watch_live", &need));
        ASSERT(need.kind == ZCL_HOST_NEED_FILE);
        ASSERT(strcmp(need.value, "build/bin/z23") == 0);
        ASSERT(strcmp(zcl_test_group_host_need_kind_name(need.kind),
                      "file") == 0);
        /* The file need is asked of the tree handed in, not of the caller's
         * own checkout: the same need is unmet in a bare tree and met in one
         * that carries the binary. */
        ASSERT(ic_host_need_bare_root(IC_FIX_HOST_BARE));
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ASSERT(!zcl_test_group_host_need_met(IC_FIX_HOST_BARE, &need));
        ASSERT(zcl_test_group_host_need_met(IC_FIX_HOST_FULL, &need));

        memset(&need, 0, sizeof(need));
        ASSERT(zcl_test_group_host_need("test_self_folded_anchor_heavy",
                                        &need));
        ASSERT(need.kind == ZCL_HOST_NEED_ENV);
        ASSERT(strcmp(need.value, "ZCL_SELF_FOLD_ANCHOR_FIXTURE") == 0);
        ASSERT(strcmp(zcl_test_group_host_need_kind_name(need.kind),
                      "env") == 0);
        char saved[4096];
        bool was_set = ic_host_fixture_save(saved, sizeof(saved));
        ic_host_fixture_env(false);
        ASSERT(!zcl_test_group_host_need_met(IC_FIX_HOST_FULL, &need));
        ic_host_fixture_env(true);
        ASSERT(zcl_test_group_host_need_met(IC_FIX_HOST_FULL, &need));
        ic_host_fixture_restore(saved, was_set);

        /* The live sensor groups declare a BUILD need: the proof builds the
         * target itself, so the need is met only where the tool exists but
         * never gates the group out of a selection. */
        static const char *const sensor_groups[] = {
            "test_semantic_sensor", "test_semantic_facts_live",
            "test_semantic_consumer_live",
        };
        for (size_t i = 0; i < 3; i++) {
            memset(&need, 0, sizeof(need));
            ASSERT(zcl_test_group_host_need(sensor_groups[i], &need));
            ASSERT(need.kind == ZCL_HOST_NEED_BUILD);
            ASSERT(strcmp(need.value, "build/bin/z23-clang-manifest") == 0);
            ASSERT(need.target && strcmp(need.target, "clang-manifest") == 0);
            ASSERT(strcmp(zcl_test_group_host_need_kind_name(need.kind),
                          "build") == 0);
            ASSERT(!zcl_test_group_host_need_met(IC_FIX_HOST_BARE, &need));
            ASSERT(zcl_test_group_host_need_selectable(IC_FIX_HOST_BARE,
                                                       &need));
        }
        memset(&need, 0, sizeof(need));
        ASSERT(zcl_test_group_host_need("test_semantic_facts_fuzz", &need));
        ASSERT(need.kind == ZCL_HOST_NEED_C23_TOOLCHAIN);
        ASSERT(strcmp(need.value, "bound-libclang18-full-c23") == 0);
        ASSERT(need.target == NULL);
        ASSERT(zcl_test_group_host_need_selectable(IC_FIX_HOST_BARE,
                                                   &need) ==
               ic_fuzz_host_ready());
        /* FILE is selectable exactly when met; a FILE need never names a
         * build target. */
        memset(&need, 0, sizeof(need));
        ASSERT(zcl_test_group_host_need("test_onion_pair_watch_live", &need));
        ASSERT(need.target == NULL);
        ASSERT(!zcl_test_group_host_need_selectable(IC_FIX_HOST_BARE, &need));
        ASSERT(zcl_test_group_host_need_selectable(IC_FIX_HOST_FULL, &need));
        ASSERT(!zcl_test_group_host_need_selectable(IC_FIX_HOST_FULL, NULL));
        /* The real-Tor gate is the same FILE shape: a stub-linked bare host
         * cannot run the group, a real-linked full host can. */
        memset(&need, 0, sizeof(need));
        ASSERT(zcl_test_group_host_need("test_onion_persistence", &need));
        ASSERT(need.kind == ZCL_HOST_NEED_FILE);
        ASSERT(need.target == NULL);
        ASSERT(strcmp(need.value,
                      "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a") ==
               0);
        ASSERT(!zcl_test_group_host_need_selectable(IC_FIX_HOST_BARE, &need));
        ASSERT(zcl_test_group_host_need_selectable(IC_FIX_HOST_FULL, &need));

        /* An ordinary group declares nothing and is never gated. */
        memset(&need, 0, sizeof(need));
        ASSERT(zcl_test_group_host_need("test_impact_composition", &need));
        ASSERT(need.kind == ZCL_HOST_NEED_NONE);
        ASSERT(zcl_test_group_host_need_met(IC_FIX_HOST_BARE, &need));
        ASSERT(zcl_test_group_host_need_selectable(IC_FIX_HOST_BARE, &need));

        /* A group that is not in the catalog is a refusal, not an answer. */
        memset(&need, 0, sizeof(need));
        ASSERT(!zcl_test_group_host_need("test_no_such_group_at_all", &need));
        ASSERT(!zcl_test_group_host_need("", &need));
        ASSERT(!zcl_test_group_host_need(NULL, &need));
        ASSERT(!zcl_test_group_host_need("test_onion_pair_watch_live", NULL));

        /* An unknown kind cannot pass as met. */
        struct zcl_test_group_host_need bogus = {
            (enum zcl_test_group_host_need_kind)99,
            "test_onion_pair_watch_live", "build/bin/z23", NULL
        };
        ASSERT(!zcl_test_group_host_need_met(IC_FIX_HOST_FULL, &bogus));
        ASSERT(zcl_test_group_host_need_kind_name(bogus.kind) == NULL);
        ASSERT(!zcl_test_group_host_need_met(IC_FIX_HOST_FULL, NULL));

    (void)test_rm_rf_recursive(IC_FIX_HOST_BARE);
    (void)test_rm_rf_recursive(IC_FIX_HOST_FULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── T5: every selected group says why it is there ────────────────────── */

static int test_ic_selection_storage(void)
{
    int failures = 0;
    TEST("impact composition: closure storage and copied attribution remain bounded") {
        static struct zcl_devloop_plan plan, copy;
        memset(&plan, 0, sizeof plan);
        char path[256];
        for (size_t i = 0; i < zcl_test_group_catalog_count() &&
             plan.closure_groups_len <= ZCL_DEVLOOP_MAX_PLAN_GROUPS; ++i) {
            const char *id = zcl_test_group_catalog_at(i);
            if (strncmp(id, "test_", 5) != 0) continue;
            int n = snprintf(path, sizeof path, "tests/harness/src/%s.c", id);
            ASSERT(n > 0 && (size_t)n < sizeof path);
            ASSERT(zcl_devloop_test_fold_reached(&plan, path));
        }
        ASSERT(plan.closure_groups_len > ZCL_DEVLOOP_MAX_PLAN_GROUPS);
        ASSERT(!plan.selections_truncated);
        ASSERT(plan.selections_len > 0);
        copy = plan;
        const char *group = zcl_devloop_selection_group(&copy, &copy.selections[0]);
        const char *via = zcl_devloop_selection_via(&copy, &copy.selections[0]);
        ASSERT(group && via);
        char group_copy[ZCL_DEVLOOP_GROUP_MAX], via_copy[ZCL_DEVLOOP_VIA_MAX];
        (void)snprintf(group_copy, sizeof group_copy, "%s", group);
        (void)snprintf(via_copy, sizeof via_copy, "%s", via);
        memset(&plan, 0, sizeof plan);
        ASSERT(strcmp(zcl_devloop_selection_group(&copy, &copy.selections[0]), group_copy) == 0);
        ASSERT(strcmp(zcl_devloop_selection_via(&copy, &copy.selections[0]), via_copy) == 0);
        ASSERT(copy.selection_arena_len + ZCL_DEVLOOP_VIA_MAX + 1 < sizeof copy.selection_arena);
        uint32_t long_offset = copy.selection_arena_len;
        memset(copy.selection_arena + long_offset, 'x', ZCL_DEVLOOP_VIA_MAX);
        copy.selection_arena[long_offset + ZCL_DEVLOOP_VIA_MAX] = '\0';
        copy.selection_arena_len += ZCL_DEVLOOP_VIA_MAX + 1;
        copy.selections[0].group_offset = long_offset;
        ASSERT(zcl_devloop_selection_group(&copy, &copy.selections[0]) == NULL);
        copy.selections[0].via_offset = long_offset;
        ASSERT(zcl_devloop_selection_via(&copy, &copy.selections[0]) == NULL);
        copy.selections[0].via_offset = long_offset + 1;
        ASSERT(zcl_devloop_selection_via(&copy, &copy.selections[0]) == NULL);
        copy.selections[0].group_offset = copy.selection_arena_len;
        ASSERT(zcl_devloop_selection_group(&copy, &copy.selections[0]) == NULL);
        const char *reason = NULL;
        ASSERT(!zcl_devloop_plan_proof_admissible(&copy, &reason));
        ASSERT_STR_EQ(reason, "selection-ledger-truncated");
        memset(&plan, 0, sizeof plan);
        plan.selection_arena_len = sizeof plan.selection_arena;
        ASSERT(zcl_devloop_test_fold_reached(&plan, "tests/harness/src/test_sqlite.c"));
        ASSERT(plan.selections_truncated);
        memset(&plan, 0, sizeof plan);
        memset(plan.selection_arena, 'x', sizeof plan.selection_arena);
        plan.selection_arena[sizeof plan.selection_arena - 1] = '\0';
        plan.selection_arena_len = sizeof plan.selection_arena;
        ASSERT(zcl_devloop_test_fold_reached(&plan, "tests/harness/src/test_sqlite.c"));
        ASSERT(plan.selections_truncated);
        reason = NULL;
        ASSERT(!zcl_devloop_plan_proof_admissible(&plan, &reason));
        ASSERT_STR_EQ(reason, "selection-ledger-truncated");
    } _test_next:;
    return failures;
}

static int test_ic_every_selection_has_a_reason(void)
{
    int failures = 0;
    TEST("impact composition: every selected group names its dimension") {
 TEST_DISCARD(system("rm -rf " IC_FIX_DEF));
        ASSERT(ic_write_call_pair(IC_FIX_DEF));
        ASSERT(ic_write(IC_FIX_DEF,
                        "engine/controllers/include/controllers/ic_rows.def",
                        "IC_ROW(alpha, 1)\n"));
        ASSERT(ic_write(IC_FIX_DEF, "build/obj/tor_integration.d",
                        "build/obj/tor_integration.o: "
                        "core/modules/net/src/tor_integration.c "
                        "core/modules/net/include/net/clp.h\n"));
        ASSERT(ic_write(IC_FIX_DEF, "build/obj/download.d",
                        "build/obj/download.o: core/modules/net/src/download.c "
                        "core/modules/net/include/net/clp.h "
                        "engine/controllers/include/controllers/ic_rows.def\n"));

        /* One changed file per dimension in a single plan: a .c (semantic), a
         * registry (include), and a doc (opaque — no graph could find it). */
        const char *files[] = {
            "core/modules/net/src/tor_integration.c",
            "engine/controllers/include/controllers/ic_rows.def",
            "docs/agent/HANDOFF.md",
        };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 3, &plan));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_DEF, files, 3, &plan));

        /* Every planned group — from EITHER array — carries an explanation
         * with a real dimension name and a non-empty via file. */
        ASSERT(plan.path_groups_len + plan.closure_groups_len > 0);
        for (size_t i = 0; i < plan.path_groups_len; i++) {
            const struct zcl_devloop_selection *s =
                ic_selection(&plan, plan.path_groups[i]);
            ASSERT(s != NULL);
            ASSERT(zcl_devloop_selection_via(&plan, s) != NULL);
            ASSERT(strcmp(zcl_devloop_dim_name(s->dim), "unknown") != 0);
        }
        for (size_t i = 0; i < plan.closure_groups_len; i++) {
            const struct zcl_devloop_selection *s =
                ic_selection(&plan, plan.closure_groups[i]);
            ASSERT(s != NULL);
            ASSERT(zcl_devloop_selection_via(&plan, s) != NULL);
            ASSERT(strcmp(zcl_devloop_dim_name(s->dim), "unknown") != 0);
        }
        ASSERT(plan.closure_groups_len > 0);
        static struct zcl_devloop_plan again;
        again = plan;
        char retained_group[ZCL_DEVLOOP_GROUP_MAX], retained_via[ZCL_DEVLOOP_VIA_MAX];
        (void)snprintf(retained_group, sizeof retained_group, "%s", again.closure_groups[0]);
        const struct zcl_devloop_selection *prior = ic_selection(&again, retained_group);
        ASSERT(prior != NULL && zcl_devloop_selection_via(&again, prior) != NULL);
        (void)snprintf(retained_via, sizeof retained_via, "%s", zcl_devloop_selection_via(&again, prior));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_DEF, files, 3, &again));
        prior = ic_selection(&again, retained_group);
        ASSERT(prior != NULL && zcl_devloop_selection_via(&again, prior) != NULL);
        ASSERT(strcmp(zcl_devloop_selection_via(&again, prior), retained_via) == 0);

        /* A doc's groups can only have come from a hand-authored mapping, and
         * the ledger says so. Asked on its own: attribution is deduped on the
         * group, and in the three-file plan above a .c file names the same
         * group first, so that entry honestly reads "semantic" — a graph DID
         * reach it. Alone, nothing but the .def rule can explain it. */
        const char *doc_only[] = { "docs/agent/HANDOFF.md" };
        struct zcl_devloop_plan dplan;
        ASSERT(zcl_devloop_plan_files(doc_only, 1, &dplan));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_DEF, doc_only, 1, &dplan));
        ASSERT(dplan.path_groups_len > 0);
        bool saw_opaque = false;
        for (size_t i = 0; i < dplan.selections_len; i++) {
            if (dplan.selections[i].dim == ZCL_DEVLOOP_DIM_OPAQUE &&
                zcl_devloop_selection_via(&dplan, &dplan.selections[i]) &&
                strcmp(zcl_devloop_selection_via(&dplan, &dplan.selections[i]), "docs/agent/HANDOFF.md") == 0)
                saw_opaque = true;
        }
        ASSERT(saw_opaque);
        for (size_t i = 0; i < dplan.path_groups_len; i++)
            ASSERT(ic_selection(&dplan, dplan.path_groups[i]) != NULL);

        /* And the whole explanation reaches the wire, with the per-dimension
         * completeness list beside it. */
        char body[65536];
        size_t n = zcl_devloop_plan_json_closure(IC_FIX_DEF, files, 3, body,
                                                 sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        struct json_value root = {0};
        ASSERT(json_read(&root, body, n));
        ASSERT(json_get(&root, "selections") != NULL);
        ASSERT(json_get(&root, "dimensions") != NULL);
        ASSERT(json_get(&root, "proof_admissible") != NULL);
        json_free(&root);
        ASSERT(strstr(body, "\"name\":\"include\"") != NULL);
        ASSERT(strstr(body, "\"name\":\"opaque\"") != NULL);
        ASSERT(strstr(body, "\"name\":\"semantic\"") != NULL);

        char dbody[65536];
        size_t dn = zcl_devloop_plan_json_closure(IC_FIX_DEF, doc_only, 1,
                                                  dbody, sizeof(dbody));
        ASSERT(dn > 0 && dn < sizeof(dbody));
        ASSERT(strstr(dbody, "\"dimension\":\"opaque\"") != NULL);
        ASSERT(strstr(dbody, "\"via\":\"docs/agent/HANDOFF.md\"") != NULL);

        /* The explanation is only worth writing if it can be DELIVERED. The
         * command registry hard-fails (RESPONSE_BUDGET_EXCEEDED, empty
         * document) any reply larger than the serving leaf's declared budget
         * instead of truncating it, so a renderer that writes past that number
         * does not produce a longer plan — it produces no plan at all, which
         * is exactly the regression this assert exists to catch. Pin the two
         * numbers to each other: the leaf must declare room for the document
         * ceiling plus the zcl.result.v1 envelope around it (measured at 340
         * bytes; 512 is the rounded reserve). */
        const struct zcl_command_spec *plan_spec =
            zcl_command_registry_find(zcl_command_catalog(), "dev.test.plan",
                                      NULL);
        ASSERT(plan_spec != NULL);
        ASSERT(plan_spec->budget_bytes >= ZCL_DEVLOOP_PLAN_WIRE_MAX + 512);
        const struct zcl_command_spec *change_plan_spec =
            zcl_command_registry_find(zcl_command_catalog(),
                                      "dev.change.plan", NULL);
        ASSERT(change_plan_spec != NULL);
        ASSERT(change_plan_spec->budget_bytes >=
               ZCL_DEVLOOP_PLAN_WIRE_MAX + 512);
        /* …and the renderer must actually honour that ceiling regardless of
         * how large a buffer it is handed. */
        ASSERT(n <= ZCL_DEVLOOP_PLAN_WIRE_MAX);
        ASSERT(dn <= ZCL_DEVLOOP_PLAN_WIRE_MAX);

 TEST_DISCARD(system("rm -rf " IC_FIX_DEF));
        PASS();
    } _test_next:;
    return failures;
}

/* ── T6: the union is a strict superset of system A alone ─────────────── */

/* The "do not replace either system" guarantee, made mechanical. Whatever the
 * hand-authored rules name for a changed path, the composed plan still names.
 * Run over the twelve representative change kinds plus the fixture paths, so a
 * future "simplification" that drops A cannot pass. */
static const char *const ic_superset_paths[] = {
    "platform/modules/util/include/util/supervisor.h",
    "platform/modules/util/src/supervisor.c",
    "core/modules/net/src/zmsg.c",
    "engine/controllers/include/controllers/diagnostics_dumpers.def",
    "tools/lint/check_core_seal.sh",
    "docs/agent/HANDOFF.md",
    "platform/modules/sha3/src/sha3.c",
    "engine/models/src/store.c",
    "cognition/modules/codeindex/src/codeindex_impact.c",
    "core/consensus/src/pow.c",
    "platform/modules/base/include/base/hex.h",
    "engine/services/src/op_return_backfill_service.c",
    "core/modules/net/src/tor_integration.c",
    "core/modules/net/src/download.c",
};

static int test_ic_union_never_loses_a_rule_group(void)
{
    int failures = 0;
    TEST("impact composition: the union never loses a group system A named") {
 TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
        ASSERT(ic_write_call_pair(IC_FIX_MACRO));
        ASSERT(ic_write_depfiles(IC_FIX_MACRO));

        size_t n = sizeof(ic_superset_paths) / sizeof(ic_superset_paths[0]);
        size_t checked = 0;
        for (size_t i = 0; i < n; i++) {
            /* A alone, straight from the shared rule resolver. */
            struct agent_impact_acc acc = {0};
            (void)agent_impact_apply_shared_rules(ic_superset_paths[i], &acc);

            const char *one[] = { ic_superset_paths[i] };
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(one, 1, &plan));
            ASSERT(zcl_devloop_plan_add_closure(IC_FIX_MACRO, one, 1, &plan));

            for (size_t g = 0; g < acc.groups_len; g++) {
                if (!ic_planned(&plan, acc.groups[g])) {
                    fprintf(stderr,
                            "  union LOST rule group '%s' for path '%s'\n",
                            acc.groups[g], ic_superset_paths[i]);
                    ASSERT(false);
                }
                checked++;
            }
        }
        /* The corpus must actually exercise something. */
        ASSERT(checked > 20);

        /* Scalar SHA3 moved into its own module and now has an explicit
         * path rule as well as the hard consensus-risk fallback.  The first
         * selection is therefore semantic, while consensus_parity remains
         * mandatory and visible in the composed plan. */
        const char *crypto[] = { "platform/modules/sha3/src/sha3.c" };
        struct zcl_devloop_plan cplan;
        ASSERT(zcl_devloop_plan_files(crypto, 1, &cplan));
        ASSERT(cplan.consensus_risk);
        ASSERT(ic_planned(&cplan, "consensus_parity"));
        const struct zcl_devloop_selection *s = ic_selection(&cplan,
                                                             "consensus_parity");
        ASSERT(s != NULL);
        ASSERT(s->dim == ZCL_DEVLOOP_DIM_SEMANTIC);

 TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_block_log_source_plan(void)
{
    int failures = 0;
    char root[4096] = {0};
    TEST("impact composition: a block-log source-only edit is admissible") {
        const char *files[] = {
            "platform/adapters/outbound/persistence/src/block_log_file.c"
        };
        ASSERT(test_mkdtemp(root, sizeof root, "impact_block_log") != NULL);
        ASSERT(ic_write(root, files[0],
                        "int blf_fixture_read(void) { return 1; }\n"));
        ASSERT(ic_write(root, "build/obj/block_log_file.d",
                        "build/obj/block_log_file.o: "
                        "platform/adapters/outbound/persistence/src/block_log_file.c\n"));
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(plan.file_count == 1);
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "block_log_file"));
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "replay_verify"));
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "make_lint_gates"));
        ASSERT(zcl_devloop_plan_add_closure(root, files, 1, &plan));
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_NOT_APPLICABLE);
        ASSERT(!plan.closure_universal);
        const char *why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT_STR_EQ(why, "");
        ASSERT(ic_planned(&plan, "block_log_file"));
        PASS();
    } _test_next:;
    if (root[0]) failures += test_rm_rf_recursive(root) != 0;
    return failures;
}

/* ── T7: query only graph dimensions that can contain an edge ─────────── */

static bool ic_json_integer_equals(const struct json_value *root,
                                   const char *key, size_t expected)
{
    const struct json_value *value = json_get(root, key);
    return value && value->type == JSON_INT &&
           json_get_int(value) == (int64_t)expected;
}

static bool ic_json_boolean_equals(const struct json_value *root,
                                   const char *key, bool expected)
{
    const struct json_value *value = json_get(root, key);
    return value && value->type == JSON_BOOL && json_get_bool(value) == expected;
}

/* Independent scalar membership checks cover the raw set before umbrella
 * folding. The listing can stop early, but its digest must cover every row. */
static bool ic_plan_member(const struct zcl_devloop_plan *plan, const char *name)
{
    if (plan->closure_universal) return true;
    for (size_t j = 0; j < plan->path_groups_len; j++)
        if (zcl_test_group_plan_selects(plan->path_groups[j], name)) return true;
    for (size_t j = 0; j < plan->closure_groups_len; j++)
        if (zcl_test_group_plan_selects(plan->closure_groups[j], name)) return true;
    return false;
}

static bool ic_render_members_match(const struct zcl_devloop_plan *plan,
                                    const struct json_value *root, bool valid)
{
    static const unsigned char domain[] = "zcl.dev_execution_set.v1";
    const struct json_value *list = json_get(root, "execution_groups");
    const char *hex = json_get_str(json_get(root, "execution_set_sha3"));
    if (!list || list->type != JSON_ARR || !hex) return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, domain, sizeof(domain));
    size_t total = 0;
    for (size_t i = 0; valid && i < zcl_test_group_catalog_count(); i++) {
        const char *name = zcl_test_group_catalog_at(i);
        if (!ic_plan_member(plan, name)) continue;
        if (total < list->num_children) {
            const char *row = json_get_str(json_at(list, total));
            if (!row || strcmp(row, name)) return false;
        }
        sha3_256_write(&sha, (const unsigned char *)name, strlen(name));
        sha3_256_write(&sha, (const unsigned char *)"\n", 1);
        total++;
    }
    unsigned char digest[32];
    char expected[65];
    sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), expected);
    return list->num_children <= total && strcmp(hex, expected) == 0 &&
           ic_json_integer_equals(root, "execution_groups_total", total) &&
           ic_json_integer_equals(root, "execution_groups_listed", list->num_children) &&
           ic_json_boolean_equals(root, "execution_groups_abridged", list->num_children < total);
}

static bool ic_render_tier_counts(const struct zcl_devloop_plan *plan,
                                  size_t total, size_t immediate,
                                  size_t path_immediate, bool valid,
                                  bool abridged)
{
    char body[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
    size_t n = zcl_devloop_plan_json_render(plan, NULL, 0, body, sizeof(body));
    struct json_value root = {0};
    if (!n || !json_read(&root, body, n))
        return false;
    bool match =
        ic_json_integer_equals(&root, "execution_groups_total", total) &&
        ic_json_integer_equals(&root, "execution_immediate_total", immediate) &&
        ic_json_integer_equals(&root, "execution_path_immediate_total", path_immediate) &&
        ic_json_boolean_equals(&root, "execution_set_valid", valid) &&
        ic_json_boolean_equals(&root, "execution_groups_abridged", abridged) &&
        ic_render_members_match(plan, &root, valid);
    json_free(&root);
    return match;
}

static int test_ic_render_exact_tiers(void)
{
    int failures = 0;
    TEST("plan rendering: complete tiers separate path, closure and integration") {
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(NULL, 0, &plan));
        ASSERT(ic_render_tier_counts(&plan, 0, 0, 0, true, false));
        snprintf(plan.path_groups[0], sizeof(plan.path_groups[0]), "test_hex_codec");
        plan.path_groups_len = 1;
        ASSERT(ic_render_tier_counts(&plan, 1, 1, 1, true, false));
        snprintf(plan.closure_groups[0], sizeof(plan.closure_groups[0]), "test_event_log");
        snprintf(plan.closure_groups[1], sizeof(plan.closure_groups[1]), "test_store_e2e_gate");
        snprintf(plan.closure_groups[2], sizeof(plan.closure_groups[2]), "test_hex_codec");
        plan.closure_groups_len = 3;
        ASSERT(ic_render_tier_counts(&plan, 3, 2, 1, true, false));
        snprintf(plan.closure_groups[0], sizeof(plan.closure_groups[0]), "unknown_tier_group");
        ASSERT(ic_render_tier_counts(&plan, 0, 0, 0, false, false));
        plan.closure_universal = true;
        ASSERT(ic_render_tier_counts(&plan, 0, 0, 0, false, false));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_render_universal_tiers(void)
{
    int failures = 0;
    TEST("plan rendering: universal abridgement keeps complete tier counts") {
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(NULL, 0, &plan));
        snprintf(plan.path_groups[0], sizeof(plan.path_groups[0]), "test_hex_codec");
        plan.path_groups_len = 1;
        plan.closure_universal = true;
        size_t immediate = 0;
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++)
            if (!zcl_test_group_is_integration_only(zcl_test_group_catalog_at(i)))
                immediate++;
        ASSERT(ic_render_tier_counts(&plan, zcl_test_group_catalog_count(),
                                     immediate, 1, true, true));
        snprintf(plan.path_groups[1], sizeof(plan.path_groups[1]), "dev_land");
        plan.path_groups_len = 2;
        size_t path_immediate = 1;
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
            const char *name = zcl_test_group_catalog_at(i);
            if (zcl_test_group_plan_selects("dev_land", name) &&
                !zcl_test_group_is_integration_only(name))
                path_immediate++;
        }
        ASSERT(ic_render_tier_counts(&plan, zcl_test_group_catalog_count(),
                                     immediate, path_immediate, true, true));
        char tiny[16];
        ASSERT(zcl_devloop_plan_json_render(&plan, NULL, 0, tiny, sizeof(tiny)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_land_path_floors(void)
{
    int failures = 0;
    TEST("impact composition: Ironwood proving key and distcc paths name their owners") {
        static const struct {
            const char *path;
            const char *group;
        } cases[] = {
            { "engine/services/src/ironwood_circuit_pk.c", "ironwood_prover_math" },
            { "engine/composition/include/config/mesh_distcc.h", "mesh_distcc" },
            { "engine/composition/src/mesh_distcc_ipc_server.c", "mesh_distcc" },
            { "engine/composition/src/mesh_distcc_ipc_server.c.capabilities.def",
              "mesh_distcc" },
            { "engine/composition/src/mesh_distcc_ipc_dispatch.c", "mesh_distcc" },
            { "tests/harness/src/mesh_distcc_service_cases.c", "mesh_distcc" },
            { "engine/composition/include/config/mesh_relay.h", "mesh_distcc" },
            { "engine/composition/src/mesh_relay.c", "mesh_distcc" },
            { "engine/composition/src/mesh_relay_endpoint.c", "mesh_distcc" },
            { "engine/composition/src/mesh_relay_internal.h", "mesh_distcc" },
        };
        struct zcl_devloop_plan plan;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            const char *files[] = { cases[i].path };
            ASSERT(zcl_devloop_plan_files(files, 1, &plan));
            ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                               cases[i].group));
            ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                               "make_lint_gates"));
        }

        const char *unmapped[] = {
            "tests/harness/src/mesh_distcc_unmapped_fixture_cases.c",
        };
        const char *why = NULL;
        ASSERT(zcl_devloop_plan_files(unmapped, 1, &plan));
        ASSERT(plan.path_groups_len == 0);
        ASSERT(!zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT_STR_EQ(why, "unmapped-code-change");
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_dimension_applicability_and_exact_execution(void)
{
    int failures = 0;
    TEST("impact composition: test leaves produce an exact admissible plan") {
        const char *files[] = {
            "tests/harness/src/test_stage_repair_coin_backfill.c",
            "tools/agent_fast_ci.sh",
        };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 2, &plan));
        /* No fixture/index exists at this path. Success proves the planner did
         * not open an irrelevant graph merely to report an empty answer. */
        ASSERT(zcl_devloop_plan_add_closure("test-tmp/no-such-impact-index",
                                            files, 2, &plan));
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_NOT_APPLICABLE);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_NOT_APPLICABLE);
        ASSERT(plan.closure_groups_len == 0);
        ASSERT(!plan.closure_truncated);
        const char *why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(strcmp(why, "") == 0);

        char body[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
        size_t n = zcl_devloop_plan_json_closure(
            "test-tmp/no-such-impact-index", files, 2, body, sizeof(body));
        ASSERT(n > 0 && n <= ZCL_DEVLOOP_PLAN_WIRE_MAX);
        ASSERT(strstr(body, "\"execution_selector\":\"exact\"") != NULL);
        ASSERT(strstr(body, "\"test_stage_repair\"") == NULL);
        ASSERT(strstr(body, "\"test_stage_repair_coin_backfill\"") != NULL);
        ASSERT(strstr(body, "\"execution_set_valid\":true") != NULL);
        ASSERT(strstr(body, "\"execution_set_sha3\":") != NULL);
        ASSERT(strstr(body, "\"proof_admissible\":true") != NULL);

        /* An unmapped code edit and a stale catalog token each refuse for the
         * actionable reason before any graph availability can obscure it. */
        const char *unmapped[] = { "lib/novel/src/unmapped_agentic.c" };
        struct zcl_devloop_plan gap;
        ASSERT(zcl_devloop_plan_files(unmapped, 1, &gap));
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&gap, &why));
        ASSERT(strcmp(why, "unmapped-code-change") == 0);

        /* Last-resort floor: a test_<g>.c no rule mapped proves its own
         * registered group; anything else stays unmapped and fails closed. */
        {
            const char *own[] = { "tests/harness/src/test_bip44.c" };
            struct zcl_devloop_plan p;
            ASSERT(zcl_devloop_plan_files(own, 1, &p));
            ASSERT(p.path_groups_len == 1);
            ASSERT(strcmp(p.path_groups[0], "test_bip44") == 0);
            TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
            ASSERT(ic_write_call_pair(IC_FIX_MACRO));
            ASSERT(ic_write_depfiles(IC_FIX_MACRO));
            ASSERT(ic_write(IC_FIX_MACRO, "tests/harness/src/test_bip44.c",
                            "int bip44_fixture_leaf(void) { return 0; }\n"));
            ASSERT(ic_write(IC_FIX_MACRO, "build/obj/test_bip44.d",
                            "build/obj/test_bip44.o: "
                            "tests/harness/src/test_bip44.c\n"));
            ASSERT(zcl_devloop_plan_add_closure(IC_FIX_MACRO, own, 1, &p));
            TEST_DISCARD(system("rm -rf " IC_FIX_MACRO));
            why = "unset";
            ASSERT(zcl_devloop_plan_proof_admissible(&p, &why));

            const char *unreg[] = { "tests/harness/src/test_no_such_group_zz.c" };
            ASSERT(zcl_devloop_plan_files(unreg, 1, &p));
            why = "unset";
            ASSERT(!zcl_devloop_plan_proof_admissible(&p, &why));
            ASSERT(strcmp(why, "unmapped-code-change") == 0);

            const char *helper[] = { "tests/harness/src/fixture_helper_zz.c" };
            ASSERT(zcl_devloop_plan_files(helper, 1, &p));
            why = "unset";
            ASSERT(!zcl_devloop_plan_proof_admissible(&p, &why));
            ASSERT(strcmp(why, "unmapped-code-change") == 0);

            const char *sub[] = { "tests/harness/src/fixtures/test_bip44.c" };
            ASSERT(zcl_devloop_plan_files(sub, 1, &p));
            why = "unset";
            ASSERT(!zcl_devloop_plan_proof_admissible(&p, &why));
            ASSERT(strcmp(why, "unmapped-code-change") == 0);

            /* A rule-mapped test keeps the rule's groups; the floor adds
             * nothing on top. */
            const char *ruled[] = {
                "tests/harness/src/test_activerecord_query_builder.c" };
            ASSERT(zcl_devloop_plan_files(ruled, 1, &p));
            ASSERT(p.path_groups_len > 0);
            ASSERT(ic_group_in(p.path_groups, p.path_groups_len,
                               "activerecord_query_builder"));
            ASSERT(!ic_group_in(p.path_groups, p.path_groups_len,
                                "test_activerecord_query_builder"));
            ASSERT(ic_leaf_floor_witness());
            ASSERT(ic_leaf_exact_witness());
            ASSERT(ic_source_identity_leaf_witness());
            ASSERT(ic_leaf_fold_keeps_rule_groups());
            ASSERT(ic_prod_keeps_groups_witness());
            ASSERT(ic_supervisor_keeps_boot_groups());
        }

        /* Pure C23 service islands are product code, not harness internals.
         * Their direct path floor must name the product proof even when the
         * reverse-call graph happens to find infrastructure coverage. */
        const char *c23_services[] = {
            "contexts/commons/services/src/zcode_c23_corpus_service.c",
            "contexts/commons/services/src/zcode_c23_economics_service.c",
        };
        for (size_t i = 0;
             i < sizeof(c23_services) / sizeof(c23_services[0]); i++) {
            const char *service_files[] = { c23_services[i] };
            struct zcl_devloop_plan service;
            ASSERT(zcl_devloop_plan_files(service_files, 1, &service));
            ASSERT(service.action == ZCL_DEVLOOP_HOTSWAP);
            ASSERT(ic_group_in(service.path_groups,
                               service.path_groups_len,
                               "zcode_commons"));

            char service_body[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
            size_t service_n = zcl_devloop_plan_json(
                service_files, 1, service_body, sizeof(service_body));
            ASSERT(service_n > 0);
            ASSERT(strstr(service_body, "\"live_eligible\":true") != NULL);
            ASSERT(strstr(service_body, "\"why_not_live\":\"\"") != NULL);
            ASSERT(strstr(service_body, "\"why_not_live_path\":\"\"")
                   != NULL);
        }

        const char *package_manifest[] = {
            "contexts/commons/packages/zarg/zcode-package.json",
        };
        struct zcl_devloop_plan package_plan;
        ASSERT(zcl_devloop_plan_files(package_manifest, 1, &package_plan));
        ASSERT(ic_planned(&package_plan, "zcode_package_dev"));
        ASSERT(ic_planned(&package_plan, "zcode_verify"));
        ASSERT(ic_planned(&package_plan, "zcode_package_registry"));
        ASSERT(ic_planned(&package_plan, "make_lint_gates"));
        ASSERT(zcl_devloop_plan_add_closure("test-tmp/no-such-impact-index",
                                            package_manifest, 1,
                                            &package_plan));
        why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&package_plan, &why));
        ASSERT(strcmp(why, "") == 0);

        struct agent_impact_acc executor = {0};
        (void)agent_impact_apply_shared_rules(
            "contexts/commons/services/src/build_fabric_package_executor.c", &executor);
        ASSERT(executor.shared_rule_hits > 0);
        bool executor_has_build_proof = false;
        for (size_t i = 0; i < executor.groups_len; i++)
            if (strcmp(executor.groups[i], "build_fabric") == 0)
                executor_has_build_proof = true;
        ASSERT(executor_has_build_proof);

        struct zcl_devloop_plan stale = plan;
        snprintf(stale.path_groups[0], sizeof(stale.path_groups[0]),
                 "missing_catalog_group");
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&stale, &why));
        ASSERT(strcmp(why, "unknown-test-group") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The regression that cost main six red hours. A README edit plans exactly
 * one token, `make_lint_gates`, and the proof selector used to resolve that
 * token EXACTLY: it ran test_make_lint_gates, whose body is the repository
 * root-file check plus the sandbox cleanup, and not one of the shards where
 * the README-reading contracts actually live. The rewrite passed its proof
 * and left test_make_lint_gates_shard_08 and test_make_lint_gates_realroot
 * red on main until the ship gate's full suite found them.
 *
 * The shard a given contract lands in is decided by lint_owner_of()'s weight
 * bin-packing at RUN time, so this asserts the WHOLE family from the catalog
 * rather than a shard number: a shard added to the registry is covered here
 * with no edit. */
static int test_ic_lint_token_selects_every_shard(void)
{
    int failures = 0;
    TEST("impact composition: a README edit proves every lint shard") {
        const char *files[] = { "README.md" };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(plan.docs_only);
        ASSERT(!plan.closure_universal);
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "make_lint_gates"));
        /* No fixture index exists at this path; a docs-only change has no
         * symbol closure to ask for, so the dimensions close and the plan
         * becomes admissible without one. */
        ASSERT(zcl_devloop_plan_add_closure("test-tmp/no-such-impact-index",
                                            files, 1, &plan));
        const char *why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(strcmp(why, "") == 0);

        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        memset(selector, 0, sizeof(selector));
        ASSERT(zcl_dev_proof_test_build_test_selector(
                   &plan, ".", selector, sizeof(selector), &selected,
                   gated, sizeof(gated)));
        /* An exact plan is never host-gated; nothing here is dropped. */
        ASSERT(gated[0] == '\0');
        ASSERT(ic_selector_has(selector, "test_make_lint_gates"));
        size_t family = 0;
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
            const char *full = zcl_test_group_catalog_at(i);
            if (strncmp(full, "test_make_lint_gates",
                        strlen("test_make_lint_gates")) != 0)
                continue;
            family++;
            ASSERT(ic_selector_has(selector, full));
        }
        ASSERT(family > 1);
        ASSERT((size_t)selected == family);
        /* Widened, not unfocused: a lint token still selects nothing outside
         * its own family. */
        ASSERT(!ic_selector_has(selector, "test_api"));
        printf("\n    README.md test_selection=exact groups_selected=%u\n  ",
               (unsigned)selected);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_snapshot_overlays_current_symbols(void)
{
    int failures = 0;
    TEST("impact composition: resident snapshot overlays current changed symbols") {
 TEST_DISCARD(system("rm -rf " IC_FIX_SNAPSHOT));
        ASSERT(ic_write(IC_FIX_SNAPSHOT, "core/modules/net/src/tor_integration.c",
                        "int old_unreferenced(void) { return 1; }\n"));
        ASSERT(ic_write(IC_FIX_SNAPSHOT, "core/modules/net/src/download.c",
                        "int future_leaf(void);\n"
                        "int download_future(void) { return future_leaf(); }\n"));
        ASSERT(ic_write_depfiles(IC_FIX_SNAPSHOT));

        const char *files[] = { "core/modules/net/src/tor_integration.c" };
        struct zcl_devloop_plan baseline;
        ASSERT(zcl_devloop_plan_files(files, 1, &baseline));
        ASSERT(zcl_devloop_plan_add_closure(
            IC_FIX_SNAPSHOT, files, 1, &baseline));
        ASSERT(!ic_planned(&baseline, "download"));

        ASSERT(ic_write(IC_FIX_SNAPSHOT, "core/modules/net/src/tor_integration.c",
                        "int future_leaf(void) { return 2; }\n"));
        struct zcl_devloop_plan snapshot;
        ASSERT(zcl_devloop_plan_files(files, 1, &snapshot));
        ASSERT(zcl_devloop_plan_add_closure_snapshot(
            IC_FIX_SNAPSHOT, files, 1, &snapshot));
        ASSERT(snapshot.closure_snapshot);
        ASSERT(ic_planned(&snapshot, "download"));
        ASSERT(zcl_devloop_plan_proof_admissible(&snapshot, NULL));

 TEST_DISCARD(system("rm -rf " IC_FIX_SNAPSHOT));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_acc_has_group(const struct agent_impact_acc *acc,
                             const char *group)
{
    for (size_t i = 0; i < acc->groups_len; i++)
        if (strcmp(acc->groups[i], group) == 0)
            return true;
    return false;
}

static int test_ic_wallet_recovery_status_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: recovery status source selects recovery safety") {
        const char *files[] = {
            "contexts/wallet/controllers/src/wallet_recovery_native_handlers.c"
        };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(ic_planned(&plan, "wallet_recovery_safety"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_retained_probe_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: retained recovery fixtures and flag catalog select proof") {
        static const char *const paths[] = {
            "tests/harness/src/consensus_state_empty_retire_test.h",
            "tests/harness/src/consensus_state_real_postcommit_test.h",
            "engine/composition/flags.def",
        };
        for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
            const char *group = i < 2 ? "snapshot_install_recovery" : "make_lint_gates";
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(ic_acc_has_group(&impact, group));
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(&paths[i], 1, &plan));
            ASSERT(ic_planned(&plan, group));
        }
        PASS();
    } _test_next:;
    return failures;
}


static int test_ic_app_event_sync_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: app sync paths select their report regression") {
        static const char *const paths[] = {
            "engine/services/src/app_event_sync.c",
            "engine/services/include/services/app_event_sync_service.h",
            "tests/harness/src/test_app_event_sync.c",
        };
        for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(ic_acc_has_group(&impact, "app_event_sync"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_sqlq_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: sqlq source and fixture select sqlq proof") {
        struct agent_impact_acc tool = {0}, fixture = {0};
        (void)agent_impact_apply_shared_rules("tools/sqlq.c", &tool);
        (void)agent_impact_apply_shared_rules(
            "tests/harness/src/test_sqlq.c", &fixture);
        ASSERT(ic_acc_has_group(&tool, "sqlq"));
        ASSERT(ic_acc_has_group(&fixture, "sqlq"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_utxo_snapshot_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: UTXO snapshot paths select output regression") {
        static const char *const paths[] = {
            "engine/models/src/utxo.c",
            "engine/models/include/models/utxo.h",
            "engine/composition/src/boot_flyclient.c",
            "engine/composition/include/config/boot_flyclient.h",
            "tests/harness/src/test_boot_flyclient.c",
        };
        for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(ic_acc_has_group(&impact, "boot_flyclient"));
            ASSERT(ic_acc_has_group(&impact, "models"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(&paths[i], 1, &plan));
            ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                               "boot_flyclient"));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_fleet_ledger_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: fleet export paths select their regression without a graph") {
        static const char *const paths[] = {
            "tools/command/native_fleet_command.c",
            "tests/harness/src/test_fleet_ledger.c",
        };
        for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(ic_acc_has_group(&impact, "fleet_ledger"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(&paths[i], 1, &plan));
            ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                               "fleet_ledger"));
            ASSERT(plan.closure_groups_len == 0);
            ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
                   ZCL_DEVLOOP_DIM_UNAVAILABLE);
            ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
                   ZCL_DEVLOOP_DIM_UNAVAILABLE);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_fleet_triggers_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: trigger paths select their regression without a graph") {
        static const char *const paths[] = {
            "tools/command/native_fleet_triggers_eval.c",
            "tools/command/native_fleet_triggers_command.c",
            "tools/command/native_fleet_triggers_catalog.c",
            "tools/command/native_fleet_triggers.h",
            "tests/harness/src/test_fleet_triggers.c",
            "engine/composition/triggers.def",
            "docs/agent/FLEET_TRIGGERS.md",
        };
        for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(ic_acc_has_group(&impact, "fleet_triggers"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
            /* Each changed set has exactly one path. No closure is asked
             * for, so production-file selection cannot depend on a graph. */
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(&paths[i], 1, &plan));
            ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                               "fleet_triggers"));
            ASSERT(plan.closure_groups_len == 0);
            ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
                   ZCL_DEVLOOP_DIM_UNAVAILABLE);
            ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
                   ZCL_DEVLOOP_DIM_UNAVAILABLE);
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_pr72_rpc_maps(const char *path, const char *group)
{
    struct agent_impact_acc acc = {0};
    (void)agent_impact_apply_shared_rules(path, &acc);
    return ic_acc_has_group(&acc, group);
}

static int test_ic_storage_memory_profile_proof_mapping(void)
{
    int failures = 0;
    TEST("impact composition: storage memory profile selects its dependent proofs") {
        static const char *const paths[] = {
            "engine/modules/storage/src/storage_memory_profile.c",
            "engine/modules/storage/include/storage/memory_profile.h",
        };
        static const char *const groups[] = {
            "storage_memory_profile", "telemetry_storage",
            "reducer_drive_guard", "supervisor_production_tree",
        };
        for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            struct zcl_devloop_plan plan;
            ASSERT(zcl_devloop_plan_files(&paths[i], 1, &plan));
            for (size_t j = 0; j < sizeof groups / sizeof groups[0]; j++) {
                ASSERT(ic_acc_has_group(&impact, groups[j]));
                ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                                   groups[j]));
            }
        }
        static const char *const header_groups[] = {
            "progress_store_open_sizing", "block_index_projection",
        };
        struct agent_impact_acc header = {0};
        ASSERT(agent_impact_apply_shared_rules(paths[1], &header));
        struct zcl_devloop_plan header_plan;
        ASSERT(zcl_devloop_plan_files(&paths[1], 1, &header_plan));
        for (size_t i = 0; i < sizeof header_groups / sizeof header_groups[0]; i++) {
            ASSERT(ic_acc_has_group(&header, header_groups[i]));
            ASSERT(ic_group_in(header_plan.path_groups,
                               header_plan.path_groups_len, header_groups[i]));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_pr72_rpc_routes(void)
{
    int failures = 0;
    TEST("request-size helper and both CLI entrypoints retain RPC acceptance") {
        ASSERT(ic_pr72_rpc_maps("tests/harness/src/test_rpc_request_size.c", "rpc"));
        ASSERT(ic_pr72_rpc_maps("engine/entry/cli.c", "rpc"));
        ASSERT(ic_pr72_rpc_maps("engine/entry/main_cli_modes.c", "rpc"));
        ASSERT(ic_pr72_rpc_maps("engine/entry/main_cli_modes.c", "cli_auth_robust"));
        ASSERT(ic_pr72_rpc_maps("engine/entry/main_cli_modes.c", "cli_argv_strict"));
        ASSERT(!ic_pr72_rpc_maps("tests/harness/src/unknown_request_size.c", "rpc"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_code_capsule_stays_with_code_owner(void)
{
    int failures = 0;
    TEST("impact composition: code capsule proof stays with code commands") {
        struct agent_impact_acc zcode = {0};
        (void)agent_impact_apply_shared_rules(
            "tools/command/native_zcode_dev_command.c", &zcode);
        ASSERT(ic_acc_has_group(&zcode, "command_registry_catalog"));
        ASSERT(!ic_acc_has_group(&zcode, "code_capsule"));

        struct agent_impact_acc shared_header = {0};
        (void)agent_impact_apply_shared_rules(
            "tools/command/native_command.h", &shared_header);
        ASSERT(ic_acc_has_group(&shared_header,
                                "command_registry_catalog"));
        ASSERT(!ic_acc_has_group(&shared_header, "codeindex"));
        ASSERT(!ic_acc_has_group(&shared_header, "code_capsule"));
        ASSERT(!ic_acc_has_group(&shared_header, "code_impact"));

        struct agent_impact_acc code = {0};
        (void)agent_impact_apply_shared_rules(
            "tools/command/native_code_command.c", &code);
        ASSERT(ic_acc_has_group(&code, "command_registry_catalog"));
        ASSERT(ic_acc_has_group(&code, "code_capsule"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_generated_inventory_stays_focused(void)
{
    int failures = 0;
    TEST("impact composition: the retired tracked inventory path selects no shared rule") {
        /* The inventory is build output under build/gen now; a row that
         * still touches the old path must not pull in an owner group. */
        struct agent_impact_acc impact = {0};
        (void)agent_impact_apply_shared_rules(
            "docs/CAPABILITY_INVENTORY.jsonl", &impact);
        ASSERT(impact.shared_rule_hits == 0);
        ASSERT(!ic_acc_has_group(&impact, "code_inventory"));
        ASSERT(!ic_acc_has_group(&impact, "make_lint_gates"));
        PASS();
    } _test_next:;
    return failures;
}

extern size_t zcl_devloop_test_owner_evaluations;
extern size_t zcl_devloop_test_owner_memo_capacity;
extern bool zcl_devloop_test_owner_memo_unavailable;
extern void zcl_devloop_test_owner_sequence(const char *const *paths,
                                           size_t count, bool *results);

static int test_ic_proof_owner_memo(void)
{
    int failures = 0;
    TEST("proof owner memo: exact positive and negative paths reset per walk") {
        const char *paths[] = {
            "tools/command/native_code_capsule.c",
            "core/modules/memo/src/unowned.c",
            "tools/command/native_code_capsule.c",
            "core/modules/memo/src/unowned.c"
        };
        bool results[4];
        zcl_devloop_test_owner_evaluations = 0;
        zcl_devloop_test_owner_sequence(paths, 4, results);
        ASSERT(results[0] && !results[1] && results[2] && !results[3]);
        ASSERT(zcl_devloop_test_owner_evaluations == 2);
        zcl_devloop_test_owner_sequence(paths, 4, results);
        ASSERT(zcl_devloop_test_owner_evaluations == 4);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_owner_memo_fallback(void)
{
    int failures = 0;
    TEST("proof owner memo: capacity and unavailable storage keep exact answers") {
        const char *paths[] = {
            "tools/command/native_code_capsule.c",
            "core/modules/memo/src/unowned.c",
            "tools/command/native_code_capsule.c",
            "core/modules/memo/src/unowned.c"
        };
        bool results[4];
        zcl_devloop_test_owner_memo_capacity = 1;
        zcl_devloop_test_owner_evaluations = 0;
        zcl_devloop_test_owner_sequence(paths, 4, results);
        zcl_devloop_test_owner_memo_capacity = 0;
        ASSERT(results[0] && !results[1] && results[2] && !results[3]);
        ASSERT(zcl_devloop_test_owner_evaluations == 3);
        zcl_devloop_test_owner_memo_unavailable = true;
        zcl_devloop_test_owner_evaluations = 0;
        zcl_devloop_test_owner_sequence(paths, 4, results);
        zcl_devloop_test_owner_memo_unavailable = false;
        ASSERT(results[0] && !results[1] && results[2] && !results[3]);
        ASSERT(zcl_devloop_test_owner_evaluations == 4);
        PASS();
    } _test_next:;
    zcl_devloop_test_owner_memo_capacity = 0;
    zcl_devloop_test_owner_memo_unavailable = false;
    return failures;
}

static int test_ic_proof_owner_memo_long_paths(void)
{
    int failures = 0;
    TEST("proof owner memo: overlong exact paths are never truncated into keys") {
        char a[ZCL_DEVLOOP_PATH_MAX + 2];
        char b[sizeof(a)];
        memset(a, 'x', sizeof(a) - 1);
        a[sizeof(a) - 1] = '\0';
        memcpy(b, a, sizeof(b));
        b[sizeof(b) - 2] = 'y';
        const char *paths[] = {a, b, a, b};
        bool results[4];
        zcl_devloop_test_owner_evaluations = 0;
        zcl_devloop_test_owner_sequence(paths, 4, results);
        ASSERT(!results[0] && !results[1] && !results[2] && !results[3]);
        ASSERT(zcl_devloop_test_owner_evaluations == 4);
        PASS();
    } _test_next:;
    return failures;
}

#define IC_FIX_OWNER_MEMO IC_FIX_ROOT "/owner_memo"
static bool ic_write_owner_memo(void)
{
    return ic_write(IC_FIX_OWNER_MEMO, "core/modules/memo/src/seed.c",
                    "int memo_a(void){return 1;}\nint memo_b(void){return 2;}\n") &&
           ic_write(IC_FIX_OWNER_MEMO, "core/modules/memo/src/bridge.c",
                    "int bridge_a(void){return memo_a();}\n"
                    "int bridge_b(void){return memo_b();}\n") &&
           ic_write(IC_FIX_OWNER_MEMO, "tools/command/native_code_capsule.c",
                    "int leaf_a(void){return memo_a();}\n"
                    "int leaf_b(void){return memo_b();}\n") &&
           ic_write(IC_FIX_OWNER_MEMO, "core/modules/net/src/tor_integration.c",
                    "int memo_top(void){return bridge_a()+bridge_b();}\n") &&
           ic_write(IC_FIX_OWNER_MEMO, "core/modules/net/src/download.c",
                    "int memo_past_leaf(void){return leaf_a()+leaf_b();}\n");
}

static int test_ic_proof_owner_memo_traversal(void)
{
    int failures = 0;
    TEST("proof owner memo: real walk retains leaves and traverses unowned files") {
 TEST_DISCARD(system("rm -rf " IC_FIX_OWNER_MEMO));
        ASSERT(ic_write_owner_memo());
        const char *files[] = {"core/modules/memo/src/seed.c"};
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_OWNER_MEMO, files, 1, &plan));
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status == ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(ic_selection(&plan, "code_capsule") != NULL);
        ASSERT(ic_selection(&plan, "test_tor") != NULL);
        ASSERT(ic_selection(&plan, "download") == NULL);
 TEST_DISCARD(system("rm -rf " IC_FIX_OWNER_MEMO));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_fleet_task_projection_keeps_proof_owner(void)
{
    int failures = 0;
    TEST("impact composition: exact fleet task paths retain steer proof owner") {
        static const char *const paths[] = {
            "tools/command/native_fleet_steer.c",
            "tools/command/native_fleet_steer_tasks.c",
            "tools/command/native_fleet_steer_tasks.h",
            "tests/harness/src/test_fleet_steer.c",
            "tests/harness/src/test_fleet_steer_tasks.c",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(agent_impact_apply_shared_rules(paths[i], NULL));
            ASSERT(ic_acc_has_group(&impact, "fleet_steer"));
            ASSERT(ic_acc_has_group(&impact, "devagent_queue"));
            ASSERT(ic_acc_has_group(&impact, "fleet_gateway"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
        }
        static const char *const unrelated[] = {
            "tools/command/native_fleet_steer_tasks_extra.c",
            "tools/command/native_fleet_steer_tasks.h.extra",
            "tests/harness/src/test_fleet_steer_tasks_extra.c",
            "tests/harness/src/test_fleet_steer_tasks.c.extra",
        };
        for (size_t i = 0; i < sizeof(unrelated) / sizeof(unrelated[0]); i++) {
            struct agent_impact_acc impact = {0};
            (void)agent_impact_apply_shared_rules(unrelated[i], &impact);
            ASSERT(!ic_acc_has_group(&impact, "fleet_steer"));
            ASSERT(!ic_acc_has_group(&impact, "devagent_queue"));
            ASSERT(!ic_acc_has_group(&impact, "fleet_gateway"));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_dev_proof_contract_is_direct(void)
{
    int failures = 0;
    TEST("impact composition: dev proof contract stops at its exact owner") {
        static const char *const files[] = {
#define AGENT_DIRECT_DEVELOPMENT_CONTRACT(path_) path_,
#include "controllers/agent_direct_development_contracts.def"
#undef AGENT_DIRECT_DEVELOPMENT_CONTRACT
        };
        for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_path_is_direct_development_contract(files[i]));
            ASSERT(agent_impact_apply_shared_rules(files[i], &impact));
            ASSERT(impact.groups_len > 0);
        }
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files,
            sizeof(files) / sizeof(files[0]), &plan));
        ASSERT(zcl_devloop_plan_add_closure(
            "test-tmp/no-dev-proof-index", files,
            sizeof(files) / sizeof(files[0]), &plan));
        ASSERT(plan.closure_groups_len == 0);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_NOT_APPLICABLE);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_NOT_APPLICABLE);
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, NULL));
        ASSERT(agent_impact_path_is_direct_development_contract(
            "tools/command/native_dev_loop_command.h"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_lint_helpers_exclude_onion_stress(void)
{
    int failures = 0;
    TEST("impact composition: hermetic lint helpers exclude onion stress") {
        struct agent_impact_acc lint = {0};
        (void)agent_impact_apply_shared_rules(
            "tests/harness/src/lint_gate_hygiene_selftests.c", &lint);
        ASSERT(ic_acc_has_group(&lint, "make_lint_gates"));
        ASSERT(ic_acc_has_group(&lint, "binary_ab_fallback"));
        ASSERT(ic_acc_has_group(&lint, "self_backtrace"));
        ASSERT(!ic_acc_has_group(&lint, "onion_bootstrap"));

        struct agent_impact_acc onion = {0};
        (void)agent_impact_apply_shared_rules(
            "tests/harness/src/test_onion_bootstrap.c", &onion);
        ASSERT(ic_acc_has_group(&onion, "make_lint_gates"));
        ASSERT(ic_acc_has_group(&onion, "onion_bootstrap"));
        PASS();
    } _test_next:;
    return failures;
}

static struct zcl_dev_acceptance_receipt_v1 ic_valid_dev_proof_receipt(void)
{
    static const char local[] =
        "1111111111111111111111111111111111111111";
    static const char base[] =
        "2222222222222222222222222222222222222222";
    struct zcl_dev_acceptance_receipt_v1 receipt = {0};
    (void)zcl_dev_proof_oid_decode(local, receipt.local_commit,
                                   &receipt.local_commit_len);
    (void)zcl_dev_proof_oid_decode(base, receipt.remote_base,
                                   &receipt.remote_base_len);
    uint8_t *roots[] = {
        receipt.source_root, receipt.source_cas_root, receipt.mutation_root,
        receipt.changed_set_root, receipt.impact_policy_root,
        receipt.compiler_root, receipt.flags_root, receipt.environment_root,
        receipt.build_graph_root, receipt.child_set_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        memset(roots[i], (int)i + 1, ZCL_DEV_PROOF_ROOT_BYTES);
    for (size_t i = 0; i < ZCL_DEV_PROOF_DIMENSIONS; i++) {
        memset(receipt.dimensions[i].receipt_root, (int)i + 1,
               ZCL_DEV_PROOF_ROOT_BYTES);
        receipt.dimensions[i].selected = 1;
        receipt.dimensions[i].reused = 1;
    }
    receipt.policy_version = ZCL_DEV_PROOF_POLICY_VERSION;
    receipt.complete = 1;
    (void)zcl_dev_proof_receipt_child_set_root(
        &receipt, receipt.child_set_root);
    (void)zcl_dev_proof_receipt_seal(&receipt);
    return receipt;
}

#if !defined(_WIN32)
static bool ic_binary_write(const char *root, const char *relative,
                            const void *data, size_t len)
{
    char path[4352];
    if (!ic_write(root, relative, "") ||
        snprintf(path, sizeof(path), "%s/%s", root, relative) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(data, 1, len, f) == len;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool ic_reused_proof_write(const char *root, const char *body,
    const char *child_path, const char *receipt_path,
    const uint8_t child[ZCL_DEV_PROOF_CHILD_WIRE_BYTES],
    const uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES])
{
    char artifact[4352], child_full[4352], receipt_full[4352];
    if (snprintf(artifact, sizeof(artifact), "%s/artifact", root) >= (int)sizeof(artifact) ||
        snprintf(child_full, sizeof(child_full), "%s/%s", root, child_path) >= (int)sizeof(child_full) ||
        snprintf(receipt_full, sizeof(receipt_full), "%s/%s", root, receipt_path) >= (int)sizeof(receipt_full))
        return false;
    return ic_write(root, "artifact", body) && chmod(artifact, 0700) == 0 &&
           ic_binary_write(root, child_path, child, ZCL_DEV_PROOF_CHILD_WIRE_BYTES) &&
           chmod(child_full, 0600) == 0 &&
           ic_binary_write(root, receipt_path, wire, ZCL_DEV_PROOF_WIRE_BYTES) &&
           chmod(receipt_full, 0600) == 0;
}

static bool ic_reused_proof_fixture(const char *root, bool built, char child_out[256])
{
    static const char local[] = "1111111111111111111111111111111111111111";
    static const char base[] = "2222222222222222222222222222222222222222";
    static const char domain[] = "zcl.dev_proof_executable_reuse.v1";
    const char body[] = "admitted executable";
    struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
    struct zcl_dev_proof_dimension *d = &receipt.dimensions[ZCL_DEV_PROOF_COMPILE];
    struct sha3_256_ctx sha;
    uint8_t child[ZCL_DEV_PROOF_CHILD_WIRE_BYTES], wire[ZCL_DEV_PROOF_WIRE_BYTES];
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, (const uint8_t *)body, sizeof(body) - 1);
    sha3_256_finalize(&sha, d->receipt_root);
    d->ran = built ? 1 : 0;
    d->reused = built ? 0 : 1;
    if (!zcl_dev_proof_child_receipt_create(ZCL_DEV_PROOF_COMPILE, d, child) ||
        !zcl_dev_proof_receipt_child_set_root(&receipt, receipt.child_set_root) ||
        !zcl_dev_proof_receipt_seal(&receipt) ||
        !zcl_dev_proof_receipt_serialize(&receipt, wire))
        return false;
    char child_hex[65], child_path[256], receipt_path[256];
    zcl_hex_encode(d->receipt_root, sizeof(d->receipt_root), child_hex);
    if (snprintf(child_path, sizeof(child_path), ".cache/zcl-dev-proof/children/%s.child", child_hex) >= (int)sizeof(child_path) ||
        snprintf(receipt_path, sizeof(receipt_path), ".cache/zcl-dev-proof/receipts/%s-%s.receipt", local, base) >= (int)sizeof(receipt_path))
        return false;
    memcpy(child_out, child_path, strlen(child_path) + 1);
    return ic_reused_proof_write(root, body, child_path, receipt_path, child, wire);

}

static int test_ic_reused_proof_artifact(void)
{
    static const char local[] = "1111111111111111111111111111111111111111";
    static const char base[] = "2222222222222222222222222222222222222222";
    int failures = 0, fd = -1;
    char root[4096] = {0}, path[4352], moved[4352], child[256], why[160];
    uint8_t digest[32];
    TEST("proof artifact accessor binds a signed reused compile child to held bytes") {
        test_make_tmpdir(root, sizeof(root), "impact_composition", "reused-artifact");
        ASSERT(snprintf(path, sizeof(path), "%s/artifact", root) < (int)sizeof(path));
        ASSERT(ic_reused_proof_fixture(root, false, child));
        bool admitted = zcl_dev_proof_open_reused_executable(root, local, base, path,
                                                             &fd, digest, why, sizeof(why));
        if (!admitted) {
            char receipt_path[4352], child_path[4352];
            struct stat receipt_stat = {0}, child_stat = {0};
            (void)snprintf(receipt_path, sizeof(receipt_path),
                "%s/.cache/zcl-dev-proof/receipts/%s-%s.receipt", root, local, base);
            (void)snprintf(child_path, sizeof(child_path), "%s/%s", root, child);
            int receipt_rc = stat(receipt_path, &receipt_stat);
            int child_rc = stat(child_path, &child_stat);
            fprintf(stderr, "proof fixture refusal: why=%s receipt_stat=%d mode=%o size=%lld child_stat=%d mode=%o size=%lld\n",
                    why, receipt_rc, (unsigned)(receipt_stat.st_mode & 0777),
                    (long long)receipt_stat.st_size, child_rc,
                    (unsigned)(child_stat.st_mode & 0777), (long long)child_stat.st_size);
        }
        ASSERT(admitted);
        ASSERT(fd >= 0);
        ASSERT(ic_write(root, "artifact", "modified in place"));
        char sealed[20] = {0};
        ASSERT(pread(fd, sealed, sizeof(sealed), 0) == 19);
        ASSERT(memcmp(sealed, "admitted executable", 19) == 0);
        errno = 0;
        ASSERT(pwrite(fd, "x", 1, 0) == -1 && errno == EPERM);
        ASSERT(close(fd) == 0); fd = -1;
        ASSERT(ic_reused_proof_fixture(root, false, child));
        ASSERT(zcl_dev_proof_open_reused_executable(root, local, base, path, &fd, digest, why, sizeof(why)));
        ASSERT(snprintf(moved, sizeof(moved), "%s/moved", root) < (int)sizeof(moved));
        ASSERT(rename(path, moved) == 0);
        ASSERT(ic_write(root, "artifact", "different executable") && chmod(path, 0700) == 0);
        char pinned[20] = {0};
        ASSERT(pread(fd, pinned, sizeof(pinned), 0) == 19);
        ASSERT(memcmp(pinned, "admitted executable", 19) == 0);
        ASSERT(close(fd) == 0); fd = -1;
        ASSERT(!zcl_dev_proof_open_reused_executable(root, local, base, path, &fd, digest, why, sizeof(why)));
        ASSERT(fd == -1);
        ASSERT(ic_reused_proof_fixture(root, false, child));
        ASSERT(!zcl_dev_proof_open_reused_executable(root, base, local, path, &fd, digest, why, sizeof(why)));
        ASSERT(fd == -1);
        ASSERT(ic_write(root, child, "damaged"));
        ASSERT(!zcl_dev_proof_open_reused_executable(root, local, base, path, &fd, digest, why, sizeof(why)));
        ASSERT(fd == -1 && strcmp(why, "proof_compile_child_invalid") == 0);
        ASSERT(ic_reused_proof_fixture(root, true, child));
        ASSERT(!zcl_dev_proof_open_reused_executable(root, local, base, path, &fd, digest, why, sizeof(why)));
        ASSERT(fd == -1 && strcmp(why, "proof_compile_not_reused") == 0);
        PASS();
    } _test_next:;
    if (fd >= 0) close(fd);
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}
#endif

static int test_ic_receipt_bounds(void)
{
    int failures = 0;
    TEST("proof receipt: signed clock range, framing and child conservation") {
        struct zcl_dev_acceptance_receipt_v1 r = ic_valid_dev_proof_receipt(), parsed;
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES], child[ZCL_DEV_PROOF_CHILD_WIRE_BYTES];
        ASSERT(zcl_dev_proof_receipt_serialize(&r, wire));
        ASSERT(!zcl_dev_proof_receipt_parse(wire, sizeof(wire) - 1, &parsed));
        ASSERT(!zcl_dev_proof_receipt_parse(wire, sizeof(wire) + 1, &parsed));
        for (size_t off = 608; off <= 616; off += 8) {
            wire[off + 7] = 0x80;
            ASSERT(!zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
            ASSERT(!parsed.has_signature && !parsed.local_commit_len);
            wire[off + 7] = 0;
        }
        r.created_unix = UINT64_MAX;
        ASSERT(!zcl_dev_proof_receipt_serialize(&r, wire));
        r.created_unix = 0;
        r.elapsed_ms = UINT64_MAX;
        ASSERT(!zcl_dev_proof_receipt_seal(&r));
        struct zcl_dev_proof_dimension d = r.dimensions[ZCL_DEV_PROOF_TEST];
        d.ran = UINT32_MAX;
        d.reused = 2;
        ASSERT(!zcl_dev_proof_child_receipt_create(ZCL_DEV_PROOF_TEST, &d, child));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_receipt_settlement(void)
{
    int failures = 0;
    TEST("proof receipt: local settlement binds the exact signed pair") {
        struct zcl_dev_acceptance_receipt_v1 r = ic_valid_dev_proof_receipt();
        char local[65], base[65], why[128];
        const char *root = IC_FIX_ROOT "/settle";
        ASSERT(ic_write(root, ".keep", ""));
        ASSERT(zcl_dev_proof_oid_encode(r.local_commit, r.local_commit_len, local, sizeof(local)));
        ASSERT(zcl_dev_proof_oid_encode(r.remote_base, r.remote_base_len, base, sizeof(base)));
        ASSERT(zcl_dev_proof_receipt_settle_local(&r, root, local, base, why, sizeof(why)));
        ASSERT(!zcl_dev_proof_plain_paths(root, "../x", base, why, sizeof(why)));
        ASSERT(!zcl_dev_proof_receipt_settle_local(&r, root, base, local, why, sizeof(why)));
        r.source_root[0] ^= 1;
        ASSERT(!zcl_dev_proof_receipt_settle_local(&r, root, local, base, why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_latency(void)
{
    int failures = 0;
    TEST("proof receipt and budget: fixed workload latency") {
        struct zcl_dev_acceptance_receipt_v1 r = ic_valid_dev_proof_receipt(), parsed;
        struct zcl_dev_proof_budget b = {500, 1000, 400};
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        char local[65], base[65], why[128];
        ASSERT(zcl_dev_proof_oid_encode(r.local_commit, r.local_commit_len, local, sizeof(local)));
        ASSERT(zcl_dev_proof_oid_encode(r.remote_base, r.remote_base_len, base, sizeof(base)));
        int64_t start = platform_time_monotonic_us();
        for (int i = 0; i < 16384; i++) ASSERT(zcl_dev_proof_receipt_serialize(&r, wire));
        int64_t write_end = platform_time_monotonic_us();
        for (int i = 0; i < 16384; i++) ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        int64_t parse_end = platform_time_monotonic_us();
        for (int i = 0; i < 64; i++)
            ASSERT(zcl_dev_proof_receipt_validate(&parsed, local, base, why, sizeof(why)));
        int64_t verify_end = platform_time_monotonic_us();
        unsigned kills = 0;
        for (int i = 0; i < 1000000; i++)
            kills += zcl_dev_proof_budget_verdict(&b, i % 2000, 0) == ZCL_DEV_PROOF_KILL_HARD_CEILING;
        int64_t end = platform_time_monotonic_us();
        ASSERT(kills == 500000);
        printf("proof us/op serialize=%.5f parse=%.5f verify=%.5f budget=%.6f\n",
               (write_end - start) / 16384., (parse_end - write_end) / 16384.,
               (verify_end - parse_end) / 64., (end - verify_end) / 1000000.);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_dev_proof_receipt_admission(void)
{
    int failures = 0;
    static const char local[] =
        "1111111111111111111111111111111111111111";
    static const char base[] =
        "2222222222222222222222222222222222222222";
    struct zcl_dev_acceptance_receipt_v1 receipt =
        ic_valid_dev_proof_receipt();
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    uint8_t child[ZCL_DEV_PROOF_CHILD_WIRE_BYTES];
    struct zcl_dev_acceptance_receipt_v1 parsed;
    char why[128];
    TEST("impact composition: exact proof rejects inadmissible receipts") {
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(zcl_dev_proof_receipt_validate(&parsed, local, base,
                                              why, sizeof(why)));
        struct zcl_dev_proof_dimension child_dimension =
            parsed.dimensions[ZCL_DEV_PROOF_TEST];
        ASSERT(zcl_dev_proof_child_receipt_create(
            ZCL_DEV_PROOF_TEST, &child_dimension, child));
        ASSERT(zcl_dev_proof_child_receipt_validate(
            child, sizeof(child), ZCL_DEV_PROOF_TEST, &child_dimension));
        child[40] ^= 1u;
        ASSERT(!zcl_dev_proof_child_receipt_validate(
            child, sizeof(child), ZCL_DEV_PROOF_TEST, &child_dimension));
        ASSERT(!zcl_dev_proof_receipt_validate(
            &parsed, local,
            "3333333333333333333333333333333333333333",
            why, sizeof(why)));
        parsed = receipt;
        parsed.dimensions[ZCL_DEV_PROOF_TEST].skipped = 1;
        ASSERT(!zcl_dev_proof_receipt_validate(&parsed, local, base,
                                               why, sizeof(why)));
        parsed = receipt;
        parsed.child_set_root[0] ^= 1u;
        ASSERT(zcl_dev_proof_receipt_seal(&parsed));
        ASSERT(!zcl_dev_proof_receipt_validate(&parsed, local, base,
                                               why, sizeof(why)));
        parsed = receipt;
        memset(parsed.compiler_root, 0, sizeof(parsed.compiler_root));
        ASSERT(zcl_dev_proof_receipt_seal(&parsed));
        ASSERT(!zcl_dev_proof_receipt_validate(&parsed, local, base,
                                               why, sizeof(why)));
        wire[100] ^= 1u;
        ASSERT(zcl_dev_proof_receipt_parse(wire, sizeof(wire), &parsed));
        ASSERT(!zcl_dev_proof_receipt_validate(&parsed, local, base,
                                               why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_dev_proof_receipt_requires_full_lint(void)
{
    int failures = 0;
    static const char local[] =
        "1111111111111111111111111111111111111111";
    static const char base[] =
        "2222222222222222222222222222222222222222";
    TEST("proof policy: signed complete receipts require the lint dimension") {
        struct zcl_dev_acceptance_receipt_v1 receipt =
            ic_valid_dev_proof_receipt();
        char why[128];
        ASSERT(zcl_dev_proof_receipt_validate(&receipt, local, base,
                                              why, sizeof(why)));
        /* Keep the signature, child set and all remaining accounting valid:
         * the only missing authority is mandatory lint coverage. */
        memset(&receipt.dimensions[ZCL_DEV_PROOF_LINT], 0,
               sizeof(receipt.dimensions[ZCL_DEV_PROOF_LINT]));
        ASSERT(zcl_dev_proof_receipt_child_set_root(
            &receipt, receipt.child_set_root));
        ASSERT(zcl_dev_proof_receipt_seal(&receipt));
        ASSERT(!zcl_dev_proof_receipt_validate(&receipt, local, base,
                                               why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_lint_required") == 0);
        receipt = ic_valid_dev_proof_receipt();
        receipt.dimensions[ZCL_DEV_PROOF_LINT].selected = 2;
        receipt.dimensions[ZCL_DEV_PROOF_LINT].reused = 2;
        ASSERT(zcl_dev_proof_receipt_child_set_root(
            &receipt, receipt.child_set_root));
        ASSERT(zcl_dev_proof_receipt_seal(&receipt));
        ASSERT(!zcl_dev_proof_receipt_validate(&receipt, local, base,
                                               why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_lint_required") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_dev_proof_child_action_identity(void)
{
    int failures = 0;
    TEST("impact composition: proof child action is checkout-independent") {
        char source[65], cas[65];
        memset(source, '1', 64);
        memset(cas, '2', 64);
        source[64] = '\0';
        cas[64] = '\0';
        struct zcl_dev_proof_child_action_inputs_v1 inputs = {
            .source_sha256_hex = source,
            .source_cas_sha3_hex = cas,
            .selector = "build_fabric,vcs_core",
            .selected = 2,
        };
        memset(inputs.toolchain_capsule_root, 3, 32);
        memset(inputs.flags_root, 4, 32);
        memset(inputs.environment_root, 5, 32);
        memset(inputs.build_graph_root, 6, 32);
        struct vcs_build_action_v1 action_a = {0}, action_b = {0};
        uint8_t root_a[32], root_b[32];
        ASSERT(zcl_dev_proof_child_action_v1(
            &inputs, ZCL_DEV_PROOF_TEST, &action_a, root_a));
        ASSERT(zcl_dev_proof_child_action_v1(
            &inputs, ZCL_DEV_PROOF_TEST, &action_b, root_b));
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) == 0);
        ASSERT(memcmp(&action_a, &action_b, sizeof(action_a)) == 0);
        ASSERT(vcs_build_action_v1_work_kind(
            VCS_BUILD_ACTION_KIND_RESIDENT_PROOF_CHILD_V1) == 0);

        struct zcl_dev_proof_child_action_inputs_v1 changed = inputs;
        changed.selected++;
        ASSERT(zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_TEST, &action_b, root_b));
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) != 0);
        changed = inputs;
        changed.selector = "build_fabric";
        ASSERT(zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_TEST, &action_b, root_b));
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) != 0);

        uint8_t *mutable_roots[] = {
            changed.toolchain_capsule_root, changed.flags_root,
            changed.environment_root, changed.build_graph_root,
        };
        for (size_t i = 0; i < sizeof(mutable_roots) / sizeof(mutable_roots[0]);
             i++) {
            changed = inputs;
            uint8_t *root = i == 0 ? changed.toolchain_capsule_root :
                i == 1 ? changed.flags_root :
                i == 2 ? changed.environment_root : changed.build_graph_root;
            root[0] ^= 1u;
            ASSERT(zcl_dev_proof_child_action_v1(
                &changed, ZCL_DEV_PROOF_TEST, &action_b, root_b));
            ASSERT(memcmp(root_a, root_b, sizeof(root_a)) != 0);
        }
        (void)mutable_roots;

        char source_changed[65], cas_changed[65];
        memcpy(source_changed, source, sizeof(source_changed));
        memcpy(cas_changed, cas, sizeof(cas_changed));
        source_changed[0] = '3';
        changed = inputs;
        changed.source_sha256_hex = source_changed;
        ASSERT(zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_TEST, &action_b, root_b));
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) != 0);
        cas_changed[0] = '3';
        changed = inputs;
        changed.source_cas_sha3_hex = cas_changed;
        ASSERT(zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_TEST, &action_b, root_b));
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) != 0);

        changed = inputs;
        changed.selector = "";
        ASSERT(!zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_TEST, &action_b, root_b));
        changed.selected = 0;
        ASSERT(!zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_COMPILE, &action_b, root_b));
        changed.selected = 1;
        ASSERT(zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_COMPILE, &action_b, root_b));
        ASSERT(memcmp(root_a, root_b, sizeof(root_a)) != 0);
        ASSERT(zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_LINT, &action_b, root_b));
        char lint_input_hex[65];
        zcl_hex_encode(action_b.input_root_sha3, 32, lint_input_hex);
        /* Golden input root binds dimension 2, graph 0x06, selected 1,
         * operation "lint-full", and the empty selector. */
        ASSERT(strcmp(lint_input_hex,
            "df01519d7e9678dce5f53ee2705c11d42c9b9078609b286b8a62df39d3caa011") == 0);
        changed.selector = "unexpected";
        ASSERT(!zcl_dev_proof_child_action_v1(
            &changed, ZCL_DEV_PROOF_COMPILE, &action_b, root_b));
        ASSERT(!zcl_dev_proof_child_action_v1(
            NULL, ZCL_DEV_PROOF_COMPILE, &action_b, root_b));
        PASS();
    } _test_next:;
    return failures;
}

/* T7 pins the landing-machine defect found 2026-09-04: a `.failed` marker
 * for the exact commit/base pair settled its outcome, yet `dev.proof.wait`
 * reported the SAME status/BLOCKED exit 3 as "still proving" — a landing
 * loop that treats exit 3 as "keep polling" then spins forever on a proof
 * that already finished failing (observed: 44 rounds, 40 minutes of dead
 * push-slot time against an idle child). The fix gives a settled failure
 * its own terminal result (FAILED status, non-3 exit) so a caller can tell
 * "still running" from "already lost" without parsing prose. It also pins
 * that `dev.proof.ensure` does not re-queue a pair whose failure is
 * already settled — an immutable commit/base identity would just re-derive
 * the identical deterministic failure. */
static int test_ic_proof_wait_reports_settled_failure(void)
{
    int failures = 0;
    TEST("impact composition: proof wait reports a settled failure, not blocked") {
#if !defined(_WIN32)
        char root[4096];
        static const char local[] =
            "cccccccccccccccccccccccccccccccccccccccc";
        static const char base[] =
            "2222222222222222222222222222222222222222";
        ASSERT(snprintf(root, sizeof(root),
                        IC_FIX_ROOT "/proof_wait_failed_%ld",
                        (long)getpid()) > 0);
        ASSERT(ic_proof_private_write(root, "fixture", "proof wait fixture\n"));
        char state_dir[4096], failure_rel[4096];
        ASSERT(snprintf(state_dir, sizeof(state_dir),
                        "%s/.cache/zcl-dev-proof", root) > 0);
        ASSERT(snprintf(failure_rel, sizeof(failure_rel),
                        ".cache/zcl-dev-proof/%s-%s.failed", local,
                        base) > 0);
        ASSERT(ic_proof_private_write(root, failure_rel, "child_proof_failed_exit_1"));

        /* Two throwaway attempt directories for this exact pair, as a real
         * failed proof leaves under attempts/<local>-<base>.XXXXXX/logs/
         * (see proof_attempt_paths_prepare in tools/dev/dev_proof.c) — the
         * flat .cache/zcl-dev-proof/logs/ directory is never written to.
         * mkdtemp's suffix is random, not time-ordered, so pin distinct
         * mtimes explicitly rather than relying on creation order. */
        char older_marker[4096], newer_marker[4096];
        char older_dir[4096], newer_dir[4096];
        ASSERT(snprintf(older_marker, sizeof(older_marker),
                        ".cache/zcl-dev-proof/attempts/%s-%s.older/logs/x",
                        local, base) > 0);
        ASSERT(snprintf(newer_marker, sizeof(newer_marker),
                        ".cache/zcl-dev-proof/attempts/%s-%s.newer/logs/x",
                        local, base) > 0);
        ASSERT(ic_proof_private_write(root, older_marker, "stale attempt\n"));
        ASSERT(ic_proof_private_write(root, newer_marker, "settled attempt\n"));
        ASSERT(snprintf(older_dir, sizeof(older_dir),
                        "%s/.cache/zcl-dev-proof/attempts/%s-%s.older",
                        root, local, base) > 0);
        ASSERT(snprintf(newer_dir, sizeof(newer_dir),
                        "%s/.cache/zcl-dev-proof/attempts/%s-%s.newer",
                        root, local, base) > 0);
        struct utimbuf older_times = { .actime = 1700000000,
                                       .modtime = 1700000000 };
        struct utimbuf newer_times = { .actime = 1800000000,
                                       .modtime = 1800000000 };
        ASSERT(utime(older_dir, &older_times) == 0);
        ASSERT(utime(newer_dir, &newer_times) == 0);
        /* dev_proof.c canonicalizes repo_root to an absolute, symlink-
         * resolved path (platform_directory_canonical_real) before it
         * derives any state path, so the expected log dir must be built
         * from that same canonical root, not the relative fixture path. */
        char canonical_newer_dir[4096];
        ASSERT(realpath(newer_dir, canonical_newer_dir) != NULL);
        char expected_log_dir[4096];
        ASSERT(snprintf(expected_log_dir, sizeof(expected_log_dir),
                        "%s/logs", canonical_newer_dir) > 0);

        /* Library layer: the settled pair reports FAILED immediately, no
         * further wait or re-request. */
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_wait(root, local, base, 50, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(strcmp(status.detail, "child_proof_failed_exit_1") == 0);
        ASSERT(strcmp(status.log_dir, expected_log_dir) == 0);

        /* Command-dispatch layer (tools/command/native_dev_proof_command.c):
         * this is where the bug lived — proof_fail() hard-coded BLOCKED/
         * exit 3 for every non-PASSED state, including a settled FAILED.
         * zcl_dev_proof_wait_conclude() is the exact status/exit-code
         * mapping `dev.proof.wait` applies to an already-resolved status;
         * it is unconditional (no ZCL_DEV_BUILD dependency) precisely so
         * this contract is directly testable here without a dev build. */
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_wait_conclude(&reply, &status);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_FAILED);
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT(strcmp(reply.error.code, "PROOF_FAILED") == 0);
        ASSERT(strcmp(reply.error.evidence, "child_proof_failed_exit_1") == 0);
        const struct json_value *log_dir = json_get(&reply.data, "log_dir");
        ASSERT(log_dir && log_dir->type == JSON_STR &&
              json_get_str(log_dir)[0]);
        ASSERT(strcmp(json_get_str(log_dir), expected_log_dir) == 0);
        ASSERT(reply.next_count == 1);
        ASSERT_STR_EQ(reply.next[0].command, "dev.proof.status");
        struct json_value next_input = {0};
        ASSERT(json_read(&next_input, reply.next[0].input_json,
                         strlen(reply.next[0].input_json)));
        ASSERT_STR_EQ(json_get_str(json_get(&next_input, "root")), status.root);
        ASSERT_STR_EQ(json_get_str(json_get(&next_input, "local_commit")), local);
        ASSERT_STR_EQ(json_get_str(json_get(&next_input, "remote_base")), base);
        json_free(&next_input);
        zcl_command_reply_free(&reply);

        /* Regression guard on the other side of the same contract: a
         * genuinely still-running proof stays BLOCKED/exit 3 — only a
         * SETTLED failure gets the new terminal FAILED/exit-1 treatment. */
        struct zcl_dev_proof_status running_status = {0};
        running_status.state = ZCL_DEV_PROOF_STATE_RUNNING;
        struct zcl_command_reply pending_reply;
        zcl_command_reply_init(&pending_reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_wait_conclude(&pending_reply, &running_status);
        ASSERT(pending_reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT(pending_reply.exit_code == ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT(strcmp(pending_reply.error.code, "PROOF_WAIT_TIMEOUT") == 0);
        ASSERT(pending_reply.error.retryable && !pending_reply.error.mutated);
        ASSERT(pending_reply.next_count == 0);
        ASSERT(strcmp(pending_reply.error.message, "wait timed out before the exact proof completed") == 0);
        zcl_command_reply_free(&pending_reply);
        running_status.state = ZCL_DEV_PROOF_STATE_MISSING;
        zcl_command_reply_init(&pending_reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_wait_conclude(&pending_reply, &running_status);
        ASSERT(pending_reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT(strcmp(pending_reply.error.code, "PROOF_WAIT_TIMEOUT") == 0);
        ASSERT(!pending_reply.error.retryable && pending_reply.next_count == 0);
        zcl_command_reply_free(&pending_reply);

        /* `dev.proof.ensure` must not re-queue a settled failure: no new
         * request file should appear for this exact pair. */
        struct zcl_dev_proof_status ensure_status = {0};
        ASSERT(zcl_dev_proof_ensure(root, local, base, &ensure_status));
        ASSERT(ensure_status.state == ZCL_DEV_PROOF_STATE_FAILED);
        char request_path[4096];
        ASSERT(snprintf(request_path, sizeof(request_path),
                        "%s/requests/%s-%s.request", state_dir, local,
                        base) > 0);
        ASSERT(access(request_path, F_OK) != 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_existing_watcher_input(void)
{
    int failures = 0;
    TEST("proof ensure: attach-only ownership input is a typed boolean") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "dev.proof.ensure", NULL);
        ASSERT(spec != NULL);
        ASSERT(strstr(spec->input_keys, "require_existing_watcher") != NULL);
        const char *valid[] = {"{}", "{\"require_existing_watcher\":false}",
                              "{\"require_existing_watcher\":true}"};
        for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
            struct json_value input = {0};
            char why[256];
            ASSERT(json_read(&input, valid[i], strlen(valid[i])));
            ASSERT(zcl_command_registry_input_validate(spec, &input, why, sizeof(why)));
            json_free(&input);
        }
        const char *invalid[] = {"null", "1", "\"true\"", "[]", "{}"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            char raw[128];
            snprintf(raw, sizeof(raw), "{\"require_existing_watcher\":%s}", invalid[i]);
            struct json_value input = {0};
            ASSERT(json_read(&input, raw, strlen(raw)));
            struct zcl_command_request request = { .spec = spec, .input = &input };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
            zcl_native_dev_proof_dispatch(&request, &reply);
            ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strcmp(reply.error.code, "BAD_INPUT") == 0);
            ASSERT(!reply.error.mutated);
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_retry_command_contract(void)
{
    int failures = 0;
    TEST("proof retry: native command has local scheduling authority only") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "dev.proof.retry", NULL);
        ASSERT(spec != NULL);
        ASSERT(spec->effect == ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT(spec->scope == ZCL_COMMAND_SCOPE_LOCAL);
        ASSERT(spec->authority == ZCL_COMMAND_AUTH_OWNER);
        ASSERT(spec->required_capabilities == ZCL_COMMAND_CAP_DEV_STATE_WRITE);
        ASSERT(strcmp(spec->input_keys, "root,local_commit,remote_base") == 0);
#ifndef ZCL_DEV_BUILD
        struct zcl_command_request request = { .spec = spec };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_native_dev_proof_dispatch(&request, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT(strcmp(reply.error.code, "DEV_BUILD_REQUIRED") == 0);
        zcl_command_reply_free(&reply);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int test_ic_proof_next_preserves_root(void)
{
    int failures = 0;
    TEST("proof next action: escaped checkout root survives status, retry and wait") {
        static const char local[] = "1111111111111111111111111111111111111111";
        static const char base[] = "2222222222222222222222222222222222222222";
        char fixture[4096], root[4096], relative[256], canonical[4096];
        test_make_tmpdir(fixture, sizeof(fixture), "impact_composition", "next-root");
        ASSERT((size_t)snprintf(root, sizeof(root), "%s/checkout \"B\"\\leaf", fixture) < sizeof(root));
        ASSERT((size_t)snprintf(relative, sizeof(relative),
            ".cache/zcl-dev-proof/%s-%s.failed", local, base) < sizeof(relative));
        ASSERT(ic_proof_private_write(root, relative, "prerequisite_missing\n"));
        ASSERT(realpath(root, canonical) != NULL);
        struct zcl_dev_proof_status status = {0};
        /* Query B while the test process still runs in the main checkout.
         * The status must retain B's canonical root, not the caller's cwd. */
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(strcmp(status.root, canonical) == 0);
        for (size_t i = 0; i < 3; i++) {
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
            if (i == 2) zcl_dev_proof_wait_conclude(&reply, &status);
            else zcl_dev_proof_status_conclude(&reply, &status);
            ASSERT(reply.next_count == 1);
            ASSERT(strcmp(reply.next[0].command,
                           i == 0 ? "dev.proof.retry" : i == 1 ? "dev.proof.wait" : "dev.proof.status") == 0);
            struct json_value input = {0};
            ASSERT(json_read(&input, reply.next[0].input_json,
                             strlen(reply.next[0].input_json)));
            const struct json_value *next_root = json_get(&input, "root");
            ASSERT(next_root != NULL && next_root->type == JSON_STR);
            ASSERT(strcmp(json_get_str(next_root), canonical) == 0);
            ASSERT(strcmp(json_get_str(json_get(&input, "local_commit")), local) == 0);
            ASSERT(strcmp(json_get_str(json_get(&input, "remote_base")), base) == 0);
            json_free(&input);
            zcl_command_reply_free(&reply);
            status.state = ZCL_DEV_PROOF_STATE_RUNNING;
        }
        struct zcl_command_reply missing;
        status.state = ZCL_DEV_PROOF_STATE_MISSING;
        zcl_command_reply_init(&missing, "zcl.dev_proof_status.v1");
        zcl_dev_proof_wait_conclude(&missing, &status);
        ASSERT(missing.next_count == 0 && !missing.error.retryable);
        ASSERT(strcmp(missing.error.message,
            "the exact local commit and remote base do not have an admitted receipt") == 0);
        zcl_command_reply_free(&missing);
        status.state = ZCL_DEV_PROOF_STATE_RUNNING;
        /* The bounded next-action field cannot hold every legal root.
         * Omit an oversized action instead of truncating or dropping root. */
        memset(status.root, 'x', sizeof(status.root) - 1);
        status.root[sizeof(status.root) - 1] = 0;
        for (size_t i = 0; i < 2; i++) {
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
            if (i == 0) zcl_dev_proof_status_conclude(&reply, &status);
            else zcl_dev_proof_wait_conclude(&reply, &status);
            ASSERT(reply.next_count == 0);
            zcl_command_reply_free(&reply);
        }
        ASSERT(test_rm_rf_recursive(fixture) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_bytes_equal(const char *path, const void *expected, size_t size)
{
    if (size > ZCL_DEV_PROOF_WIRE_BYTES) return false;
    uint8_t body[ZCL_DEV_PROOF_WIRE_BYTES];
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t got = fread(body, 1, sizeof(body), file);
    bool ok = !ferror(file) && got == size && memcmp(body, expected, size) == 0;
    return fclose(file) == 0 && ok;
}

static bool ic_reap_proof_child(int hold, pid_t child, const char *path)
{
    (void)close(hold);
    int result = 0;
    pid_t reaped;
    do { reaped = waitpid(child, &result, 0); } while (reaped < 0 && errno == EINTR);
    bool removed = unlink(path) == 0;
    return reaped == child && WIFEXITED(result) &&
           WEXITSTATUS(result) == 0 && removed;
}

static bool ic_live_proof_status_reply(const char *root, const char *local,
                                       const char *base, int64_t started_unix,
                                       struct zcl_command_reply *reply)
{
    char state[4096], relative[256], path[4096], body[160];
    if ((size_t)snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof", root) >= sizeof(state) ||
        (size_t)snprintf(relative, sizeof(relative), "leases/%s-%s.lease", local, base) >= sizeof(relative) ||
        (size_t)snprintf(path, sizeof(path), "%s/%s", state, relative) >= sizeof(path))
        return false;
    int hold[2];
    if (pipe(hold) != 0) return false;
    pid_t child = fork();
    if (child == 0) {
        char byte;
        (void)close(hold[1]);
        while (read(hold[0], &byte, 1) < 0 && errno == EINTR) {}
        (void)close(hold[0]);
        _exit(0);
    }
    (void)close(hold[0]);
    if (child < 0) { (void)close(hold[1]); return false; }
    struct zcl_dev_proof_status status = {0};
    bool ok = (size_t)snprintf(body, sizeof(body), "fixture %ld %lld\n",
        (long)child, (long long)started_unix) < sizeof(body) &&
        ic_proof_private_write(state, relative, body) &&
        zcl_dev_proof_status_read(root, local, base, &status) &&
        status.worker_id == child &&
        strcmp(status.detail, "background_verification_running") == 0;
    if (ok) zcl_dev_proof_status_conclude(reply, &status);
    bool cleaned = ic_reap_proof_child(hold[1], child, path);
    return ok && cleaned;
}

static bool ic_live_log_dirs_private(const char *root, const char *local, const char *base)
{
    char path[4096];
    const char *suffixes[] = {"", "/logs"};
    if (snprintf(path, sizeof(path), "%s/.cache/zcl-dev-proof/attempts", root) >= (int)sizeof(path) || chmod(path, 0700)) return false;
    for (size_t i = 0; i < 2; ++i) {
        if (snprintf(path, sizeof(path), "%s/.cache/zcl-dev-proof/attempts/%s-%s.abc123%s", root, local, base, suffixes[i]) >= (int)sizeof(path) || chmod(path, 0700)) return false;
    }
    return true;
}

static int test_ic_proof_live_log_dir(void)
{
    int failures = 0;
    TEST("proof status: live logs bind to the lease, never a newer attempt") {
        const char *local = "1111111111111111111111111111111111111111";
        const char *base = "2222222222222222222222222222222222222222";
        char root[4096], canonical[4096], relative[512], body[512], expected[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "status-live-logs");
        ASSERT(realpath(root, canonical) != NULL);
        ASSERT(snprintf(relative, sizeof(relative), ".cache/zcl-dev-proof/attempts/%s-%s.abc123/logs/x", local, base) < (int)sizeof(relative));
        ASSERT(ic_proof_private_write(root, relative, "live\n"));
        ASSERT(snprintf(relative, sizeof(relative), ".cache/zcl-dev-proof/attempts/%s-%s.decoy1/logs/x", local, base) < (int)sizeof(relative));
        ASSERT(ic_proof_private_write(root, relative, "decoy\n"));
        ASSERT(ic_live_log_dirs_private(root, local, base));
        ASSERT(snprintf(body, sizeof(body), "%s/.cache/zcl-dev-proof/attempts/%s-%s.decoy1", root, local, base) < (int)sizeof(body));
        struct utimbuf newer = {.actime = 2000000000, .modtime = 2000000000};
        ASSERT(utime(body, &newer) == 0);
        ASSERT(snprintf(relative, sizeof(relative), ".cache/zcl-dev-proof/leases/%s-%s.lease", local, base) < (int)sizeof(relative));
        ASSERT(snprintf(body, sizeof(body), "%s-%s.abc123 %ld %lld\n", local, base, (long)getpid(), (long long)time(NULL)) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, relative, body));
        ASSERT(snprintf(expected, sizeof(expected), "%s/.cache/zcl-dev-proof/attempts/%s-%s.abc123/logs", canonical, local, base) < (int)sizeof(expected));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT_STR_EQ(status.log_dir, expected);
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_status_conclude(&reply, &status);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "log_dir")), expected);
        zcl_command_reply_free(&reply);
        ASSERT(snprintf(body, sizeof(body), "../escape %ld %lld\n", (long)getpid(), (long long)time(NULL)) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, relative, body));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING && !status.log_dir[0]);
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_status_conclude(&reply, &status);
        ASSERT(json_get(&reply.data, "log_dir") == NULL);
        zcl_command_reply_free(&reply);
        ASSERT(snprintf(body, sizeof(body), "%s-%s.abc123 %ld %lld\n", base, local, (long)getpid(), (long long)time(NULL)) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, relative, body));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING && !status.log_dir[0]);
        char linkpath[4096];
        ASSERT(snprintf(linkpath, sizeof(linkpath), "%s/.cache/zcl-dev-proof/attempts/%s-%s.link01", root, local, base) < (int)sizeof(linkpath));
        ASSERT(snprintf(body, sizeof(body), "%s-%s.abc123", local, base) < (int)sizeof(body));
        ASSERT(symlink(body, linkpath) == 0);
        ASSERT(snprintf(body, sizeof(body), "%s-%s.link01 %ld %lld\n", local, base, (long)getpid(), (long long)time(NULL)) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, relative, body));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING && !status.log_dir[0]);
        ASSERT(snprintf(body, sizeof(body), "%s-%s.abc123 %ld %lld\n", local, base, (long)getpid(), (long long)time(NULL)) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, relative, body));
        ASSERT(chmod(expected, 0777) == 0);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING && !status.log_dir[0]);
        ASSERT(chmod(expected, 0700) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_status_execution_projection(void)
{
    int failures = 0;
    TEST("proof status: unclaimed age and reader-qualified execution remain distinct") {
        const char *local = "1111111111111111111111111111111111111111";
        const char *base = "2222222222222222222222222222222222222222";
        char root[4096], relative[256], path[4096], body[320];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "status-execution");
        ASSERT((size_t)snprintf(relative, sizeof(relative),
            ".cache/zcl-dev-proof/requests/%s-%s.request", local, base) < sizeof(relative));
        ASSERT((size_t)snprintf(path, sizeof(path), "%s/%s", root, relative) < sizeof(path));
        ASSERT((size_t)snprintf(body, sizeof(body),
            "zcl.dev_proof_request.v1\n%s\n%s\n1\n1\n", local, base) < sizeof(body));
        ASSERT(ic_proof_private_write(root, relative, body));
        struct timespec aged[2] = {{.tv_sec = time(NULL) - 7200}, {.tv_sec = time(NULL) - 7200}};
        ASSERT(utimensat(AT_FDCWD, path, aged, 0) == 0);
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(!status.log_dir[0]);
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_status_conclude(&reply, &status);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")), "running");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "execution_state")), "queued");
        ASSERT(json_get_int(json_get(&reply.data, "request_age_s")) >= 7199);
        ASSERT(json_get_int(json_get(&reply.data, "eta_ms")) == status.eta_ms);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "eta_basis")),
                      "timeout-budget-remaining");
        ASSERT(json_get(&reply.data, "worker_id") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "local_commit")), local);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "remote_base")), base);
        ASSERT(reply.next_count == 1 && strcmp(reply.next[0].command, "dev.proof.wait") == 0);
        ASSERT(ic_bytes_equal(path, body, strlen(body)));
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        ASSERT(ic_live_proof_status_reply(root, local, base, time(NULL), &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "execution_state")), "executing");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "eta_basis")),
                      "timeout-budget-remaining");
        ASSERT(json_get_int(json_get(&reply.data, "worker_id")) > 1);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "local_commit")), local);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "remote_base")), base);
        ASSERT(json_get(&reply.data, "request_age_s") == NULL);
        ASSERT(ic_bytes_equal(path, body, strlen(body)));
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        ASSERT(ic_live_proof_status_reply(root, local, base,
                                          time(NULL) + 3600, &reply));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")), "running");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "execution_state")), "unknown");
        ASSERT(json_get_int(json_get(&reply.data, "worker_id")) > 1);
        ASSERT(json_get_int(json_get(&reply.data, "started_unix")) > time(NULL));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "local_commit")), local);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "remote_base")), base);
        ASSERT(ic_bytes_equal(path, body, strlen(body)));
        zcl_command_reply_free(&reply);
        status.detail[0] = 0;
        status.worker_id = getpid();
        status.started_unix = time(NULL);
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_status_conclude(&reply, &status);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "execution_state")), "unknown");
        zcl_command_reply_free(&reply);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

struct ic_history_observation {
    size_t count;
    char first[144];
    bool distinct;
    enum zcl_dev_proof_history_class classification;
    char digest[64];
};

static bool ic_history_observe(const struct zcl_dev_proof_history_failure *row,
                                void *context)
{
    struct ic_history_observation *seen = context;
    if (!seen->count) (void)snprintf(seen->first, sizeof(seen->first), "%s", row->attempt);
    else seen->distinct = strcmp(seen->first, row->attempt) != 0;
    seen->count++;
    seen->classification = row->classification;
    (void)snprintf(seen->digest, sizeof(seen->digest), "%.*s",
                   (int)sizeof(seen->digest) - 1, row->digest);
    return strcmp(row->local, "1111111111111111111111111111111111111111") == 0 &&
           strcmp(row->base, "2222222222222222222222222222222222222222") == 0 &&
           row->request_started_unix == 1700000000;
}

static bool ic_history_fixture(const char *root, const char *suffix,
                                const char *failure, char attempt[4096])
{
    static const char pair[] =
        "1111111111111111111111111111111111111111-"
        "2222222222222222222222222222222222222222";
    static const char request[] = "zcl.dev_proof_request.v1\n"
        "1111111111111111111111111111111111111111\n"
        "2222222222222222222222222222222222222222\n1700000000\n1\n";
    return snprintf(attempt, 4096, "%s/.cache/zcl-dev-proof/attempts/%s.%s",
                    root, pair, suffix) < 4096 &&
           ic_proof_private_write(attempt, "request", request) &&
           ic_proof_private_write(attempt, "logs/failure.txt", failure);
}

static int test_ic_proof_failure_history(void)
{
    int failures = 0;
    TEST("proof history: retained native archives survive pair replacement and enumerate distinct attempts") {
        char root[4096], canonical[4096], first[4096], second[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "failure_history");
        ASSERT(realpath(root, canonical) != NULL);
        ASSERT(ic_history_fixture(canonical, "aaaaaa", "child_proof_failed_exit_2\nlint: FAIL check-example\n", first));
        /* Pair projection is irrelevant: even a later receipt cannot erase
         * these historical observations. This is not a receipt admission test. */
        ASSERT(ic_proof_private_write(canonical,
            ".cache/zcl-dev-proof/receipts/1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.receipt",
            "later pair projection; not an admitted receipt\n"));
        struct ic_history_observation seen = {0}, unfinished_seen = {0}, again = {0};
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &seen) == ZCL_PROOF_HISTORY_COMPLETE);
        ASSERT(seen.count == 1);
        ASSERT(seen.classification == ZCL_PROOF_HISTORY_FAILURE);
        ASSERT_STR_EQ(seen.digest, "lint: FAIL check-example\n");
        /* Native preparation creates the attempt before logs/. A concurrent
         * or aborted preparation is not malformed historical evidence. */
        char unfinished[4096];
        ASSERT(snprintf(unfinished, sizeof(unfinished),
            "%s/.cache/zcl-dev-proof/attempts/1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.cccccc",
            canonical) < (int)sizeof(unfinished));
        ASSERT(mkdir(unfinished, 0700) == 0);
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &unfinished_seen) == ZCL_PROOF_HISTORY_COMPLETE);
        ASSERT(unfinished_seen.count == 1);
        ASSERT(ic_history_fixture(canonical, "bbbbbb", "child_proof_failed_exit_2\nlint: FAIL check-example\n", second));
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &again) == ZCL_PROOF_HISTORY_COMPLETE);
        ASSERT(again.count == 2 && again.distinct);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_failure_history_refusals(void)
{
    int failures = 0;
    TEST("proof history: mismatched request, binary archive and symlink refuse attribution") {
        char root[4096], canonical[4096], attempt[4096], archive[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "history_refuse");
        ASSERT(realpath(root, canonical) != NULL);
        ASSERT(ic_history_fixture(canonical, "aaaaaa", "child_proof_failed_exit_2", attempt));
        ASSERT(ic_proof_private_write(attempt, "request", "zcl.dev_proof_request.v1\nwrong\npair\n1700000000\n1\n"));
        struct ic_history_observation seen = {0};
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &seen) == ZCL_PROOF_HISTORY_INVALID);
        ASSERT(ic_history_fixture(canonical, "aaaaaa", "child_proof_failed_exit_2", attempt));
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", attempt) < (int)sizeof(archive));
        FILE *binary = fopen(archive, "ab");
        ASSERT(binary != NULL);
        ASSERT(fputc(0, binary) == 0);
        ASSERT(fclose(binary) == 0);
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &seen) == ZCL_PROOF_HISTORY_INVALID);
        ASSERT(unlink(archive) == 0);
        ASSERT(symlink("../request", archive) == 0);
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &seen) == ZCL_PROOF_HISTORY_INVALID);
        ASSERT(seen.count == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_failure_history_classes(void)
{
    int failures = 0;
    TEST("proof history: interruptions and producer refusals remain distinguishable") {
        char root[4096], canonical[4096], attempt[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "history_class");
        ASSERT(realpath(root, canonical) != NULL);
        ASSERT(ic_history_fixture(canonical, "aaaaaa", "proof_interrupted_child_proof_failed_exit_2", attempt));
        struct ic_history_observation interrupted = {0}, no_verdict = {0};
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &interrupted) == ZCL_PROOF_HISTORY_COMPLETE);
        ASSERT(interrupted.count == 1 && interrupted.classification == ZCL_PROOF_HISTORY_INTERRUPTED);
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", "proof_producer_source_mismatch"));
        ASSERT(zcl_dev_proof_history_failures(canonical, ic_history_observe, &no_verdict) == ZCL_PROOF_HISTORY_COMPLETE);
        ASSERT(no_verdict.count == 1 && no_verdict.classification == ZCL_PROOF_HISTORY_NO_VERDICT);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_failure_record_read(const char *path, char *text, size_t cap,
                                    size_t *size)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t n = fread(text, 1, cap - 1, file);
    bool ok = !ferror(file) && feof(file) && !memchr(text, 0, n);
    if (fclose(file) != 0) ok = false;
    if (!ok) return false;
    text[n] = 0;
    *size = n;
    return true;
}

static bool ic_failure_bytes_equal(const char *path, const void *expected, size_t size)
{
    char bytes[2049]; size_t actual;
    return ic_failure_record_read(path, bytes, sizeof(bytes), &actual) &&
        actual == size && memcmp(bytes, expected, size) == 0;
}

static bool ic_failure_record_hash(const char *attempt, const char *relative,
                                    const char *domain, char out[65])
{
    char path[4300], bytes[2049];
    size_t n;
    if (snprintf(path, sizeof(path), "%s/%s", attempt, relative) >= (int)sizeof(path) ||
        !ic_failure_record_read(path, bytes, sizeof(bytes), &n)) return false;
    struct sha3_256_ctx sha;
    uint8_t digest[32];
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, strlen(domain) + 1);
    sha3_256_write(&sha, (const uint8_t *)bytes, n);
    sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
    return true;
}

static bool ic_failure_record_bound(const char *attempt, const char *record,
                                     int64_t *wall, int64_t *mono)
{
    const char *clock = strstr(record, "\nrecorded_unix=");
    long long got_wall = 0, got_mono = 0;
    int used = 0;
    if (!clock || sscanf(clock, "\nrecorded_unix=%lld\nrecorded_monotonic_us=%lld\n%n",
        &got_wall, &got_mono, &used) != 2 || clock[used] || got_wall <= 0 || got_mono <= 0)
        return false;
    char request[65], failure[65], expected[1024];
    if (!ic_failure_record_hash(attempt, "request", "zcl.dev_proof_failure_recorded.request.v1", request) ||
        !ic_failure_record_hash(attempt, "logs/failure.txt", "zcl.dev_proof_failure_recorded.failure.v1", failure))
        return false;
    const char *leaf = strrchr(attempt, '/');
    if (!leaf) return false;
    int n = snprintf(expected, sizeof(expected), "zcl.dev_proof_failure_recorded.v1\n"
        "attempt=%s\nlocal=1111111111111111111111111111111111111111\n"
        "base=2222222222222222222222222222222222222222\nrequest_sha3=%s\nfailure_sha3=%s\n"
        "recorded_unix=%lld\nrecorded_monotonic_us=%lld\n", leaf + 1,
        request, failure, got_wall, got_mono);
    *wall = (int64_t)got_wall;
    *mono = (int64_t)got_mono;
    return n > 0 && n < (int)sizeof(expected) && strcmp(expected, record) == 0;
}

static const char ic_failure_record_local[] = "1111111111111111111111111111111111111111";
static const char ic_failure_record_base[] = "2222222222222222222222222222222222222222";
static const char ic_failure_record_reason[] = "child_proof_failed_exit_2";

static bool ic_binding_status(const char *root, const char *attempt, bool expected)
{
    struct zcl_dev_proof_status status = {0};
    if (!zcl_dev_proof_status_read(root, ic_failure_record_local, ic_failure_record_base, &status) ||
        status.state != ZCL_DEV_PROOF_STATE_FAILED || status.failure_identity.valid != expected) return false;
    if (!expected) return true;
    char canonical[4096], request[65], archive[65];
    if (!realpath(root, canonical) ||
        !ic_failure_record_hash(attempt, "request", "zcl.dev_proof_failure_recorded.request.v1", request) ||
        !ic_failure_record_hash(attempt, "logs/failure.txt", "zcl.dev_proof_failure_recorded.failure.v1", archive)) return false;
    return strcmp(status.failure_identity.canonical_root, canonical) == 0 &&
        strcmp(status.failure_identity.attempt, strrchr(attempt, '/') + 1) == 0 &&
        strcmp(status.failure_identity.request_sha3, request) == 0 &&
        strcmp(status.failure_identity.archive_sha3, archive) == 0;
}

static bool ic_binding_settle(const char *root, char attempt[4096])
{
    return zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
        ic_failure_record_base, attempt, 4096) &&
        zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
        ic_failure_record_base, attempt, ic_failure_record_reason);
}

static bool ic_repair_dispatch(const char *path, struct json_value *input,
    struct zcl_command_reply *reply)
{
    struct zcl_command_request request = {
        .spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL), .input = input
    };
    char why[256] = {0};
    zcl_command_reply_init(reply, "zcl.dev_proof_status.v1");
    if (!request.spec || !zcl_command_registry_input_validate(request.spec, input, why, sizeof(why)))
        return false;
    zcl_native_dev_proof_dispatch(&request, reply);
    return true;
}

static bool ic_repair_binding(const struct json_value *input, const struct json_value *route,
    const struct zcl_dev_proof_failure_identity *id)
{
    uint8_t actual[96], expected[96];
    size_t size;
    const char *encoded = json_get_str(json_get(route, "binding_b64"));
    return zbase64_decode(encoded, strlen(encoded), actual, sizeof(actual), &size) &&
        size == sizeof(actual) && zcl_hex_decode_lower(id->archive_sha3, expected, 32) &&
        zcl_hex_decode_lower(json_get_str(json_get(input, "publisher_signer")), expected + 32, 32) &&
        zcl_hex_decode_lower(json_get_str(json_get(input, "target_identity_root")), expected + 64, 32) &&
        !memcmp(actual, expected, sizeof(actual));
}

static bool ic_repair_route(struct json_value *input, const char *command, const char *fallback,
    const struct zcl_dev_proof_failure_identity *id)
{
    struct zcl_command_reply reply;
    bool ok = ic_repair_dispatch(command, input, &reply) && reply.next_count == 2 &&
        !strcmp(reply.next[0].command, "dev.proof.repair-packet") &&
        !strcmp(reply.next[1].command, fallback);
    struct json_value route = {0};
    const char *wire = reply.next[0].input_json;
    ok = ok && json_read(&route, wire, strlen(wire)) &&
        !strcmp(json_get_str(json_get(&route, "root")), id->canonical_root) &&
        !strcmp(json_get_str(json_get(&route, "bound_attempt")), id->attempt) &&
        ic_repair_binding(input, &route, id);
    const char *keys[] = {"bundle", "target_ref"};
    for (size_t i = 0; ok && i < 2; i++)
        ok = !strcmp(json_get_str(json_get(&route, keys[i])), json_get_str(json_get(input, keys[i])));
    zcl_command_reply_free(&reply);
    if (ok) {
        /* This fixture has real native history but no signed bundle. The
         * route must reach signed verification and refuse the absent file. */
        ok = ic_repair_dispatch("dev.proof.repair-packet", &route, &reply) &&
            !strcmp(reply.error.code, "REPAIR_PACKET_SOURCE_REFUSED");
        zcl_command_reply_free(&reply);
    }
    if (ok) {
        struct json_value *binding = json_get_mut(&route, "binding_b64");
        binding->val.s[0] = binding->val.s[0] == 'A' ? 'B' : 'A';
        ok = ic_repair_dispatch("dev.proof.repair-packet", &route, &reply) &&
            !strcmp(reply.error.code, "BAD_FAILURE_IDENTITY_INPUT");
        zcl_command_reply_free(&reply);
    }
    json_free(&route);
    return ok;
}

static bool ic_repair_boundary(struct json_value *input)
{
    struct zcl_command_reply reply;
    bool ok = ic_repair_dispatch("dev.proof.status", input, &reply) && reply.next_count == 2;
    size_t original = ok ? strlen(reply.next[0].input_json) : 0;
    zcl_command_reply_free(&reply);
    struct json_value *bundle = json_get_mut(input, "bundle");
    if (!ok || original > 511 || !bundle) return false;
    size_t length = strlen(json_get_str(bundle)) + 511 - original;
    char pad[513];
    memset(pad, 'x', sizeof(pad));
    for (size_t i = 0; i < 2; i++) {
        pad[length + i] = 0;
        json_set_str(bundle, pad);
        pad[length + i] = 'x';
        ok = ic_repair_dispatch("dev.proof.status", input, &reply);
        if (!i)
            ok = ok && reply.next_count == 2 && strlen(reply.next[0].input_json) == 511 &&
                !strcmp(reply.next[0].command, "dev.proof.repair-packet");
        else
            ok = ok && reply.next_count == 1 && !strcmp(reply.next[0].command, "dev.proof.retry") &&
                !strcmp(json_get_str(json_get(&reply.data, "repair_packet_error")), "input_too_large");
        zcl_command_reply_free(&reply);
        if (!ok) return false;
    }
    return true;
}

static bool ic_repair_candidate(const struct dlx_rig *rig, const char *base,
    const uint8_t signer[32], uint8_t root[32])
{
    struct vcs_zcode_task_v1 task = {
        .schema_version = 1, .capabilities = VCS_ZCODE_TASK_CAP_SOURCE_READ |
            VCS_ZCODE_TASK_CAP_CANDIDATE_WRITE,
        .max_changed_files = 2, .max_patch_bytes = 1024, .max_context_bytes = 1024,
        .max_cpu_seconds = 1, .max_memory_bytes = 1048576,
        .max_output_bytes = 1024, .expires_unix = 2000,
    };
    uint8_t *roots[] = {task.dependency_lock_root, task.toolchain_capsule_root,
        task.write_scope_root, task.acceptance_tests_root, task.proof_policy_root,
        task.model_policy_root, task.goal_root};
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) memset(roots[i], 1, 32);
    struct vcs_zcode_candidate_v1 candidate = {
        .schema_version = 1, .sequence = 1, .created_unix = 1000,
    };
    const char *checkout[] = {"checkout", "--quiet", "--detach", base, NULL};
    const char *restore[] = {"checkout", "--quiet", "main", NULL};
    char seed[700], change[700];
    snprintf(seed, sizeof(seed), "%s/seed.txt", rig->clone);
    snprintf(change, sizeof(change), "%s/change.txt", rig->clone);
    /* Match the Git manifest even under a private fixture umask. */
    if (dlx_git(rig->clone, checkout) || chmod(seed, 0644) ||
        vcs_tree_capture_path(rig->clone, task.source_root) || dlx_git(rig->clone, restore) ||
        chmod(change, 0644) || vcs_tree_capture_path(rig->clone, candidate.candidate_source_root))
        return false;
    memcpy(candidate.base_source_root, task.source_root, 32);
    memcpy(candidate.author_pubkey, signer, 32);
    memset(candidate.patch_root, 3, 32);
    memset(candidate.adapter_policy_root, 4, 32);
    uint8_t tw[VCS_ZCODE_TASK_WIRE_BYTES], cw[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    return vcs_zcode_task_root(&task, candidate.task_root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_task_serialize(&task, tw) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(rig->clone, candidate.task_root, tw, sizeof(tw)) &&
        vcs_zcode_candidate_root(&candidate, root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_serialize(&candidate, cw) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(rig->clone, root, cw, sizeof(cw));
}

static bool ic_repair_publish(const struct dlx_rig *rig, const char *base,
    uint8_t roots[4][32])
{
    /* RFC 8032 section 7.1, test 1. Public test material only. */
    uint8_t secret[32];
    if (!zcl_hex_decode_lower("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", secret, 32) ||
        !zcl_hex_decode_lower("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", roots[2], 32))
        return false;
    struct vcs_zcode_publication_v1 intent = {
        .schema_version = 1, .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
        .target_ref = "refs/heads/main", .created_unix = 1001,
    };
    memset(intent.proof_set_root, 5, 32);
    memset(intent.target_identity_root, 6, 32);
    memcpy(roots[3], intent.target_identity_root, 32);
    memset(intent.authority_root, 7, 32);
    if (!ic_repair_candidate(rig, base, roots[2], intent.candidate_root) ||
        !zcl_hex_decode_lower(base, intent.expected_base, 20) ||
        !zcl_hex_decode_lower(rig->tip, intent.head_commit, 20) ||
        vcs_zcode_publication_seal(&intent, secret, roots[2]) != VCS_ZCODE_DEV_OK ||
        !vcs_zcode_publication_store_verified(rig->clone, &intent, roots[2], roots[0])) return false;
    struct vcs_zcode_publication_attachment_v1 attachment = {.schema_version = 1, .created_unix = 1002};
    memcpy(attachment.publication_root, roots[0], 32);
    memcpy(attachment.expected_base, intent.expected_base, 32);
    memcpy(attachment.head_commit, intent.head_commit, 32);
    return zcl_hex_decode_lower("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            attachment.bundle_sha256, 32) &&
        vcs_zcode_publication_attachment_seal(&attachment, secret, roots[2]) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_attachment_store_verified(rig->clone, &attachment, roots[2], roots[1]);
}

static int test_ic_signed_repair(void)
{
    int failures = 0;
    TEST("proof repair: signed source yields exact feedback through compact status action") {
        struct dlx_rig rig;
        char base[64], bundle[700], attempt[4096], signer[65], target[65];
        uint8_t roots[4][32];
        ASSERT(dlx_rig_make(&rig, "compact_repair"));
        ASSERT(dlx_origin_main(&rig, base));
        ASSERT(dlx_write_dep(rig.clone, ".git/info/exclude", ".zvcs/\n"));
        ASSERT(ic_repair_publish(&rig, base, roots));
        snprintf(bundle, sizeof(bundle), "%s/.zvcs/test.bundle", rig.clone);
        ASSERT(dlx_write(bundle, "abc"));
        struct zcl_dev_git_source_pair_check pair;
        struct zcl_dev_proof_status status;
        ASSERT(zcl_dev_proof_enqueue_source(rig.clone, roots[0], roots[1], bundle, roots[2],
            roots[3], "refs/heads/main", base, rig.tip, 67108864, 10000, NULL, &pair, &status));
        ASSERT(zcl_dev_proof_test_claim_request(rig.clone, rig.tip, base, attempt, sizeof(attempt)));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(rig.clone, rig.tip, base, attempt,
            "proof_test_failed\ntest test_dev_proof_failure_source: isolated diagnostic"));
        zcl_hex_encode(roots[2], 32, signer);
        zcl_hex_encode(roots[3], 32, target);
        struct json_value input = {0}, route = {0};
        json_set_object(&input);
        const char *keys[] = {"root", "local_commit", "remote_base", "bundle",
            "publisher_signer", "target_identity_root", "target_ref"};
        const char *values[] = {rig.clone, rig.tip, base, bundle, signer, target, "refs/heads/main"};
        for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
            ASSERT(json_push_kv_str(&input, keys[i], values[i]));
        struct zcl_command_reply reply;
        ASSERT(ic_repair_dispatch("dev.proof.status", &input, &reply));
        ASSERT(reply.next_count == 2);
        ASSERT_STR_EQ(reply.next[0].command, "dev.proof.repair-packet");
        ASSERT(json_read(&route, reply.next[0].input_json, strlen(reply.next[0].input_json)));
        zcl_command_reply_free(&reply);
        ASSERT(ic_repair_dispatch("dev.proof.repair-packet", &route, &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "packet_kind")), "zcl.dev_proof_repair_packet.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "failure_reason")), "proof_test_failed");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "failure_feedback")),
            "test test_dev_proof_failure_source: isolated diagnostic");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "suggested_test_group")), "test_dev_proof_failure_source");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "test_group_status")), "known");
        zcl_command_reply_free(&reply);
        json_free(&route);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_repair_route(void)
{
    int failures = 0;
    TEST("proof repair: only a settled v2 failure routes exact bounded diagnostics") {
        char root[4096], attempt[4096], body[1024];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "repair");
        const char hash[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(snprintf(body, sizeof(body), "zcl.dev_proof_request.v2\n%s\n%s\n1700000000\n1\n"
            "%s\n%s\n%s\n%s\n%s\n%s\n", ic_failure_record_local, ic_failure_record_base,
            hash, hash, hash, hash, hash, hash) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(attempt, "request", body));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, ic_failure_record_local, ic_failure_record_base, &status));
        ASSERT(status.failure_identity.valid && status.failure_identity.request_source.present);
        struct json_value input = {0};
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "root", root));
        ASSERT(json_push_kv_str(&input, "local_commit", ic_failure_record_local));
        ASSERT(json_push_kv_str(&input, "remote_base", ic_failure_record_base));
        ASSERT(json_push_kv_str(&input, "bundle", "missing.bundle"));
        ASSERT(json_push_kv_str(&input, "publisher_signer", hash));
        struct zcl_command_reply reply;
        ASSERT(ic_repair_dispatch("dev.proof.status", &input, &reply));
        const struct json_value *missing = json_get(&reply.data, "repair_packet_missing_or_invalid");
        ASSERT(json_size(missing) == 2);
        ASSERT_STR_EQ(json_get_str(json_at(missing, 0)), "target_identity_root");
        ASSERT_STR_EQ(json_get_str(json_at(missing, 1)), "target_ref");
        ASSERT(reply.next_count == 1);
        ASSERT_STR_EQ(reply.next[0].command, "dev.proof.retry");
        zcl_command_reply_free(&reply);
        ASSERT(json_push_kv_str(&input, "target_identity_root",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        ASSERT(json_push_kv_str(&input, "target_ref", "refs/heads/main"));
        ASSERT(ic_repair_route(&input, "dev.proof.status", "dev.proof.retry", &status.failure_identity));
        ASSERT(ic_repair_route(&input, "dev.proof.wait", "dev.proof.status", &status.failure_identity));
        ASSERT(ic_repair_boundary(&input));
        json_free(&input);
        for (int i = 0; i < 2; i++) {
            status.failure_identity.request_source.present = i != 0;
            if (i) status.state = ZCL_DEV_PROOF_STATE_NO_VERDICT;
            zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
            zcl_dev_proof_status_conclude(&reply, &status);
            ASSERT(!json_get(&reply.data, "repair_packet_missing_or_invalid"));
            ASSERT(reply.next_count == 1);
            ASSERT_STR_EQ(reply.next[0].command, "dev.proof.retry");
            zcl_command_reply_free(&reply);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

extern bool zcl_dev_proof_test_attempt_id_valid(const char *id);

static bool ic_attempt_record(const char *attempt, char line[512], char id[65])
{
    char path[4300], leaf[192], local[65], base[65];
    if (snprintf(path, sizeof(path), "%s/phases.txt", attempt) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    bool ok = fgets(line, 512, f) != NULL;
    if (fclose(f) != 0) ok = false;
    int end = 0;
    return ok && sscanf(line, "step=attempt proof_attempt_id=%64s attempt=%191s local=%64s base=%64s%n",
        id, leaf, local, base, &end) == 4 && strcmp(line + end, "\n") == 0 &&
        zcl_dev_proof_test_attempt_id_valid(id) && strrchr(attempt, '/') &&
        strcmp(leaf, strrchr(attempt, '/') + 1) == 0 &&
        strcmp(local, ic_failure_record_local) == 0 &&
        strcmp(base, ic_failure_record_base) == 0;
}

static bool ic_attempt_status_id(const char *root, const char *expected)
{
    struct zcl_dev_proof_status status = {0};
    if (!zcl_dev_proof_status_read(root, ic_failure_record_local, ic_failure_record_base, &status))
        return false;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
    zcl_dev_proof_status_conclude(&reply, &status);
    const char *got = json_get_str(json_get(&reply.data, "proof_attempt_id"));
    bool ok = got && strcmp(got, expected) == 0;
    zcl_command_reply_free(&reply);
    return ok;
}

static int test_ic_proof_attempt_id(void)
{
    int failures = 0;
    TEST("proof attempt ID: first record binds pair and settled status") {
        char root[4096], attempt[4096], line[512], id[65], lease[512], body[512], path[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_id");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(ic_attempt_record(attempt, line, id));
        ASSERT(snprintf(lease, sizeof(lease), ".cache/zcl-dev-proof/leases/%s-%s.lease",
            ic_failure_record_local, ic_failure_record_base) < (int)sizeof(lease));
        ASSERT(snprintf(body, sizeof(body), "%s %ld %lld %s\n",
            strrchr(attempt, '/') + 1, (long)getpid(), (long long)time(NULL), id) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, lease, body));
        ASSERT(ic_attempt_status_id(root, id));
        char wrong[65]; memcpy(wrong, id, sizeof(wrong));
        wrong[0] = wrong[0] == '0' ? '1' : '0';
        ASSERT(snprintf(body, sizeof(body), "%s %ld %lld %s\n",
            strrchr(attempt, '/') + 1, (long)getpid(), (long long)time(NULL), wrong) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, lease, body));
        ASSERT(ic_attempt_status_id(root, "unknown"));
        wrong[0] = 'A';
        ASSERT(snprintf(body, sizeof(body), "%s %ld %lld %s\n",
            strrchr(attempt, '/') + 1, (long)getpid(), (long long)time(NULL), wrong) < (int)sizeof(body));
        ASSERT(ic_proof_private_write(root, lease, body));
        ASSERT(ic_attempt_status_id(root, "unknown"));
        ASSERT(snprintf(path, sizeof(path), "%s/%s", root, lease) < (int)sizeof(path));
        ASSERT(unlink(path) == 0);
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(ic_attempt_status_id(root, id));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(ic_attempt_record(attempt, line, id));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, "proof_producer_source_mismatch"));
        ASSERT(ic_attempt_status_id(root, id));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_retry(void)
{
    int failures = 0;
    TEST("proof attempt RETRY: same pair gets distinct identities") {
        char root[4096], a[4096], b[4096], line[512], first[65], second[65];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_retry");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, a, sizeof(a)));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, b, sizeof(b)));
        ASSERT(ic_attempt_record(a, line, first) && ic_attempt_record(b, line, second));
        ASSERT(strcmp(a, b) != 0 && strcmp(first, second) != 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_legacy(void)
{
    int failures = 0;
    TEST("proof attempt LEGACY: unbound archive reports unknown") {
        char root[4096], attempt[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_legacy");
        ASSERT(ic_history_fixture(root, "legacy", "child_proof_failed_exit_2", attempt));
        ASSERT(ic_proof_private_write(root,
            ".cache/zcl-dev-proof/1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.failed",
            "child_proof_failed_exit_2"));
        ASSERT(ic_attempt_status_id(root, "unknown"));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_format(void)
{
    int failures = 0;
    TEST("proof attempt FORMAT: uppercase short and nonhex are rejected") {
        char id[65];
        memset(id, 'a', 64); id[64] = 0;
        ASSERT(zcl_dev_proof_test_attempt_id_valid(id));
        id[0] = 'A'; ASSERT(!zcl_dev_proof_test_attempt_id_valid(id));
        id[0] = 'g'; ASSERT(!zcl_dev_proof_test_attempt_id_valid(id));
        id[0] = 'a'; id[63] = 0; ASSERT(!zcl_dev_proof_test_attempt_id_valid(id));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_worker_reset(void)
{
    int failures = 0;
    TEST("proof attempt reset: worker keeps binding, replaces legacy, refuses corrupt") {
        char root[4096], attempt[4096], foreign[4096], line[512], foreign_line[512];
        char id[65], foreign_id[65], path[4300], other[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_reset");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(ic_attempt_record(attempt, line, id));
        ASSERT(snprintf(path, sizeof(path), "%s/phases.txt", attempt) < (int)sizeof(path));
        FILE *f = fopen(path, "a"); ASSERT(f != NULL);
        ASSERT(fputs("step=old cause=none exit=0\n", f) >= 0);
        ASSERT(fclose(f) == 0);
        ASSERT(zcl_dev_proof_test_worker_reset(root, ic_failure_record_local, ic_failure_record_base, attempt, id) == ZCL_TEST_ID_BOUND);
        ASSERT(ic_bytes_equal(path, line, strlen(line)));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, foreign, sizeof(foreign)));
        ASSERT(ic_attempt_record(foreign, foreign_line, foreign_id));
        ASSERT(ic_proof_private_write(foreign, "phases.txt", line));
        ASSERT(zcl_dev_proof_test_worker_reset(root, ic_failure_record_local, ic_failure_record_base, foreign, foreign_id) == ZCL_TEST_ID_UNKNOWN);
        ASSERT(snprintf(other, sizeof(other), "%s/phases.txt", foreign) < (int)sizeof(other));
        ASSERT(ic_bytes_equal(other, line, strlen(line)));
        ASSERT(ic_proof_private_write(attempt, "phases.txt", "step=old cause=none exit=0\n"));
        ASSERT(zcl_dev_proof_test_worker_reset(root, ic_failure_record_local, ic_failure_record_base, attempt, id) == ZCL_TEST_ID_BOUND);
        ASSERT(ic_bytes_equal(path, line, strlen(line)));
        ASSERT(unlink(path) == 0);
        ASSERT(zcl_dev_proof_test_worker_reset(root, ic_failure_record_local, ic_failure_record_base, attempt, id) == ZCL_TEST_ID_BOUND);
        ASSERT(ic_bytes_equal(path, line, strlen(line)));
        ASSERT(ic_proof_private_write(attempt, "phases.txt", "step=attempt proof_attempt_id=bad\n"));
        ASSERT(zcl_dev_proof_test_worker_reset(root, ic_failure_record_local, ic_failure_record_base, attempt, id) == ZCL_TEST_ID_REFUSED);
        ASSERT(ic_bytes_equal(path, "step=attempt proof_attempt_id=bad\n",
                              sizeof("step=attempt proof_attempt_id=bad\n") - 1));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_evidence(void)
{
    int failures = 0;
    TEST("proof attempt evidence: identity does not consume a step slot") {
        char root[4096], attempt[4096], path[4300], step[48] = {0};
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_evidence");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(snprintf(path, sizeof(path), "%s/phases.txt", attempt) < (int)sizeof(path));
        FILE *f = fopen(path, "a"); ASSERT(f != NULL);
        for (unsigned i = 0; i < 63; ++i) ASSERT(fputs("step=padding cause=none exit=0\n", f) >= 0);
        ASSERT(fputs("step=test cause=failed exit=1\nstep=overflow cause=none exit=0\n", f) >= 0);
        ASSERT(fclose(f) == 0);
        ASSERT(zcl_dev_proof_test_evidence_phases(path, step, sizeof(step)));
        ASSERT_STR_EQ(step, "test");
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_binding_attempts(void)
{
    int failures = 0;
    TEST("proof binding: identical failure payloads retain distinct exact attempts and legacy retry contracts") {
        char root[4096], a[4096], b[4096], marker[4096], archive[4300], old[2049]; size_t size;
        test_make_tmpdir(root, sizeof(root), "impact_composition", "binding_attempts");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "isolated binding retry\n"));
        ASSERT(ic_binding_settle(root, a)); ASSERT(ic_binding_status(root, a, true));
        ASSERT(zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker)));
        ASSERT(ic_failure_record_read(marker, old, sizeof(old), &size));
        ASSERT(zcl_dev_proof_test_text_reader(marker, 4)); /* unchanged legacy reason/remainder parser */
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", a) < (int)sizeof(archive));
        ASSERT(ic_bytes_equal(archive, old, size)); /* unchanged old retry exact-byte contract */
        ASSERT(ic_binding_settle(root, b)); ASSERT(strcmp(a, b) != 0);
        ASSERT(ic_binding_status(root, b, true)); ASSERT(!ic_bytes_equal(marker, old, size));
        /* Archive B can exist while atomic marker still names A: no latest-pair inference. */
        ASSERT(ic_proof_private_write(root, marker + strlen(root) + 1, old));
        ASSERT(ic_binding_status(root, a, true));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_retry(root, ic_failure_record_local, ic_failure_record_base, &status));
        ASSERT(!status.failure_identity.valid); /* queued/new proof must clear stale identity */
        ASSERT(test_rm_rf_recursive(root) == 0); PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_binding_refusals(void)
{
    int failures = 0;
    TEST("proof binding: request/archive tamper and unsafe exact attempt never receive identity") {
        char root[4096], a[4096], marker[4096], original[2049], archive[4300], request[4300], raw_request[320];
        size_t size, request_size;
        test_make_tmpdir(root, sizeof(root), "impact_composition", "binding_refuse");
        ASSERT(ic_binding_settle(root, a));
        ASSERT(zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker)));
        ASSERT(ic_failure_record_read(marker, original, sizeof(original), &size));
        ASSERT(snprintf(request, sizeof(request), "%s/request", a) < (int)sizeof(request));
        ASSERT(ic_failure_record_read(request, raw_request, sizeof(raw_request), &request_size));
        ASSERT(ic_proof_private_write(a, "request", "invalid request\n")); ASSERT(ic_binding_status(root, a, false));
        ASSERT(ic_proof_private_write(a, "request", raw_request));
        ASSERT(ic_proof_private_write(a, "logs/failure.txt", "different failure")); ASSERT(ic_binding_status(root, a, false));
        ASSERT(ic_proof_private_write(a, "logs/failure.txt", original));
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", a) < (int)sizeof(archive));
        ASSERT(unlink(archive) == 0); ASSERT(symlink(marker, archive) == 0);
        ASSERT(ic_binding_status(root, a, false));
        ASSERT(ic_bytes_equal(marker, original, size));
        ASSERT(test_rm_rf_recursive(root) == 0); PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_binding_shape(void)
{
    int failures = 0;
    TEST("proof binding: absent legacy and reserved malformed/ambiguous trailers fail attribution closed") {
        char root[4096], a[4096], marker[4096], original[2049], changed[2049], leaf[144], request[65];
        size_t size, payload;
        test_make_tmpdir(root, sizeof(root), "impact_composition", "binding_shape");
        ASSERT(ic_binding_settle(root, a));
        ASSERT(zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker)));
        ASSERT(ic_failure_record_read(marker, original, sizeof(original), &size));
        ASSERT(zcl_dev_proof_failure_binding_decode(original, size, leaf, request, &payload) == 1);
        ASSERT(payload == strlen(ic_failure_record_reason));
        ASSERT(memcmp(original, ic_failure_record_reason, payload) == 0);
        snprintf(changed, sizeof(changed), "%s", original);
        char *attempt = strstr(changed, "\nattempt="); ASSERT(attempt != NULL); attempt[9] = '/';
        ASSERT(zcl_dev_proof_failure_binding_decode(changed, strlen(changed), leaf, request, &payload) == -1);
        ASSERT(ic_proof_private_write(root, marker + strlen(root) + 1, changed)); ASSERT(ic_binding_status(root, a, false));
        ASSERT(snprintf(changed, sizeof(changed), "%s\nzcl.dev_proof_failure_binding.v1\n", original) < (int)sizeof(changed));
        ASSERT(zcl_dev_proof_failure_binding_decode(changed, strlen(changed), leaf, request, &payload) == -1);
        ASSERT(ic_proof_private_write(root, marker + strlen(root) + 1, ic_failure_record_reason));
        ASSERT(ic_binding_status(root, a, false)); ASSERT(zcl_dev_proof_test_text_reader(marker, 4));
        ASSERT(test_rm_rf_recursive(root) == 0); PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_binding_capacity(void)
{
    int failures = 0;
    TEST("proof binding: capacity fallback preserves all diagnostic bytes and remains legacy unknown") {
        char root[4096], a[4096], diagnostic[1901], marker[4096], archive[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "binding_capacity");
        memset(diagnostic, 'x', sizeof(diagnostic) - 1); diagnostic[sizeof(diagnostic) - 1] = 0;
        memcpy(diagnostic, "child_proof_failed_exit_2\n", 26);
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, a, sizeof(a)));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, a, diagnostic));
        ASSERT(zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker)));
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", a) < (int)sizeof(archive));
        ASSERT(ic_failure_bytes_equal(marker, diagnostic, strlen(diagnostic)));
        ASSERT(ic_failure_bytes_equal(archive, diagnostic, strlen(diagnostic)));
        ASSERT(ic_binding_status(root, a, false));
        ASSERT(test_rm_rf_recursive(root) == 0); PASS();
    } _test_next:;
    return failures;
}

static bool ic_binding_edge(const char *root, size_t payload_size, bool expected)
{
    char attempt[4096], diagnostic[2049], marker[4096];
    if (payload_size < 1000 || payload_size >= sizeof(diagnostic)) return false;
    memset(diagnostic, 'x', payload_size); diagnostic[payload_size] = 0;
    memcpy(diagnostic, "child_proof_failed_exit_2\n", 26);
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
        ic_failure_record_base, attempt, sizeof(attempt)) ||
        !zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
        ic_failure_record_base, attempt, diagnostic) ||
        !zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker))) return false;
    if (!zcl_dev_proof_test_text_reader(marker, 4) || !ic_binding_status(root, attempt, expected)) return false;
    return expected || ic_failure_bytes_equal(marker, diagnostic, payload_size);
}

static int test_ic_proof_binding_legacy_edges(void)
{
    int failures = 0;
    TEST("proof binding: exact2048 envelope falls back and exact2047 remains old-reader compatible") {
        char root[4096], attempt[4096], marker[4096], record[2049], leaf[144], request[65]; size_t size, payload;
        test_make_tmpdir(root, sizeof(root), "impact_composition", "binding_edge");
        ASSERT(ic_binding_settle(root, attempt));
        ASSERT(zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker)));
        ASSERT(ic_failure_record_read(marker, record, sizeof(record), &size));
        ASSERT(zcl_dev_proof_failure_binding_decode(record, size, leaf, request, &payload) == 1);
        ASSERT(payload == 25); /* original length has two digits; edge length has four */
        size_t edge = 2048 - (size - payload) - 2;
        ASSERT(edge >= 1000 && edge < 10000);
        ASSERT(ic_binding_edge(root, edge, false));
        ASSERT(ic_binding_edge(root, edge - 1, true));
        ASSERT(test_rm_rf_recursive(root) == 0); PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_binding_legacy_newlines(void)
{
    int failures = 0;
    TEST("proof binding: legacy LF CRLF CR and trailing evidence normalization is preserved") {
        char root[4096], attempt[4096], marker[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "binding_legacy_newlines");
        ASSERT(ic_binding_settle(root, attempt));
        ASSERT(zcl_dev_proof_failure_path(root, ic_failure_record_local, ic_failure_record_base, marker, sizeof(marker)));
        const char *records[] = {"reason\n", "reason\r\n", "reason\r", "reason\nevidence\r\n\r\n"};
        for (size_t i = 0; i < sizeof(records) / sizeof(records[0]); i++) {
            ASSERT(ic_proof_private_write(root, marker + strlen(root) + 1, records[i]));
            struct zcl_dev_proof_status status = {0};
            ASSERT(zcl_dev_proof_status_read(root, ic_failure_record_local, ic_failure_record_base, &status));
            ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED && !status.failure_identity.valid);
            ASSERT_STR_EQ(status.detail, "reason");
            ASSERT_STR_EQ(status.evidence, i == 3 ? "evidence" : "");
            ASSERT(ic_bytes_equal(marker, records[i], strlen(records[i])));
        }
        ASSERT(test_rm_rf_recursive(root) == 0); PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_failure_record_time(void)
{
    int failures = 0;
    TEST("proof failure recording: native archive binds recording clocks and never refreshes existing time") {
        char root[4096], attempt[4096], metadata[4300], record[1024];
        char request_path[4300], original_request[320], archive[4300], original_archive[2049];
        size_t size, request_size, archive_size;
        test_make_tmpdir(root, sizeof(root), "impact_composition", "failure_time");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "isolated recording retry fixture\n"));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(snprintf(metadata, sizeof(metadata), "%s/logs/failure-time.v1", attempt) < (int)sizeof(metadata));
        ASSERT(snprintf(request_path, sizeof(request_path), "%s/request", attempt) < (int)sizeof(request_path));
        ASSERT(ic_failure_record_read(request_path, original_request, sizeof(original_request), &request_size));
        int64_t wall_before = platform_time_wall_unix(), mono_before = platform_time_monotonic_us();
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", attempt) < (int)sizeof(archive));
        ASSERT(ic_failure_record_read(archive, original_archive, sizeof(original_archive), &archive_size));
        ASSERT(ic_failure_record_read(metadata, record, sizeof(record), &size));
        int64_t wall, mono;
        ASSERT(ic_failure_record_bound(attempt, record, &wall, &mono));
        ASSERT(wall >= wall_before && wall <= platform_time_wall_unix());
        ASSERT(mono >= mono_before && mono <= platform_time_monotonic_us());
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, "different repeated settlement reason"));
        ASSERT(ic_bytes_equal(metadata, record, size));
        ASSERT(ic_failure_record_bound(attempt, record, &wall, &mono));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, ic_failure_record_local, ic_failure_record_base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT_STR_EQ(status.detail, ic_failure_record_reason);
        /* A changed bound input cannot gain a new authoritative clock. */
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", "tampered bytes\n"));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(ic_bytes_equal(metadata, record, size));
        ASSERT(!ic_failure_record_bound(attempt, record, &wall, &mono));
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", original_archive));
        ASSERT(ic_proof_private_write(attempt, "request", "zcl.dev_proof_request.v1\n"
            "1111111111111111111111111111111111111111\n"
            "2222222222222222222222222222222222222222\n1700000000\n1\n"));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(ic_bytes_equal(metadata, record, size));
        ASSERT(!ic_failure_record_bound(attempt, record, &wall, &mono));
        ASSERT(ic_proof_private_write(attempt, "request", original_request));
        ASSERT(ic_bytes_equal(request_path, original_request, request_size));
        ASSERT(ic_failure_record_bound(attempt, record, &wall, &mono));
        ASSERT(zcl_dev_proof_retry(root, ic_failure_record_local, ic_failure_record_base, &status));
        ASSERT(ic_bytes_equal(metadata, record, size));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_failure_record_unknown_time(void)
{
    int failures = 0;
    TEST("proof failure recording: archive-only crash and explicit retry preserve unknown time") {
        char root[4096], attempt[4096], metadata[4300], archive[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "failure_unknown_time");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "isolated native retry fixture\n"));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(snprintf(metadata, sizeof(metadata), "%s/logs/failure-time.v1", attempt) < (int)sizeof(metadata));
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", attempt) < (int)sizeof(archive));
        /* Model the existing atomic-write crash boundary without killing a
         * worker: archive exists, sidecar and pair projection do not. */
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", ic_failure_record_reason));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(access(metadata, F_OK) != 0 && errno == ENOENT);
        ASSERT(ic_bytes_equal(archive, ic_failure_record_reason, strlen(ic_failure_record_reason)));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_retry(root, ic_failure_record_local, ic_failure_record_base, &status));
        ASSERT(access(metadata, F_OK) != 0 && errno == ENOENT);
        ASSERT(ic_bytes_equal(archive, ic_failure_record_reason, strlen(ic_failure_record_reason)));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_failure_record_refusals(void)
{
    int failures = 0;
    TEST("proof failure recording: unusable archive or mismatched request cannot mint time") {
        char root[4096], attempt[4096], metadata[4300], archive[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "failure_time_refuse");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, attempt, sizeof(attempt)));
        ASSERT(snprintf(metadata, sizeof(metadata), "%s/logs/failure-time.v1", attempt) < (int)sizeof(metadata));
        ASSERT(snprintf(archive, sizeof(archive), "%s/logs/failure.txt", attempt) < (int)sizeof(archive));
        ASSERT(mkdir(archive, 0700) == 0);
        ASSERT(!zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(access(metadata, F_OK) != 0 && errno == ENOENT);
        ASSERT(rmdir(archive) == 0);
        ASSERT(ic_proof_private_write(attempt, "request", "zcl.dev_proof_request.v1\n"
            "3333333333333333333333333333333333333333\n"
            "2222222222222222222222222222222222222222\n1700000000\n1\n"));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
            ic_failure_record_base, attempt, ic_failure_record_reason));
        ASSERT(access(metadata, F_OK) != 0 && errno == ENOENT);
        ASSERT(ic_bytes_equal(archive, ic_failure_record_reason, strlen(ic_failure_record_reason)));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

struct ic_recording_history {
    size_t count;
    struct zcl_dev_proof_history_failure row;
};

static bool ic_recording_history_visit(const struct zcl_dev_proof_history_failure *row,
                                       void *context)
{
    struct ic_recording_history *seen = context;
    seen->count++;
    seen->row = *row;
    return true;
}

static bool ic_recording_history_state(const char *root,
                                        enum zcl_dev_proof_history_time_state expected)
{
    char canonical[4096];
    struct ic_recording_history seen = {0};
    if (!realpath(root, canonical) ||
        zcl_dev_proof_history_failures(canonical, ic_recording_history_visit, &seen) != ZCL_PROOF_HISTORY_COMPLETE ||
        seen.count != 1 || seen.row.time_state != expected ||
        seen.row.classification != ZCL_PROOF_HISTORY_FAILURE ||
        strcmp(seen.row.reason, ic_failure_record_reason) != 0) return false;
    if (expected == ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING)
        return seen.row.recorded_unix >= seen.row.request_started_unix &&
               seen.row.recorded_monotonic_us >= seen.row.request_started_monotonic_us;
    return seen.row.recorded_unix == 0 && seen.row.recorded_monotonic_us == 0;
}

static bool ic_recording_history_prepare(const char *root, char attempt[4096],
                                          char metadata[4300], char record[1024])
{
    size_t size;
    return zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
               ic_failure_record_base, attempt, 4096) &&
           zcl_dev_proof_test_failure_attempt_settle(root, ic_failure_record_local,
               ic_failure_record_base, attempt, ic_failure_record_reason) &&
           snprintf(metadata, 4300, "%s/logs/failure-time.v1", attempt) < 4300 &&
           ic_failure_record_read(metadata, record, 1024, &size);
}

static bool ic_recording_history_edit(const char *record, const char *prefix,
                                       const char *value, char changed[1024])
{
    const char *start = strstr(record, prefix);
    if (!start) return false;
    start += strlen(prefix);
    const char *end = strchr(start, '\n');
    if (!end) return false;
    int n = snprintf(changed, 1024, "%.*s%s%s", (int)(start - record), record, value, end);
    return n > 0 && n < 1024;
}

static int test_ic_proof_recording_history_bound(void)
{
    int failures = 0;
    TEST("proof time history: optional recording binds exact bytes while pair projection stays immaterial") {
        char root[4096], attempt[4096], metadata[4300], record[1024], changed[1024];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "recording_history");
        ASSERT(ic_recording_history_prepare(root, attempt, metadata, record));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING));
        ASSERT(ic_proof_private_write(root,
            ".cache/zcl-dev-proof/receipts/1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.receipt",
            "later pair projection, not an admitted receipt\n"));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING));
        ASSERT(unlink(metadata) == 0);
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_MISSING));
        /* Reader has no observation-now argument: a structurally bound future
         * recording is still the caller's future/window judgment, never PASS. */
        ASSERT(ic_recording_history_edit(record, "\nrecorded_unix=", "4102444800", changed));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", changed));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_recording_history_shape(void)
{
    int failures = 0;
    TEST("proof time history: truncated, extra, duplicate, binary and unsafe sidecars preserve unknown-time failure") {
        char root[4096], attempt[4096], metadata[4300], record[1024], changed[2048];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "recording_shape");
        ASSERT(ic_recording_history_prepare(root, attempt, metadata, record));
        (void)snprintf(changed, sizeof(changed), "%s", record);
        changed[strlen(changed) - 1] = 0;
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", changed));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        memset(changed, 'x', 1024);
        changed[1024] = 0;
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", changed));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        (void)snprintf(changed, sizeof(changed), "%s", record);
        changed[0] = 'X';
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", changed));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        (void)snprintf(changed, sizeof(changed), "%sextra=value\n", record);
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", changed));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        (void)snprintf(changed, sizeof(changed), "%srecorded_unix=1700000000\n", record);
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", changed));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", record));
        FILE *binary = fopen(metadata, "ab");
        ASSERT(binary != NULL);
        ASSERT(fputc(0, binary) == 0);
        ASSERT(fputs("recorded_unix=1700000000\n", binary) >= 0);
        ASSERT(fclose(binary) == 0);
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        ASSERT(unlink(metadata) == 0);
        ASSERT(ic_proof_private_write(attempt, "logs/time-target", record));
        ASSERT(symlink("time-target", metadata) == 0);
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        ASSERT(unlink(metadata) == 0);
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", record));
        ASSERT(chmod(metadata, 0660) == 0);
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        ASSERT(unlink(metadata) == 0);
        ASSERT(mkdir(metadata, 0700) == 0);
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_recording_history_mutations(const char *root, const char *attempt,
                                            const char *record)
{
    static const struct { const char *key, *value; } cases[] = {
        {"\nattempt=", "wrong-attempt"},
        {"\nlocal=", "3333333333333333333333333333333333333333"},
        {"\nbase=", "3333333333333333333333333333333333333333"},
        {"\nrequest_sha3=", "0000000000000000000000000000000000000000000000000000000000000000"},
        {"\nfailure_sha3=", "0000000000000000000000000000000000000000000000000000000000000000"},
        {"\nrecorded_unix=", "1"}, {"\nrecorded_monotonic_us=", "1"},
        {"\nrecorded_unix=", "0"}, {"\nrecorded_monotonic_us=", "0"},
        {"\nrecorded_unix=", "9223372036854775808"},
        {"\nrecorded_monotonic_us=", "9223372036854775808"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char changed[1024];
        if (!ic_recording_history_edit(record, cases[i].key, cases[i].value, changed) ||
            !ic_proof_private_write(attempt, "logs/failure-time.v1", changed) ||
            !ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE)) {
            fprintf(stderr, "recording history mutation failed: %s=%s\n", cases[i].key, cases[i].value);
            return false;
        }
    }
    return true;
}

static int test_ic_proof_recording_history_bindings(void)
{
    int failures = 0;
    TEST("proof time history: identity/hash mismatches and recording clock rollback preserve explicit unknown time") {
        char root[4096], attempt[4096], metadata[4300], record[1024];
        char request_path[4300], request[320];
        size_t size;
        test_make_tmpdir(root, sizeof(root), "impact_composition", "recording_bindings");
        ASSERT(ic_recording_history_prepare(root, attempt, metadata, record));
        ASSERT(ic_recording_history_mutations(root, attempt, record));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", record));
        ASSERT(snprintf(request_path, sizeof(request_path), "%s/request", attempt) < (int)sizeof(request_path));
        ASSERT(ic_failure_record_read(request_path, request, sizeof(request), &size));
        ASSERT(ic_proof_private_write(attempt, "request", "zcl.dev_proof_request.v1\n"
            "1111111111111111111111111111111111111111\n"
            "2222222222222222222222222222222222222222\n1700000000\n1\n"));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_UNUSABLE));
        ASSERT(ic_proof_private_write(attempt, "request", request));
        ASSERT(ic_recording_history_state(root, ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_observation_fixture(const char *root, char canonical[4096],
                                    char attempt[4096], char metadata[4300])
{
    return realpath(root, canonical) &&
        ic_history_fixture(canonical, "aaaaaa", ic_failure_record_reason, attempt) &&
        snprintf(metadata, 4300, "%s/logs/failure-observed.v1", attempt) < 4300;
}

static bool ic_observation_read(const char *root, const char *attempt,
    enum zcl_dev_proof_history_observation_state expected,
    struct zcl_dev_proof_history_failure *out)
{
    const char *leaf = strrchr(attempt, '/');
    if (!leaf || !zcl_dev_proof_history_failure_read(root, leaf + 1, out) ||
        out->classification != ZCL_PROOF_HISTORY_FAILURE || out->observation_state != expected)
        return false;
    if (expected != ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER)
        return out->observed_upper_unix == 0 && out->observed_upper_monotonic_us == 0;
    return out->observed_upper_unix >= out->request_started_unix &&
           out->observed_upper_monotonic_us >= out->request_started_monotonic_us;
}

static int test_ic_proof_observation_first(void)
{
    int failures = 0;
    TEST("proof observation: explicit create-once upper bound never rewrites archive or creates a proof lease") {
        char root[4096], canonical[4096], attempt[4096], metadata[4300], record[1024], lease[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "observation_first");
        ASSERT(ic_observation_fixture(root, canonical, attempt, metadata));
        struct zcl_dev_proof_history_failure row;
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_MISSING, &row));
        ASSERT(access(metadata, F_OK) != 0 && errno == ENOENT); /* readonly query */
        ASSERT(!zcl_dev_proof_history_failure_read(canonical, "../arbitrary", &row));
        /* A crashed staging file is not published observation authority. */
        ASSERT(ic_proof_private_write(attempt, "logs/failure-observed.v1.tmp.crash", "partial\n"));
        struct zcl_dev_proof_observation_report report;
        int64_t before = platform_time_wall_unix();
        ASSERT(zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(report.created == 1 && report.existing == 0);
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER, &row));
        ASSERT(row.time_state == ZCL_PROOF_HISTORY_TIME_MISSING);
        ASSERT(row.observed_upper_unix >= before && row.observed_upper_unix <= platform_time_wall_unix());
        size_t size;
        ASSERT(ic_failure_record_read(metadata, record, sizeof(record), &size));
        ASSERT(zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(report.created == 0 && report.existing == 1);
        ASSERT(ic_bytes_equal(metadata, record, size));
        ASSERT(snprintf(lease, sizeof(lease), "%s/.cache/zcl-dev-proof/leases", canonical) < (int)sizeof(lease));
        ASSERT(access(lease, F_OK) != 0 && errno == ENOENT);
        ASSERT(snprintf(lease, sizeof(lease), "%s/.cache/zcl-dev-proof/%s-%s.failed", canonical,
            ic_failure_record_local, ic_failure_record_base) < (int)sizeof(lease));
        ASSERT(access(lease, F_OK) != 0 && errno == ENOENT);
        ASSERT(snprintf(lease, sizeof(lease), "%s/logs/failure.txt", attempt) < (int)sizeof(lease));
        ASSERT(ic_bytes_equal(lease, ic_failure_record_reason, strlen(ic_failure_record_reason)));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_observation_aged(void)
{
    int failures = 0;
    TEST("proof observation: aged durable upper bound stays old and changed inputs cannot gain another time") {
        char root[4096], canonical[4096], attempt[4096], metadata[4300], record[1024], changed[1024], stamp[32];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "observation_aged");
        ASSERT(ic_observation_fixture(root, canonical, attempt, metadata));
        struct zcl_dev_proof_observation_report report;
        ASSERT(zcl_dev_proof_observe_legacy_failures(canonical, &report));
        size_t size;
        ASSERT(ic_failure_record_read(metadata, record, sizeof(record), &size));
        (void)snprintf(stamp, sizeof(stamp), "%lld", (long long)platform_time_wall_unix() - 8 * 86400);
        ASSERT(ic_recording_history_edit(record, "\nobserved_upper_unix=", stamp, changed));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-observed.v1", changed));
        ASSERT(zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(report.created == 0 && report.existing == 1);
        ASSERT(ic_bytes_equal(metadata, changed, strlen(changed)));
        struct zcl_dev_proof_history_failure row;
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER, &row));
        ASSERT(row.observed_upper_unix < platform_time_wall_unix() - 7 * 86400);
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", "child_proof_failed_exit_3"));
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE, &row));
        ASSERT_STR_EQ(row.reason, "child_proof_failed_exit_3");
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(report.unproven == 1 && report.created == 0);
        ASSERT(ic_bytes_equal(metadata, changed, strlen(changed)));
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", ic_failure_record_reason));
        ASSERT(ic_proof_private_write(attempt, "request", "zcl.dev_proof_request.v1\n"
            "1111111111111111111111111111111111111111\n"
            "2222222222222222222222222222222222222222\n1700000001\n1\n"));
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE, &row));
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(ic_bytes_equal(metadata, changed, strlen(changed)));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_observation_refusals(void)
{
    int failures = 0;
    TEST("proof observation: unsafe producer/observation or clock anomaly stays unknown without laundering") {
        char root[4096], canonical[4096], attempt[4096], metadata[4300], record[1024], changed[1024];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "observation_refuse");
        ASSERT(ic_observation_fixture(root, canonical, attempt, metadata));
        struct zcl_dev_proof_observation_report report;
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", "invalid producer metadata\n"));
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(report.unproven == 1 && report.created == 0 && access(metadata, F_OK) != 0);
        char producer[4300];
        ASSERT(snprintf(producer, sizeof(producer), "%s/logs/failure-time.v1", attempt) < (int)sizeof(producer));
        ASSERT(unlink(producer) == 0);
        ASSERT(zcl_dev_proof_observe_legacy_failures(canonical, &report));
        size_t size;
        ASSERT(ic_failure_record_read(metadata, record, sizeof(record), &size));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-time.v1", "invalid producer metadata\n"));
        struct zcl_dev_proof_history_failure row;
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE, &row));
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(ic_bytes_equal(metadata, record, size));
        ASSERT(unlink(producer) == 0);
        ASSERT(ic_recording_history_edit(record, "\nobserved_upper_unix=", "4102444800", changed));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-observed.v1", changed));
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER, &row));
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(ic_bytes_equal(metadata, changed, strlen(changed)));
        ASSERT(ic_recording_history_edit(record, "\nobserved_upper_monotonic_us=", "0", changed));
        ASSERT(ic_proof_private_write(attempt, "logs/failure-observed.v1", changed));
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE, &row));
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(ic_bytes_equal(metadata, changed, strlen(changed)));
        ASSERT(unlink(metadata) == 0);
        ASSERT(ic_proof_private_write(attempt, "logs/valid-observation-target", record));
        ASSERT(symlink("valid-observation-target", metadata) == 0);
        ASSERT(ic_observation_read(canonical, attempt, ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE, &row));
        ASSERT(!zcl_dev_proof_observe_legacy_failures(canonical, &report));
        ASSERT(report.created == 0 && report.unproven == 1);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_environment_no_verdict(void)
{
    int failures = 0;
    TEST("proof environment: stale producer has no candidate verdict and preserves attempt") {
        static const char local[] = "1111111111111111111111111111111111111111";
        static const char base[] = "2222222222222222222222222222222222222222";
        static const char candidate[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char producer[] =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        char root[4096], state[4096], relative[256], attempt[4096];
        char archived[4096], reason[128];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "environment");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "isolated producer refusal\n"));
        ASSERT(!zcl_dev_proof_producer_source_qualified(candidate, producer,
                                                        reason, sizeof(reason)));
        ASSERT_STR_EQ(reason, "proof_producer_source_mismatch");
        ASSERT((size_t)snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof", root) < sizeof(state));
        ASSERT((size_t)snprintf(relative, sizeof(relative), "%s-%s.failed", local, base) < sizeof(relative));
        ASSERT(ic_proof_private_write(state, relative, reason));
        ASSERT((size_t)snprintf(attempt, sizeof(attempt), "%s/attempts/%s-%s.prior", state, local, base) < sizeof(attempt));
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", reason));
        ASSERT((size_t)snprintf(archived, sizeof(archived), "%s/logs/failure.txt", attempt) < sizeof(archived));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT_STR_EQ(zcl_dev_proof_state_name(status.state), "no_verdict");
        ASSERT(!zcl_dev_proof_queue_has_pending(root));
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(zcl_dev_proof_queue_has_pending(root));
        ASSERT(ic_bytes_equal(archived, reason, strlen(reason)));
        /* Consume only this private request through the actual native worker.
         * This non-repository refuses before build and cannot admit a receipt. */
        char why[256] = {0};
        ASSERT(zcl_dev_proof_queue_run_next(root, why, sizeof(why)) == 1);
        ASSERT(why[0]);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state != ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(strstr(status.log_dir, ".prior/logs") == NULL);
        ASSERT(ic_bytes_equal(archived, reason, strlen(reason)));
        ASSERT(access(status.receipt_path, F_OK) != 0);
        char first_logs[4096];
        ASSERT((size_t)snprintf(first_logs, sizeof(first_logs), "%s", status.log_dir) < sizeof(first_logs));
        /* A repeated environmental observation gets another identity; it
         * never overwrites either earlier native attempt or its archive. */
        ASSERT(ic_proof_private_write(state, relative, reason));
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(zcl_dev_proof_queue_run_next(root, why, sizeof(why)) == 1);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(strcmp(first_logs, status.log_dir) != 0);
        ASSERT(access(first_logs, F_OK) == 0);
        ASSERT(ic_bytes_equal(archived, reason, strlen(reason)));
        ASSERT(access(status.receipt_path, F_OK) != 0);
        /* Only exact known pre-test tokens qualify, never a prefix or
         * arbitrary unknown candidate failure. */
        ASSERT(ic_proof_private_write(state, relative, "proof_producer_source_mismatch:unknown"));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(!zcl_dev_proof_queue_has_pending(root));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_retry(void)
{
    int failures = 0;
    TEST("proof retry: explicit settled retry preserves evidence and serializes requests") {
        static const char local[] = "1111111111111111111111111111111111111111";
        static const char base[] = "2222222222222222222222222222222222222222";
        static const char reason[] = "proof_generation_dependency_unavailable:vendor/lib\n";
        char root[4096], state[4096], key[160], failed[4096];
        char attempt[4096], logs[4096], archived[4096], request[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "retry");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "isolated retry\n"));
        ASSERT((size_t)snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof",
                                root) < sizeof(state));
        ASSERT((size_t)snprintf(key, sizeof(key), "%s-%s", local, base) < sizeof(key));
        ASSERT((size_t)snprintf(failed, sizeof(failed), "%s/%s.failed", state, key) < sizeof(failed));
        char relative[256];
        ASSERT((size_t)snprintf(relative, sizeof(relative), "%s.failed", key) < sizeof(relative));
        ASSERT(ic_proof_private_write(state, relative, reason));
        struct zcl_dev_proof_status status = {0};
        ASSERT((size_t)snprintf(request, sizeof(request), "%s/requests/%s.request", state, key) < sizeof(request));
        ASSERT(chmod(failed, 0660) == 0);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(!status.failure_identity.valid);
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(strcmp(status.detail, "proof_retry_failure_evidence_invalid") == 0);
        ASSERT(ic_bytes_equal(failed, reason, sizeof(reason) - 1));
        ASSERT(access(request, F_OK) != 0);
        ASSERT(chmod(failed, 0600) == 0);
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(strcmp(status.detail, "proof_retry_failure_attempt_missing") == 0);
        ASSERT((size_t)snprintf(attempt, sizeof(attempt), "%s/attempts/%s.prior", state, key) < sizeof(attempt));
        ASSERT(ic_proof_private_write(attempt, "logs/test.log", "original failed observation\n"));
        ASSERT((size_t)snprintf(logs, sizeof(logs), "%s/logs/test.log", attempt) < sizeof(logs));
        ASSERT((size_t)snprintf(archived, sizeof(archived), "%s/logs/failure.txt", attempt) < sizeof(archived));
        struct utimbuf prior_time = { .actime = 1700000000, .modtime = 1700000000 };
        ASSERT(utime(attempt, &prior_time) == 0);
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(access(request, F_OK) != 0);

        /* A live lease or legacy running marker wins over the failure. */
        char marker[4096], marker_body[256];
        ASSERT((size_t)snprintf(relative, sizeof(relative), "leases/%s.lease", key) < sizeof(relative));
        ASSERT((size_t)snprintf(marker, sizeof(marker), "%s/%s", state, relative) < sizeof(marker));
        ASSERT((size_t)snprintf(marker_body, sizeof(marker_body), "prior %ld 1700000000\n", (long)getpid()) < sizeof(marker_body));
        ASSERT(ic_proof_private_write(state, relative, marker_body));
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(unlink(marker) == 0);
        ASSERT((size_t)snprintf(relative, sizeof(relative), "%s.running", key) < sizeof(relative));
        ASSERT((size_t)snprintf(marker, sizeof(marker), "%s/%s", state, relative) < sizeof(marker));
        ASSERT((size_t)snprintf(marker_body, sizeof(marker_body), "%ld 1700000000\n", (long)getpid()) < sizeof(marker_body));
        ASSERT(ic_proof_private_write(state, relative, marker_body));
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(!status.log_dir[0]);
        ASSERT(ic_proof_private_write(state, relative, "unparseable worker marker\n"));
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(strcmp(status.detail, "proof_retry_worker_not_settled") == 0);
        ASSERT(unlink(marker) == 0);

        ASSERT((size_t)snprintf(relative, sizeof(relative), "requests/%s.request", key) < sizeof(relative));
        ASSERT(ic_proof_private_write(state, relative, "malformed pending request\n"));
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(strcmp(status.detail, "proof_retry_request_present") == 0);
        ASSERT(unlink(request) == 0);
        ASSERT(ic_proof_private_write(attempt, "logs/failure.txt", "conflicting evidence\n"));
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(strcmp(status.detail, "proof_retry_failure_archive_conflict") == 0);
        ASSERT(ic_bytes_equal(archived, "conflicting evidence\n", strlen("conflicting evidence\n")));
        ASSERT(access(request, F_OK) != 0);
        ASSERT(unlink(archived) == 0);

        int start[2];
        ASSERT(pipe(start) == 0);
        pid_t children[2];
        for (size_t i = 0; i < 2; i++) {
            children[i] = fork();
            ASSERT(children[i] >= 0);
            if (children[i] == 0) {
                (void)close(start[1]);
                char token;
                if (read(start[0], &token, 1) != 1) _exit(3);
                (void)close(start[0]);
                struct zcl_dev_proof_status child_status = {0};
                bool queued = zcl_dev_proof_retry(root, local, base, &child_status);
                _exit(queued ? 0 : child_status.state == ZCL_DEV_PROOF_STATE_RUNNING ? 1 : 2);
            }
        }
        ASSERT(close(start[0]) == 0);
        ASSERT(write(start[1], "go", 2) == 2);
        ASSERT(close(start[1]) == 0);
        int queued_count = 0, refused_count = 0;
        for (size_t i = 0; i < 2; i++) {
            int child_status = 0;
            ASSERT(waitpid(children[i], &child_status, 0) == children[i]);
            ASSERT(WIFEXITED(child_status));
            queued_count += WEXITSTATUS(child_status) == 0;
            refused_count += WEXITSTATUS(child_status) == 1;
        }
        ASSERT(queued_count == 1 && refused_count == 1);
        ASSERT(ic_bytes_equal(failed, reason, sizeof(reason) - 1));
        ASSERT(ic_bytes_equal(archived, reason, sizeof(reason) - 1));
        ASSERT(ic_bytes_equal(logs, "original failed observation\n", strlen("original failed observation\n")));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(strcmp(status.detail, "resident_proof_request_queued") == 0);
        /* The queued status also carries the request's unclaimed age — the
         * honest liveness number behind RUNNING. A freshly written request
         * reads young; the same request backdated two hours reads its real
         * age, so a silent resident can no longer masquerade as "a worker
         * is coming" for a day (observed 36h, 2026-09-09). */
        ASSERT(status.request_age_s >= 0 && status.request_age_s < 60);
        struct timespec aged[2];
        aged[0].tv_sec = time(NULL) - 7200;
        aged[0].tv_nsec = 0;
        aged[1] = aged[0];
        ASSERT(utimensat(AT_FDCWD, request, aged, 0) == 0);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(status.request_age_s >= 7199);
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));

        /* Crash window 1: B claimed the request and produced logs, but
         * exited before recording any failure. The pair marker still
         * belongs to A, even though B is the newest attempt directory. */
        char crashed[4096], claimed[4096], crash_archive[4096];
        ASSERT((size_t)snprintf(crashed, sizeof(crashed), "%s/attempts/%s.crashed", state, key) < sizeof(crashed));
        ASSERT(ic_proof_private_write(crashed, "logs/test.log", "interrupted attempt B\n"));
        ASSERT((size_t)snprintf(claimed, sizeof(claimed), "%s/request", crashed) < sizeof(claimed));
        ASSERT((size_t)snprintf(crash_archive, sizeof(crash_archive), "%s/logs/failure.txt", crashed) < sizeof(crash_archive));
        ASSERT(rename(request, claimed) == 0);
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(strstr(status.log_dir, ".prior/logs") != NULL);
        ASSERT(zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(access(crash_archive, F_OK) != 0);
        ASSERT(ic_bytes_equal(archived, reason, sizeof(reason) - 1));

        /* Crash window 2: B wrote its own failure archive, then exited
         * before updating the flat marker. A still owns that marker;
         * B's distinct evidence is retained without becoming a conflict. */
        ASSERT(unlink(request) == 0);
        ASSERT(ic_proof_private_write(crashed, "logs/failure.txt", "interrupted B failure\n"));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(strstr(status.log_dir, ".prior/logs") != NULL);
        ASSERT(zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(ic_bytes_equal(crash_archive, "interrupted B failure\n", strlen("interrupted B failure\n")));
        ASSERT(ic_bytes_equal(failed, reason, sizeof(reason) - 1));

        /* The actual queue claims a new attempt and runs the normal worker.
         * This isolated non-repository fails exact-tree validation before
         * any build, preserving the old attempt and creating no receipt. */
        char why[256] = {0};
        ASSERT(zcl_dev_proof_queue_run_next(root, why, sizeof(why)) == 1);
        ASSERT(why[0]);
        ASSERT(!zcl_dev_proof_queue_has_pending(root));
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(strstr(status.log_dir, ".prior/logs") == NULL);
        ASSERT((size_t)snprintf(marker, sizeof(marker), "%s/failure.txt", status.log_dir) < sizeof(marker));
        char settled[2049], bound_attempt[144], bound_request[65]; size_t settled_size, payload_size;
        ASSERT(ic_failure_record_read(marker, settled, sizeof(settled), &settled_size));
        ASSERT(zcl_dev_proof_failure_binding_decode(settled, settled_size,
            bound_attempt, bound_request, &payload_size) == 1);
        ASSERT(payload_size == strlen(why) && memcmp(settled, why, payload_size) == 0);
        ASSERT(status.failure_identity.valid);
        ASSERT(strcmp(bound_attempt, status.failure_identity.attempt) == 0);
        ASSERT(strcmp(bound_request, status.failure_identity.request_sha3) == 0);
        ASSERT(ic_failure_bytes_equal(failed, settled, settled_size));
        ASSERT(ic_bytes_equal(archived, reason, sizeof(reason) - 1));
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(!zcl_dev_proof_queue_has_pending(root));

        /* An admitted receipt is immutable even when an older failure
         * marker remains beside it. */
        struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        FILE *file = fopen(status.receipt_path, "wb");
        ASSERT(file != NULL);
        ASSERT(fwrite(wire, 1, sizeof(wire), file) == sizeof(wire));
        ASSERT(fclose(file) == 0);
        ASSERT(chmod(status.receipt_path, 0600) == 0);
        ASSERT(!zcl_dev_proof_retry(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(ic_bytes_equal(status.receipt_path, wire, sizeof(wire)));
        ASSERT(!zcl_dev_proof_queue_has_pending(root));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}
/* Plants the admitted receipt for the pair at its receipt path, as the retry
 * test does: the serialized fixture receipt, private mode. */
static bool ic_plant_passing_receipt(const char *state, const char *key)
{
    char relative[256], path[4096];
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
    if (snprintf(relative, sizeof(relative), "receipts/%s.receipt", key) <= 0 ||
        snprintf(path, sizeof(path), "%s/%s", state, relative) <= 0)
        return false;
    if (!zcl_dev_proof_receipt_serialize(&receipt, wire)) return false;
    if (!ic_proof_private_write(state, relative, "")) return false;
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool written = fwrite(wire, 1, sizeof(wire), file) == sizeof(wire);
    return fclose(file) == 0 && written && chmod(path, 0600) == 0;
}

static int test_ic_proof_attempt_passed(void)
{
    int failures = 0;
    TEST("proof attempt passed: exact receipt binding is unique or unknown") {
        char root[4096], state[4096], key[160], a[4096], b[4096], line[512], id[65], path[4300];
        uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
        struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_passed");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, a, sizeof(a)));
        ASSERT(ic_attempt_record(a, line, id));
        ASSERT(zcl_dev_proof_receipt_serialize(&receipt, wire));
        ASSERT(zcl_dev_proof_test_receipt_binding(root, ic_failure_record_local, ic_failure_record_base, a, wire));
        ASSERT(snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof", root) < (int)sizeof(state));
        ASSERT(snprintf(key, sizeof(key), "%s-%s", ic_failure_record_local, ic_failure_record_base) < (int)sizeof(key));
        ASSERT(ic_plant_passing_receipt(state, key));
        ASSERT(ic_attempt_status_id(root, id));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local,
            ic_failure_record_base, b, sizeof(b)));
        ASSERT(zcl_dev_proof_test_receipt_binding(root, ic_failure_record_local, ic_failure_record_base, b, wire));
        ASSERT(ic_attempt_status_id(root, "unknown"));
        ASSERT(snprintf(path, sizeof(path), "%s/phases.txt", b) < (int)sizeof(path));
        ASSERT(unlink(path) == 0);
        ASSERT(ic_attempt_status_id(root, "unknown"));
        ASSERT(snprintf(path, sizeof(path), "%s/phases.txt", a) < (int)sizeof(path));
        ASSERT(unlink(path) == 0);
        ASSERT(ic_attempt_status_id(root, "unknown"));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_passed_unknown(const char *root)
{
    struct zcl_dev_proof_status status = {0};
    return zcl_dev_proof_status_read(root, ic_failure_record_local, ic_failure_record_base, &status) &&
        status.state == ZCL_DEV_PROOF_STATE_PASSED && access(status.receipt_path, F_OK) == 0 &&
        ic_attempt_status_id(root, "unknown");
}

static bool ic_attempt_pair_bound(const char *root, char a[4096], char b[4096])
{
    char line[512], id[65];
    uint8_t wire[ZCL_DEV_PROOF_WIRE_BYTES];
    struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
    char state[4096], key[160];
    return zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local, ic_failure_record_base, a, 4096) &&
        zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local, ic_failure_record_base, b, 4096) &&
        ic_attempt_record(a, line, id) && zcl_dev_proof_receipt_serialize(&receipt, wire) &&
        zcl_dev_proof_test_receipt_binding(root, ic_failure_record_local, ic_failure_record_base, a, wire) &&
        zcl_dev_proof_test_receipt_binding(root, ic_failure_record_local, ic_failure_record_base, b, wire) &&
        snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof", root) < (int)sizeof(state) &&
        snprintf(key, sizeof(key), "%s-%s", ic_failure_record_local, ic_failure_record_base) < (int)sizeof(key) &&
        ic_plant_passing_receipt(state, key);
}

static int test_ic_proof_attempt_unreadable(void)
{
    if (geteuid() == 0) {
        puts("proof attempt unreadable: SKIP (root bypasses permission bits)");
        return 0;
    }
    int failures = 0;
    TEST("proof attempt unreadable: another candidate forces unknown") {
        char root[4096], a[4096], b[4096], path[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_unreadable");
        ASSERT(ic_attempt_pair_bound(root, a, b));
        ASSERT(snprintf(path, sizeof(path), "%s/phases.txt", b) < (int)sizeof(path));
        ASSERT(chmod(path, 0000) == 0);
        ASSERT(ic_passed_unknown(root));
        ASSERT(chmod(path, 0600) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_disappears(void)
{
    int failures = 0;
    TEST("proof attempt disappears: listed unreadable candidate forces unknown") {
        char root[4096], a[4096], b[4096], path[4300];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_disappears");
        ASSERT(ic_attempt_pair_bound(root, a, b));
        zcl_dev_proof_test_disappear_on_read(b);
        ASSERT(ic_passed_unknown(root));
        ASSERT(snprintf(path, sizeof(path), "%s/phases.txt", b) < (int)sizeof(path));
        ASSERT(access(path, F_OK) != 0);
        zcl_dev_proof_test_disappear_on_read(NULL);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    zcl_dev_proof_test_disappear_on_read(NULL);
    return failures;
}

static int test_ic_proof_attempt_foreign_publish(void)
{
    int failures = 0;
    TEST("proof attempt foreign: unknown skips binding but still publishes") {
        char root[4096], a[4096], b[4096], line[512], id[65], foreign[65], unused[512];
        int state; unsigned writes;
        struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_foreign_publish");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local, ic_failure_record_base, a, sizeof(a)));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local, ic_failure_record_base, b, sizeof(b)));
        ASSERT(ic_attempt_record(a, line, foreign) && ic_attempt_record(b, unused, id));
        ASSERT(ic_proof_private_write(b, "phases.txt", line));
        ASSERT(zcl_dev_proof_test_worker_publish(root, ic_failure_record_local, ic_failure_record_base,
                                                b, id, false, &receipt, &state, &writes));
        ASSERT(state == ZCL_TEST_ID_UNKNOWN);
        ASSERT(writes == 0);
        ASSERT(ic_passed_unknown(root));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_attempt_unwritable_publish(void)
{
    if (geteuid() == 0) {
        puts("proof attempt unwritable: SKIP (root bypasses permission bits)");
        return 0;
    }
    int failures = 0;
    TEST("proof attempt unwritable: unknown skips binding but still publishes") {
        char root[4096], a[4096], line[512], id[65];
        int state; unsigned writes;
        struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_unwritable_publish");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local, ic_failure_record_base, a, sizeof(a)));
        ASSERT(ic_attempt_record(a, line, id));
        ASSERT(chmod(a, 0500) == 0);
        ASSERT(zcl_dev_proof_test_worker_publish(root, ic_failure_record_local, ic_failure_record_base,
                                                a, id, false, &receipt, &state, &writes));
        ASSERT(chmod(a, 0700) == 0);
        ASSERT(state == ZCL_TEST_ID_UNKNOWN);
        ASSERT(writes == 0);
        ASSERT(ic_passed_unknown(root));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_binding_failure_logged(const char *root, const char *attempt, const char *id,
    struct zcl_dev_acceptance_receipt_v1 *receipt, int *state, unsigned *writes)
{
    FILE *log = tmpfile();
    if (!log) return false;
    int saved = dup(STDERR_FILENO);
    if (saved < 0) { fclose(log); return false; }
    (void)fflush(stderr);
    if (dup2(fileno(log), STDERR_FILENO) < 0) { close(saved); fclose(log); return false; }
    bool ok = zcl_dev_proof_test_worker_publish(root, ic_failure_record_local, ic_failure_record_base,
                                               attempt, id, true, receipt, state, writes);
    (void)fflush(stderr);
    if (dup2(saved, STDERR_FILENO) < 0) ok = false;
    (void)close(saved);
    rewind(log);
    char line[8192];
    ok = ok && fgets(line, sizeof(line), log) && strstr(line, "binding_write_failed") &&
         !fgets(line, sizeof(line), log) && !ferror(log);
    if (fclose(log) != 0) ok = false;
    return ok;
}

static int test_ic_proof_attempt_binding_failure_publish(void)
{
    int failures = 0;
    TEST("proof attempt bound: failed binding still publishes unknown") {
        char root[4096], a[4096], line[512], id[65];
        int state; unsigned writes;
        struct zcl_dev_acceptance_receipt_v1 receipt = ic_valid_dev_proof_receipt();
        test_make_tmpdir(root, sizeof(root), "impact_composition", "attempt_binding_failure");
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(root, ic_failure_record_local, ic_failure_record_base, a, sizeof(a)));
        ASSERT(ic_attempt_record(a, line, id));
        ASSERT(ic_binding_failure_logged(root, a, id, &receipt, &state, &writes));
        ASSERT(state == ZCL_TEST_ID_BOUND);
        ASSERT(writes == 1);
        ASSERT(ic_passed_unknown(root));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_ensure_passed_writes_no_request(void)
{
    int failures = 0;
    TEST("ensure writes no request for a pair with a passing receipt") {
        static const char local[] = "1111111111111111111111111111111111111111";
        static const char base[] = "2222222222222222222222222222222222222222";
        char root[4096], state[4096], key[160], request[4096];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "ensure-passed");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "passing receipt\n"));
        ASSERT((size_t)snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof",
                                root) < sizeof(state));
        ASSERT((size_t)snprintf(key, sizeof(key), "%s-%s", local, base) < sizeof(key));
        ASSERT((size_t)snprintf(request, sizeof(request), "%s/requests/%s.request", state, key) < sizeof(request));
        ASSERT(ic_plant_passing_receipt(state, key));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(access(request, F_OK) != 0);
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(access(request, F_OK) != 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_leftover_request_never_hides_passed(void)
{
    int failures = 0;
    TEST("a leftover request never hides a passing receipt") {
        static const char local[] = "1111111111111111111111111111111111111111";
        static const char base[] = "2222222222222222222222222222222222222222";
        char root[4096], state[4096], key[160], request[4096], relative[256];
        char body[320];
        test_make_tmpdir(root, sizeof(root), "impact_composition", "leftover-request");
        ASSERT(ic_proof_private_write(root, ".cache/fixture", "passing receipt\n"));
        ASSERT((size_t)snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof",
                                root) < sizeof(state));
        ASSERT((size_t)snprintf(key, sizeof(key), "%s-%s", local, base) < sizeof(key));
        ASSERT((size_t)snprintf(request, sizeof(request), "%s/requests/%s.request", state, key) < sizeof(request));
        ASSERT(ic_plant_passing_receipt(state, key));
        ASSERT((size_t)snprintf(relative, sizeof(relative), "requests/%s.request", key) < sizeof(relative));
        ASSERT((size_t)snprintf(body, sizeof(body), "zcl.dev_proof_request.v1\n%s\n%s\n1\n1\n", local, base) < sizeof(body));
        ASSERT(ic_proof_private_write(state, relative, body));
        ASSERT(access(request, F_OK) == 0);
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(strcmp(status.detail, "resident_proof_request_queued") != 0);
        ASSERT(zcl_dev_proof_ensure(root, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_PASSED);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_ic_resident_proof_queue(void)
{
    int failures = 0;
    TEST("impact composition: resident proof queue preserves unknown ancestry") {
#if defined(_WIN32)
        static const char local[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char base[] =
            "1111111111111111111111111111111111111111";
        struct zcl_dev_proof_status status = {0};
        ASSERT(!zcl_dev_proof_queue_has_pending(IC_FIX_ROOT));
        ASSERT(zcl_dev_proof_status_read(IC_FIX_ROOT, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_INVALID);
        ASSERT(strcmp(status.detail,
                      "windows_native_proof_worker_unavailable") == 0);
        ASSERT(!zcl_dev_proof_retry(IC_FIX_ROOT, local, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_INVALID);
        ASSERT(strcmp(status.detail,
                      "windows_native_proof_worker_unavailable") == 0);
        memset(&status, 0, sizeof(status));
        ASSERT(!zcl_dev_proof_wait(IC_FIX_ROOT, local, base, 300000, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_INVALID);
        ASSERT(strcmp(status.detail,
                      "windows_native_proof_worker_unavailable") == 0);
#else
        char root[4096];
        static const char local_a[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char local_b[] =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        static const char base[] =
            "1111111111111111111111111111111111111111";
        ASSERT(snprintf(root, sizeof(root), IC_FIX_ROOT "/proof_queue_%ld",
                        (long)getpid()) > 0);
        ASSERT(ic_write(root, "fixture", "proof queue fixture\n"));
        ASSERT(ic_write(root, ".cache/fixture", "private state parent\n"));
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_ensure(root, local_a, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(strcmp(status.detail, "resident_proof_request_queued") == 0);
        ASSERT(zcl_dev_proof_ensure(root, local_b, base, &status));
        ASSERT(zcl_dev_proof_queue_has_pending(root));
        char why[256] = {0};
        ASSERT(zcl_dev_proof_queue_run_next(root, why, sizeof(why)) == 1);
        ASSERT(why[0]);
        ASSERT(zcl_dev_proof_queue_has_pending(root));
        ASSERT(zcl_dev_proof_status_read(root, local_a, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT(zcl_dev_proof_status_read(root, local_b, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        why[0] = 0;
        ASSERT(zcl_dev_proof_queue_run_next(root, why, sizeof(why)) == 1);
        ASSERT(why[0]);
        ASSERT(!zcl_dev_proof_queue_has_pending(root));
        ASSERT(zcl_dev_proof_status_read(root, local_a, base, &status));
        ASSERT(status.state == ZCL_DEV_PROOF_STATE_FAILED);
        char lease[4096];
        ASSERT(snprintf(lease, sizeof(lease),
                        "%s/.cache/zcl-dev-proof/leases/%s-%s.lease",
                        root, local_b, base) > 0);
        ASSERT(access(lease, F_OK) != 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_cycle_reuse_requires_exact_proof_inputs(void)
{
    int failures = 0;
    static const char source[] =
        "1111111111111111111111111111111111111111111111111111111111111111";
    static const char inputs[] =
        "2222222222222222222222222222222222222222222222222222222222222222";
    static const char stale[] =
        "3333333333333333333333333333333333333333333333333333333333333333";
    static const char compile_root[] =
        "4444444444444444444444444444444444444444444444444444444444444444";
    static const char lint_root[] =
        "5555555555555555555555555555555555555555555555555555555555555555";
    static const char test_root[] =
        "6666666666666666666666666666666666666666666666666666666666666666";
    static const char shared_root[] =
        "7777777777777777777777777777777777777777777777777777777777777777";
    struct zcl_dev_proof_dimension dimensions[ZCL_DEV_PROOF_DIMENSIONS] = {0};
    dimensions[ZCL_DEV_PROOF_COMPILE].selected = 1;
    memset(dimensions[ZCL_DEV_PROOF_COMPILE].receipt_root, 0x44,
           ZCL_DEV_PROOF_ROOT_BYTES);
    dimensions[ZCL_DEV_PROOF_LINT].selected = 1;
    memset(dimensions[ZCL_DEV_PROOF_LINT].receipt_root, 0x55,
           ZCL_DEV_PROOF_ROOT_BYTES);
    dimensions[ZCL_DEV_PROOF_TEST].selected = 2;
    memset(dimensions[ZCL_DEV_PROOF_TEST].receipt_root, 0x66,
           ZCL_DEV_PROOF_ROOT_BYTES);
    char exact[1024];
    int exact_len = snprintf(
        exact, sizeof(exact),
        "{\"schema\":\"zcl.dev_cycle.v1\",\"status\":\"passed\","
        "\"phase\":\"verify\",\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_cas_sha3\":\"%s\",\"proof_inputs_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_lint_root_sha3\":\"%s\","
        "\"proof_test_root_sha3\":\"%s\"}",
        source, inputs, compile_root, lint_root, test_root);
    char missing[1024];
    int missing_len = snprintf(
        missing, sizeof(missing),
        "{\"schema\":\"zcl.dev_cycle.v1\",\"status\":\"passed\","
        "\"phase\":\"verify\",\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_cas_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_lint_root_sha3\":\"%s\","
        "\"proof_test_root_sha3\":\"%s\"}",
        source, compile_root, lint_root, test_root);
    char wrong_schema[1024];
    int wrong_schema_len = snprintf(
        wrong_schema, sizeof(wrong_schema),
        "{\"schema\":\"zcl.dev_cycle.v2\",\"status\":\"passed\","
        "\"phase\":\"verify\",\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_cas_sha3\":\"%s\",\"proof_inputs_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_lint_root_sha3\":\"%s\","
        "\"proof_test_root_sha3\":\"%s\"}",
        source, inputs, compile_root, lint_root, test_root);
    char duplicate_source[1152];
    int duplicate_source_len = snprintf(
        duplicate_source, sizeof(duplicate_source),
        "{\"schema\":\"zcl.dev_cycle.v1\",\"status\":\"passed\","
        "\"phase\":\"verify\",\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_cas_sha3\":\"%s\",\"source_cas_sha3\":\"%s\","
        "\"proof_inputs_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_lint_root_sha3\":\"%s\","
        "\"proof_test_root_sha3\":\"%s\"}",
        source, stale, inputs, compile_root, lint_root, test_root);
    char duplicate_dimension[1152];
    int duplicate_dimension_len = snprintf(
        duplicate_dimension, sizeof(duplicate_dimension),
        "{\"schema\":\"zcl.dev_cycle.v1\",\"status\":\"passed\","
        "\"phase\":\"verify\",\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_cas_sha3\":\"%s\",\"proof_inputs_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_lint_root_sha3\":\"%s\","
        "\"proof_test_root_sha3\":\"%s\"}",
        source, inputs, compile_root, shared_root, lint_root, test_root);
    char shared_dimensions[1024];
    int shared_dimensions_len = snprintf(
        shared_dimensions, sizeof(shared_dimensions),
        "{\"schema\":\"zcl.dev_cycle.v1\",\"status\":\"passed\","
        "\"phase\":\"verify\",\"proof_complete\":true,"
        "\"proof_scope\":\"source_wide_compile_tests_lint_fast\","
        "\"source_cas_sha3\":\"%s\",\"proof_inputs_sha3\":\"%s\","
        "\"proof_compile_root_sha3\":\"%s\","
        "\"proof_lint_root_sha3\":\"%s\","
        "\"proof_test_root_sha3\":\"%s\"}",
        source, inputs, shared_root, shared_root, shared_root);
    TEST("impact composition: cycle reuse binds exact independent proof inputs") {
        ASSERT(exact_len > 0 && (size_t)exact_len < sizeof(exact));
        ASSERT(missing_len > 0 && (size_t)missing_len < sizeof(missing));
        ASSERT(wrong_schema_len > 0 &&
               (size_t)wrong_schema_len < sizeof(wrong_schema));
        ASSERT(duplicate_source_len > 0 &&
               (size_t)duplicate_source_len < sizeof(duplicate_source));
        ASSERT(duplicate_dimension_len > 0 &&
               (size_t)duplicate_dimension_len <
                   sizeof(duplicate_dimension));
        ASSERT(shared_dimensions_len > 0 &&
               (size_t)shared_dimensions_len < sizeof(shared_dimensions));
        ASSERT(zcl_dev_proof_cycle_reuse_admissible(
            exact, (size_t)exact_len, source, inputs, dimensions));
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            exact, (size_t)exact_len, source, stale, dimensions));
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            missing, (size_t)missing_len, source, inputs, dimensions));
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            exact, (size_t)exact_len, source, NULL, dimensions));
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            wrong_schema, (size_t)wrong_schema_len, source, inputs,
            dimensions));
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            duplicate_source, (size_t)duplicate_source_len, source, inputs,
            dimensions));
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            duplicate_dimension, (size_t)duplicate_dimension_len,
            source, inputs, dimensions));
        struct zcl_dev_proof_dimension shared[ZCL_DEV_PROOF_DIMENSIONS] = {0};
        shared[ZCL_DEV_PROOF_COMPILE].selected = 1;
        shared[ZCL_DEV_PROOF_LINT].selected = 1;
        shared[ZCL_DEV_PROOF_TEST].selected = 2;
        memset(shared[ZCL_DEV_PROOF_COMPILE].receipt_root, 0x77,
               ZCL_DEV_PROOF_ROOT_BYTES);
        memset(shared[ZCL_DEV_PROOF_LINT].receipt_root, 0x77,
               ZCL_DEV_PROOF_ROOT_BYTES);
        memset(shared[ZCL_DEV_PROOF_TEST].receipt_root, 0x77,
               ZCL_DEV_PROOF_ROOT_BYTES);
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            shared_dimensions, (size_t)shared_dimensions_len, source, inputs,
            shared));
        struct zcl_dev_proof_dimension mismatched[ZCL_DEV_PROOF_DIMENSIONS];
        memcpy(mismatched, dimensions, sizeof(mismatched));
        mismatched[ZCL_DEV_PROOF_TEST].receipt_root[0] ^= 1u;
        ASSERT(!zcl_dev_proof_cycle_reuse_admissible(
            exact, (size_t)exact_len, source, inputs, mismatched));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_native_compositor_selects_physical_proof(void)
{
    int failures = 0;
    TEST("impact composition: every native compositor path selects UI proof") {
        static const char *const paths[] = {
            "contexts/explorer/views/src/ui_present_document.c",
            "contexts/explorer/views/include/views/ui_present_document.h",
            "contexts/explorer/views/src/ui_present_host.c",
            "contexts/explorer/views/include/views/ui_present_host.h",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(ic_acc_has_group(&impact, "qr"));
            ASSERT(ic_acc_has_group(&impact, "spawn"));
            ASSERT(ic_acc_has_group(&impact, "native_api_contract"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_fast_sync_splits_keep_proof_lane(void)
{
    int failures = 0;
    TEST("impact composition: new fast-sync splits keep focused proof lane") {
        static const char *const paths[] = {
            "core/modules/net/src/fast_sync_manifest_policy.c",
            "core/modules/net/include/net/fast_sync_future_policy.h",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(impact.shared_rule_hits > 0);
            ASSERT(ic_acc_has_group(&impact, "fast_sync"));
            ASSERT(ic_acc_has_group(&impact, "snapshot_sync_service"));
            ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_merkle_verifier_selects_proof_lane(void)
{
    int failures = 0;
    TEST("impact composition: Merkle verifier changes select proof tests") {
        struct agent_impact_acc impact = {0};
        ASSERT(agent_impact_apply_shared_rules(
            "cognition/modules/codeindex/src/codeindex_merkle.c", &impact));
        ASSERT(ic_acc_has_group(&impact, "code_merkle"));
        ASSERT(ic_acc_has_group(&impact, "code_merkle_proof"));
        ASSERT(ic_acc_has_group(&impact, "codeindex"));
        PASS();
    } _test_next:;
    return failures;
}

/* ── Proof step budgets ───────────────────────────────────────────────────
 *
 * The wall these replace was one constant for every step. Under load the test
 * dimension took 19 minutes against a 15-minute cap, the proof reported
 * `child_proof_failed_exit_124`, and the run it had just killed finished green
 * four minutes later. Every host hit it. These pin the replacement: a budget
 * sized from the plan, a kill decided by whether the step is still writing,
 * and a ceiling the environment may raise but never lower. */

#define IC_FIX_BUDGET IC_FIX_ROOT "/budget"

static void ic_budget_fixture(const char *sub, char out[4096])
{
    snprintf(out, 4096, "%s/%s", IC_FIX_BUDGET, sub);
    (void)ic_write(out, ".keep", "");
    char table[4096];
    snprintf(table, sizeof(table), "%s/timing/table.tsv", out);
    (void)remove(table);
}

static int test_ic_budget_invalid(void)
{
    int failures = 0;
    TEST("proof budget: invalid clocks and unbounded windows refuse") {
        struct zcl_dev_proof_budget b = {100, 0, 1};
        ASSERT(zcl_dev_proof_budget_verdict(&b, 0, 0) == ZCL_DEV_PROOF_KILL_HARD_CEILING);
        b.no_progress_ms = 0;
        ASSERT(zcl_dev_proof_budget_verdict(&b, 99, 0) == ZCL_DEV_PROOF_KILL_NONE);
        ASSERT(zcl_dev_proof_budget_verdict(&b, 100, 0) == ZCL_DEV_PROOF_KILL_NO_PROGRESS);
        b.ceiling_ms = INT64_MAX;
        ASSERT(zcl_dev_proof_budget_verdict(&b, 0, 0) == ZCL_DEV_PROOF_KILL_HARD_CEILING);
        b.ceiling_ms = 200;
        ASSERT(zcl_dev_proof_budget_verdict(&b, -1, 0) == ZCL_DEV_PROOF_KILL_HARD_CEILING);
        ASSERT(zcl_dev_proof_budget_verdict(&b, 0, -1) == ZCL_DEV_PROOF_KILL_HARD_CEILING);
#if defined(ZCL_TESTING) && (defined(__linux__) || defined(__APPLE__))
        struct zcl_dev_proof_step_report report = {0};
        zcl_dev_proof_test_cpu_sample(&report, INT64_MAX / 1000000, INT64_MAX % 1000000, 0, 0);
        ASSERT(report.cpu_available && report.cpu_user_us == INT64_MAX);
        zcl_dev_proof_test_cpu_sample(&report, INT64_MAX / 1000000, INT64_MAX % 1000000 + 1, 0, 0);
        ASSERT(!report.cpu_available && report.cpu_user_us == 0);
        zcl_dev_proof_test_cpu_sample(&report, 1, 0, -1, 0);
        ASSERT(!report.cpu_available);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int test_ic_timing_corrupt(void)
{
    int failures = 0;
    TEST("proof timing: reject torn or ambiguous history before replacement") {
        char state[4096], log[4352], table[4352];
        ic_budget_fixture("corrupt", state);
        snprintf(table, sizeof(table), "%s/timing/table.tsv", state);
        size_t before, after;
        ASSERT(os_proc_open_fd_count(&before));
        ASSERT(zcl_dev_proof_timing_note(state, "alpha", 1));
        static const char binary[] = "alpha\t123\0junk\n";
        ASSERT(ic_binary_write(state, "timing/table.tsv", binary, sizeof(binary) - 1));
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 7) == 7);
        ASSERT(!zcl_dev_proof_timing_note(state, "beta", 1));
        ASSERT(ic_bytes_equal(table, binary, sizeof(binary) - 1));
        const char *bad[] = {
            "", "alpha\t1", "alpha\t1\nalpha\t2\n", "alpha\t1\nbad\t-1\n",
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
            ASSERT(ic_write(state, "timing/table.tsv", bad[i]));
            ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 7) == 7);
            ASSERT(!zcl_dev_proof_timing_note(state, "beta", 1));
            ASSERT(ic_bytes_equal(table, bad[i], strlen(bad[i])));
        }
        snprintf(log, sizeof(log), "%s/test.log", state);
        ASSERT(ic_write(state, "test.log", "==================== alpha (PASS, 1s) ====\n"));
        ASSERT(zcl_dev_proof_timing_ingest_test_log(state, log) == 0);
        ASSERT(ic_write(state, "timing/table.tsv", "a\t1\n"));
        static const char banner[] = "==================== alpha (PASS, 1s) ====\0junk\n";
        ASSERT(ic_binary_write(state, "test.log", banner, sizeof(banner) - 1));
        ASSERT(zcl_dev_proof_timing_ingest_test_log(state, log) == 0);
        ASSERT(os_proc_open_fd_count(&after));
        ASSERT_EQ(after, before);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_timing_links(void)
{
    int failures = 0;
    TEST("proof timing: linked staging, table and parent cannot redirect writes") {
        char state[4096], stage[4352], table[4352], alias[4352], linked_parent[4368];
        ic_budget_fixture("links", state);
        snprintf(stage, sizeof(stage), "%s/timing/table.tsv.tmp", state);
        snprintf(table, sizeof(table), "%s/timing/table.tsv", state);
        snprintf(alias, sizeof(alias), "%s/alias", state);
        snprintf(linked_parent, sizeof(linked_parent), "%s/alias/timing", state);
        size_t before, after;
        ASSERT(os_proc_open_fd_count(&before));
        for (int i = 0; i < 4; i++) {
            ASSERT(zcl_dev_proof_timing_note(state, "alpha", 123));
            ASSERT(symlink("table.tsv", stage) == 0);
            ASSERT(!zcl_dev_proof_timing_note(state, "alpha", 999));
            ASSERT(unlink(stage) == 0);
            ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 7) == 60246);
            ASSERT(symlink(".", alias) == 0);
            ASSERT(!zcl_dev_proof_timing_note(alias, "alpha", 999));
            ASSERT(!zcl_dev_proof_timing_note(linked_parent, "alpha", 999));
            ASSERT(unlink(alias) == 0);
            ASSERT(unlink(table) == 0);
            ASSERT(symlink("../.keep", table) == 0);
            ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 7) == 7);
            ASSERT(!zcl_dev_proof_timing_note(state, "alpha", 999));
            ASSERT(unlink(table) == 0);
        }
        ASSERT(os_proc_open_fd_count(&after));
        ASSERT_EQ(after, before);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_ic_proof_budget_grows_with_groups(void)
{
    int failures = 0;
    TEST("proof budget: the test dimension is sized by the groups it will run") {
        char state[4096];
        ic_budget_fixture("grows", state);
        struct zcl_dev_proof_budget one =
            zcl_dev_proof_test_budget(state, "alpha", 1);
        struct zcl_dev_proof_budget three =
            zcl_dev_proof_test_budget(state, "alpha,beta,gamma", 3);
        struct zcl_dev_proof_budget ten = zcl_dev_proof_test_budget(
            state, "a,b,c,d,e,f,g,h,i,j", 10);
        ASSERT(one.budget_ms >= PROOF_TEST_FLOOR_MS);
        ASSERT(three.budget_ms > one.budget_ms);
        ASSERT(ten.budget_ms > three.budget_ms);
        /* Never past the ceiling, however many groups the plan names. */
        struct zcl_dev_proof_budget huge =
            zcl_dev_proof_test_budget(state, "", 100000);
        ASSERT(huge.budget_ms == huge.ceiling_ms);
        ASSERT(huge.ceiling_ms == PROOF_TIMEOUT_MS);
        /* A step with no history still gets the compiled-in allowance for
         * every group the plan named, even when the selector is unreadable. */
        ASSERT(one.budget_ms ==
               PROOF_TEST_FLOOR_MS + PROOF_TEST_GROUP_DEFAULT_MS);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_budget_learns_from_this_checkout(void)
{
    int failures = 0;
    TEST("proof budget: measured wall times lower and raise the allowance") {
        char state[4096];
        ic_budget_fixture("learns", state);
        struct zcl_dev_proof_budget cold =
            zcl_dev_proof_test_budget(state, "swift", 1);
        /* A group this checkout measures in two seconds needs far less than
         * the compiled default. */
        for (int i = 0; i < 3; i++)
            ASSERT(zcl_dev_proof_timing_note(state, "swift", 2000));
        struct zcl_dev_proof_budget quick =
            zcl_dev_proof_test_budget(state, "swift", 1);
        ASSERT(quick.budget_ms < cold.budget_ms);
        /* And a group measured at eight minutes needs far more. */
        ASSERT(zcl_dev_proof_timing_note(state, "slow", 480000));
        struct zcl_dev_proof_budget patient =
            zcl_dev_proof_test_budget(state, "slow", 1);
        ASSERT(patient.budget_ms > cold.budget_ms);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "slow", 1) > 480000);
        /* An unknown key falls back to what the caller compiled in. */
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "never_seen", 4242) ==
               4242);
        /* The table remembers a bounded window, not every run ever. */
        for (int i = 0; i < (int)PROOF_HISTORY_MAX + 4; i++)
            ASSERT(zcl_dev_proof_timing_note(state, "swift", 1000));
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "swift", 1) ==
               1000 * 2 + 60000);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_ceiling_env_raises_only(void)
{
    int failures = 0;
    TEST("proof budget: the environment may raise the ceiling, never lower it") {
        ASSERT(zcl_dev_proof_ceiling_ms() == PROOF_TIMEOUT_MS);
        setenv("ZCL_PROOF_TIMEOUT_MS", "60000", 1);
        ASSERT(zcl_dev_proof_ceiling_ms() == PROOF_TIMEOUT_MS);
        setenv("ZCL_PROOF_TIMEOUT_MS", "5400000", 1);
        ASSERT(zcl_dev_proof_ceiling_ms() == 5400000);
        setenv("ZCL_PROOF_TIMEOUT_MS", "999999999", 1);
        ASSERT(zcl_dev_proof_ceiling_ms() == PROOF_TIMEOUT_MAX_MS);
        setenv("ZCL_PROOF_TIMEOUT_MS", "not-a-number", 1);
        ASSERT(zcl_dev_proof_ceiling_ms() == PROOF_TIMEOUT_MS);
        unsetenv("ZCL_PROOF_TIMEOUT_MS");
        ASSERT(zcl_dev_proof_ceiling_ms() == PROOF_TIMEOUT_MS);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_decimal_inputs(void)
{
    int failures = 0;
    TEST("proof budget: decimal inputs refuse signs, whitespace and suffixes") {
        const char *const invalid[] = {"+5400000", " 5400000", "\t5400000",
            "5400000x", "9223372036854775808", "-5400000"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            ASSERT(setenv("ZCL_PROOF_TIMEOUT_MS", invalid[i], 1) == 0);
            ASSERT(zcl_dev_proof_ceiling_ms() == PROOF_TIMEOUT_MS);
        }
        char state[4096];
        ic_budget_fixture("decimal", state);
        ASSERT(zcl_dev_proof_timing_note(state, "valid", 123));
        ASSERT(zcl_dev_proof_timing_note(state, "valid", 456));
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "valid", 7) == 60912);
        ASSERT(ic_write(state, "timing/table.tsv",
            "zero\t0\nedge\t9223372036854775807\n"));
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "zero", 7) == 60000);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "edge", 7) == INT64_MAX);
        const char *const bad_rows[] = {
            "alpha\t1junk\n", "alpha\t1 +2\n", "alpha\t1 -2\n",
            "alpha\t1  2\n", "alpha\t9223372036854775808\n",
        };
        for (size_t i = 0; i < sizeof(bad_rows) / sizeof(*bad_rows); i++) {
            ASSERT(ic_write(state, "timing/table.tsv", bad_rows[i]));
            ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 7) == 7);
        }
        PASS();
    } _test_next:;
    unsetenv("ZCL_PROOF_TIMEOUT_MS");
    return failures;
}

static int test_ic_proof_verdict_watches_progress_not_the_clock(void)
{
    int failures = 0;
    TEST("proof budget: a step still writing outlives the old fifteen-minute wall") {
        struct zcl_dev_proof_budget budget = {
            .budget_ms = 900000,
            .ceiling_ms = PROOF_TIMEOUT_MS,
            .no_progress_ms = PROOF_NO_PROGRESS_MS,
        };
        /* The exact run that was murdered: nineteen minutes in, still
         * printing, budget long spent. It lives. */
        ASSERT(zcl_dev_proof_budget_verdict(&budget, 19 * 60000, 1000) ==
               ZCL_DEV_PROOF_KILL_NONE);
        /* Silent for longer than the window, but inside its budget: also
         * alive — the harness's own 300 s per-group watchdog speaks first. */
        ASSERT(zcl_dev_proof_budget_verdict(&budget, 600000, 601000) ==
               ZCL_DEV_PROOF_KILL_NONE);
        /* Silent past the window with the budget spent: dead, and named. */
        ASSERT(zcl_dev_proof_budget_verdict(&budget, 1500000, 601000) ==
               ZCL_DEV_PROOF_KILL_NO_PROGRESS);
        /* A chatty runaway still hits the ceiling. */
        ASSERT(zcl_dev_proof_budget_verdict(&budget, PROOF_TIMEOUT_MS, 0) ==
               ZCL_DEV_PROOF_KILL_HARD_CEILING);
        ASSERT(strcmp(zcl_dev_proof_kill_cause_name(
                          ZCL_DEV_PROOF_KILL_NO_PROGRESS), "no_progress") == 0);
        ASSERT(strcmp(zcl_dev_proof_kill_cause_name(
                          ZCL_DEV_PROOF_KILL_HARD_CEILING),
                      "hard_ceiling") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The test step's budget is pinned at the ceiling, and the ceiling is
 * checked first, so a healthy test that prints nothing for many silence
 * windows (the runner reports groups late) can only ever end as
 * hard_ceiling, never as no_progress. */
static int test_ic_proof_ceiling_speaks_before_silence(void)
{
    int failures = 0;
    TEST("proof budget: a silent step at the ceiling budget ends as hard_ceiling, never no_progress") {
        struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(
            zcl_dev_proof_ceiling_ms() * 2, PROOF_TEST_FLOOR_MS);
        ASSERT_EQ(budget.budget_ms, budget.ceiling_ms);
        ASSERT(zcl_dev_proof_budget_verdict(&budget, budget.ceiling_ms - 1,
                                            10 * PROOF_NO_PROGRESS_MS) ==
               ZCL_DEV_PROOF_KILL_NONE);
        ASSERT(zcl_dev_proof_budget_verdict(&budget, budget.ceiling_ms,
                                            10 * PROOF_NO_PROGRESS_MS) ==
               ZCL_DEV_PROOF_KILL_HARD_CEILING);
        PASS();
    } _test_next:;
    return failures;
}

/* An interruption is not a verdict on the candidate; the budget's own
 * kills and an ordinary failing exit are. */
static int test_ic_proof_interruption_is_not_a_verdict(void)
{
    int failures = 0;
    TEST("proof: interrupted runs are told apart from verdicts") {
        char spelled[64];
        (void)snprintf(spelled, sizeof(spelled), "child_proof_%s_",
                       zcl_dev_proof_kill_cause_name(
                           ZCL_DEV_PROOF_KILL_CANCELLED));
        ASSERT_STR_EQ(spelled, ZCL_DEV_PROOF_STEP_CANCELLED_PREFIX);
        ASSERT(zcl_dev_proof_failure_interrupted(
            "child_proof_cancelled_test_budget_ms_3600000_elapsed_ms_215489"
            "_idle_ms_213923"));
        ASSERT(zcl_dev_proof_failure_interrupted(
            ZCL_DEV_PROOF_INTERRUPTED_PREFIX "proof_generation_not_exact"));
        ASSERT(!zcl_dev_proof_failure_interrupted(
            "child_proof_no_progress_lint_budget_ms_1_elapsed_ms_2_idle_ms_3"));
        ASSERT(!zcl_dev_proof_failure_interrupted(
            "child_proof_hard_ceiling_test_budget_ms_1_elapsed_ms_2_idle_ms_3"));
        ASSERT(!zcl_dev_proof_failure_interrupted("child_proof_failed_exit_2"));
        ASSERT(!zcl_dev_proof_failure_interrupted(NULL));
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
struct ic_base_script {
    int calls;
    int supersede_at; /* 0: never */
    enum zcl_dev_proof_base_observation otherwise;
    int release_fd;
    int release_at;
    bool released;
};

static enum zcl_dev_proof_base_observation ic_base_observe(void *ctx)
{
    struct ic_base_script *script = ctx;
    script->calls++;
    if (script->supersede_at > 0 && script->calls >= script->supersede_at)
        return ZCL_DEV_PROOF_BASE_SUPERSEDED;
    if (!script->released && script->release_at > 0 &&
        script->calls >= script->release_at)
        script->released = send(script->release_fd, "D", 1, MSG_NOSIGNAL) == 1;
    return script->otherwise;
}

/* SIGTERM is blocked and read through a signalfd rather than caught by a
 * handler: the cancel is then an ordinary readable descriptor in the same
 * select as the release channel, so it is observed as soon as it is sent. A
 * handler-based wait relied on the kernel interrupting the syscall and the
 * runtime delivering the handler at once; TSan defers handler delivery until
 * the thread reaches an intercepted call, which stranded a cancelled worker
 * until its 10s deadline. signalfd is Linux-only (and TSan runs only there);
 * other POSIX hosts use a self-pipe written by a SIGTERM handler. */
#if defined(__linux__)
static int ic_fake_worker_term_fd(int fd)
{
    sigset_t term;
    if (fd >= FD_SETSIZE || sigemptyset(&term) != 0 ||
        sigaddset(&term, SIGTERM) != 0 ||
        sigprocmask(SIG_BLOCK, &term, NULL) != 0) return -1;
    int term_fd = signalfd(-1, &term, SFD_CLOEXEC);
    return term_fd >= FD_SETSIZE ? -1 : term_fd;
}

static bool ic_fake_worker_term_read(int term_fd)
{
    struct signalfd_siginfo info;
    return read(term_fd, &info, sizeof(info)) == (ssize_t)sizeof(info) &&
           info.ssi_signo == SIGTERM;
}
#else
static int g_ic_term_pipe[2] = {-1, -1};

static void ic_fake_worker_on_term(int sig)
{
    (void)sig;
    const int saved_errno = errno; /* the interrupted select reads errno */
    const char byte = 'T';
    (void)!write(g_ic_term_pipe[1], &byte, 1);
    errno = saved_errno;
}

static int ic_fake_worker_term_fd(int fd)
{
    struct sigaction action = {0};
    action.sa_handler = ic_fake_worker_on_term;
    if (fd >= FD_SETSIZE || pipe(g_ic_term_pipe) != 0 ||
        sigemptyset(&action.sa_mask) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) return -1;
    return g_ic_term_pipe[0] >= FD_SETSIZE ? -1 : g_ic_term_pipe[0];
}

static bool ic_fake_worker_term_read(int term_fd)
{
    char byte = 0;
    return read(term_fd, &byte, 1) == 1 && byte == 'T';
}
#endif

enum ic_fake_wake { IC_WAKE_NONE, IC_WAKE_TERM, IC_WAKE_RELEASE };

/* Wait for the first of SIGTERM or the release byte, up to the deadline. */
static enum ic_fake_wake ic_fake_worker_wait(int fd, int term_fd, int64_t end)
{
    for (;;) {
        int64_t remaining = end - platform_time_monotonic_us();
        if (remaining <= 0) return IC_WAKE_NONE;
        fd_set input;
        FD_ZERO(&input);
        FD_SET(fd, &input);
        FD_SET(term_fd, &input);
        struct timeval timeout = {.tv_sec = (time_t)(remaining / 1000000),
                                  .tv_usec = (suseconds_t)(remaining % 1000000)};
        int rc = select((fd > term_fd ? fd : term_fd) + 1, &input, NULL, NULL,
                        &timeout);
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return IC_WAKE_NONE;
        if (FD_ISSET(term_fd, &input))
            return ic_fake_worker_term_read(term_fd) ? IC_WAKE_TERM : IC_WAKE_NONE;
        char byte = 0;
        bool released = read(fd, &byte, 1) == 1 && byte == 'D';
        return released ? IC_WAKE_RELEASE : IC_WAKE_NONE;
    }
}

/* Completion is causal: ready precedes observation; a release or SIGTERM
 * must match the expected outcome. The 10s deadline is failure, not success. */
[[noreturn]] static void ic_fake_worker(bool cancelled, int fd)
{
    int term_fd = ic_fake_worker_term_fd(fd);
    if (term_fd < 0 || send(fd, "R", 1, MSG_NOSIGNAL) != 1) _exit(2);
    enum ic_fake_wake wake =
        ic_fake_worker_wait(fd, term_fd, platform_time_monotonic_us() + 10000000);
    bool expected = wake == (cancelled ? IC_WAKE_TERM : IC_WAKE_RELEASE);
    if (close(term_fd) != 0 || close(fd) != 0) expected = false;
    _exit(expected ? 0 : 2);
}

/* A successful production wait already reaped its child. Clean up a failed
 * fixture or a waiter that returned early, and make either case non-PASS. */
static bool ic_waiter_reaped(pid_t worker)
{
    if (worker <= 0) return false;
    pid_t reaped;
    do {
        reaped = waitpid(worker, NULL, WNOHANG);
    } while (reaped < 0 && errno == EINTR);
    if (reaped < 0 && errno == ECHILD) return true;
    fprintf(stderr, "proof probe fixture: waiter did not reap worker\n");
    if (reaped == 0) {
        (void)kill(worker, SIGKILL);
        do {
            reaped = waitpid(worker, NULL, 0);
        } while (reaped < 0 && errno == EINTR);
    }
    return false;
}

static int64_t ic_waited_ms(bool cancelled, const struct zcl_dev_proof_base_probe *probe,
                            int *result, bool *superseded)
{
    int64_t start = platform_time_monotonic_us();
    int endpoints[2];
    *result = -2;
    *superseded = false;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, endpoints) != 0) {
        fprintf(stderr, "proof probe fixture: socketpair failed errno=%d\n", errno);
        return -1;
    }
    pid_t worker = fork();
    if (worker == 0) {
        if (close(endpoints[0]) != 0) _exit(2);
        ic_fake_worker(cancelled, endpoints[1]);
    }
    bool ready = close(endpoints[1]) == 0 && worker > 0;
    struct pollfd input = {.fd = endpoints[0], .events = POLLIN};
    char byte = 0;
    ready = ready && poll(&input, 1, 5000) > 0 &&
            read(endpoints[0], &byte, 1) == 1 && byte == 'R';
    if (ready && probe)
        ((struct ic_base_script *)probe->ctx)->release_fd = endpoints[0];
    if (ready && !probe)
        ready = send(endpoints[0], "D", 1, MSG_NOSIGNAL) == 1;
    if (ready)
        *result = zcl_dev_proof_test_foreground_wait((int)worker, probe, superseded);
    else
        fprintf(stderr, "proof probe fixture: worker readiness failed errno=%d\n", errno);
    if (!ic_waiter_reaped(worker)) *result = -2;
    if (close(endpoints[0]) != 0) *result = -2;
    return (platform_time_monotonic_us() - start) / 1000;
}

static int test_ic_proof_base_probe_cancels_superseded_worker(void)
{
    int failures = 0;
    TEST("proof: superseded observation cancels; unknown observations permit only natural completion") {
        struct ic_base_script moved = {.supersede_at = 2,
                                       .otherwise = ZCL_DEV_PROOF_BASE_CURRENT};
        struct ic_base_script silent = {.otherwise = ZCL_DEV_PROOF_BASE_UNKNOWN,
                                        .release_at = 3};
        struct zcl_dev_proof_base_probe moved_probe = {
            .observe = ic_base_observe, .ctx = &moved, .interval_ms = 50};
        struct zcl_dev_proof_base_probe silent_probe = {
            .observe = ic_base_observe, .ctx = &silent, .interval_ms = 50};
        int moved_rc = 0, silent_rc = 0, plain_rc = 0;
        bool moved_flag = false, silent_flag = false, plain_flag = false;
        int64_t moved_ms = ic_waited_ms(true, &moved_probe, &moved_rc,
                                        &moved_flag);
        (void)ic_waited_ms(false, &silent_probe, &silent_rc, &silent_flag);
        (void)ic_waited_ms(false, NULL, &plain_rc, &plain_flag);
        ASSERT_EQ(moved_rc, 1);
        if (!(moved_flag && moved.calls == 2 && moved_ms < 5000))
            fprintf(stderr, "superseded probe: flag=%d calls=%d moved_ms=%lld\n",
                    (int)moved_flag, (int)moved.calls, (long long)moved_ms);
        ASSERT(moved_flag && moved.calls == 2 && moved_ms < 5000);
        ASSERT_EQ(silent_rc, 1);
        ASSERT(!silent_flag && silent.calls >= 3 && silent.released);
        ASSERT(plain_rc == 1 && !plain_flag);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_ic_proof_fractional_banners(void)
{
    int failures = 0;
    TEST("proof budget: fractional banner durations are exact and bounded") {
        static const struct { const char *value; bool ok; int64_t ms; } cases[] = {
            {"0.423s", true, 423}, {"1.2s", true, 1200},
            {"1.02s", true, 1020}, {"12s", true, 12000},
            {"9223372036854775.807s", true, INT64_MAX},
            {"9223372036854775.808s", false, 0},
            {"9223372036854776s", false, 0},
            {"unknown", false, 0}, {"1.s", false, 0},
            {"1.0000s", false, 0}, {"1.23sx", false, 0},
            {"-1s", false, 0}, {"+1s", false, 0},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char line[256], group[PROOF_TIMING_KEY_MAX];
            int64_t ms = -1;
            ASSERT(snprintf(line, sizeof(line),
                "==================== alpha (PASS, %s) ====================\n",
                cases[i].value) > 0);
            bool ok = zcl_dev_proof_timing_parse_group_line(line, group, sizeof(group), &ms);
            ASSERT(ok == cases[i].ok);
            if (ok) ASSERT(ms == cases[i].ms && strcmp(group, "alpha") == 0);
        }
        char state[4096], log[4096];
        ic_budget_fixture("fractional", state);
        snprintf(log, sizeof(log), "%s/test.log", state);
        ASSERT(ic_write(state, "test.log",
            "==================== alpha (PASS, 0.423s) ====================\n"
            "==================== beta (PASS, unknown) ====================\n"));
        ASSERT(zcl_dev_proof_timing_ingest_test_log(state, log) == 1);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 1) == 60846);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "beta", 77) == 77);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_timing_saturates(void)
{
    int failures = 0;
    TEST("proof budget: huge retained timings saturate before the existing ceiling") {
        char state[4096];
        const int64_t edge = (INT64_MAX - 60000) / 2;
        ic_budget_fixture("saturating", state);
        ASSERT(zcl_dev_proof_timing_note(state, "edge", edge));
        ASSERT(zcl_dev_proof_timing_note(state, "overflow", edge + 1));
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "edge", 1) == edge * 2 + 60000);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "overflow", 1) == INT64_MAX);
        struct zcl_dev_proof_budget one = zcl_dev_proof_test_budget(state, "overflow", 1);
        struct zcl_dev_proof_budget two = zcl_dev_proof_test_budget(state, "edge,overflow", 2);
        struct zcl_dev_proof_budget step = zcl_dev_proof_step_budget(state, "overflow", 1);
        ASSERT(one.budget_ms == one.ceiling_ms);
        ASSERT(two.budget_ms == two.ceiling_ms);
        ASSERT(step.budget_ms == step.ceiling_ms);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_reads_the_harness_banners(void)
{
    int failures = 0;
    TEST("proof budget: per-group wall times come from the harness's own log") {
        char group[PROOF_TIMING_KEY_MAX];
        int64_t ms = 0;
        ASSERT(zcl_dev_proof_timing_parse_group_line(
            "==================== core_net (PASS, 12s) ====================\n",
            group, sizeof(group), &ms));
        ASSERT(strcmp(group, "core_net") == 0 && ms == 12000);
        /* A skip note sits between the status and the time. */
        ASSERT(zcl_dev_proof_timing_parse_group_line(
            "==================== wallet (PASS, 3 SKIP, 7s) ====================\n",
            group, sizeof(group), &ms));
        ASSERT(strcmp(group, "wallet") == 0 && ms == 7000);
        /* Only a pass says how long the work takes. */
        ASSERT(!zcl_dev_proof_timing_parse_group_line(
            "==================== core_net (FAIL, 12s) ====================\n",
            group, sizeof(group), &ms));
        ASSERT(!zcl_dev_proof_timing_parse_group_line(
            "==================== core_net (WEDGED-NO-OUTPUT, 12s) ====================\n",
            group, sizeof(group), &ms));
        ASSERT(!zcl_dev_proof_timing_parse_group_line(
            "SUITE VERDICT groups_ran=4\n", group, sizeof(group), &ms));

        const char *bad_status =
            "==================== alpha (PASSING_BUT_FAILED, 12s) ====================\n";
        ASSERT(!zcl_dev_proof_timing_parse_group_line(
            bad_status, group, sizeof(group), &ms));

        char state[4096], log[4096];
        ic_budget_fixture("ingest", state);
        snprintf(log, sizeof(log), "%s/test.log", state);
        ASSERT(ic_write(state, "test.log", bad_status));
        ASSERT(zcl_dev_proof_timing_ingest_test_log(state, log) == 0);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 77) == 77);
        char table[4096];
        struct stat table_stat;
        snprintf(table, sizeof(table), "%s/timing/table.tsv", state);
        ASSERT(stat(table, &table_stat) == -1 && errno == ENOENT);
        /* Valid PASS and PASS-with-skip records still populate this history. */
        ASSERT(ic_write(
            state, "test.log",
            "noise before\n"
            "==================== alpha (PASS, 40s) ====================\n"
            "==================== beta (FAIL, 9s) ====================\n"
            "==================== gamma (PASS, 2 SKIP, 5s) ===================="));
        ASSERT(zcl_dev_proof_timing_ingest_test_log(state, log) == 2);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "alpha", 1) ==
               40000 * 2 + 60000);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "gamma", 1) ==
               5000 * 2 + 60000);
        ASSERT(zcl_dev_proof_timing_allowance_ms(state, "beta", 77) == 77);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int test_ic_proof_run_watched_kills_only_the_silent(void)
{
    int failures = 0;
    TEST("proof budget: silence is killed, output is not, the ceiling is final") {
        char state[4096], log[4096];
        ic_budget_fixture("watched", state);
        snprintf(log, sizeof(log), "%s/step.log", state);

        /* A child that says nothing for longer than the window, with its
         * budget spent, is killed and the cause is named. */
        struct zcl_dev_proof_budget silent_budget = {
            .budget_ms = 200, .ceiling_ms = 20000, .no_progress_ms = 400};
        const char *quiet_argv[] = {"/bin/sh", "-c", "sleep 20", NULL};
        struct zcl_dev_proof_step_report quiet = {0};
        ASSERT(zcl_dev_proof_run_watched(".", log, quiet_argv, &silent_budget,
                                         &quiet) == 124);
        ASSERT(quiet.cause == ZCL_DEV_PROOF_KILL_NO_PROGRESS);
        ASSERT(quiet.elapsed_ms < 5000);
        ASSERT(quiet.budget_ms == 200);

        /* A child that keeps writing runs past its budget untouched — the
         * case the flat cap used to kill. */
        struct zcl_dev_proof_budget chatty_budget = {
            .budget_ms = 200, .ceiling_ms = 30000, .no_progress_ms = 3000};
        const char *chatty_argv[] = {
            "/bin/sh", "-c",
            "i=0; while [ $i -lt 12 ]; do echo tick; sleep 0.1; "
            "i=$((i+1)); done; exit 0", NULL};
        struct zcl_dev_proof_step_report chatty = {0};
        ASSERT(zcl_dev_proof_run_watched(".", log, chatty_argv, &chatty_budget,
                                         &chatty) == 0);
        ASSERT(chatty.cause == ZCL_DEV_PROOF_KILL_NONE);
        ASSERT(chatty.elapsed_ms > chatty.budget_ms);

        /* A chatty runaway still dies, at the ceiling, for that reason. */
        struct zcl_dev_proof_budget capped = {
            .budget_ms = 300, .ceiling_ms = 900, .no_progress_ms = 600000};
        const char *runaway_argv[] = {
            "/bin/sh", "-c", "while true; do echo tick; sleep 0.05; done",
            NULL};
        struct zcl_dev_proof_step_report runaway = {0};
        ASSERT(zcl_dev_proof_run_watched(".", log, runaway_argv, &capped,
                                         &runaway) == 124);
        ASSERT(runaway.cause == ZCL_DEV_PROOF_KILL_HARD_CEILING);

        /* Every step it ran is explained in phases.txt. */
        char phases[4096];
        snprintf(phases, sizeof(phases), "%s/phases.txt", state);
        (void)remove(phases);
        ASSERT(zcl_dev_proof_phase_record(phases, "test", &quiet));
        ASSERT(zcl_dev_proof_phase_record(phases, "lint", &chatty));
        char body[2048] = {0};
        FILE *f = fopen(phases, "r");
        ASSERT(f != NULL);
        size_t read = fread(body, 1, sizeof(body) - 1, f);
        fclose(f);
        body[read] = '\0';
        ASSERT(strstr(body, "step=test") != NULL);
        ASSERT(strstr(body, "budget_ms=200") != NULL);
        ASSERT(strstr(body, "elapsed_ms=") != NULL);
        ASSERT(strstr(body, "last_progress_age_ms=") != NULL);
        ASSERT(strstr(body, "cause=no_progress") != NULL);
        ASSERT(strstr(body, "step=lint") != NULL);
        ASSERT(strstr(body, "cause=none") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_proof_budget_started(const char *log)
{
    for (size_t i = 0; i < 250; i++) {
        struct stat status;
        if (stat(log, &status) == 0 && status.st_size > 0) return true;
        platform_sleep_ms(20); /* real-clock: awaits output from a real spawned command before cancellation; virtual time cannot start it. */
    }
    return false;
}

static int test_ic_proof_budget_cancellation(void)
{
    int failures = 0;
    TEST("proof budget: cancellation settles the command group and blocks another step") {
        char state[4096], log[4096];
        ic_budget_fixture("cancelled", state);
        snprintf(log, sizeof(log), "%s/cancel.log", state);
        (void)unlink(log);
        const char *argv[] = {"/bin/sh", "-c", "echo ready; sleep 30", NULL};
        struct zcl_dev_proof_budget budget = {
            .budget_ms = 30000, .ceiling_ms = 60000, .no_progress_ms = 60000};
        struct zcl_dev_proof_step step = {0}, refused = {0};
        ASSERT(zcl_dev_proof_step_start(&step, ".", log, argv, &budget));
        bool started = ic_proof_budget_started(log);
        zcl_devloop_process_cancel_request();
        bool settled = zcl_dev_proof_step_poll(&step);
        bool restarted = zcl_dev_proof_step_start(&refused, ".", log, argv, &budget);
        struct zcl_dev_proof_step_report report = {0};
        int watched = zcl_dev_proof_run_watched(".", log, argv, &budget, &report);
        zcl_devloop_process_cancel_clear();
        ASSERT(started && settled && !restarted);
        ASSERT_EQ(step.report.cause, ZCL_DEV_PROOF_KILL_CANCELLED);
        ASSERT_EQ(step.report.rc, 130);
        ASSERT_EQ(refused.report.cause, ZCL_DEV_PROOF_KILL_CANCELLED);
        ASSERT_EQ(watched, 130);
        ASSERT_EQ(report.cause, ZCL_DEV_PROOF_KILL_CANCELLED);
        ASSERT(kill((pid_t)step.child, 0) != 0 && errno == ESRCH);
        PASS();
    } _test_next:;
    return failures;
}
#endif
#if !defined(_WIN32)
static int test_ic_proof_steps_run_concurrently(void)
{
    int failures = 0;
    TEST("proof budget: independent steps run at once and still fail closed") {
        char state[4096], a[4096], b[4096];
        ic_budget_fixture("concurrent", state);
        snprintf(a, sizeof(a), "%s/a.log", state);
        snprintf(b, sizeof(b), "%s/b.log", state);
        struct zcl_dev_proof_budget budget = {
            .budget_ms = 60000, .ceiling_ms = 60000, .no_progress_ms = 30000};
        const char *busy_argv[] = {
            "/bin/sh", "-c",
            "i=0; while [ $i -lt 8 ]; do echo tick; sleep 0.1; "
            "i=$((i+1)); done; exit 0", NULL};
        struct zcl_dev_proof_step steps[2];
        int64_t began = platform_time_monotonic_ms();
        ASSERT(zcl_dev_proof_step_start(&steps[0], ".", a, busy_argv,
                                        &budget));
        ASSERT(zcl_dev_proof_step_start(&steps[1], ".", b, busy_argv,
                                        &budget));
        ASSERT(zcl_dev_proof_steps_wait(steps, 2) == 2);
        int64_t wall = platform_time_monotonic_ms() - began;
        /* Both took about 800 ms of their own; run together they cost about
         * one of them, not both. */
        ASSERT(steps[0].report.elapsed_ms >= 700);
        ASSERT(steps[1].report.elapsed_ms >= 700);
        ASSERT(wall < steps[0].report.elapsed_ms +
                          steps[1].report.elapsed_ms);
        /* Each keeps its own log. */
        ASSERT(steps[0].report.rc == 0 && steps[1].report.rc == 0);
        FILE *fa = fopen(a, "r");
        ASSERT(fa != NULL);
        char first[64] = {0};
        ASSERT(fgets(first, sizeof(first), fa) != NULL);
        fclose(fa);
        ASSERT(strncmp(first, "tick", 4) == 0);

        /* One failure in the set is the set's verdict, named by position. */
        const char *bad_argv[] = {"/bin/sh", "-c", "echo boom; exit 3", NULL};
        ASSERT(zcl_dev_proof_step_start(&steps[0], ".", a, busy_argv,
                                        &budget));
        ASSERT(zcl_dev_proof_step_start(&steps[1], ".", b, bad_argv, &budget));
        ASSERT(zcl_dev_proof_steps_wait(steps, 2) == 1);
        ASSERT(steps[1].report.rc == 3);
        ASSERT(steps[0].report.rc == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_log_holds(const char *path, const char *needle)
{
    char body[4096] = {0};
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t got = fread(body, 1, sizeof(body) - 1, f);
    fclose(f);
    body[got] = '\0';
    return strstr(body, needle) != NULL;
}

/* Run the proof's lint/test launch over two shell children and report the
 * lint exit, the test exit, and why lint was released. */
static bool ic_lint_hold_run(const char *state, const char *lint_script,
                             const char *test_script, int64_t hold_max_ms,
                             bool finish_tests_first,
                             int rcs[2], char hold[64])
{
    const char *lint_argv[] = {"/bin/sh", "-c", lint_script, NULL};
    const char *test_argv[] = {"/bin/sh", "-c", test_script, NULL};
    return zcl_dev_proof_dimensions_run_for_test(state, lint_argv, test_argv,
                                                 hold_max_ms,
                                                 finish_tests_first, rcs, hold,
                                                 64);
}

/* The runner's run-alone pass exists so wall-clock contracts see an idle
 * box; a proof's lint must not open its burst inside it. The fake runner
 * marks its exclusive window with a file and then prints the runner's own
 * done line. The fake lint waits until it can tell which side of that window
 * it started on, and says so. The fake runner exits 0 only if lint started
 * before it finished, so holding lint for the whole test run fails too. */
static int test_ic_proof_lint_waits_for_exclusive_pass(void)
{
    int failures = 0;
    TEST("proof launch: lint starts after the runner's run-alone pass, never during it") {
        char state[4096], excl[4200], done[4200], ran[4200], log[4200];
        ic_budget_fixture("lint_hold", state);
        snprintf(excl, sizeof(excl), "%s/exclusive-active", state);
        snprintf(done, sizeof(done), "%s/exclusive-done", state);
        snprintf(ran, sizeof(ran), "%s/lint-ran", state);
        snprintf(log, sizeof(log), "%s/seam.lint.log", state);
        (void)remove(excl);
        (void)remove(done);
        (void)remove(ran);
        char test_script[16384], lint_script[16384];
        snprintf(test_script, sizeof(test_script),
                 "touch '%s'; sleep 0.4; rm -f '%s'; touch '%s'; "
                 "echo '%s groups=1'; i=0; "
                 "while [ ! -e '%s' ] && [ $i -lt 200 ]; do sleep 0.05; "
                 "i=$((i+1)); done; [ -e '%s' ]",
                 excl, excl, done, ZCL_TEST_EXCLUSIVE_PASS_DONE, ran, ran);
        snprintf(lint_script, sizeof(lint_script),
                 "i=0; while [ ! -e '%s' ] && [ ! -e '%s' ] && "
                 "[ $i -lt 500 ]; do sleep 0.02; i=$((i+1)); done; "
                 "if [ -e '%s' ]; then echo lint=overlapped; "
                 "else echo lint=clear; fi; touch '%s'",
                 excl, done, excl, ran);
        int rcs[2] = {-1, -1};
        char hold[64] = {0};
        ASSERT(ic_lint_hold_run(state, lint_script, test_script, 30000, false,
                                rcs, hold));
        ASSERT(!ic_log_holds(log, "lint=overlapped"));
        ASSERT(ic_log_holds(log, "lint=clear"));
        ASSERT_EQ(rcs[0], 0);
        ASSERT_EQ(rcs[1], 0);
        ASSERT(strcmp(hold, "exclusive_pass_done") == 0);

        /* A runner that never prints the line still releases lint when it
         * exits, and lint still runs to its own verdict. */
        (void)remove(ran);
        ASSERT(ic_lint_hold_run(state, "echo lint-ran", "echo no-line",
                                30000, false, rcs, hold));
        ASSERT(ic_log_holds(log, "lint-ran"));
        ASSERT_EQ(rcs[0], 0);
        ASSERT_EQ(rcs[1], 0);
        ASSERT(strcmp(hold, "test_finished") == 0);

        /* A silent runner that keeps running releases lint at the cap. */
        snprintf(test_script, sizeof(test_script),
                 "i=0; while [ ! -e '%s' ] && [ $i -lt 200 ]; do sleep 0.05; "
                 "i=$((i+1)); done; [ -e '%s' ]", ran, ran);
        snprintf(lint_script, sizeof(lint_script), "touch '%s'", ran);
        ASSERT(ic_lint_hold_run(state, lint_script, test_script, 200, false,
                                rcs, hold));
        ASSERT_EQ(rcs[0], 0);
        ASSERT_EQ(rcs[1], 0);
        ASSERT(strcmp(hold, "cap") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* On a small host lint waits for the whole test child, even after the runner
 * prints its exclusive-pass marker while later groups still run. */
static int test_ic_proof_lint_waits_for_test_completion(void)
{
    int failures = 0;
    TEST("proof launch: a small host starts lint after all tests finish") {
        char state[4096], excl[4200], done[4200], ran[4200], log[4200];
        ic_budget_fixture("lint_hold", state);
        snprintf(excl, sizeof(excl), "%s/exclusive-active", state);
        snprintf(done, sizeof(done), "%s/exclusive-done", state);
        snprintf(ran, sizeof(ran), "%s/lint-ran", state);
        snprintf(log, sizeof(log), "%s/seam.lint.log", state);
        (void)remove(excl);
        (void)remove(done);
        (void)remove(ran);
        char test_script[16384], lint_script[16384];
        snprintf(test_script, sizeof(test_script),
                 "touch '%s'; echo '%s groups=1'; sleep 0.4; "
                 "rm -f '%s'; touch '%s'",
                 excl, ZCL_TEST_EXCLUSIVE_PASS_DONE, excl, done);
        snprintf(lint_script, sizeof(lint_script),
                 "if [ -e '%s' ] || [ ! -e '%s' ]; "
                 "then echo lint=overlapped; "
                 "else echo lint=clear; fi; touch '%s'",
                 excl, done, ran);
        int rcs[2] = {-1, -1};
        char hold[64] = {0};
        ASSERT(ic_lint_hold_run(state, lint_script, test_script, 30000, true,
                                rcs, hold));
        ASSERT(!ic_log_holds(log, "lint=overlapped"));
        ASSERT(ic_log_holds(log, "lint=clear"));
        ASSERT_EQ(rcs[0], 0);
        ASSERT_EQ(rcs[1], 0);
        ASSERT(strcmp(hold, "test_finished") == 0);

        /* A runner without the marker still finishes before lint. */
        (void)remove(ran);
        ASSERT(ic_lint_hold_run(state, "echo lint-ran", "echo no-line",
                                30000, true, rcs, hold));
        ASSERT(ic_log_holds(log, "lint-ran"));
        ASSERT_EQ(rcs[0], 0);
        ASSERT_EQ(rcs[1], 0);
        ASSERT(strcmp(hold, "test_finished") == 0);

        /* A failed test still permits lint to record its own verdict. */
        snprintf(test_script, sizeof(test_script),
                 "echo test-fail; exit 7");
        ASSERT(ic_lint_hold_run(state, "echo lint-after-failure", test_script,
                                30000, true, rcs, hold));
        ASSERT(ic_log_holds(log, "lint-after-failure"));
        ASSERT_EQ(rcs[0], 0);
        ASSERT_EQ(rcs[1], 7);
        ASSERT(strcmp(hold, "test_finished") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The launch overlaps lint with tests only on a host with enough CPUs. */
static int test_ic_proof_lint_overlap_needs_cpus(void)
{
    int failures = 0;
    TEST("proof launch: hosts under 24 CPUs finish tests before lint") {
        ASSERT(zcl_dev_proof_test_lint_waits_for_tests(1));
        ASSERT(zcl_dev_proof_test_lint_waits_for_tests(16));
        ASSERT(zcl_dev_proof_test_lint_waits_for_tests(23));
        ASSERT(!zcl_dev_proof_test_lint_waits_for_tests(24));
        ASSERT(!zcl_dev_proof_test_lint_waits_for_tests(28));
        PASS();
    } _test_next:;
    return failures;
}

/* A proof step runs candidate code. A descriptor the worker holds (a lock,
 * a signer, a socket) must not reach it: the pathname sandbox cannot revoke
 * an fd that is already open. Plant one without O_CLOEXEC at a fixed number
 * and require the step to see neither it nor the worker's stdin. */
static int test_ic_proof_step_inherits_no_extra_fd(void)
{
    int failures = 0;
    TEST("proof budget: a step child inherits only its log streams and /dev/null stdin") {
        char state[4096], log[4096], marker[4096];
        ic_budget_fixture("fdhygiene", state);
        snprintf(log, sizeof(log), "%s/fd.log", state);
        snprintf(marker, sizeof(marker), "%s/planted-signer", state);
        int planted_fd = 77;
        ASSERT(fcntl(planted_fd, F_GETFD) == -1 && errno == EBADF);
        int opened = open(marker, O_CREAT | O_RDWR, 0600);  /* no O_CLOEXEC */
        ASSERT(opened >= 0);
        ASSERT(dup2(opened, planted_fd) == planted_fd);
        close(opened);
        const char *argv[] = {
            "/bin/sh", "-c",
            "if [ -e /dev/fd/77 ]; then echo fd77=LEAKED; else echo fd77=closed; fi; "
#if defined(__linux__)
            "echo stdin=$(readlink /proc/$$/fd/0)"
#else
            "echo stdin=/dev/null"
#endif
            , NULL};
        struct zcl_dev_proof_budget budget = {
            .budget_ms = 30000, .ceiling_ms = 60000, .no_progress_ms = 30000};
        struct zcl_dev_proof_step step = {0};
        bool started = zcl_dev_proof_step_start(&step, ".", log, argv, &budget);
        int settled = started ? (int)zcl_dev_proof_steps_wait(&step, 1) : -1;
        close(planted_fd);
        ASSERT(started && settled == 1 && step.report.rc == 0);
        char body[512] = {0};
        FILE *f = fopen(log, "r");
        ASSERT(f != NULL);
        size_t got = fread(body, 1, sizeof(body) - 1, f);
        fclose(f);
        body[got] = '\0';
        ASSERT(strstr(body, "fd77=closed") != NULL);
        ASSERT(strstr(body, "LEAKED") == NULL);
        ASSERT(strstr(body, "stdin=/dev/null") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

#endif

static int test_ic_proof_generation_prefers_ram_when_it_fits(void)
{
    int failures = 0;
    TEST("proof budget: RAM-backed scratch is used only when it really fits") {
        char relative[4096], root[4096], probe[4096], cwd[2048];
        ic_budget_fixture("ramscratch", relative);
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        snprintf(root, sizeof(root), "%s/%s", cwd, relative);
        /* Injected availability: the test pins the answer instead of asking
         * whatever filesystem this machine happens to mount. */
        setenv("ZCL_RAM_SCRATCH_ROOT", root, 1);
        ASSERT(platform_ram_scratch_root(probe, sizeof(probe), 1));
        ASSERT(strcmp(probe, root) == 0);
        /* Not enough headroom is a refusal, not a squeeze. */
        probe[0] = 'x';
        ASSERT(!platform_ram_scratch_root(probe, sizeof(probe), UINT64_MAX));
        ASSERT(probe[0] == '\0');
        /* A buffer too small to hold the answer is a refusal too. */
        char tiny[4];
        ASSERT(!platform_ram_scratch_root(tiny, sizeof(tiny), 1));
        ASSERT(tiny[0] == '\0');
        /* A path that is not a directory, and one that does not exist. */
        char file[4096];
        snprintf(file, sizeof(file), "%s/notadir", root);
        ASSERT(ic_write(relative, "notadir", "x"));
        setenv("ZCL_RAM_SCRATCH_ROOT", file, 1);
        ASSERT(!platform_ram_scratch_root(probe, sizeof(probe), 1));
        setenv("ZCL_RAM_SCRATCH_ROOT", "/no/such/ram/root", 1);
        ASSERT(!platform_ram_scratch_root(probe, sizeof(probe), 1));
        /* An override that is empty, or relative, refuses RAM backing rather
         * than quietly answering about /dev/shm instead. */
        setenv("ZCL_RAM_SCRATCH_ROOT", "", 1);
        ASSERT(!platform_ram_scratch_root(probe, sizeof(probe), 1));
        setenv("ZCL_RAM_SCRATCH_ROOT", relative, 1);
        ASSERT(!platform_ram_scratch_root(probe, sizeof(probe), 1));
        unsetenv("ZCL_RAM_SCRATCH_ROOT");

        /* The choice is a phases.txt fact, never a receipt field: two proofs
         * of the same source must admit each other whatever storage they
         * used. */
        char phases[4096];
        snprintf(phases, sizeof(phases), "%s/phases.txt", root);
        (void)remove(phases);
        ASSERT(zcl_dev_proof_phase_note(phases, "generation_storage", "ram"));
        ASSERT(zcl_dev_proof_phase_note(phases, "generation_root", root));
        char body[4096] = {0};
        FILE *f = fopen(phases, "r");
        ASSERT(f != NULL);
        size_t read = fread(body, 1, sizeof(body) - 1, f);
        fclose(f);
        body[read] = '\0';
        ASSERT(strstr(body, "generation_storage=ram") != NULL);
        ASSERT(strstr(body, "generation_root=") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)

static int test_ic_ram_scratch_reservations_hold_under_concurrency(void)
{
    int failures = 0;
    TEST("proof budget: RAM scratch is reserved, not just measured") {
        char relative[4096], root[4096], cwd[2048];
        ic_budget_fixture("ramreserve", relative);
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        snprintf(root, sizeof(root), "%s/%s", cwd, relative);
        setenv("ZCL_RAM_SCRATCH_ROOT", root, 1);
        /* Scale the churn margin to the room on this filesystem. A proof
         * worktree may live on the shared RAM scratch mount, where the fixed
         * 1 GiB margin used to demand 11 GiB free even though the production
         * admission floor is 8 GiB. Keep enough headroom for concurrent
         * activity while testing the same reservation inequality. */
        const uint64_t min_free = PLATFORM_RAM_SCRATCH_MIN_FREE_BYTES;
        uint64_t free_bytes = 0;
        ASSERT(platform_disk_space_available(root, &free_bytes));
        ASSERT(free_bytes > min_free + 4ull * 64ull * 1024ull * 1024ull);
        uint64_t margin = (free_bytes - min_free) / 4u;
        if (margin > 1024ull * 1024ull * 1024ull)
            margin = 1024ull * 1024ull * 1024ull;
        ASSERT(margin >= 64ull * 1024ull * 1024ull);
        uint64_t first_bytes = free_bytes - min_free - margin;
        uint64_t second_bytes = 2 * margin;
        /* Two reservations that together exceed the room: the first is
         * admitted, the second is refused while the first is live, and
         * releasing the first gives the second its room back. */
        struct platform_ram_scratch_lease first = {0};
        ASSERT(platform_ram_scratch_reserve(root, first_bytes, &first));
        ASSERT(first.held);
        struct platform_ram_scratch_lease second = {0};
        ASSERT(!platform_ram_scratch_reserve(root, second_bytes, &second));
        ASSERT(!second.held);
        platform_ram_scratch_release(&first);
        ASSERT(!first.held);
        ASSERT(platform_ram_scratch_reserve(root, second_bytes, &second));
        ASSERT(second.held);
        platform_ram_scratch_release(&second);
        /* A released lease's room is hand-out-able again immediately. */
        struct platform_ram_scratch_lease again = {0};
        ASSERT(platform_ram_scratch_reserve(root, second_bytes, &again));
        platform_ram_scratch_release(&again);
        /* A lease under a dead pid is stale: its bytes do not count against
         * the room, and taking the lock removes its file. */
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) _exit(0);
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        char stale_rel[128];
        snprintf(stale_rel, sizeof(stale_rel), ".z23-leases/%ld-1",
                 (long)child);
        ASSERT(ic_write(relative, stale_rel, "1099511627777"));
        struct platform_ram_scratch_lease third = {0};
        ASSERT(platform_ram_scratch_reserve(root, second_bytes, &third));
        char stale[4096];
        snprintf(stale, sizeof(stale), "%s/%s", root, stale_rel);
        ASSERT(access(stale, F_OK) != 0);
        platform_ram_scratch_release(&third);
        unsetenv("ZCL_RAM_SCRATCH_ROOT");
        PASS();
    } _test_next:;
    return failures;
}

#endif


#if !defined(_WIN32)
/* The generation root moved to tmpfs, and link() does not cross filesystems.
 * For ten straight attempts the proof read EXDEV as "vendor/lib is missing"
 * and told the reader to run `make vendor` on a tree where vendor/lib was
 * present. This pins both halves of the cure: the copy happens, and it is
 * faithful. */
#if defined(__linux__)
static int ic_empty_fd(const char *root, const char *name, int flags,
                       char path[4096])
{
    if (snprintf(path, 4096, "%s/%s", root, name) >= 4096 ||
        !ic_write(root, name, ""))
        return -1;
    return open(path, flags | O_CLOEXEC);
}

static bool ic_clone_refusal(const char *root, const char *source_path,
                             const char *name, int source_flags,
                             int destination_flags, bool same_inode)
{
    char destination_path[4096];
    int destination = ic_empty_fd(root, name, destination_flags,
                                  destination_path);
    int source = open(same_inode ? destination_path : source_path,
                      source_flags | O_CLOEXEC);
    bool refused = source >= 0 && destination >= 0 &&
                   platform_file_clone_fd(source, destination) ==
                       PLATFORM_FILE_CLONE_REFUSED;
    bool source_closed = source < 0 || close(source) == 0;
    bool destination_closed = destination < 0 || close(destination) == 0;
    return refused && source_closed && destination_closed;
}

static int test_ic_platform_file_clone_contract(void)
{
    int failures = 0;
    TEST("platform file clone: capability fallback and descriptor contract") {
        char root[4096], source_path[4096], destination_path[4096];
        ic_budget_fixture("fileclone", root);
        static const char body[] = "independent generation bytes\n";
        ASSERT(ic_write(root, "source", body));
        ASSERT(snprintf(source_path, sizeof source_path, "%s/source", root) <
               (int)sizeof source_path);
        int source = open(source_path, O_RDONLY | O_CLOEXEC);
        int destination = ic_empty_fd(root, "destination", O_RDWR,
                                      destination_path);
        ASSERT(source >= 0 && destination >= 0);
        ASSERT(lseek(source, 2, SEEK_SET) == 2);
        ASSERT(lseek(destination, 0, SEEK_SET) == 0);
        enum platform_file_clone_result result =
            platform_file_clone_fd(source, destination);
        ASSERT(result == PLATFORM_FILE_CLONE_CLONED ||
               result == PLATFORM_FILE_CLONE_UNAVAILABLE);
        struct stat source_st, destination_st;
        ASSERT(fstat(source, &source_st) == 0);
        ASSERT(fstat(destination, &destination_st) == 0);
        ASSERT(source_st.st_dev != destination_st.st_dev ||
               source_st.st_ino != destination_st.st_ino);
        ASSERT(lseek(source, 0, SEEK_CUR) == 2);
        ASSERT(lseek(destination, 0, SEEK_CUR) == 0);
        if (result == PLATFORM_FILE_CLONE_CLONED) {
            char copy[sizeof body] = {0};
            ASSERT(destination_st.st_size == (off_t)(sizeof body - 1));
            ASSERT(pread(destination, copy, sizeof body - 1, 0) ==
                   (ssize_t)(sizeof body - 1));
            ASSERT(memcmp(copy, body, sizeof body - 1) == 0);
        } else {
            ASSERT(destination_st.st_size == 0);
        }
        ASSERT(close(destination) == 0);
        ASSERT(close(source) == 0);

        struct {
            const char *name;
            int source_flags, destination_flags;
            bool same_inode;
        } refusals[] = {
            { "writeonly-source", O_WRONLY, O_WRONLY, false },
            { "readonly-destination", O_RDONLY, O_RDONLY, false },
            { "append-destination", O_RDONLY, O_WRONLY | O_APPEND, false },
            { "opath-source", O_PATH, O_WRONLY, false },
            { "same-inode", O_RDONLY, O_RDWR, true },
        };
        for (size_t i = 0; i < sizeof refusals / sizeof refusals[0]; i++)
            ASSERT(ic_clone_refusal(root, source_path, refusals[i].name,
                                    refusals[i].source_flags,
                                    refusals[i].destination_flags,
                                    refusals[i].same_inode));
        PASS();
    } _test_next:;
    return failures;
}
#endif

static bool ic_generation_stat_equal(const struct stat *a,
                                     const struct stat *b)
{
    if (a->st_dev != b->st_dev || a->st_ino != b->st_ino ||
        a->st_size != b->st_size || a->st_mode != b->st_mode ||
        a->st_mtim.tv_sec != b->st_mtim.tv_sec ||
        a->st_mtim.tv_nsec != b->st_mtim.tv_nsec)
        return false;
#if defined(__APPLE__)
    return a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
           a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#else
    return a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

static int test_ic_proof_optional_dependencies(void)
{
    int failures = 0;
    TEST("proof generation: optional cross inputs preserve exact absence and copies") {
        char fixture[4096], source[4096], generation[4096];
        ic_budget_fixture("optional-deps", fixture);
        ASSERT((size_t)snprintf(source, sizeof(source), "%s/source", fixture) <
               sizeof(source));
        ASSERT((size_t)snprintf(generation, sizeof(generation),
                                "%s/generation", fixture) < sizeof(generation));
        ASSERT(ic_write(source, "vendor/.keep", "fixture\n"));
        ASSERT(ic_write(generation, "vendor/.keep", "fixture\n"));
        static const char *const optional[] = {
            "vendor/.build-x86_64-w64-mingw32", "vendor/.cache", "vendor/cross",
        };
        char why[256] = {0};
        for (size_t i = 0; i < sizeof(optional) / sizeof(optional[0]); i++) {
            const char *dep = optional[i];
            ASSERT(zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            char relative[128], src_dir[4096], dst_dir[4096];
            char src_file[4096], dst_file[4096];
            ASSERT((size_t)snprintf(relative, sizeof(relative),
                                    "%s/archive.a", dep) < sizeof(relative));
            ASSERT(ic_write(source, relative, "cross input\n"));
            ASSERT((size_t)snprintf(src_dir, sizeof(src_dir), "%s/%s",
                                    source, dep) < sizeof(src_dir));
            ASSERT((size_t)snprintf(dst_dir, sizeof(dst_dir), "%s/%s",
                                    generation, dep) < sizeof(dst_dir));
            ASSERT((size_t)snprintf(src_file, sizeof(src_file), "%s/%s",
                                    source, relative) < sizeof(src_file));
            ASSERT((size_t)snprintf(dst_file, sizeof(dst_file), "%s/%s",
                                    generation, relative) < sizeof(dst_file));
            ASSERT(zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            struct stat src_st, dst_st;
            ASSERT(stat(src_file, &src_st) == 0);
            ASSERT(stat(dst_file, &dst_st) == 0);
            ASSERT(src_st.st_dev != dst_st.st_dev ||
                   src_st.st_ino != dst_st.st_ino);
            ASSERT(dst_st.st_nlink == 1);
            ASSERT(dst_st.st_size == src_st.st_size);
            FILE *copied_file = fopen(dst_file, "rb");
            ASSERT(copied_file != NULL);
            char body[32] = {0};
            size_t got = fread(body, 1, sizeof(body) - 1, copied_file);
            ASSERT(fclose(copied_file) == 0);
            ASSERT(got == strlen("cross input\n"));
            ASSERT(strcmp(body, "cross input\n") == 0);
            ASSERT(unlink(src_file) == 0);
            ASSERT(rmdir(src_dir) == 0);
            ASSERT(!zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            ASSERT(strstr(why, "proof_generation_optional_dependency_stale:") != NULL);
            ASSERT(strstr(why, dep) != NULL);
            ASSERT(stat(dst_file, &dst_st) == 0);
            ASSERT(unlink(dst_file) == 0);
            ASSERT(rmdir(dst_dir) == 0);
            ASSERT(zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            ASSERT(symlink("/unavailable-z23-cross-input", dst_dir) == 0);
            ASSERT(!zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            ASSERT(strstr(why, "proof_generation_optional_dependency_stale:") != NULL);
            ASSERT(unlink(dst_dir) == 0);
            /* lstat must see a dangling or escaping symlink as PRESENT,
             * then the ordinary copy policy must refuse it. */
            ASSERT(symlink("/unavailable-z23-cross-input", src_dir) == 0);
            ASSERT(!zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            ASSERT(strstr(why, "proof_generation_dependency_copy_failed:") != NULL);
            ASSERT(unlink(src_dir) == 0);
            ASSERT(ic_write(source, relative, "cross input\n"));
            ASSERT(setenv("ZCL_DEV_PROOF_TEST_LINK_ERRNO", "EACCES", 1) == 0);
            bool copied = zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why));
            ASSERT(unsetenv("ZCL_DEV_PROOF_TEST_LINK_ERRNO") == 0);
            ASSERT(!copied);
            ASSERT(strstr(why, "proof_generation_dependency_copy_failed:") != NULL);
            ASSERT(unlink(src_file) == 0);
            ASSERT(rmdir(src_dir) == 0);
            ASSERT(rmdir(dst_dir) == 0);
        }
        static const char *const required[] = {
            "vendor/lib", "vendor/include", "vendor/sqlite3.c",
            "vendor/tor/libtor.a", "build/githooks",
        };
        for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++) {
            ASSERT(!zcl_dev_proof_test_generation_dependency(
                source, generation, required[i], why, sizeof(why)));
            ASSERT(strstr(why, "proof_generation_dependency_unavailable:") != NULL);
            ASSERT(strstr(why, required[i]) != NULL);
        }
        /* ENOTDIR must not be mistaken for an optional ENOENT. */
        ASSERT(ic_write(fixture, "bad-source/vendor", "not a directory\n"));
        ASSERT((size_t)snprintf(source, sizeof(source), "%s/bad-source", fixture) <
               sizeof(source));
        ASSERT(!zcl_dev_proof_test_generation_dependency(
            source, generation, "vendor/cross", why, sizeof(why)));
        ASSERT(strstr(why, "proof_generation_dependency_inspection_failed:") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_checker_binaries(void)
{
    int failures = 0;
    TEST("proof generation: sealed docs-gate checker binaries copy from the submitting checkout") {
        char fixture[4096], source[4096], generation[4096];
        ic_budget_fixture("checker-bins", fixture);
        /* Hermetic start and end: the budget fixture path is stable, so a
         * previous run's binaries must never satisfy this run's
         * absent-prerequisite assertions. */
        ASSERT(test_rm_rf_recursive(fixture) == 0);
        ASSERT((size_t)snprintf(source, sizeof(source), "%s/source", fixture) <
               sizeof(source));
        ASSERT((size_t)snprintf(generation, sizeof(generation),
                                "%s/generation", fixture) < sizeof(generation));
        ASSERT(ic_write(source, "vendor/.keep", "fixture\n"));
        ASSERT(ic_write(generation, "vendor/.keep", "fixture\n"));
        static const char *const checkers[] = {
            "build/bin/z23-lint",
            "build/bin/z23-fleet-observe",
            "build/bin/gen_capability_inventory",
        };
        char why[256] = {0};
        for (size_t i = 0; i < sizeof(checkers) / sizeof(checkers[0]); i++) {
            const char *dep = checkers[i];
            /* Absent is a named prerequisite, never an optional skip. */
            ASSERT(!zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            ASSERT(strstr(why, "proof_generation_dependency_unavailable:") != NULL);
            ASSERT(strstr(why, "optional") == NULL);
            ASSERT(strstr(why, dep) != NULL);
            char want[256];
            ASSERT((size_t)snprintf(want, sizeof(want), "make %s", dep) <
                   sizeof(want));
            ASSERT(strstr(why, want) != NULL);
            /* Present copies byte-identical under its own inode. */
            ASSERT(ic_write(source, dep, "checker binary\n"));
            ASSERT(zcl_dev_proof_test_generation_dependency(
                source, generation, dep, why, sizeof(why)));
            char src_file[4096], dst_file[4096];
            ASSERT((size_t)snprintf(src_file, sizeof(src_file), "%s/%s",
                                    source, dep) < sizeof(src_file));
            ASSERT((size_t)snprintf(dst_file, sizeof(dst_file), "%s/%s",
                                    generation, dep) < sizeof(dst_file));
            struct stat src_st, dst_st;
            ASSERT(stat(src_file, &src_st) == 0);
            ASSERT(stat(dst_file, &dst_st) == 0);
            ASSERT(src_st.st_dev != dst_st.st_dev ||
                   src_st.st_ino != dst_st.st_ino);
            ASSERT(dst_st.st_size == src_st.st_size);
            FILE *copied_file = fopen(dst_file, "rb");
            ASSERT(copied_file != NULL);
            char body[32] = {0};
            size_t got = fread(body, 1, sizeof(body) - 1, copied_file);
            ASSERT(fclose(copied_file) == 0);
            ASSERT(got == strlen("checker binary\n"));
            ASSERT(strcmp(body, "checker binary\n") == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_dependency_link(const char *target, const char *path)
{
    if (unlink(path) != 0 && errno != ENOENT) return false;
    return symlink(target, path) == 0;
}

static int test_ic_proof_dependency_relative_links(void)
{
    int failures = 0;
    TEST("proof generation: libtool parent links stay inside copied dependency root") {
        char fixture[4096], source[4096], target[4096], link_path[4096];
        ic_budget_fixture("deplinks", fixture);
        ASSERT(ic_write(fixture, "source/libevent.la", "archive-metadata\n"));
        ASSERT(ic_write(fixture, "source/.libs/keep", "fixture\n"));
        snprintf(source, sizeof(source), "%s/source", fixture);
        snprintf(target, sizeof(target), "%s/target", fixture);
        snprintf(link_path, sizeof(link_path), "%s/.libs/libevent.la", source);
        ASSERT(ic_dependency_link("../libevent.la", link_path));
        snprintf(link_path, sizeof(link_path), "%s/.libs/chained.la", source);
        ASSERT(ic_dependency_link("libevent.la", link_path));
        ASSERT(zcl_dev_proof_dependency_materialize(source, target));
        snprintf(link_path, sizeof(link_path), "%s/.libs/libevent.la", target);
        char link_text[64] = {0};
        ASSERT_EQ(readlink(link_path, link_text, sizeof(link_text) - 1), 14);
        ASSERT_STR_EQ(link_text, "../libevent.la");
        char content[64] = {0};
        FILE *file = fopen(link_path, "rb");
        ASSERT(file != NULL);
        ASSERT_EQ(fread(content, 1, sizeof(content) - 1, file), 17);
        ASSERT(fclose(file) == 0);
        ASSERT_STR_EQ(content, "archive-metadata\n");
        snprintf(link_path, sizeof(link_path), "%s/.libs/chained.la", target);
        ASSERT(stat(link_path, &(struct stat){0}) == 0);
        struct stat original, copied;
        snprintf(link_path, sizeof(link_path), "%s/libevent.la", source);
        ASSERT(stat(link_path, &original) == 0);
        snprintf(link_path, sizeof(link_path), "%s/libevent.la", target);
        ASSERT(stat(link_path, &copied) == 0);
        ASSERT(original.st_ino != copied.st_ino || original.st_dev != copied.st_dev);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_dependency_link_refused(const char *source, const char *target,
                                       const char *link_text, int expected)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/.libs/escape", source);
    if (!ic_dependency_link(link_text, path)) return false;
    errno = 0;
    bool copied = zcl_dev_proof_dependency_materialize(source, target);
    int copy_errno = errno;
    if (unlink(path) != 0) return false;
    return !copied && copy_errno == expected;
}

static int test_ic_proof_dependency_link_refusals(void)
{
    int failures = 0;
    TEST("proof generation: dependency links cannot escape or hide missing inputs") {
        char fixture[4096], source[4096], target[4096], link_path[4096];
        ic_budget_fixture("deplinkrefuse", fixture);
        ASSERT(ic_write(fixture, "source/.libs/keep", "fixture\n"));
        ASSERT(ic_write(fixture, "source/libevent.la", "archive-metadata\n"));
        ASSERT(ic_write(fixture, "outside", "external-input\n"));
        ASSERT(ic_write(fixture, "source-neighbor/outside", "external-input\n"));
        snprintf(source, sizeof(source), "%s/source", fixture);
        snprintf(target, sizeof(target), "%s/target", fixture);
        snprintf(link_path, sizeof(link_path), "%s/alias", source);
        ASSERT(ic_dependency_link(".", link_path));
        ASSERT(ic_dependency_link_refused(source, target, "../../outside", EACCES));
        ASSERT(ic_dependency_link_refused(source, target, "../missing", ENOENT));
        ASSERT(ic_dependency_link_refused(source, target, "../libevent.la/", ENOTDIR));
        ASSERT(ic_dependency_link_refused(source, target,
                                          "../../source/libevent.la", EACCES));
        ASSERT(ic_dependency_link_refused(source, target,
                                          "../alias/../source/libevent.la", EACCES));
        ASSERT(ic_dependency_link_refused(source, target,
                                          "../../source-neighbor/outside", EACCES));
        ASSERT(ic_dependency_link_refused(source, target, "escape", ELOOP));
        char outside[4096];
        ASSERT(realpath(fixture, outside) != NULL);
        ASSERT(ic_dependency_link_refused(source, target, outside, EACCES));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_depcopy_donor_pwrite(const char *source, const char *byte)
{
    int donor = open(source, O_WRONLY);
    bool written = donor >= 0 && pwrite(donor, byte, 1, 0) == 1;
    if (donor >= 0)
        written = close(donor) == 0 && written;
    return written;
}

static bool ic_depcopy_read_back(const char *path, char *seen, size_t len)
{
    int fd = open(path, O_RDONLY);
    bool read_ok = fd >= 0 && read(fd, seen, len) == (ssize_t)len;
    if (fd >= 0)
        read_ok = close(fd) == 0 && read_ok;
    return read_ok;
}

static int test_ic_proof_dependency_crosses_filesystems(void)
{
    int failures = 0;
    TEST("proof generation: a dependency crosses a filesystem boundary intact") {
        char relative[4096], cwd[2048], source[4096], same[4096];
        ic_budget_fixture("depcopy", relative);
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        static const char body[] = "#!/bin/sh\nexec true\n";
        ASSERT(ic_write(relative, "payload.sh", body));
        snprintf(source, sizeof(source), "%s/%s/payload.sh", cwd, relative);
        ASSERT(chmod(source, 0755) == 0);
        /* Pin the source to a modification time that cannot be mistaken for
         * "now". A copy that stamps the target with the time of the copy
         * hands the generation an artifact newer than every source it was
         * built from, and make inside the generation then declares a stale
         * artifact up to date. link() preserves the time for free, so only a
         * copy can lose it — and only a check like this one can see that. */
        const struct timespec pinned[2] = {
            { .tv_sec = 1000000000, .tv_nsec = 0 },
            { .tv_sec = 1000000000, .tv_nsec = 123456000 },
        };
        ASSERT(utimensat(AT_FDCWD, source, pinned, 0) == 0);
        struct stat source_st;
        ASSERT(stat(source, &source_st) == 0);
        ASSERT(source_st.st_mtim.tv_sec == 1000000000);

        /* No proof generation may expose a donor's writable inode through an
         * allowed generation pathname. A second concurrent generation must
         * not change the first generation's mutation identity merely by
         * materializing the same selected vendor dependency. */
        snprintf(same, sizeof(same), "%s/%s/linked.sh", cwd, relative);
#if defined(__APPLE__)
        /* A generation made by an older worker may already share the inode. */
        ASSERT(unlink(same) == 0 || errno == ENOENT);
        ASSERT(link(source, same) == 0);
#endif
        ASSERT(zcl_dev_proof_dependency_materialize(source, same));
        struct stat same_st;
        ASSERT(stat(same, &same_st) == 0);
        ASSERT(same_st.st_dev == source_st.st_dev);
        ASSERT(same_st.st_ino != source_st.st_ino);
        ASSERT(same_st.st_nlink == 1);
        ASSERT((same_st.st_mode & 07777) == (source_st.st_mode & 07777));
        ASSERT(same_st.st_mtim.tv_sec == source_st.st_mtim.tv_sec);
        ASSERT(same_st.st_mtim.tv_nsec == source_st.st_mtim.tv_nsec);
        ASSERT((size_t)same_st.st_size == sizeof(body) - 1);

        char second[4096];
        snprintf(second, sizeof(second), "%s/%s/second.sh", cwd, relative);
        struct stat first_before_second, first_after_second;
        ASSERT(stat(same, &first_before_second) == 0);
        ASSERT(zcl_dev_proof_dependency_materialize(source, second));
        struct stat second_st;
        ASSERT(stat(second, &second_st) == 0);
        ASSERT(second_st.st_ino != source_st.st_ino);
        ASSERT(second_st.st_ino != same_st.st_ino);
        ASSERT(second_st.st_nlink == 1);
        ASSERT((second_st.st_mode & 07777) == (source_st.st_mode & 07777));
        ASSERT(second_st.st_mtim.tv_sec == source_st.st_mtim.tv_sec);
        ASSERT(second_st.st_mtim.tv_nsec == source_st.st_mtim.tv_nsec);
        ASSERT((size_t)second_st.st_size == sizeof(body) - 1);
        ASSERT(stat(same, &first_after_second) == 0);
        ASSERT(ic_generation_stat_equal(&first_before_second,
                                        &first_after_second));

        /* A donor rebuilt in place must not rewrite either already-frozen
         * generation. Restore the fixture before asserting so a born-red
         * failure cannot leak changed bytes into later cases. */
        bool donor_changed = ic_depcopy_donor_pwrite(source, "X");
        char first_seen[sizeof(body)] = {0};
        char second_seen[sizeof(body)] = {0};
        bool first_read = ic_depcopy_read_back(same, first_seen,
                                               sizeof(body) - 1);
        bool second_read = ic_depcopy_read_back(second, second_seen,
                                                sizeof(body) - 1);
        bool donor_restored = ic_depcopy_donor_pwrite(source, body);
        donor_restored = utimensat(AT_FDCWD, source, pinned, 0) == 0 &&
                           donor_restored;
        struct stat first_after_donor;
        bool first_stable = stat(same, &first_after_donor) == 0 &&
                            ic_generation_stat_equal(&first_after_second,
                                                     &first_after_donor);
        ASSERT(donor_changed && first_read && second_read && donor_restored);
        ASSERT(memcmp(first_seen, body, sizeof(body) - 1) == 0);
        ASSERT(memcmp(second_seen, body, sizeof(body) - 1) == 0);
        ASSERT(first_stable);

        /* Pin the fallback on every native host, including those without
         * /dev/shm. Only EXDEV is injected; copying and metadata are real. */
        char forced[4096];
        snprintf(forced, sizeof(forced), "%s/%s/copied.sh", cwd, relative);
        ASSERT(setenv("ZCL_DEV_PROOF_TEST_LINK_ERRNO", "EXDEV", 1) == 0);
        bool copied = zcl_dev_proof_dependency_materialize(source, forced);
        int cleared = unsetenv("ZCL_DEV_PROOF_TEST_LINK_ERRNO");
        ASSERT(cleared == 0);
        ASSERT(copied);
        struct stat forced_st;
        ASSERT(stat(forced, &forced_st) == 0);
        ASSERT(forced_st.st_dev == source_st.st_dev);
        ASSERT(forced_st.st_ino != source_st.st_ino);
        ASSERT((forced_st.st_mode & 07777) == (source_st.st_mode & 07777));
        ASSERT(forced_st.st_mtim.tv_sec == source_st.st_mtim.tv_sec);
        ASSERT(forced_st.st_mtim.tv_nsec == source_st.st_mtim.tv_nsec);
        ASSERT((size_t)forced_st.st_size == sizeof(body) - 1);
        char forced_body[sizeof(body)] = {0};
        FILE *forced_file = fopen(forced, "rb");
        ASSERT(forced_file != NULL);
        size_t forced_len = fread(forced_body, 1, sizeof(forced_body),
                                  forced_file);
        int closed = fclose(forced_file);
        ASSERT(closed == 0);
        ASSERT(forced_len == sizeof(body) - 1);
        ASSERT(memcmp(forced_body, body, sizeof(body) - 1) == 0);
        ASSERT(unlink(forced) == 0);

        /* An unrelated link error must retain its refusal and errno. */
        ASSERT(setenv("ZCL_DEV_PROOF_TEST_LINK_ERRNO", "EACCES", 1) == 0);
        bool denied = zcl_dev_proof_dependency_materialize(source, forced);
        int denied_errno = errno;
        cleared = unsetenv("ZCL_DEV_PROOF_TEST_LINK_ERRNO");
        ASSERT(cleared == 0);
        ASSERT(!denied);
        ASSERT(denied_errno == EACCES);
        ASSERT(lstat(forced, &forced_st) != 0 && errno == ENOENT);

        /* /dev/shm is the RAM-backed generation root in production. A box
         * without a writable one cannot observe the cross-device path at all,
         * so say so out loud rather than passing as if it had. */
        char ram_dir[4096], ram_target[4096];
        snprintf(ram_dir, sizeof(ram_dir), "/dev/shm/z23-ic-depcopy-%ld",
                 (long)getpid());
        if (mkdir(ram_dir, 0700) != 0 && errno != EEXIST) {
            printf("impact_composition: SKIP cross-filesystem dependency copy "
                   "(no writable /dev/shm on this host)\n");
            PASS();
            goto _test_next;
        }
        snprintf(ram_target, sizeof(ram_target), "%s/payload.sh", ram_dir);
        (void)unlink(ram_target);
        struct stat ram_st;
        if (stat(ram_dir, &ram_st) != 0 || ram_st.st_dev == source_st.st_dev) {
            (void)rmdir(ram_dir);
            printf("impact_composition: SKIP cross-filesystem dependency copy "
                   "(/dev/shm shares the filesystem of this checkout)\n");
            PASS();
            goto _test_next;
        }
        ASSERT(zcl_dev_proof_dependency_materialize(source, ram_target));
        struct stat copied_st;
        ASSERT(stat(ram_target, &copied_st) == 0);
        /* A copy, not a link: different filesystem, and the executable bit
         * that a hook or a .so depends on survived. */
        ASSERT(copied_st.st_dev != source_st.st_dev);
        ASSERT((copied_st.st_mode & 07777) == (source_st.st_mode & 07777));
        ASSERT((copied_st.st_mode & 0111) != 0);
        /* The copy is as old as what it was copied from, to the nanosecond. */
        ASSERT(copied_st.st_mtim.tv_sec == source_st.st_mtim.tv_sec);
        ASSERT(copied_st.st_mtim.tv_nsec == source_st.st_mtim.tv_nsec);
        ASSERT((size_t)copied_st.st_size == sizeof(body) - 1);
        char read_back[128] = {0};
        FILE *fh = fopen(ram_target, "rb");
        ASSERT(fh != NULL);
        size_t got = fread(read_back, 1, sizeof(read_back) - 1, fh);
        ASSERT(fclose(fh) == 0);
        ASSERT(got == sizeof(body) - 1);
        ASSERT(memcmp(read_back, body, sizeof(body) - 1) == 0);
        /* A directory recurses across the same boundary. */
        char dir_source[4096], dir_target[4096], nested[4096];
        snprintf(dir_source, sizeof(dir_source), "%s/%s/tree", cwd, relative);
        ASSERT(ic_write(relative, "tree/inner.txt", "inner\n"));
        snprintf(dir_target, sizeof(dir_target), "%s/tree", ram_dir);
        ASSERT(zcl_dev_proof_dependency_materialize(dir_source, dir_target));
        snprintf(nested, sizeof(nested), "%s/tree/inner.txt", ram_dir);
        struct stat nested_st;
        ASSERT(stat(nested, &nested_st) == 0);
        ASSERT(nested_st.st_size == 6);
        (void)unlink(nested);
        (void)rmdir(dir_target);
        (void)unlink(ram_target);
        (void)rmdir(ram_dir);
        PASS();
    } _test_next:;
    return failures;
}

#endif

/* Sealing a receipt now needs this box's Ed25519 signing key, which lives
 * under the resolved state root. Point that root into this group's own
 * test-tmp tree for the whole group, so a test run creates a throwaway key
 * instead of touching (or depending on) the operator's real one. The group
 * runs in its own child process, so the environment change is contained. */
static void ic_isolate_state_root(void)
{
    static char state[PATH_MAX];
    char base[PATH_MAX - 64];
    test_make_tmpdir(base, sizeof(base), "impact_composition", "state");
    if (snprintf(state, sizeof(state), "%s/state", base) > 0)
        setenv("XDG_STATE_HOME", state, 1);
}

/* ── the changed set a ten-lane landing batch actually produces ──────────
 *
 * A batch of ten-plus lanes is now the landing unit, so one proof legitimately
 * covers thousands of paths. What is pinned here is that the capture path
 * carries that many EXACTLY: it neither truncates a long list into a shorter
 * one that still parses, nor grows a stack frame to hold it, and it refuses
 * above its ceiling with the observed count in the reason. */

static char g_ic_changed_dir[2048];
static char g_ic_changed_repo[2100];
static char g_ic_changed_head[65];

static const char *ic_changed_repo(void) { return g_ic_changed_repo; }

static void ic_changed_fixture_cleanup(void)
{
    if (g_ic_changed_dir[0])
        (void)test_rm_rf_recursive(g_ic_changed_dir);
    g_ic_changed_dir[0] = '\0';
    g_ic_changed_repo[0] = '\0';
    g_ic_changed_head[0] = '\0';
}

/* git writes --output relative to its own cwd, so the capture and record
 * paths handed to the proof seam must be absolute. */
static bool ic_changed_path(const char *rel, char *out, size_t out_len)
{
    if (!g_ic_changed_dir[0])
        return false;
    int n = snprintf(out, out_len, "%s/%s", g_ic_changed_dir, rel);
    return n > 0 && (size_t)n < out_len;
}

static bool ic_read_sha(const char *rel, char out[65])
{
    char path[2304];
    if (!g_ic_changed_dir[0] ||
        snprintf(path, sizeof(path), "%s/%s", g_ic_changed_dir, rel) >=
            (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "r");
    if (!f)
        return false;
    char line[128] = {0};
    bool ok = fgets(line, sizeof(line), f) != NULL;
    fclose(f);
    if (!ok)
        return false;
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        line[--len] = 0;
    if (len == 0 || len >= 65)
        return false;
    (void)snprintf(out, 65, "%s", line);
    return true;
}

static bool ic_changed_write_series(const char *repo, int count,
                                    const char *body)
{
    size_t body_len = strlen(body);
    char path[2304];
    for (int i = 0; i < count; i++) {
        if (snprintf(path, sizeof(path), "%s/f%d.c", repo, i) >=
            (int)sizeof(path))
            return false;
        FILE *f = fopen(path, "wb");
        if (!f)
            return false;
        bool ok = fwrite(body, 1, body_len, f) == body_len;
        if (fclose(f) != 0 || !ok)
            return false;
    }
    return true;
}

static bool ic_changed_git_step(const char *cmd_tail)
{
    char cmd[4600];
    int n = snprintf(cmd, sizeof(cmd),
                     "set -e; cd '%s' && ( %s ) >/dev/null 2>&1",
                     g_ic_changed_repo, cmd_tail);
    return n > 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0;
}

static void ic_changed_clean_scratch(void)
{
    static const char *const scratch[] = {
        "capture.txt", "changed", "capture_presence.txt", "changed_presence",
        "proof-seam.txt", "goals_add.sha", "goals_mod.sha",
        "capture_gen.txt", "changed_gen", "over",
    };
    char path[2304];
    for (size_t i = 0; i < sizeof(scratch) / sizeof(scratch[0]); i++) {
        if (snprintf(path, sizeof(path), "%s/%s", g_ic_changed_dir,
                     scratch[i]) < (int)sizeof(path))
            (void)remove(path);
    }
    if (snprintf(path, sizeof(path), "%s/generation", g_ic_changed_dir) <
        (int)sizeof(path))
        (void)test_rm_rf_recursive(path);
}

static bool ic_changed_fixture_reset(void)
{
    char sha[65];
    if (!g_ic_changed_head[0] || !g_ic_changed_dir[0] ||
        !ic_read_sha("rename_known.sha", sha) ||
        strcmp(sha, g_ic_changed_head) != 0)
        return false;
    ic_changed_clean_scratch();
    char tail[256];
    int n = snprintf(tail, sizeof(tail),
                     "git worktree prune; git reset --hard -q %s; "
                     "git clean -fdx -q",
                     g_ic_changed_head);
    return n > 0 && (size_t)n < sizeof(tail) && ic_changed_git_step(tail);
}

static const char ic_changed_tail_commits[] =
    "git add -A; git commit -qm over; git rev-parse HEAD > ../two.sha; "
    "echo x > optional.h; git add -A; git commit -qm add_h; "
    "git rev-parse HEAD > ../add_h.sha; "
    "git rm -q optional.h; git commit -qm del_h; "
    "git rev-parse HEAD > ../del_h.sha; "
    "echo x > optional.def; git add -A; git commit -qm add_def; "
    "git rev-parse HEAD > ../add_def.sha; "
    "git rm -q optional.def; git commit -qm del_def; "
    "git rev-parse HEAD > ../del_def.sha; "
    "echo x > optional.inc; git add -A; git commit -qm add_inc; "
    "git rev-parse HEAD > ../add_inc.sha; "
    "git rm -q optional.inc; git commit -qm del_inc; "
    "git rev-parse HEAD > ../del_inc.sha; "
    "echo x > switch.txt; git add -A; git commit -qm add_txt; "
    "git rev-parse HEAD > ../add_txt.sha; "
    "git rm -q switch.txt; git commit -qm del_txt; "
    "git rev-parse HEAD > ../del_txt.sha; "
    "echo x > type.c; git add -A; git commit -qm regular_type; "
    "git rev-parse HEAD > ../regular_type.sha; "
    "rm type.c; ln -s target type.c; echo changed > f0.c; "
    "git add -A; git commit -qm symlink_type; "
    "git rev-parse HEAD > ../symlink_type.sha; "
    "mkdir -p docs; echo x > docs/CAPABILITY_INVENTORY.jsonl; "
    "git add -A; git commit -qm add_inventory; "
    "git rev-parse HEAD > ../add_inventory.sha; "
    "mkdir -p core/modules/net/include/net; "
    "echo '/* fixture */' > core/modules/net/include/net/net.h; "
    "git add -A; git commit -qm add_known; "
    "git rev-parse HEAD > ../add_known.sha; "
    "git rm -q core/modules/net/include/net/net.h; git commit -qm del_known; "
    "git rev-parse HEAD > ../del_known.sha; "
    "mkdir -p core/modules/net/include/net; "
    "echo '/* fixture */' > core/modules/net/include/net/net.h; "
    "git add -A; git commit -qm rename_base; "
    "git rev-parse HEAD > ../rename_base.sha; "
    "git mv core/modules/net/include/net/net.h core/modules/net/include/net/clp.h; "
    "git commit -qm rename_known; git rev-parse HEAD > ../rename_known.sha";

static bool ic_changed_fixture_build(void)
{
    /* Reuse the pristine 4097-file fixture across callers in the same process
     * via hard reset + clean, preserving bit-for-bit identical git state. */
    if (ic_changed_fixture_reset())
        return true;
    ic_changed_fixture_cleanup();
    test_make_tmpdir(g_ic_changed_dir, sizeof(g_ic_changed_dir),
                     "impact_composition", "changedset");
    if (snprintf(g_ic_changed_repo, sizeof(g_ic_changed_repo), "%s/repo",
                 g_ic_changed_dir) >= (int)sizeof(g_ic_changed_repo))
        return false;
    /* Base has 4097 files; the next commits modify 1000 and then all 4097.
     * This exercises a real changed set without admitting added paths. */
    if (!ic_write(g_ic_changed_repo, "base.txt",
                  "#if __has_include(\"optional.h\")\n") ||
        !ic_changed_write_series(g_ic_changed_repo, 4097, "x\n") ||
        !ic_changed_git_step(
            "git init -q .; "
            "git config user.email fixture@example.invalid; "
            "git config user.name fixture; git config commit.gpgsign false; "
            "git config gc.auto 0; "
            "git add -A; git commit -qm base; git rev-parse HEAD > ../base.sha") ||
        !ic_changed_write_series(g_ic_changed_repo, 1000, "y\n") ||
        !ic_changed_git_step(
            "git add -A; git commit -qm batch; git rev-parse HEAD > ../one.sha") ||
        !ic_changed_write_series(g_ic_changed_repo, 4097, "z\n") ||
        !ic_changed_git_step(ic_changed_tail_commits))
        return false;
    return ic_read_sha("rename_known.sha", g_ic_changed_head);
}

extern bool zcl_dev_proof_test_changed_set_bytes(char *bytes, size_t len,
                                                char *why, size_t why_len);

static int test_ic_changed_set_rejects_hidden_bytes(void)
{
    int failures = 0;
    TEST("proof changed set: raw NUL refuses before path tokenization") {
        char why[256] = {0};
        char malformed[] = "M\tsrc.c\0suffix\n";
        ASSERT(!zcl_dev_proof_test_changed_set_bytes(
            malformed, sizeof(malformed) - 1, why, sizeof(why)));
        ASSERT(strstr(why, "changed_set_invalid_or_truncated") != NULL);
        char eof[] = "M\tsrc.c";
        ASSERT(zcl_dev_proof_test_changed_set_bytes(
            eof, sizeof(eof) - 1, why, sizeof(why)));
        char lf[] = "M\tsrc.c\n";
        ASSERT(zcl_dev_proof_test_changed_set_bytes(
            lf, sizeof(lf) - 1, why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_changed_set_carries_a_landing_batch(void)
{
    int failures = 0;
    TEST("impact composition: a thousand-file changed set captures and plans") {
        ASSERT(ic_changed_fixture_build());
        char base[65], one[65];
        ASSERT(ic_read_sha("base.sha", base));
        ASSERT(ic_read_sha("one.sha", one));
        char capture[640], record[640];
        ASSERT(ic_changed_path("capture.txt", capture, sizeof(capture)));
        ASSERT(ic_changed_path("changed", record, sizeof(record)));

        struct zcl_dev_proof_changed_set set = {0};
        char why[256] = {0};
        /* This fixture is a throwaway repository under test-tmp/, so the
         * bounded git invocation is opted in for exactly this case. */
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        bool captured = zcl_dev_proof_changed_set_capture(
            ic_changed_repo(), base, one, capture, record, &set, why,
            sizeof(why));
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(captured);
        ASSERT(set.count == 1000);
        ASSERT(set.files != NULL && set.bytes != NULL);
        for (size_t i = 0; i < set.count; i++)
            ASSERT(set.files[i] && set.files[i][0] && set.files[i][0] != '/');

        /* The persisted record holds every row, not a prefix of them. */
        FILE *f = fopen(record, "r");
        ASSERT(f != NULL);
        size_t lines = 0;
        int c, last = 0;
        while ((c = fgetc(f)) != EOF) {
            if (c == '\n')
                lines++;
            last = c;
        }
        fclose(f);
        ASSERT(lines == 1000);
        ASSERT(last == '\n');

        /* And the plan path accepts the whole batch. */
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(set.files, set.count, &plan));
        /* The fixture paths match no impact rule by design, so groups are
         * proved separately: the same batch size with one real repo path in it
         * still selects that path's groups, which is what shows the ceiling
         * and not the rule table was the former limiter. */
        const char **mixed = zcl_calloc(set.count, sizeof(*mixed), "ic mixed");
        ASSERT(mixed != NULL);
        for (size_t i = 0; i < set.count; i++)
            mixed[i] = set.files[i];
        mixed[set.count - 1] = "tools/dev/devloop.c";
        bool mixed_planned = zcl_devloop_plan_files(mixed, set.count, &plan);
        free((void *)mixed);
        ASSERT(mixed_planned);
        ASSERT(plan.path_groups_len > 0);

        zcl_dev_proof_changed_set_release(&set);
        ASSERT(set.bytes == NULL && set.files == NULL && set.count == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Presence changes can alter conditional includes without an old depfile
 * edge; type changes can alter which source bytes the build reads. Neither
 * can be narrowed, and neither may fail the proof: the capture keeps every
 * row, names the first structural one, and the selector widens to the full
 * closure -- every catalog group -- instead of the narrowed plan. */
struct ic_structural_case {
    const char *base;
    const char *head;
    const char *label;
    const char *path;
    size_t rows;
};

static const struct ic_structural_case ic_structural_cases[] = {
    {"two.sha", "add_h.sha", "add_h", "optional.h", 1},
    {"add_h.sha", "del_h.sha", "del_h", "optional.h", 1},
    {"del_h.sha", "add_def.sha", "add_def", "optional.def", 1},
    {"add_def.sha", "del_def.sha", "del_def", "optional.def", 1},
    {"del_def.sha", "add_inc.sha", "add_inc", "optional.inc", 1},
    {"add_inc.sha", "del_inc.sha", "del_inc", "optional.inc", 1},
    {"del_inc.sha", "add_txt.sha", "add_txt", "switch.txt", 1},
    {"add_txt.sha", "del_txt.sha", "del_txt", "switch.txt", 1},
    {"regular_type.sha", "symlink_type.sha", "mixed_type_change", "type.c",
     2},
    {"symlink_type.sha", "add_inventory.sha", "add_inventory",
     "docs/CAPABILITY_INVENTORY.jsonl", 1},
};

static bool ic_structural_capture(const struct ic_structural_case *c,
                                  struct zcl_dev_proof_changed_set *set,
                                  char *why, size_t why_len)
{
    char base[65], head[65], capture[640], record[640];
    if (!ic_read_sha(c->base, base) || !ic_read_sha(c->head, head) ||
        !ic_changed_path("capture_presence.txt", capture, sizeof(capture)) ||
        !ic_changed_path("changed_presence", record, sizeof(record)) ||
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0)
        return false;
    bool captured = zcl_dev_proof_changed_set_capture(
        ic_changed_repo(), base, head, capture, record, set, why, why_len);
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    return captured;
}

static int test_ic_changed_set_widens_structural_changes(void)
{
    int failures = 0;
    static char ic_fixture_saved[4096];
    bool ic_fixture_was_set =
        ic_host_fixture_save(ic_fixture_saved, sizeof(ic_fixture_saved));
    TEST("proof changed set: structural changes widen to the full closure") {
        ASSERT(ic_changed_fixture_build());
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        size_t catalog = zcl_test_group_catalog_count();
        ASSERT(catalog > 2);
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        size_t n = sizeof ic_structural_cases / sizeof ic_structural_cases[0];
        for (size_t i = 0; i < n; i++) {
            const struct ic_structural_case *c = &ic_structural_cases[i];
            struct zcl_dev_proof_changed_set set = {0};
            char why[256] = {0};
            bool captured = ic_structural_capture(c, &set, why, sizeof(why));
            uint32_t selected = 0;
            bool universal = false;
            memset(selector, 0, sizeof(selector));
            bool chose = captured &&
                zcl_dev_proof_test_changed_set_selector(
                    &set, IC_FIX_HOST_FULL, selector, sizeof(selector),
                    &selected, &universal, gated, sizeof(gated));
            printf("invariant=structural_change case=%s captured=%d "
                   "path=%s rows=%zu universal=%d selected=%u of %zu "
                   "reason=%s\n", c->label, captured ? 1 : 0,
                   set.structural_path ? set.structural_path : "-",
                   set.count, universal ? 1 : 0, (unsigned)selected,
                   catalog, why[0] ? why : "-");
            /* Widened, not refused: every row kept, the structural one named. */
            ASSERT(captured);
            ASSERT(why[0] == '\0');
            ASSERT(set.count == c->rows && set.files && set.bytes);
            ASSERT(set.structural_count == 1);
            ASSERT(set.structural_path &&
                   strcmp(set.structural_path, c->path) == 0);
            /* The full closure: the universal set (every catalog group, each
             * umbrella carried by all of its shards), never a narrowed plan,
             * never an inventory-only or empty selection. */
            ASSERT(chose);
            ASSERT(universal);
            ASSERT((gated[0] == '\0') == (ic_fuzz_host_ready() && (ic_guest_host_missing() + ic_display_apps_missing()) == 0));
            ASSERT(ic_selector_is_universal(selector, selected,
                                            !ic_fuzz_host_ready() + (ic_guest_host_missing() + ic_display_apps_missing())));
            for (size_t g = 0; g < catalog; g++) {
                const char *group = zcl_test_group_catalog_at(g);
                if (ic_full_host_selects(group, ic_fuzz_host_ready()))
                    ASSERT(ic_selector_has(selector, group));
            }
            /* The structural mark is what widens: the same rows without it
             * plan the narrow selection, which is not the catalog. */
            struct zcl_dev_proof_changed_set narrow = set;
            narrow.structural_path = NULL;
            narrow.structural_count = 0;
            uint32_t narrow_selected = 0;
            bool narrow_universal = true;
            memset(selector, 0, sizeof(selector));
            ASSERT(zcl_dev_proof_test_changed_set_selector(
                &narrow, IC_FIX_HOST_FULL, selector, sizeof(selector),
                &narrow_selected, &narrow_universal, gated, sizeof(gated)));
            ASSERT(!narrow_universal);
            ASSERT((size_t)narrow_selected < catalog);
            zcl_dev_proof_changed_set_release(&set);
            ASSERT(set.structural_path == NULL && set.structural_count == 0);
        }
        PASS();
    } _test_next:;
    ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
    return failures;
}

/* ── an added `.c` split out of a modified sibling stays exact ─────────────
 *
 * A complexity split moves functions into a NEW `.c` that nothing includes.
 * It carries the sibling's impact, so the selection stays the plan, under the
 * reason split-sibling-closure. Every other added, deleted or type-changed
 * row stays structural: the full catalog. */
static char g_ic_split_dir[2048];
static char g_ic_split_repo[2100];

static const char *ic_split_dir(void) { return g_ic_split_dir; }
static const char *ic_split_repo(void) { return g_ic_split_repo; }

static void ic_split_fixture_cleanup(void)
{
    if (g_ic_split_dir[0])
        (void)test_rm_rf_recursive(g_ic_split_dir);
    g_ic_split_dir[0] = '\0';
    g_ic_split_repo[0] = '\0';
}

static bool ic_split_init_dir(void)
{
    ic_split_fixture_cleanup();
    test_make_tmpdir(g_ic_split_dir, sizeof(g_ic_split_dir),
                     "impact_composition", "splitset");
    int n = snprintf(g_ic_split_repo, sizeof(g_ic_split_repo), "%s/repo",
                     g_ic_split_dir);
    if (n <= 0 || (size_t)n >= sizeof(g_ic_split_repo))
        return false;
    char cmd[4600];
    n = snprintf(cmd, sizeof(cmd),
                 "mkdir -p '%s' && cd '%s' && git init -q . && "
                 "git config user.email f@example.invalid && "
                 "git config user.name f && git config commit.gpgsign false && "
                 "git config gc.auto 0 >/dev/null 2>&1",
                 g_ic_split_repo, g_ic_split_repo);
    return n > 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0;
}

static const char ic_split_big_base[] =
    "/* big.c - base */\n#include \"a.h\"\n#include <stdio.h>\n"
    "#include \\\n\"a.h\"\n\n"
    "/* first helper does one thing */\nint first_helper(int x)\n{\n"
    "    return x + 1;\n}\n\n"
    "/* second helper does another */\nint second_helper(int x)\n{\n"
    "    return x * 2;\n}\n\n"
    "int keep_main(int x)\n{\n"
    "    return first_helper(x) + second_helper(x);\n}\n";
static const char ic_split_big_after[] =
    "/* big.c - base */\n#include \"a.h\"\n#include <stdio.h>\n"
    "#include \\\n\"a.h\"\n\n"
    "int keep_main(int x)\n{\n"
    "    return first_helper(x) + second_helper(x);\n}\n";
static const char ic_split_part[] =
    "/* big_part.c - split out of big.c */\n#include \"a.h\"\n\n"
    "/* first helper does one thing */\nint first_helper(int x)\n{\n"
    "    return x + 1;\n}\n\n"
    "/* second helper does another */\nint second_helper(int x)\n{\n"
    "    return x * 2;\n}\n";
static const char ic_split_foreign[] =
    "/* big_part.c - brand new */\n#include \"a.h\"\n\n"
    "int first_helper(int x)\n{\n    return x + 1;\n}\n\n"
    "int brand_new_helper(int x)\n{\n    return x - 7;\n}\n";
static const char ic_split_make_base[] =
    "SRC = core/a/big.c core/a/other.c\n";
static const char ic_split_make_after[] =
    "SRC = core/a/big.c core/a/big_part.c core/a/other.c\n";

static bool ic_split_git(const char *what)
{
    char cmd[3000];
    int n = snprintf(cmd, sizeof(cmd),
                     "cd '%s' && ( %s ) >/dev/null 2>&1",
                     ic_split_repo(), what);
    return n > 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0;
}

/* One branch off the base: `edit` writes its files, then it is sealed. */
static bool ic_split_branch(const char *name, bool (*edit)(void))
{
    char step[256];
    if (snprintf(step, sizeof(step), "git checkout -q -B %s base", name) >=
            (int)sizeof(step) || !ic_split_git(step) || !edit())
        return false;
    if (snprintf(step, sizeof(step), "git add -A && git commit -qm %s && "
                 "git rev-parse HEAD > ../%s.sha", name, name) >=
            (int)sizeof(step))
        return false;
    return ic_split_git(step);
}

static bool ic_split_w(const char *rel, const char *body)
{
    return ic_write(ic_split_repo(), rel, body);
}

static bool ic_split_edit_split(void)
{
    return ic_split_w("core/a/big.c", ic_split_big_after) &&
           ic_split_w("core/a/big_part.c", ic_split_part) &&
           ic_split_w("Makefile", ic_split_make_after);
}

static bool ic_split_edit_included(void)
{
    return ic_split_edit_split() &&
           ic_split_w("core/a/other.c",
                      "#include \"big_part.c\"\nint other(void)\n{\n"
                      "    return 0;\n}\n");
}

static bool ic_split_edit_header(void)
{
    return ic_split_edit_split() && ic_split_w("core/a/new.h", "/* h */\n");
}

static bool ic_split_edit_lone(void)
{
    return ic_split_w("core/b/solo.c", ic_split_part) &&
           ic_split_w("core/a/other.c",
                      "int other(void)\n{\n    return 1;\n}\n") &&
           ic_split_w("Makefile", "SRC = core/a/big.c core/a/other.c "
                                  "core/b/solo.c\n");
}

static bool ic_split_edit_deleted(void)
{
    return ic_split_git("git rm -q core/a/other.c") &&
           ic_split_w("Makefile", "SRC = core/a/big.c\n");
}

static bool ic_split_edit_foreign(void)
{
    return ic_split_w("core/a/big.c", ic_split_big_after) &&
           ic_split_w("core/a/big_part.c", ic_split_foreign) &&
           ic_split_w("Makefile", ic_split_make_after);
}

static bool ic_split_edit_unlisted(void)
{
    return ic_split_w("core/a/big.c", ic_split_big_after) &&
           ic_split_w("core/a/big_part.c", ic_split_part);
}

static bool ic_split_edit_split_deleted(void)
{
    return ic_split_edit_split() &&
           ic_split_git("git rm -q core/a/other.c");
}

static bool ic_split_edit_split_nobase(void)
{
    /* The sibling keeps every function and gains one: it lost nothing. */
    static char grown[1024];
    return snprintf(grown, sizeof(grown), "%s\nint added_here(int x)\n{\n"
                    "    return x;\n}\n", ic_split_big_base) <
               (int)sizeof(grown) &&
           ic_split_w("core/a/big.c", grown) &&
           ic_split_w("core/a/big_part.c", ic_split_part) &&
           ic_split_w("Makefile", ic_split_make_after);
}

/* A function the reader cannot name (a macro-defined one) must keep the row
 * universal even though every function it CAN name was removed. */
static bool ic_split_edit_macrofn(void)
{
    return ic_split_w("core/a/big.c", ic_split_big_after) &&
           ic_split_w("core/a/big_part.c",
                      "/* big_part.c - split out of big.c */\n"
                      "#include \"a.h\"\n\n"
                      "/* first helper does one thing */\n"
                      "int first_helper(int x)\n{\n    return x + 1;\n}\n\n"
                      "DEFINE_HELPER(second_helper);\n") &&
           ic_split_w("Makefile", ic_split_make_after);
}

/* An #include whose path sits on a continuation line is still a reference. */
static bool ic_split_edit_contref(void)
{
    return ic_split_edit_split() &&
           ic_split_w("core/a/other.c",
                      "#include \\\n\"big_part.c\"\nint other(void)\n{\n"
                      "    return 0;\n}\n");
}

/* A build list that spells the basename without the directory, and does not
 * list the sibling, is a link the sibling's closure does not cover. */
static bool ic_split_edit_leaflist(void)
{
    return ic_split_edit_split() &&
           ic_split_w("mk/extra.mk", "EXTRA = $(D)/other.c $(D)/big_part.c\n");
}

/* The sibling after the split with its continuation include dropped too. */
static const char ic_split_big_after_nocont[] =
    "/* big.c - base */\n#include \"a.h\"\n#include <stdio.h>\n\n"
    "int keep_main(int x)\n{\n"
    "    return first_helper(x) + second_helper(x);\n}\n";

/* The split part with `extra` inserted after its first (header) line, and
 * the sibling rewritten to `big_after`. */
static bool ic_split_edit_part_with(const char *big_after, const char *extra)
{
    static char part[2048];
    const char *eol = strchr(ic_split_part, '\n');
    if (!eol || snprintf(part, sizeof(part), "%.*s%s%s",
                         (int)(eol + 1 - ic_split_part), ic_split_part, extra,
                         eol + 1) >= (int)sizeof(part))
        return false;
    return ic_split_w("core/a/big.c", big_after) &&
           ic_split_w("core/a/big_part.c", part) &&
           ic_split_w("Makefile", ic_split_make_after);
}

static bool ic_split_edit_part_extra(const char *extra)
{
    return ic_split_edit_part_with(ic_split_big_after, extra);
}

/* The sibling keeps `#include \` + `"a.h"`, so the line `#include \` is a
 * kept line: the added file's continuation include rides on it unread. */
static bool ic_split_edit_incont(void)
{
    return ic_split_edit_part_extra("#include \\\n\"zz.h\"\n");
}

/* The sibling dropped `#include \` + `"a.h"`, so the line `#include \` is a
 * removed line: the added file's continuation include must not ride on it. */
static bool ic_split_edit_incontrm(void)
{
    return ic_split_edit_part_with(ic_split_big_after_nocont,
                                   "#include \\\n\"zz.h\"\n");
}

/* An include after a block comment on its own line is no leading `#`. */
static bool ic_split_edit_increst(void)
{
    return ic_split_edit_part_extra("/* c */ #include \"zz.h\"\n");
}

/* A list naming `xbig.c` holds the sibling's name only as a substring. */
static bool ic_split_edit_wordlist(void)
{
    return ic_split_edit_split() &&
           ic_split_w("mk/extra.mk",
                      "EXTRA = $(D)/other.c $(D)/xbig.c $(D)/big_part.c\n");
}

/* The fixture's registry at base: the second row is a group a new test file
 * would already have registered. */
#define IC_FRESH_CATALOG \
    "ZCL_TEST_GROUP(hex_codec)\nZCL_TEST_GROUP(devagent_situation)\n"

static bool ic_split_base_notes(void)
{
    return ic_split_w("docs/NOTES.txt", "pending: native_devagent_rules\n") &&
           ic_split_w("tools/zz/collision.c", "void os_boot(void) {}\n");
}

static bool ic_split_base_build(void)
{
    if (!ic_split_init_dir())
        return false;
    return ic_split_w("core/a/big.c", ic_split_big_base) &&
           ic_split_w("core/a/a.h",
                      "/* a, see gate_fresh_named.c */\n#if __has_include(\"fresh_probe_cfg.h\")\n"
                      "#endif\n") &&
           ic_split_w("core/a/other.c",
                      "int other(void)\n{\n    return 0;\n}\n") &&
           ic_split_w("Makefile", ic_split_make_base) &&
           ic_split_w("mk/extra.mk", "EXTRA = $(D)/other.c\n") &&
           ic_split_base_notes() &&
           ic_split_w("tools/zz/m1.txt", "one\n") &&
           ic_split_w("tools/command/native_devagent_claim.c", "int consumer(void) { return 0; }\n") &&
           ic_split_w("tools/zz/m2.txt", "two\n") &&
           ic_split_w("tools/zz/m3.txt", "three\n") &&
           ic_split_w("tools/zz/m4.txt", "four\n") &&
           /* a generic leaf name used as a word, and a path into the app */
           ic_split_w("docs/APP_NOTES.txt",
                      "home.c and rpc.c are generic names\n"
                      "see apps/z23android/spelled.c\n") &&
           ic_split_w("tools/dev/test_group_catalog.def", IC_FRESH_CATALOG) &&
           ic_split_git("git add -A && git commit -qm base && git checkout -q "
                        "-B base");
}

static bool ic_split_fixture_build(void)
{
    static const struct {
        const char *name;
        bool (*edit)(void);
    } branches[] = {
        {"split", ic_split_edit_split},
        {"included", ic_split_edit_included},
        {"header", ic_split_edit_header},
        {"lone", ic_split_edit_lone},
        {"deleted", ic_split_edit_deleted},
        {"foreign", ic_split_edit_foreign},
        {"unlisted", ic_split_edit_unlisted},
        {"splitdel", ic_split_edit_split_deleted},
        {"nobase", ic_split_edit_split_nobase},
        {"macrofn", ic_split_edit_macrofn},
        {"contref", ic_split_edit_contref},
        {"leaflist", ic_split_edit_leaflist},
        {"incont", ic_split_edit_incont},
        {"incontrm", ic_split_edit_incontrm},
        {"increst", ic_split_edit_increst},
        {"wordlist", ic_split_edit_wordlist},
    };
    if (!ic_split_base_build()) return false;
    for (size_t i = 0; i < sizeof branches / sizeof branches[0]; i++)
        if (!ic_split_branch(branches[i].name, branches[i].edit)) return false;
    return ic_split_git("git rev-parse base > ../base.sha");
}

struct ic_split_case {
    const char *name;
    bool exact;
};

static const struct ic_split_case ic_split_cases[] = {
    {"split", true},       /* split out of a modified sibling */
    {"included", false},   /* something #includes the added .c */
    {"header", false},     /* an added header beside the split */
    {"lone", false},       /* an added .c with no modified sibling */
    {"deleted", false},    /* a deleted file */
    {"foreign", false},    /* a function the sibling never held */
    {"unlisted", false},   /* no build list names the added .c */
    {"splitdel", false},   /* a split plus a deletion */
    {"nobase", false},     /* the sibling did not lose what the .c holds */
    {"macrofn", false},    /* a macro-defined function the reader cannot name */
    {"contref", false},    /* an #include split over a continuation line */
    {"leaflist", false},   /* a build list naming the basename, not the sibling */
    {"incont", false},     /* #include split over a continuation line (kept) */
    {"incontrm", false},   /* the same over a line the sibling removed */
    {"increst", false},    /* an #include after a comment on its line */
    {"wordlist", false},   /* a list naming the sibling only as a substring */
};

static int test_ic_changed_set_split_sibling_closure(void)
{
    int failures = 0;
    static char saved[4096];
    bool was_set = ic_host_fixture_save(saved, sizeof(saved));
    TEST("proof changed set: an added split .c rides its sibling's closure") {
        ASSERT(ic_split_fixture_build());
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        char base[65];
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        char bpath[2304];
        ASSERT(snprintf(bpath, sizeof(bpath), "%s/base.sha", ic_split_dir()) <
               (int)sizeof(bpath));
        FILE *bf = fopen(bpath, "r");
        ASSERT(bf && fgets(base, sizeof(base), bf));
        fclose(bf);
        base[strcspn(base, "\n")] = '\0';
        bool bad_case = false;
        size_t n = sizeof ic_split_cases / sizeof ic_split_cases[0];
        for (size_t i = 0; i < n; i++) {
            const struct ic_split_case *c = &ic_split_cases[i];
            char rel[2304], head[65], scratch[2304];
            ASSERT(snprintf(rel, sizeof(rel), "%s/%s.sha", ic_split_dir(),
                            c->name) < (int)sizeof(rel));
            FILE *hf = fopen(rel, "r");
            ASSERT(hf && fgets(head, sizeof(head), hf));
            fclose(hf);
            head[strcspn(head, "\n")] = '\0';
            ASSERT(snprintf(scratch, sizeof(scratch), "%s/%s.cap",
                            ic_split_dir(), c->name) < (int)sizeof(scratch));
            struct zcl_dev_proof_changed_set set = {0};
            char why[256] = {0};
            ASSERT(zcl_dev_proof_changed_set_capture(
                ic_split_repo(), base, head, scratch, NULL, &set, why,
                sizeof(why)));
            uint32_t selected = 0;
            bool universal = false;
            memset(selector, 0, sizeof(selector));
            ASSERT(zcl_dev_proof_test_changed_set_selector(
                &set, IC_FIX_HOST_FULL, selector, sizeof(selector),
                &selected, &universal, gated, sizeof(gated)));
            const char *reason = zcl_dev_proof_test_changed_set_reason(&set);
            printf("invariant=split_closure case=%s rows=%zu structural=%zu "
                   "split=%zu universal=%d selected=%u reason=%s\n", c->name,
                   set.count, set.structural_count, set.split_count,
                   universal ? 1 : 0, (unsigned)selected,
                   reason ? reason : "-");
            ASSERT(reason != NULL);
            if (universal != !c->exact) {
                bad_case = true;
                zcl_dev_proof_changed_set_release(&set);
                continue;
            }
            if (c->exact) {
                ASSERT(set.structural_path == NULL);
                ASSERT(set.split_count == 1 && set.split_path &&
                       strcmp(set.split_path, "core/a/big_part.c") == 0);
                ASSERT(strcmp(reason, "split-sibling-closure") == 0);
                ASSERT((size_t)selected < zcl_test_group_catalog_count());
            } else {
                ASSERT(set.structural_path != NULL);
                ASSERT(strcmp(reason, "changed-input-structure") == 0);
            }
            zcl_dev_proof_changed_set_release(&set);
        }
        ASSERT(!bad_case);
        PASS();
    } _test_next:;
    ic_split_fixture_cleanup();
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    ic_host_fixture_restore(saved, was_set);
    return failures;
}

/* ── an added fresh `.c`, `.h` or `.md` keeps the plan's own groups ────────
 *
 * New code nothing in the base tree can name or call, named only by changed
 * rows, with no registration hook, takes the groups the planner already maps
 * for that path (fresh-source-closure). So does an added header or document
 * only changed rows name: an unchanged file that probes or names it leaves
 * the row structural. Every other added row, and every deleted, renamed or
 * type-changed one, stays the full catalog. */
static const char ic_fresh_caller[] =
    "int fresh_probe_run(int x);\nint other(void)\n{\n"
    "    return fresh_probe_run(1);\n}\n";

static bool ic_fresh_add(const char *path, const char *body)
{
    char make[256];
    return snprintf(make, sizeof(make), "SRC = core/a/big.c core/a/other.c "
                    "%s\n", path) < (int)sizeof(make) &&
           ic_split_w(path, body) && ic_split_w("Makefile", make) &&
           ic_split_w("core/a/other.c", ic_fresh_caller);
}

#define IC_FRESH_BODY(name) \
    "/* " name " - fresh */\n#include \"a.h\"\n\n" \
    "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n"

static bool ic_fresh_edit_fresh(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        IC_FRESH_BODY("situation"));
}

static bool ic_fresh_stem_collision(void)
{ return ic_fresh_add("tools/command/os_boot.c", IC_FRESH_BODY("boot")); }

static bool ic_fresh_edit_comment(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        IC_FRESH_BODY("intersection constructor destructor pragma asm"));
}

static bool ic_fresh_edit_line_comment(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "// section and constructor are only documentation\n"
        "// __attribute__ is still a comment\n"
        IC_FRESH_BODY("situation"));
}

static bool ic_fresh_edit_hook_string(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "int fresh_probe_run(int x)\n{\n const char *s = \"/*\"; return x + s[0];\n}\n"
        "__attribute__((constructor)) static void boot(void)\n{\n"
        " const char *s = \"*/\"; (void)s;\n}\n");
}

static bool ic_fresh_edit_spliced_comment(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "/* harmless *\\\n/\n"
        "__attribute__((constructor)) static void boot(void)\n{\n}\n"
        "/* end */\n" IC_FRESH_BODY("situation"));
}

static bool ic_fresh_edit_open_comment(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        IC_FRESH_BODY("situation") "/* unfinished comment");
}

static bool ic_fresh_edit_spliced_open(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "/\\\n* constructor comment */\n" IC_FRESH_BODY("situation"));
}

static bool ic_fresh_edit_spliced_crlf(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "// comment \\\r\nconstructor still commented\n" IC_FRESH_BODY("situation"));
}

static bool ic_fresh_edit_spliced_trigraph(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "/* harmless *?" "?/\n/\n"
        "__attribute__((constructor)) static void boot(void)\n{\n}\n"
        "/* end */\n" IC_FRESH_BODY("situation"));
}

static bool ic_fresh_edit_spliced_space(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "/* harmless *\\ \t\n/\n"
        "__attribute__((constructor)) static void boot(void)\n{\n}\n"
        "/* end */\n" IC_FRESH_BODY("situation"));
}

static bool ic_fresh_header_hook(const char *mark)
{
    char body[512];
    int n = snprintf(body, sizeof(body), "%sinclude <foo//section.h>\n%s",
                     mark, IC_FRESH_BODY("situation"));
    return n > 0 && (size_t)n < sizeof(body) &&
        ic_fresh_add("tools/command/native_devagent_situation.c", body);
}
static bool ic_fresh_edit_header_hook(void) { return ic_fresh_header_hook("#"); }
static bool ic_fresh_edit_header_digraph(void) { return ic_fresh_header_hook("%:"); }
static bool ic_fresh_edit_header_trigraph(void) { return ic_fresh_header_hook("?" "?="); }

static bool ic_fresh_edit_header_block(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "#include <foo/*bar.h>\n"
        "__attribute__((constructor)) static void boot(void)\n{\n}\n"
        "/* end */\n" IC_FRESH_BODY("situation"));
}

static bool ic_fresh_edit_literal_hook(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
        "int fresh_probe_run(int x)\n{\n"
        " const char *s = \"section\"; return x + s[0];\n}\n");
}

static bool ic_fresh_edit_callback(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "int fresh_probe_run(int (*fetch)(void))\n{\n    return fetch();\n}\n");
}

static bool ic_fresh_edit_test(void)
{
    return ic_fresh_add("tests/harness/src/test_devagent_start.c",
                        IC_FRESH_BODY("start"));
}

static bool ic_fresh_edit_attributed_static(void)
{
    return ic_fresh_add("tests/harness/src/test_devagent_start.c",
                        "[[maybe_unused]] static int helper(int x);\n"
                        "static int helper(int x) { return x; }\n"
                        "int fresh_probe_run(int x) { return helper(x); }\n");
}

static bool ic_fresh_attr_case(const char *declaration)
{
    char body[256];
    int n = snprintf(body, sizeof(body), "%s\nint fresh_probe_run(int x) { return x; }\n", declaration);
    return n > 0 && (size_t)n < sizeof(body) &&
        ic_fresh_add("tests/harness/src/test_devagent_start.c", body);
}
static bool ic_fresh_attr_external(void) { return ic_fresh_attr_case("[[maybe_unused]] int exposed;"); }
static bool ic_fresh_attr_extern_init(void) { return ic_fresh_attr_case("[[maybe_unused]] extern int exposed = 1;"); }
static bool ic_fresh_attr_unknown(void) { return ic_fresh_attr_case("[[unknown]] static int helper(int x);"); }
static bool ic_fresh_attr_truncated(void) { return ic_fresh_attr_case("[[maybe_unused] static int helper(int x);"); }
static bool ic_fresh_attr_fnptr(void) { return ic_fresh_attr_case("[[maybe_unused]] int (*exposed)(int);"); }

static bool ic_fresh_edit_mention(void)
{
    return ic_fresh_add("tools/command/native_devagent_rules.c",
                        IC_FRESH_BODY("rules"));
}

static bool ic_fresh_edit_basename(void)
{
    return ic_fresh_add("tools/command/native_devagent_usage.c",
                        "/* usage - names a base function */\n"
                        "int other(int x)\n{\n    return x;\n}\n");
}

static bool ic_fresh_edit_hook(void)
{
    return ic_fresh_add("tools/command/native_devagent_outcomes.c",
                        "/* outcomes - registers itself */\n"
                        "__attribute__((constructor)) static void "
                        "fresh_probe_run(void)\n{\n}\n");
}

static bool ic_fresh_edit_object(void)
{
    return ic_fresh_add("tools/command/native_devagent_reviewscore.c",
                        "/* reviewscore - a public object */\n"
                        "int fresh_global = 3;\n\n"
                        "int fresh_probe_run(int x)\n{\n"
                        "    return x + fresh_global;\n}\n");
}

static bool ic_fresh_sidecar(const char *owner, const char *row_owner)
{
    char path[160], body[512];
    return snprintf(path, sizeof(path), "%s.capabilities.def", owner) <
               (int)sizeof(path) &&
           snprintf(body, sizeof(body), "/* sidecar */\n"
                    "ZCL_MODULE_CAPABILITY(\"%s\", CAP_FS_WRITE, \"allocation and JSON-copy failure diagnostics to stderr; index holds memory only\")\n",
                    row_owner) < (int)sizeof(body) &&
           ic_split_w(path, body);
}

static bool ic_fresh_edit_sidecar(void)
{
    return ic_fresh_edit_fresh() &&
           ic_fresh_sidecar("tools/command/native_devagent_situation.c",
                            "tools/command/native_devagent_situation.c");
}

static bool ic_fresh_edit_sidecar_multiline(void)
{
    return ic_fresh_edit_fresh() &&
           ic_split_w("tools/command/native_devagent_situation.c.capabilities.def",
                      "ZCL_MODULE_CAPABILITY(\"tools/command/native_devagent_situation.c\", CAP_FS_WRITE,\n"
                      "    \"allocation and JSON-copy failure diagnostics to stderr; index holds memory only\")\n");
}

static bool ic_fresh_bad_multiline(const char *body)
{
    return ic_fresh_edit_fresh() &&
           ic_split_w("tools/command/native_devagent_situation.c.capabilities.def", body);
}

#define IC_SIDE_HEAD "ZCL_MODULE_CAPABILITY(\"tools/command/native_devagent_situation.c\", CAP_FS_WRITE,\n"
static bool ic_fresh_sidecar_bad_cont(void) { return ic_fresh_bad_multiline(IC_SIDE_HEAD "    arbitrary\n"); }
static bool ic_fresh_sidecar_bad_extra(void) { return ic_fresh_bad_multiline(IC_SIDE_HEAD "    \"reads\") extra\n"); }
static bool ic_fresh_sidecar_bad_end(void) { return ic_fresh_bad_multiline(IC_SIDE_HEAD "    \"reads\"\n"); }
static bool ic_fresh_sidecar_bad_comment(void) { return ic_fresh_bad_multiline(IC_SIDE_HEAD "    /* x */ \"reads\")\n"); }
static bool ic_fresh_sidecar_bad_foreign(void) {
    return ic_fresh_bad_multiline("ZCL_MODULE_CAPABILITY(\"tools/command/native_devagent_start.c\", CAP_FS_WRITE,\n    \"reads\")\n");
}
#undef IC_SIDE_HEAD

/* A row that declares a capability for some other file is not its own. */
static bool ic_fresh_edit_sidecar_row(void)
{
    return ic_fresh_edit_fresh() &&
           ic_fresh_sidecar("tools/command/native_devagent_situation.c",
                            "tools/command/native_devagent_start.c");
}

/* A sidecar whose owner is not in the change has nothing fresh to ride on. */
static bool ic_fresh_edit_sidecar_orphan(void)
{
    return ic_fresh_sidecar("tools/command/native_devagent_start.c",
                            "tools/command/native_devagent_start.c");
}

/* A reserved name can be a runtime hook no tracked file names: the sanitizer
 * runtime calls __asan_default_options without any caller in the tree. */
static bool ic_fresh_edit_reserved(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - a runtime hook */\n#include \"a.h\"\n\n"
                        "const char *__asan_default_options(void)\n{\n"
                        "    return \"\";\n}\n\n"
                        "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n");
}

/* An array object whose size expression holds a '(' is still an object. */
static bool ic_fresh_edit_array(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - a public array */\n#include \"a.h\"\n\n"
                        "char fresh_buf[sizeof(long)];\n\n"
                        "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n");
}

/* A public function no other changed row calls can interpose a library or
 * runtime symbol (memalign, secure_getenv) that nothing in the tree names. */
static bool ic_fresh_edit_uncalled(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        IC_FRESH_BODY("situation")
                        "\nint fresh_lone_run(void)\n{\n    return 2;\n}\n");
}

/* A static helper nobody else names stays private: the file is still fresh. */
static bool ic_fresh_edit_static(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - a private helper */\n#include \"a.h\"\n\n"
                        "static int fresh_lone_help(int x)\n{\n"
                        "    return x + 40;\n}\n\n"
                        "int fresh_probe_run(int x)\n{\n"
                        "    return fresh_lone_help(x) + 1;\n}\n");
}

/* A prototype of a function the same file defines adds no symbol: a quarter
 * of the test files declare their own entry this way (-Wmissing-prototypes). */
static bool ic_fresh_edit_proto(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - declares its own entry */\n"
                        "#include \"a.h\"\n\n"
                        "int fresh_probe_run(int x);\n\n"
                        "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n");
}

/* A prototype of a function the file does not define: `int T_(x);` may be
 * a macro-typed object, so it is not admitted. */
static bool ic_fresh_edit_proto_ext(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - declares something else */\n"
                        "#include \"a.h\"\n\n"
                        "int fresh_lone_ext(int x);\n\n"
                        "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n");
}

/* `int x, f(void);` declares the object x beside the prototype of f. */
static bool ic_fresh_edit_proto_comma(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - an object beside its prototype */\n"
                        "#include \"a.h\"\n\n"
                        "int fresh_lone_obj, fresh_probe_run(int x);\n\n"
                        "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n");
}

/* A macro-typed object reads like a prototype: `unsigned T_(1) x;`. */
static bool ic_fresh_edit_macro_object(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - a macro-typed object */\n"
                        "#include \"a.h\"\n\n"
                        "unsigned T_(1) fresh_lone_obj;\n\n"
                        "int fresh_probe_run(int x)\n{\n    return x + 41;\n}\n");
}

/* A row after a comment on the same line is live, not a comment. */
static bool ic_fresh_edit_sidecar_comment(void)
{
    return ic_fresh_edit_fresh() &&
           ic_split_w("tools/command/native_devagent_situation.c"
                      ".capabilities.def",
                      "/* sidecar */\n"
                      "ZCL_MODULE_CAPABILITY(\"tools/command/"
                      "native_devagent_situation.c\", CAP_FS_READ, \"reads\")\n"
                      "/* x */ ZCL_MODULE_CAPABILITY(\"tools/command/"
                      "native_devagent_start.c\", CAP_NETWORK, \"\")\n");
}

static bool ic_fresh_edit_core(void)
{
    return ic_fresh_add("core/b/fresh_core.c", IC_FRESH_BODY("core"));
}

static bool ic_fresh_edit_header(void)
{
    return ic_fresh_edit_fresh() &&
           ic_split_w("tools/command/native_devagent_situation.h", "/* h */\n");
}

static bool ic_fresh_edit_header_only(void)
{
    return ic_split_w("tools/command/native_devagent_situation.h", "/* h */\n");
}

/* The base tree's core/a/a.h probes this name with __has_include, so adding
 * it changes what that unchanged header compiles to. */
static bool ic_fresh_edit_header_probe(void)
{
    return ic_split_w("tools/command/fresh_probe_cfg.h", "/* h */\n");
}

/* The base tree's docs/NOTES.txt names this stem. */
static bool ic_fresh_edit_header_mention(void)
{
    return ic_split_w("tools/command/native_devagent_rules.h", "/* h */\n");
}

static bool ic_fresh_edit_header_core(void)
{
    return ic_split_w("core/b/fresh_core_api.h", "/* h */\n");
}

static bool ic_fresh_edit_doc(void)
{
    return ic_split_w("docs/fresh_lab_notes.md", "# notes\n");
}

static bool ic_fresh_edit_doc_mention(void)
{
    return ic_split_w("docs/native_devagent_rules.md", "# notes\n");
}

static bool ic_fresh_edit_doc_core(void)
{
    return ic_split_w("core/b/fresh_core_notes.md", "# notes\n");
}

static bool ic_fresh_edit_deleted(void)
{
    return ic_fresh_edit_fresh() && ic_split_git("git rm -q mk/extra.mk");
}

/* A rename is a delete and an add (the capture runs --no-renames). */
static bool ic_fresh_edit_rename(void)
{
    return ic_split_git("mkdir -p tools/command && git mv core/a/other.c "
                        "tools/command/native_devagent_start.c") &&
           ic_split_w("Makefile", "SRC = core/a/big.c "
                      "tools/command/native_devagent_start.c\n");
}

static bool ic_fresh_edit_typechange(void)
{
    return ic_split_git("rm core/a/other.c && ln -s a.h core/a/other.c");
}

static bool ic_fresh_edit_text(void)
{
    return ic_split_w("docs/new.txt", "text\n");
}

/* A static name the base tree also holds binds only inside the new file. */
static bool ic_fresh_edit_static_base(void)
{
    return ic_fresh_add("tools/command/native_devagent_situation.c",
                        "/* situation - a private helper */\n#include \"a.h\"\n\n"
                        "static int other(int x)\n{\n    return x + 40;\n}\n\n"
                        "int fresh_probe_run(int x)\n{\n"
                        "    return other(x) + 1;\n}\n");
}

/* A new lint gate: everything a fresh file may not do elsewhere, it may do
 * here, because only the lint tool links it. */
static bool ic_fresh_edit_lint(void)
{
    return ic_split_w("tools/lint/lintc/gate_fresh_probe.c",
                      "/* a new gate */\n"
                      "const char *fresh_gate_name = \"section\";\n"
                      "__attribute__((constructor)) static void reg(void) {}\n"
                      "int other(int x)\n{\n    return x;\n}\n");
}

static bool ic_fresh_edit_lint_outside(void)
{
    return ic_fresh_edit_lint() &&
        ic_split_w("tools/command/native_devagent_claim.c", "#include \"../lint/lintc/gate_fresh_probe.c\"\n");
}
static bool ic_fresh_edit_lint_wildcard(void)
{
    return ic_fresh_edit_lint() &&
        ic_split_w("Makefile", "outside.o:\n\t$(CC) -r $(wildcard tools/lint/lintc/*.c) -o $@\n");
}
static bool ic_fresh_edit_lint_mixed(void)
{
    return ic_fresh_edit_lint() && ic_split_w("tools/zz/m1.txt", "unrelated\n");
}

/* A new lint header beside an unrelated row outside the tree: only the
 * changed rows can name it, so it is admitted named-only, not structural. */
static bool ic_fresh_edit_lint_hdr(void)
{
    return ic_split_w("tools/lint/lintc/gate_fresh_hdr.h", "/* h */\n") &&
           ic_split_w("tools/zz/m1.txt", "unrelated\n");
}

/* The base tree's unchanged core/a/a.h names this stem. */
static bool ic_fresh_edit_lint_hdr_mention(void)
{
    return ic_split_w("tools/lint/lintc/gate_fresh_named.h", "/* h */\n") &&
           ic_split_w("tools/zz/m1.txt", "unrelated\n");
}

static bool ic_fresh_edit_lint_fixture(void)
{
    return ic_split_w("tools/lint/fixtures/fresh_probe.c.fixture", "int x;\n");
}

/* An unchanged file outside the sealed tree names the new file. */
static bool ic_fresh_edit_lint_mention(void)
{
    return ic_split_w("tools/lint/lintc/gate_fresh_named.c", "int gate_x;\n");
}

/* The Android app has its own build: a program entry and a resource are fine. */
static bool ic_fresh_edit_android(void)
{
    return ic_split_w("apps/z23android/fresh_probe.c",
                      "int main(void)\n{\n    return 0;\n}\n");
}

static bool ic_fresh_edit_android_res(void)
{
    return ic_split_w("apps/z23android/res/xml/fresh_rules.xml", "<a/>\n");
}

/* A generic leaf name that is also a word outside the tree stays exact: only
 * a path into the app reaches it. */
static bool ic_fresh_edit_android_leaf(void)
{
    return ic_split_w("apps/z23android/home.c",
                      "int main(void)\n{\n    return 0;\n}\n");
}

/* A file outside the tree spells the path of this one. */
static bool ic_fresh_edit_android_spelled(void)
{
    return ic_split_w("apps/z23android/spelled.c",
                      "int main(void)\n{\n    return 0;\n}\n");
}

/* A new test file whose registry row this change adds: the runner reaches
 * test_<stem> through ZCL_TEST_GROUP, so no source line names it. */
static bool ic_fresh_edit_test_row(void)
{
    return ic_split_w("tests/harness/src/test_devagent_start.c",
                      "int test_devagent_start(void)\n{\n    return 0;\n}\n") &&
           ic_split_w("tools/dev/test_group_catalog.def",
                      IC_FRESH_CATALOG "ZCL_TEST_GROUP(devagent_start)\n");
}

/* The same file with no registry row: nothing calls it. */
static bool ic_fresh_edit_test_norow(void)
{
    return ic_split_w("tests/harness/src/test_devagent_start.c",
                      "int test_devagent_start(void)\n{\n    return 0;\n}\n");
}

/* The row exists at base, so it does not show this file is the one called. */
static bool ic_fresh_edit_test_oldrow(void)
{
    return ic_split_w("tests/harness/src/test_devagent_situation.c",
                      "int test_devagent_situation(void)\n{\n"
                      "    return 0;\n}\n") &&
           ic_split_w("tools/dev/test_group_catalog.def",
                      IC_FRESH_CATALOG "ZCL_TEST_GROUP(devagent_other)\n");
}

/* The row names another group than the file's own function. */
static bool ic_fresh_edit_test_otherrow(void)
{
    return ic_split_w("tests/harness/src/test_devagent_start.c",
                      "int test_devagent_start(void)\n{\n    return 0;\n}\n") &&
           ic_split_w("tools/dev/test_group_catalog.def",
                      IC_FRESH_CATALOG "ZCL_TEST_GROUP(devagent_other)\n");
}

/* The same file in an app the harness and engine can reach stays structural. */
static bool ic_fresh_edit_other_app(void)
{
    return ic_split_w("apps/skycombat/src/fresh_probe.c",
                      "int main(void)\n{\n    return 0;\n}\n");
}

/* Rows that sort after an admitted sidecar are edited too: dropping the
 * sidecar from the closure input must keep every one of them. */
static bool ic_fresh_edit_dropcur(void)
{
    return ic_fresh_edit_sidecar() &&
           ic_split_w("tools/zz/m1.txt", "one edited\n") &&
           ic_split_w("tools/zz/m2.txt", "two edited\n") &&
           ic_split_w("tools/zz/m3.txt", "three edited\n") &&
           ic_split_w("tools/zz/m4.txt", "four edited\n");
}

/* The closure input is every changed row but the dropped sidecar, each once
 * and in place. Pointers are compared, never read: a corrupt entry must fail
 * the check, not the process. */
static bool ic_current_intact(const struct zcl_dev_proof_changed_set *set)
{
    if (!set->current_files || set->fresh_sidecars != 1 ||
        set->current_count + 1 != set->count)
        return false;
    size_t at = 0;
    for (size_t i = 0; i < set->count; i++) {
        size_t len = strlen(set->files[i]);
        bool sidecar = len > 17 &&
                       strcmp(set->files[i] + len - 17, ".capabilities.def") == 0;
        if (sidecar) continue;
        if (at >= set->current_count || set->current_files[at++] != set->files[i])
            return false;
    }
    return at == set->current_count;
}

/* The per-case checks beyond the selection itself. */
static bool ic_fresh_extra(const char *name,
                           const struct zcl_dev_proof_changed_set *set)
{
    return strcmp(name, "freshdropcur") != 0 || ic_current_intact(set);
}

static bool ic_fresh_fixture_build(void)
{
    static const struct {
        const char *name;
        bool (*edit)(void);
    } branches[] = {
        {"fresh", ic_fresh_edit_fresh},
        {"stemcollision", ic_fresh_stem_collision},
        {"freshcomment", ic_fresh_edit_comment},
        {"freshlinecomment", ic_fresh_edit_line_comment},
        {"freshhookstring", ic_fresh_edit_hook_string},
        {"freshsplicedcomment", ic_fresh_edit_spliced_comment},
        {"freshopencomment", ic_fresh_edit_open_comment},
        {"freshsplicedopen", ic_fresh_edit_spliced_open},
        {"freshsplicedcrlf", ic_fresh_edit_spliced_crlf},
        {"freshsplicedtrigraph", ic_fresh_edit_spliced_trigraph},
        {"freshsplicedspace", ic_fresh_edit_spliced_space},
        {"freshheaderhook", ic_fresh_edit_header_hook},
        {"freshheaderdigraph", ic_fresh_edit_header_digraph},
        {"freshheadertrigraph", ic_fresh_edit_header_trigraph},
        {"freshheaderblock", ic_fresh_edit_header_block},
        {"freshliteralhook", ic_fresh_edit_literal_hook},
        {"freshcallback", ic_fresh_edit_callback},
        {"freshtest", ic_fresh_edit_test},
        {"freshattrstatic", ic_fresh_edit_attributed_static},
        {"freshattrexternal", ic_fresh_attr_external},
        {"freshattrexterninit", ic_fresh_attr_extern_init},
        {"freshattrunknown", ic_fresh_attr_unknown},
        {"freshattrtruncated", ic_fresh_attr_truncated},
        {"freshattrfnptr", ic_fresh_attr_fnptr},
        {"freshmention", ic_fresh_edit_mention},
        {"freshbasename", ic_fresh_edit_basename},
        {"freshhook", ic_fresh_edit_hook},
        {"freshcore", ic_fresh_edit_core},
        {"freshsidecar", ic_fresh_edit_sidecar},
        {"freshsidecarmultiline", ic_fresh_edit_sidecar_multiline},
        {"sidebadcont", ic_fresh_sidecar_bad_cont},
        {"sidebadextra", ic_fresh_sidecar_bad_extra},
        {"sidebadend", ic_fresh_sidecar_bad_end},
        {"sidebadcomment", ic_fresh_sidecar_bad_comment},
        {"sidebadforeign", ic_fresh_sidecar_bad_foreign},
        {"freshsidecarrow", ic_fresh_edit_sidecar_row},
        {"freshsidecarorphan", ic_fresh_edit_sidecar_orphan},
        {"freshsidecarcomment", ic_fresh_edit_sidecar_comment},
        {"freshreserved", ic_fresh_edit_reserved},
        {"fresharray", ic_fresh_edit_array},
        {"freshuncalled", ic_fresh_edit_uncalled},
        {"freshstatic", ic_fresh_edit_static},
        {"freshmacroobj", ic_fresh_edit_macro_object},
        {"freshproto", ic_fresh_edit_proto},
        {"freshprotoext", ic_fresh_edit_proto_ext},
        {"freshprotocomma", ic_fresh_edit_proto_comma},
        {"freshobject", ic_fresh_edit_object},
        {"freshheader", ic_fresh_edit_header},
        {"freshheaderonly", ic_fresh_edit_header_only},
        {"freshheaderprobe", ic_fresh_edit_header_probe},
        {"freshheadermention", ic_fresh_edit_header_mention},
        {"freshheadercore", ic_fresh_edit_header_core},
        {"freshdoc", ic_fresh_edit_doc},
        {"freshdocmention", ic_fresh_edit_doc_mention},
        {"freshdoccore", ic_fresh_edit_doc_core},
        {"freshdeleted", ic_fresh_edit_deleted},
        {"freshrename", ic_fresh_edit_rename},
        {"freshtype", ic_fresh_edit_typechange},
        {"freshtext", ic_fresh_edit_text},
        {"freshstaticbase", ic_fresh_edit_static_base},
        {"freshlint", ic_fresh_edit_lint},
        {"freshlintoutside", ic_fresh_edit_lint_outside},
        {"freshlintwildcard", ic_fresh_edit_lint_wildcard},
        {"freshlintmixed", ic_fresh_edit_lint_mixed},
        {"freshlinthdr", ic_fresh_edit_lint_hdr},
        {"freshlinthdrmention", ic_fresh_edit_lint_hdr_mention},
        {"freshlintfixture", ic_fresh_edit_lint_fixture},
        {"freshlintmention", ic_fresh_edit_lint_mention},
        {"freshandroid", ic_fresh_edit_android},
        {"freshandroidres", ic_fresh_edit_android_res},
        {"freshotherapp", ic_fresh_edit_other_app},
        {"freshandroidleaf", ic_fresh_edit_android_leaf},
        {"freshandroidspelled", ic_fresh_edit_android_spelled},
        {"freshtestrow", ic_fresh_edit_test_row},
        {"freshtestnorow", ic_fresh_edit_test_norow},
        {"freshtestoldrow", ic_fresh_edit_test_oldrow},
        {"freshtestotherrow", ic_fresh_edit_test_otherrow},
        {"freshdropcur", ic_fresh_edit_dropcur},
    };
    if (!ic_split_base_build()) return false;
    for (size_t i = 0; i < sizeof branches / sizeof branches[0]; i++)
        if (!ic_split_branch(branches[i].name, branches[i].edit)) return false;
    return ic_split_git("git rev-parse base > ../base.sha");
}

struct ic_fresh_case {
    const char *name;
    char kind;                /* 0: exact; else the first structural kind */
    const char *group;        /* a group the exact selection must hold */
    const char *group2;       /* and a second one, or NULL */
};

static const struct ic_fresh_case ic_fresh_cases[] = {
    {"fresh", 0, "devagent_situation", NULL},   /* new impl, its rule's group */
    {"stemcollision", 'A', NULL, NULL},
    {"freshcomment", 0, "devagent_situation", NULL},
    {"freshlinecomment", 0, "devagent_situation", NULL},
    {"freshhookstring", 'A', NULL, NULL},
    {"freshsplicedcomment", 'A', NULL, NULL},
    {"freshopencomment", 'A', NULL, NULL},
    {"freshsplicedopen", 'A', NULL, NULL},
    {"freshsplicedcrlf", 'A', NULL, NULL},
    {"freshsplicedtrigraph", 'A', NULL, NULL},
    {"freshsplicedspace", 'A', NULL, NULL},
    {"freshheaderhook", 'A', NULL, NULL},
    {"freshheaderdigraph", 'A', NULL, NULL},
    {"freshheadertrigraph", 'A', NULL, NULL},
    {"freshheaderblock", 'A', NULL, NULL},
    {"freshliteralhook", 'A', NULL, NULL},
    {"freshcallback", 'A', NULL, NULL}, /* callback declarator remains fail-closed */
    {"freshtest", 0, "devagent_start", NULL},   /* new test file, its own group */
    {"freshattrstatic", 0, "devagent_start", NULL},
    {"freshattrexternal", 'A', NULL, NULL},
    {"freshattrexterninit", 'A', NULL, NULL},
    {"freshattrunknown", 'A', NULL, NULL},
    {"freshattrtruncated", 'A', NULL, NULL},
    {"freshattrfnptr", 'A', NULL, NULL},
    {"freshsidecar", 0, "devagent_situation", "package_capability_claim"},
    {"freshsidecarmultiline", 0, "devagent_situation", "package_capability_claim"},
    {"sidebadcont", 'A', NULL, NULL},
    {"sidebadextra", 'A', NULL, NULL},
    {"sidebadend", 'A', NULL, NULL},
    {"sidebadcomment", 'A', NULL, NULL},
    {"sidebadforeign", 'A', NULL, NULL},
    {"freshdropcur", 0, "devagent_situation", "package_capability_claim"},
    {"freshstatic", 0, "devagent_situation", NULL}, /* a private helper */
    {"freshproto", 0, "devagent_situation", NULL},  /* its own prototype */
    {"freshheader", 0, "devagent_situation", NULL}, /* its header beside it */
    {"freshheaderonly", 0, "code_inventory", NULL}, /* a header only it names */
    {"freshdoc", 0, "code_inventory", "code_have"}, /* a document nothing else names */
    {"freshstaticbase", 0, "devagent_situation", NULL}, /* a shared static name */
    {"freshlint", 0, "make_lint_gates", "code_inventory"}, /* a new lint gate */
    {"freshlintoutside", 'A', NULL, NULL}, /* changed external consumer */
    {"freshlintwildcard", 'A', NULL, NULL}, /* changed external build route */
    {"freshlintmixed", 'A', NULL, NULL}, /* conservatively refuse mixed rows */
    {"freshlinthdr", 0, "code_inventory", NULL}, /* a sealed header named only by the change */
    {"freshlinthdrmention", 'A', NULL, NULL}, /* an unchanged file names its stem */
    {"freshlintfixture", 0, "make_lint_gates", NULL}, /* a new lint fixture */
    {"freshandroid", 0, "code_inventory", NULL},     /* the app's own build */
    {"freshandroidres", 0, "code_inventory", NULL},  /* any file type there */
    {"freshandroidleaf", 0, "code_inventory", NULL}, /* generic leaf names */
    {"freshtestrow", 0, "devagent_start", NULL},     /* a new row registers it */
    {"freshandroidspelled", 'A', NULL, NULL}, /* a doc spells the app path */
    {"freshtestnorow", 'A', NULL, NULL},     /* no registry row: uncalled */
    {"freshtestoldrow", 'A', NULL, NULL},    /* the row is already at base */
    {"freshtestotherrow", 'A', NULL, NULL},  /* a row for another group */
    {"freshlintmention", 'A', NULL, NULL},   /* an unchanged outside file names it */
    {"freshotherapp", 'A', NULL, NULL},      /* an app others can reach */
    {"freshheaderprobe", 'A', NULL, NULL},   /* an unchanged __has_include */
    {"freshheadermention", 'A', NULL, NULL}, /* an unchanged file names it */
    {"freshheadercore", 'A', NULL, NULL},    /* a header under core/ */
    {"freshdocmention", 'A', NULL, NULL},    /* an unchanged file names it */
    {"freshdoccore", 'A', NULL, NULL},       /* a document under core/ */
    {"freshmention", 'A', NULL, NULL},   /* an unchanged file names the stem */
    {"freshbasename", 'A', NULL, NULL},  /* defines a name the base tree holds */
    {"freshhook", 'A', NULL, NULL},      /* a constructor registers it unseen */
    {"freshcore", 'A', NULL, NULL},      /* under core/ */
    {"freshsidecarrow", 'A', NULL, NULL},  /* a row for another file */
    {"freshsidecarorphan", 'A', NULL, NULL}, /* a sidecar with no fresh owner */
    {"freshsidecarcomment", 'A', NULL, NULL}, /* a row hidden after a comment */
    {"freshreserved", 'A', NULL, NULL},  /* a reserved (runtime hook) name */
    {"fresharray", 'A', NULL, NULL},     /* char buf[sizeof(long)]; is an object */
    {"freshuncalled", 'A', NULL, NULL},  /* a public function no change calls */
    {"freshmacroobj", 'A', NULL, NULL},  /* unsigned T_(1) x; is an object */
    {"freshprotoext", 'A', NULL, NULL},  /* a prototype it does not define */
    {"freshprotocomma", 'A', NULL, NULL}, /* int x, f(void); declares x */
    {"freshobject", 'A', NULL, NULL},    /* a public file-scope object */
    {"freshdeleted", 'D', NULL, NULL},   /* a deletion beside it */
    {"freshrename", 'D', NULL, NULL},    /* a rename: delete plus add */
    {"freshtype", 'T', NULL, NULL},      /* a type change */
    {"freshtext", 'A', NULL, NULL},      /* an added non-source file */
};

static bool ic_fresh_detail_valid(const struct ic_fresh_case *c,
                                  const struct zcl_dev_proof_changed_set *set)
{
    if (!strcmp(c->name, "stemcollision"))
        return set->structural_detail && !strcmp(set->structural_detail, "stem_scope_unproven");
    if (!strncmp(c->name, "freshspliced", 12))
        return set->structural_detail && !strcmp(set->structural_detail, "source_splicing_unproven");
    if (!strcmp(c->name, "freshhookstring") || !strcmp(c->name, "freshliteralhook") ||
        !strcmp(c->name, "freshheaderhook") || !strcmp(c->name, "freshheaderdigraph") ||
        !strcmp(c->name, "freshheadertrigraph") || !strcmp(c->name, "freshheaderblock"))
        return set->structural_detail && !strcmp(set->structural_detail, "source_registration_hook");
    return strcmp(c->name, "freshcallback") ||
           (set->structural_detail && !strcmp(set->structural_detail, "declarator_function_pointer"));
}

static int test_ic_changed_set_fresh_source_closure(void)
{
    int failures = 0;
    static char saved[4096];
    bool was_set = ic_host_fixture_save(saved, sizeof(saved));
    TEST("proof changed set: an added fresh .c keeps its mapped groups") {
        ASSERT(ic_fresh_fixture_build());
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        char base[65];
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        char bpath[2304];
        ASSERT(snprintf(bpath, sizeof(bpath), "%s/base.sha", ic_split_dir()) <
               (int)sizeof(bpath));
        FILE *bf = fopen(bpath, "r");
        ASSERT(bf && fgets(base, sizeof(base), bf));
        fclose(bf);
        base[strcspn(base, "\n")] = '\0';
        bool bad_case = false;
        size_t n = sizeof ic_fresh_cases / sizeof ic_fresh_cases[0];
        for (size_t i = 0; i < n; i++) {
            const struct ic_fresh_case *c = &ic_fresh_cases[i];
            char rel[2304], head[65], scratch[2304];
            ASSERT(snprintf(rel, sizeof(rel), "%s/%s.sha", ic_split_dir(),
                            c->name) < (int)sizeof(rel));
            FILE *hf = fopen(rel, "r");
            ASSERT(hf && fgets(head, sizeof(head), hf));
            fclose(hf);
            head[strcspn(head, "\n")] = '\0';
            ASSERT(snprintf(scratch, sizeof(scratch), "%s/%s.cap",
                            ic_split_dir(), c->name) < (int)sizeof(scratch));
            struct zcl_dev_proof_changed_set set = {0};
            char why[256] = {0};
            ASSERT(zcl_dev_proof_changed_set_capture(
                ic_split_repo(), base, head, scratch, NULL, &set, why,
                sizeof(why)));
            uint32_t selected = 0;
            bool universal = false;
            memset(selector, 0, sizeof(selector));
            ASSERT(zcl_dev_proof_test_changed_set_selector(
                &set, IC_FIX_HOST_FULL, selector, sizeof(selector),
                &selected, &universal, gated, sizeof(gated)));
            const char *reason = zcl_dev_proof_test_changed_set_reason(&set);
            printf("invariant=fresh_source case=%s rows=%zu structural=%zu "
                   "kind=%c fresh=%zu universal=%d selected=%u reason=%s\n",
                   c->name, set.count, set.structural_count,
                   set.structural_status ? set.structural_status : '-',
                   set.fresh_count, universal ? 1 : 0, (unsigned)selected,
                   reason ? reason : "-");
            ASSERT(reason != NULL);
            if (universal != (c->kind != 0)) {
                bad_case = true;
                zcl_dev_proof_changed_set_release(&set);
                continue;
            }
            if (c->kind == 0) {
                ASSERT(set.structural_path == NULL && set.split_count == 0);
                /* The header case holds two fresh rows: the `.c` and its `.h`. */
                ASSERT(set.fresh_path &&
                       set.fresh_count ==
                           (strcmp(c->name, "freshheader") == 0 ? 2u : 1u));
                ASSERT(strcmp(reason, "fresh-source-closure") == 0);
                ASSERT((size_t)selected < zcl_test_group_catalog_count());
                ASSERT(c->group && strstr(selector, c->group));
                ASSERT(ic_fresh_extra(c->name, &set));
                ASSERT(!c->group2 || strstr(selector, c->group2));
                /* The source-universe walkers and the registry's own
                 * checks see a new source file though no row names them. */
                ASSERT(strstr(selector, "code_inventory"));
                ASSERT(strstr(selector, "codeindex"));
                ASSERT(strstr(selector, "test_group_selector"));
            } else {
                ASSERT(set.structural_path != NULL);
                ASSERT(set.structural_status == c->kind);
                ASSERT(strcmp(reason, "changed-input-structure") == 0);
                ASSERT(ic_fresh_detail_valid(c, &set));
            }
            zcl_dev_proof_changed_set_release(&set);
        }
        ASSERT(!bad_case);
        PASS();
    } _test_next:;
    ic_split_fixture_cleanup();
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    ic_host_fixture_restore(saved, was_set);
    return failures;
}


enum { IC_ADDED_FIXTURE_BATCH = 20, IC_ADDED_FIXTURE_OVERFLOW = 65 };

static bool ic_added_fixture_sha(const char *rel, char out[65])
{
    char path[2304];
    if (snprintf(path, sizeof(path), "%s/%s", ic_split_dir(), rel) >=
        (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "r");
    if (!f || !fgets(out, 65, f)) {
        if (f) fclose(f);
        return false;
    }
    fclose(f);
    out[strcspn(out, "\n")] = '\0';
    size_t len = strlen(out);
    return len == 40 || len == 64;
}

static bool ic_added_fixture_write_batch(size_t count)
{
    static const char *const extensions[] = {
        ".json", ".txt", ".err", ".hex", ".bin", ".dat", ".raw",
        ".pem", ".csv", ".md", ".yaml", ".yml", ".jsonl"
    };
    for (size_t i = 0; i < count; i++) {
        if (i == 0) {
            if (!ic_split_w("tests/fixtures/z23wallet/rpc/node_blocks/_script.tsv",
                            "fixture\n"))
                return false;
            continue;
        }
        char path[160];
        size_t ext = (i - 1) % (sizeof(extensions) / sizeof(extensions[0]));
        int n = snprintf(path, sizeof(path),
                         "tests/fixtures/z23wallet/rpc/node_blocks/case_%02zu%s",
                         i, extensions[ext]);
        if (n < 0 || (size_t)n >= sizeof(path) ||
            !ic_split_w(path, "fixture\n"))
            return false;
    }
    return true;
}

static bool ic_added_fixture_batch(void)
{
    return ic_added_fixture_write_batch(IC_ADDED_FIXTURE_BATCH);
}

static bool ic_added_fixture_overflow(void)
{
    return ic_added_fixture_write_batch(IC_ADDED_FIXTURE_OVERFLOW);
}

static bool ic_added_fixture_c(void)
{
    return ic_fresh_add("tests/fixtures/z23wallet/rpc/fixture_code.c",
                        IC_FRESH_BODY("fixture_code"));
}

static bool ic_added_fixture_h(void)
{
    return ic_split_w("tests/fixtures/z23wallet/rpc/fixture_header.h", "fixture\n");
}

static bool ic_added_fixture_def(void)
{
    return ic_split_w("tests/fixtures/z23wallet/rpc/fixture_rules.def", "fixture\n");
}

static bool ic_added_fixture_sh(void)
{
    return ic_split_w("tests/fixtures/z23wallet/rpc/fixture_script.sh", "fixture\n");
}

static bool ic_added_fixture_mk(void)
{
    return ic_split_w("tests/fixtures/z23wallet/rpc/fixture_build.mk", "fixture\n");
}

static bool ic_added_fixture_gen(void)
{
    return ic_split_w("tests/fixtures/z23wallet/rpc/fixture_unknown.gen", "fixture\n");
}

static bool ic_added_fixture_unrouted(void)
{
    return ic_split_w("tests/fixtures/unrouted/fixture.json", "fixture\n");
}

struct ic_added_fixture_case {
    const char *name;
    bool (*edit)(void);
    size_t rows;
    size_t fresh;
    bool universal;
};

static const struct ic_added_fixture_case ic_added_fixture_cases[] = {
    {"fixturebatch", ic_added_fixture_batch, 20, 20, false},
    {"fixtureoverflow", ic_added_fixture_overflow, 65, 64, true},
    {"fixturec", ic_added_fixture_c, 3, 0, true},
    {"fixtureh", ic_added_fixture_h, 1, 0, true},
    {"fixturedef", ic_added_fixture_def, 1, 0, true},
    {"fixturesh", ic_added_fixture_sh, 1, 0, true},
    {"fixturemk", ic_added_fixture_mk, 1, 0, true},
    {"fixturegen", ic_added_fixture_gen, 1, 0, true},
    {"fixtureunrouted", ic_added_fixture_unrouted, 1, 0, true},
};

static bool ic_added_fixture_build(void)
{
    if (!ic_split_base_build()) return false;
    size_t count = sizeof(ic_added_fixture_cases) /
                   sizeof(ic_added_fixture_cases[0]);
    for (size_t i = 0; i < count; i++)
        if (!ic_split_branch(ic_added_fixture_cases[i].name,
                             ic_added_fixture_cases[i].edit))
            return false;
    return ic_split_git("git rev-parse base > ../base.sha");
}

static bool ic_added_fixture_capture(const char *name,
                                     struct zcl_dev_proof_changed_set *set,
                                     char *why, size_t why_len)
{
    char base[65], head[65], rel[64], scratch[2304];
    if (!ic_added_fixture_sha("base.sha", base) ||
        snprintf(rel, sizeof(rel), "%s.sha", name) >= (int)sizeof(rel) ||
        !ic_added_fixture_sha(rel, head) ||
        snprintf(scratch, sizeof(scratch), "%s/%s.cap", ic_split_dir(), name) >=
            (int)sizeof(scratch))
        return false;
    return zcl_dev_proof_changed_set_capture(
        ic_split_repo(), base, head, scratch, NULL, set, why, why_len);
}

static bool ic_added_fixture_select(
    const char *name, struct zcl_dev_proof_changed_set *set, char *selector,
    size_t selector_size, uint32_t *selected, bool *universal, char *gated,
    size_t gated_size, char *why, size_t why_len)
{
    if (!ic_added_fixture_capture(name, set, why, why_len)) return false;
    return zcl_dev_proof_test_changed_set_selector(
        set, IC_FIX_HOST_FULL, selector, selector_size, selected, universal,
        gated, gated_size);
}

static bool ic_added_fixture_set_ok(
    const struct ic_added_fixture_case *c,
    const struct zcl_dev_proof_changed_set *set)
{
    size_t structural = c->universal ? 1u : 0u;
    return set->count == c->rows && set->fresh_count == c->fresh &&
           set->fresh_fixture_count == c->fresh &&
           set->structural_count == structural &&
           (set->structural_path != NULL) == c->universal &&
           set->current_count == set->count &&
           (!set->fresh_count || set->fresh_path != NULL) &&
           (!c->universal || set->structural_status == 'A');
}

static bool ic_added_fixture_groups_ok(const char *selector, uint32_t selected)
{
    static const char *const routes[] = {
        "z23wallet", "z23wallet_send", "z23wallet_activity", "make_lint_gates"};
    size_t expected = 0;
    for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
        const char *full = zcl_test_group_catalog_at(i);
        bool allowed = false;
        for (size_t r = 0; r < sizeof(routes) / sizeof(routes[0]); r++)
            allowed = allowed || zcl_test_group_plan_selects(routes[r], full);
        if (allowed) expected++;
        if (ic_selector_has(selector, full) != allowed) return false;
    }
    return expected == (size_t)selected && expected >= 3;
}

static bool ic_added_fixture_selection_ok(
    const struct ic_added_fixture_case *c, const char *reason,
    const char *selector, uint32_t selected, bool universal, const char *gated)
{
    if (universal != c->universal || !reason) return false;
    if (c->universal)
        return strcmp(reason, "changed-input-structure") == 0 &&
               ic_selector_is_universal(
                   selector, selected,
                   !ic_fuzz_host_ready() +
                       (ic_guest_host_missing() + ic_display_apps_missing()));
    return strcmp(reason, "fresh-source-closure") == 0 &&
           (size_t)selected < zcl_test_group_catalog_count() &&
           ic_added_fixture_groups_ok(selector, selected) && gated[0] == '\0';
}

static int test_ic_changed_set_added_data_fixtures(void)
{
    int failures = 0;
    static char saved[4096];
    bool was_set = ic_host_fixture_save(saved, sizeof(saved));
    TEST("proof changed set: added data fixtures stay routed and fail closed") {
        ASSERT(ic_added_fixture_build());
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        size_t count = sizeof(ic_added_fixture_cases) /
                       sizeof(ic_added_fixture_cases[0]);
        for (size_t i = 0; i < count; i++) {
            const struct ic_added_fixture_case *c = &ic_added_fixture_cases[i];
            struct zcl_dev_proof_changed_set set = {0};
            char why[256] = {0};
            char gated[PROOF_HOST_GATED_MAX];
            uint32_t selected = 0;
            bool universal = false;
            memset(selector, 0, sizeof(selector));
            bool chose = ic_added_fixture_select(
                c->name, &set, selector, sizeof(selector), &selected, &universal,
                gated, sizeof(gated), why, sizeof(why));
            const char *reason = zcl_dev_proof_test_changed_set_reason(&set);
            printf("invariant=added_fixture case=%s chose=%d rows=%zu fresh=%zu "
                   "fixtures=%zu structural=%zu universal=%d selected=%u "
                   "reason=%s why=%s\n",
                   c->name, chose ? 1 : 0, set.count, set.fresh_count,
                   set.fresh_fixture_count, set.structural_count,
                   universal ? 1 : 0, (unsigned)selected,
                   reason ? reason : "-", why[0] ? why : "-");
            ASSERT(chose);
            ASSERT(ic_added_fixture_set_ok(c, &set));
            ASSERT(ic_added_fixture_selection_ok(c, reason, selector, selected,
                                                 universal, gated));
            zcl_dev_proof_changed_set_release(&set);
            ASSERT(set.fresh_fixture_count == 0);
        }
        PASS();
    } _test_next:;
    ic_split_fixture_cleanup();
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    ic_host_fixture_restore(saved, was_set);
    return failures;
}


/* ── a deleted shell script that nothing live names stays exact ────────────
 *
 * The shell-to-C program deletes a script in almost every lane. When no
 * tracked file at the verified revision names its basename outside a
 * comment, nothing can run or read it: the selection is the groups the rule
 * table maps its own path to, under the reason deleted-script-closure. A
 * script that is still named by live text, any other deleted kind (.c, .h,
 * .def, .txt) and any git failure stay the full catalog. */
static bool ic_del_rm(const char *what)
{
    return ic_split_git(what);
}

static bool ic_del_edit_unnamed(void)
{
    return ic_del_rm("git rm -q tools/scripts/gone.sh");
}

static bool ic_del_edit_named_mk(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_mk.sh");
}

static bool ic_del_edit_named_c(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_c.sh");
}

static bool ic_del_edit_named_doc(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_doc.sh");
}

/* A line comment names this one. */
static bool ic_del_edit_named_line(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_line.sh");
}

/* A string literal runs this one. */
static bool ic_del_edit_named_live(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_live.sh");
}

/* A '#' line in a Makefile fragment documents this one. */
static bool ic_del_edit_named_hash(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_hash.sh");
}

/* A '#' heading in a markdown document names this one. */
static bool ic_del_edit_named_head(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_head.sh");
}

/* A shell comment line ending in a backslash precedes the live line that
 * runs this one. */
static bool ic_del_edit_named_cont(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_cont.sh");
}

/* A makefile comment continued across a backslash newline names this one. */
static bool ic_del_edit_named_mkcont(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_mkcont.sh");
}

/* This one is named inside a block comment that never closes. */
static bool ic_del_edit_named_open(void)
{
    return ic_del_rm("git rm -q tools/scripts/named_open.sh");
}

static bool ic_del_edit_mixed(void)
{
    return ic_del_rm("git rm -q tools/scripts/gone.sh "
                     "tools/scripts/named_mk.sh");
}

static bool ic_del_edit_dot_c(void)
{
    return ic_del_rm("git rm -q core/a/lonely.c");
}

static bool ic_del_edit_dot_h(void)
{
    return ic_del_rm("git rm -q core/a/lonely.h");
}

static bool ic_del_edit_dot_def(void)
{
    return ic_del_rm("git rm -q core/a/lonely.def");
}

static bool ic_del_edit_dot_txt(void)
{
    return ic_del_rm("git rm -q docs/lonely.txt");
}

/* The deleted scripts the mention cases probe, plus the C and make mentions:
 * one live Makefile rule, a block comment, a line comment, a string literal,
 * a Makefile comment line, a makefile comment make really does continue, and
 * an unterminated block comment. */
static bool ic_del_base_mention_scripts(void)
{
    return ic_split_w("tools/scripts/named_c.sh", "echo c\n") &&
           ic_split_w("tools/scripts/named_doc.sh", "echo doc\n") &&
           ic_split_w("tools/scripts/named_line.sh", "echo line\n") &&
           ic_split_w("tools/scripts/named_live.sh", "echo live\n") &&
           ic_split_w("tools/scripts/named_hash.sh", "echo hash\n") &&
           ic_split_w("tools/scripts/named_head.sh", "echo head\n") &&
           ic_split_w("tools/scripts/named_cont.sh", "echo cont\n") &&
           ic_split_w("tools/scripts/named_mkcont.sh", "echo mkcont\n") &&
           ic_split_w("tools/scripts/named_open.sh", "echo open\n") &&
           ic_split_w("core/a/ref.c", "/* runs named_c.sh */\n") &&
           ic_split_w("core/a/line.c", "// runs named_line.sh\n") &&
           ic_split_w("core/a/live.c",
                      "const char *cmd = \"sh named_live.sh\";\n") &&
           ic_split_w("notes.mk", "# runs named_hash.sh\n") &&
           ic_split_w("deep.mk",
                      "# runs named_mkcont.sh \\\nstill a comment\n") &&
           ic_split_w("core/a/open.c", "/* runs named_open.sh\n");
}

/* The non-C, non-make mentions, every byte of which stays live: prose and a
 * heading in markdown, and a shell comment whose backslash newline does not
 * continue it. */
static bool ic_del_base_mention_docs(void)
{
    return ic_split_w("docs/NOTES.md", "run named_doc.sh by hand\n") &&
           ic_split_w("docs/HEAD.md", "# run named_head.sh by hand\n") &&
           ic_split_w("tools/cont.sh",
                      "# note \\\nsh tools/scripts/named_cont.sh\n");
}

/* The deleted scripts and the files that name them. */
static bool ic_del_base_mentions(void)
{
    return ic_del_base_mention_scripts() && ic_del_base_mention_docs();
}

static bool ic_del_base_build(void)
{
    if (!ic_split_init_dir())
        return false;
    return ic_split_w("tools/scripts/gone.sh", "echo gone\n") &&
           ic_split_w("tools/scripts/named_mk.sh", "echo mk\n") &&
           ic_split_w("Makefile", "all:\n\tsh tools/scripts/named_mk.sh\n") &&
           ic_del_base_mentions() &&
           ic_split_w("core/a/lonely.c", "int lonely(void)\n{\n    return 0;\n}\n") &&
           ic_split_w("core/a/lonely.h", "/* lonely */\n") &&
           ic_split_w("core/a/lonely.def", "/* lonely */\n") &&
           ic_split_w("docs/lonely.txt", "lonely\n") &&
           ic_split_git("git add -A && git commit -qm base && git checkout -q "
                        "-B base");
}

static bool ic_del_fixture_build(void)
{
    static const struct {
        const char *name;
        bool (*edit)(void);
    } branches[] = {
        {"unnamed", ic_del_edit_unnamed},
        {"named_mk", ic_del_edit_named_mk},
        {"named_c", ic_del_edit_named_c},
        {"named_doc", ic_del_edit_named_doc},
        {"named_line", ic_del_edit_named_line},
        {"named_live", ic_del_edit_named_live},
        {"named_hash", ic_del_edit_named_hash},
        {"named_head", ic_del_edit_named_head},
        {"named_cont", ic_del_edit_named_cont},
        {"named_mkcont", ic_del_edit_named_mkcont},
        {"named_open", ic_del_edit_named_open},
        {"mixed", ic_del_edit_mixed},
        {"dot_c", ic_del_edit_dot_c},
        {"dot_h", ic_del_edit_dot_h},
        {"dot_def", ic_del_edit_dot_def},
        {"dot_txt", ic_del_edit_dot_txt},
        {"gitfail", ic_del_edit_unnamed},
    };
    if (!ic_del_base_build()) return false;
    for (size_t i = 0; i < sizeof branches / sizeof branches[0]; i++)
        if (!ic_split_branch(branches[i].name, branches[i].edit)) return false;
    return ic_split_git("git rev-parse base > ../base.sha");
}

struct ic_del_case {
    const char *name;
    bool exact;
    bool break_grep;   /* make `git grep` fail while `git diff` still works */
    const char *path;  /* the deleted script the case probes */
};

static const struct ic_del_case ic_del_cases[] = {
    {"unnamed", true, false, "tools/scripts/gone.sh"},
    {"named_mk", false, false, "tools/scripts/named_mk.sh"},
    {"named_c", true, false, "tools/scripts/named_c.sh"},
    {"named_doc", false, false, "tools/scripts/named_doc.sh"},
    {"named_line", true, false, "tools/scripts/named_line.sh"},
    {"named_live", false, false, "tools/scripts/named_live.sh"},
    {"named_hash", true, false, "tools/scripts/named_hash.sh"},
    {"named_head", false, false, "tools/scripts/named_head.sh"},
    {"named_cont", false, false, "tools/scripts/named_cont.sh"},
    {"named_mkcont", true, false, "tools/scripts/named_mkcont.sh"},
    {"named_open", false, false, "tools/scripts/named_open.sh"},
    {"mixed", false, false, "tools/scripts/gone.sh"},
    {"dot_c", false, false, "core/a/lonely.c"},
    {"dot_h", false, false, "core/a/lonely.h"},
    {"dot_def", false, false, "core/a/lonely.def"},
    {"dot_txt", false, false, "docs/lonely.txt"},
    {"gitfail", false, true, "tools/scripts/gone.sh"},
};

static bool ic_del_read_sha(const char *name, char *sha, size_t size)
{
    char rel[2304];
    if (snprintf(rel, sizeof(rel), "%s/%s.sha", ic_split_dir(), name) >=
        (int)sizeof(rel))
        return false;
    FILE *f = fopen(rel, "r");
    bool ok = f && fgets(sha, (int)size, f);
    if (f) fclose(f);
    sha[strcspn(sha, "\n")] = '\0';
    return ok;
}

static bool ic_del_check(const struct ic_del_case *c,
                         const struct zcl_dev_proof_changed_set *set,
                         bool universal, uint32_t selected,
                         const char *selector, const char *reason)
{
    if (!reason || universal != !c->exact) return false;
    if (!c->exact)
        return set->structural_path &&
               strcmp(reason, "changed-input-structure") == 0;
    bool kept = false;
    for (size_t i = 0; i < set->count; i++)
        kept = kept || strcmp(set->files[i], c->path) == 0;
    return !set->structural_path && set->deleted_count == 1 && kept &&
           set->deleted_path &&
           strcmp(set->deleted_path, c->path) == 0 &&
           strcmp(reason, "deleted-script-closure") == 0 &&
           (size_t)selected < zcl_test_group_catalog_count() &&
           strstr(selector, "make_lint_gates") != NULL;
}

static bool ic_del_run_case(const struct ic_del_case *c, const char *base)
{
    static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                         (ZCL_TEST_GROUP_FULL_MAX + 1)];
    char head[65], scratch[2304], why[256] = {0}, gated[PROOF_HOST_GATED_MAX];
    struct zcl_dev_proof_changed_set set = {0};
    uint32_t selected = 0;
    bool universal = false;
    if (!ic_del_read_sha(c->name, head, sizeof(head)) ||
        snprintf(scratch, sizeof(scratch), "%s/%s.cap", ic_split_dir(),
                 c->name) >= (int)sizeof(scratch) ||
        (c->break_grep && !ic_split_git("git config grep.threads bogus")))
        return false;
    bool got = zcl_dev_proof_changed_set_capture(ic_split_repo(), base, head,
                                                 scratch, NULL, &set, why,
                                                 sizeof(why));
    if (c->break_grep) (void)ic_split_git("git config --unset grep.threads");
    memset(selector, 0, sizeof(selector));
    if (!got || !zcl_dev_proof_test_changed_set_selector(
            &set, IC_FIX_HOST_FULL, selector, sizeof(selector), &selected,
            &universal, gated, sizeof(gated)))
        return false;
    const char *reason = zcl_dev_proof_test_changed_set_reason(&set);
    printf("invariant=deleted_script case=%s rows=%zu structural=%zu "
           "deleted=%zu universal=%d selected=%u reason=%s\n", c->name,
           set.count, set.structural_count, set.deleted_count,
           universal ? 1 : 0, (unsigned)selected, reason ? reason : "-");
    bool ok = ic_del_check(c, &set, universal, selected, selector, reason);
    zcl_dev_proof_changed_set_release(&set);
    return ok;
}

static int test_ic_changed_set_deleted_script_closure(void)
{
    int failures = 0;
    static char saved[4096];
    bool was_set = ic_host_fixture_save(saved, sizeof(saved));
    TEST("proof changed set: a deleted script nothing names stays exact") {
        ASSERT(ic_del_fixture_build());
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        char base[65];
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        ASSERT(ic_del_read_sha("base", base, sizeof(base)));
        bool bad_case = false;
        for (size_t i = 0; i < sizeof ic_del_cases / sizeof ic_del_cases[0]; i++)
            bad_case = !ic_del_run_case(&ic_del_cases[i], base) || bad_case;
        ASSERT(!bad_case);
        PASS();
    } _test_next:;
    ic_split_fixture_cleanup();
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    ic_host_fixture_restore(saved, was_set);
    return failures;
}

/* `dev proof select` / `make agent-verify ONLY=@changed`: a lane verify runs
 * the proof worker's own selection for base..local. Pinned here: a structural
 * range selects the proof's universal set under the proof's own reason, and a
 * range whose plan this tree cannot close never narrows -- it selects the same
 * universal set and says why. */
static int test_ic_proof_select_timing_wire(void)
{
    int failures = 0;
    TEST("proof select: native timing object preserves numbers and unavailable phases") {
        struct zcl_dev_proof_range_selection s = {
            .changed_set_us = 0, .path_plan_us = 12, .closure_us = -1, .groups_us = 34};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_select.v1");
        zcl_dev_proof_select_test_timings(&reply, &s);
        const struct json_value *timing = json_get(&reply.data, "timing_us");
        const struct json_value *capture = json_get(timing, "changed_set");
        const struct json_value *plan = json_get(timing, "path_plan");
        const struct json_value *closure = json_get(timing, "closure");
        const struct json_value *groups = json_get(timing, "groups");
        ASSERT(timing && timing->type == JSON_OBJ && json_size(timing) == 4);
        ASSERT(capture && capture->type == JSON_INT && json_get_int(capture) == 0);
        ASSERT(plan && plan->type == JSON_INT && json_get_int(plan) == 12);
        ASSERT(closure && closure->type == JSON_NULL);
        ASSERT(groups && groups->type == JSON_INT && json_get_int(groups) == 34);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_select_timing_budget(void)
{
    int failures = 0;
    static char groups[63801], detail[101], gated[101], wire[65537];
    TEST("proof select: near-cap native reply retains the timing object") {
        memset(groups, 'g', sizeof(groups) - 1);
        memset(detail, 'd', sizeof(detail) - 1);
        memset(gated, 'h', sizeof(gated) - 1);
        const struct zcl_command_registry *registry = zcl_command_catalog();
        const struct zcl_command_spec *spec = zcl_command_registry_find(registry, "dev.proof.select", NULL);
        ASSERT(spec != NULL && spec->budget_bytes == 65536);
        ASSERT(zcl_dev_proof_select_reply_fits(strlen(groups) + strlen(detail) + strlen(gated), 65536));
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_select.v1");
        ASSERT(json_push_kv_str(&reply.data, "base", "0123456789012345678901234567890123456789"));
        ASSERT(json_push_kv_str(&reply.data, "local_commit", "0123456789012345678901234567890123456789"));
        ASSERT(json_push_kv_int(&reply.data, "files", 1));
        ASSERT(json_push_kv_str(&reply.data, "selector", "exact"));
        ASSERT(json_push_kv_str(&reply.data, "reason", "impact-plan"));
        ASSERT(json_push_kv_str(&reply.data, "detail", detail));
        ASSERT(json_push_kv_int(&reply.data, "groups_selected", 1));
        ASSERT(json_push_kv_str(&reply.data, "host_gated", gated));
        ASSERT(json_push_kv_str(&reply.data, "groups", groups));
        struct zcl_dev_proof_range_selection s = {
            .changed_set_us = INT64_MAX, .path_plan_us = INT64_MAX,
            .closure_us = INT64_MAX, .groups_us = INT64_MAX};
        zcl_dev_proof_select_test_timings(&reply, &s);
        struct zcl_command_budget_fixture fixture = {.budget_bytes = 65536};
        size_t n = zcl_command_registry_test_reply_wire_fixture(registry, spec, &reply, &fixture,
                                                                 wire, sizeof(wire));
        ASSERT(n > 0 && n <= 65536);
        struct json_value doc;
        json_init(&doc);
        ASSERT(json_read(&doc, wire, n));
        const struct json_value *data = json_get(&doc, "data");
        ASSERT(json_get_str(json_get(data, "groups")) &&
               strcmp(json_get_str(json_get(data, "groups")), groups) == 0);
        const struct json_value *timings = json_get(data, "timing_us");
        ASSERT(timings && json_size(timings) == 4);
        ASSERT(json_get_int(json_get(timings, "closure")) == INT64_MAX);
        printf("proof_select near-cap wire bytes=%zu selector bytes=64000\n", n);
        json_free(&doc);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_select_range_matches_proof_selector(void)
{
    int failures = 0;
    static char ic_fixture_saved[4096];
    bool ic_fixture_was_set =
        ic_host_fixture_save(ic_fixture_saved, sizeof(ic_fixture_saved));
    TEST("proof select: lane range selection equals the proof selector") {
        ASSERT(ic_changed_fixture_build());
        ic_host_fixture_env(true);
        char base[65], one[65], two[65], add_h[65];
        ASSERT(ic_read_sha("base.sha", base));
        ASSERT(ic_read_sha("one.sha", one));
        ASSERT(ic_read_sha("two.sha", two));
        ASSERT(ic_read_sha("add_h.sha", add_h));
        size_t cap = zcl_dev_proof_select_groups_capacity();
        ASSERT(cap > 0);
        char *proof = calloc(cap, 1);
        char *lane = calloc(cap, 1);
        ASSERT(proof && lane);
        /* The proof's answer for the added header, straight from its seam. */
        struct zcl_dev_proof_changed_set set = {0};
        char why[256] = {0};
        char scratch[PATH_MAX];
        ASSERT(ic_changed_path("proof-seam.txt", scratch, sizeof(scratch)));
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        ASSERT(zcl_dev_proof_changed_set_capture(
            ic_changed_repo(), two, add_h, scratch, NULL, &set, why,
            sizeof(why)));
        ASSERT(set.structural_path != NULL);
        uint32_t proof_count = 0;
        bool proof_universal = false;
        char gated[PROOF_HOST_GATED_MAX];
        ASSERT(zcl_dev_proof_test_changed_set_selector(
            &set, ic_changed_repo(), proof, cap, &proof_count,
            &proof_universal, gated, sizeof(gated)));
        zcl_dev_proof_changed_set_release(&set);
        ASSERT(proof_universal && proof_count > 2);

        struct zcl_dev_proof_range_selection sel = {
            .groups = lane, .groups_size = cap};
        bool selected_ok = zcl_dev_proof_select_range(
            ic_changed_repo(), two, add_h, &sel, why, sizeof(why));
        if (!selected_ok)
            printf("invariant=proof_select refused why=%s\n", why);
        ASSERT(selected_ok);
        ASSERT(sel.changed_set_us >= 0 && sel.path_plan_us >= 0 &&
               sel.closure_us >= 0 && sel.groups_us >= 0);
        printf("invariant=proof_select case=structural universal=%d "
               "selected=%u proof=%u reason=%s\n", sel.universal ? 1 : 0,
               (unsigned)sel.count, (unsigned)proof_count, sel.reason);
        ASSERT(sel.universal);
        ASSERT(strcmp(sel.reason, "changed-input-structure") == 0);
        ASSERT(sel.count == proof_count);
        ASSERT(strcmp(lane, proof) == 0);
        ASSERT(strcmp(sel.gated, gated) == 0);
        ASSERT(sel.files == 1);
        /* The detail names the row that widened it and how it changed. */
        ASSERT(strstr(sel.detail, "kind=A") != NULL);
        ASSERT(strstr(sel.detail, "path=optional.h") != NULL);
        char tiny[1];
        struct zcl_dev_proof_range_selection short_sel = {
            .groups = tiny, .groups_size = sizeof(tiny)};
        ASSERT(!zcl_dev_proof_select_range(ic_changed_repo(), two, add_h,
                                           &short_sel, why, sizeof(why)));
        ASSERT(strcmp(why, "test_selection_invalid_or_truncated") == 0);

        /* Content-only range in a tree with no code index: the plan cannot
         * close, so the selection is the universal set, never a narrow one. */
        memset(lane, 0, cap);
        struct zcl_dev_proof_range_selection open_sel = {
            .groups = lane, .groups_size = cap};
        ASSERT(zcl_dev_proof_select_range(ic_changed_repo(), base, one,
                                          &open_sel, why, sizeof(why)));
        printf("invariant=proof_select case=unclosed universal=%d "
               "selected=%u reason=%s\n", open_sel.universal ? 1 : 0,
               (unsigned)open_sel.count, open_sel.reason);
        ASSERT(open_sel.universal);
        ASSERT(strcmp(open_sel.reason, "plan-not-closed") == 0);
        ASSERT(open_sel.count == proof_count);
        ASSERT(strcmp(lane, proof) == 0);
        /* The universal reply must fit the declared leaf budget; shrink the
         * budget below it and the handler's check refuses, so a reply the
         * registry would cut to a bare envelope never reaches agent-verify
         * as a half answer. */
        size_t universal_len = strlen(lane) + strlen(open_sel.gated);
        printf("invariant=proof_select_budget universal_bytes=%zu\n",
               universal_len);
        ASSERT(universal_len > 4096);
        ASSERT(zcl_dev_proof_select_reply_fits(universal_len, 65536));
        ASSERT(zcl_dev_proof_select_reply_fits(universal_len, 0));
        ASSERT(!zcl_dev_proof_select_reply_fits(universal_len, 4096));
        ASSERT(!zcl_dev_proof_select_reply_fits(universal_len, universal_len));
        ASSERT(!zcl_dev_proof_select_reply_fits(65536, 65536));

        /* A range that is not an ancestor pair refuses, never guesses. */
        memset(lane, 0, cap);
        struct zcl_dev_proof_range_selection bad = {
            .groups = lane, .groups_size = cap};
        ASSERT(!zcl_dev_proof_select_range(ic_changed_repo(), add_h, base, &bad,
                                           why, sizeof(why)));
        free(proof);
        free(lane);
        PASS();
    } _test_next:;
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
    return failures;
}

/* `dev proof select --route-only` / `agent-verify ONLY=@route`: the union of
 * the shared-rule route groups of the changed paths, no closure, never
 * universal. One engine file selects exactly its routed groups; an added
 * (structural) path that the full selector widens to universal stays narrow;
 * a path with no route is counted, not widened. */
static int test_ic_proof_select_route_only(void)
{
    int failures = 0;
    static char ic_fixture_saved[4096];
    bool ic_fixture_was_set =
        ic_host_fixture_save(ic_fixture_saved, sizeof(ic_fixture_saved));
    TEST("proof select: route-only selects the routed groups, never universal") {
        ASSERT(ic_changed_fixture_build());
        ic_host_fixture_env(true);
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        char base[65], root0[65], one[65], tip[65], mod[65];
        ASSERT(ic_read_sha("rename_known.sha", base));
        ASSERT(ic_read_sha("base.sha", root0));
        ASSERT(ic_read_sha("one.sha", one));
        ASSERT(ic_changed_git_step(
            "mkdir -p engine/composition; "
            "echo x > engine/composition/goals.def; git add -A; "
            "git commit -qm goals; "
            "git rev-parse HEAD > ../goals_add.sha; "
            "echo y > engine/composition/goals.def; git add -A; "
            "git commit -qm goals2; git rev-parse HEAD > ../goals_mod.sha"));
        ASSERT(ic_read_sha("goals_add.sha", tip));
        ASSERT(ic_read_sha("goals_mod.sha", mod));
        size_t cap = zcl_dev_proof_select_groups_capacity();
        char *lane = calloc(cap, 1);
        ASSERT(lane);
        char why[256] = {0};

        /* One modified engine file: exactly the groups its rule routes to. */
        struct zcl_dev_proof_range_selection sel = {
            .groups = lane, .groups_size = cap, .route_only = true};
        bool route_ok = zcl_dev_proof_select_range(
            ic_changed_repo(), tip, mod, &sel, why, sizeof(why));
        if (!route_ok) printf("invariant=proof_select route refused why=%s\n", why);
        ASSERT(route_ok);
        ASSERT(sel.changed_set_us >= 0 && sel.path_plan_us >= 0 &&
               sel.closure_us == -1 && sel.groups_us >= 0);
        const char *files[] = {"engine/composition/goals.def"};
        struct zcl_devloop_plan *plan = calloc(1, sizeof(*plan));
        ASSERT(plan && zcl_devloop_plan_files(files, 1, plan));
        char want[65536], gated[PROOF_HOST_GATED_MAX];
        uint32_t want_count = 0;
        ASSERT(zcl_dev_proof_test_build_test_selector(
            plan, ic_changed_repo(), want, sizeof(want), &want_count, gated,
            sizeof(gated)));
        free(plan);
        printf("invariant=proof_select case=route universal=%d selected=%u "
               "unrouted=%u reason=%s\n", sel.universal ? 1 : 0,
               (unsigned)sel.count, (unsigned)sel.unrouted, sel.reason);
        ASSERT(!sel.universal);
        ASSERT(strcmp(sel.reason, "route-only") == 0);
        ASSERT(sel.files == 1 && sel.unrouted == 0);
        ASSERT(sel.count > 0 && sel.count == want_count);
        ASSERT(strcmp(lane, want) == 0);
        ASSERT(strstr(lane, "fleet_goals") != NULL);
        ASSERT(zcl_dev_proof_select_reply_fits(strlen(lane), 65536));

        /* An added path widens the full selector to universal; the route
         * screen of the same range stays on the routed groups. */
        memset(lane, 0, cap);
        struct zcl_dev_proof_range_selection full = {
            .groups = lane, .groups_size = cap};
        ASSERT(zcl_dev_proof_select_range(ic_changed_repo(), base, tip, &full,
                                          why, sizeof(why)));
        ASSERT(full.universal);
        memset(lane, 0, cap);
        struct zcl_dev_proof_range_selection narrow = {
            .groups = lane, .groups_size = cap, .route_only = true};
        ASSERT(zcl_dev_proof_select_range(ic_changed_repo(), base, tip, &narrow,
                                          why, sizeof(why)));
        ASSERT(!narrow.universal);
        ASSERT(narrow.count < full.count);
        ASSERT(strstr(lane, "fleet_goals") != NULL);

        /* Paths with no route are counted and named, never widened. */
        memset(lane, 0, cap);
        struct zcl_dev_proof_range_selection none = {
            .groups = lane, .groups_size = cap, .route_only = true};
        ASSERT(zcl_dev_proof_select_range(ic_changed_repo(), root0, one, &none,
                                          why, sizeof(why)));
        printf("invariant=proof_select case=route_unrouted universal=%d "
               "files=%zu selected=%u unrouted=%u detail=%.40s\n",
               none.universal ? 1 : 0, none.files, (unsigned)none.count,
               (unsigned)none.unrouted, none.detail);
        ASSERT(!none.universal);
        ASSERT(none.files == 1000 && none.unrouted == 1000);
        ASSERT(none.count == 0 && lane[0] == '\0');
        ASSERT(strncmp(none.detail, "unrouted=1000 first=", 20) == 0);
        free(lane);
        PASS();
    } _test_next:;
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
    return failures;
}

/* dev_proof's own worker never captures the changed set against the shared
 * landing worktree: it captures against `generation`, the private
 * `git worktree add --detach` copy generation_prepare() already pinned to
 * exactly `local`, so a concurrent `dev land step` rebasing the shared
 * worktree cannot TOCTOU the capture. This proves the half of that contract
 * this seam owns: a repo_root that is a real git worktree sharing another
 * checkout's object database (not the checkout itself) still resolves
 * `base` and `local` and captures the exact changed set. */
static int test_ic_changed_set_reads_a_private_generation_worktree(void)
{
    int failures = 0;
    TEST("impact composition: changed-set capture reads a private "
        "generation worktree sharing another checkout's object database") {
        ASSERT(ic_changed_fixture_build());
        char base[65], one[65];
        ASSERT(ic_read_sha("base.sha", base));
        ASSERT(ic_read_sha("one.sha", one));
        char generation[640];
        ASSERT(ic_changed_path("generation", generation, sizeof(generation)));

        /* Exactly what generation_prepare() does to produce `generation`:
         * a detached worktree of the submitting checkout, pinned to the
         * proof's `local`. Its .git file points back at IC_CHANGED_REPO's
         * gitdir rather than duplicating the object store. */
        char cmd[3000];
        ASSERT((size_t)snprintf(
            cmd, sizeof(cmd),
            "git -C '%s' worktree add --quiet --detach '%s' %s >/dev/null 2>&1",
            ic_changed_repo(), generation, one) < sizeof(cmd));
        ASSERT(system(cmd) == 0);

        char capture[640], record[640];
        ASSERT(ic_changed_path("capture_gen.txt", capture, sizeof(capture)));
        ASSERT(ic_changed_path("changed_gen", record, sizeof(record)));
        struct zcl_dev_proof_changed_set set = {0};
        char why[256] = {0};
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        /* The point under test: repo_root is the WORKTREE COPY, never
         * IC_CHANGED_REPO itself. `base` still resolves through the
         * shared object database this worktree was added from. */
        bool captured = zcl_dev_proof_changed_set_capture(
            generation, base, one, capture, record, &set, why, sizeof(why));
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(captured);
        ASSERT(set.count == 1000);
        ASSERT(set.files != NULL && set.bytes != NULL);
        for (size_t i = 0; i < set.count; i++)
            ASSERT(set.files[i] && set.files[i][0] && set.files[i][0] != '/');
        zcl_dev_proof_changed_set_release(&set);

        char rmcmd[3000];
        ASSERT((size_t)snprintf(rmcmd, sizeof(rmcmd),
                                "git -C '%s' worktree remove --force '%s' >/dev/null 2>&1",
                                ic_changed_repo(), generation) < sizeof(rmcmd));
         TEST_DISCARD(system(rmcmd));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_changed_set_refuses_above_its_ceiling(void)
{
    int failures = 0;
    TEST("impact composition: an over-ceiling changed set refuses with its count") {
        ASSERT(ic_changed_fixture_build());
        char base[65], two[65];
        ASSERT(ic_read_sha("base.sha", base));
        ASSERT(ic_read_sha("two.sha", two));
        char capture[640], record[640];
        ASSERT(ic_changed_path("capture.txt", capture, sizeof(capture)));
        ASSERT(ic_changed_path("over", record, sizeof(record)));

        struct zcl_dev_proof_changed_set set = {0};
        char why[256] = {0};
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        /* 4097 changed paths is exactly one past ZCL_DEVLOOP_MAX_FILES. */
        bool captured = zcl_dev_proof_changed_set_capture(
            ic_changed_repo(), base, two, capture, record, &set, why,
            sizeof(why));
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(!captured);
        ASSERT(set.count == 0 && set.files == NULL && set.bytes == NULL);
        ASSERT(strstr(why, "changed_set_invalid_or_truncated") != NULL);
        /* The refusal names the observed count — silence here is the defect
         * this case exists for. */
        ASSERT(strstr(why, "files=4097") != NULL);
        ASSERT(strstr(why, "max=4096") != NULL);
        /* A refused capture publishes no record. */
        FILE *f = fopen(record, "r");
        ASSERT(f == NULL);

        /* The plan path refuses the same set for the same reason. */
        const char **oversize = zcl_calloc((size_t)ZCL_DEVLOOP_MAX_FILES + 1,
                                           sizeof(*oversize), "ic oversize");
        ASSERT(oversize != NULL);
        for (size_t i = 0; i <= (size_t)ZCL_DEVLOOP_MAX_FILES; i++)
            oversize[i] = "tools/dev/devloop.c";
        struct zcl_devloop_plan plan;
        bool planned = zcl_devloop_plan_files(
            oversize, (size_t)ZCL_DEVLOOP_MAX_FILES + 1, &plan);
        free((void *)oversize);
        ASSERT(!planned);
        ic_changed_fixture_cleanup();
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_watch_input(const char *path)
{
    return zcl_devloop_watch_input(path, zcl_devloop_path_is_relevant(path));
}

static int test_ic_watch_burst(void)
{
    int failures = 0;
    TEST("watch: atomic rename destinations survive editor noise and broad inputs fence reflex") {
        const char *burst[] = {"tools/.a.c.swp", "tools/a.c.tmp", "tools/a.c~",
                               "tools/a.c", "tools/parser.tmp.c", "tools/b.c"};
        const char *files[6];
        size_t count = 0;
        for (size_t i = 0; i < 6; i++)
            if (ic_watch_input(burst[i])) files[count++] = burst[i];
        ASSERT_EQ(count, 3);
        ASSERT(files[0] == burst[3] && files[1] == burst[4] && files[2] == burst[5]);
        ASSERT(zcl_devloop_watch_epoch_all_c(files, count));
        const char *broad[] = {"core/math/a.c", "unknown.h", "input.inc",
                               "build.cfg", "Makefile", "tools/rules.mk"};
        for (size_t i = 0; i < 6; i++) {
            files[count] = broad[i];
            ASSERT(ic_watch_input(files[count]));
            ASSERT(!zcl_devloop_watch_epoch_all_c(files, count + 1));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_watch_source_paths(void)
{
    int failures = 0;
    TEST("watch: fixture sources survive and ambiguous paths block reflex") {
        const char *files[] = {"tools/_fixture.c", "tools/_fixture.h"};
        ASSERT(ic_watch_input(files[0]));
        ASSERT(ic_watch_input(files[1]));
        ASSERT(zcl_devloop_watch_epoch_all_c(files, 1));
        ASSERT(!zcl_devloop_watch_epoch_all_c(files, 2));
        const char *unsafe[] = {
            "./core/math/a.c", "dir/../core/math/a.c", "/core/math/a.c",
            "../core/math/a.c", "dir//a.c", "dir/./a.c", "core\\math\\a.c",
            "C:/core/math/a.c"
        };
        for (size_t i = 0; i < sizeof(unsafe) / sizeof(unsafe[0]); i++) {
            files[1] = unsafe[i];
            ASSERT(!zcl_devloop_watch_epoch_all_c(files, 2));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_watch_generations(void)
{
    int failures = 0;
    char root[4096] = {0};
    TEST("watch: late save suppresses restart PASS, proof publication and scheduling") {
        ASSERT(!zcl_devloop_watch_result_current(0, 0, false));
        ASSERT(!zcl_devloop_watch_result_current(7, 7, true));
        ASSERT(!zcl_devloop_watch_result_current(7, 8, false));
        ASSERT(zcl_devloop_watch_result_current(8, 8, false));
#if !defined(_WIN32)
        test_make_tmpdir(root, sizeof(root), "impact_composition", "watch_generations");
        ASSERT(ic_write(root, "a.c", "int a;\n"));
        ASSERT(ic_write(root, "b.h", "extern int a;\n"));
        ASSERT(zcl_devloop_watch_generation_selftest(root));
#endif
        PASS();
    } _test_next:;
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}

static int test_ic_watch_latency(void)
{
    int failures = 0;
    TEST("watch: fixed warm classification workload") {
        const char *paths[] = {"tools/dev/example.c", "core/math/a.c",
                               "tools/dev/a.h", "tools/dev/.example.c.swp"};
        unsigned eligible = 0;
        for (unsigned pass = 0; pass < 2; pass++) {
            int64_t start = platform_time_monotonic_us();
            eligible = 0;
            for (unsigned i = 0; i < 100000; i++) {
                const char *path = paths[i % 4];
                if (ic_watch_input(path) && zcl_devloop_watch_epoch_all_c(&path, 1))
                    eligible++;
            }
            int64_t elapsed = platform_time_monotonic_us() - start;
            ASSERT_EQ(eligible, 25000);
            if (pass)
                printf("watch classification: 100000 edits, %.2f ns/edit\n",
                       (double)elapsed / 100.0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_watch_overlay_keeps_its_own_ceiling(void)
{
    int failures = 0;
    TEST("impact composition: the watcher overlay keeps a ceiling of its own") {
        /* The two ceilings are deliberately different names with different
         * numbers: the proof/plan set is heap-resident and large, the inotify
         * overlay stays resident in the watcher frame and small, collapsing to
         * a full rebuild rather than dropping paths. Collapsing them back into
         * one number is what this case refuses. */
        ASSERT(ZCL_DEVLOOP_MAX_FILES == 4096);
        ASSERT(ZCL_DEVLOOP_WATCH_MAX_FILES == 256);
        ASSERT(ZCL_DEVLOOP_WATCH_MAX_FILES < ZCL_DEVLOOP_MAX_FILES);
        /* The overlay table must stay small enough to live in a frame. */
        ASSERT((size_t)ZCL_DEVLOOP_WATCH_MAX_FILES *
                   (size_t)ZCL_DEVLOOP_PATH_MAX <= 512u * 1024u);
        PASS();
    } _test_next:;
    return failures;
}

/* ── proof generation warm start ──────────────────────────────────────
 *
 * Fresh proof generations compile every translation unit because git
 * stamps every source with the checkout time. The warm start seeds the
 * new generation's build tree from the newest complete generation for
 * the same root (hard links for immutable object and depfile outputs, a
 * copy for the small executed wrapper, nothing else) and repairs make's
 * timestamp graph so exactly the changed set rebuilds. Every fixture
 * below is a self-contained tree under test-tmp/; nothing here runs a
 * real build. */

static bool pw_read_all(const char *path, char *out, size_t out_size,
                        size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    size_t n = 0;
    int c;
    if (!f || !out || out_size == 0) {
        if (f) fclose(f);
        return false;
    }
    while ((c = fgetc(f)) != EOF) {
        if (n + 1 >= out_size) {
            fclose(f);
            return false;
        }
        out[n++] = (char)c;
    }
    if (ferror(f)) {
        fclose(f);
        return false;
    }
    fclose(f);
    out[n] = 0;
    if (len_out) *len_out = n;
    return true;
}

static bool pw_stat_ino(const char *path, unsigned long long *ino_out)
{
    struct stat st;
    if (!path || stat(path, &st) != 0) return false;
    if (ino_out) *ino_out = (unsigned long long)st.st_ino;
    return true;
}

#if !defined(_WIN32)
static long long pw_mtime_ns(const char *path, bool *ok_out)
{
    struct stat st;
    long long ns = 0;
    bool ok = path && stat(path, &st) == 0;
    if (ok) {
#if defined(__APPLE__)
        ns = (long long)st.st_mtimespec.tv_sec * 1000000000LL +
             (long long)st.st_mtimespec.tv_nsec;
#else
        ns = (long long)st.st_mtim.tv_sec * 1000000000LL +
             (long long)st.st_mtim.tv_nsec;
#endif
    }
    if (ok_out) *ok_out = ok;
    return ns;
}
#endif

static int test_pw_tag_names_pool_entries(void)
{
    int failures = 0;
    TEST("proof warm start: tag predicate admits only generation tags") {
#if defined(_WIN32)
        ASSERT(true);
#else
        ASSERT(zcl_dev_proof_warm_tag("0b1953e6da8f5d4cbfd25564f3c02f7e"));
        ASSERT(zcl_dev_proof_warm_tag("00000000000000000000000000000000"));
        ASSERT(!zcl_dev_proof_warm_tag(NULL));
        ASSERT(!zcl_dev_proof_warm_tag(""));
        ASSERT(!zcl_dev_proof_warm_tag("0b1953e6da8f5d4cbfd25564f3c02f7"));
        ASSERT(!zcl_dev_proof_warm_tag(
            "0b1953e6da8f5d4cbfd25564f3c02f7e00"));
        ASSERT(!zcl_dev_proof_warm_tag("0B1953E6DA8F5DCBFD25564F3C02F7E"));
        ASSERT(!zcl_dev_proof_warm_tag("0b1953e6da8f5d4cbfd25564f3c02f7g"));
        ASSERT(!zcl_dev_proof_warm_tag("requests"));
        ASSERT(!zcl_dev_proof_warm_tag("../escape"));
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_classify_link_copy_skip(void)
{
    int failures = 0;
    TEST("proof warm start: classifier links outputs, copies wrapper") {
#if defined(_WIN32)
        ASSERT(true);
#else
        ASSERT(zcl_dev_proof_warm_classify("obj/epochs/e/a.o", true) ==
               ZCL_DEV_PROOF_WARM_LINK);
        ASSERT(zcl_dev_proof_warm_classify("obj/epochs/e/a.d", true) ==
               ZCL_DEV_PROOF_WARM_LINK);
        ASSERT(zcl_dev_proof_warm_classify("bin/zcc", true) ==
               ZCL_DEV_PROOF_WARM_COPY);
        /* A dependency room is graded by the hardlink-isolation gate, which
         * requires an independent inode for every regular file in it. The
         * two rollback fixture dependency files are exactly what a warm
         * proof used to link there, and exactly what that gate refused. */
        ASSERT(zcl_dev_proof_warm_classify("hotswap/zcl_rollback_fixture_a.d",
                                           true) == ZCL_DEV_PROOF_WARM_COPY);
        ASSERT(zcl_dev_proof_warm_classify("hotswap/zcl_rollback_fixture_b.d",
                                           true) == ZCL_DEV_PROOF_WARM_COPY);
        ASSERT(zcl_dev_proof_warm_classify("hotswap/x.o", true) ==
               ZCL_DEV_PROOF_WARM_COPY);
        ASSERT(zcl_dev_proof_warm_classify("githooks/hook.o", true) ==
               ZCL_DEV_PROOF_WARM_COPY);
        /* A room admits nothing the suffix rule would not have seeded, and
         * a name that merely starts with a room's is a different directory. */
        ASSERT(zcl_dev_proof_warm_classify("hotswap/fixture.so", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify("hotswaps/x.o", true) ==
               ZCL_DEV_PROOF_WARM_LINK);
        ASSERT(!zcl_dependency_build_room_path("hotswap"));
        ASSERT(!zcl_dependency_build_room_path("hotswap/"));
        ASSERT(!zcl_dependency_build_room_path(""));
        ASSERT(!zcl_dependency_build_room_path(NULL));
        ASSERT(zcl_dependency_build_room_path("hotswap/a.d"));
        ASSERT(zcl_dependency_build_room_path("githooks/pre-push"));
        /* Executed binaries are copied, never linked: the copy owns its
         * inode in the new generation, so a relink there replaces the
         * copy and can never reach the donor's bytes. Seeded under the
         * donor's sealed build identity and retimed like any other seed,
         * they let a warm proof skip the prefork bundle's standalone-tool
         * compile+links while make still rebuilds what the candidate
         * actually changed. */
        ASSERT(zcl_dev_proof_warm_classify("bin/z23-dev", true) ==
               ZCL_DEV_PROOF_WARM_COPY);
        ASSERT(zcl_dev_proof_warm_classify("bin/gen_templates", true) ==
               ZCL_DEV_PROOF_WARM_COPY);
        ASSERT(zcl_dev_proof_warm_classify("bin/c3-mutex-probe.so", true) ==
               ZCL_DEV_PROOF_WARM_COPY);
        /* Rewritten in place or live: never shared across generations. */
        ASSERT(zcl_dev_proof_warm_classify("obj/epochs/e/a.a", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify("obj/epochs/e/.build-session",
                                           true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify("obj/epochs/e/.leases/x", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify("obj/.hidden/x.o", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify(
                   "obj/epochs/e/.stale.compile.9/p.o", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify(".proof-build-complete", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify("obj/epochs/e/a.o", false) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify(NULL, true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
        ASSERT(zcl_dev_proof_warm_classify("", true) ==
               ZCL_DEV_PROOF_WARM_SKIP);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_pick_newest_complete_idle(void)
{
    int failures = 0;
    TEST("proof warm start: donor pick is newest verifiable idle") {
#if defined(_WIN32)
        ASSERT(true);
#else
        struct zcl_dev_proof_warm_candidate none[1];
        memset(none, 0, sizeof(none));
        ASSERT(zcl_dev_proof_warm_pick(NULL, 0) < 0);
        ASSERT(zcl_dev_proof_warm_pick(none, 0) < 0);
        struct zcl_dev_proof_warm_candidate two[2];
        memset(two, 0, sizeof(two));
        two[0].completed = 100;
        two[0].touched = 100;
        two[0].head_ok = true;
        two[1].completed = 200;
        two[1].touched = 50;
        two[1].head_ok = true;
        ASSERT(zcl_dev_proof_warm_pick(two, 2) == 1);
        /* A live newest loses to an older idle generation. */
        two[1].live = true;
        ASSERT(zcl_dev_proof_warm_pick(two, 2) == 0);
        two[1].live = false;
        /* A moved checkout cannot donate even when newest. */
        two[1].head_ok = false;
        ASSERT(zcl_dev_proof_warm_pick(two, 2) == 0);
        two[1].head_ok = true;
        two[0].live = true;
        two[1].live = true;
        ASSERT(zcl_dev_proof_warm_pick(two, 2) < 0);
        two[0].live = false;
        two[1].live = false;
        /* Completion beats recency; recency breaks completion ties;
         * full ties keep the earlier candidate. */
        two[0].completed = 200;
        two[0].touched = 300;
        two[1].completed = 200;
        two[1].touched = 50;
        ASSERT(zcl_dev_proof_warm_pick(two, 2) == 0);
        two[0].touched = 50;
        ASSERT(zcl_dev_proof_warm_pick(two, 2) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_marker_round_trip_and_refusals(void)
{
    int failures = 0;
    TEST("proof warm start: build-complete marker round-trips") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096];
        static const char local[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char base[] =
            "1111111111111111111111111111111111111111";
        test_make_tmpdir(root, sizeof(root), "proof_warm", "marker");
        char gen[4096];
        ASSERT(snprintf(gen, sizeof(gen), "%s/gen", root) > 0);
        ASSERT(ic_write(root, "gen/build/.keep", "marker parent\n"));
        struct zcl_dev_proof_build_identity_v1 identity_a;
        memset(identity_a.compiler, 0xaa, 32);
        memset(identity_a.flags, 0xbb, 32);
        memset(identity_a.environment, 0xdd, 32);
        memset(identity_a.build_graph, 0xcc, 32);
        ASSERT(zcl_dev_proof_warm_marker_write(gen, "/fixtures/proof-warm",
                                               local, base, 1700000000LL,
                                               &identity_a));
        char got_root[4096] = {0}, got_local[65] = {0}, got_base[65] = {0};
        int64_t completed = 0;
        struct zcl_dev_proof_build_identity_v1 got = {0};
        ASSERT(zcl_dev_proof_warm_marker_read(gen, got_root, got_local,
                                              got_base, &completed, &got));
        ASSERT(strcmp(got_root, "/fixtures/proof-warm") == 0);
        ASSERT(strcmp(got_local, local) == 0);
        ASSERT(strcmp(got_base, base) == 0);
        ASSERT(completed == 1700000000LL);
        ASSERT(memcmp(&got, &identity_a, sizeof(got)) == 0);
        /* Refusals: wrong schema, forged commit, missing file. */
        ASSERT(ic_write(root, "gen/build/.proof-build-complete",
                        "bogus-schema\nroot=/x\nlocal=aa\n"));
        ASSERT(!zcl_dev_proof_warm_marker_read(gen, got_root, got_local,
                                               got_base, &completed, &got));
        ASSERT(ic_write(root, "gen/build/.proof-build-complete",
                        "zcl.proof_build_complete.v1\nroot=/fixtures/"
                        "proof-warm\nlocal=zzzz\nbase=111111111111111111111"
                        "11111111111111111111\ncompleted=1700000000\n"));
        ASSERT(!zcl_dev_proof_warm_marker_read(gen, got_root, got_local,
                                               got_base, &completed, &got));
        ASSERT(!zcl_dev_proof_warm_marker_read(NULL, got_root, got_local,
                                               got_base, &completed, &got));
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_generation_pool_sweep(void)
{
    int failures = 0;
    TEST("proof generation pool: a finished generation is swept, an "
        "in-flight one is kept") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], gen_done[4096], gen_live[4096];
        char tag_done[33], tag_live[33], cmd[8192], why[256] = {0};
        memset(tag_done, '1', 32);
        tag_done[32] = 0;
        memset(tag_live, '2', 32);
        tag_live[32] = 0;
        test_make_tmpdir(root, sizeof(root), "proof_pool_sweep", "sweep");
        ASSERT(snprintf(repo, sizeof(repo), "%s/checkout", root) > 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                       "mkdir -p '%s' && cd '%s' && git init -q && "
                       "git -c user.name=t -c user.email=t@t.invalid "
                       "commit --allow-empty -q -m init", repo, repo) > 0);
        ASSERT(system(cmd) == 0);
        ASSERT(snprintf(gen_done, sizeof(gen_done), "%s/.z23p/%s", root,
                       tag_done) > 0);
        ASSERT(snprintf(gen_live, sizeof(gen_live), "%s/.z23p/%s", root,
                       tag_live) > 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                       "git -C '%s' worktree add --detach -q '%s' HEAD",
                       repo, gen_done) > 0);
        ASSERT(system(cmd) == 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                       "git -C '%s' worktree add --detach -q '%s' HEAD",
                       repo, gen_live) > 0);
        ASSERT(system(cmd) == 0);
        /* gen_done looks finished: no warm marker (unmarked, like a
         * generation from a build that never reached the marker write),
         * backdated well past the unmarked-generation grace window.
         * gen_live looks like it is still being worked: its just-created
         * mtime alone keeps it, exactly like an in-flight generation with
         * no marker yet. */
        const struct timespec old_time[2] = {
            { .tv_sec = 1000000000, .tv_nsec = 0 },
            { .tv_sec = 1000000000, .tv_nsec = 0 },
        };
        ASSERT(utimensat(AT_FDCWD, gen_done, old_time, 0) == 0);
        struct stat probe;
        ASSERT(stat(gen_done, &probe) == 0);
        ASSERT(stat(gen_live, &probe) == 0);

        /* The sweep also walks this host's RAM pool. Point it at a
         * private, empty one: the host's own pool holds other checkouts'
         * idle donors and orphans, which the sweep is entitled to reap and
         * count, and which this fixture must neither delete nor count. */
        char ram[4200];
        ASSERT(snprintf(ram, sizeof(ram), "%s/ram", root) > 0);
        ASSERT(mkdir(ram, 0700) == 0);
        ASSERT(setenv("ZCL_RAM_SCRATCH_ROOT", ram, 1) == 0);
        size_t removed = 0;
        uint64_t bytes = 0;
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        bool swept = zcl_dev_proof_generation_pool_sweep(repo, &removed,
                                                         &bytes, why,
                                                         sizeof(why));
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        (void)unsetenv("ZCL_RAM_SCRATCH_ROOT");
        ASSERT(swept);
        ASSERT(removed == 1);
        ASSERT(stat(gen_done, &probe) != 0 && errno == ENOENT);
        ASSERT(stat(gen_live, &probe) == 0);

        /* Refusal contract: an unresolvable root reports a reason, touches
         * nothing (the counters it zeroed on entry stay zero), and never
         * crashes. */
        size_t removed2 = 0;
        uint64_t bytes2 = 0;
        ASSERT(!zcl_dev_proof_generation_pool_sweep(
            "relative-not-absolute", &removed2, &bytes2, why, sizeof(why)));
        ASSERT(why[0] != 0);
        ASSERT(removed2 == 0 && bytes2 == 0);
        ASSERT(stat(gen_live, &probe) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* One detached worktree of `repo` at `<root>/.z23p/<tag>`, or, with a
 * branch name, one checked out on that branch instead. */
static bool ic_retire_generation(const char *root, const char *repo,
                                 const char *tag, const char *branch,
                                 char *out, size_t out_len)
{
    char cmd[12288];
    if (snprintf(out, out_len, "%s/.z23p/%s", root, tag) >= (int)out_len)
        return false;
    int n = branch
        ? snprintf(cmd, sizeof(cmd),
                   "git -C '%s' worktree add -q -b '%s' '%s' HEAD", repo,
                   branch, out)
        : snprintf(cmd, sizeof(cmd),
                   "git -C '%s' worktree add --detach -q '%s' HEAD", repo,
                   out);
    return n > 0 && (size_t)n < sizeof(cmd) && system(cmd) == 0;
}
#endif

static int test_pw_generation_retire_passed(void)
{
    int failures = 0;
    TEST("proof generation pool: a PASS or a final refusal retires its "
         "generation, an interrupted run keeps it, and only a detached, "
         "tracked-clean one that cannot donate is removed") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], cmd[8192], outcome[64];
        char passed[4096], failed[4096], donor[4096], branch[4096];
        char dirty[4096], locked[4096], interrupted[4096];
        char failed_donor[4096], probe_path[4608];
        test_make_tmpdir(root, sizeof(root), "proof_pool_retire", "retire");
        ASSERT(snprintf(repo, sizeof(repo), "%s/checkout", root) > 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                        "mkdir -p '%s' && cd '%s' && git init -q && "
                        "echo tracked > tracked && git add tracked && "
                        "git -c user.name=t -c user.email=t@t.invalid "
                        "commit -q -m init", repo, repo) > 0);
        ASSERT(system(cmd) == 0);
        ASSERT(ic_retire_generation(root, repo,
                                    "11111111111111111111111111111111",
                                    NULL, passed, sizeof(passed)));
        ASSERT(ic_retire_generation(root, repo,
                                    "22222222222222222222222222222222",
                                    NULL, failed, sizeof(failed)));
        ASSERT(ic_retire_generation(root, repo,
                                    "33333333333333333333333333333333",
                                    NULL, donor, sizeof(donor)));
        ASSERT(ic_retire_generation(root, repo,
                                    "44444444444444444444444444444444",
                                    "parked", branch, sizeof(branch)));
        ASSERT(ic_retire_generation(root, repo,
                                    "55555555555555555555555555555555",
                                    NULL, dirty, sizeof(dirty)));
        ASSERT(ic_retire_generation(root, repo,
                                    "66666666666666666666666666666666",
                                    NULL, locked, sizeof(locked)));
        ASSERT(ic_retire_generation(root, repo,
                                    "77777777777777777777777777777777",
                                    NULL, interrupted, sizeof(interrupted)));
        ASSERT(ic_retire_generation(root, repo,
                                    "88888888888888888888888888888888",
                                    NULL, failed_donor,
                                    sizeof(failed_donor)));
        /* Untracked build output is what every generation holds and never
         * keeps one; an edit to a tracked file always does. */
        ASSERT(ic_write(passed, "build/obj/probe.o", "object\n"));
        ASSERT(ic_write(failed, "build/obj/probe.o", "object\n"));
        ASSERT(ic_write(interrupted, "build/obj/probe.o", "object\n"));
        ASSERT(ic_write(dirty, "tracked", "edited\n"));
        /* A read-only directory a proof test fixture left behind must not
         * stop the delete partway and leak a half-deleted generation. */
        ASSERT(ic_write(locked, "build/fixture/ro/inner", "x\n"));
        ASSERT(snprintf(probe_path, sizeof(probe_path), "%s/build/fixture/ro",
                        locked) > 0);
        ASSERT(chmod(probe_path, 0555) == 0);
        struct stat probe;
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);

        /* A PASS by this uid: the generation can never donate, so it goes
         * now instead of holding the pool for the reaper's idle hour. */
        bool removed = zcl_dev_proof_test_generation_retire(
            repo, passed, ZCL_DEV_PROOF_RETIRE_PASSED, false, outcome,
            sizeof(outcome));
        ASSERT(removed);
        ASSERT_STR_EQ(outcome, "removed");
        ASSERT(stat(passed, &probe) != 0 && errno == ENOENT);

        /* A final refusal: its pair is replayed, never re-proven, so the
         * same clean, detached shape goes too, under its own name. */
        removed = zcl_dev_proof_test_generation_retire(
            repo, failed, ZCL_DEV_PROOF_RETIRE_FAILED, false, outcome,
            sizeof(outcome));
        ASSERT(removed);
        ASSERT_STR_EQ(outcome, "removed_failed");
        ASSERT(stat(failed, &probe) != 0 && errno == ENOENT);

        /* An interrupted run is re-run on the same pair, which reuses this
         * exact tree, so it stays and git is never asked. */
        removed = zcl_dev_proof_test_generation_retire(
            repo, interrupted, ZCL_DEV_PROOF_RETIRE_INTERRUPTED, false,
            outcome, sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_interrupted");
        ASSERT(stat(interrupted, &probe) == 0);

        /* Producer refusal also retains the exact generation for a new
         * attempt, without pretending the candidate was interrupted. */
        removed = zcl_dev_proof_test_generation_retire(
            repo, interrupted, ZCL_DEV_PROOF_RETIRE_NO_VERDICT, false,
            outcome, sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_no_verdict");
        ASSERT(stat(interrupted, &probe) == 0);

        /* A generation that could donate is left to the pool exactly as
         * before, after a PASS and after a final refusal alike. */
        removed = zcl_dev_proof_test_generation_retire(
            repo, donor, ZCL_DEV_PROOF_RETIRE_PASSED, true, outcome,
            sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_donor");
        ASSERT(stat(donor, &probe) == 0);
        removed = zcl_dev_proof_test_generation_retire(
            repo, failed_donor, ZCL_DEV_PROOF_RETIRE_FAILED, true, outcome,
            sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_donor");
        ASSERT(stat(failed_donor, &probe) == 0);

        /* Not detached (someone parked a branch there) or a tracked edit:
         * git does not call it disposable, so it stays, whatever the
         * verdict. */
        removed = zcl_dev_proof_test_generation_retire(
            repo, branch, ZCL_DEV_PROOF_RETIRE_PASSED, false, outcome,
            sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_not_clean");
        ASSERT(stat(branch, &probe) == 0);
        removed = zcl_dev_proof_test_generation_retire(
            repo, branch, ZCL_DEV_PROOF_RETIRE_FAILED, false, outcome,
            sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_not_clean");
        ASSERT(stat(branch, &probe) == 0);
        removed = zcl_dev_proof_test_generation_retire(
            repo, dirty, ZCL_DEV_PROOF_RETIRE_FAILED, false, outcome,
            sizeof(outcome));
        ASSERT(!removed);
        ASSERT_STR_EQ(outcome, "kept_not_clean");
        ASSERT(stat(dirty, &probe) == 0);

        removed = zcl_dev_proof_test_generation_retire(
            repo, locked, ZCL_DEV_PROOF_RETIRE_PASSED, false, outcome,
            sizeof(outcome));
        ASSERT(removed);
        ASSERT_STR_EQ(outcome, "removed");
        ASSERT(stat(locked, &probe) != 0 && errno == ENOENT);

        /* Refusal contract: no root or no generation touches nothing. */
        ASSERT(!zcl_dev_proof_test_generation_retire(
            NULL, interrupted, ZCL_DEV_PROOF_RETIRE_FAILED, false, outcome,
            sizeof(outcome)));
        ASSERT_STR_EQ(outcome, "kept_invalid");
        ASSERT(!zcl_dev_proof_test_generation_retire(
            repo, "", ZCL_DEV_PROOF_RETIRE_FAILED, false, outcome,
            sizeof(outcome)));
        ASSERT_STR_EQ(outcome, "kept_invalid");
        ASSERT(stat(interrupted, &probe) == 0);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* Every proof's test scratch holds more sibling directories than any fixed
 * queue, with read-only fixture directories below them. */
static int test_pw_generation_retire_wide_locked(void)
{
    int failures = 0;
    TEST("proof generation pool: read-only fixture directories below a wide "
         "scratch tree do not stop the retire") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], cmd[8192], outcome[64];
        char wide[4096], rel[128], ro[4608];
        test_make_tmpdir(root, sizeof(root), "proof_pool_retire", "wide");
        ASSERT(snprintf(repo, sizeof(repo), "%s/checkout", root) > 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                        "mkdir -p '%s' && cd '%s' && git init -q && "
                        "echo tracked > tracked && git add tracked && "
                        "git -c user.name=t -c user.email=t@t.invalid "
                        "commit -q -m init", repo, repo) > 0);
        ASSERT(system(cmd) == 0);
        ASSERT(ic_retire_generation(root, repo,
                                    "99999999999999999999999999999999",
                                    NULL, wide, sizeof(wide)));
        for (int i = 0; i < 200; i++) {
            ASSERT(snprintf(rel, sizeof(rel), "test-tmp/case_%03d/lib/ro/leaf",
                            i) > 0);
            ASSERT(ic_write(wide, rel, "x\n"));
            ASSERT(snprintf(ro, sizeof(ro), "%s/test-tmp/case_%03d/lib/ro",
                            wide, i) > 0);
            ASSERT(chmod(ro, 0555) == 0);
        }
        struct stat probe;
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        bool removed = zcl_dev_proof_test_generation_retire(
            repo, wide, ZCL_DEV_PROOF_RETIRE_PASSED, false, outcome,
            sizeof(outcome));
        ASSERT(removed);
        ASSERT_STR_EQ(outcome, "removed");
        ASSERT(stat(wide, &probe) != 0 && errno == ENOENT);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* What an earlier attempt's failed retire leaves: the tree, with a `.git`
 * naming an admin dir git already deleted. */
static int test_pw_generation_checkout_clears_pruned(void)
{
    int failures = 0;
    TEST("proof generation pool: a pair's own leftover whose registration "
         "git deleted is cleared and checked out fresh, and a live "
         "generation is reused untouched") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], cmd[12288], why[128], head[80];
        char stale[4096], live[4096], marker[4608], foreign[4096];
        test_make_tmpdir(root, sizeof(root), "proof_pool_checkout", "stale");
        ASSERT(snprintf(repo, sizeof(repo), "%s/checkout", root) > 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                        "mkdir -p '%s' && cd '%s' && git init -q && "
                        "echo tracked > tracked && git add tracked && "
                        "git -c user.name=t -c user.email=t@t.invalid "
                        "commit -q -m init", repo, repo) > 0);
        ASSERT(system(cmd) == 0);
        ASSERT(snprintf(cmd, sizeof(cmd), "git -C '%s' rev-parse HEAD",
                        repo) > 0);
        FILE *pipe = popen(cmd, "r");
        ASSERT(pipe != NULL);
        ASSERT(fgets(head, sizeof(head), pipe) != NULL);
        ASSERT(pclose(pipe) == 0);
        head[strcspn(head, "\n")] = '\0';
        ASSERT(ic_retire_generation(root, repo,
                                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                                    NULL, stale, sizeof(stale)));
        ASSERT(ic_retire_generation(root, repo,
                                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                    NULL, live, sizeof(live)));
        ASSERT(ic_write(stale, "build/obj/old.o", "old\n"));
        ASSERT(ic_write(stale, "test-tmp/case/ro/leaf", "x\n"));
        ASSERT(snprintf(marker, sizeof(marker), "%s/test-tmp/case/ro",
                        stale) > 0);
        ASSERT(chmod(marker, 0555) == 0);
        ASSERT(ic_write(live, "build/obj/kept.o", "kept\n"));
        /* git's own half-finished remove: the admin dir is gone, the tree
         * is not. */
        ASSERT(snprintf(cmd, sizeof(cmd),
                        "rm -rf '%s/.git/worktrees/"
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'", repo) > 0);
        ASSERT(system(cmd) == 0);
        struct stat probe;
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);

        mode_t previous_umask = umask(0002);
        bool checked_out = zcl_dev_proof_test_generation_checkout(repo, stale, head, why,
                                                                   sizeof(why));
        (void)umask(previous_umask);
        ASSERT(checked_out);
        ASSERT(stat(stale, &probe) == 0 && (probe.st_mode & 0777) == 0700);
        extern bool proof_retry_fixture_checkout(const char *generation);
        ASSERT(proof_retry_fixture_checkout(stale));
        ASSERT(snprintf(marker, sizeof(marker), "%s/build/obj/old.o",
                        stale) > 0);
        ASSERT(stat(marker, &probe) != 0 && errno == ENOENT);
        ASSERT(snprintf(marker, sizeof(marker), "%s/tracked", stale) > 0);
        ASSERT(stat(marker, &probe) == 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                        "test \"$(git -C '%s' rev-parse HEAD)\" = '%s'",
                        stale, head) > 0);
        ASSERT(system(cmd) == 0);

        /* A registered generation is the interrupted re-run's tree. */
        ASSERT(zcl_dev_proof_test_generation_checkout(repo, live, head, why,
                                                      sizeof(why)));
        ASSERT(snprintf(marker, sizeof(marker), "%s/build/obj/kept.o",
                        live) > 0);
        ASSERT(stat(marker, &probe) == 0);

        /* A directory that is not this code's shape is never deleted. */
        ASSERT(snprintf(foreign, sizeof(foreign), "%s/.z23p/not-a-tag",
                        root) > 0);
        ASSERT(ic_write(foreign, "keep", "x\n"));
        ASSERT(zcl_dev_proof_test_generation_checkout(repo, foreign, head,
                                                      why, sizeof(why)));
        ASSERT(snprintf(marker, sizeof(marker), "%s/keep", foreign) > 0);
        ASSERT(stat(marker, &probe) == 0);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* A cgroup v2 tree as a login session and a user-manager scope see it. */
static int test_pw_memory_scope_verdict(void)
{
    int failures = 0;
    TEST("proof worker: a scope with no writable memory-delegating ancestor "
         "is named before the proof starts, and an unreadable hierarchy "
         "never refuses") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], mount[4200], path[4608];
        test_make_tmpdir(root, sizeof(root), "proof_memory_scope", "cg");
        ASSERT(snprintf(mount, sizeof(mount), "%s/cg", root) > 0);
        /* Root-owned levels are modelled read-only; the user manager's
         * slice is the one this uid may write. */
        ASSERT(ic_write(mount, "cgroup.subtree_control",
                        "cpuset cpu io memory pids\n"));
        ASSERT(ic_write(mount, "user.slice/cgroup.subtree_control",
                        "cpu memory pids\n"));
        ASSERT(ic_write(mount,
                        "user.slice/user-1000.slice/cgroup.subtree_control",
                        "cpu memory pids\n"));
        ASSERT(ic_write(mount, "user.slice/user-1000.slice/session-52.scope/"
                               "cgroup.subtree_control", "\n"));
        ASSERT(ic_write(mount, "user.slice/user-1000.slice/user@1000.service/"
                               "cgroup.subtree_control", "cpu memory pids\n"));
        ASSERT(ic_write(mount, "user.slice/user-1000.slice/user@1000.service/"
                               "development.slice/cgroup.subtree_control",
                        "cpu memory pids\n"));
        ASSERT(ic_write(mount, "user.slice/user-1000.slice/user@1000.service/"
                               "development.slice/job.scope/"
                               "cgroup.subtree_control", "\n"));
        ASSERT(ic_write(mount, "user.slice/user-1000.slice/user@1000.service/"
                               "plain.slice/cgroup.subtree_control",
                        "cpu pids\n"));
        static const char *const locked[] = {
            "", "/user.slice", "/user.slice/user-1000.slice",
            "/user.slice/user-1000.slice/user@1000.service/plain.slice",
        };
        for (size_t i = 0; i < sizeof(locked) / sizeof(locked[0]); i++) {
            ASSERT(snprintf(path, sizeof(path), "%s%s", mount, locked[i]) >
                   0);
            ASSERT(chmod(path, 0555) == 0);
        }
        if (geteuid() != 0) {
            ASSERT(zcl_dev_proof_memory_scope_verdict(
                       mount, "/user.slice/user-1000.slice/session-52.scope")
                   == ZCL_DEV_PROOF_MEMORY_SCOPE_UNQUALIFIED);
            /* Writable, but it does not delegate memory, and nothing above
             * it that does is writable... except the user manager itself. */
            ASSERT(snprintf(path, sizeof(path), "%s/user.slice/"
                            "user-1000.slice/user@1000.service", mount) > 0);
            ASSERT(chmod(path, 0555) == 0);
            ASSERT(zcl_dev_proof_memory_scope_verdict(
                       mount, "/user.slice/user-1000.slice/"
                              "user@1000.service/plain.slice")
                   == ZCL_DEV_PROOF_MEMORY_SCOPE_UNQUALIFIED);
            ASSERT(chmod(path, 0755) == 0);
        }
        ASSERT(zcl_dev_proof_memory_scope_verdict(
                   mount, "/user.slice/user-1000.slice/user@1000.service/"
                          "development.slice/job.scope")
               == ZCL_DEV_PROOF_MEMORY_SCOPE_QUALIFIED);
        ASSERT(zcl_dev_proof_memory_scope_verdict(
                   mount, "/user.slice/user-1000.slice/user@1000.service/"
                          "plain.slice")
               == ZCL_DEV_PROOF_MEMORY_SCOPE_QUALIFIED);
        /* Nothing to read is not a refusal. */
        ASSERT(snprintf(path, sizeof(path), "%s/absent", root) > 0);
        ASSERT(zcl_dev_proof_memory_scope_verdict(path, "/user.slice")
               == ZCL_DEV_PROOF_MEMORY_SCOPE_UNKNOWN);
        ASSERT(zcl_dev_proof_memory_scope_verdict(mount, "user.slice")
               == ZCL_DEV_PROOF_MEMORY_SCOPE_UNKNOWN);
        ASSERT(zcl_dev_proof_memory_scope_verdict(mount, NULL)
               == ZCL_DEV_PROOF_MEMORY_SCOPE_UNKNOWN);
        for (size_t i = 0; i < sizeof(locked) / sizeof(locked[0]); i++) {
            ASSERT(snprintf(path, sizeof(path), "%s%s", mount, locked[i]) >
                   0);
            ASSERT(chmod(path, 0755) == 0);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}


/* ── generation-pool hygiene fixtures ─────────────────────────────────── */
#if !defined(_WIN32)

/* A checkout with one commit and an empty generation pool beside it, laid
 * out exactly as the pool sits beside a real checkout. */
static bool ic_pool_repo(const char *root, char *repo, size_t repo_len,
                         char *pool, size_t pool_len)
{
    char cmd[8192];
    if (snprintf(repo, repo_len, "%s/checkout", root) >= (int)repo_len ||
        snprintf(pool, pool_len, "%s/.z23p", root) >= (int)pool_len)
        return false;
    if (snprintf(cmd, sizeof(cmd),
                 "mkdir -p '%s' '%s' && cd '%s' && git init -q && "
                 "git -c user.name=t -c user.email=t@t.invalid "
                 "commit --allow-empty -q -m init", repo, pool, repo) >=
            (int)sizeof(cmd))
        return false;
    return system(cmd) == 0;
}

/* One pool entry that looks exactly like a finished proof generation: a
 * detached worktree carrying a build-complete marker, with the directory
 * itself backdated to `idle_seconds` ago -- the same mtime the reaper
 * reads. Each entry names its own marker root, so no entry is ever the
 * superseded one: this is the abandoned-lane shape, a sole complete
 * generation no sibling will replace. */
static bool ic_pool_generation(const char *repo, const char *pool, char fill,
                               const char *marker_root, int64_t idle_seconds,
                               char *out, size_t out_len)
{
    static const char local[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char base[] = "1111111111111111111111111111111111111111";
    char tag[33], cmd[8192], ballast[4096];
    memset(tag, fill, 32);
    tag[32] = 0;
    if (snprintf(out, out_len, "%s/%s", pool, tag) >= (int)out_len ||
        snprintf(cmd, sizeof(cmd),
                 "git -C '%s' worktree add --detach -q '%s' HEAD", repo,
                 out) >= (int)sizeof(cmd) ||
        system(cmd) != 0)
        return false;
    memset(ballast, 'x', sizeof(ballast) - 1);
    ballast[sizeof(ballast) - 1] = 0;
    struct zcl_dev_proof_build_identity_v1 identity;
    memset(&identity, 0x5a, sizeof(identity));
    if (!ic_write(out, "build/ballast", ballast) ||
        !zcl_dev_proof_warm_marker_write(out, marker_root, local, base,
                                         1700000000LL, &identity))
        return false;
    int64_t when = platform_time_wall_unix() - idle_seconds;
    const struct timespec stamp[2] = {
        { .tv_sec = (time_t)when, .tv_nsec = 0 },
        { .tv_sec = (time_t)when, .tv_nsec = 0 },
    };
    return utimensat(AT_FDCWD, out, stamp, 0) == 0;
}

static bool ic_file_has(const char *path, const char *needle)
{
    char buffer[65536];
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t got = fread(buffer, 1, sizeof(buffer) - 1, f);
    (void)fclose(f);
    buffer[got] = 0;
    return strstr(buffer, needle) != NULL;
}

#endif

static int test_pw_abandoned_generation_reaped_by_age(void)
{
    int failures = 0;
    TEST("proof generation pool: a complete generation nobody supersedes is "
        "reaped once abandoned, and kept while it is not") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], pool[4096];
        char gen_dead[4096], gen_recent[4096];
        struct stat probe;
        test_make_tmpdir(root, sizeof(root), "proof_pool_age", "age");
        ASSERT(ic_pool_repo(root, repo, sizeof(repo), pool, sizeof(pool)));
        /* Neither is superseded and neither holds a lease. Before the
         * abandoned rule both lived forever; now age alone separates
         * them, and nothing else about them differs. */
        ASSERT(ic_pool_generation(repo, pool, 'a', "/fixtures/pool-dead",
                                  13 * 60 * 60, gen_dead, sizeof(gen_dead)));
        ASSERT(ic_pool_generation(repo, pool, 'b', "/fixtures/pool-recent",
                                  11 * 60 * 60, gen_recent,
                                  sizeof(gen_recent)));
        size_t removed = 0;
        uint64_t bytes = 0;
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        zcl_dev_proof_test_generation_pool_reap(repo, pool, "", &removed,
                                                &bytes);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(removed == 1);
        ASSERT(bytes > 0);
        ASSERT(stat(gen_dead, &probe) != 0);
        ASSERT(stat(gen_recent, &probe) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_pressure_evicts_oldest_until_satisfied(void)
{
    int failures = 0;
    TEST("proof generation pool: RAM pressure evicts the idlest donor "
        "first, stops as soon as the reservation fits, and never takes a "
        "generation still in use") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], pool[4096], phases[4096];
        char gen_old[4096], gen_mid[4096], gen_hot[4096];
        struct stat probe;
        test_make_tmpdir(root, sizeof(root), "proof_pool_pressure", "press");
        ASSERT(ic_pool_repo(root, repo, sizeof(repo), pool, sizeof(pool)));
        ASSERT(snprintf(phases, sizeof(phases), "%s/phases.txt", root) > 0);
        ASSERT(ic_pool_generation(repo, pool, 'a', "/fixtures/pool-old",
                                  5 * 60 * 60, gen_old, sizeof(gen_old)));
        ASSERT(ic_pool_generation(repo, pool, 'b', "/fixtures/pool-mid",
                                  3 * 60 * 60, gen_mid, sizeof(gen_mid)));
        ASSERT(ic_pool_generation(repo, pool, 'c', "/fixtures/pool-hot",
                                  10 * 60, gen_hot, sizeof(gen_hot)));
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        /* A pool that already satisfies the reservation keeps every donor
         * it has: the pass is pressure relief, not a policy. */
        size_t removed = 0;
        uint64_t bytes = 0;
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, "", 4096, 4096,
                                              phases, &removed, &bytes);
        ASSERT(removed == 0);
        ASSERT(stat(gen_old, &probe) == 0);
        /* One byte short. The idlest donor goes and the pass stops there,
         * with a newer idle donor still standing beside it. */
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, "", 4096, 4097,
                                              phases, &removed, &bytes);
        ASSERT(removed == 1);
        ASSERT(bytes > 0);
        ASSERT(stat(gen_old, &probe) != 0);
        ASSERT(stat(gen_mid, &probe) == 0);
        ASSERT(stat(gen_hot, &probe) == 0);
        /* A need nothing could satisfy still refuses the generation this
         * proof is holding and the one touched within the hour. */
        removed = 0;
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, gen_mid, 0,
                                              UINT64_MAX, phases, &removed,
                                              &bytes);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(removed == 0);
        ASSERT(stat(gen_mid, &probe) == 0);
        ASSERT(stat(gen_hot, &probe) == 0);
        /* Every eviction is on the record with its path and its cost. */
        ASSERT(ic_file_has(phases, "generation_pool_evicted"));
        ASSERT(ic_file_has(phases, gen_old));
        ASSERT(ic_file_has(phases, "idle_seconds="));
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* Commit `rev` of `repo` checked out at the pool name a real proof of that
 * commit from `canonical` (the checkout, as a proof resolves it) gives its
 * generation, marked as a finished build or not, and backdated to
 * `idle_seconds` ago. `local` receives the commit. */
static bool ic_owned_generation(const char *repo, const char *canonical,
                                const char *pool, const char *rev,
                                bool marked, int64_t idle_seconds,
                                char local[65], char *out, size_t out_len)
{
    static const char base[] = "1111111111111111111111111111111111111111";
    char cmd[12288], sha_path[4200], tag[33];
    if (snprintf(sha_path, sizeof(sha_path), "%s.sha", pool) >=
            (int)sizeof(sha_path) ||
        snprintf(cmd, sizeof(cmd), "git -C '%s' rev-parse '%s' > '%s'",
                 repo, rev, sha_path) >= (int)sizeof(cmd) ||
        system(cmd) != 0)
        return false;
    FILE *f = fopen(sha_path, "r");
    if (!f) return false;
    bool read = fgets(local, 65, f) != NULL;
    (void)fclose(f);
    if (!read) return false;
    local[strcspn(local, "\r\n")] = 0;
    if (strlen(local) != 40) return false;
    zcl_dev_proof_test_generation_tag(canonical, local, tag);
    if (snprintf(out, out_len, "%s/%s", pool, tag) >= (int)out_len ||
        snprintf(cmd, sizeof(cmd),
                 "git -C '%s' worktree add --detach -q '%s' '%s'", repo, out,
                 local) >= (int)sizeof(cmd) ||
        system(cmd) != 0)
        return false;
    struct zcl_dev_proof_build_identity_v1 identity;
    memset(&identity, 0x5a, sizeof(identity));
    if (!ic_write(out, "build/ballast", "built\n") ||
        (marked && !zcl_dev_proof_warm_marker_write(out, canonical, local,
                                                    base, 1700000000LL,
                                                    &identity)))
        return false;
    int64_t when = platform_time_wall_unix() - idle_seconds;
    const struct timespec stamp[2] = {
        { .tv_sec = (time_t)when, .tv_nsec = 0 },
        { .tv_sec = (time_t)when, .tv_nsec = 0 },
    };
    return utimensat(AT_FDCWD, out, stamp, 0) == 0;
}

/* One pair file under the checkout's proof state: a lease or running lock
 * naming worker `pid`, or (pid 0) a queued request, for `local` against a
 * base no marker names. */
static bool ic_owner_pair_file(const char *state, const char *sub,
                               const char *local, const char *suffix,
                               long pid)
{
    static const char base[] = "2222222222222222222222222222222222222222";
    char dir[4200], path[4400], body[128];
    if (snprintf(dir, sizeof(dir), "%s%s%s", state, sub[0] ? "/" : "",
                 sub) >= (int)sizeof(dir) ||
        snprintf(path, sizeof(path), "%s/%s-%s%s", dir, local, base,
                 suffix) >= (int)sizeof(path) ||
        snprintf(body, sizeof(body), "attempt.token %ld %lld\n", pid,
                 (long long)platform_time_wall_unix()) >= (int)sizeof(body))
        return false;
    (void)mkdir(dir, 0700);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    bool ok = write(fd, body, strlen(body)) == (ssize_t)strlen(body);
    return close(fd) == 0 && ok;
}
#endif

static int test_pw_pressure_evicts_unclaimed_young_generation(void)
{
    int failures = 0;
    TEST("proof generation pool: RAM pressure evicts a generation inside "
         "its idle window only when its own checkout's queue lock proves no "
         "proof of its commit is live or queued") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], repo[4096], pool[4096], phases[4096];
        char canonical[4096], state[4200], lock[4300], cmd[8192];
        char g_stale[4096], g_unmarked[4096], g_leased[4096];
        char g_queued[4096], g_busy[4096], g_foreign[4096];
        char l_stale[65], l_unmarked[65], l_leased[65], l_queued[65];
        char l_busy[65];
        struct stat probe;
        test_make_tmpdir(root, sizeof(root), "proof_pool_young", "young");
        ASSERT(ic_pool_repo(root, repo, sizeof(repo), pool, sizeof(pool)));
        ASSERT(realpath(repo, canonical) != NULL);
        ASSERT(snprintf(phases, sizeof(phases), "%s/phases.txt", root) > 0);
        ASSERT(snprintf(cmd, sizeof(cmd),
                        "cd '%s' && for n in 1 2 3 4; do git -c user.name=t "
                        "-c user.email=t@t.invalid commit --allow-empty -q "
                        "-m c$n || exit 1; done", repo) > 0);
        ASSERT(system(cmd) == 0);
        /* A worker SIGKILLed mid-proof: its lease names a pid that is gone. */
        pid_t dead = fork();
        ASSERT(dead >= 0);
        if (dead == 0) _exit(0);
        int status = 0;
        ASSERT(waitpid(dead, &status, 0) == dead);
        /* Every one of these was touched well inside its idle window. */
        ASSERT(ic_owned_generation(repo, canonical, pool, "HEAD~4", true,
                                   10 * 60, l_stale, g_stale,
                                   sizeof(g_stale)));
        ASSERT(ic_owned_generation(repo, canonical, pool, "HEAD~3", false,
                                   3 * 60 * 60, l_unmarked, g_unmarked,
                                   sizeof(g_unmarked)));
        ASSERT(ic_owned_generation(repo, canonical, pool, "HEAD~2", true,
                                   10 * 60, l_leased, g_leased,
                                   sizeof(g_leased)));
        ASSERT(ic_owned_generation(repo, canonical, pool, "HEAD~1", false,
                                   10 * 60, l_queued, g_queued,
                                   sizeof(g_queued)));
        ASSERT(ic_owned_generation(repo, canonical, pool, "HEAD", true,
                                   10 * 60, l_busy, g_busy, sizeof(g_busy)));
        /* A name nothing hashes back to has no provable owner. */
        ASSERT(ic_pool_generation(repo, pool, 'c', "/fixtures/pool-foreign",
                                  10 * 60, g_foreign, sizeof(g_foreign)));
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);

        /* No queue lock at all: nothing can be proven, so nothing goes and
         * nothing is created in the owner's checkout. */
        size_t removed = 0;
        uint64_t bytes = 0;
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, "", 0, UINT64_MAX,
                                              phases, &removed, &bytes);
        ASSERT(removed == 0);
        ASSERT(snprintf(state, sizeof(state), "%s/.cache/zcl-dev-proof",
                        canonical) > 0);
        ASSERT(snprintf(lock, sizeof(lock), "%s/queue.lock", state) > 0);
        ASSERT(stat(lock, &probe) != 0);

        /* The owner's proof state: a dead worker's lease on the stale
         * commit, a live one (this process) on another base of the leased
         * commit, and a queued request for the queued commit. */
        ASSERT(snprintf(cmd, sizeof(cmd), "mkdir -p '%s' && touch '%s'",
                        state, lock) > 0);
        ASSERT(system(cmd) == 0);
        ASSERT(ic_owner_pair_file(state, "leases", l_stale, ".lease",
                                  (long)dead));
        ASSERT(ic_owner_pair_file(state, "leases", l_leased, ".lease",
                                  (long)getpid()));
        ASSERT(ic_owner_pair_file(state, "requests", l_queued, ".request",
                                  0));

        /* A claim in progress holds the queue lock: nothing waits on it
         * and nothing goes. */
        int held = open(lock, O_RDWR | O_CLOEXEC);
        ASSERT(held >= 0);
        ASSERT(flock(held, LOCK_EX) == 0);
        removed = 0;
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, "", 0, UINT64_MAX,
                                              phases, &removed, &bytes);
        (void)flock(held, LOCK_UN);
        (void)close(held);
        ASSERT(removed == 0);
        ASSERT(stat(g_stale, &probe) == 0);
        ASSERT(stat(g_busy, &probe) == 0);

        /* Lock free: the dead worker's generation, the unmarked one, and
         * the unclaimed one go; the live lease, the queued request, and the
         * unprovable name keep theirs. */
        removed = 0;
        bytes = 0;
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, "", 0, UINT64_MAX,
                                              phases, &removed, &bytes);
        ASSERT(removed == 3);
        ASSERT(bytes > 0);
        ASSERT(stat(g_stale, &probe) != 0 && errno == ENOENT);
        ASSERT(stat(g_unmarked, &probe) != 0 && errno == ENOENT);
        ASSERT(stat(g_busy, &probe) != 0 && errno == ENOENT);
        ASSERT(stat(g_leased, &probe) == 0);
        ASSERT(stat(g_queued, &probe) == 0);
        ASSERT(stat(g_foreign, &probe) == 0);
        ASSERT(ic_file_has(phases, "generation_pool_evicted"));
        ASSERT(ic_file_has(phases, g_stale));

        /* Once the lease's worker is gone and the request is consumed,
         * those two are unclaimed as well. */
        ASSERT(ic_owner_pair_file(state, "leases", l_leased, ".lease",
                                  (long)dead));
        char request[4400];
        ASSERT(snprintf(request, sizeof(request),
                        "%s/requests/%s-2222222222222222222222222222222222"
                        "222222.request", state, l_queued) > 0);
        ASSERT(unlink(request) == 0);
        removed = 0;
        zcl_dev_proof_test_pool_pressure_reap(repo, pool, "", 0, UINT64_MAX,
                                              phases, &removed, &bytes);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(removed == 2);
        ASSERT(stat(g_leased, &probe) != 0 && errno == ENOENT);
        ASSERT(stat(g_queued, &probe) != 0 && errno == ENOENT);
        ASSERT(stat(g_foreign, &probe) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* Fixed 32-lowercase-hex tag for the orphan fixtures below: distinct from
 * ic_pool_generation()'s a/b/c fills so the two families of fixture never
 * collide in one temp dir. */
static void ic_orphan_tag(char *out, char fill)
{
    memset(out, fill, 32);
    out[32] = 0;
}

static int test_pw_orphan_shapes_reaped(void)
{
    int failures = 0;
    TEST("proof generation pool: a dead lint sandbox and a half-deleted "
        "generation with a pruned gitdir, and a dead test shard are reaped; "
        "a live sandbox or shard, a malformed shard, a "
        "recent one, a resolvable gitdir, and a non-matching name are not") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], pool[4096];
        ASSERT(test_mkdtemp(root, sizeof(root), "proof_pool_orphan") !=
              NULL);
        ASSERT(snprintf(pool, sizeof(pool), "%s/.z23p", root) > 0);
        ASSERT(mkdir(pool, 0700) == 0);

        /* A dead process to stand in for a lint shard SIGKILLed mid-run. */
        pid_t dead_child = fork();
        ASSERT(dead_child >= 0);
        if (dead_child == 0) _exit(0);
        int dead_status = 0;
        ASSERT(waitpid(dead_child, &dead_status, 0) == dead_child);

        char tag_dead[33], tag_live[33], tag_pruned_old[33];
        char tag_pruned_recent[33], tag_resolvable[33];
        ic_orphan_tag(tag_dead, 'a');
        ic_orphan_tag(tag_live, 'b');
        ic_orphan_tag(tag_pruned_old, 'c');
        ic_orphan_tag(tag_pruned_recent, 'd');
        ic_orphan_tag(tag_resolvable, 'e');

        /* Cases 1/2/6: lint-sandbox-shaped directories, planted straight
         * into the pool the way test_make_lint_gates.c leaves them. */
        char path_dead[4096], path_live[4096], path_other[4096];
        ASSERT(snprintf(path_dead, sizeof(path_dead), "%s/%s.lint_sb_%ld",
                        pool, tag_dead, (long)dead_child) > 0);
        ASSERT(snprintf(path_live, sizeof(path_live), "%s/%s.lint_sb_%ld",
                        pool, tag_live, (long)getpid()) > 0);
        ASSERT(snprintf(path_other, sizeof(path_other), "%s/notes.lint_sb_x",
                        pool) > 0);
        ASSERT(mkdir(path_dead, 0700) == 0);
        ASSERT(mkdir(path_live, 0700) == 0);
        ASSERT(mkdir(path_other, 0700) == 0);

        /* Cases 7/8/9: dev_platform test-shard roots. A shard SIGKILLed by
         * a cancelled proof never runs its own cleanup; only a dead owner's
         * well-formed root is an orphan. */
        char shard_dead[4096], shard_live[4096], shard_malformed[4096];
        ASSERT(snprintf(shard_dead, sizeof(shard_dead),
                        "%s/%s.dp_shard_%ld_3_AbC123", pool, tag_dead,
                        (long)dead_child) > 0);
        ASSERT(snprintf(shard_live, sizeof(shard_live),
                        "%s/%s.dp_shard_%ld_1_XyZ789", pool, tag_live,
                        (long)getpid()) > 0);
        ASSERT(snprintf(shard_malformed, sizeof(shard_malformed),
                        "%s/%s.dp_shard_%ld_2_too_long", pool, tag_dead,
                        (long)dead_child) > 0);
        ASSERT(mkdir(shard_dead, 0700) == 0);
        ASSERT(mkdir(shard_live, 0700) == 0);
        ASSERT(mkdir(shard_malformed, 0700) == 0);
        ASSERT(ic_write(shard_dead, "home/partial", "x"));

        /* Cases 3/4/5: a `.git` file naming a gitdir, with a read-only
         * fixture directory inside standing in for what a proof test left
         * behind. Cases 3 and 4 name a gitdir git already deleted (its
         * basename is the tag); case 5 names one that still exists. */
        char path_pruned_old[4096], path_pruned_recent[4096];
        char path_resolvable[4096];
        ASSERT(snprintf(path_pruned_old, sizeof(path_pruned_old), "%s/%s",
                        pool, tag_pruned_old) > 0);
        ASSERT(snprintf(path_pruned_recent, sizeof(path_pruned_recent),
                        "%s/%s", pool, tag_pruned_recent) > 0);
        ASSERT(snprintf(path_resolvable, sizeof(path_resolvable), "%s/%s",
                        pool, tag_resolvable) > 0);

        char gitdir_missing_old[4096], gitdir_missing_recent[4096];
        char gitdir_present[4096];
        ASSERT(snprintf(gitdir_missing_old, sizeof(gitdir_missing_old),
                        "%s/gone/.git/worktrees/%s", root, tag_pruned_old) >
              0);
        ASSERT(snprintf(gitdir_missing_recent, sizeof(gitdir_missing_recent),
                        "%s/gone/.git/worktrees/%s", root,
                        tag_pruned_recent) > 0);
        ASSERT(snprintf(gitdir_present, sizeof(gitdir_present),
                        "%s/real_admin", root) > 0);
        ASSERT(mkdir(gitdir_present, 0755) == 0);

        char body_old[4160], body_recent[4160], body_present[4160];
        ASSERT(snprintf(body_old, sizeof(body_old), "gitdir: %s\n",
                        gitdir_missing_old) > 0);
        ASSERT(snprintf(body_recent, sizeof(body_recent), "gitdir: %s\n",
                        gitdir_missing_recent) > 0);
        ASSERT(snprintf(body_present, sizeof(body_present), "gitdir: %s\n",
                        gitdir_present) > 0);

        ASSERT(mkdir(path_pruned_old, 0700) == 0);
        ASSERT(mkdir(path_pruned_recent, 0700) == 0);
        ASSERT(mkdir(path_resolvable, 0700) == 0);
        ASSERT(ic_write(path_pruned_old, ".git", body_old));
        ASSERT(ic_write(path_pruned_recent, ".git", body_recent));
        ASSERT(ic_write(path_resolvable, ".git", body_present));
        ASSERT(ic_write(path_pruned_old, "sub/f", "x"));
        ASSERT(ic_write(path_pruned_recent, "sub/f", "x"));

        char sub_dir_old[4096], sub_dir_recent[4096];
        ASSERT(snprintf(sub_dir_old, sizeof(sub_dir_old), "%s/sub",
                        path_pruned_old) > 0);
        ASSERT(snprintf(sub_dir_recent, sizeof(sub_dir_recent), "%s/sub",
                        path_pruned_recent) > 0);
        ASSERT(chmod(sub_dir_old, 0555) == 0);
        ASSERT(chmod(sub_dir_recent, 0555) == 0);

        int64_t old_when = platform_time_wall_unix() - 2 * 60 * 60;
        int64_t recent_when = platform_time_wall_unix() - 5 * 60;
        const struct timespec stamp_old[2] = {
            { .tv_sec = (time_t)old_when, .tv_nsec = 0 },
            { .tv_sec = (time_t)old_when, .tv_nsec = 0 },
        };
        const struct timespec stamp_recent[2] = {
            { .tv_sec = (time_t)recent_when, .tv_nsec = 0 },
            { .tv_sec = (time_t)recent_when, .tv_nsec = 0 },
        };
        ASSERT(utimensat(AT_FDCWD, path_dead, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, path_live, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, path_other, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, shard_dead, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, shard_live, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, shard_malformed, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, path_pruned_old, stamp_old, 0) == 0);
        ASSERT(utimensat(AT_FDCWD, path_pruned_recent, stamp_recent, 0) ==
              0);
        ASSERT(utimensat(AT_FDCWD, path_resolvable, stamp_old, 0) == 0);

        size_t removed = 0;
        uint64_t bytes = 0;
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        zcl_dev_proof_test_generation_pool_reap(root, pool, "", &removed,
                                                &bytes);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");

        struct stat probe;
        ASSERT(stat(path_dead, &probe) != 0);
        ASSERT(stat(path_live, &probe) == 0);
        ASSERT(stat(path_other, &probe) == 0);
        ASSERT(stat(shard_dead, &probe) != 0);
        ASSERT(stat(shard_live, &probe) == 0);
        ASSERT(stat(shard_malformed, &probe) == 0);
        ASSERT(stat(path_pruned_old, &probe) != 0);
        ASSERT(stat(path_pruned_recent, &probe) == 0);
        ASSERT(stat(path_resolvable, &probe) == 0);
        ASSERT(removed >= 3);
        /* path_pruned_recent survives on purpose; put its read-only
         * fixture dir back to writable so cleanup (which does not chmod)
         * can remove it. */
        (void)chmod(sub_dir_recent, 0755);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_marker_identity_invalidates_stale_donor(void)
{
    int failures = 0;
    TEST("proof warm start: a donor's marker binds the build identity it "
        "was compiled under") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096];
        static const char local[] =
            "2222222222222222222222222222222222222222";
        static const char base[] =
            "3333333333333333333333333333333333333333";
        test_make_tmpdir(root, sizeof(root), "proof_warm", "identity");
        char gen[4096];
        ASSERT(snprintf(gen, sizeof(gen), "%s/gen", root) > 0);
        ASSERT(ic_write(root, "gen/build/.keep", "identity parent\n"));
        /* The donor was built under identity A (say, today's compiler and
         * flags). */
        struct zcl_dev_proof_build_identity_v1 identity_a;
        memset(identity_a.compiler, 0x11, 32);
        memset(identity_a.flags, 0x22, 32);
        memset(identity_a.environment, 0x77, 32);
        memset(identity_a.build_graph, 0x33, 32);
        ASSERT(zcl_dev_proof_warm_marker_write(gen, "/fixtures/proof-warm",
                                               local, base, 1700000001LL,
                                               &identity_a));
        char got_root[4096] = {0}, got_local[65] = {0}, got_base[65] = {0};
        int64_t completed = 0;
        struct zcl_dev_proof_build_identity_v1 sealed = {0};
        ASSERT(zcl_dev_proof_warm_marker_read(gen, got_root, got_local,
                                              got_base, &completed, &sealed));
        /* This proof's OWN identity (say, after a compiler upgrade, a
         * CFLAGS change, or a vendor archive rebuilt in place -- none of
         * which move a tracked source blob, so the wrapper-inputs diff
         * would see no change) is B: every one of the four sealed roots
         * must differ from A, which is exactly what a donor-scan compare
         * (memcmp-equal across all four) is built to catch and refuse. */
        struct zcl_dev_proof_build_identity_v1 identity_b;
        memset(identity_b.compiler, 0x44, 32);
        memset(identity_b.flags, 0x55, 32);
        memset(identity_b.environment, 0x88, 32);
        memset(identity_b.build_graph, 0x66, 32);
        ASSERT(memcmp(sealed.compiler, identity_b.compiler, 32) != 0);
        ASSERT(memcmp(sealed.flags, identity_b.flags, 32) != 0);
        ASSERT(memcmp(sealed.environment, identity_b.environment, 32) != 0);
        ASSERT(memcmp(sealed.build_graph, identity_b.build_graph, 32) != 0);
        /* A single matching field is not enough to admit a donor: the same
         * compiler with different flags is still a different build. */
        ASSERT(memcmp(sealed.compiler, identity_a.compiler, 32) == 0);
        ASSERT(memcmp(sealed.flags, identity_b.flags, 32) != 0);
        /* A marker from before identity sealing existed (four fields
         * short) is a shortfall the field count refuses, not a run of zero
         * bytes an equality check could accidentally treat as a match. */
        ASSERT(ic_write(root, "gen/build/.proof-build-complete",
                        "zcl.proof_build_complete.v1\nroot=/fixtures/"
                        "proof-warm\nlocal=2222222222222222222222222222222"
                        "222222222\nbase=33333333333333333333333333333333"
                        "33333333\ncompleted=1700000001\n"));
        ASSERT(!zcl_dev_proof_warm_marker_read(gen, got_root, got_local,
                                               got_base, &completed,
                                               &sealed));
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* One build plan, written the way Make writes it for a checkout that lives
 * at `root`. The values a second checkout cannot reproduce
 * are part of it on purpose: the -ffile-prefix-map that names the checkout,
 * the epoch digest, and the local mutation token over inodes/timestamps. */
static bool ic_write_build_plan_mutation(
    const char *root, const char *epoch, const char *compiler_id,
    const char *cflags, const char *mutation, const char *extra_line)
{
    char plan[8192], base[160] = {0};
    if (mutation) {
        int n = snprintf(base, sizeof(base), "BASE_GENERATION=%s\n", mutation);
        if (n <= 0 || (size_t)n >= sizeof(base)) return false;
    }
    int n = snprintf(plan, sizeof(plan),
        "CC=%s/build/bin/zcc cc\n"
        "COMPILER_ID=%s\n"
        "%s"
        "DEV_CFLAGS=-std=c23 %s -ffile-prefix-map=%s=/zclassic23\n"
        "DEV_LDFLAGS=-pthread -pie\n"
        "DEV_LIBS=vendor/lib/libsecp256k1.a -lm\n"
        "DEV_OBJ_DIR=build/dev-obj/epochs/%s\n"
        "DEV_LINK_RSP=build/dev-obj/epochs/%s/link-inputs.rsp\n"
        "DEV_BASE_RELOC=build/dev-obj/epochs/%s/restart-base.o\n"
        "TEST_CFLAGS=-std=c23 -g -ffile-prefix-map=%s=/zclassic23\n"
        "TEST_LDFLAGS=-pthread -pie\n"
        "TEST_LIBS=vendor/lib/libsecp256k1.a -lm\n"
        "TEST_OBJ_DIR=build/test-obj/epochs/%s\n"
        "TEST_LINK_RSP=build/test-obj/epochs/%s/link-inputs.rsp\n"
        "TEST_BASE_RELOC=build/test-obj/epochs/%s/restart-base.o\n"
        "%s",
        root, compiler_id, base,
        cflags, root, epoch, epoch, epoch, root, epoch, epoch, epoch,
        extra_line ? extra_line : "");
    return n > 0 && (size_t)n < (int)sizeof(plan) &&
           ic_write(root, "build/dev-proof/plan.env", plan);
}

static bool ic_write_build_plan(const char *root, const char *epoch,
                                const char *compiler_id, const char *cflags,
                                const char *extra_line)
{
    return ic_write_build_plan_mutation(root, epoch, compiler_id, cflags,
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        extra_line);
}

static bool ic_root_set(const uint8_t root[32])
{
    uint8_t any = 0;
    for (size_t i = 0; i < 32; i++) any |= root[i];
    return any != 0;
}

static bool ic_original_plan_fixture(const char *root, char local[65])
{
    static const char digest[] =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char makefile[] =
        ".PHONY: dev-proof-producer docs-proof-tools dev-bin\ndev-bin:\n\t@echo unexpected-dev-bin >&2; exit 1\n"
        "build/dev-loop/restart.env:\n\t@echo unexpected-restart >&2; exit 1\n"
        "dev-proof-producer:\n"
        "\t@set -e; printf '%s\\n' make > build/make-ran; test ! -f build/fail; "
        "if test -f build/no-op; then exit 0; fi; "
        "if test -f build/change-source; then echo changed >> sample.c; fi; "
        "set -- $$(tools/dev/source-identity.sh capture-record); "
        "sed \"s/^BASE_GENERATION=.*/BASE_GENERATION=$$3/\" "
        "build/dev-proof/plan.env > build/dev-proof/plan.env.tmp && "
        "mv build/dev-proof/plan.env.tmp build/dev-proof/plan.env\n"
        "build/hotswap/zcl_rollback_fixture_%.so:\n"
        "\t@mkdir -p build/hotswap; printf '%s\\n' '$*' > $@\n"
        "build/fixtures/rlc_child_%:\n"
        "\t@mkdir -p build/fixtures; printf '%s\\n' '$*' > $@\n"
        "build/fixtures/otlp_startup_probe:\n"
        "\t@mkdir -p build/fixtures; printf '%s\\n' probe > $@\n"
        "docs-proof-tools: build/bin/z23-lint build/bin/z23-fleet-observe build/bin/gen_capability_inventory\n"
        "build/bin/%:\n"
        "\t@mkdir -p build/bin; printf '%s\\n' '$@' > $@; chmod 700 $@\n";
    if (!ic_write(root, ".gitignore", "build/\n.cache/\n") ||
        !ic_write(root, "sample.c", "int value = 1;\n") ||
        !ic_write(root, "Makefile", makefile) ||
        !ic_write(root, "build/githooks/pre-push", "installed fixture hook\n") ||
        !ic_write(root, "tools/dev/source-identity.sh", "placeholder\n") ||
        !ic_write_build_plan(root, digest, digest, "-O1", NULL))
        return false;
    char cmd[16384];
    int n = snprintf(cmd, sizeof(cmd),
        "cp .gitignore '%s/.gitignore' && "
        "cp tools/dev/source-identity.sh '%s/tools/dev/source-identity.sh' && "
        "cd '%s' && chmod 700 tools/dev/source-identity.sh && git init -q && "
        "git config user.name fixture && git config user.email fixture@invalid && "
        "git config commit.gpgsign false && git add -A && git commit -qm first && "
        "make --no-print-directory dev-proof-producer docs-proof-tools && "
        "printf 'int value = 2;\\n' > sample.c && git add sample.c && "
        "git commit -qm second", root, root, root);
    if (n <= 0 || (size_t)n >= sizeof(cmd) || system(cmd) != 0) return false;
    const char *argv[] = {"git", "rev-parse", "HEAD", NULL};
    struct zcl_devloop_process_result result = {0};
    if (!zcl_devloop_process_run(root, argv, 30000, &result) ||
        result.exit_code != 0 || result.output_truncated)
        return false;
    size_t len = strcspn(result.output, "\r\n");
    if (len != 40 && len != 64) return false;
    memcpy(local, result.output, len);
    local[len] = '\0';
    return true;
}

static bool ic_preflight_commit(const char *root, char local[65])
{
    const char *commit[] = {"git", "commit", "-qam", "preflight",
                            "--allow-empty", NULL};
    const char *head[] = {"git", "rev-parse", "HEAD", NULL};
    struct zcl_devloop_process_result result = {0};
    if (!zcl_devloop_process_run(root, commit, 30000, &result) || result.exit_code)
        return false;
    if (!zcl_devloop_process_run(root, head, 30000, &result) || result.exit_code ||
        result.output_truncated) return false;
    size_t len = strcspn(result.output, "\r\n");
    if (len != 40 && len != 64) return false;
    memcpy(local, result.output, len);
    local[len] = 0;
    return true;
}

static bool ic_preflight_timed(const char *root, const char *local,
                                const char *producer, const char *log,
                                char *why, size_t why_len)
{
    int64_t start = platform_time_monotonic_us();
    bool ok = zcl_dev_proof_test_preflight_prepare(root, local, producer, log,
                                                   why, why_len);
    fprintf(stderr, "[preflight-fixture] ok=%d elapsed_us=%lld reason=%s\n",
            ok, (long long)(platform_time_monotonic_us() - start), ok ? "ok" : why);
    return ok;
}

static int ic_preflight_bad_capture(const char *root, const char *local,
                                    const char *producer, const char *log)
{
    int failures = 0;
    TEST("proof preflight: missing and malformed capture cannot reach Make") {
        char tool[4096], saved[4096], why[256] = {0};
        ASSERT(snprintf(tool, sizeof(tool), "%s/tools/dev/source-identity.sh", root) < (int)sizeof(tool));
        ASSERT(snprintf(saved, sizeof(saved), "%s/build/saved-identity.sh", root) < (int)sizeof(saved));
        ASSERT(rename(tool, saved) == 0);
        ASSERT(!ic_preflight_timed(root, local, producer, log, why, sizeof(why)));
        ASSERT(strncmp(why, "source_identity_", 16) == 0);
        ASSERT(access(log, F_OK) != 0);
        ASSERT(ic_write(root, "tools/dev/source-identity.sh",
                        "#!/bin/sh\nprintf 'malformed capture fixture\\n'\n"));
        ASSERT(chmod(tool, 0700) == 0);
        ASSERT(!ic_preflight_timed(root, local, producer, log, why, sizeof(why)));
        ASSERT_STR_EQ(why, "malformed capture fixture\n");
        ASSERT(!zcl_dev_proof_generation_source_qualified(root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            producer, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_original_source_recapture_unavailable");
        ASSERT(access(log, F_OK) != 0);
        ASSERT(unlink(tool) == 0);
        ASSERT(rename(saved, tool) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ic_preflight_cases(const char *root, char local[65], const char *log)
{
    int failures = 0;
    TEST("proof preflight: captured stale producer refuses before Make; history alone is equivalent") {
        char why[256] = {0};
        struct dev_source_record old = {0}, current = {0}, history = {0};
        ASSERT(zcl_dev_source_identity_capture(root, &old, why, sizeof(why)));
        ASSERT(!zcl_dev_proof_generation_source_qualified(root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            old.source_id, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generation_source_mismatch");
        char absent[4096];
        ASSERT(snprintf(absent, sizeof(absent), "%s/absent-source", root) < (int)sizeof(absent));
        ASSERT(zcl_dev_proof_generation_source_qualified(absent, old.source_id,
                                                          old.source_id, why, sizeof(why)));
        ASSERT(!zcl_dev_proof_generation_source_qualified(absent,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            old.source_id, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_original_source_recapture_unavailable");
        ASSERT(ic_write(root, "sample.c", "int value = 3;\n"));
        ASSERT(ic_preflight_commit(root, local));
        ASSERT(zcl_dev_source_identity_capture(root, &current, why, sizeof(why)));
        ASSERT(strcmp(old.source_id, current.source_id) != 0);
        ASSERT(!zcl_dev_proof_generation_source_qualified(root,
            current.source_id, old.source_id, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_producer_source_mismatch");
        ASSERT(!zcl_dev_proof_generation_source_qualified(root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            old.source_id, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_original_source_changed_during_generation");
        ASSERT(!ic_preflight_timed(root, local, old.source_id, log, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_producer_source_mismatch");
        ASSERT(access(log, F_OK) != 0); /* run_step must not even open its log. */
        ASSERT(!ic_preflight_timed(root, local, NULL, log, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_producer_source_id_unavailable");
        ASSERT(access(log, F_OK) != 0);
        ASSERT(ic_preflight_timed(root, local, current.source_id, log, why, sizeof(why)));
        ASSERT(unlink(log) == 0);
        ASSERT(ic_preflight_commit(root, local));
        ASSERT(zcl_dev_source_identity_capture(root, &history, why, sizeof(why)));
        ASSERT_STR_EQ(current.source_id, history.source_id);
        ASSERT(ic_preflight_timed(root, local, current.source_id, log, why, sizeof(why)));
        ASSERT(unlink(log) == 0);
        ASSERT(ic_preflight_bad_capture(root, local, current.source_id, log) == 0);
        /* Leave a prior-source plan for the original preparation regression. */
        ASSERT(ic_write(root, "sample.c", "int value = 4;\n"));
        ASSERT(ic_preflight_commit(root, local));
        PASS();
    } _test_next:;
    return failures;
}

static int ic_preflight_missing_hooks(const char *root, const char *local, const char *log)
{
    int failures = 0;
    char hooks[4096], saved[4096], marker[4096], why[512] = {0};
    bool moved = false;
    TEST("proof preflight: missing installed hooks refuse before original Make") {
        ASSERT(snprintf(hooks, sizeof(hooks), "%s/build/githooks", root) < (int)sizeof(hooks));
        ASSERT(snprintf(saved, sizeof(saved), "%s/build/saved-githooks", root) < (int)sizeof(saved));
        ASSERT(snprintf(marker, sizeof(marker), "%s/build/make-ran", root) < (int)sizeof(marker));
        ASSERT(unlink(marker) == 0);
        ASSERT(rename(hooks, saved) == 0); moved = true;
        struct dev_source_record source = {0};
        bool captured = zcl_dev_source_identity_capture(root, &source, why, sizeof(why));
        bool accepted = captured && ic_preflight_timed(root, local, source.source_id, log, why, sizeof(why));
        bool make_absent = access(marker, F_OK) != 0 && errno == ENOENT;
        bool log_absent = access(log, F_OK) != 0 && errno == ENOENT;
        bool restored = rename(saved, hooks) == 0;
        moved = !restored;
        fprintf(stderr, "[missing-hooks-fixture] captured=%d accepted=%d make_absent=%d log_absent=%d reason=%s\n",
            captured, accepted, make_absent, log_absent, why);
        ASSERT(captured && restored);
        ASSERT(!accepted);
        ASSERT_STR_EQ(why, "proof_generation_dependency_unavailable:build/githooks (make install-hooks)");
        ASSERT(make_absent && log_absent);
        PASS();
    } _test_next:;
    if (moved && rename(saved, hooks) != 0) failures++;
    return failures;
}

#if defined(__linux__)
static bool ic_original_plan_recovers_fixtures(
    const char *root, const char *local, const char *log)
{
    static const char *const fixtures[] = {
        "build/hotswap/zcl_rollback_fixture_a.so",
        "build/hotswap/zcl_rollback_fixture_b.so",
        "build/fixtures/rlc_child_v1",
        "build/fixtures/rlc_child_broken",
        "build/fixtures/otlp_startup_probe",
        "build/bin/z23-lint",
        "build/bin/z23-fleet-observe",
        "build/bin/gen_capability_inventory",
    };
    const size_t fixture_count = sizeof(fixtures) / sizeof(fixtures[0]);
    char path[4096], generation[4096], why[512];
    if (snprintf(generation, sizeof(generation), "%s/build/generation", root) >=
        (int)sizeof(generation)) return false;
    for (size_t i = 0; i < fixture_count; i++) {
        if (snprintf(path, sizeof(path), "%s/%s", root, fixtures[i]) >=
            (int)sizeof(path) || unlink(path) != 0)
            return false;
        if (zcl_dev_proof_test_generation_dependency(
                root, generation, fixtures[i], why, sizeof(why)) ||
            !strstr(why, "proof_generation_dependency_unavailable:"))
            return false;
    }
    if (!zcl_dev_proof_test_original_plan_prepare(
            root, local, log, why, sizeof(why))) return false;
    for (size_t i = 0; i < fixture_count; i++) {
        if (!zcl_dev_proof_test_generation_dependency(
                root, generation, fixtures[i], why, sizeof(why))) {
            fprintf(stderr, "[cold-proof-input] dependency=%s refused=%s\n", fixtures[i], why);
            return false;
        }
    }
    return true;
}
#endif

#if !defined(_WIN32)
struct ic_checkout_case {
    const char *mode;
    const char *reason;
    const char *status;
    bool success;
};

static bool ic_checkout_diagnostic_payload(const char *text,
                                            const struct ic_checkout_case *item)
{
    if (strcmp(item->mode, "wide") != 0)
        return strstr(text, "checkout fixture stderr\n") &&
            strstr(text, "output_truncated=0");
    char bound[96];
    snprintf(bound, sizeof(bound), "output_len=%zu captured_bytes=%zu ",
             (size_t)ZCL_DEVLOOP_OUTPUT_MAX - 1,
             (size_t)ZCL_DEVLOOP_OUTPUT_MAX - 1);
    return strstr(text, bound) && strstr(text, "output_truncated=1") &&
        strstr(text, "checkout fixture tail\n") &&
        !strstr(text, "checkout fixture stderr\n");
}

static bool ic_checkout_diagnostic_contents(const char *path,
                                            const struct ic_checkout_case *item)
{
    char text[ZCL_DEVLOOP_OUTPUT_MAX + 1024];
    size_t size = 0;
    struct stat st;
    bool ok = stat(path, &st) == 0 && (st.st_mode & 0777) == 0600 &&
        ic_failure_record_read(path, text, sizeof(text), &size);
    if (!ok) {
        printf("checkout diagnostic %s: private retained output missing\n", item->mode);
        return false;
    }
    const char *payload = strstr(text, "--- git worktree add output begin ---\n");
    size_t header_size = payload ? (size_t)(payload - text) : size;
    if (header_size > 512)
        header_size = 512;
    printf("checkout diagnostic mode=%s bytes=%zu header=%.*s\n",
           item->mode, size, (int)header_size, text);
    return size <= ZCL_DEVLOOP_OUTPUT_MAX + 1023 &&
        strstr(text, "attempt=checkout-diagnostic-fixture\n") &&
        strstr(text, "pair=fixture-local-fixture-base\n") &&
        strstr(text, item->reason) && strstr(text, item->status) &&
        ic_checkout_diagnostic_payload(text, item) &&
        strstr(text, "--- git worktree add output end ---\n");
}

static bool ic_checkout_diagnostic_case(const char *root, const char *child,
                                         const struct ic_checkout_case *item)
{
    char logs[4096], path[4608], why[128];
    if (snprintf(logs, sizeof(logs), "%s/%s", root, item->mode) >= (int)sizeof(logs) ||
        mkdir(logs, 0700) != 0 ||
        snprintf(path, sizeof(path), "%s/generation-checkout.log", logs) >= (int)sizeof(path))
        return false;
    const char *argv[] = {child, item->mode, NULL};
    bool result = zcl_dev_proof_test_checkout_command(".", logs, argv,
                                                      2000, why, sizeof(why));
    if (result != item->success)
        return false;
    if (item->success)
        return why[0] == '\0' && access(path, F_OK) != 0 && errno == ENOENT;
    return strcmp(why, "proof_generation_checkout_failed") == 0 &&
        ic_checkout_diagnostic_contents(path, item);
}

static bool ic_gitlink_diagnostic_case(const char *root, const char *child,
                                       const struct ic_checkout_case *item)
{
    char logs[4096], path[4608], why[128], text[ZCL_DEVLOOP_OUTPUT_MAX + 1024];
    size_t size = 0; struct stat st;
    if (snprintf(logs, sizeof(logs), "%s/gitlink-%s", root, item->mode) >= (int)sizeof(logs) ||
        mkdir(logs, 0700) != 0 ||
        snprintf(path, sizeof(path), "%s/generation-gitlink.log", logs) >= (int)sizeof(path)) return false;
    const char *argv[] = {child, item->mode, NULL};
    bool result = zcl_dev_proof_test_gitlink_command(".", logs, argv, 2000, why, sizeof(why));
    if (item->success)
        return result && why[0] == '\0' && access(path, F_OK) != 0 && errno == ENOENT;
    if (stat(path, &st) != 0) {
        printf("gitlink diagnostic: private retained output missing\n");
        return false;
    }
    return !result &&
        strcmp(why, "proof_generation_gitlink_checkout_failed") == 0 &&
        (st.st_mode & 0777) == 0600 &&
        ic_failure_record_read(path, text, sizeof(text), &size) &&
        strstr(text, item->reason) && strstr(text, item->status) &&
        ic_checkout_diagnostic_payload(text, item);
}

static bool ic_gitlink_diagnostic_cases(const char *root, const char *child)
{
    const struct ic_checkout_case cases[] = {
        {"ok", "", "", true},
        {"exit", "reason=git_submodule_update_exit_7", "rc=7 signal=0 timed_out=0", false},
        {"timeout", "reason=git_submodule_update_timeout", "timed_out=1", false},
        {"signal", "reason=git_submodule_update_signal_", "timed_out=0", false},
        {"wide", "reason=git_submodule_update_truncated", "output_truncated=1", false},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        ok = ic_gitlink_diagnostic_case(root, child, &cases[i]) && ok;
    return ok;
}

static bool ic_checkout_diagnostic_fixture(void)
{
    static const char source[] =
        "#include <stdio.h>\n#include <signal.h>\n#include <unistd.h>\n"
        "int main(int argc, char **argv)\n{\n"
        "    if (argc != 2) return 90;\n"
        "    if (argv[1][0] == 'o') return 0;\n"
        "    fputs(\"checkout fixture stderr\\n\", stderr);\n"
        "    fflush(stderr);\n"
        "    if (argv[1][0] == 't') { for (;;) pause(); }\n"
        "    if (argv[1][0] == 's') { raise(SIGTERM); return 91; }\n"
        "    if (argv[1][0] == 'w') {\n"
        "        for (unsigned i = 0; i < 131072; i++) fputc('x', stderr);\n"
        "        fputs(\"checkout fixture tail\\n\", stderr);\n"
        "        return 0;\n    }\n    return 7;\n}\n";
    char root[4096], cfile[4608], child[4608], signal_reason[96];
    test_make_tmpdir(root, sizeof(root), "checkout_diagnostic", "native");
    snprintf(cfile, sizeof(cfile), "%s/child.c", root);
    snprintf(child, sizeof(child), "%s/child", root);
    snprintf(signal_reason, sizeof(signal_reason), "reason=git_worktree_add_signal_%d", SIGTERM);
    const struct ic_checkout_case cases[] = {
        {"ok", "", "", true},
        {"exit", "reason=git_worktree_add_exit_7", "rc=7 signal=0 timed_out=0", false},
        {"timeout", "reason=git_worktree_add_timeout", "timed_out=1", false},
        {"signal", signal_reason, "timed_out=0", false},
        {"wide", "reason=git_worktree_add_truncated", "output_truncated=1", false},
    };
    const char *environment = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = environment ? strdup(environment) : NULL;
    if (environment && !saved) {
        (void)test_rm_rf_recursive(root);
        return false;
    }
    struct zcl_devloop_process_result compiled = {0};
    const char *compile[] = {"cc", "-std=c23", cfile, "-o", child, NULL};
    bool ok = setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 &&
        ic_write(root, "child.c", source) &&
        zcl_devloop_process_run(".", compile, 30000, &compiled) &&
        compiled.exit_code == 0 && !compiled.timed_out && !compiled.term_signal;
    if (ok)
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
            ok = ic_checkout_diagnostic_case(root, child, &cases[i]) && ok;
    if (ok) ok = ic_gitlink_diagnostic_cases(root, child);
    if (saved)
        (void)setenv("ZCL_DEVLOOP_TEST_PROCESS", saved, 1);
    else
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    free(saved);
    return test_rm_rf_recursive(root) == 0 && ok;
}
#endif

#endif
static int test_ic_checkout_diagnostics(void)
{
    int failures = 0;
    TEST("proof checkout: retain observed child cause and bounded private output") {
#if defined(_WIN32)
        printf("SKIP (checkout diagnostic fixture requires POSIX child signals)\n");
        goto _test_next;
#else
        ASSERT(ic_checkout_diagnostic_fixture());
        PASS();
#endif
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static bool ic_worktree_diagnostic_read(
    const char *root, char *text, size_t cap, size_t *size)
{
    char path[4096];
    struct stat st;
    return snprintf(path, sizeof(path), "%s/build/worktree-status.log", root) <
        (int)sizeof(path) && stat(path, &st) == 0 &&
        (st.st_mode & 0777) == 0600 &&
        ic_failure_record_read(path, text, cap, size);
}

static int ic_worktree_root_diagnostics(const char *root, const char *local)
{
    int failures = 0;
    char logs[4096], path[4096], why[256], saved[256];
    char text[ZCL_DEVLOOP_OUTPUT_MAX + 1024];
    size_t size = 0, saved_size = 0;
    TEST("proof root guard: clean and ignored inputs emit no diagnostic; actual dirty status stays private") {
        ASSERT(snprintf(logs, sizeof(logs), "%s/build", root) < (int)sizeof(logs));
        ASSERT(snprintf(path, sizeof(path), "%s/build/worktree-status.log", root) <
               (int)sizeof(path));
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        ASSERT(zcl_dev_proof_test_worktree_root_entry(root, local, logs, why, sizeof(why)));
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        ASSERT(ic_write(root, "vendor/.build.lock", ""));
        ASSERT(zcl_dev_proof_test_worktree_root_entry(root, local, logs, why, sizeof(why)));
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        ASSERT(snprintf(path, sizeof(path), "%s/sample.c", root) < (int)sizeof(path));
        ASSERT(ic_failure_record_read(path, saved, sizeof(saved), &saved_size));
        ASSERT(ic_write(root, "sample.c", "int dirty_status_fixture;\n"));
        ASSERT(!zcl_dev_proof_test_worktree_root_entry(root, local, logs, why, sizeof(why)));
        ASSERT_STR_EQ(why, "worktree_not_clean");
        ASSERT(ic_worktree_diagnostic_read(root, text, sizeof(text), &size));
        ASSERT(strstr(text, "phase=root_entry include_untracked=1 capture_ok=1 rc=0 signal=0") != NULL);
        ASSERT(strstr(text, "output_truncated=0 capacity_saturated=0") != NULL);
        ASSERT(strstr(text, "--- git status output begin ---\n M sample.c\n") != NULL);
        ASSERT(strstr(text, "--- git status output end ---\n") != NULL);
        ASSERT(ic_write(root, "sample.c", saved));
        PASS();
    }
    TEST("proof root guard: untracked status is retained and log failure cannot accept dirty source") {
        ASSERT(ic_write(root, "proof-status-untracked.c", "fixture\n"));
        ASSERT(!zcl_dev_proof_test_worktree_root_entry(root, local, logs, why, sizeof(why)));
        ASSERT_STR_EQ(why, "worktree_not_clean");
        ASSERT(ic_worktree_diagnostic_read(root, text, sizeof(text), &size));
        ASSERT(strstr(text, "?? proof-status-untracked.c\n") != NULL);
        ASSERT(snprintf(path, sizeof(path), "%s/sample.c", root) < (int)sizeof(path));
        ASSERT(!zcl_dev_proof_test_worktree_root_entry(root, local, path, why, sizeof(why)));
        ASSERT_STR_EQ(why, "worktree_not_clean");
        ASSERT(snprintf(path, sizeof(path), "%s/proof-status-untracked.c", root) <
               (int)sizeof(path));
        ASSERT(unlink(path) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ic_worktree_status_saturation(const char *root, const char *local)
{
    int failures = 0;
    char logs[4096], path[4096], name[224], why[256];
    char text[ZCL_DEVLOOP_OUTPUT_MAX + 1024];
    size_t size = 0;
    TEST("proof root guard: real saturated Git output remains refused and bounded in its private log") {
        ASSERT(snprintf(logs, sizeof(logs), "%s/build", root) < (int)sizeof(logs));
        for (size_t i = 0; i < 400; i++) {
            ASSERT(snprintf(name, sizeof(name), "status-%03zu-%0180zu.c", i, i) <
                   (int)sizeof(name));
            ASSERT(ic_write(root, name, ""));
        }
        ASSERT(!zcl_dev_proof_test_worktree_root_entry(root, local, logs, why, sizeof(why)));
        ASSERT_STR_EQ(why, "worktree_status_capture_truncated");
        ASSERT(ic_worktree_diagnostic_read(root, text, sizeof(text), &size));
        ASSERT(size <= ZCL_DEVLOOP_OUTPUT_MAX + 1024);
        ASSERT(strstr(text, "phase=root_entry include_untracked=1 capture_ok=0") != NULL);
        ASSERT(strstr(text, "output_truncated=1 capacity_saturated=1") != NULL);
        /* The existing capture is a tail and may begin within a row. */
        ASSERT(strstr(text, "--- git status output begin ---\n") != NULL);
        ASSERT(strstr(text, "\n?? status-") != NULL);
        char final_row[256];
        ASSERT(snprintf(final_row, sizeof(final_row), "\n?? %s\n", name) < (int)sizeof(final_row));
        ASSERT(strstr(text, final_row) != NULL);
        ASSERT(strstr(text, "--- git status output end ---\n") != NULL);
        for (size_t i = 0; i < 400; i++) {
            ASSERT(snprintf(path, sizeof(path), "%s/status-%03zu-%0180zu.c", root, i, i) <
                   (int)sizeof(path));
            ASSERT(unlink(path) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_original_plan_refreshes_before_sealing(void)
{
    int failures = 0;
    char *saved_process_env = NULL;
    bool process_env_changed = false;
    TEST("proof preparation: prior-commit plan refreshes without accepting stale or changed source") {
        const char *process_env = getenv("ZCL_DEVLOOP_TEST_PROCESS");
        if (process_env) {
            saved_process_env = zcl_strdup(process_env, "proof fixture process environment");
            ASSERT(saved_process_env != NULL);
        }
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        process_env_changed = true;
        char root[4096], local[65], log[4096], marker[4096], why[256];
        test_make_tmpdir(root, sizeof(root), "proof_plan", "prior_commit");
        ASSERT(ic_original_plan_fixture(root, local));
        ASSERT(snprintf(log, sizeof(log), "%s/build/prepare.log", root) <
               (int)sizeof(log));
        ASSERT(ic_preflight_cases(root, local, log) == 0);
        failures += ic_preflight_missing_hooks(root, local, log);
        ASSERT(ic_worktree_root_diagnostics(root, local) == 0);
        ASSERT(ic_worktree_status_saturation(root, local) == 0);
        /* A successful no-op cannot claim that the old commit's plan is
         * current. The actual source-identity verifier must reject it. */
        ASSERT(ic_write(root, "build/no-op", "1\n"));
        ASSERT(!zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                         why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_prepared_build_plan_source_changed");
        char plan_path[4096];
        ASSERT(snprintf(plan_path, sizeof(plan_path), "%s/build/dev-proof/plan.env", root) <
               (int)sizeof(plan_path));
        ASSERT(unlink(plan_path) == 0);
        ASSERT(!zcl_dev_proof_test_original_plan_prepare(root, local, log, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_prepared_build_plan_invalid");
        ASSERT(ic_write(root, "build/dev-proof/plan.env", "not-a-plan\n"));
        ASSERT(!zcl_dev_proof_test_original_plan_prepare(root, local, log, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_prepared_build_plan_invalid");
        static const char digest[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        ASSERT(ic_write_build_plan(root, digest, digest, "-O1", NULL));
        ASSERT(snprintf(marker, sizeof(marker), "%s/build/no-op", root) <
               (int)sizeof(marker));
        ASSERT(unlink(marker) == 0);
        ASSERT(zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                        why, sizeof(why)));
        ASSERT(snprintf(marker, sizeof(marker), "%s/build/dev-loop/restart.env", root) <
               (int)sizeof(marker));
        ASSERT(access(marker, F_OK) != 0 && errno == ENOENT);
#if defined(__linux__)
        ASSERT(ic_original_plan_recovers_fixtures(root, local, log));
#endif
        /* Idempotent preparation still obtains a verified current plan. */
        ASSERT(zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                        why, sizeof(why)));
        /* Use the repository's actual ignore rules and real native admission:
         * the persistent generated lock is output, nearby source is not. */
        ASSERT(ic_write(root, "vendor/.build.lock", ""));
        ASSERT(zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                        why, sizeof(why)));
        ASSERT(snprintf(marker, sizeof(marker), "%s/vendor/.build.lock", root) <
               (int)sizeof(marker));
        ASSERT(access(marker, F_OK) == 0);
        static const char *const negatives[] = {
            "vendor/.build.lock.c", "vendor/vendor_lock_input.h",
            "unrelated/vendor/.build.lock", "unexpected-source.c"
        };
        for (size_t i = 0; i < sizeof(negatives) / sizeof(negatives[0]); ++i) {
            ASSERT(ic_write(root, negatives[i], "fixture input\n"));
            ASSERT(!zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                             why, sizeof(why)));
            ASSERT_STR_EQ(why, "worktree_not_clean");
            char status_note[2048]; size_t status_size = 0;
            ASSERT(ic_worktree_diagnostic_read(root, status_note, sizeof(status_note), &status_size));
            ASSERT(strstr(status_note, "phase=original_plan_prepare include_untracked=1") != NULL);
            ASSERT(snprintf(marker, sizeof(marker), "%s/%s", root, negatives[i]) <
                   (int)sizeof(marker));
            ASSERT(unlink(marker) == 0);
        }
        ASSERT(ic_write(root, "build/fail", "1\n"));
        ASSERT(!zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                         why, sizeof(why)));
        ASSERT(strstr(why, "proof_original_plan_prepare_exit_") != NULL);
        ASSERT(snprintf(marker, sizeof(marker), "%s/build/fail", root) <
               (int)sizeof(marker));
        ASSERT(unlink(marker) == 0);
        /* Even a newly generated token for dirty source is not authority
         * to replace the exact commit requested by the caller. */
        ASSERT(ic_write(root, "build/change-source", "1\n"));
        ASSERT(!zcl_dev_proof_test_original_plan_prepare(root, local, log,
                                                         why, sizeof(why)));
        ASSERT_STR_EQ(why, "worktree_not_clean");
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    if (process_env_changed) {
        int restored = saved_process_env
            ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved_process_env, 1)
            : unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        if (restored != 0) {
            fprintf(stderr, "proof fixture: cannot restore process environment\n");
            failures++;
        }
    }
    free(saved_process_env);
    return failures;
}
#endif

/* The property the whole receipt rests on: one tree at two absolute paths
 * has one build identity. Until it did, a receipt was a statement about the
 * directory that produced it and meant nothing anywhere else. */
static int test_pw_identity_survives_a_second_checkout_path(void)
{
    int failures = 0;
    TEST("proof identity: two checkout paths, one set of roots") {
#if defined(_WIN32)
        ASSERT(true);
#else
        static const char epoch_a[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char epoch_b[] =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        static const char compiler_id_a[] =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        static const char compiler_id_b[] =
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        static const char mutation_a[] =
            "1111111111111111111111111111111111111111111111111111111111111111";
        static const char mutation_b[] =
            "2222222222222222222222222222222222222222222222222222222222222222";
        char root_a[4096], root_b[4096];
        test_make_tmpdir(root_a, sizeof(root_a), "proof_identity",
                         "checkout_a");
        test_make_tmpdir(root_b, sizeof(root_b), "proof_identity",
                         "checkout_b_longer_name");
        ASSERT(strcmp(root_a, root_b) != 0);
        ASSERT(ic_write_build_plan_mutation(root_a, epoch_a, compiler_id_a,
                                            "-O2", mutation_a, NULL));
        ASSERT(ic_write_build_plan_mutation(root_b, epoch_b, compiler_id_b,
                                            "-O2", mutation_b, NULL));
        struct zcl_dev_proof_build_identity_v1 a = {0}, b = {0};
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root_a, &a, NULL, 0));
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root_b, &b, NULL, 0));
        ASSERT(memcmp(&a, &b, sizeof(a)) == 0);
        /* Location-independent graph equality never authorizes the other
         * checkout's inode/timestamp token. Each plan keeps its own binding. */
        char why[160];
        ASSERT(zcl_dev_proof_build_plan_verify(root_a, &a, mutation_a,
                                                why, sizeof(why)));
        ASSERT(zcl_dev_proof_build_plan_verify(root_b, &a, mutation_b,
                                                why, sizeof(why)));
        ASSERT(!zcl_dev_proof_build_plan_verify(root_a, &a, mutation_b,
                                                 why, sizeof(why)));
        ASSERT(strstr(why, "mutation_changed") != NULL);
        ASSERT(!zcl_dev_proof_build_plan_verify(root_b, &a, mutation_a,
                                                 why, sizeof(why)));
        ASSERT(strstr(why, "mutation_changed") != NULL);
        /* Equal-because-empty would satisfy the line above and prove
         * nothing, so every root has to carry something. */
        ASSERT(ic_root_set(a.compiler) && ic_root_set(a.flags) &&
               ic_root_set(a.environment) && ic_root_set(a.build_graph));
        /* compiler_root is the toolchain capsule, not a hash of the plan. */
        struct vcs_toolchain_capsule_v1 capsule;
        uint8_t capsule_root[32];
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, capsule_root));
        ASSERT(memcmp(a.compiler, capsule_root, 32) == 0);
        /* A checkout root a prefix rewrite cannot model is refused rather
         * than half-applied. */
        struct zcl_dev_proof_build_identity_v1 refused = {0};
        ASSERT(!zcl_dev_proof_build_identity_v1_capture("/", &refused, NULL, 0));
        ASSERT(!zcl_dev_proof_build_identity_v1_capture(root_a, NULL, NULL, 0));
        const char *invalid_mutations[] = {
            NULL, "", "not-a-mutation",
            "111111111111111111111111111111111111111111111111111111111111111",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        };
        for (size_t i = 0; i < sizeof(invalid_mutations) /
                                  sizeof(invalid_mutations[0]); i++) {
            ASSERT(ic_write_build_plan_mutation(root_a, epoch_a, compiler_id_a,
                "-O2", invalid_mutations[i], NULL));
            ASSERT(!zcl_dev_proof_build_identity_v1_capture(root_a, &refused,
                                                           NULL, 0));
            ASSERT(!zcl_dev_proof_build_plan_verify(root_a, &a, mutation_a,
                                                     why, sizeof(why)));
            ASSERT(strstr(why, "unavailable") != NULL);
        }
        /* Even identical duplicate bindings are ambiguous and refused. */
        ASSERT(ic_write_build_plan_mutation(root_a, epoch_a, compiler_id_a,
            "-O2", mutation_a,
            "BASE_GENERATION=1111111111111111111111111111111111111111111111111111111111111111\n"));
        ASSERT(!zcl_dev_proof_build_identity_v1_capture(root_a, &refused, NULL, 0));
        ASSERT(!zcl_dev_proof_build_plan_verify(root_a, &a, mutation_a,
                                                 why, sizeof(why)));
        ASSERT(strstr(why, "unavailable") != NULL);
        /* The four roots this box puts in a receipt, printed so two boxes
         * can be compared without either running a proof. */
        char compiler_hex[65], flags_hex[65], environment_hex[65];
        char build_graph_hex[65];
        zcl_hex_encode(a.compiler, 32, compiler_hex);
        zcl_hex_encode(a.flags, 32, flags_hex);
        zcl_hex_encode(a.environment, 32, environment_hex);
        zcl_hex_encode(a.build_graph, 32, build_graph_hex);
        printf("impact_composition: proof build identity compiler=%s "
               "flags=%s environment=%s build_graph=%s\n",
               compiler_hex, flags_hex, environment_hex, build_graph_hex);
        ASSERT(test_rm_rf_recursive(root_a) == 0);
        ASSERT(test_rm_rf_recursive(root_b) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* Each root answers one question, and moving one input moves exactly one
 * root. A root that moved for someone else's reason is a root nobody can
 * read. */
static int test_pw_identity_keeps_its_four_roots_apart(void)
{
    int failures = 0;
    TEST("proof identity: one input moves exactly one root") {
#if defined(_WIN32)
        ASSERT(true);
#else
        static const char epoch[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char compiler_id[] =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        char root[4096];
        test_make_tmpdir(root, sizeof(root), "proof_identity", "separation");
        struct zcl_dev_proof_build_identity_v1 baseline = {0}, moved = {0};
        ASSERT(ic_write_build_plan(root, epoch, compiler_id, "-O2", NULL));
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root, &baseline, NULL, 0));
        char why[160];

        /* A flag the plan passes moves flags_root and nothing else. */
        ASSERT(ic_write_build_plan(root, epoch, compiler_id, "-O0", NULL));
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root, &moved, NULL, 0));
        ASSERT(memcmp(moved.flags, baseline.flags, 32) != 0);
        ASSERT(memcmp(moved.compiler, baseline.compiler, 32) == 0);
        ASSERT(memcmp(moved.environment, baseline.environment, 32) == 0);
        ASSERT(memcmp(moved.build_graph, baseline.build_graph, 32) == 0);
        ASSERT(!zcl_dev_proof_build_plan_verify(root, &baseline, compiler_id,
                                                 why, sizeof(why)));
        ASSERT(strstr(why, "flags_changed") != NULL);

        /* A plan line this build has never heard of lands in the build
         * graph. It must never be silently dropped: an input nobody hashes
         * is an input nobody notices changing. */
        ASSERT(ic_write_build_plan(root, epoch, compiler_id, "-O2",
                                   "DEV_SOMETHING_NEW=1\n"));
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root, &moved, NULL, 0));
        ASSERT(memcmp(moved.build_graph, baseline.build_graph, 32) != 0);
        ASSERT(memcmp(moved.compiler, baseline.compiler, 32) == 0);
        ASSERT(memcmp(moved.flags, baseline.flags, 32) == 0);
        ASSERT(memcmp(moved.environment, baseline.environment, 32) == 0);

        ASSERT(!zcl_dev_proof_build_plan_verify(root, &baseline, compiler_id,
                                                 why, sizeof(why)));
        ASSERT(strstr(why, "graph_changed") != NULL);

        /* A plan line that is not KEY=VALUE is refused, not guessed at. */
        ASSERT(ic_write_build_plan(root, epoch, compiler_id, "-O2",
                                   "a line with no equals sign\n"));
        ASSERT(!zcl_dev_proof_build_identity_v1_capture(root, &moved, NULL, 0));
        ASSERT(ic_write_build_plan(root, epoch, compiler_id, "-O2", NULL));

        /* An environment variable that reaches the compiler without going
         * through a flag moves environment_root and nothing else. */
        const char *saved_cflags = getenv("CFLAGS");
        char restore_cflags[4096] = {0};
        if (saved_cflags)
            snprintf(restore_cflags, sizeof(restore_cflags), "%s",
                     saved_cflags);
        ASSERT(setenv("CFLAGS", "-fsanitize=undefined", 1) == 0);
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root, &moved, NULL, 0));
        ASSERT(memcmp(moved.environment, baseline.environment, 32) != 0);
        ASSERT(memcmp(moved.compiler, baseline.compiler, 32) == 0);
        ASSERT(memcmp(moved.flags, baseline.flags, 32) == 0);
        ASSERT(memcmp(moved.build_graph, baseline.build_graph, 32) == 0);
        if (saved_cflags)
            ASSERT(setenv("CFLAGS", restore_cflags, 1) == 0);
        else
            ASSERT(unsetenv("CFLAGS") == 0);

        /* PATH moves nothing. It used to move environment_root, which is
         * why two boxes with one toolchain could never agree; the compiler
         * is identified by the bytes of the driver it resolves, not by the
         * search order that would have found it. */
        const char *saved_path = getenv("PATH");
        char restore_path[8192] = {0}, reordered[8192];
        ASSERT(saved_path != NULL);
        snprintf(restore_path, sizeof(restore_path), "%s", saved_path);
        ASSERT(snprintf(reordered, sizeof(reordered), "/nonexistent-probe:%s",
                        restore_path) < (int)sizeof(reordered));
        ASSERT(setenv("PATH", reordered, 1) == 0);
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root, &moved, NULL, 0));
        ASSERT(setenv("PATH", restore_path, 1) == 0);
        ASSERT(memcmp(&moved, &baseline, sizeof(moved)) == 0);

        /* A different compiler binary still moves compiler_root: the
         * capsule carries the driver's bytes, so replacing the driver
         * changes the root even though no path changed. */
        struct vcs_toolchain_capsule_v1 capsule, swapped;
        uint8_t here[32], elsewhere[32];
        ASSERT(vcs_toolchain_capsule_v1_capture(&capsule));
        ASSERT(vcs_toolchain_capsule_v1_root(&capsule, here));
        swapped = capsule;
        swapped.compiler_driver_sha3[0] ^= 1u;
        ASSERT(vcs_toolchain_capsule_v1_root(&swapped, elsewhere));
        ASSERT(memcmp(here, elsewhere, 32) != 0);
        ASSERT(memcmp(here, baseline.compiler, 32) == 0);

        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* A fresh checkout has no proof metadata until the proof plan target runs.
 * Two landing trains
 * lost proof attempts to "proof_toolchain_or_policy_unavailable" without it
 * ever naming that file or the command that produces it; this pins the
 * exact refusal text so it cannot regress back into the umbrella reason. */
static int test_pw_identity_names_missing_restart_env(void)
{
    int failures = 0;
    TEST("proof identity: absent plan.env names the path and the fix") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096];
        test_make_tmpdir(root, sizeof(root), "proof_identity",
                         "no_restart_env");
        char expect_path[4096];
        ASSERT(snprintf(expect_path, sizeof(expect_path),
                        "%s/build/dev-proof/plan.env", root) <
               (int)sizeof(expect_path));
        struct zcl_dev_proof_build_identity_v1 identity = {0};
        char why[sizeof(expect_path) + sizeof("proof_plan_missing: (make dev-proof-plan)")] = {0};
        ASSERT(!zcl_dev_proof_build_identity_v1_capture(root, &identity, why,
                                                        sizeof(why)));
        char expect_why[sizeof(why)];
        ASSERT(snprintf(expect_why, sizeof(expect_why),
                        "proof_plan_missing:%s (make dev-proof-plan)",
                        expect_path) < (int)sizeof(expect_why));
        ASSERT(strcmp(why, expect_why) == 0);
        /* A NULL why buffer must not crash the caller: it is the ordinary
         * shape at the two donor/warm call sites that do not report why. */
        ASSERT(!zcl_dev_proof_build_identity_v1_capture(root, &identity, NULL,
                                                        0));
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* A receipt whose roots were derived under the old meaning is named, not
 * compared. Comparing it would ask whether a hash of a checkout path equals
 * a hash of a toolchain. */
static int test_ic_proof_producer_source_qualification(void)
{
    int failures = 0;
    static const char candidate[] =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char stale[] =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    static const char zero[] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    static const char upper[] =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    TEST("proof producer: complete source identity rejects stale selection policy") {
        char why[128];
        ASSERT(zcl_dev_proof_producer_source_qualified(candidate, candidate,
                                                       why, sizeof(why)));
        ASSERT_STR_EQ(why, "");
        const char *compiled_source = zcl_build_source_id_sha256();
        ASSERT(zcl_dev_proof_producer_source_qualified(compiled_source,
            compiled_source, why, sizeof(why)));
        /* A newly registered group and a same-ID family/impact change both
         * change complete source identity; neither can use old metadata. */
        ASSERT(!zcl_dev_proof_producer_source_qualified(candidate, stale,
                                                        why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_producer_source_mismatch");
        const char *invalid[] = {NULL, "", zero, upper, "abc"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            ASSERT(!zcl_dev_proof_producer_source_qualified(candidate,
                invalid[i], why, sizeof(why)));
            ASSERT_STR_EQ(why, "proof_producer_source_id_unavailable");
        }
        ASSERT(!zcl_dev_proof_producer_source_qualified(zero, candidate,
                                                        why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_candidate_source_id_invalid");
        ASSERT(!zcl_dev_proof_generation_source_qualified("unused", zero,
                                                        candidate, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_candidate_source_id_invalid");
        ASSERT(!zcl_dev_proof_generation_source_qualified("unused", candidate,
                                                        upper, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_producer_source_id_unavailable");
        ASSERT(zcl_dev_proof_test_failure_no_verdict("proof_producer_source_mismatch"));
        ASSERT(!zcl_dev_proof_test_failure_no_verdict("proof_generation_source_mismatch"));
        ASSERT(!zcl_dev_proof_test_failure_no_verdict("proof_original_source_recapture_unavailable"));
        ASSERT(!zcl_dev_proof_test_failure_no_verdict("proof_original_source_changed_during_generation"));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_proof_reply_serializes(const struct zcl_command_reply *reply);

static int test_ic_proof_producer_recovery(void)
{
    int failures = 0;
    TEST("proof producer: stale driver reports exact candidate producer recovery") {
        struct zcl_dev_proof_status status = {0};
        status.state = ZCL_DEV_PROOF_STATE_NO_VERDICT;
        snprintf(status.root, sizeof(status.root), "/fixture/candidate");
        snprintf(status.local_commit, sizeof(status.local_commit),
                 "1111111111111111111111111111111111111111");
        snprintf(status.remote_base, sizeof(status.remote_base),
                 "2222222222222222222222222222222222222222");
        snprintf(status.detail, sizeof(status.detail),
                 "proof_producer_source_mismatch");
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_step_conclude(&reply, 1, &status);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(reply.error.code, "PROOF_NO_VERDICT");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")), "no_verdict");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "producer_executable")),
                      "/fixture/candidate/build/bin/z23-dev");
        ASSERT(strstr(reply.error.next_action, "devbuild --wait") != NULL);
        ASSERT_STR_EQ(reply.next[0].command, "dev.proof.retry");
        ASSERT(ic_proof_reply_serializes(&reply));
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_receipt_refuses_an_older_root_policy(void)
{
    int failures = 0;
    static const char local[] =
        "1111111111111111111111111111111111111111";
    static const char base[] =
        "2222222222222222222222222222222222222222";
    TEST("proof identity: a receipt from the old root policy is refused") {
        struct zcl_dev_acceptance_receipt_v1 receipt =
            ic_valid_dev_proof_receipt();
        char why[128];
        ASSERT(zcl_dev_proof_receipt_validate(&receipt, local, base,
                                              why, sizeof(why)));
        ASSERT(ZCL_DEV_PROOF_POLICY_VERSION >= 5u);
        struct zcl_dev_acceptance_receipt_v1 old = receipt;
        old.policy_version = 4u; /* did not qualify the compiled selector */
        ASSERT(zcl_dev_proof_receipt_seal(&old));
        ASSERT(!zcl_dev_proof_receipt_validate(&old, local, base,
                                               why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_schema_old") == 0);
        old.policy_version = 2u; /* graph still bound a host-local mutation */
        ASSERT(zcl_dev_proof_receipt_seal(&old));
        ASSERT(!zcl_dev_proof_receipt_validate(&old, local, base,
                                               why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_schema_old") == 0);
        struct zcl_dev_acceptance_receipt_v1 newer = receipt;
        newer.policy_version = ZCL_DEV_PROOF_POLICY_VERSION + 1u;
        ASSERT(zcl_dev_proof_receipt_seal(&newer));
        ASSERT(!zcl_dev_proof_receipt_validate(&newer, local, base,
                                               why, sizeof(why)));
        ASSERT(strcmp(why, "receipt_schema_newer_than_this_build") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The one line a developer reads beside an admitted receipt: what the
 * sidecar warm_sidecar_write() left behind, turned into "warm-start from
 * donor <id>" or "cold: <typed reason>" -- never prose, never a env-var
 * name, and never silent about which of the two happened. */
static int test_pw_status_line_reports_warm_or_typed_cold(void)
{
    int failures = 0;
    TEST("proof warm start: the status line names the donor or the typed "
        "cold reason") {
        char root[4096];
        test_make_tmpdir(root, sizeof(root), "proof_warm", "statusline");
        char sidecar[4096];
        ASSERT(snprintf(sidecar, sizeof(sidecar), "%s/x.warmstart", root) >
              0);
        char line[256];
        /* warm=1 with a donor tag reports the donor. */
        ASSERT(ic_write(root, "x.warmstart",
                        "zcl.dev_proof_warmstart.v1\nwarm=1\n"
                        "donor=abc123donor\ndonor_local="
                        "4444444444444444444444444444444444444444\n"
                        "files_linked=12\nbytes_linked=4096\n"
                        "compile_mode=reused\ncompile_ms=10\n"
                        "bundle_ms=5\nreason=-\n"));
        ASSERT(zcl_dev_proof_test_warm_status_line(sidecar, line,
                                                   sizeof(line)));
        ASSERT(strcmp(line, "warm-start from donor abc123donor") == 0);
        /* warm=0 with a typed reason reports that reason, not prose. */
        ASSERT(ic_write(root, "x.warmstart",
                        "zcl.dev_proof_warmstart.v1\nwarm=0\ndonor=-\n"
                        "donor_local=-\nfiles_linked=0\nbytes_linked=0\n"
                        "compile_mode=built\ncompile_ms=9000\n"
                        "bundle_ms=0\nreason=no_eligible_donor\n"));
        ASSERT(zcl_dev_proof_test_warm_status_line(sidecar, line,
                                                   sizeof(line)));
        ASSERT(strcmp(line, "cold: no_eligible_donor") == 0);
        /* The opt-out switch's own reason surfaces the same way. */
        ASSERT(ic_write(root, "x.warmstart",
                        "zcl.dev_proof_warmstart.v1\nwarm=0\ndonor=-\n"
                        "donor_local=-\nfiles_linked=0\nbytes_linked=0\n"
                        "compile_mode=built\ncompile_ms=9000\n"
                        "bundle_ms=0\nreason=disabled\n"));
        ASSERT(zcl_dev_proof_test_warm_status_line(sidecar, line,
                                                   sizeof(line)));
        ASSERT(strcmp(line, "cold: disabled") == 0);
        /* A missing sidecar (no compile ran this cycle, e.g. a
         * cycle-reused receipt) refuses rather than fabricating a line;
         * the caller's own fixed fallback stands. */
        char missing[4096];
        ASSERT(snprintf(missing, sizeof(missing), "%s/none.warmstart",
                        root) > 0);
        ASSERT(!zcl_dev_proof_test_warm_status_line(missing, line,
                                                     sizeof(line)));
        /* A foreign or truncated file refuses the same way. */
        ASSERT(ic_write(root, "x.warmstart", "not-the-right-schema\n"));
        ASSERT(!zcl_dev_proof_test_warm_status_line(sidecar, line,
                                                     sizeof(line)));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The opt-out switch the production prepare gates on. Proves each
 * spelling forces cold and that anything else (including unset) leaves
 * warm start armed. Restores the prior value: the variable is
 * process-global. */
static int test_pw_disable_switch_forces_cold(void)
{
    int failures = 0;
    TEST("proof warm start: opt-out switch forces cold") {
#if defined(_WIN32)
        ASSERT(true);
#else
        const char *prior = getenv("ZCL_DEV_PROOF_WARM");
        char saved[256] = {0};
        bool had = prior != NULL;
        if (had) (void)snprintf(saved, sizeof(saved), "%s", prior);
        unsetenv("ZCL_DEV_PROOF_WARM");
        ASSERT(!zcl_dev_proof_warm_disabled());
        ASSERT(setenv("ZCL_DEV_PROOF_WARM", "0", 1) == 0);
        ASSERT(zcl_dev_proof_warm_disabled());
        ASSERT(setenv("ZCL_DEV_PROOF_WARM", "off", 1) == 0);
        ASSERT(zcl_dev_proof_warm_disabled());
        ASSERT(setenv("ZCL_DEV_PROOF_WARM", "no", 1) == 0);
        ASSERT(zcl_dev_proof_warm_disabled());
        ASSERT(setenv("ZCL_DEV_PROOF_WARM", "1", 1) == 0);
        ASSERT(!zcl_dev_proof_warm_disabled());
        ASSERT(setenv("ZCL_DEV_PROOF_WARM", "", 1) == 0);
        ASSERT(!zcl_dev_proof_warm_disabled());
        if (had)
            ASSERT(setenv("ZCL_DEV_PROOF_WARM", saved, 1) == 0);
        else
            ASSERT(unsetenv("ZCL_DEV_PROOF_WARM") == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* The link/copy decision, proven against inodes. Linked outputs share the
 * donor's inode; the test rebuilds one through staging plus rename (the
 * epoch publisher's exact semantics) and proves the donor keeps its bytes
 * and inode. The copied wrapper owns its inode; the test rewrites it in
 * place and proves the donor is untouched. */
static int test_pw_seed_links_replaces_and_copies(void)
{
    int failures = 0;
    TEST("proof warm start: seed links, replace and rewrite spare donor") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], donor[4096], gen[4096], gen_src[4096];
        test_make_tmpdir(root, sizeof(root), "proof_warm", "seed");
        ASSERT(snprintf(donor, sizeof(donor), "%s/donor/build", root) > 0);
        ASSERT(snprintf(gen, sizeof(gen), "%s/gen/build", root) > 0);
        ASSERT(snprintf(gen_src, sizeof(gen_src), "%s/gen", root) > 0);
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/mod/a.o",
                        "OBJECT-A-V1"));
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/mod/a.d", "DEP-A"));
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/sub/b.o",
                        "OBJECT-B-V1!"));
        ASSERT(ic_write(root, "donor/build/bin/zcc", "WRAPPER-V1"));
        /* Decoys the seed must never touch: live state, crash staging, and
         * in-place outputs. The product binary is seeded — as a copy on its
         * own inode, the executed-file rule, same as the wrapper. */
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/.build-session",
                        "SESSION"));
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/.leases/L1",
                        "LEASE"));
        ASSERT(ic_write(root,
                        "donor/build/obj/epochs/E/.stale.compile.9/p.o",
                        "PARTIAL"));
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/mod/tool",
                        "BINARY"));
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/mod/lib.a",
                        "ARCHIVE"));
        ASSERT(ic_write(root, "donor/build/obj/.hidden/x.o", "HIDDEN"));
        ASSERT(ic_write(root, "donor/build/bin/z23-dev", "PRODUCT"));
        ASSERT(ic_write(root, "donor/build/fuzz-obj/src/changed.d",
                        "build/fuzz-obj/changed.o: src/changed.c\n"));
        /* A dependency room: its dependency files must arrive on their own
         * inodes, and its loadable module is not seeded at all. */
        ASSERT(ic_write(root, "donor/build/hotswap/zcl_rollback_fixture_a.d",
                        "ROOM-DEP-A"));
        ASSERT(ic_write(root, "donor/build/hotswap/fixture.so", "MODULE"));
        ASSERT(ic_write(root, "gen/src/changed.c",
                        "int changed(void){return 1;}\n"));
        ASSERT(ic_write(root, "gen/src/same.c", "int same(void){return 0;}\n"));
        static const char *const changed[] = {"src/changed.c"};
        struct zcl_dev_proof_warm_stats stats = {0};
        ASSERT(zcl_dev_proof_warm_seed_and_retime(donor, gen, gen_src, true,
                                                  changed, 1, &stats));
        ASSERT(stats.files_linked == 6);
        ASSERT(stats.bytes_linked == strlen("OBJECT-A-V1") +
               strlen("DEP-A") + strlen("OBJECT-B-V1!") +
               strlen("WRAPPER-V1") + strlen("ROOM-DEP-A") +
               strlen("PRODUCT"));
        char gen_fuzz[4096];
        ASSERT(snprintf(gen_fuzz, sizeof(gen_fuzz),
                        "%s/fuzz-obj/src/changed.d", gen) > 0);
        ASSERT(access(gen_fuzz, F_OK) != 0);
        char gen_a_o[4096], donor_a_o[4096], gen_zcc[4096], donor_zcc[4096];
        ASSERT(snprintf(gen_a_o, sizeof(gen_a_o),
                        "%s/obj/epochs/E/mod/a.o", gen) > 0);
        ASSERT(snprintf(donor_a_o, sizeof(donor_a_o),
                        "%s/obj/epochs/E/mod/a.o", donor) > 0);
        ASSERT(snprintf(gen_zcc, sizeof(gen_zcc), "%s/bin/zcc", gen) > 0);
        ASSERT(snprintf(donor_zcc, sizeof(donor_zcc), "%s/bin/zcc",
                        donor) > 0);
        unsigned long long gen_a_ino = 0, donor_a_ino = 0;
        unsigned long long gen_zcc_ino = 0, donor_zcc_ino = 0;
        ASSERT(pw_stat_ino(gen_a_o, &gen_a_ino));
        ASSERT(pw_stat_ino(donor_a_o, &donor_a_ino));
#if defined(__APPLE__)
        ASSERT(gen_a_ino != donor_a_ino);
#else
        ASSERT(gen_a_ino == donor_a_ino);
#endif
        ASSERT(pw_stat_ino(gen_zcc, &gen_zcc_ino));
        ASSERT(pw_stat_ino(donor_zcc, &donor_zcc_ino));
        ASSERT(gen_zcc_ino != donor_zcc_ino);
        char buf[64];
        ASSERT(pw_read_all(gen_zcc, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "WRAPPER-V1") == 0);
        /* Hardlink isolation for the dependency room: same bytes, own inode.
         * A shared inode here is what the landing proof's
         * check-no-hardlink-seeding gate refused after every test group had
         * already passed. */
        char gen_room[4096], donor_room[4096];
        unsigned long long gen_room_ino = 0, donor_room_ino = 0;
        ASSERT(snprintf(gen_room, sizeof(gen_room),
                        "%s/hotswap/zcl_rollback_fixture_a.d", gen) > 0);
        ASSERT(snprintf(donor_room, sizeof(donor_room),
                        "%s/hotswap/zcl_rollback_fixture_a.d", donor) > 0);
        ASSERT(pw_stat_ino(gen_room, &gen_room_ino));
        ASSERT(pw_stat_ino(donor_room, &donor_room_ino));
        ASSERT(gen_room_ino != donor_room_ino);
        ASSERT(pw_read_all(gen_room, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "ROOM-DEP-A") == 0);
        /* The product binary is copied too: seeded so a warm proof need not
         * relink the admitted executables, owned so a relink in either tree
         * can never reach the other's bytes. */
        char gen_prod[4096], donor_prod[4096];
        unsigned long long gen_prod_ino = 0, donor_prod_ino = 0;
        ASSERT(snprintf(gen_prod, sizeof(gen_prod), "%s/bin/z23-dev",
                        gen) > 0);
        ASSERT(snprintf(donor_prod, sizeof(donor_prod), "%s/bin/z23-dev",
                        donor) > 0);
        ASSERT(pw_stat_ino(gen_prod, &gen_prod_ino));
        ASSERT(pw_stat_ino(donor_prod, &donor_prod_ino));
        ASSERT(gen_prod_ino != donor_prod_ino);
        ASSERT(pw_read_all(gen_prod, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "PRODUCT") == 0);
        /* Decoys never arrive. */
        char probe[4096];
        static const char *const absent[] = {
            "obj/epochs/E/.build-session",
            "obj/epochs/E/.leases/L1",
            "obj/epochs/E/.stale.compile.9/p.o",
            "obj/epochs/E/mod/tool",
            "obj/epochs/E/mod/lib.a",
            "obj/.hidden/x.o",
            "hotswap/fixture.so",
        };
        for (size_t i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
            ASSERT(snprintf(probe, sizeof(probe), "%s/%s", gen,
                            absent[i]) > 0);
            ASSERT(access(probe, F_OK) != 0);
        }
        /* Timestamp graph: changed is newer than the seeds, untouched
         * sources are older. */
        bool ok = false;
        char changed_c[4096], same_c[4096];
        ASSERT(snprintf(changed_c, sizeof(changed_c), "%s/src/changed.c",
                        gen_src) > 0);
        ASSERT(snprintf(same_c, sizeof(same_c), "%s/src/same.c",
                        gen_src) > 0);
        long long seed_ns = pw_mtime_ns(gen_a_o, &ok);
        ASSERT(ok);
        long long changed_ns = pw_mtime_ns(changed_c, &ok);
        ASSERT(ok);
        long long same_ns = pw_mtime_ns(same_c, &ok);
        ASSERT(ok);
        ASSERT(changed_ns > seed_ns);
        ASSERT(seed_ns > same_ns);
#if defined(__APPLE__)
        /* A hostile build need not use the cooperative publisher. Writing
         * the allowed path in place must still leave the donor intact. */
        ASSERT(ic_write(root, "gen/build/obj/epochs/E/mod/a.o", "HOSTILE"));
        ASSERT(pw_read_all(donor_a_o, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "OBJECT-A-V1") == 0);
#endif
        /* Publisher semantics: rebuild through staging plus rename. The
         * donor keeps its bytes and its inode; the new object diverges. */
        ASSERT(ic_write(root, "gen/build/obj/epochs/E/mod/a.o.new",
                        "OBJECT-A-V2"));
        char gen_a_new[4096];
        ASSERT(snprintf(gen_a_new, sizeof(gen_a_new),
                        "%s/obj/epochs/E/mod/a.o.new", gen) > 0);
        ASSERT(rename(gen_a_new, gen_a_o) == 0);
        ASSERT(pw_read_all(donor_a_o, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "OBJECT-A-V1") == 0);
        ASSERT(pw_stat_ino(donor_a_o, &donor_a_ino));
        ASSERT(pw_stat_ino(gen_a_o, &gen_a_ino));
        ASSERT(gen_a_ino != donor_a_ino);
        ASSERT(pw_read_all(gen_a_o, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "OBJECT-A-V2") == 0);
        /* Copy semantics: rewrite the new wrapper in place. The donor
         * keeps its bytes on its own inode. */
        FILE *rewrite = fopen(gen_zcc, "r+b");
        ASSERT(rewrite != NULL);
        ASSERT(fwrite("MUTATED!!!", 1, strlen("MUTATED!!!"), rewrite) ==
               strlen("MUTATED!!!"));
        ASSERT(fclose(rewrite) == 0);
        ASSERT(pw_read_all(donor_zcc, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "WRAPPER-V1") == 0);
        ASSERT(pw_stat_ino(donor_zcc, &donor_zcc_ino));
        ASSERT(pw_stat_ino(gen_zcc, &gen_zcc_ino));
        ASSERT(gen_zcc_ino != donor_zcc_ino);
        /* Same in-place rewrite proof for the seeded product binary. */
        rewrite = fopen(gen_prod, "r+b");
        ASSERT(rewrite != NULL);
        ASSERT(fwrite("MUTATED!!!", 1, strlen("MUTATED!!!"), rewrite) ==
               strlen("MUTATED!!!"));
        ASSERT(fclose(rewrite) == 0);
        ASSERT(pw_read_all(donor_prod, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "PRODUCT") == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}


#if !defined(_WIN32)
/* Hold an exclusive lock on `path` for `hold_ms` in a child, the way one
 * `dev land step` holds the queue's step lock for its whole run. The pipe
 * makes the hold observable: the parent reads one byte once the lock is
 * actually taken, so the measurement below is never racing the fork. */
static pid_t ic_step_lock_holder(const char *path, int hold_ms)
{
    int ready[2];
    pid_t child;
    char byte = 0;
    if (pipe(ready) != 0) return -1;
    child = fork();
    if (child < 0) {
        (void)close(ready[0]);
        (void)close(ready[1]);
        return -1;
    }
    if (child == 0) {
        int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        (void)close(ready[0]);
        if (fd < 0 || flock(fd, LOCK_EX) != 0) _exit(3);
         TEST_DISCARD(write(ready[1], "1", 1));
        (void)close(ready[1]);
        platform_sleep_ms(hold_ms);
        _exit(0);
    }
    (void)close(ready[1]);
    if (read(ready[0], &byte, 1) != 1) byte = 0;
    (void)close(ready[0]);
    if (byte != '1') {
        (void)waitpid(child, NULL, 0);
        return -1;
    }
    return child;
}
#endif

/* The resident proof worker shares the landing step lock before it claims a
 * queued request. It used to make ONE non-blocking attempt per reactor
 * iteration, about once a second, while every `dev land step` — including
 * the sub-second ones that only read proof state — holds that lock
 * exclusively for its whole run. flock() offers a non-blocking waiter no
 * fairness and no wake on release, so a keeper stepping in a loop starved
 * the queued proof: measured on train 53, 15 of a 27 minute landing sat
 * between "request queued" and "attempt started" while every step answered
 * ok. The worker now re-tries inside a bounded window and takes the lock at
 * the release. */
static int test_ic_landing_step_share_waits_out_a_step(void)
{
    int failures = 0;
    TEST("landing proof: the step-lock share waits out a step instead of starving") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[1024], lock[1200];
        pid_t holder;
        int64_t started, elapsed_ms;
        test_make_tmpdir(root, sizeof(root), "proof_step", "share");
        ASSERT(snprintf(lock, sizeof(lock), "%s/step.lock", root) > 0 &&
               (size_t)snprintf(lock, sizeof(lock), "%s/step.lock", root) <
                   sizeof(lock));
        /* An unheld lock is shared at once, whatever the window. */
        ASSERT(zcl_dev_proof_landing_step_share(lock, 0) == 1);

        /* THE DEFECT, reproduced: one non-blocking attempt against a step
         * that is mid-run reports "busy" and hands the work back. Repeat it
         * and it keeps reporting busy for as long as the step runs — which
         * is what a once-a-second reactor sample did for fifteen minutes. */
        holder = ic_step_lock_holder(lock, 700);
        ASSERT(holder > 0);
        ASSERT(zcl_dev_proof_landing_step_share(lock, 0) == 0);
        ASSERT(zcl_dev_proof_landing_step_share(lock, 0) == 0);

        /* THE FIX: with a window, the same call takes the lock when the step
         * releases it. It must not return before the step is done (that
         * would mean it never contended) and must not spend the window. */
        started = platform_time_monotonic_us();
        ASSERT(zcl_dev_proof_landing_step_share(lock, 30000) == 1);
        elapsed_ms = (platform_time_monotonic_us() - started) / 1000;
        ASSERT(elapsed_ms >= 100);
        ASSERT(elapsed_ms < 5000);
        ASSERT(waitpid(holder, NULL, 0) == holder);

        /* A window that expires against a step still running is deferred
         * work, not a failed proof: the reactor re-offers it. */
        holder = ic_step_lock_holder(lock, 1500);
        ASSERT(holder > 0);
        ASSERT(zcl_dev_proof_landing_step_share(lock, 120) == 0);
        ASSERT(waitpid(holder, NULL, 0) == holder);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}
/* Exercise the production reader without a proof cycle or a live catalog. */
extern bool zcl_dev_proof_test_wrapper_catalog(FILE *, char (*)[128], size_t,
                                               size_t *);

static int test_ic_wrapper_catalog_records(void)
{
    int failures = 0;
    TEST("bootstrap catalog: account for complete physical records") {
        static const char nul[] = "tools/zcc.c\0hidden bytes\n";
        static const char license_nul[] = "license=x\0hidden bytes\n";
        static const char partial[] = "tools/zcc.c\ntools/zcc.c\0hidden\n";
        char continuation[267], many[13 * 12], path[129];
        memset(continuation, 'x', 255);
        memcpy(continuation, "license=", 8);
        memcpy(continuation + 255, "tools/zcc.c\n", 12);
        for (size_t i = 0; i < 13; i++)
            memcpy(many + i * 12, "tools/zcc.c\n", 12);
        memset(path, 'a', sizeof(path));
        const struct { const char *bytes; size_t len; bool ok; size_t count; }
        rows[] = {
            {nul, sizeof(nul) - 1, false, 0},
            {license_nul, sizeof(license_nul) - 1, false, 0},
            {partial, sizeof(partial) - 1, false, 0},
            {continuation, sizeof(continuation), false, 0},
            {many, sizeof(many), false, 0},
            {many, 12 * 12, true, 12},
            {"license=x\r\n\r\ntools/zcc.c\r\n", 26, true, 1},
            {"tools/zcc.c", 11, true, 1},
            {path, 127, true, 1},
            {path, 128, false, 0},
            {continuation, 256, false, 0},
            {continuation, 255, true, 0},
            {"tools/zcc.c junk\n", 17, false, 0},
        };
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            FILE *f = tmpfile();
            ASSERT(f != NULL);
            bool written = fwrite(rows[i].bytes, 1, rows[i].len, f) == rows[i].len;
            rewind(f);
            char inputs[12][128];
            size_t count = 0;
            bool ok = zcl_dev_proof_test_wrapper_catalog(f, inputs, 12, &count);
            int closed = fclose(f);
            ASSERT(written && closed == 0);
            ASSERT(ok == rows[i].ok && count == rows[i].count);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* The bootstrap wrapper and a dependency room file are both copy class, for
 * two unrelated reasons: bin/zcc may only be inherited while the inputs that
 * built it are unchanged, while a room file must be copied because the
 * landing proof's hardlink-isolation gate requires it to own its inode. The
 * caller's wrapper gate must therefore reach bin/zcc and nothing else: a
 * stale wrapper is an ordinary state, and letting it also drop the room
 * copies leaves the generation missing dependency files it never rebuilds. */
static int test_pw_seed_room_copy_survives_a_stale_wrapper(void)
{
    int failures = 0;
    TEST("proof warm start: a stale wrapper does not skip the room copies") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], donor[4096], gen[4096], gen_src[4096];
        test_make_tmpdir(root, sizeof(root), "proof_warm", "stale_wrapper");
        ASSERT(snprintf(donor, sizeof(donor), "%s/donor/build", root) > 0);
        ASSERT(snprintf(gen, sizeof(gen), "%s/gen/build", root) > 0);
        ASSERT(snprintf(gen_src, sizeof(gen_src), "%s/gen", root) > 0);
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/mod/a.o",
                        "OBJECT-A-V1"));
        ASSERT(ic_write(root, "donor/build/bin/zcc", "WRAPPER-V1"));
        ASSERT(ic_write(root, "donor/build/hotswap/zcl_rollback_fixture_a.d",
                        "ROOM-DEP-A"));
        ASSERT(ic_write(root, "gen/src/same.c", "int same(void){return 0;}\n"));
        struct zcl_dev_proof_warm_stats stats = {0};
        ASSERT(zcl_dev_proof_warm_seed_and_retime(donor, gen, gen_src, false,
                                                  NULL, 0, &stats));
        /* The object and the room file, and only those two. */
        ASSERT(stats.files_linked == 2);
        ASSERT(stats.bytes_linked ==
               strlen("OBJECT-A-V1") + strlen("ROOM-DEP-A"));
        char gen_zcc[4096], gen_room[4096], donor_room[4096];
        ASSERT(snprintf(gen_zcc, sizeof(gen_zcc), "%s/bin/zcc", gen) > 0);
        ASSERT(access(gen_zcc, F_OK) != 0);
        ASSERT(snprintf(gen_room, sizeof(gen_room),
                        "%s/hotswap/zcl_rollback_fixture_a.d", gen) > 0);
        ASSERT(snprintf(donor_room, sizeof(donor_room),
                        "%s/hotswap/zcl_rollback_fixture_a.d", donor) > 0);
        char buf[64];
        ASSERT(pw_read_all(gen_room, buf, sizeof(buf), NULL));
        ASSERT(strcmp(buf, "ROOM-DEP-A") == 0);
        unsigned long long gen_room_ino = 0, donor_room_ino = 0;
        ASSERT(pw_stat_ino(gen_room, &gen_room_ino));
        ASSERT(pw_stat_ino(donor_room, &donor_room_ino));
        ASSERT(gen_room_ino != donor_room_ino);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_seed_cold_without_seedables(void)
{
    int failures = 0;
    TEST("proof warm start: seed refuses empty donors") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], donor[4096], gen[4096], gen_src[4096];
        test_make_tmpdir(root, sizeof(root), "proof_warm", "cold");
        ASSERT(snprintf(donor, sizeof(donor), "%s/donor/build", root) > 0);
        ASSERT(snprintf(gen, sizeof(gen), "%s/gen/build", root) > 0);
        ASSERT(snprintf(gen_src, sizeof(gen_src), "%s/gen", root) > 0);
        ASSERT(ic_write(root, "donor/build/obj/epochs/E/tool", "BINARY"));
        ASSERT(ic_write(root, "gen/src/same.c", "int same(void){return 0;}\n"));
        struct zcl_dev_proof_warm_stats stats = {0};
        ASSERT(!zcl_dev_proof_warm_seed_and_retime(donor, gen, gen_src, true,
                                                   NULL, 0, &stats));
        ASSERT(stats.files_linked == 0);
        char probe[4096];
        ASSERT(snprintf(probe, sizeof(probe), "%s/obj/epochs/E/tool",
                        gen) > 0);
        ASSERT(access(probe, F_OK) != 0);
        ASSERT(!zcl_dev_proof_warm_seed_and_retime(NULL, gen, gen_src, true,
                                                   NULL, 0, &stats));
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_seed_skips_removed_dev_source(void)
{
    int failures = 0;
    TEST("proof warm start: removed dev source cannot donate object or depfile") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char root[4096], donor[4096], gen[4096], gen_src[4096];
        char path[4096];
        test_make_tmpdir(root, sizeof(root), "proof_warm", "removed_dev");
        ASSERT(snprintf(donor, sizeof(donor), "%s/donor/build", root) > 0);
        ASSERT(snprintf(gen, sizeof(gen), "%s/gen/build", root) > 0);
        ASSERT(snprintf(gen_src, sizeof(gen_src), "%s/gen", root) > 0);
        ASSERT(ic_write(root,
                        "donor/build/dev-obj/epochs/E/tools/dev/gone.o",
                        "OLD-OBJECT"));
        ASSERT(ic_write(root,
                        "donor/build/dev-obj/epochs/E/tools/dev/gone.d",
                        "gone.o: tools/dev/gone.c\n"));
        ASSERT(ic_write(root,
                        "donor/build/dev-obj/epochs/E/tools/dev/keep.o",
                        "KEEP-OBJECT"));
        ASSERT(ic_write(root,
                        "donor/build/dev-obj/epochs/E/tools/dev/keep.d",
                        "keep.o: tools/dev/keep.c\n"));
        ASSERT(ic_write(root, "gen/tools/dev/keep.c", "int keep;\n"));
        struct zcl_dev_proof_warm_stats stats = {0};
        ASSERT(zcl_dev_proof_warm_seed_and_retime(donor, gen, gen_src, true,
                                                  NULL, 0, &stats));
        ASSERT(stats.files_linked == 2);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/gone.o", gen) > 0);
        ASSERT(access(path, F_OK) != 0);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/gone.d", gen) > 0);
        ASSERT(access(path, F_OK) != 0);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/keep.o", gen) > 0);
        ASSERT(access(path, F_OK) == 0);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/keep.d", gen) > 0);
        ASSERT(access(path, F_OK) == 0);
        /* A reused generation can carry an orphan that the chosen donor
         * does not have. Pruning only donor entries would miss this one. */
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/gone.o", donor) > 0);
        ASSERT(unlink(path) == 0);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/gone.d", donor) > 0);
        ASSERT(unlink(path) == 0);
        ASSERT(ic_write(root,
                        "gen/build/dev-obj/epochs/E/tools/dev/gone.o",
                        "STALE-OBJECT"));
        ASSERT(ic_write(root,
                        "gen/build/dev-obj/epochs/E/tools/dev/gone.d",
                        "gone.o: tools/dev/gone.c\n"));
        ASSERT(zcl_dev_proof_warm_seed_and_retime(donor, gen, gen_src, true,
                                                  NULL, 0, &stats));
        ASSERT(stats.files_linked == 2);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/gone.o", gen) > 0);
        ASSERT(access(path, F_OK) != 0);
        ASSERT(snprintf(path, sizeof(path),
                        "%s/dev-obj/epochs/E/tools/dev/gone.d", gen) > 0);
        ASSERT(access(path, F_OK) != 0);
        char saved_build[4096], outside_build[4096], outside_dep[4096];
        ASSERT(snprintf(saved_build, sizeof(saved_build),
                        "%s/gen/build-saved", root) > 0);
        ASSERT(snprintf(outside_build, sizeof(outside_build),
                        "%s/outside/build", root) > 0);
        ASSERT(ic_write(root,
                        "outside/build/dev-obj/epochs/E/tools/dev/gone.d",
                        "OUTSIDE-DEPFILE"));
        ASSERT(rename(gen, saved_build) == 0);
        ASSERT(symlink(outside_build, gen) == 0);
        ASSERT(!zcl_dev_proof_warm_seed_and_retime(donor, gen, gen_src, true,
                                                   NULL, 0, &stats));
        ASSERT(snprintf(outside_dep, sizeof(outside_dep),
                        "%s/dev-obj/epochs/E/tools/dev/gone.d",
                        outside_build) > 0);
        ASSERT(access(outside_dep, F_OK) == 0);
        ASSERT(unlink(gen) == 0);
        ASSERT(rename(saved_build, gen) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static bool ic_proof_environment_child(void)
{
    static const char *const cleared[] = {
        "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEOVERRIDES", "MAKEFILES",
        "ZCL_LINT_GATES_DIR_X", "ZCL_REPO_SHAPE_ROOT",
        "ZCL_LINT_TU_CACHE", "ZCL_LINT_TU_CACHE_DIR",
        "ZCL_LINT_TU_CACHE_GENERATIONS", "ZCL_TEST_CACHE",
        "ZCL_TEST_CACHE_DUMP", "ZCL_TESTCACHE_STORE_ROOT",
    };
    for (size_t i = 0; i < sizeof(cleared) / sizeof(cleared[0]); i++) {
        if (setenv(cleared[i], "--just-print", 1) != 0) return false;
    }
    /* A value the runner would honour: reuse on, pointed at a store the
     * candidate can write. The proof must drop both. */
    if (setenv("ZCL_TEST_CACHE", "1", 1) != 0 ||
        setenv("ZCL_TESTCACHE_STORE_ROOT", "/checkout", 1) != 0)
        return false;
    if (setenv("ZCL_LINT_MODE", "UPDATE", 1) != 0 ||
        !zcl_dev_proof_test_prepare_environment())
        return false;
    for (size_t i = 0; i < sizeof(cleared) / sizeof(cleared[0]); i++) {
        if (getenv(cleared[i]) != NULL) return false;
    }
    return getenv("ZCL_LINT_MODE") == NULL;
}

static int test_ic_proof_environment_refuses_inherited_shortcuts(void)
{
    int failures = 0;
    TEST("proof environment: inherited dry-run, cache and update controls are removed") {
        /* A child owns every injected setting, so assertion failures cannot
         * leak make or lint controls into the harness or its sibling tests. */
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) _exit(ic_proof_environment_child() ? 0 : 1);
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ASSERT(waited == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* A store the proof may compile against: a fresh, empty, owner-only
 * directory directly under the proof's own state directory. */
static bool ic_private_empty_store(const char *store, const char *state)
{
    size_t n = strlen(state);
    if (strncmp(store, state, n) != 0 || store[n] != '/' ||
        strchr(store + n + 1, '/') != NULL)
        return false;
    struct stat st;
    if (lstat(store, &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077) != 0)
        return false;
    DIR *dir = opendir(store);
    if (!dir) return false;
    bool empty = true;
    for (struct dirent *e = readdir(dir); e; e = readdir(dir))
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            empty = false;
    (void)closedir(dir);
    return empty;
}

/* One proof's compile store, opened, checked and closed. Returns 0, or the
 * step that failed so the parent can name it. */
static bool ic_proof_compile_env_ok(void)
{
    const char *ccache = getenv("CCACHE_DISABLE");
    const char *verified = getenv("ZCC_VERIFIED");
    return ccache && strcmp(ccache, "1") == 0 && verified &&
           strcmp(verified, "1") == 0;
}

static int ic_compile_store_round(const char *state, const char *key,
                                  const char *shared, int step)
{
    char store[4096];
    if (!zcl_dev_proof_test_prepare_environment() ||
        !zcl_dev_proof_test_compile_store(state, key, store, sizeof(store)))
        return step + 1;
    if (strcmp(store, shared) == 0) return step + 2;
    if (!ic_private_empty_store(store, state)) return step + 3;
    if (!ic_proof_compile_env_ok()) return step + 4;
    /* A retry of the same pair (a crashed worker's leftovers, or anything
     * this uid wrote there since) must start from nothing again. */
    if (!ic_write(store, "obj/ab/abcd.bin", "PLANTED") ||
        !zcl_dev_proof_test_compile_store(state, key, store, sizeof(store)) ||
        !ic_private_empty_store(store, state))
        return step + 5;
    if (!zcl_dev_proof_test_compile_store_close(state, key) ||
        access(store, F_OK) == 0 || getenv("ZCC_DIR") != NULL ||
        getenv("ZCC_VERIFIED") != NULL)
        return step + 6;
    return 0;
}

/* Both shared stores already hold an object some earlier process of this
 * uid wrote; zcc would copy either out on a key match unread. */
static bool ic_compile_store_fixture(const char *root, const char *home,
                                     const char *state)
{
    return mkdir(state, 0700) == 0 &&
           ic_write(root, "home/.cache/zcc/obj/ab/abcd.bin", "PLANTED") &&
           ic_write(root, "shared-zcc/obj/ab/abcd.bin", "PLANTED") &&
           setenv("HOME", home, 1) == 0 && unsetenv("XDG_CACHE_HOME") == 0 &&
           unsetenv("ZCC_DIR") == 0 && unsetenv("ZCC_VERIFIED") == 0 &&
           unsetenv("CCACHE_DISABLE") == 0;
}

/* The shared stores are someone else's to manage: left exactly as found. */
static bool ic_shared_store_untouched(const char *store)
{
    char probe[4096];
    return snprintf(probe, sizeof(probe), "%s/obj/ab/abcd.bin", store) > 0 &&
           access(probe, F_OK) == 0;
}

static int ic_proof_compile_store_child(const char *root)
{
    char home[4096], state[4096], shared[4096], home_store[4096];
    if (snprintf(home, sizeof(home), "%s/home", root) <= 0 ||
        snprintf(state, sizeof(state), "%s/state", root) <= 0 ||
        snprintf(shared, sizeof(shared), "%s/shared-zcc", root) <= 0 ||
        snprintf(home_store, sizeof(home_store), "%s/.cache/zcc", home) <= 0)
        return 1;
    if (!ic_compile_store_fixture(root, home, state)) return 2;
    int rc = ic_compile_store_round(state, "default", home_store, 10);
    if (rc != 0) return rc;
    if (setenv("ZCC_DIR", shared, 1) != 0) return 3;
    rc = ic_compile_store_round(state, "inherited", shared, 20);
    if (rc != 0) return rc;
    return ic_shared_store_untouched(shared) &&
           ic_shared_store_untouched(home_store) ? 0 : 4;
}

static int test_ic_proof_compiles_against_a_private_store(void)
{
    int failures = 0;
    TEST("proof environment: compiles never read or write this uid's shared zcc store") {
        /* The shared zcc store is keyed with the build root prefix-mapped
         * away, so every worktree of this uid reads and writes one set of
         * entries, and a hit is copied out unread. A candidate's Makefile
         * or tests ran as this uid in an earlier proof and could have left
         * an object its key's source never compiles to. */
        char root[4096];
        test_make_tmpdir(root, sizeof(root), "proof_env", "zcc_store");
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            int rc = ic_proof_compile_store_child(root);
            if (rc != 0)
                fprintf(stderr, "compile store check failed at step %d\n", rc);
            _exit(rc == 0 ? 0 : 1);
        }
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ASSERT(waited == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_candidate_zcc_stale_behavior_child(const char *root)
{
    if (setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) return false;
    const char *argv[] = {
        "bash", "tools/dev/fixtures/proof/stale_candidate_zcc.sh", root, NULL
    };
    struct zcl_devloop_process_result run = {0};
    if (!zcl_devloop_process_run(".", argv, 30000, &run) ||
        run.exit_code != 0 || run.output_truncated) {
        fprintf(stderr, "candidate zcc witness execution failed: %s\n",
                run.output);
        return false;
    }
    fprintf(stderr, "%s", run.output);
    return strstr(run.output, "RED stale candidate wrapper:") != NULL &&
           strstr(run.output,
               "baseline=<zcl_result: missing format> "
               "stale=<zcl_result: missing format> "
               "fresh=<zcl_result: missing format v2>") != NULL &&
           strstr(run.output,
               "RED transient link swap: final_object=fresh "
               "executed=<zcl_result: missing format> "
               "fresh=<zcl_result: missing format v2>") != NULL &&
           strstr(run.output,
               "baseline_compile=1 stale_compile=0 fresh_compile=1 "
               "links=4 executions=4") != NULL;
}

static int test_ic_candidate_zcc_stale_behavior_red(void)
{
    int failures = 0;
    TEST("proof compile: candidate wrapper can serve stale executed behavior despite ZCC_VERIFIED") {
        char root[4096];
        test_make_tmpdir(root, sizeof(root), "proof_env", "candidate_zcc_red");
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0)
            _exit(ic_candidate_zcc_stale_behavior_child(root) ? 0 : 1);
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ASSERT(waited == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_epoch_dep_stale_behavior_child(const char *root)
{
    if (setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) return false;
    const char *argv[] = {
        "bash", "tools/dev/fixtures/proof/stale_epoch_dep.sh", root, NULL
    };
    struct zcl_devloop_process_result run = {0};
    if (!zcl_devloop_process_run(".", argv, 60000, &run) ||
        run.exit_code != 0 || run.output_truncated) {
        fprintf(stderr, "epoch dep witness execution failed: %s\n",
                run.output);
        return false;
    }
    fprintf(stderr, "%s", run.output);
    return strstr(run.output,
                  "RED donor dep substitution: epoch=") != NULL &&
           strstr(run.output, " stale=7 fresh=9") != NULL &&
           strstr(run.output,
                  "donor_compile=1 stale_compile=0 "
                  "current_preprocess=1 fresh_compile=1 "
                  "links=2 executions=2") != NULL;
}

static int test_ic_epoch_dep_stale_behavior_red(void)
{
    int failures = 0;
    TEST("proof compile: donor -MT dep substitution hides changed header from current epoch") {
        char root[4096];
        test_make_tmpdir(root, sizeof(root), "proof_env", "epoch_dep_red");
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0)
            _exit(ic_epoch_dep_stale_behavior_child(root) ? 0 : 1);
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(child, &status, 0);
        } while (waited < 0 && errno == EINTR);
        ASSERT(waited == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
struct ic_lint_diagnostic_paths {
    char script[4096], log[4096], gen[4096], artifact[4096], inherited[4096];
};

static bool ic_lint_diagnostic_setup(const char *root, const char *logs,
                                     struct ic_lint_diagnostic_paths *p)
{
    if (snprintf(p->script, sizeof(p->script), "%s/fake-make", root) >= (int)sizeof(p->script) ||
        snprintf(p->log, sizeof(p->log), "%s/child.log", root) >= (int)sizeof(p->log) ||
        snprintf(p->gen, sizeof(p->gen), "%s/generation", root) >= (int)sizeof(p->gen) ||
        snprintf(p->artifact, sizeof(p->artifact), "%s/lint-timing/gate.log", logs) >= (int)sizeof(p->artifact) ||
        snprintf(p->inherited, sizeof(p->inherited), "%s/inherited", root) >= (int)sizeof(p->inherited)) return false;
    return ic_write(root, "fake-make", "#!/bin/sh\n"
        "test \"$1\" = --no-print-directory && test \"$2\" = -j4 && test \"$3\" = lint || exit 2\n"
        "test \"$ZCL_LINT_TU_CACHE\" = 0 || exit 3\n"
        "mkdir -p \"$ZCL_LINT_TIMING_DIR\" && printf 'diagnostic\\n' > \"$ZCL_LINT_TIMING_DIR/gate.log\"\n");
}

static bool ic_lint_restore_env(const char *saved, bool present)
{
    const char *key = "ZCL_LINT_TIMING_DIR";
    int rc = present ? setenv(key, saved, 1) : unsetenv(key);
    const char *after = getenv(key);
    return rc == 0 && (present ? after && !strcmp(after, saved) : after == NULL);
}

static bool ic_lint_run_child(const struct ic_lint_diagnostic_paths *p,
                               const char *const argv[8])
{
    const char *child[] = {argv[0], argv[1], argv[2], p->script,
                          argv[4], argv[5], argv[6], NULL};
    struct zcl_dev_proof_step step = {0};
    struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(10000, 10000);
    return zcl_dev_proof_step_start(&step, p->gen, p->log, child, &budget) &&
           zcl_dev_proof_steps_wait(&step, 1) == 1 && step.report.rc == 0;
}

static bool ic_lint_diagnostic_child(const char *root, const char *logs,
                                     const char *const argv[8])
{
    struct ic_lint_diagnostic_paths p;
    if (!ic_lint_diagnostic_setup(root, logs, &p) ||
        chmod(p.script, 0700) != 0 || mkdir(p.gen, 0700) != 0) return false;
    const char *prior = getenv("ZCL_LINT_TIMING_DIR");
    bool present = prior != NULL;
    char *saved = present ? strdup(prior) : NULL;
    if (present && !saved) return false;
    bool ok = setenv("ZCL_LINT_TIMING_DIR", p.inherited, 1) == 0;
    bool passed = ok && ic_lint_run_child(&p, argv);
    bool parent_unchanged = getenv("ZCL_LINT_TIMING_DIR") &&
        !strcmp(getenv("ZCL_LINT_TIMING_DIR"), p.inherited);
    bool restored = ic_lint_restore_env(saved, present);
    free(saved);
    bool retired = test_rm_rf_recursive(p.gen) == 0;
    return passed && parent_unchanged && restored && retired &&
        access(p.inherited, F_OK) != 0 && ic_log_holds(p.artifact, "diagnostic\n");
}
#endif

static int test_ic_lint_diagnostic_refusals(void)
{
    int failures = 0;
    TEST("proof lint diagnostics: refuse short buffers and unsafe paths") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char logs[4096], child[8192], alias[8192], env[8192], long_path[8192];
        const char *argv[8], *targets = NULL;
        size_t argc = 0;
        int64_t budget = 0;
        test_make_tmpdir(logs, sizeof(logs), "proof_lint", "refusals");
        ASSERT(chmod(logs, 0700) == 0);
        ASSERT(snprintf(child, sizeof(child), "%s/lint-timing", logs) > 0);
        ASSERT(snprintf(alias, sizeof(alias), "%s/alias", logs) > 0);
        ASSERT(!zcl_dev_proof_test_lint_argv(logs, "-j4", env, 1,
                                            argv, 8, &argc, &budget, &targets));
        ASSERT(!zcl_dev_proof_test_lint_argv(logs, "-j4", env, sizeof(env),
                                            argv, 7, &argc, &budget, &targets));
        ASSERT(access(child, F_OK) != 0);
        memset(long_path, 'x', sizeof(long_path) - 1);
        long_path[sizeof(long_path) - 1] = '\0';
        ASSERT(!zcl_dev_proof_test_lint_argv(long_path, "-j4", env, sizeof(env),
                                            argv, 8, &argc, &budget, &targets));
        ASSERT(symlink(logs, child) == 0);
        ASSERT(!zcl_dev_proof_test_lint_argv(logs, "-j4", env, sizeof(env),
                                            argv, 8, &argc, &budget, &targets));
        ASSERT(unlink(child) == 0);
        ASSERT(symlink(logs, alias) == 0);
        ASSERT(!zcl_dev_proof_test_lint_argv(alias, "-j4", env, sizeof(env),
                                            argv, 8, &argc, &budget, &targets));
        ASSERT(access(child, F_OK) != 0);
        ASSERT(chmod(logs, 0755) == 0);
        ASSERT(!zcl_dev_proof_test_lint_argv(logs, "-j4", env, sizeof(env),
                                            argv, 8, &argc, &budget, &targets));
        ASSERT(access(child, F_OK) != 0);
        ASSERT(chmod(logs, 0700) == 0);
        ASSERT(test_rm_rf_recursive(logs) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_landing_proof_lint_argv(void)
{
    int failures = 0;
    TEST("proof lint: landing and developer roots both run every gate") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char land[4096], wt[4096], jobs[] = "-j4", timing_env[4096 + 32];
        const char *argv[8];
        size_t argc = 0;
        int64_t fallback_ms = 0;
        const char *targets = NULL;

        test_make_tmpdir(land, sizeof(land), "proof_lint", "landing");
        ASSERT(snprintf(wt, sizeof(wt), "%s/wt", land) > 0);
        ASSERT(mkdir(wt, 0700) == 0);
        ASSERT(ic_write(land, "queue.lock", ""));
        ASSERT(zcl_dev_proof_test_lint_argv(wt, jobs, timing_env, sizeof(timing_env), argv, 8, &argc,
                                            &fallback_ms, &targets));
        ASSERT(argc == 7);
        ASSERT(strcmp(argv[0], "env") == 0);
        ASSERT(strcmp(argv[1], "ZCL_LINT_TU_CACHE=0") == 0);
        char timing[8192];
        ASSERT(snprintf(timing, sizeof(timing), "ZCL_LINT_TIMING_DIR=%s/lint-timing", wt) < (int)sizeof(timing));
        ASSERT(strcmp(argv[2], timing) == 0);
        ASSERT(strcmp(argv[3], "make") == 0);
        ASSERT(strcmp(argv[4], "--no-print-directory") == 0);
        ASSERT(strcmp(argv[5], jobs) == 0);
        /* Publication coverage does not depend on a scheduling lock. */
        ASSERT(strcmp(argv[6], "lint") == 0);
        ASSERT(argv[7] == NULL);
        ASSERT(fallback_ms == PROOF_LINT_LANDING_MS);
        ASSERT(strcmp(targets, "lint") == 0);
        ASSERT(zcl_dev_proof_test_lint_targets_are_full(targets));
        ASSERT(ic_lint_diagnostic_child(land, wt, argv));

        char dev_parent[4096], dev[4096];
        test_make_tmpdir(dev_parent, sizeof(dev_parent), "proof_lint", "dev");
        ASSERT(snprintf(dev, sizeof(dev), "%s/wt", dev_parent) > 0);
        ASSERT(mkdir(dev, 0700) == 0);
        argc = 0;
        fallback_ms = 0;
        targets = NULL;
        ASSERT(zcl_dev_proof_test_lint_argv(dev, jobs, timing_env, sizeof(timing_env), argv, 8, &argc,
                                            &fallback_ms, &targets));
        ASSERT(argc == 7);
        ASSERT(strcmp(argv[0], "env") == 0);
        ASSERT(strcmp(argv[1], "ZCL_LINT_TU_CACHE=0") == 0);
        ASSERT(snprintf(timing, sizeof(timing), "ZCL_LINT_TIMING_DIR=%s/lint-timing", dev) < (int)sizeof(timing));
        ASSERT(strcmp(argv[2], timing) == 0);
        ASSERT(strcmp(argv[3], "make") == 0);
        ASSERT(strcmp(argv[4], "--no-print-directory") == 0);
        ASSERT(strcmp(argv[5], jobs) == 0);
        ASSERT(strcmp(argv[6], "lint") == 0);
        ASSERT(argv[7] == NULL);
        ASSERT(fallback_ms == PROOF_LINT_LANDING_MS);
        ASSERT(strcmp(targets, "lint") == 0);
        ASSERT(zcl_dev_proof_test_lint_targets_are_full(targets));

        ASSERT(test_rm_rf_recursive(land) == 0);
        ASSERT(test_rm_rf_recursive(dev_parent) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* Full lint inside a generation reads built artifacts -- the `lint:`
 * umbrella's own prerequisites and check-capability-closure's nm walk --
 * so the lint dimension has to be handed the same executables the test
 * dimension is handed. When the two sets drifted, a landing judged
 * `make lint` against artifacts the submitting checkout's own lint never
 * saw. One table serves both dimensions; this pins that it stays one. */
static int test_ic_proof_lint_and_test_share_admitted_executables(void)
{
    int failures = 0;
    TEST("proof admission: the lint dimension gets exactly the test "
         "dimension's admitted executables") {
        const char *sources[8] = {0};
        const char *targets[8] = {0};
        size_t count = zcl_dev_proof_test_admitted_executables(sources,
                                                               targets, 8);
        ASSERT(count == 3);
        /* Both dimensions read this one table, so equality is structural:
         * a second reader of the same table cannot see a different set. */
        const char *again_sources[8] = {0};
        const char *again_targets[8] = {0};
        ASSERT(zcl_dev_proof_test_admitted_executables(again_sources,
                                                       again_targets, 8) ==
               count);
        for (size_t i = 0; i < count; i++) {
            ASSERT(strcmp(sources[i], again_sources[i]) == 0);
            ASSERT(strcmp(targets[i], again_targets[i]) == 0);
        }
        /* The confined package verifier and build/bin/z23-dev are what
         * check-capability-closure walks and what Makefile's `lint:` line
         * names as prerequisites; build/bin/zclassic23 is the alias the
         * CLI groups exec. Every one is a path under the generation, and
         * every source is a path under the submitting checkout. */
        bool has_verifier = false, has_dev_node = false, has_alias = false;
        for (size_t i = 0; i < count; i++) {
            ASSERT(strncmp(targets[i], "build/bin/", 10) == 0);
            ASSERT(strncmp(sources[i], "build/bin/", 10) == 0);
            ASSERT(strstr(targets[i], "..") == NULL);
            if (strcmp(targets[i],
                       "build/bin/z23-package-verify-dev") == 0)
                has_verifier = true;
            if (strcmp(targets[i], "build/bin/z23-dev") == 0)
                has_dev_node = true;
            if (strcmp(targets[i], "build/bin/zclassic23") == 0)
                has_alias = true;
        }
        ASSERT(has_verifier);
        ASSERT(has_dev_node);
        ASSERT(has_alias);
        /* A caller with no room for the whole set is refused rather than
         * handed a truncated one. */
        ASSERT(zcl_dev_proof_test_admitted_executables(sources, targets,
                                                       count - 1) == 0);
        PASS();
    } _test_next:;
    return failures;
}


/* Both proof dimensions live in ONE generation worktree, so any target both
 * can build is a target both can LINK AT ONCE -- and a link unlinks its
 * output before writing it. That is how a landing proof's lint-gate shard
 * exec'd a half-written build/bin/z23-lint and got rc=127 twice: the lint
 * dimension's nested standalone-tools make was relinking it while the test
 * dimension was reading it. The fix is structural, so pin it structurally:
 * one pre-fork step builds the whole shared set, and the lint dimension's
 * argv names nothing the pre-fork step already built. */
static bool ic_argv_has(const char *const *argv, const char *want)
{
    for (size_t i = 0; argv[i]; i++)
        if (strcmp(argv[i], want) == 0) return true;
    return false;
}

/* land seq187 touched tools/sensors/clang_manifest*.c, so its exact plan
 * selected the three live sensor groups; the generation never built
 * build/bin/z23-clang-manifest, all three self-skipped, and the suite
 * accounting refused the proof -- correctly, and forever. A selection that
 * carries a group whose declared need is a BUILD makes the proof build that
 * target in its own generation before the test step; a selection without one
 * builds nothing extra. */
static int test_ic_proof_test_needs_build_the_sensor(void)
{
    int failures = 0;
    TEST("proof test needs: a selected sensor group builds clang-manifest "
         "in the generation; an ordinary selection builds nothing extra") {
        const char *argv[PROOF_TEST_NEEDS_ARGV_CAP];
        size_t targets = 99;
        char jobs[] = "-j4";

        ASSERT(zcl_dev_proof_test_needs_argv(
            jobs, "test_impact_composition,test_semantic_sensor", argv,
            PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 1);
        ASSERT(argv[0] && strcmp(argv[0], "make") == 0);
        ASSERT(argv[1] && strcmp(argv[1], "--no-print-directory") == 0);
        ASSERT(argv[2] && strcmp(argv[2], jobs) == 0);
        ASSERT(argv[3] && strcmp(argv[3], "clang-manifest") == 0);
        ASSERT(argv[4] == NULL);

        char dir[1024], phases[1200], body[1024] = {0};
        test_make_tmpdir(dir, sizeof(dir), "proof", "needs_notes");
        (void)snprintf(phases, sizeof(phases), "%s/phases.txt", dir);
        const char *values[] = {NULL, NULL, NULL, "build/bin/z23-clang-manifest"};
        zcl_dev_proof_test_needs_note(phases, argv, values, targets, true);
        FILE *notes = fopen(phases, "r");
        ASSERT(notes != NULL);
        size_t len = fread(body, 1, sizeof(body) - 1, notes);
        ASSERT(!ferror(notes));
        fclose(notes); body[len] = '\0';
        ASSERT(strstr(body, "test_needs_release_required=true\n") != NULL);
        ASSERT(strstr(body, "test_needs_make_arg=-j4\n") != NULL);
        ASSERT(strstr(body, "test_needs_target=clang-manifest\n") != NULL);
        ASSERT(strstr(body, "test_needs_output=build/bin/z23-clang-manifest\n") != NULL);

        /* All three live sensor groups need the one target, named once. */
        targets = 99;
        ASSERT(zcl_dev_proof_test_needs_argv(
            jobs,
            "test_semantic_facts_live,test_semantic_sensor,"
            "test_semantic_consumer_live",
            argv, PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 1);
        ASSERT(ic_argv_has(argv, "clang-manifest"));
        ASSERT(argv[4] == NULL);

        /* No selected group needs a build: no step, no extra cost. The
         * clang-free sibling groups read checked-in manifests only. */
        targets = 99;
        ASSERT(zcl_dev_proof_test_needs_argv(
            jobs, "test_impact_composition,test_semantic_manifest,"
                  "test_semantic_facts,test_semantic_consumer",
            argv, PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 0);
        ASSERT(argv[0] == NULL);
        /* The inventory-only selector spells its one group prefixless. */
        targets = 99;
        ASSERT(zcl_dev_proof_test_needs_argv(jobs, "code_inventory", argv,
                                             PROOF_TEST_NEEDS_ARGV_CAP,
                                             &targets));
        ASSERT(targets == 0);

        /* A group that is not registered is a refusal, never "no need". */
        ASSERT(!zcl_dev_proof_test_needs_argv(
            jobs, "test_semantic_sensor,test_no_such_group_at_all", argv,
            PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        /* Refused, never truncated, when the caller has no room. */
        ASSERT(!zcl_dev_proof_test_needs_argv(jobs, "test_semantic_sensor",
                                              argv, 4, &targets));
        ASSERT(!zcl_dev_proof_test_needs_argv(NULL, "test_semantic_sensor",
                                              argv, PROOF_TEST_NEEDS_ARGV_CAP,
                                              &targets));
        ASSERT(!zcl_dev_proof_test_needs_argv(jobs, NULL, argv,
                                              PROOF_TEST_NEEDS_ARGV_CAP,
                                              &targets));
        PASS();
    } _test_next:;
    return failures;
}

/* The fleet gateway shards exec two binaries the tree builds: the gateway
 * and the node by its compatibility name. The proof admits the node at that
 * path (content-checked) and its prefork step always builds fbsh, so its
 * test-needs step builds only the gateway and never relinks either;
 * test_freebsd_sh adds nothing; the strict CLI group also needs zcl-rpc. */
static int test_ic_proof_test_needs_leave_provided_tools(void)
{
    int failures = 0;
    TEST("proof test needs: fleet gateway shards build only the gateway; "
         "admitted and prefork-built needs are never rebuilt") {
        const char *argv[PROOF_TEST_NEEDS_ARGV_CAP];
        size_t targets = 99;
        char jobs[] = "-j4";

        ASSERT(zcl_dev_proof_test_needs_argv(
            jobs, "test_fleet_gateway_shard_01,test_fleet_gateway_shard_06",
            argv, PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 1);
        ASSERT(argv[3] && strcmp(argv[3], "fleet-gateway") == 0);
        ASSERT(argv[4] == NULL);
        ASSERT(!ic_argv_has(argv, "zclassic23"));

        targets = 99;
        ASSERT(zcl_dev_proof_test_needs_argv(
            jobs,
            "test_freebsd_sh,test_cli_auth_robust,test_cli_argv_strict,"
            "test_importblockindex_cli_dispatch,test_fleet_gateway,test_engine",
            argv, PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 1);
        ASSERT(argv[3] && strcmp(argv[3], "zcl-rpc") == 0);
        ASSERT(argv[4] == NULL);
        ASSERT(!ic_argv_has(argv, "zclassic23"));
        PASS();
    } _test_next:;
    return failures;
}

/* A changed source the release z23 links must make the proof link it with
 * the release flags: the dev and test builds cannot see an LTO or -O3
 * -Werror error, so without the target the change reaches main and breaks
 * every later proof that does build build/bin/z23. */
static int test_ic_proof_test_needs_release_link_for_source(void)
{
    int failures = 0;
    TEST("proof test needs: a changed release source also builds the "
         "release z23; tests, lint and docs do not") {
        const char *argv[PROOF_TEST_NEEDS_ARGV_CAP];
        size_t targets = 99;
        const char *src[] = {
            "cognition/modules/retrieval/src/retrieval_evaluation_batch.c"};
        const char *tests[] = {"tests/harness/src/test_impact_composition.c",
                               "tools/lint/lintc/x.c", "docs/a.md"};

        ASSERT(zcl_dev_proof_test_needs_argv_for_files(
            "-j4", "test_impact_composition", src, 1, argv,
            PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 1);
        ASSERT(ic_argv_has(argv, "z23"));
        ASSERT(argv[4] == NULL);

        targets = 99;
        ASSERT(zcl_dev_proof_test_needs_argv_for_files(
            "-j4", "test_impact_composition", tests, 3, argv,
            PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 0);
        ASSERT(argv[0] == NULL);

        /* A group that already needs z23 still names it once. */
        targets = 99;
        ASSERT(zcl_dev_proof_test_needs_argv_for_files(
            "-j4", "test_device_command", src, 1, argv,
            PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(targets == 1);
        PASS();
    } _test_next:;
    return failures;
}

/* Write `filler_lines` of 64-byte filler then `tail` to root/name; the
 * path of the log is returned in out. */
static bool ic_make_log(const char *root, const char *name, int filler_lines,
                        const char *tail, char out[4096])
{
    snprintf(out, 4096, "%s/%s", root, name);
    FILE *f = fopen(out, "w");
    if (!f) return false;
    for (int i = 0; i < filler_lines; i++)
        fputs("cc -O3 -c some/object/file.c -o build/obj/some_file.o #####\n",
              f);
    fputs(tail, f);
    return fclose(f) == 0;
}

/* The proof blames the need whose make target failed, read from the LAST
 * make line of a log that can be longer than the 16 KB window, with or
 * without the "Makefile:N: " prefix. */
static int test_ic_proof_test_needs_failed_need_parses_make_line(void)
{
    int failures = 0;
    TEST("proof test needs: the failed need is the last make line's target, "
         "from the log's tail, with or without Makefile:N") {
        char root[4096], log[4096];
        const char *argv[5] = {"make", "-j4", "-s", "other", "z23"};
        const char *values[5] = {NULL, NULL, NULL, "build/bin/other",
                                 "build/bin/z23"};
        ASSERT(test_mkdtemp(root, sizeof(root), "failed_need") != NULL);

        ASSERT(ic_make_log(root, "long.log", 600,
                           "make: *** [Makefile:3936: build/bin/z23] "
                           "Error 2\n", log));
        const char *got = zcl_dev_proof_test_failed_need(log, argv, values, 2);
        ASSERT(got != NULL && strcmp(got, "z23") == 0);

        ASSERT(ic_make_log(root, "bare.log", 2,
                           "make: *** [build/bin/z23] Error 2\n", log));
        got = zcl_dev_proof_test_failed_need(log, argv, values, 2);
        ASSERT(got != NULL && strcmp(got, "z23") == 0);

        ASSERT(ic_make_log(root, "none.log", 2, "all fine\n", log));
        ASSERT(zcl_dev_proof_test_failed_need(log, argv, values, 2) == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* Is `target` among needs[0..n)? */
static bool ic_needs_have(const struct zcl_test_group_host_need *needs,
                          size_t n, const char *target, const char *value)
{
    for (size_t k = 0; k < n; k++)
        if (strcmp(needs[k].target, target) == 0 &&
            strcmp(needs[k].value, value) == 0)
            return true;
    return false;
}

/* A BUILD row the proof argv must name: not a prefork helper and not an
 * admitted executable. Both exclusions live in the producer. */
static bool ic_proof_target_wanted(const struct zcl_test_group_host_need *row)
{
    return row->target != NULL && row->value != NULL &&
           !zcl_dev_proof_need_already_provided(row->target, row->value);
}

static bool ic_argv_names_unique(const char *const *argv, size_t targets)
{
    for (size_t i = 0; i < targets; i++) {
        if (argv[i + 3] == NULL)
            return false;
        for (size_t j = i + 1; j < targets; j++) {
            if (argv[j + 3] == NULL)
                return false;
            if (strcmp(argv[i + 3], argv[j + 3]) == 0)
                return false;
        }
    }
    return true;
}

static bool ic_need_in_proof_argv(const struct zcl_test_group_host_need *needs,
                                  size_t n, const char *name)
{
    if (name == NULL)
        return false;
    for (size_t k = 0; k < n; k++) {
        if (!ic_proof_target_wanted(&needs[k]))
            continue;
        if (strcmp(needs[k].target, name) == 0)
            return true;
    }
    return false;
}

/* The proof argv for the whole catalog is exactly the distinct BUILD targets
 * the selector would build, minus needs the proof already provides. */
static bool ic_catalog_matches_proof_argv(const char *const *argv,
                                          size_t targets)
{
    struct zcl_test_group_host_need needs[PROOF_TEST_NEEDS_ARGV_CAP];
    size_t n = 0;
    size_t want = 0;
    if (!zcl_test_selection_build_needs(NULL, false, NULL, needs,
                                        PROOF_TEST_NEEDS_ARGV_CAP, &n))
        return false;
    for (size_t i = 0; i < n; i++) {
        if (!ic_proof_target_wanted(&needs[i]))
            continue;
        if (!ic_argv_has(argv, needs[i].target))
            return false;
        want++;
    }
    if (want != targets || !ic_argv_names_unique(argv, targets))
        return false;
    for (size_t i = 0; i < targets; i++) {
        if (!ic_need_in_proof_argv(needs, n, argv[i + 3]))
            return false;
    }
    return argv[targets + 3] == NULL;
}

/* Distinct BUILD targets in the whole catalog, including ones a proof argv
 * leaves out because it already provides them. */
static size_t ic_whole_catalog_build_count(void)
{
    struct zcl_test_group_host_need needs[PROOF_TEST_NEEDS_ARGV_CAP];
    size_t n = 0;
    if (!zcl_test_selection_build_needs(NULL, false, NULL, needs,
                                        PROOF_TEST_NEEDS_ARGV_CAP, &n))
        return 0;
    return n;
}

/* A universal proof must fit every declared helper, not just the old eight
 * target allowance. Exercise the producer's argv seam, including exclusions. */
static int test_ic_proof_test_needs_whole_catalog(void)
{
    int failures = 0;
    TEST("proof test needs: whole catalog has its exact helper closure and refuses truncation") {
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        size_t used = 0;
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
            int n = snprintf(selector + used, sizeof(selector) - used,
                             "%s%s", i ? "," : "",
                             zcl_test_group_catalog_at(i));
            ASSERT(n > 0 && (size_t)n < sizeof(selector) - used);
            used += (size_t)n;
        }
        const char *argv[PROOF_TEST_NEEDS_ARGV_CAP];
        size_t targets = 99;
        size_t expected_count = 0;
        ASSERT(zcl_dev_proof_test_needs_argv("-j4", selector, argv,
                                           PROOF_TEST_NEEDS_ARGV_CAP, &targets));
        ASSERT(ic_catalog_matches_proof_argv(argv, targets));
        expected_count = targets;
        ASSERT(strcmp(argv[0], "make") == 0);
        ASSERT(strcmp(argv[1], "--no-print-directory") == 0);
        ASSERT(strcmp(argv[2], "-j4") == 0);
        ASSERT(argv[targets + 3] == NULL);
        ASSERT(!ic_argv_has(argv, "dev-bin"));
        ASSERT(!ic_argv_has(argv, "dev-package-verifier-ensure"));
        ASSERT(!ic_argv_has(argv, "zclassic23"));
        ASSERT(!ic_argv_has(argv, "engine-unit"));
        ASSERT(!ic_argv_has(argv, "fbsh"));
        ASSERT(zcl_dev_proof_test_needs_argv("-j4", selector, argv,
                                           expected_count + 4, &targets));
        ASSERT(targets == expected_count && argv[targets + 3] == NULL);
        int repeated = snprintf(selector + used, sizeof(selector) - used,
                                ",test_rpc,test_jsonq,test_semantic_sensor");
        ASSERT(repeated > 0 && (size_t)repeated < sizeof(selector) - used);
        ASSERT(zcl_dev_proof_test_needs_argv("-j4", selector, argv,
                                           expected_count + 4, &targets));
        ASSERT(targets == expected_count && argv[targets + 3] == NULL);
        ASSERT(!zcl_dev_proof_test_needs_argv("-j4", selector, argv,
                                            expected_count + 3, &targets));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_gate_everything(const char *group)
{
    (void)group;
    return true;
}

/* The local runner's --list-build-needs: the Make targets a selection's
 * groups declare, each once, from the table the proof reads -- and nothing
 * at all for a selection that declares none, so an ordinary run pays no
 * build. */
static int test_ic_build_need_umbrella_fold(void)
{
    int failures = 0;
    TEST("proof selection: shard folds its umbrella without a built helper") {
        /* Supported hosts admit the missing BUILD need; Windows declares no
         * verifier need. Both must retain the shard and fold its umbrella. */
        ASSERT(ic_host_need_bare_root(IC_FIX_HOST_BARE));
        struct zcl_devloop_plan plan = {0};
        plan.closure_universal = true;
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        ASSERT(zcl_dev_proof_test_build_test_selector(
            &plan, IC_FIX_HOST_BARE, selector, sizeof(selector),
            &selected, gated, sizeof(gated)));
        ASSERT(ic_selector_has(selector, "test_zcode_swarm_net_shard_01"));
        ASSERT(strstr(gated, "test_zcode_swarm_net_shard_01") == NULL);
        ASSERT(!ic_selector_has(selector, "test_zcode_swarm_net"));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_pr69_sensor_maps(const char *path, const char *group)
{
    struct agent_impact_acc acc = {0};
    if (!agent_impact_apply_shared_rules(path, &acc)) return false;
    for (size_t i = 0; i < acc.groups_len; i++)
        if (strcmp(acc.groups[i], group) == 0) return true;
    return false;
}

struct ic_make_lint_family {
    const struct zcl_devloop_plan *plan;
    size_t count;
    bool all_selected;
};
static bool ic_make_lint_family_member(const char *id, void *ctx)
{
    struct ic_make_lint_family *family = ctx;
    family->count++;
    if (strcmp(zcl_devloop_plan_selects_answer(family->plan, id), "selected") != 0) {
        fprintf(stderr, "Makefile impact misses lint family group %s\n", id);
        family->all_selected = false;
    }
    return true;
}
static int test_ic_makefile_semantic_floor(void)
{
    int failures = 0;
    struct zcl_devloop_plan *plan = calloc(1, sizeof(*plan));
    TEST("Makefile changes select semantic runtime and the complete lint family") {
        static const char *const groups[] = {
            "test_semantic_manifest", "test_semantic_sensor", "test_semantic_facts",
            "test_semantic_facts_live", "test_semantic_consumer",
            "test_semantic_consumer_live", "test_semantic_facts_fuzz"
        };
        const char *files[] = {"Makefile"};
        ASSERT(plan != NULL);
        ASSERT(zcl_devloop_plan_files(files, 1, plan));
        struct ic_make_lint_family family = {plan, 0, true};
        ASSERT(zcl_test_group_family_expand("make_lint_gates", ic_make_lint_family_member, &family));
        ASSERT(family.count > 0 && family.all_selected);
        ASSERT(ic_selects_all(plan, groups, sizeof(groups) / sizeof(groups[0])));
        PASS();
    } _test_next:;
    free(plan);
    return failures;
}

static int test_ic_pr69_sensor_routes(void)
{
    int failures = 0;
    TEST("semantic sensor helper changes retain their registered runtime floor") {
        ASSERT(ic_pr69_sensor_maps("tests/harness/src/semantic_sensor_probe.c", "semantic_sensor"));
        ASSERT(ic_pr69_sensor_maps("tests/harness/src/semantic_sensor_identity.c", "semantic_sensor"));
        ASSERT(ic_pr69_sensor_maps("tests/harness/src/semantic_sensor_session.c", "semantic_sensor"));
        ASSERT(ic_pr69_sensor_maps("tests/harness/src/semantic_sensor_session.c", "semantic_manifest"));
        ASSERT(!ic_pr69_sensor_maps("tests/harness/src/unknown_sensor_probe.c", "semantic_sensor"));
        PASS();
    } _test_next:;
    return failures;
}

static bool ic_tool_path_maps(const char *path, const char *group)
{
    struct agent_impact_acc acc = {0};
    if (!agent_impact_apply_shared_rules(path, &acc)) return false;
    for (size_t i = 0; i < acc.groups_len; i++)
        if (strcmp(acc.groups[i], group) == 0) return true;
    return false;
}

static int test_ic_metaverse_view_state_routes(void)
{
    int failures = 0;
    TEST("metaverse view source and header select the state contract") {
        struct agent_impact_acc source = {0}, header = {0};
        ASSERT(agent_impact_apply_shared_rules(
            "contexts/commons/modules/metaverse/src/property_view.c", &source));
        ASSERT(agent_impact_apply_shared_rules(
            "contexts/commons/modules/metaverse/include/metaverse/property_view.h",
            &header));
        ASSERT(!source.groups_lost && !header.groups_lost);
        ASSERT(ic_acc_has_group(&source, "metaverse_view_state"));
        ASSERT(ic_acc_has_group(&header, "metaverse_view_state"));
        ASSERT(ic_acc_has_group(&source, "metaverse_catalog"));
        ASSERT(ic_acc_has_group(&source, "make_lint_gates"));
        ASSERT(ic_acc_has_group(&header, "make_lint_gates"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_app_sync_wire_route(void)
{
    int failures = 0;
    TEST("impact composition: an App sync wire edit selects its regression") {
        const char *files[] = {
            "engine/modules/appsync/src/app_event_sync_wire.c",
        };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(!plan.closure_universal);
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "app_event_sync"));
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        ASSERT(zcl_dev_proof_test_build_test_selector(
            &plan, ".", selector, sizeof(selector), &selected,
            gated, sizeof(gated)));
        ASSERT(ic_selector_has(selector, "test_app_event_sync"));
        ASSERT(gated[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_app_sync_service_route(void)
{
    int failures = 0;
    TEST("impact composition: a service-only App sync edit selects availability") {
        const char *path = "engine/services/src/app_event_sync.c";
        struct agent_impact_acc impact = {0};
        bool consensus_risk = true;
        ASSERT_STR_EQ(zcl_native_code_route_for_path(path, &impact,
                                                    &consensus_risk),
                      "app_event_sync");
        ASSERT(!consensus_risk);
        ASSERT(!impact.groups_lost);
        ASSERT(ic_acc_has_group(&impact, "app_event_sync"));
        ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
        const char *files[] = {path};
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(!plan.closure_universal);
        ASSERT(ic_group_in(plan.path_groups, plan.path_groups_len,
                           "app_event_sync"));
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        ASSERT(zcl_dev_proof_test_build_test_selector(
            &plan, ".", selector, sizeof(selector), &selected,
            gated, sizeof(gated)));
        ASSERT(ic_selector_has(selector, "test_app_event_sync"));
        ASSERT(gated[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_snapshot_tool_routes(void)
{
    int failures = 0;
    TEST("snapshot tool source and acceptance have an explicit group route") {
        ASSERT(ic_tool_path_maps("engine/services/src/snapshot_offer.c",
                                "snapshot_sync_service"));
        ASSERT(ic_tool_path_maps("engine/services/src/snapshot_offer.c",
                                "make_lint_gates"));
        ASSERT(ic_tool_path_maps("tools/export_snapshot.c", "export_snapshot"));
        ASSERT(ic_tool_path_maps("tests/harness/src/test_export_snapshot.c", "export_snapshot"));
        ASSERT(!ic_tool_path_maps("tools/unknown_snapshot_tool.c", "export_snapshot"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_local_selection_build_needs(void)
{
    int failures = 0;
    TEST("local build needs: a selection lists exactly its groups' BUILD "
         "targets once; an ordinary selection lists none") {
        struct zcl_test_group_host_need needs[PROOF_TEST_NEEDS_ARGV_CAP];
        size_t n = 99;
#if defined(_WIN32)
        /* The ensure target is a no-op where no verifier is qualified. */
        const size_t verifier_needs = 0;
        const size_t soak_needs = 0;
#else
        const size_t verifier_needs = 1;
        const size_t soak_needs = 1;
#endif

        static const char *const fixture_paths[] = {
            NULL,
#if defined(__linux__)
            "build/fixtures/reflex_runner/zcl_reflex_fixture_canary.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_green.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_regress.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_loop.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_segv.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_socket.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_wx.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_pidfd.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_killparent.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_forkctor.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_forkstory.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_execctor.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_execstory.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_dupframe.so",
            "build/fixtures/reflex_runner/zcl_reflex_fixture_reapclose.so",
#if defined(__x86_64__)
            "build/fixtures/reflex_runner/zcl_reflex_pure_1.so",
            "build/fixtures/reflex_runner/zcl_reflex_pure_1.so.story.o",
            "build/fixtures/reflex_runner/zcl_reflex_pure_2.so",
            "build/fixtures/reflex_runner/zcl_reflex_pure_2.so.story.o",
#endif
#endif
#if !defined(_WIN32)
            "build/fixtures/rcc_child",
            "build/fixtures/rcc_child_dyn",
#endif
        };
        const size_t fixture_needs = sizeof(fixture_paths) / sizeof(fixture_paths[0]) - 1;
#if defined(__linux__) && defined(__x86_64__)
        const size_t pure_needs = 2;
#else
        const size_t pure_needs = 0;
#endif

        static const char *const verifier_groups[] = {
            "test_zcode_verify", "test_zcode_package_registry", "test_zcode_add",
            "test_zcode_package_dev", "test_zcode_package_dev_shard_01",
            "test_zcode_package_dev_shard_02", "test_zcode_package_dev_shard_03",
            "test_resident_launch_contract", "test_build_fabric",
            "test_build_fabric_attach", "test_zcode_dev_objects",
            "test_fastobj_carrier", "test_zcode_swarm_net",
            "test_zcode_swarm_net_shard_01"
        };
        ASSERT(zcl_test_selection_build_needs("test_zcode_store", true, NULL,
                                              needs, 19, &n));
        ASSERT(n == 0);
        for (size_t i = 0; i < sizeof(verifier_groups) / sizeof(verifier_groups[0]); i++) {
            ASSERT(zcl_test_selection_build_needs(verifier_groups[i], true,
                                                  NULL, needs, 19, &n));
            bool swarm = strcmp(verifier_groups[i], "test_zcode_swarm_net") == 0 ||
                strcmp(verifier_groups[i], "test_zcode_swarm_net_shard_01") == 0;
#if defined(__linux__)
            bool registry_launcher = strcmp(verifier_groups[i], "test_zcode_package_registry") == 0;
#else
            bool registry_launcher = false;
#endif
            ASSERT(n == verifier_needs + (swarm ? pure_needs : 0) + registry_launcher);
            ASSERT(ic_needs_have(needs, n, "process-group-exec",
                                 "build/bin/process-group-exec") == registry_launcher);
            ASSERT(ic_needs_have(needs, n, "dev-package-verifier-ensure",
                                 "build/bin/z23-package-verify-dev") ==
                   (verifier_needs != 0));
        }
        ASSERT(zcl_test_selection_build_needs(
            "test_zcode_store,test_zcode_verify,test_zcode_add", true, NULL,
            needs, 19, &n));
        ASSERT(n == verifier_needs);

        /* Static partition assigns the lifecycle builder to shard_01. */
        ASSERT(zcl_test_selection_build_needs(
            "test_zcode_swarm_net_shard_02,test_zcode_swarm_net_shard_03,"
            "test_zcode_swarm_net_shard_04,test_zcode_swarm_net_shard_05",
            true, NULL, needs, 19, &n));
        ASSERT(n == 0);

        ASSERT(zcl_test_selection_build_needs("test_engine", true, NULL,
                                              needs, 19, &n));
        ASSERT(n == 1);
        ASSERT(ic_needs_have(needs, n, "engine-unit",
                             "build/bin/z23-engine-unit"));
        n = 99;

        /* The operator contract exercises the real native claim CLI. */
        ASSERT(zcl_test_selection_build_needs("test_make_lint_gates_realroot",
                                              true, NULL, needs, 19, &n));
#if defined(_WIN32)
        ASSERT(n == 1);
#else
        ASSERT(n == 3);
        ASSERT(ic_needs_have(needs, n, "gate-receipt-bin", "build/bin/gate_receipt"));
        ASSERT(ic_needs_have(needs, n, "agent-sha3", "build/bin/agent_sha3"));
#endif
        ASSERT(ic_needs_have(needs, n, "dev-bin", "build/bin/z23-dev"));
        n = 99;

        ASSERT(zcl_test_selection_build_needs("test_fleet_gateway_shard_01",
                                              false, NULL, needs, 19, &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "fleet-gateway",
                             "build/bin/z23-fleet-gateway"));
        ASSERT(ic_needs_have(needs, n, "zclassic23", "build/bin/zclassic23"));

        /* Six shards and the base group: still two targets, named once. */
        n = 99;
        ASSERT(zcl_test_selection_build_needs("fleet_gateway", false, NULL,
                                              needs, 19, &n));
        ASSERT(n == 2);

        n = 99;
        ASSERT(zcl_test_selection_build_needs(
            "test_semantic_sensor,test_freebsd_sh", true, NULL, needs, 19,
            &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "clang-manifest",
                             "build/bin/z23-clang-manifest"));
        ASSERT(ic_needs_have(needs, n, "fbsh", "build/bin/fbsh"));

        /* The fuzz group needs both the sensor and its session responder. */
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_semantic_facts_fuzz",
                                              true, NULL, needs, 19, &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "clang-manifest",
                             "build/bin/z23-clang-manifest"));
        ASSERT(ic_needs_have(needs, n, "build/bin/z23-fuzz-session-responder",
                             "build/bin/z23-fuzz-session-responder"));

        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_skycombat_qa_frames",
                                              true, NULL, needs, 19, &n));
        ASSERT(n == 1);
#if defined(_WIN32)
        ASSERT(ic_needs_have(needs, n, "skycombat-qa-entrypoint",
                             "build/bin/skycombat-qa-entrypoint.exe"));
#else
        ASSERT(ic_needs_have(needs, n, "skycombat-qa-entrypoint",
                             "build/bin/skycombat-qa-entrypoint"));
#endif

        /* The POSIX CLI fixture needs exactly its runner. */
#if !defined(_WIN32)
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_soak_runner", true, NULL,
                                              needs, 19, &n));
        ASSERT(n == 1);
        ASSERT(ic_needs_have(needs, n, "soak_runner", "build/bin/soak_runner"));
#endif

        /* Ordinary selections: nothing to build. */
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_impact_composition", true,
                                              NULL, needs, 19, &n));
        ASSERT(n == 0);
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_fleet_gateway", true,
                                              NULL, needs, 19, &n));
        ASSERT(n == 0);
        n = 99;
        ASSERT(zcl_test_selection_build_needs("", false, NULL, needs, 19,
                                              &n));
        ASSERT(n == 0);

        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_cli_argv_strict", true,
                                              NULL, needs, 19, &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "zclassic23", "build/bin/zclassic23"));
        ASSERT(ic_needs_have(needs, n, "zcl-rpc", "build/bin/zcl-rpc"));

        /* The whole catalog lists every declared target once; a gate that
         * leaves every group out lists none. */
        ASSERT(zcl_test_selection_build_needs("test_rvmachine_freebsd_ssh_fd",
                                              true, NULL, needs, 1, &n));
        ASSERT(n == 1);
        ASSERT(ic_needs_have(needs, n, "machine-freebsd-ssh-fixture",
                             "build/bin/z23-machine-freebsd-ssh"));
        n = 99;
        const size_t short_cap = 22 + verifier_needs + soak_needs + fixture_needs;
        needs[short_cap] = (struct zcl_test_group_host_need){
            .kind = ZCL_HOST_NEED_FILE, .group = "canary-group",
            .value = "canary-value", .target = "canary-target"
        };
        unsigned char guard_before[sizeof needs[short_cap]];
        memcpy(guard_before, &needs[short_cap], sizeof guard_before);
        ASSERT(!zcl_test_selection_build_needs(NULL, false, NULL, needs, short_cap, &n));
        ASSERT(memcmp(guard_before, &needs[short_cap], sizeof guard_before) == 0);
        ASSERT(n == short_cap);
        const size_t whole = ic_whole_catalog_build_count();
        ASSERT(zcl_test_selection_build_needs(NULL, false, NULL, needs,
                                              whole, &n));
        ASSERT(n == whole);
        for (size_t i = 1; i <= fixture_needs; i++)
            ASSERT(ic_needs_have(needs, n, fixture_paths[i], fixture_paths[i]));
        ASSERT(ic_needs_have(needs, n, "machine-freebsd-ssh-fixture",
                             "build/bin/z23-machine-freebsd-ssh"));
        ASSERT(ic_needs_have(needs, n, "machine-freebsd-port-fixture",
                             "build/bin/z23-machine-freebsd-ports"));
        ASSERT(ic_needs_have(needs, n, "machine-volume-fixture",
                             "build/bin/z23-machine-volume-fixture"));
        ASSERT(ic_needs_have(needs, n, "machine-geli-volume-fixture",
                             "build/bin/z23-machine-geli-volume"));
        ASSERT(ic_needs_have(needs, n, "soak_runner", "build/bin/soak_runner") ==
               (soak_needs != 0));
        ASSERT(ic_needs_have(needs, n, "dev-package-verifier-ensure",
                             "build/bin/z23-package-verify-dev") ==
               (verifier_needs != 0));
        ASSERT(ic_needs_have(needs, n, "dev-bin", "build/bin/z23-dev"));
        ASSERT(ic_needs_have(needs, n, "engine-unit",
                             "build/bin/z23-engine-unit"));
        ASSERT(ic_needs_have(needs, n, "zclassic23", "build/bin/zclassic23"));
        ASSERT(ic_needs_have(needs, n, "tools/consensus_rule_sweep",
                             "build/bin/consensus_rule_sweep"));
        ASSERT(ic_needs_have(needs, n, "process-group-exec",
                             "build/bin/process-group-exec"));
        ASSERT(ic_needs_have(needs, n, "p2_invariant_check",
                             "build/bin/p2_invariant_check"));
        ASSERT(ic_needs_have(needs, n, "zclassic-cli", "build/bin/zclassic-cli"));
        ASSERT(ic_needs_have(needs, n, "tools/gen_utxo_root_ladder",
                             "build/bin/gen_utxo_root_ladder"));
        ASSERT(ic_needs_have(needs, n, "export_snapshot",
                             "build/bin/export_snapshot"));
        ASSERT(ic_needs_have(needs, n, "jsonq", "build/bin/jsonq"));
        ASSERT(ic_needs_have(needs, n, "sqlq", "build/bin/sqlq"));
        ASSERT(ic_needs_have(needs, n, "crash_recovery_test",
                             "build/bin/crash_recovery_test"));
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_crash_recovery", true,
                                              NULL, needs, 19, &n));
        ASSERT(n == 1);
        ASSERT(ic_needs_have(needs, n, "crash_recovery_test",
                             "build/bin/crash_recovery_test"));
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_export_snapshot", true,
                                              NULL, needs, 19, &n));
        ASSERT(n == 1);
        ASSERT(ic_needs_have(needs, n, "export_snapshot",
                             "build/bin/export_snapshot"));
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_sqlq", true, NULL,
                                              needs, 19, &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "sqlq", "build/bin/sqlq"));
        ASSERT(ic_needs_have(needs, n, "z23", "build/bin/z23"));
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_rpc", true, NULL,
                                              needs, 19, &n));
        ASSERT(n == 2);
        ASSERT(ic_needs_have(needs, n, "zclassic-cli", "build/bin/zclassic-cli"));
        ASSERT(ic_needs_have(needs, n, "zclassic23", "build/bin/zclassic23"));
        n = 99;
        ASSERT(zcl_test_selection_build_needs("test_utxo_root_ladder", true,
                                              NULL, needs, 19, &n));
        ASSERT(n == 1);
        ASSERT(ic_needs_have(needs, n, "tools/gen_utxo_root_ladder",
                             "build/bin/gen_utxo_root_ladder"));
        n = 99;
        ASSERT(zcl_test_selection_build_needs(NULL, false, ic_gate_everything,
                                              needs, 19, &n));
        ASSERT(n == 0);

        /* Refused, never truncated, when there is no room. */
        ASSERT(!zcl_test_selection_build_needs("test_fleet_gateway_shard_01",
                                               false, NULL, needs, 1, &n));
        ASSERT(!zcl_test_selection_build_needs("x", false, NULL, NULL, 16,
                                               &n));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_prefork_builds_the_shared_targets(void)
{
    int failures = 0;
    TEST("proof prefork: one step builds every target both dimensions share, "
         "and the lint dimension is left none of them") {
        /* Every executable the test dimension execs out of the generation,
         * and the one lint-side target that names the rest. */
        static const char *const helpers[] = {
            "zcl-nodectl", "z23-acme", "fbsh", "engine-unit",
            "tools/file_size_policy", "fleet-board-bridge", "git-hook",
            "build/bin/z23-lint",
        };
        const size_t helper_count = sizeof(helpers) / sizeof(helpers[0]);
        const char *landing[PROOF_PREFORK_ARGV_CAP];
        const char *lane[PROOF_PREFORK_ARGV_CAP];
        char jobs[] = "-j4";

        ASSERT(zcl_dev_proof_test_prefork_argv(jobs, true, landing,
                                               PROOF_PREFORK_ARGV_CAP));
        ASSERT(strcmp(landing[0], "make") == 0);
        ASSERT(strcmp(landing[1], "--no-print-directory") == 0);
        ASSERT(strcmp(landing[2], jobs) == 0);
        size_t landing_argc = 0;
        while (landing[landing_argc]) landing_argc++;
        ASSERT(landing_argc == 3 + helper_count + 1);
        for (size_t i = 0; i < helper_count; i++)
            ASSERT(ic_argv_has(landing, helpers[i]));
        /* The landing shape also builds what `make lint` itself would build:
         * one Makefile target that names the umbrella's own prerequisite
         * list, so the two can never drift apart. */
        ASSERT(ic_argv_has(landing, "proof-lint-prebuild"));

        ASSERT(zcl_dev_proof_test_prefork_argv(jobs, false, lane,
                                               PROOF_PREFORK_ARGV_CAP));
        size_t lane_argc = 0;
        while (lane[lane_argc]) lane_argc++;
        ASSERT(lane_argc == 3 + helper_count);
        for (size_t i = 0; i < helper_count; i++)
            ASSERT(ic_argv_has(lane, helpers[i]));
        /* The helper's explicit no-lint shape remains bounded; ordinary
         * publication proofs now request the full shape above. */
        ASSERT(!ic_argv_has(lane, "proof-lint-prebuild"));

        /* Refused, never truncated, when the caller has no room. */
        ASSERT(!zcl_dev_proof_test_prefork_argv(jobs, true, landing,
                                                PROOF_PREFORK_ARGV_CAP - 1));
        ASSERT(!zcl_dev_proof_test_prefork_argv(NULL, true, landing,
                                                PROOF_PREFORK_ARGV_CAP));
        ASSERT(!zcl_dev_proof_test_prefork_argv("", true, landing,
                                                PROOF_PREFORK_ARGV_CAP));
        ASSERT(!zcl_dev_proof_test_prefork_argv(jobs, true, NULL,
                                                PROOF_PREFORK_ARGV_CAP));
#if !defined(_WIN32)
        /* DISJOINT: after the fork, no make target the lint dimension names
         * is a target the pre-fork step built. The test dimension's argv is
         * the admitted runner binary and its flags -- it invokes no make at
         * all -- so this is the whole overlap surface between the two. */
        char land[4096], wt[4096], dev_parent[4096], dev[4096];
        const char *lint_argv[8];
        char timing_env[4096 + 32];
        size_t lint_argc = 0;
        int64_t fallback_ms = 0;
        const char *targets = NULL;
        ASSERT(zcl_dev_proof_test_prefork_argv(jobs, true, landing,
                                               PROOF_PREFORK_ARGV_CAP));
        test_make_tmpdir(land, sizeof(land), "proof_prefork", "landing");
        ASSERT(snprintf(wt, sizeof(wt), "%s/wt", land) > 0);
        ASSERT(mkdir(wt, 0700) == 0);
        ASSERT(ic_write(land, "queue.lock", ""));
        ASSERT(zcl_dev_proof_test_lint_argv(wt, jobs, timing_env, sizeof(timing_env), lint_argv, 8, &lint_argc,
                                            &fallback_ms, &targets));
        for (size_t i = 6; i < lint_argc; i++)
            ASSERT(!ic_argv_has(landing, lint_argv[i]));

        test_make_tmpdir(dev_parent, sizeof(dev_parent), "proof_prefork",
                         "dev");
        ASSERT(snprintf(dev, sizeof(dev), "%s/wt", dev_parent) > 0);
        ASSERT(mkdir(dev, 0700) == 0);
        lint_argc = 0;
        ASSERT(zcl_dev_proof_test_lint_argv(dev, jobs, timing_env, sizeof(timing_env), lint_argv, 8, &lint_argc,
                                            &fallback_ms, &targets));
        ASSERT(zcl_dev_proof_test_prefork_argv(
            jobs, zcl_dev_proof_test_lint_targets_are_full(targets), lane,
            PROOF_PREFORK_ARGV_CAP));
        ASSERT(ic_argv_has(lane, "proof-lint-prebuild"));
        for (size_t i = 6; i < lint_argc; i++)
            ASSERT(!ic_argv_has(lane, lint_argv[i]));

        ASSERT(test_rm_rf_recursive(land) == 0);
        ASSERT(test_rm_rf_recursive(dev_parent) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}
#if !defined(_WIN32)
/* The full required prerequisite set dp_generation_dependencies refuses
 * without, shared by the vendor-cleanup and verdict-seed generation tests. */
static const char *const ic_gen_dep_files[] = {
    "vendor/lib/libcrypto.a", "vendor/include/openssl/ssl.h",
    "vendor/sqlite3.c", "vendor/tor/libtor.a", "vendor/tor/.provenance",
    "vendor/tor/Makefile",
    "vendor/.cache/input.tar",
    "vendor/cross/x86_64-w64-mingw32/lib/libsqlite3.a",
    "vendor/cross/x86_64-w64-mingw32/lib/.provenance/libsqlite3.a.stamp",
    "vendor/tor/src/ext/ed25519/donna/libed25519_donna.a",
    "vendor/tor/src/ext/ed25519/ref10/libed25519_ref10.a",
    "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a",
    "build/githooks/pre-push",
#if defined(__linux__)
    "build/hotswap/zcl_rollback_fixture_a.so",
    "build/hotswap/zcl_rollback_fixture_b.so",
#endif
#if !defined(_WIN32)
    "build/fixtures/rlc_child_v1",
    "build/fixtures/rlc_child_broken",
    "build/fixtures/otlp_startup_probe",
#endif
    "build/bin/z23-lint",
    "build/bin/z23-fleet-observe",
    "build/bin/gen_capability_inventory",
};

static int test_ic_generation_dependencies_survive_vendor_cleanup(void)
{
    int failures = 0;
    static const char *const *files = ic_gen_dep_files;
    static const size_t n_files =
        sizeof(ic_gen_dep_files) / sizeof(ic_gen_dep_files[0]);
    TEST("proof generation: persistent vendor inputs survive successful cleanup") {
        char donor[4096], generation[4096], source[4096], target[4096];
        char hidden[4096], why[256] = {0};
        test_make_tmpdir(donor, sizeof(donor), "gen_deps", "donor");
        test_make_tmpdir(generation, sizeof(generation), "gen_deps", "copy");
        for (size_t i = 0; i < n_files; ++i)
            ASSERT(ic_write(donor, files[i], "fixture dependency bytes\n"));
        /* Successful build_vendor.sh removes this directory. The fixture
         * deliberately has only persistent outputs, including provenance. */
        ASSERT(snprintf(source, sizeof(source), "%s/vendor/.build-x86_64-w64-mingw32",
                        donor) < (int)sizeof(source));
        ASSERT(access(source, F_OK) != 0);
        ASSERT(zcl_dev_proof_test_generation_dependencies(
            donor, generation, why, sizeof(why)));
        for (size_t i = 0; i < n_files; ++i) {
            struct stat before, after;
            ASSERT(snprintf(source, sizeof(source), "%s/%s", donor, files[i]) <
                   (int)sizeof(source));
            ASSERT(snprintf(target, sizeof(target), "%s/%s", generation, files[i]) <
                   (int)sizeof(target));
            ASSERT(stat(source, &before) == 0);
            ASSERT(stat(target, &after) == 0);
            ASSERT(before.st_size == after.st_size);
            ASSERT(before.st_ino != after.st_ino || before.st_dev != after.st_dev);
            char bytes[64] = {0};
            FILE *copied_file = fopen(target, "rb");
            ASSERT(copied_file != NULL);
            size_t count = fread(bytes, 1, sizeof(bytes) - 1, copied_file);
            ASSERT(fclose(copied_file) == 0);
            ASSERT(count == strlen("fixture dependency bytes\n"));
            ASSERT_STR_EQ(bytes, "fixture dependency bytes\n");
        }
        /* No stale generation copy may stand in for a missing required
         * donor input. Cryptographic archive checking remains the existing
         * vendor-provenance gate's responsibility. */
        static const char *const required[] = {
            "vendor/tor/.provenance",
            "vendor/tor/Makefile",
        };
        for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
            ASSERT(snprintf(source, sizeof(source), "%s/%s", donor, required[i]) <
                   (int)sizeof(source));
            ASSERT(snprintf(hidden, sizeof(hidden), "%s-hidden", source) <
                   (int)sizeof(hidden));
            ASSERT(rename(source, hidden) == 0);
            bool copied = zcl_dev_proof_test_generation_dependencies(
                donor, generation, why, sizeof(why));
            ASSERT(rename(hidden, source) == 0);
            ASSERT(!copied);
            ASSERT(strstr(why, "proof_generation_dependency_unavailable:") != NULL);
            ASSERT(strstr(why, required[i]) != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* A landing proof must fail closed on reused test verdicts. The candidate
 * runs as the proof's own uid, so its tests can write the submitting
 * checkout's verdict store; a PASS it plants at a group's exact key used to
 * travel into the generation and be HIT there instead of executing. Forge
 * exactly such a record (the testcache PASS layout: magic, status, key
 * echo) and prove the generation receives no verdict store at all. */
static int test_ic_generation_refuses_forged_verdict(void)
{
    int failures = 0;
    TEST("proof generation: a forged checkout PASS record never reaches the generation") {
        char donor[4096], generation[4096], vpath[4096];
        char why[256] = {0};
        uint8_t key[32], record[56];
        test_make_tmpdir(donor, sizeof(donor), "gen_verdict", "donor");
        test_make_tmpdir(generation, sizeof(generation), "gen_verdict",
                         "copy");
        for (size_t i = 0;
             i < sizeof(ic_gen_dep_files) / sizeof(ic_gen_dep_files[0]);
             ++i)
            ASSERT(ic_write(donor, ic_gen_dep_files[i],
                            "fixture dependency bytes\n"));
        for (size_t i = 0; i < sizeof(key); ++i)
            key[i] = (uint8_t)(0xa5u ^ (uint8_t)(i * 7u));
        memset(record, 0, sizeof(record));
        memcpy(record, "ZTCACHE1", 8);
        record[8] = 1u; /* PASS */
        memcpy(record + 16, key, sizeof(key));
        ASSERT(vcs_object_store_init(donor));
        ASSERT(vcs_object_put_addressed(donor, key, record, sizeof(record)));
        ASSERT(vcs_object_has(donor, key));
        ASSERT(zcl_dev_proof_test_generation_dependencies(
            donor, generation, why, sizeof(why)));
        ASSERT(!vcs_object_has(generation, key));
        ASSERT(snprintf(vpath, sizeof(vpath), "%s/.zvcs", generation) <
               (int)sizeof(vpath));
        ASSERT(access(vpath, F_OK) != 0);
        ASSERT(test_rm_rf_recursive(donor) == 0);
        ASSERT(test_rm_rf_recursive(generation) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The test dimension's runner argv carries the runner's explicit cold mode,
 * which outranks ZCL_TEST_CACHE, emits a signed observation leaf per
 * executed group into the worker-private CAS, and nothing that would admit
 * a cached verdict: no --cache, no probe-only, no capsule to consume. */
static int test_ic_proof_test_dimension_runs_cold(void)
{
    int failures = 0;
    TEST("proof test dimension: the runner starts cold, emits observations, admits no cached verdict") {
        const char *argv[8];
        const char *small[4];
        size_t argc = zcl_dev_proof_test_dimension_argv(
            "/gen/build/bin/test_parallel", "--exact=test_a,test_b", argv,
            sizeof(argv) / sizeof(argv[0]));
        ASSERT(argc == 4);
        ASSERT(strcmp(argv[0], "/gen/build/bin/test_parallel") == 0);
        ASSERT(strcmp(argv[1], "--exact=test_a,test_b") == 0);
        ASSERT(strcmp(argv[2], "--no-cache") == 0);
        ASSERT(strcmp(argv[3], "--activate-proof-contracts") == 0);
        ASSERT(argv[4] == NULL);
        for (size_t i = 0; i < argc; ++i) {
            ASSERT(strcmp(argv[i], "--cache") != 0);
            ASSERT(strcmp(argv[i], "--cold-audit") != 0);
            ASSERT(strcmp(argv[i], "--emit-observations") != 0);
            ASSERT(strcmp(argv[i], "--collect-observations") != 0);
            ASSERT(strcmp(argv[i], "--cache-probe-only") != 0);
            ASSERT(strncmp(argv[i], "--use-capsule", 13) != 0);
        }
        ASSERT(zcl_dev_proof_test_dimension_argv(
                   "/gen/build/bin/test_parallel", "--exact=test_a", small,
                   sizeof(small) / sizeof(small[0])) == 0);
        ASSERT(zcl_dev_proof_test_dimension_argv(
                   NULL, "--exact=test_a", argv,
                   sizeof(argv) / sizeof(argv[0])) == 0);
        ASSERT(zcl_dev_proof_test_dimension_argv(
                   "/gen/build/bin/test_parallel", "", argv,
                   sizeof(argv) / sizeof(argv[0])) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* One SUITE VERDICT fixture through the proof's own accounting. */
static bool ic_test_log_case(const char *dir, const char *name,
                             const char *verdict, uint32_t selected,
                             struct zcl_dev_proof_dimension *dim)
{
    char path[4096];
    if (!ic_write(dir, name, verdict) ||
        snprintf(path, sizeof(path), "%s/%s", dir, name) >=
            (int)sizeof(path))
        return false;
    memset(dim, 0, sizeof(*dim));
    dim->selected = selected;
    return zcl_dev_proof_test_log_account(path, dim, NULL, 0);
}

/* The receipt's test dimension records reused == 0. A run that reports any
 * cached group (a forged or inherited PASS served without executing) is
 * refused, not counted as reuse, and a group that fails its fresh run fails
 * the proof. */
static int test_ic_proof_test_accounting_refuses_reuse(void)
{
    int failures = 0;
    TEST("proof test accounting: cached groups and fresh failures both refuse") {
        char dir[4096];
        struct zcl_dev_proof_dimension dim;
        test_make_tmpdir(dir, sizeof(dir), "proof_test_account", "logs");
        ASSERT(ic_test_log_case(dir, "cold.log",
            "SUITE VERDICT mode=cold groups_total=3 groups_ran=2 "
            "groups_cached=0 groups_gated=1 groups_failed=0 self_skips=0 "
            "env_unobserved=0 load_flaky=0 toolkey=t\n", 2, &dim));
        ASSERT(dim.ran == 2);
        ASSERT(dim.reused == 0);
        ASSERT(dim.failed == 0);
        /* Every other count is in order: only the served HIT refuses. */
        ASSERT(!ic_test_log_case(dir, "cached.log",
            "SUITE VERDICT mode=cached groups_total=3 groups_ran=1 "
            "groups_cached=1 groups_gated=1 groups_failed=0 self_skips=0 "
            "env_unobserved=0 load_flaky=0 toolkey=t\n", 2, &dim));
        ASSERT(dim.reused == 1);
        ASSERT(!ic_test_log_case(dir, "all_cached.log",
            "SUITE VERDICT mode=cached groups_total=2 groups_ran=0 "
            "groups_cached=2 groups_gated=0 groups_failed=0 self_skips=0 "
            "env_unobserved=0 load_flaky=0 toolkey=t\n", 2, &dim));
        ASSERT(!ic_test_log_case(dir, "fresh_fail.log",
            "SUITE VERDICT mode=cold groups_total=2 groups_ran=2 "
            "groups_cached=0 groups_gated=0 groups_failed=1 self_skips=0 "
            "env_unobserved=0 load_flaky=0 toolkey=t\n", 2, &dim));
        ASSERT(dim.failed == 1);
        ASSERT(dim.reused == 0);
        ASSERT(test_rm_rf_recursive(dir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_failure_screen(void)
{
    static const char red[] =
        "==================== test_hex_codec (FAIL, 0.01s) ====================\n"
        "SUITE VERDICT mode=cold groups_total=2 groups_ran=1 groups_cached=0 "
        "groups_gated=1 groups_failed=1 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=t\n";
    static const char cached[] =
        "==================== test_hex_codec (FAIL, 0.01s) ====================\n"
        "SUITE VERDICT mode=cold groups_total=2 groups_ran=1 groups_cached=1 "
        "groups_gated=0 groups_failed=1 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=t\n";
    static const char red_script[] =
        "#!/bin/sh\n"
        "[ \"$1\" = \"--exact=test_hex_codec\" ] && [ \"$2\" = \"--no-cache\" ] && "
        "[ \"$3\" = \"--activate-proof-contracts\" ] || exit 9\n"
        "printf '==================== test_hex_codec (FAIL, 0.01s) ====================\\n'\n"
        "printf 'SUITE VERDICT mode=cold groups_total=2 groups_ran=1 groups_cached=0 groups_gated=1 groups_failed=1 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=t\\n'\n"
        "exit 1\n";
    static const char green_script[] =
        "#!/bin/sh\n"
        "echo SUITE VERDICT mode=cold groups_total=2 groups_ran=1 groups_cached=0 groups_gated=1 groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=t\n"
        "exit 0\n";
    static const char flaky_script[] =
        "#!/bin/sh\n"
        "if [ -f prior ]; then echo SUITE VERDICT mode=cold groups_total=2 groups_ran=1 groups_cached=0 groups_gated=1 groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=t; exit 0; fi\n"
        ": > prior\n"
        "echo \"==================== test_hex_codec (FAIL, 0.01s) ====================\"\n"
        "echo SUITE VERDICT mode=cold groups_total=2 groups_ran=1 groups_cached=0 groups_gated=1 groups_failed=1 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=t\n"
        "exit 1\n";
    int failures = 0;
    TEST("proof failure screen: two current cold failures stop, inconclusive never supplies a pass") {
        char dir[4096], log[4096], runner[4096], testlog[4096];
        test_make_tmpdir(dir, sizeof dir, "proof_failure_screen", "current");
        ASSERT(snprintf(log,sizeof log,"%s/red.log",dir) < (int)sizeof log);
        ASSERT(snprintf(runner,sizeof runner,"%s/runner",dir) < (int)sizeof runner);
        ASSERT(snprintf(testlog,sizeof testlog,"%s/screen-fixture.test.log",dir) < (int)sizeof testlog);
        ASSERT(ic_write(dir,"red.log",red));
        ASSERT(zcl_dev_proof_test_screen_failed(log,"test_hex_codec",1,ZCL_DEV_PROOF_KILL_NONE));
        ASSERT(!zcl_dev_proof_test_screen_failed(log,"test_codec_cursor",1,ZCL_DEV_PROOF_KILL_NONE));
        ASSERT(!zcl_dev_proof_test_screen_failed(log,"test_hex_codec",0,ZCL_DEV_PROOF_KILL_NONE));
        ASSERT(!zcl_dev_proof_test_screen_failed(log,"test_hex_codec",1,ZCL_DEV_PROOF_KILL_CANCELLED));
        ASSERT(ic_write(dir,"red.log",cached));
        ASSERT(!zcl_dev_proof_test_screen_failed(log,"test_hex_codec",1,ZCL_DEV_PROOF_KILL_NONE));
        /* ede0989 sole-retry banner, followed by the actual full-suite
         * accounting: a full proof log must not impersonate a solo screen. */
        ASSERT(ic_write(dir,"red.log",
            "==================== test_utxo_apply_stage (FAIL, 0.211s) ====================\n"
            "SUITE VERDICT mode=cold groups_total=1680 groups_ran=1669 groups_cached=0 groups_gated=11 groups_failed=2 self_skips=0 env_unobserved=0 load_flaky=1 toolkey=f2915559d95a\n"));
        ASSERT(!zcl_dev_proof_test_screen_failed(log,"test_utxo_apply_stage",1,ZCL_DEV_PROOF_KILL_NONE));
        ASSERT(ic_write(dir,"red.log",
            "==================== test_utxo_apply_stage (FAIL, 0.211s) ====================\n"
            "SUITE VERDICT mode=cold groups_total=1680 groups_ran=1 groups_cached=0 groups_gated=1679 groups_failed=1 self_skips=0 env_unobserved=0 load_flaky=0 toolkey=f2915559d95a\n"));
        ASSERT(zcl_dev_proof_test_screen_failed(log,"test_utxo_apply_stage",1,ZCL_DEV_PROOF_KILL_NONE));
        ASSERT(ic_write(dir,"runner",red_script) && chmod(runner,0700) == 0);
        unsigned children = 0;
        ASSERT(zcl_dev_proof_test_failure_screen(dir,dir,runner,"test_hex_codec",&children));
        ASSERT(children == 2 && access(testlog,F_OK) == 0);
        ASSERT(unlink(testlog) == 0 && ic_write(dir,"runner",green_script) && chmod(runner,0700) == 0);
        children = 0;
        ASSERT(!zcl_dev_proof_test_failure_screen(dir,dir,runner,"test_hex_codec",&children));
        ASSERT(children == 1 && access(testlog,F_OK) != 0);
        ASSERT(ic_write(dir,"runner",flaky_script) && chmod(runner,0700) == 0);
        children = 0;
        ASSERT(!zcl_dev_proof_test_failure_screen(dir,dir,runner,"test_hex_codec",&children));
        ASSERT(children == 2 && access(testlog,F_OK) != 0);
        children = 0;
        ASSERT(!zcl_dev_proof_test_failure_screen(dir,dir,runner,"",&children) && children == 0);
        ASSERT(test_rm_rf_recursive(dir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Routed-group preflight parser: the exact reader the proof worker runs on
 * the runner's --cache-probe-only output before the test dimension decides
 * what still needs execution. The SUMMARY carries the counts and the PROBE
 * lines audit it — one bad line shape anywhere must refuse the whole
 * account (fail closed to "the runner decides"), never mint a partial one.
 * ASSERT jumps to the function's single _test_next label, so the eight
 * shapes go through one TEST block via this table helper. */
static bool ic_preflight_case(const char *bytes, size_t len, bool want,
                              uint32_t g, uint32_t r, uint32_t m, uint32_t u)
{
    struct zcl_dev_proof_preflight pf;
    bool got = zcl_dev_proof_test_preflight_parse(bytes, len, &pf);
    if (got != want) {
        printf("preflight case: verdict %d, want %d\n", (int)got,
               (int)want);
        return false;
    }
    if (want && (pf.groups != g || pf.would_reuse != r || pf.must_run != m ||
                 pf.uncacheable != u)) {
        printf("preflight case: got %u/%u/%u/%u, want %u/%u/%u/%u\n",
               pf.groups, pf.would_reuse, pf.must_run, pf.uncacheable,
               g, r, m, u);
        return false;
    }
    return true;
}

static int test_ic_shadow_seed_note(void)
{
    int failures = 0;
    static const struct {
        bool spawned;
        const char *log;
        const char *note;
    } cases[] = {
        {true, "SEED-SUMMARY stored=0 attempted=1 failed=1\n",
         "stored=0 attempted=1 failed=1"},
        {true, "noise\nSEED-SUMMARY stored=1 attempted=1 failed=0\nend\n",
         "stored=1 attempted=1 failed=0"},
        {true, "SEED-SUMMARY stored=0 attempted=0 failed=0\n",
         "stored=0 attempted=0 failed=0"},
        {false, "SEED-SUMMARY stored=1 attempted=1 failed=0\n", NULL},
        {true, "prefix SEED-SUMMARY stored=1 attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=1 attempted=1 failed=0 trailing\n", NULL},
        {true, "SEED-SUMMARY stored=1 attempted=1 failed=0", NULL},
        {true, "SEED-SUMMARY stored=1\n", NULL},
        {true, "SEED-SUMMARY stored=2 attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=0 attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=-1 attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=+1 attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=1x attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=18446744073709551616 attempted=1 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=0 attempted=18446744073709551616 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=0 attempted=1 failed=18446744073709551616\n", NULL},
        {true, "SEED-SUMMARY stored=0 attempted=0 failed=0\n"
               "SEED-SUMMARY stored=0 attempted=0 failed=0\n", NULL},
        {true, "SEED-SUMMARY stored=0 attempted=0 failed=0\n"
               "SEED-SUMMARY broken\n", NULL},
        {true, "no summary\n", NULL},
    };
    TEST("shadow seed: successful current producer and complete consistent counts") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char note[128] = "";
            bool ok = zcl_dev_proof_test_shadow_seed_note(
                cases[i].spawned, cases[i].log, strlen(cases[i].log),
                note, sizeof(note));
            if (ok != (cases[i].note != NULL) ||
                (ok && strcmp(note, cases[i].note) != 0)) {
                printf("shadow seed case %zu: ok=%d note=%s\n", i, ok, note);
                failures++;
            }
        }
        static const char nul[] =
            "SEED-SUMMARY stored=0 attempted=0 failed=0\n\0hidden";
        char note[128];
        ASSERT(!zcl_dev_proof_test_shadow_seed_note(true, nul, sizeof(nul) - 1,
                                                   note, sizeof(note)));
        char maximum[128], expected[96];
        snprintf(maximum, sizeof(maximum),
                 "SEED-SUMMARY stored=%zu attempted=%zu failed=0\n",
                 SIZE_MAX, SIZE_MAX);
        snprintf(expected, sizeof(expected),
                 "stored=%zu attempted=%zu failed=0", SIZE_MAX, SIZE_MAX);
        ASSERT(zcl_dev_proof_test_shadow_seed_note(true, maximum, strlen(maximum),
                                                  note, sizeof(note)));
        ASSERT(strcmp(note, expected) == 0);
        snprintf(maximum, sizeof(maximum),
                 "SEED-SUMMARY stored=1 attempted=0 failed=%zu\n", SIZE_MAX);
        ASSERT(!zcl_dev_proof_test_shadow_seed_note(true, maximum, strlen(maximum),
                                                   note, sizeof(note)));
        ASSERT(!zcl_dev_proof_test_shadow_seed_note(true, NULL, 0,
                                                   note, sizeof(note)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_preflight_parse(void)
{
    int failures = 0;
    TEST("proof preflight: summary-checked accounts pass, bent ones refuse") {
        static const char good[] =
            "test_parallel: cache PLAN — 3 cacheable, 1 cache HIT (will NOT run), 2 will run\n"
            "PROBE test_a HIT cacheable 3895332c80a2\n"
            "PROBE test_b MISS cacheable 77aa11c0ffee\n"
            "PROBE test_c UNCACHEABLE external-input-denylist -\n"
            "PROBE-SUMMARY groups=3 would_reuse=1 must_run=2 uncacheable=1\n"
            "PROBE-STATS graph_opens=1 depfiles=5947 closure_queries=3 "
            "file_hash_reads=40 memo_hits=11 sha3_bytes=9000 "
            "verdict_lookups=2 verdict_hits=1\n";
        static const char flaky[] =
            "PROBE test_a HIT cacheable 3895332c80a2 flaky\n"
            "PROBE-SUMMARY groups=1 would_reuse=1 must_run=0 uncacheable=0\n";
        static const char nosum[] =
            "PROBE test_a HIT cacheable 3895332c80a2\n";
        static const char doubled[] =
            "PROBE test_a HIT cacheable 3895332c80a2\n"
            "PROBE-SUMMARY groups=1 would_reuse=1 must_run=0 uncacheable=0\n"
            "PROBE-SUMMARY groups=1 would_reuse=1 must_run=0 uncacheable=0\n";
        static const char miscount[] =
            "PROBE test_a HIT cacheable 3895332c80a2\n"
            "PROBE test_b MISS cacheable 77aa11c0ffee\n"
            "PROBE-SUMMARY groups=1 would_reuse=1 must_run=0 uncacheable=0\n";
        static const char badsplit[] =
            "PROBE test_a HIT cacheable 3895332c80a2\n"
            "PROBE-SUMMARY groups=1 would_reuse=1 must_run=1 uncacheable=0\n";
        static const char garbage[] =
            "PROBE test_a HIT cacheable 3895332c80a2\n"
            "PROBE-SUMMARY groups=1 would_reuse=1 must_run=0 uncacheable=0 extra\n";
        static const char empty_summary[] =
            "PROBE-SUMMARY groups=0 would_reuse=0 must_run=0 uncacheable=0\n";
        ASSERT(ic_preflight_case(good, sizeof(good) - 1, true, 3, 1, 2,
                                 1));
        ASSERT(ic_preflight_case(flaky, sizeof(flaky) - 1, true, 1, 1, 0,
                                 0));
        ASSERT(ic_preflight_case(nosum, sizeof(nosum) - 1, false, 0, 0, 0,
                                 0));
        ASSERT(ic_preflight_case(doubled, sizeof(doubled) - 1, false, 0, 0,
                                 0, 0));
        ASSERT(ic_preflight_case(miscount, sizeof(miscount) - 1, false, 0,
                                 0, 0, 0));
        ASSERT(ic_preflight_case(badsplit, sizeof(badsplit) - 1, false, 0,
                                 0, 0, 0));
        ASSERT(ic_preflight_case(garbage, sizeof(garbage) - 1, false, 0, 0,
                                 0, 0));
        ASSERT(ic_preflight_case("", 0, false, 0, 0, 0, 0));
        ASSERT(ic_preflight_case(NULL, 0, false, 0, 0, 0, 0));
        ASSERT(ic_preflight_case(empty_summary, sizeof(empty_summary) - 1,
                                 true, 0, 0, 0, 0));
        ASSERT(!zcl_dev_proof_test_preflight_parse(good, sizeof(good) - 1,
                                                   NULL));
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
#define IC_PREFLIGHT_SKIP_NOTE \
    "test_preflight=advisory skipped reason=empty_verdict_store"

/* One store shape through the preflight's skip decision: the verdict and
 * whether phases.txt carries the skip note must agree with `want`. */
static bool ic_preflight_skip_case(const char *label, const char *store,
                                   const char *phases, bool want)
{
    bool got;
    (void)remove(phases);
    got = zcl_dev_proof_test_preflight_skip(store, phases);
    if (got != want || ic_file_has(phases, IC_PREFLIGHT_SKIP_NOTE) != want) {
        printf("preflight skip %s: skipped=%d note=%d, want %d\n", label,
               (int)got, (int)ic_file_has(phases, IC_PREFLIGHT_SKIP_NOTE),
               (int)want);
        return false;
    }
    return true;
}

/* A testcache PASS record (magic, status, key echo) at its own address. */
static bool ic_preflight_plant_verdict(const char *store)
{
    uint8_t key[32], record[56];
    for (size_t i = 0; i < sizeof(key); ++i)
        key[i] = (uint8_t)(0x3cu ^ (uint8_t)(i * 11u));
    memset(record, 0, sizeof(record));
    memcpy(record, "ZTCACHE1", 8);
    record[8] = 1u; /* PASS */
    memcpy(record + 16, key, sizeof(key));
    return vcs_object_store_init(store) &&
           vcs_object_put_addressed(store, key, record, sizeof(record));
}
#endif

/* The advisory preflight probe is skipped only when the generation's
 * verdict store provably holds no verdict: no .zvcs at all, or an objects
 * directory holding only the writer's tmp/. A stored verdict, a stray
 * entry, an unreadable store, or a store root that is missing or not a
 * directory all keep the probe. */
static int test_ic_preflight_skips_only_empty_store(void)
{
    int failures = 0;
    TEST("proof preflight: only a provably empty verdict store skips the probe") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char dir[4096], store[4096], phases[4096], path[4096];
        test_make_tmpdir(dir, sizeof(dir), "preflight_skip", "root");
        ASSERT(snprintf(store, sizeof(store), "%s/gen", dir) <
               (int)sizeof(store));
        ASSERT(snprintf(phases, sizeof(phases), "%s/phases.txt", dir) <
               (int)sizeof(phases));
        ASSERT(mkdir(store, 0700) == 0);
        /* (a) empty: a fresh generation has no .zvcs; an initialized
         * store holds only objects/tmp. */
        ASSERT(ic_preflight_skip_case("no .zvcs", store, phases, true));
        ASSERT(vcs_object_store_init(store));
        ASSERT(ic_preflight_skip_case("tmp only", store, phases, true));
        /* (b) one verdict entry keeps the probe. */
        ASSERT(ic_preflight_plant_verdict(store));
        ASSERT(ic_preflight_skip_case("one verdict", store, phases, false));
        ASSERT(test_rm_rf_recursive(store) == 0);
        /* (c) ambiguous or unreadable stores keep the probe. */
        ASSERT(ic_preflight_skip_case("missing root", store, phases, false));
        ASSERT(ic_preflight_skip_case("null root", NULL, phases, false));
        ASSERT(ic_preflight_skip_case("empty root", "", phases, false));
        ASSERT(ic_write(dir, "gen", "not a directory\n"));
        ASSERT(ic_preflight_skip_case("file root", store, phases, false));
        ASSERT(remove(store) == 0);
        ASSERT(ic_write(dir, "gen/.zvcs/objects", "not a directory\n"));
        ASSERT(ic_preflight_skip_case("file objects", store, phases, false));
        ASSERT(test_rm_rf_recursive(store) == 0);
        ASSERT(mkdir(store, 0700) == 0);
        ASSERT(vcs_object_store_init(store));
        ASSERT(ic_write(dir, "gen/.zvcs/objects/stray", "?\n"));
        ASSERT(ic_preflight_skip_case("stray entry", store, phases, false));
        ASSERT(snprintf(path, sizeof(path), "%s/.zvcs/objects/stray",
                        store) < (int)sizeof(path));
        ASSERT(remove(path) == 0);
        ASSERT(snprintf(path, sizeof(path), "%s/.zvcs/objects", store) <
               (int)sizeof(path));
        ASSERT(chmod(path, 0) == 0);
        if (geteuid() != 0)
            ASSERT(ic_preflight_skip_case("unreadable", store, phases,
                                          false));
        ASSERT(chmod(path, 0700) == 0);
        ASSERT(test_rm_rf_recursive(dir) == 0);
        PASS();
#endif
    } _test_next:;
    return failures;
}

/* Capsule flag plumbing: the write and use forms carry the same five
 * capsule arguments (write vs use + the four sealed bindings), so a
 * consumer's acceptance check compares the capsule against the exact
 * values that gated its launch. Only the advisory preflight takes the
 * write form today; the proof's test dimension runs cold and takes
 * neither. One TEST block per function — ASSERT jumps to the function's
 * single _test_next label. */
static int test_ic_capsule_argv_write(void)
{
    int failures = 0;
    TEST("proof capsule: preflight argv carries write + bindings") {
        const char *argv[8] = {0};
        int argc = zcl_dev_proof_test_capsule_argv(
            true, "/tmp/x.probe-capsule", "sid", "mid", "cas", "gr", argv,
            8);
        ASSERT(argc == 5);
        ASSERT(strcmp(argv[0], "--write-capsule=/tmp/x.probe-capsule") == 0);
        ASSERT(strcmp(argv[1], "--capsule-source-id=sid") == 0);
        ASSERT(strcmp(argv[2], "--capsule-mutation-id=mid") == 0);
        ASSERT(strcmp(argv[3], "--capsule-source-cas=cas") == 0);
        ASSERT(strcmp(argv[4], "--capsule-graph-root=gr") == 0);
        ASSERT(argv[5] == NULL);
        ASSERT(zcl_dev_proof_test_capsule_argv(true, NULL, "sid", "mid",
                                               "cas", "gr", argv, 8) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_capsule_argv_use(void)
{
    int failures = 0;
    TEST("proof capsule: use-form argv carries use + same bindings") {
        const char *argv[8] = {0};
        int argc = zcl_dev_proof_test_capsule_argv(
            false, "/tmp/x.probe-capsule", "sid", "mid", "cas", "gr", argv,
            8);
        ASSERT(argc == 5);
        ASSERT(strcmp(argv[0], "--use-capsule=/tmp/x.probe-capsule") == 0);
        ASSERT(strcmp(argv[1], "--capsule-source-id=sid") == 0);
        ASSERT(strcmp(argv[2], "--capsule-mutation-id=mid") == 0);
        ASSERT(strcmp(argv[3], "--capsule-source-cas=cas") == 0);
        ASSERT(strcmp(argv[4], "--capsule-graph-root=gr") == 0);
        ASSERT(argv[5] == NULL);
        ASSERT(zcl_dev_proof_test_capsule_argv(false, "/tmp/x.probe-capsule",
                                               "sid", "mid", "cas", "gr",
                                               argv, 5) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
static bool ic_generation_hook_rebuild_refresh(const char *donor,
                                               const char *generation)
{
    char source[4096];
    if (!getcwd(source, sizeof(source))) return false;
    const char *argv[] = {
        "sh", "tools/dev/fixtures/proof/generation_hook_refresh.sh",
        source, donor, generation, NULL
    };
    struct zcl_devloop_process_result run = {0};
    bool ok = zcl_devloop_process_run(".", argv, 30000, &run) &&
              run.exit_code == 0 && run.term_signal == 0 && !run.timed_out &&
              !run.cancelled && !run.output_truncated;
    if (!ok) fprintf(stderr, "generation hook refresh fixture failed: %s\n", run.output);
    return ok;
}
static int ic_generation_hook_cleanup(const char *donor, const char *generation,
                                      bool donor_owned, bool generation_owned)
{
    int failures = 0;
    if (generation_owned) {
        const char *remove[] = {"git", "-C", donor, "worktree", "remove",
                                "--force", generation, NULL};
        struct zcl_devloop_process_result run = {0};
        bool enabled = setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0;
        bool removed = enabled && zcl_devloop_process_run(".", remove, 5000, &run) &&
                       run.exit_code == 0 && run.term_signal == 0 &&
                       !run.timed_out && !run.cancelled && !run.output_truncated;
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        if (!removed) {
            failures++;
            if (test_rm_rf_recursive(generation) != 0) failures++;
        }
    }
    if (donor_owned && test_rm_rf_recursive(donor) != 0) failures++;
    return failures;
}

#endif

/* `git worktree add` copies the submitting checkout's worktree-scoped
 * core.hooksPath verbatim into the new worktree's own config.worktree.
 * generation_prepare() materializes its own build/githooks copy, then calls
 * the seam under test to point the generation's worktree config at that
 * copy instead. Without the reconfiguration, check-git-hooks-installed
 * inside the generation compares expected=<generation>/build/githooks
 * against actual=<submitting checkout>/build/githooks and fails every
 * landing that runs the full gate set. */
static int test_ic_generation_hooks_configure_points_at_its_own_copy(void)
{
    int failures = 0;
#if !defined(_WIN32)
    char donor[4096] = {0}, generation[4096] = {0}, cmd[8192];
    bool donor_owned = false, generation_owned = false;
#endif
    TEST("proof generation: hooks reconfiguration points a generation at "
        "its own build/githooks, not the submitting checkout's") {
#if defined(_WIN32)
        ASSERT(true);
#else
        ASSERT(test_mkdtemp(donor, sizeof(donor), "gen_hooks_donor") != NULL);
        donor_owned = true;
        ASSERT(snprintf(generation, sizeof(generation), "%s-gen", donor) <
              (int)sizeof(generation));

        /* A real repo with a real worktree-scoped core.hooksPath, exactly
         * what a submitting checkout arms via `make install-hooks`. */
        ASSERT(ic_write(donor, "README", "seed\n"));
        ASSERT((size_t)snprintf(
            cmd, sizeof(cmd),
            "cd %s && git init --quiet . && "
            "git -c user.email=t@t -c user.name=t commit --quiet -m seed "
            "--allow-empty && "
            "git config extensions.worktreeConfig true && "
            "git config --worktree core.hooksPath %s/build/githooks",
            donor, donor) < sizeof(cmd));
        ASSERT(system(cmd) == 0);

        /* `git worktree add`: this is what carries the donor's hooksPath
         * into the new worktree's own config.worktree. */
        ASSERT((size_t)snprintf(
            cmd, sizeof(cmd),
            "git -C %s worktree add --quiet --detach %s >/dev/null 2>&1",
            donor, generation) < sizeof(cmd));
        ASSERT(system(cmd) == 0);
        generation_owned = true;

        /* Before the fix runs, the generation still names the donor's
         * hooks -- the defect this test exists for. */
        char hooks_path[4096];
        ASSERT(snprintf(hooks_path, sizeof(hooks_path),
                        "%s/build/githooks", donor) > 0);
        char before[4096];
        ASSERT((size_t)snprintf(
            cmd, sizeof(cmd),
            "git -C %s config --worktree core.hooksPath", generation) <
              sizeof(cmd));
        FILE *p = popen(cmd, "r");
        ASSERT(p != NULL);
        ASSERT(fgets(before, sizeof(before), p) != NULL);
        ASSERT(pclose(p) == 0);
        size_t before_len = strlen(before);
        while (before_len > 0 && (before[before_len - 1] == '\n' ||
                                  before[before_len - 1] == '\r'))
            before[--before_len] = 0;
        ASSERT(strcmp(before, hooks_path) == 0);

        /* The generation carries its own build/githooks copy -- exactly
         * what generation_prepare() materializes before calling the seam
         * under test. */
        ASSERT(ic_write(generation, "build/githooks/pre-push", "#!/bin/sh\n"));

        char why[256] = {0};
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        bool configured = zcl_dev_proof_test_generation_hooks_configure(
            generation, why, sizeof(why));
        bool refreshed = configured &&
            ic_generation_hook_rebuild_refresh(donor, generation);
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(configured);
        ASSERT(refreshed);

        char gen_hooks_path[4096];
        ASSERT(snprintf(gen_hooks_path, sizeof(gen_hooks_path),
                        "%s/build/githooks", generation) > 0);
        char after[4096];
        ASSERT((size_t)snprintf(
            cmd, sizeof(cmd),
            "git -C %s config --worktree core.hooksPath", generation) <
              sizeof(cmd));
        p = popen(cmd, "r");
        ASSERT(p != NULL);
        ASSERT(fgets(after, sizeof(after), p) != NULL);
        ASSERT(pclose(p) == 0);
        size_t after_len = strlen(after);
        while (after_len > 0 && (after[after_len - 1] == '\n' ||
                                 after[after_len - 1] == '\r'))
            after[--after_len] = 0;
        /* The generation is now judged against the hooks it carries, not
         * the submitting checkout's. */
        ASSERT(strcmp(after, "build/githooks") == 0);
        ASSERT(strcmp(after, hooks_path) != 0);
        /* This exact relative value is also the rebuild refresher's
         * arming contract. Verify real Git resolves it to THIS generation,
         * preserving isolation rather than merely checking a config token. */
        ASSERT((size_t)snprintf(cmd, sizeof(cmd),
            "git -C %s rev-parse --path-format=absolute --git-path hooks/pre-push",
            generation) < sizeof(cmd));
        p = popen(cmd, "r");
        ASSERT(p != NULL);
        ASSERT(fgets(after, sizeof(after), p) != NULL);
        ASSERT(pclose(p) == 0);
        after[strcspn(after, "\r\n")] = 0;
        ASSERT((size_t)snprintf(cmd, sizeof(cmd), "%s/pre-push",
                                gen_hooks_path) < sizeof(cmd));
        char canonical_hook[4096];
        ASSERT(realpath(cmd, canonical_hook) != NULL);
        ASSERT(strcmp(after, canonical_hook) == 0);
#endif
        PASS();
    } _test_next:;
#if !defined(_WIN32)
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    failures += ic_generation_hook_cleanup(donor, generation, donor_owned, generation_owned);
#endif
    return failures;
}

#if !defined(_WIN32)
struct ic_landing_proof_fixture {
    char parent[4096], root[4096], step[4096];
    char request[4096], failure[4096];
    uint8_t request_bytes[320];
    size_t request_size;
};

static bool ic_watcher_lock_unowned(const char *path)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return false;
    bool unowned = flock(fd, LOCK_EX | LOCK_NB) == 0;
    if (unowned) (void)flock(fd, LOCK_UN);
    (void)close(fd);
    return unowned;
}

static bool ic_landing_proof_prepare(struct ic_landing_proof_fixture *f,
                                      const char *tag)
{
    static const char local[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char base[] = "1111111111111111111111111111111111111111";
    test_make_tmpdir(f->parent, sizeof(f->parent), "impact_composition", tag);
    if (!ic_proof_private_write(f->parent, "queue.lock", "") ||
        !ic_proof_private_write(f->parent, "step.lock", "") ||
        !ic_write(f->parent, "wt/.cache/fixture", "isolated landing proof\n"))
        return false;
    snprintf(f->root, sizeof(f->root), "%s/wt", f->parent);
    snprintf(f->step, sizeof(f->step), "%s/step.lock", f->parent);
    snprintf(f->request, sizeof(f->request),
              "%s/.cache/zcl-dev-proof/requests/%s-%s.request", f->root, local, base);
    snprintf(f->failure, sizeof(f->failure),
              "%s/.cache/zcl-dev-proof/%s-%s.failed", f->root, local, base);
    struct zcl_dev_proof_status status = {0};
    if (!zcl_dev_proof_ensure(f->root, local, base, &status)) return false;
    FILE *input = fopen(f->request, "rb");
    if (!input) return false;
    f->request_size = fread(f->request_bytes, 1, sizeof(f->request_bytes), input);
    bool ok = !ferror(input) && f->request_size > 0 &&
              f->request_size < sizeof(f->request_bytes);
    return fclose(input) == 0 && ok;
}

static bool ic_landing_state_empty(const char *root, const char *name)
{
    char path[4096];
    snprintf(path, sizeof(path), "%s/.cache/zcl-dev-proof/%s", root, name);
    DIR *directory = opendir(path);
    if (!directory) return false;
    bool empty = true;
    for (struct dirent *entry = readdir(directory); entry; entry = readdir(directory)) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
            empty = false;
    }
    return closedir(directory) == 0 && empty;
}

static bool ic_landing_request_unchanged(const struct ic_landing_proof_fixture *f)
{
    return ic_bytes_equal(f->request, f->request_bytes, f->request_size) &&
           access(f->failure, F_OK) != 0 &&
           zcl_dev_proof_queue_has_pending(f->root) &&
           ic_landing_state_empty(f->root, "attempts") &&
           ic_landing_state_empty(f->root, "leases") &&
           ic_landing_state_empty(f->root, "receipts");
}

static int test_ic_generation_docs_fresh_refuses_stale(void)
{
    int failures = 0;
    TEST("proof generation: stale generated docs refuse fast with a typed name") {
#if defined(_WIN32)
        ASSERT(true);
#else
        static const char *const stubs[] = {
            "build/bin/z23-lint",
            "build/bin/z23-lint",
        };
        char generation[4096], script[4352], cmd[8704];
        test_make_tmpdir(generation, sizeof(generation),
                         "impact_composition", "docs-fresh");
        for (size_t i = 0; i < sizeof(stubs) / sizeof(stubs[0]); i++) {
            ASSERT(ic_write(generation, stubs[i], "#!/bin/sh\nexit 0\n"));
            ASSERT(snprintf(script, sizeof(script), "%s/%s", generation,
                            stubs[i]) < (int)sizeof(script));
            ASSERT(chmod(script, 0755) == 0);
        }
        /* The provisioned checker binaries a sealed generation carries
         * after the docs-tools step; without them no fresh verdict below
         * could be told apart from a missing toolchain. */
        static const char *const tools[] = {
            "build/bin/z23-lint",
            "build/bin/z23-fleet-observe",
            "build/bin/gen_capability_inventory",
        };
        for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
            ASSERT(ic_write(generation, tools[i], "#!/bin/sh\nexit 0\n"));
            ASSERT(snprintf(script, sizeof(script), "%s/%s", generation,
                            tools[i]) < (int)sizeof(script));
            ASSERT(chmod(script, 0755) == 0);
        }
        /* All fresh: the seam passes and names nothing. */
        char why[256] = {0};
        ASSERT(zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                        sizeof(why)));
        ASSERT(why[0] == '\0');
        /* Stale routing facts plus a second stale checker: the FIRST failure
         * is named (deterministic order), with its regen command. */
        ASSERT(ic_write_lint(generation, "echo FAIL >&2; exit 1",
                             "echo FAIL >&2; exit 1"));
        memset(why, 0, sizeof(why));
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_stale:"
                      "docs/agent/EXECUTOR_HEURISTICS.md "
                      "(make docs-executor-routing)");
        /* The checkers run together as steps; the join still names the
         * earliest refusal in list order when a later one fails first,
         * and removes every step log it judged. */
        ASSERT(ic_write_lint(generation,
                             "sleep 1; echo FAIL >&2; exit 1",
                             "echo FAIL >&2; exit 1"));
        memset(why, 0, sizeof(why));
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_stale:"
                      "docs/agent/EXECUTOR_HEURISTICS.md "
                      "(make docs-executor-routing)");
        for (size_t i = 0; i < sizeof(stubs) / sizeof(stubs[0]); i++) {
            ASSERT(snprintf(script, sizeof(script),
                            "%s/.generation-docs-fresh-%zu.log", generation,
                            i) < (int)sizeof(script));
            ASSERT(access(script, F_OK) != 0);
        }
        /* The doc-counts block is a generated document too: stale counts alone
         * refuse the proof naming the make target the author runs, since the
         * land queue no longer repairs them. */
        ASSERT(ic_write_lint_counts(generation, "exit 0", "exit 0",
                                    "echo FAIL >&2; exit 1"));
        memset(why, 0, sizeof(why));
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_stale:"
                      "docs/dev/CODEBASE_MAP.md (make fix-doc-counts)");
        ASSERT((size_t)snprintf(cmd, sizeof(cmd), "rm -rf '%s'",
                                generation) < sizeof(cmd));
        ASSERT(system(cmd) == 0);
        PASS();
#endif
    } _test_next:;
    return failures;
}

/* A generation carrying the three docs-fresh checker scripts (each `exit 0`
 * unless overwritten) and the three provisioned checker binaries. */
static bool ic_docs_fresh_fixture(char *generation, size_t len,
                                  const char *name)
{
    static const char *const stubs[] = {
        "build/bin/z23-lint",
        "build/bin/z23-lint",
        "build/bin/z23-lint",
        "build/bin/z23-fleet-observe",
        "build/bin/gen_capability_inventory",
    };
    char path[4352];
    test_make_tmpdir(generation, len, "impact_composition", name);
    for (size_t i = 0; i < sizeof(stubs) / sizeof(stubs[0]); i++) {
        if (!ic_write(generation, stubs[i], "#!/bin/sh\nexit 0\n") ||
            snprintf(path, sizeof(path), "%s/%s", generation, stubs[i]) >=
                (int)sizeof(path) ||
            chmod(path, 0755) != 0)
            return false;
    }
    return true;
}

/* Planning seam deliberately omits the earlier submitting-checkout admission
 * guards: a missing checkout there remains a legitimate refusal. */
extern bool zcl_dev_proof_test_worker_plan(const char *, const char *,
    const char *const *, size_t, bool, char *, size_t, char *, size_t);

static int test_ic_worker_plan_generation(void)
{
    int failures = 0;
    TEST("proof closure: sealed generation owns planning after checkout moves") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char generation[4096], submit[4096], missing[4352], why[512];
        static char expected[ZCL_DEVLOOP_PLAN_WIRE_MAX];
        static char actual[ZCL_DEVLOOP_PLAN_WIRE_MAX];
        const char *files[] = {"core/modules/net/src/tor_integration.c"};
        ASSERT(ic_docs_fresh_fixture(generation, sizeof(generation),
                                     "plan-generation"));
        ASSERT(ic_write_call_pair(generation));
        ASSERT(ic_write_depfiles(generation));
        test_make_tmpdir(submit, sizeof(submit), "impact_composition",
                         "plan-submit");
        ASSERT(ic_write_call_pair(submit));
        ASSERT(ic_write_depfiles(submit));
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(zcl_devloop_plan_add_closure(generation, files, 1, &plan));
        const char *reason = "";
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &reason));
        ASSERT(ic_planned(&plan, "download"));
        ASSERT(zcl_devloop_plan_json_render(&plan, files, 1, expected,
                                            sizeof(expected)) > 0);
        /* The submit graph is now valid for different bytes, with no caller. */
        ASSERT(ic_write(submit, "core/modules/net/src/download.c",
                        "int dl_top(int x) { return x * 2; }\n"));
        /* Re-emit depfiles AFTER the rewrite: on macOS an older depfile
         * rightly refuses instead of exposing the competing valid graph. */
        ASSERT(ic_write_depfiles(submit));
        /* Negative control for the pre-fix root choice, without weakening
         * the production seam: bind both its roots to the submit tree. */
        why[0] = '\0';
        ASSERT(zcl_dev_proof_test_worker_plan(submit, submit, files, 1,
            false, actual, sizeof(actual), why, sizeof(why)));
        ASSERT(strcmp(actual, expected) != 0);
        why[0] = '\0';
        ASSERT(zcl_dev_proof_test_worker_plan(submit, generation, files, 1,
            true, actual, sizeof(actual), why, sizeof(why)));
        ASSERT_STR_EQ(actual, expected);
        ASSERT(snprintf(missing, sizeof(missing), "%s/moved-away", submit)
               < (int)sizeof(missing));
        why[0] = '\0';
        ASSERT(zcl_dev_proof_test_worker_plan(missing, generation, files, 1,
            true, actual, sizeof(actual), why, sizeof(why)));
        ASSERT_STR_EQ(actual, expected);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_source_plan_roots(void)
{
    int failures = 0;
    TEST("proof source roots: isolated exact pair matches the worker plan") {
#if !defined(_WIN32)
        char root[4096], cmd[8192], base[65], local[65], path[4352], why[512] = {0};
        char scratch[4352], changed_path[4352], raw[256];
        static char plan[ZCL_DEVLOOP_PLAN_WIRE_MAX];
        size_t n = 0;
        ASSERT(ic_docs_fresh_fixture(root, sizeof(root), "source-plan-roots"));
        ASSERT(ic_write_call_pair(root));
        ASSERT(ic_write(root, "cognition/controllers/include/controllers/agent_impact_rules.def", "fixture policy\n"));
        ASSERT(snprintf(cmd, sizeof(cmd), "git -C '%s' init -q && git -C '%s' -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false add -A && git -C '%s' -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false commit -qm base && git -C '%s' rev-parse HEAD > '%s/base.sha'", root, root, root, root, root) < (int)sizeof(cmd));
        ASSERT(system(cmd) == 0);
        ASSERT(ic_write(root, "core/modules/net/src/tor_integration.c", "int tor_leaf(int x) { return x + 2; }\n"));
        ASSERT(snprintf(cmd, sizeof(cmd), "git -C '%s' add core/modules/net/src/tor_integration.c && git -C '%s' -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false commit -qm next && git -C '%s' rev-parse HEAD > '%s/local.sha'", root, root, root, root) < (int)sizeof(cmd));
        ASSERT(system(cmd) == 0);
        ASSERT(snprintf(path, sizeof(path), "%s/base.sha", root) < (int)sizeof(path));
        ASSERT(ic_failure_record_read(path, raw, sizeof(raw), &n) && n > 1 && n < sizeof(base));
        memcpy(base, raw, n - 1); base[n - 1] = 0;
        ASSERT(snprintf(path, sizeof(path), "%s/local.sha", root) < (int)sizeof(path));
        ASSERT(ic_failure_record_read(path, raw, sizeof(raw), &n) && n > 1 && n < sizeof(local));
        memcpy(local, raw, n - 1); local[n - 1] = 0;
        ASSERT(ic_write_depfiles(root));
        ASSERT(snprintf(scratch, sizeof(scratch), "%s/capture", root) < (int)sizeof(scratch));
        ASSERT(snprintf(changed_path, sizeof(changed_path), "%s/changed", root) < (int)sizeof(changed_path));
        const char *files[] = {"core/modules/net/src/tor_integration.c"};
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        ASSERT(zcl_dev_proof_test_worker_plan(root, root, files, 1, false, plan, sizeof(plan), why, sizeof(why)));
        uint8_t source[32], changed[32], impact[32], expected[32], policy[32];
        ASSERT(zcl_dev_proof_source_plan_roots(root, base, local, scratch, changed_path,
                                               source, changed, impact, why, sizeof(why)));
        struct sha3_256_ctx sha;
        static const char source_domain[] = "zcl.dev_proof_git_source.v1";
        sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)source_domain, sizeof(source_domain));
        sha3_256_write(&sha, (const uint8_t *)local, strlen(local)); sha3_256_finalize(&sha, expected);
        ASSERT(!memcmp(source, expected, 32));
        static const char changed_domain[] = "zcl.dev_proof_changed_set.v1";
        static const char changed_row[] = "core/modules/net/src/tor_integration.c\n";
        sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)changed_domain, sizeof(changed_domain));
        sha3_256_write(&sha, (const uint8_t *)changed_row, sizeof(changed_row) - 1);
        sha3_256_finalize(&sha, expected); ASSERT(!memcmp(changed, expected, 32));
        static const char policy_domain[] = "zcl.dev_proof_impact_policy.v1";
        sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)policy_domain, sizeof(policy_domain));
        sha3_256_write(&sha, (const uint8_t *)"fixture policy\n", sizeof("fixture policy\n") - 1); sha3_256_finalize(&sha, policy);
        static const char impact_domain[] = "zcl.dev_proof_impact_plan.v1";
        sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)impact_domain, sizeof(impact_domain));
        sha3_256_write(&sha, policy, 32); sha3_256_write(&sha, (const uint8_t *)plan, strlen(plan));
        sha3_256_finalize(&sha, expected); ASSERT(!memcmp(impact, expected, 32));
        memcpy(expected, impact, sizeof(expected));
        ASSERT(ic_write(root, "cognition/controllers/include/controllers/agent_impact_rules.def", "other policy\n"));
        ASSERT(zcl_dev_proof_source_plan_roots(root, base, local, scratch, changed_path,
                                               source, changed, impact, why, sizeof(why)));
        ASSERT(memcmp(impact, expected, 32) != 0);
        ASSERT(ic_write(root, "cognition/controllers/include/controllers/agent_impact_rules.def", "fixture policy\n"));
        ASSERT(!zcl_dev_proof_source_plan_roots(root, local, base, scratch, changed_path,
                                                source, changed, impact, why, sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/build/obj/tor_integration.d", root) < (int)sizeof(path));
        ASSERT_EQ(unlink(path), 0);
        ASSERT(snprintf(path, sizeof(path), "%s/build/obj/download.d", root) < (int)sizeof(path));
        ASSERT_EQ(unlink(path), 0);
        ASSERT(ic_write(root, "core/modules/net/include/net/clp.h", "int tor_leaf(int);\n"));
        ASSERT(snprintf(cmd, sizeof(cmd), "git -C '%s' add core/modules/net/include/net/clp.h && git -C '%s' -c user.name=fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false commit -qm header && git -C '%s' rev-parse HEAD > '%s/header.sha'", root, root, root, root) < (int)sizeof(cmd));
        ASSERT(system(cmd) == 0);
        ASSERT(snprintf(path, sizeof(path), "%s/header.sha", root) < (int)sizeof(path));
        ASSERT(ic_failure_record_read(path, raw, sizeof(raw), &n) && n > 1 && n < sizeof(base));
        memcpy(base, raw, n - 1); base[n - 1] = 0;
        why[0] = 0;
        ASSERT(!zcl_dev_proof_source_plan_roots(root, local, base, scratch, changed_path,
                                                source, changed, impact, why, sizeof(why)));
        (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_worker_plan_docs_before_refresh(void)
{
    int failures = 0;
    TEST("proof closure: stale docs refuse before bundle refresh") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char generation[4096], marker[4352], why[512];
        static char json[ZCL_DEVLOOP_PLAN_WIRE_MAX];
        const char *files[] = {"core/modules/net/include/net/clp.h"};
        ASSERT(ic_docs_fresh_fixture(generation, sizeof(generation),
                                     "plan-docs-order"));
        ASSERT(ic_write_call_pair(generation));
        /* Missing includes require bundle refresh. Its write must remain
         * forbidden when docs are stale; index writes are permitted. */
        ASSERT(ic_write(generation, "Makefile",
            ".PHONY: dev-proof-bundle-prefork\n"
            "dev-proof-bundle-prefork:\n"
            "\t@touch refresh-attempted\n"));
        ASSERT(ic_write_lint(generation, "echo FAIL >&2; exit 1", "exit 0"));
        ASSERT(snprintf(marker, sizeof(marker), "%s/refresh-attempted",
                        generation) < (int)sizeof(marker));
        why[0] = '\0';
        ASSERT(!zcl_dev_proof_test_worker_plan(generation, generation, files,
            1, true, json, sizeof(json), why, sizeof(why)));
        ASSERT(strstr(why, "proof_generated_docs_stale:") == why);
        ASSERT(access(marker, F_OK) != 0);
        /* A complete graph still cannot turn stale docs into success. */
        ASSERT(ic_write_depfiles(generation));
        why[0] = '\0';
        ASSERT(!zcl_dev_proof_test_worker_plan(generation, generation, files,
            1, true, json, sizeof(json), why, sizeof(why)));
        ASSERT(strstr(why, "proof_generated_docs_stale:") == why);
        ASSERT(access(marker, F_OK) != 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_worker_plan_graph_refresh_refuses(void)
{
    int failures = 0;
    TEST("proof closure: generation include epochs refresh or refuse") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char generation[4096], submit[4096], marker[4352], why[512];
        static char json[ZCL_DEVLOOP_PLAN_WIRE_MAX];
        static const char epoch[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const char *files[] = {"core/modules/net/include/net/clp.h"};
        test_make_tmpdir(submit, sizeof(submit), "impact_composition",
                         "plan-refresh-submit");
        ASSERT(ic_write_call_pair(submit));
        ASSERT(ic_write_depfiles(submit));
        /* A valid submitting graph must not mask either broken generation. */
        for (int mode = 0; mode < 4; mode++) {
            static const char *const names[] = {
                "plan-refresh-missing", "plan-refresh-dangling",
                "plan-refresh-old-dep", "plan-refresh-no-epoch"
            };
            ASSERT(ic_docs_fresh_fixture(generation, sizeof(generation),
                                         names[mode]));
            ASSERT(ic_write_call_pair(generation));
            if (mode != 0) {
                ASSERT(ic_write_depfiles(generation));
            }
            if (mode == 1) {
                ASSERT(ic_write(generation, "build/obj/download.d",
                    "build/obj/download.o: core/modules/net/src/download.c "
                    "core/modules/net/include/net/clp.h missing.h\n"));
            }
            if (mode == 2) {
                /* Explicit whole-second separation avoids depending on
                 * filesystem timestamp granularity or sleeping on macOS. */
                struct stat source;
                ASSERT(snprintf(marker, sizeof(marker),
                    "%s/core/modules/net/src/download.c", generation)
                    < (int)sizeof(marker));
                ASSERT(stat(marker, &source) == 0);
                struct utimbuf old = {source.st_mtime - 2, source.st_mtime - 2};
                ASSERT(snprintf(marker, sizeof(marker),
                    "%s/build/obj/download.d", generation)
                    < (int)sizeof(marker));
                ASSERT(utime(marker, &old) == 0);
            }
            if (mode == 3) {
                char rel[160];
                ASSERT(snprintf(rel, sizeof(rel), "build/obj/epochs/%s/fixture",
                                epoch) < (int)sizeof(rel));
                ASSERT(ic_write(generation, rel, ""));
                /* Valid loose depfiles cannot stand in for the missing
                 * current-epoch pointer once this root is epoch-managed. */
            }
            /* Local fixture Makefile observes refresh and deliberately
             * refuses. No real bundle or evidence is built/published. */
            ASSERT(ic_write(generation, "Makefile",
                ".PHONY: dev-proof-bundle-prefork\n"
                "dev-proof-bundle-prefork:\n"
                "\t@touch refresh-attempted\n\t@exit 1\n"));
            why[0] = '\0';
            ASSERT(!zcl_dev_proof_test_worker_plan(submit, generation, files,
                1, true, json, sizeof(json), why, sizeof(why)));
            ASSERT_STR_EQ(why, "proof_closure_refresh_build_failed");
            ASSERT(snprintf(marker, sizeof(marker), "%s/refresh-attempted",
                            generation) < (int)sizeof(marker));
            ASSERT(access(marker, F_OK) == 0);
            ASSERT(unlink(marker) == 0);
            /* A successful refresh command is not graph evidence. A no-op
             * leaves every invalid input above invalid and must refuse. */
            ASSERT(ic_write(generation, "Makefile",
                ".PHONY: dev-proof-bundle-prefork\n"
                "dev-proof-bundle-prefork:\n\t@touch refresh-attempted\n"));
            why[0] = '\0';
            ASSERT(!zcl_dev_proof_test_worker_plan(submit, generation, files,
                1, true, json, sizeof(json), why, sizeof(why)));
            ASSERT(strstr(why, "no-include-graph") == why ||
                   strstr(why, "closure-truncated") == why);
            ASSERT(access(marker, F_OK) == 0);
            if (mode == 3) {
                char makefile[512];
                ASSERT(unlink(marker) == 0);
                ASSERT(snprintf(makefile, sizeof(makefile),
                    ".PHONY: dev-proof-bundle-prefork\n"
                    "dev-proof-bundle-prefork:\n"
                    "\t@touch refresh-attempted\n"
                    "\t@cp build/obj/*.d build/obj/epochs/%s/\n"
                    "\t@printf '%%s\\n' '%s' > build/obj/.current-epoch\n",
                    epoch, epoch) < (int)sizeof(makefile));
                ASSERT(ic_write(generation, "Makefile", makefile));
                why[0] = '\0';
                ASSERT(zcl_dev_proof_test_worker_plan(submit, generation,
                    files, 1, true, json, sizeof(json), why, sizeof(why)));
                ASSERT(access(marker, F_OK) == 0);
                ASSERT(strstr(json, "\"proof_admissible\":true") != NULL);
            }
        }
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* Planning then the prefork bundle make, over a fixture Makefile that
 * appends a line to bundle-invocations per `dev-proof-bundle-prefork`. */
extern bool zcl_dev_proof_test_worker_bundle(const char *, const char *,
    const char *const *, size_t, uint64_t *, char *, size_t);

static int ic_bundle_invocations(const char *generation)
{
    char path[4352];
    if (snprintf(path, sizeof(path), "%s/bundle-invocations", generation)
        >= (int)sizeof(path))
        return -1;
    FILE *log = fopen(path, "rb");
    if (!log) return 0;
    int lines = 0;
    for (int c; (c = fgetc(log)) != EOF;)
        if (c == '\n') lines++;
    fclose(log);
    return lines;
}

extern bool zcl_dev_proof_test_bundle_union(const char *, const char *, bool, bool, bool,
                                             bool *, uint8_t [32], char *, size_t);
extern bool zcl_dev_proof_test_release_readmit(const char *, const char *, const char *,
                                               bool, void (*)(const char *, void *), void *,
                                               uint8_t [32], char *, size_t);

static bool ic_union_read(const char *, const char *, char *, size_t);
static const char ic_release_source_id[] =
    "1111111111111111111111111111111111111111111111111111111111111111";

static bool ic_release_public(const char *generation, const char *contents)
{
    char path[4352];
    return ic_write(generation, "build/bin/z23", contents) &&
           snprintf(path, sizeof(path), "%s/build/bin/z23", generation) < (int)sizeof(path) &&
           chmod(path, 0755) == 0;
}

static bool ic_release_helpers(const char *generation)
{
    static const char *const paths[] = {
        "build/bin/zcl-nodectl", "build/bin/z23-acme", "build/bin/fbsh",
        "build/bin/file_size_policy", "build/bin/fleet-board-bridge",
        "build/bin/z23-git-hook", "build/bin/z23-lint"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
        if (!ic_write(generation, paths[i], "fixed-helper")) return false;
    return true;
}

/* Tiny fixture executable emits a valid source record through real fd exec. */
static bool ic_release_fixture(const char *submit, const char *generation)
{
    if (!ic_write(submit, "fixture.c", "#include <stdio.h>\nint main(void) { puts(\""
                  "1111111111111111111111111111111111111111111111111111111111111111 1 "
                  "1111111111111111111111111111111111111111111111111111111111111111\"); return 0; }\n") ||
        !ic_write(submit, "build/bin/z23-dev", "") ||
        !ic_write(submit, "build/bin/z23-package-verify-dev", "") ||
        !ic_release_public(generation, "public-one") ||
        !ic_release_helpers(generation)) return false;
    const char *a[] = {"cc", "-std=c23", "fixture.c", "-o", "build/bin/z23-dev", NULL};
    const char *b[] = {"cc", "-std=c23", "fixture.c", "-o", "build/bin/z23-package-verify-dev", NULL};
    struct zcl_devloop_process_result result = {0};
    return zcl_devloop_process_run(submit, a, 30000, &result) && !result.timed_out &&
           !result.term_signal && result.exit_code == 0 &&
           zcl_devloop_process_run(submit, b, 30000, &result) && !result.timed_out &&
           !result.term_signal && result.exit_code == 0;
}
struct ic_release_fault { unsigned mode; bool invoked, prepared; };
static void ic_release_after_admit(const char *generation, void *ctx)
{
    struct ic_release_fault *fault = ctx;
    char path[4352];
    fault->invoked = true;
    if (fault->mode == 0) {
        fault->prepared = ic_write(generation, "build/bin/z23", "changed-after-capture");
        return;
    }
    if (snprintf(path, sizeof(path), "%s/build/bin/zclassic23", generation) >= (int)sizeof(path)) return;
    fault->prepared = unlink(path) == 0 && mkdir(path, 0700) == 0 &&
                      ic_write(generation, "build/bin/zclassic23/sentinel", "keep");
}
static bool ic_release_fault_case(const char *submit, const char *generation, unsigned mode)
{
    char why[512] = {0}, sentinel[32] = {0}; uint8_t root[32];
    struct ic_release_fault fault = {.mode = mode};
    if (!ic_release_public(generation, "public-one")) return false;
    bool ok = zcl_dev_proof_test_release_readmit(submit, generation, ic_release_source_id,
        true, ic_release_after_admit, &fault, root, why, sizeof(why));
    bool valid = !ok && fault.invoked && fault.prepared &&
                 !strcmp(why, "proof_release_alias_restore_failed");
    if (mode == 1) valid = valid && ic_union_read(generation, "build/bin/zclassic23/sentinel",
                                                   sentinel, sizeof(sentinel)) && !strcmp(sentinel, "keep");
    if (!valid) fprintf(stderr, "release fault mode=%u ok=%d invoked=%d prepared=%d why=%s sentinel=%s\n",
                        mode, ok, fault.invoked, fault.prepared, why, sentinel);
    return valid;
}
extern bool zcl_dev_proof_test_executable_reuse(
    const char *, const char *, const char *, void (*)(const char *, void *),
    void *, char *, size_t);
extern bool zcl_dev_proof_test_executable_materialize(
    const char *, const char *, const char *, const char *,
    void (*)(const char *, void *), void *, bool, char *, size_t);

struct ic_executable_race { unsigned mode; bool prepared; };

static void ic_executable_race_after_record(const char *path, void *context)
{
    struct ic_executable_race *race = context;
    char replacement[4352];
    const char *output = path;
    if (race->mode != 2) {
        if (snprintf(replacement, sizeof(replacement), "%s.replacement", path) >=
            (int)sizeof(replacement)) return;
        output = replacement;
    }
    int flags = O_WRONLY | O_CLOEXEC;
    flags |= race->mode != 2 ? O_CREAT | O_EXCL : O_APPEND;
    int fd = open(output, flags, 0700);
    if (fd < 0) return;
    bool ok = write(fd, "different", 9) == 9;
    if (close(fd) != 0) ok = false;
    if (ok && race->mode != 2) ok = rename(output, path) == 0;
    race->prepared = ok;
}

static int test_ic_executable_materialize_stability(void)
{
    int failures = 0;
    char submit[4096] = {0}, generation[4096] = {0}, path[4352];
#if !defined(_WIN32)
    const char *original = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = original ? strdup(original) : NULL;
    bool modified = false;
#endif
    TEST("proof executable admission refuses path replacement and inode mutation") {
#if !defined(_WIN32)
        char why[512] = {0};
        ASSERT(!original || saved);
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        modified = true;
        test_make_tmpdir(submit, sizeof(submit), "impact_composition", "reuse-submit");
        test_make_tmpdir(generation, sizeof(generation), "impact_composition", "reuse-generation");
        ASSERT(snprintf(path, sizeof(path), "%s/build/bin/z23-dev", submit) < (int)sizeof(path));
        ASSERT(ic_release_fixture(submit, generation));
        ASSERT(zcl_dev_proof_test_executable_materialize(submit, generation, path,
            ic_release_source_id, NULL, NULL, false, why, sizeof(why)));
        struct ic_executable_race direct = {.mode = 1};
        ASSERT(ic_release_fixture(submit, generation));
        ASSERT(!zcl_dev_proof_test_executable_reuse(submit, path,
            ic_release_source_id, ic_executable_race_after_record, &direct,
            why, sizeof(why)));
        ASSERT(direct.prepared);
        for (unsigned mode = 1; mode <= 3; ++mode) {

            struct ic_executable_race race = {.mode = mode};
            ASSERT(ic_release_fixture(submit, generation));
            ASSERT(!zcl_dev_proof_test_executable_materialize(submit, generation, path,
                ic_release_source_id, ic_executable_race_after_record, &race, mode == 3, why, sizeof(why)));
            ASSERT(race.prepared);
        }
#endif
        PASS();
    } _test_next:;
#if !defined(_WIN32)
    if (modified && (saved ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved, 1) :
                             unsetenv("ZCL_DEVLOOP_TEST_PROCESS")) != 0) failures++;
    free(saved);
#endif
    if (submit[0]) test_rm_rf_recursive(submit);
    if (generation[0]) test_rm_rf_recursive(generation);
    return failures;
}

static int test_ic_release_readmission_alias(void)
{
    int failures = 0; char submit[4096] = {0}, generation[4096] = {0};
#if !defined(_WIN32)
    const char *original = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = original ? strdup(original) : NULL;
    bool modified = false;
#endif
    TEST("proof readmission preserves a freshly built public node alias") {
#if !defined(_WIN32)
        char why[512] = {0}, alias[64] = {0}, path[4352];
        uint8_t public_root[32], dev_root[32], changed_root[32];
        ASSERT(!original || saved);
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        modified = true;
        test_make_tmpdir(submit, sizeof(submit), "impact_composition", "release-admit-submit");
        test_make_tmpdir(generation, sizeof(generation), "impact_composition", "release-admit-generation");
        ASSERT(ic_release_fixture(submit, generation));
        ASSERT(zcl_dev_proof_test_release_readmit(submit, generation, ic_release_source_id,
                                                   true, NULL, NULL, public_root, why, sizeof(why)));
        ASSERT(ic_union_read(generation, "build/bin/zclassic23", alias, sizeof(alias)) && !strcmp(alias, "public-one"));
        ASSERT(zcl_dev_proof_test_release_readmit(submit, generation, ic_release_source_id,
                                                   false, NULL, NULL, dev_root, why, sizeof(why)));
        ASSERT(memcmp(public_root, dev_root, sizeof(public_root)) != 0);
        ASSERT(ic_write(generation, "build/bin/z23", "public-two"));
        ASSERT(zcl_dev_proof_test_release_readmit(submit, generation, ic_release_source_id,
                                                   true, NULL, NULL, changed_root, why, sizeof(why)));
        ASSERT(ic_union_read(generation, "build/bin/zclassic23", alias, sizeof(alias)) && !strcmp(alias, "public-two"));
        ASSERT(memcmp(public_root, changed_root, sizeof(public_root)) != 0);
        ASSERT(snprintf(path, sizeof(path), "%s/build/bin/z23", generation) < (int)sizeof(path));
        ASSERT(unlink(path) == 0);
        ASSERT(!zcl_dev_proof_test_release_readmit(submit, generation, ic_release_source_id,
                                                    true, NULL, NULL, changed_root, why, sizeof(why)));
        ASSERT(strcmp(why, "proof_release_alias_capture_failed") == 0);
        ASSERT(ic_release_fault_case(submit, generation, 0));
        ASSERT(ic_release_fault_case(submit, generation, 1));
#endif
        PASS();
    } _test_next:;
#if !defined(_WIN32)
    if (modified && (saved ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved, 1) :
                             unsetenv("ZCL_DEVLOOP_TEST_PROCESS")) != 0) {
        fprintf(stderr, "release admission fixture: cannot restore process opt-in\n");
        failures++;
    }
    free(saved);
#endif
    if (submit[0]) test_rm_rf_recursive(submit);
    if (generation[0]) test_rm_rf_recursive(generation);
    return failures;
}

#endif
static bool ic_union_read(const char *dir, const char *rel, char *out, size_t cap)
{
    char path[4352]; size_t n;
    if (snprintf(path, sizeof(path), "%s/%s", dir, rel) >= (int)sizeof(path)) return false;
    return pw_read_all(path, out, cap, &n);
}
#if !defined(_WIN32)
/* Extract the actual list assignment/guard, not a fixture copy of its logic. */
static bool ic_union_guard(char *out, size_t cap)
{
    FILE *f = fopen("Makefile", "rb");
    if (!f) return false;
    char line[4096]; size_t used = 0; bool started = false, ended = false, ok = true;
    while (fgets(line, sizeof(line), f)) {
        size_t n = strlen(line);
        if (n == sizeof(line) - 1 && line[n - 1] != '\n') { ok = false; break; }
        if (!started && !strcmp(line, "PROOF_LINT_TOOL_TARGETS :=\n")) started = true;
        if (!started) continue;
        if (!strncmp(line, "proof-lint-prebuild:", 20)) { ended = true; break; }
        if (n >= cap - used) { ok = false; break; }
        memcpy(out + used, line, n); used += n;
    }
    bool read_error = ferror(f) != 0;
    if (fclose(f) != 0 || read_error) ok = false;
    if (!ok || !started || !ended) return false;
    out[used] = 0;
    return true;
}
static bool ic_union_fixture(const char *generation, bool selected, unsigned mode, unsigned variant)
{
    const char *check = selected ? "test ! -e build/bin/z23" : "test -e build/bin/z23";
    const char *node = mode == 1 ? "@:" : "@cp node-input build/bin/z23 && chmod +x build/bin/z23";
    char makefile[8192], guard[4096];
    if (!ic_union_guard(guard, sizeof(guard))) return false;
    int n = snprintf(makefile, sizeof(makefile),
        "%s\ndev-proof-bundle-prefork: $(PROOF_LINT_TOOL_TARGETS)\n"
        ".PHONY: dev-proof-bundle-prefork z23 z23-acme zcl-rpc docs-proof-tools\n"
        "docs-proof-tools: build/bin/z23-lint\n\t@echo docs >> invocations\n\t@if [ -e docs-fail ]; then exit 1; fi\n"
        "build/bin/z23-lint: lint-source\n\t@echo bootstrap >> invocations\n"
        "\t@if [ -e bootstrap-fail ]; then exit 1; fi; if [ ! -e bootstrap-no-output ]; then cp lint-source $@; chmod +x $@; fi\n"
        "build/bin/lint-union-fixture:\n\t@echo lint-tool >> invocations\n\t@printf tool > $@\n"
        "dev-proof-bundle-prefork:\n\t@%s\n\t@echo bundle >> invocations\n\t@test -n \"$$ZCC_DISPATCH_TIMING\" && echo fixture-sample >> \"$$ZCC_DISPATCH_TIMING\"\n\t@test -n \"$$ZCC_LOG\" && echo fixture-disposition >> \"$$ZCC_LOG\"\n\t@%s\n"
        "z23:\n\t@test ! -e build/bin/z23\n\t@echo node >> invocations\n\t%s\n"
        "z23-acme:\n\t@test ! -e build/bin/z23-acme\n\t@echo acme >> invocations\n\t@cp acme-input build/bin/z23-acme\n"
        "zcl-rpc:\n\t@test ! -e build/bin/zcl-rpc\n\t@echo rpc >> invocations\n\t@cp rpc-input build/bin/zcl-rpc\n",
        guard, check, mode == 2 ? "exit 1" : ":", node);
    return n > 0 && (size_t)n < sizeof(makefile) &&
        ic_write(generation, "build/bin/z23", "stale") &&
        ic_write(generation, "build/bin/z23-acme", "other") &&
        ic_write(generation, "build/bin/zcl-rpc", "stale-rpc") &&
        ic_write(generation, "node-input", variant == 1 ? "node-two" : "node-one") &&
        ic_write(generation, "rpc-input", variant == 2 ? "rpc-two" : "rpc-one") &&
        ic_write(generation, "lint-source",
            "#!/bin/sh\n[ \"$1\" = check-standalone-tools-link ] && [ \"$2\" = --list-targets ] || exit 2\n"
            "echo list >> invocations\nif [ -e list-fail ]; then echo fixture-list-failure >&2; exit 3; fi\n"
            "if [ -e list-fail-output ]; then echo fixture-list-failure >&2; printf '%s\\n' build/bin/lint-union-fixture; exit 3; fi\n"
            "[ -e list-empty ] || printf '%s\\n' build/bin/lint-union-fixture\n") &&
        ic_write(generation, "Makefile", makefile);
}
static int ic_union_log_count(const char *log, const char *line)
{
    int count = 0; size_t n = strlen(line);
    for (const char *p = log; (p = strstr(p, line)); p += n) ++count;
    return count;
}
static bool ic_union_expected_status(unsigned mode, bool ok, bool covered, const char *why)
{
    bool want_ok = mode == 0 || mode >= 3;
    const char *expected_why = mode == 1 ? "test_need_unbuildable_z23" :
                               mode == 2 ? "proof_bundle_build_failed" : "";
    return ok == want_ok && covered == (mode == 0 || mode == 6) && !strcmp(why, expected_why);
}
static bool ic_union_bootstrap_log(unsigned mode, const char *log)
{
    bool bootstrap = mode < 3 || mode == 6;
    const char *docs = strstr(log, "docs\n");
    const char *list = strstr(log, "list\n");
    return ic_union_log_count(log, "docs\n") == (bootstrap ? 1 : 0) &&
        (!bootstrap || (docs && list && docs < list)) &&
        ic_union_log_count(log, "bootstrap\n") == (bootstrap ? 1 : 0) &&
        ic_union_log_count(log, "list\n") == (bootstrap ? 1 : 0) &&
        ic_union_log_count(log, "lint-tool\n") == (bootstrap ? 1 : 0);
}
static bool ic_union_expected_log(unsigned mode, const char *log)
{
    bool node = mode == 0 || mode == 1 || mode >= 5;
    return ic_union_bootstrap_log(mode, log) && ic_union_log_count(log, "bundle\n") == (mode == 5 ? 0 : 1) &&
        ic_union_log_count(log, "node\n") == (node ? 1 : 0) &&
        ic_union_log_count(log, "acme\n") == 0 &&
        ic_union_log_count(log, "rpc\n") == (mode == 0 || mode >= 4 ? 1 : 0);
}
static bool ic_union_expected_files(unsigned mode, unsigned variant, bool node_read,
                                    const char *node, bool other_read, const char *other)
{
    bool other_built = mode == 0 || mode >= 4;
    const char *expected_other = other_built ? (variant == 2 ? "rpc-two" : "rpc-one") : "stale-rpc";
    const char *expected_node = variant == 1 ? "node-two" : "node-one";
    if (!other_read || strcmp(other, expected_other)) return false;
    if (mode == 0 || mode >= 5) return node_read && !strcmp(node, expected_node);
    if (mode == 3 || mode == 4) return node_read && !strcmp(node, "stale");
    return !node_read;
}
static bool ic_union_acme_untouched(const char *generation)
{
    char acme[32] = {0};
    return ic_union_read(generation, "build/bin/z23-acme", acme, sizeof(acme)) && !strcmp(acme, "other");
}
static bool ic_union_timing_retained(const char *generation)
{
    char timing[512] = {0}, disposition[512] = {0};
    return !getenv("ZCC_DISPATCH_TIMING") && !getenv("ZCC_LOG") &&
        ic_union_read(generation, "dispatch-timing.log", timing, sizeof timing) &&
        strstr(timing, "may be incomplete") && strstr(timing, "fixture-sample") &&
        ic_union_read(generation, "zcc-disposition.log", disposition, sizeof disposition) &&
        strstr(disposition, "records may be dropped") && strstr(disposition, "fixture-disposition");
}
static bool ic_union_complete(bool result, bool logs, bool other_ok, bool untouched)
{
    return result && logs && other_ok && untouched;
}
static bool ic_union_case(unsigned mode, unsigned variant, uint8_t root[32])
{
    char generation[4096], why[512] = {0}, invocations[128] = {0}, node[32] = {0}, other[32] = {0};
    test_make_tmpdir(generation, sizeof(generation), "impact_composition", "bundle-union");
    bool selected = mode < 3 || mode >= 5;
    const char *groups = mode == 4 || mode == 6 ? "test_zcl_rpc" : "test_onion_pair_watch_live";
    if (!ic_union_fixture(generation, selected && mode != 5, mode, variant)) return false;
    bool covered = false;
    bool ok = zcl_dev_proof_test_bundle_union(generation, groups, mode != 3, mode == 5, mode == 6,
                                               &covered, root, why, sizeof(why));
    bool logs = ic_union_read(generation, "invocations", invocations, sizeof(invocations));
    bool other_ok = ic_union_read(generation, "build/bin/zcl-rpc", other, sizeof(other));
    bool untouched = ic_union_acme_untouched(generation);
    bool node_read = ic_union_read(generation, "build/bin/z23", node, sizeof(node));
    bool result = ic_union_expected_status(mode, ok, covered, why) &&
        ic_union_expected_log(mode, invocations) &&
        ic_union_expected_files(mode, variant, node_read, node, other_ok, other);
    if (mode == 0) result = result && ic_union_timing_retained(generation);
    bool complete = ic_union_complete(result, logs, other_ok, untouched);
    if (!complete) fprintf(stderr, "bundle union mode=%u ok=%d covered=%d node=%d other=%d untouched=%d why=%s invocations=%s\n",
        mode, ok, covered, node_read, other_ok, untouched, why, invocations);
    return complete;
}
static bool ic_union_empty_needs(void)
{
    char generation[4096], why[512] = {0}, log[128] = {0}, node[32] = {0};
    uint8_t root[32] = {0}; bool covered = false;
    test_make_tmpdir(generation, sizeof(generation), "impact_composition", "bundle-empty-needs");
    if (!ic_union_fixture(generation, false, 3, 0)) return false;
    bool ok = zcl_dev_proof_test_bundle_union(generation, "test_code_inventory", true, false, false,
                                               &covered, root, why, sizeof(why));
    bool valid = ok && !covered && !why[0] &&
        ic_union_read(generation, "invocations", log, sizeof(log)) && !strcmp(log, "bundle\n") &&
        ic_union_read(generation, "build/bin/z23", node, sizeof(node)) && !strcmp(node, "stale");
    if (!valid) fprintf(stderr, "bundle empty needs ok=%d covered=%d why=%s log=%s\n", ok, covered, why, log);
    return valid;
}
static bool ic_union_clear_failure(void)
{
    char generation[4096], why[512] = {0}, path[4352], sentinel[32] = {0}, log[64] = {0};
    uint8_t root[32] = {0}; bool covered = false;
    test_make_tmpdir(generation, sizeof(generation), "impact_composition", "bundle-clear-failure");
    if (!ic_union_fixture(generation, true, 0, 0) ||
        snprintf(path, sizeof(path), "%s/build/bin/z23", generation) >= (int)sizeof(path) ||
        unlink(path) || mkdir(path, 0700) || !ic_write(generation, "build/bin/z23/sentinel", "keep")) return false;
    bool ok = zcl_dev_proof_test_bundle_union(generation, "test_onion_pair_watch_live", true, false, false,
                                               &covered, root, why, sizeof(why));
    bool valid = !ok && !covered && !strcmp(why, "proof_test_need_clear_failed") &&
        !ic_union_read(generation, "invocations", log, sizeof(log)) &&
        ic_union_read(generation, "build/bin/z23/sentinel", sentinel, sizeof(sentinel)) && !strcmp(sentinel, "keep");
    if (!valid) fprintf(stderr, "bundle clear failure ok=%d covered=%d why=%s log=%s sentinel=%s\n", ok, covered, why, log, sentinel);
    return valid;
}
static bool ic_union_retry_logs(const char *generation, char *log, size_t cap)
{
    return ic_union_read(generation, "invocations", log, cap) &&
        ic_union_log_count(log, "bundle\n") == 2 && ic_union_log_count(log, "node\n") == 1 &&
        ic_union_log_count(log, "docs\n") == 1 &&
        ic_union_log_count(log, "bootstrap\n") == 1 && ic_union_log_count(log, "list\n") == 2 &&
        ic_union_log_count(log, "lint-tool\n") == 1 && ic_union_log_count(log, "rpc\n") == 1;
}
static bool ic_union_retry(const uint8_t expected[32])
{
    char generation[4096], why[512] = {0}, log[128] = {0}, node[32] = {0}, rpc[32] = {0};
    char guard[4096], makefile[8192];
    uint8_t root[32] = {0}; bool covered = false;
    test_make_tmpdir(generation, sizeof(generation), "impact_composition", "bundle-retry");
    if (!ic_union_fixture(generation, true, 0, 0)) return false;
    if (!ic_union_guard(guard, sizeof(guard))) return false;
    int size = snprintf(makefile, sizeof(makefile),
        "%s\ndev-proof-bundle-prefork: $(PROOF_LINT_TOOL_TARGETS)\n"
        "build/bin/z23-lint: lint-source\n\t@echo bootstrap >> invocations\n\t@cp lint-source $@; chmod +x $@\n"
        "build/bin/lint-union-fixture:\n\t@echo lint-tool >> invocations\n\t@printf tool > $@\n"
        ".PHONY: dev-proof-bundle-prefork z23 zcl-rpc docs-proof-tools\n"
        "docs-proof-tools: build/bin/z23-lint\n\t@echo docs >> invocations\n"
        "dev-proof-bundle-prefork:\n\t@test ! -e build/bin/z23\n\t@echo bundle >> invocations\n"
        "\t@if [ ! -e retry-marker ]; then touch retry-marker; echo 'unverified compile epoch appeared after recovery admission; rerun make'; exit 1; fi\n"
        "z23:\n\t@test ! -e build/bin/z23\n\t@echo node >> invocations\n\t@cp node-input build/bin/z23 && chmod +x build/bin/z23\n"
        "zcl-rpc:\n\t@test ! -e build/bin/zcl-rpc\n\t@echo rpc >> invocations\n\t@cp rpc-input build/bin/zcl-rpc\n", guard);
    if (size <= 0 || (size_t)size >= sizeof(makefile) || !ic_write(generation, "Makefile", makefile)) return false;
    bool ok = zcl_dev_proof_test_bundle_union(generation, "test_onion_pair_watch_live", true, false, false,
                                               &covered, root, why, sizeof(why));
    bool valid = ok && covered && !why[0] && !memcmp(root, expected, 32) &&
        ic_union_retry_logs(generation, log, sizeof(log)) &&
        ic_union_read(generation, "build/bin/z23", node, sizeof(node)) && !strcmp(node, "node-one") &&
        ic_union_read(generation, "build/bin/zcl-rpc", rpc, sizeof(rpc)) && !strcmp(rpc, "rpc-one");
    if (!valid) fprintf(stderr, "bundle retry ok=%d covered=%d why=%s log=%s\n", ok, covered, why, log);
    return valid;
}
static bool ic_union_warm_linter(const char *generation)
{
    char source[2048], path[4352];
    if (!ic_union_read(generation, "lint-source", source, sizeof(source)) ||
        !ic_write(generation, "build/bin/z23-lint", source)) return false;
    if (snprintf(path, sizeof(path), "%s/build/bin/z23-lint", generation) >= (int)sizeof(path) ||
        chmod(path, 0700) != 0) return false;
    if (snprintf(path, sizeof(path), "%s/lint-source", generation) >= (int)sizeof(path)) return false;
    struct utimbuf old = {1577836800, 1577836800};
    return utime(path, &old) == 0;
}
static bool ic_union_bootstrap_failure(unsigned mode, bool ok, bool covered,
                                       const char *why, const char *log)
{
    const char *want = (mode == 0 || mode == 6) ? "proof_bundle_lint_bootstrap_failed" : "proof_bundle_build_failed";
    int lists = mode < 2 || mode == 6 ? 0 : 1;
    return !ok && !covered && !strcmp(why, want) &&
        ic_union_log_count(log, "docs\n") == (mode == 0 ? 0 : 1) &&
        ic_union_log_count(log, "bootstrap\n") == 1 && ic_union_log_count(log, "list\n") == lists &&
        ic_union_log_count(log, "bundle\n") == 0 && ic_union_log_count(log, "node\n") == 0;
}
static bool ic_union_warm_result(bool ok, bool covered, const char *why, bool node_read,
    const char *node, const uint8_t root[32], const uint8_t expected[32], const char *log)
{
    return ok && covered && !why[0] && node_read && !strcmp(node, "node-one") &&
        !memcmp(root, expected, 32) && ic_union_log_count(log, "bootstrap\n") == 0 &&
        ic_union_log_count(log, "docs\n") == 1 &&
        ic_union_log_count(log, "list\n") == 1 && ic_union_log_count(log, "lint-tool\n") == 1;
}
static bool ic_union_failure_diagnostic(const char *generation)
{
    char log[4096] = {0};
    return ic_union_read(generation, "bundle-union.log", log, sizeof(log)) &&
        strstr(log, "fixture-list-failure") &&
        strstr(log, "standalone tool list command failed (exit 3)");
}
static bool ic_union_bootstrap_case(unsigned mode, const uint8_t expected[32])
{
    static const char *const marker[] = {"bootstrap-fail", "bootstrap-no-output", "list-fail", "list-empty", "list-fail-output", "", "docs-fail"};
    char generation[4096], why[512] = {0}, log[256] = {0}, node[32] = {0};
    uint8_t root[32] = {0}; bool covered = false;
    test_make_tmpdir(generation, sizeof(generation), "impact_composition", "bundle-bootstrap");
    if (!ic_union_fixture(generation, true, 0, 0)) return false;
    if (mode != 5 && !ic_write(generation, marker[mode], "x")) return false;
    if (mode == 5 && !ic_union_warm_linter(generation)) return false;
    bool ok = zcl_dev_proof_test_bundle_union(generation, "test_onion_pair_watch_live", true, false, false,
                                               &covered, root, why, sizeof(why));
    bool have_log = ic_union_read(generation, "invocations", log, sizeof(log));
    bool node_read = ic_union_read(generation, "build/bin/z23", node, sizeof(node));
    bool valid = mode == 5 ? ic_union_warm_result(ok, covered, why, node_read, node, root, expected, log) :
        !node_read && ic_union_bootstrap_failure(mode, ok, covered, why, log);
    if (mode == 2 || mode == 4) valid = ic_union_failure_diagnostic(generation) && valid;
    if (!valid || !have_log) fprintf(stderr, "bundle bootstrap mode=%u ok=%d covered=%d node=%d why=%s log=%s\n",
                                     mode, ok, covered, node_read, why, log);
    return valid && have_log;
}
static bool ic_union_quiet_run(const char *generation)
{
    const char *argv[] = {"sh", "-c", "unset ZCL_PROOF_LINT_REQUIRE_LIST; exec make --no-print-directory proof-lint-prebuild", NULL};
    struct zcl_devloop_process_result result = {0};
    const char *prior = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = prior ? strdup(prior) : NULL;
    if (prior && !saved) return false;
    bool enabled = setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0;
    bool ok = enabled && zcl_devloop_process_run(generation, argv, 30000, &result) &&
        result.exit_code == 0 && !result.term_signal && !result.timed_out &&
        !result.cancelled && !result.output_truncated &&
        strstr(result.output, "fixture-fallback") && !strstr(result.output, "fixture-list-failure");
    int restored = saved ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved, 1) : unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    free(saved);
    return ok && restored == 0;
}
static bool ic_union_quiet_fallback(void)
{
    char generation[4096], guard[4096], makefile[8192];
    test_make_tmpdir(generation, sizeof(generation), "impact_composition", "bundle-quiet");
    if (!ic_union_fixture(generation, true, 0, 0) || !ic_union_warm_linter(generation) ||
        !ic_write(generation, "list-fail", "x") || !ic_union_guard(guard, sizeof(guard))) return false;
    int n = snprintf(makefile, sizeof(makefile), "%s\nproof-lint-prebuild:\n\t@echo fixture-fallback\n", guard);
    if (n < 0 || (size_t)n >= sizeof(makefile) || !ic_write(generation, "Makefile", makefile)) return false;
    bool ok = ic_union_quiet_run(generation);
    (void)test_rm_rf_recursive(generation);
    return ok;
}
static bool ic_union_extra_cases(const uint8_t expected[32])
{
    bool ok = ic_union_empty_needs();
    ok = ic_union_clear_failure() && ok;
    ok = ic_union_retry(expected) && ok;
    ok = ic_union_quiet_fallback() && ok;
    for (unsigned i = 0; i < 7; ++i) ok = ic_union_bootstrap_case(i, expected) && ok;
    return ok;
}
static int test_ic_worker_bundle_union(void)
{
    int failures = 0;
    TEST("proof bundle: only selected z23 joins its fresh prefork make") {
#if !defined(_WIN32)
        bool ok = true;
        uint8_t roots[4][32] = {{0}};
        for (unsigned i = 0; i < 7; ++i) ok = ic_union_case(i, 0, roots[0]) && ok;
        ok = ic_union_case(0, 0, roots[0]) && ok;
        ok = ic_union_case(0, 1, roots[1]) && ok;
        ok = ic_union_case(0, 2, roots[2]) && ok;
        ok = ic_union_case(5, 0, roots[3]) && ok;
        ok = memcmp(roots[0], roots[1], 32) && memcmp(roots[0], roots[2], 32) && ok;
        ok = !memcmp(roots[0], roots[3], 32) && ok;
        ok = ic_union_extra_cases(roots[0]) && ok;
        ASSERT(ok);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_worker_bundle_make_once(void)
{
    int failures = 0;
    TEST("proof bundle: one prefork bundle make per proof, refreshed or not") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char generation[4096], submit[4096], makefile[4608], why[512];
        uint64_t bundle_ms = 0;
        const char *files[] = {"core/modules/net/include/net/clp.h"};
        test_make_tmpdir(submit, sizeof(submit), "impact_composition",
                         "bundle-once-submit");
        ASSERT(ic_write_call_pair(submit));
        ASSERT(ic_write_depfiles(submit));

        /* A generation without an include graph: planning refreshes it with
         * the bundle make. The first (and only) run is slow so its wall time
         * is distinguishable from a no-op rerun, and it writes the graph. */
        test_make_tmpdir(generation, sizeof(generation), "impact_composition",
                         "bundle-once-refresh");
        ASSERT(ic_write_call_pair(generation));
        ASSERT(snprintf(makefile, sizeof(makefile),
            ".PHONY: dev-proof-bundle-prefork\n"
            "dev-proof-bundle-prefork:\n"
            "\t@if [ ! -s bundle-invocations ]; then sleep 1; fi\n"
            "\t@echo bundle >> bundle-invocations\n"
            "\t@mkdir -p build/obj\n"
            "\t@cp '%s/build/obj/'*.d build/obj/\n", submit)
            < (int)sizeof(makefile));
        ASSERT(ic_write(generation, "Makefile", makefile));
        why[0] = '\0';
        ASSERT(zcl_dev_proof_test_worker_bundle(submit, generation, files, 1,
            &bundle_ms, why, sizeof(why)));
        ASSERT_EQ(ic_bundle_invocations(generation), 1);
        /* The sidecar's bundle time is the make that compiled. */
        ASSERT(bundle_ms >= 900);

        /* A valid graph needs no refresh: the bundle make is the only one. */
        test_make_tmpdir(generation, sizeof(generation), "impact_composition",
                         "bundle-once-plain");
        ASSERT(ic_write_call_pair(generation));
        ASSERT(ic_write_depfiles(generation));
        ASSERT(ic_write(generation, "Makefile",
            ".PHONY: dev-proof-bundle-prefork\n"
            "dev-proof-bundle-prefork:\n"
            "\t@echo bundle >> bundle-invocations\n"));
        why[0] = '\0';
        ASSERT(zcl_dev_proof_test_worker_bundle(submit, generation, files, 1,
            &bundle_ms, why, sizeof(why)));
        ASSERT_EQ(ic_bundle_invocations(generation), 1);

        /* A failing bundle make still fails the step, and is not retried:
         * one more line after the plain run's one. */
        ASSERT(ic_write(generation, "Makefile",
            ".PHONY: dev-proof-bundle-prefork\n"
            "dev-proof-bundle-prefork:\n"
            "\t@echo bundle >> bundle-invocations\n\t@exit 1\n"));
        why[0] = '\0';
        ASSERT(!zcl_dev_proof_test_worker_bundle(submit, generation, files, 1,
            &bundle_ms, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_bundle_build_failed");
        ASSERT_EQ(ic_bundle_invocations(generation), 2);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_generation_docs_fresh_overlapped(void)
{
    int failures = 0;
    TEST("proof generation: overlapped docs checks keep the serial deadline, "
         "cancel name and precedence") {
#if defined(_WIN32)
        ASSERT(true);
#else
        char generation[4096], why[256], cmd[4200];
        ASSERT(ic_docs_fresh_fixture(generation, sizeof(generation),
                                     "docs-fresh-overlap"));
        /* Clean and within the deadline: the later verdict stands. */
        ASSERT(zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 20000, 0, true, NULL, why, sizeof(why)));
        ASSERT(why[0] == '\0');
        ASSERT(!zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 20000, 0, false, "impact_plan_incomplete", why,
            sizeof(why)));
        ASSERT_STR_EQ(why, "impact_plan_incomplete");

        /* A checker that outlives its deadline and then exits 0 before
         * the join refuses as a timeout, exactly as the serial capture's
         * deadline refused it -- never as a pass. */
        ASSERT(ic_write_lint(generation, "sleep 1; exit 0", "exit 0"));
        int64_t begun = platform_time_monotonic_us();
        ASSERT(!zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 300, 2500, true, NULL, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_check_timeout:"
                      "docs/agent/EXECUTOR_HEURISTICS.md");
        ASSERT(platform_time_monotonic_us() - begun >= 2500 * 1000);
        /* Joined at once instead, it is the same refusal. */
        ASSERT(!zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 300, 0, true, NULL, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_check_timeout:"
                      "docs/agent/EXECUTOR_HEURISTICS.md");

        /* Stale docs outrank a refusal a later proof step took while the
         * checkers ran, the order the serial check imposed. */
        ASSERT(ic_write_lint(generation, "echo FAIL >&2; exit 1", "exit 0"));
        ASSERT(!zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 20000, 200, false, "impact_plan_incomplete", why,
            sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_stale:"
                      "docs/agent/EXECUTOR_HEURISTICS.md "
                      "(make docs-executor-routing)");
        ASSERT(!zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 20000, 0, true, NULL, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_stale:"
                      "docs/agent/EXECUTOR_HEURISTICS.md "
                      "(make docs-executor-routing)");

        /* A cancel that lands before the first checker starts is named a
         * cancellation, never a missing checker. */
        zcl_devloop_process_cancel_request();
        bool cancelled_ok = zcl_dev_proof_test_docs_fresh_overlapped(
            generation, 20000, 0, true, NULL, why, sizeof(why));
        zcl_devloop_process_cancel_clear();
        ASSERT(!cancelled_ok);
        ASSERT_STR_EQ(why, "proof_generated_docs_check_cancelled:"
                      "docs/agent/EXECUTOR_HEURISTICS.md");
        ASSERT((size_t)snprintf(cmd, sizeof(cmd), "rm -rf '%s'",
                                generation) < sizeof(cmd));
        ASSERT(system(cmd) == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_generation_docs_fresh_refuses_missing_tools(void)
{
    int failures = 0;
    TEST("proof generation: missing checker binaries refuse as tool failure, "
         "never stale docs") {
#if defined(_WIN32)
        ASSERT(true);
#else
        static const char *const stubs[] = {
            "build/bin/z23-lint",
            "build/bin/z23-lint",
        };
        static const char *const tools[] = {
            "build/bin/z23-lint",
            "build/bin/z23-fleet-observe",
            "build/bin/gen_capability_inventory",
        };
        char generation[4096], script[4352], cmd[8704];
        test_make_tmpdir(generation, sizeof(generation),
                         "impact_composition", "docs-tools-missing");
        for (size_t i = 0; i < sizeof(stubs) / sizeof(stubs[0]); i++) {
            ASSERT(ic_write(generation, stubs[i], "#!/bin/sh\nexit 0\n"));
            ASSERT(snprintf(script, sizeof(script), "%s/%s", generation,
                            stubs[i]) < (int)sizeof(script));
            ASSERT(chmod(script, 0755) == 0);
        }
        /* The fleet checkers run through build/bin/z23-lint, which the stub
         * loop above just wrote; an empty build/bin has no such binary. */
        ASSERT(snprintf(script, sizeof(script), "%s/build/bin/z23-lint",
                        generation) < (int)sizeof(script));
        ASSERT(remove(script) == 0);
        /* Fresh checkers but an empty build/bin: a typed tool refusal that
         * names the first missing binary, never doc drift. */
        char why[256] = {0};
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_tools_missing:"
                      "build/bin/z23-lint");
        /* Provisioned binaries, but the checker exec-fails exactly the way
         * a missing z23-lint fails in a fresh generation (rc=127 plus the
         * shell's ENOENT text): the rc is preserved in a typed tool
         * failure, never reported as stale docs. */
        for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
            ASSERT(ic_write(generation, tools[i], "#!/bin/sh\nexit 0\n"));
            ASSERT(snprintf(script, sizeof(script), "%s/%s", generation,
                            tools[i]) < (int)sizeof(script));
            ASSERT(chmod(script, 0755) == 0);
        }
        ASSERT(ic_write_lint(generation,
                             "echo \"$0: line 1: build/bin/z23-lint: No such file or directory\" >&2; exit 127",
                             "exit 0"));
        memset(why, 0, sizeof(why));
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_checker_tool_failure:"
                      "build/bin/z23-lint:check-fleet-facts:rc_127");
        /* A checker that refuses with FATAL over a missing input (rc=2, the
         * way the fleet observations checker reports a missing generator
         * binary) is likewise a tool failure, not drift. */
        ASSERT(ic_write_lint(generation, "exit 0",
                             "echo \"[check_fleet_observations] FATAL -- build/bin/z23-fleet-observe is missing\" >&2; exit 2"));
        memset(why, 0, sizeof(why));
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_checker_tool_failure:"
                      "build/bin/z23-lint:check-fleet-observations:rc_2");
        /* rc=2 with no toolchain marker is still not drift. z23-lint's
         * die() and an unreadable fleet table use that code and text
         * that names neither FATAL nor a missing file. */
        ASSERT(ic_write_lint(generation,
                             "echo \"z23-lint: cannot resolve executable path\" >&2; exit 2",
                             "exit 0"));
        memset(why, 0, sizeof(why));
        ASSERT(!zcl_dev_proof_test_generation_docs_fresh(generation, why,
                                                         sizeof(why)));
        ASSERT_STR_EQ(why, "proof_generated_docs_checker_tool_failure:"
                      "build/bin/z23-lint:check-fleet-facts:rc_2");
        ASSERT((size_t)snprintf(cmd, sizeof(cmd), "rm -rf '%s'",
                                generation) < sizeof(cmd));
        ASSERT(system(cmd) == 0);
        PASS();
#endif
    } _test_next:;
    return failures;
}

static int test_ic_generation_docs_tools_builds_the_checker_binaries(void)
{
    int failures = 0;
    TEST("proof generation: docs-fresh checker binaries are provisioned "
         "before the read-only verification") {
        const char *argv[8];
        char jobs[] = "-j4";

        ASSERT(zcl_dev_proof_test_docs_tools_argv(jobs, argv, 8));
        ASSERT(strcmp(argv[0], "make") == 0);
        ASSERT(strcmp(argv[1], "--no-print-directory") == 0);
        ASSERT(strcmp(argv[2], jobs) == 0);
        size_t argc = 0;
        while (argv[argc]) argc++;
        ASSERT(argc == 4);
        ASSERT(strcmp(argv[3], "docs-proof-tools") == 0);

        /* Refused, never truncated, when the caller has no room. */
        ASSERT(!zcl_dev_proof_test_docs_tools_argv(jobs, argv, 7));
        ASSERT(!zcl_dev_proof_test_docs_tools_argv(NULL, argv, 8));
        ASSERT(!zcl_dev_proof_test_docs_tools_argv("", argv, 8));
        ASSERT(!zcl_dev_proof_test_docs_tools_argv(jobs, NULL, 8));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_generation_vendor_precheck_order(void)
{
    int failures = 0; char root[PATH_MAX] = {0}, path[PATH_MAX], line[64], why[256];
    TEST("proof generation: vendor preparation precedes docs and failure stops it") {
        ASSERT(test_mkdtemp(root, sizeof(root), "proof_vendor_precheck") != NULL);
        ASSERT(ic_write(root, "Makefile", ".PHONY: vendor-ready docs-proof-tools\n"
            "vendor-ready:\n\t@echo vendor >> order\n"
            "docs-proof-tools:\n\t@echo docs >> order\n"));
        ASSERT(zcl_dev_proof_test_generation_precheck(root, why, sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/order", root) > 0);
        FILE *f = fopen(path, "r"); ASSERT(f != NULL);
        ASSERT(fgets(line, sizeof(line), f) && strcmp(line, "vendor\n") == 0);
        ASSERT(fgets(line, sizeof(line), f) && strcmp(line, "docs\n") == 0);
        ASSERT(fgets(line, sizeof(line), f) == NULL && fclose(f) == 0);
        ASSERT(unlink(path) == 0);
        ASSERT(ic_write(root, "Makefile", ".PHONY: vendor-ready docs-proof-tools\n"
            "vendor-ready:\n\t@false\n"
            "docs-proof-tools:\n\t@echo docs >> order\n"));
        ASSERT(!zcl_dev_proof_test_generation_precheck(root, why, sizeof(why)));
        ASSERT(strcmp(why, "proof_vendor_prepare_exit_2") == 0);
        ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
        PASS();
    } _test_next:;
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}

/* Advance through the unchanged 30-second preparation deadline in this test.
 * The step-share test retains real lock-release and expiry coverage; wall
 * time here continues to use the prior clock. */
static struct {
    const clock_iface_t *prior;
    int64_t monotonic_ns;
    unsigned reads;
} g_ic_defer_clock;

static int64_t ic_defer_monotonic(void *self)
{
    (void)self;
    g_ic_defer_clock.reads++;
    g_ic_defer_clock.monotonic_ns += INT64_C(31000000000);
    return g_ic_defer_clock.monotonic_ns;
}

static int64_t ic_defer_wall(void *self)
{
    (void)self;
    return g_ic_defer_clock.prior->now_wall_ms(g_ic_defer_clock.prior->self);
}

static const clock_iface_t g_ic_defer_clock_iface = {
    .now_monotonic_ns = ic_defer_monotonic,
    .now_wall_ms = ic_defer_wall,
    .self = NULL,
};

static int test_ic_landing_proof_defers_preparation(void)
{
    int failures = 0;
    TEST("landing proof: preparation lock defers claim without losing request bytes") {
        struct ic_landing_proof_fixture f = {0};
        ASSERT(ic_landing_proof_prepare(&f, "landing_defer"));
        int lock = open(f.step, O_RDWR | O_CLOEXEC);
        ASSERT(lock >= 0);
        ASSERT(flock(lock, LOCK_EX | LOCK_NB) == 0);
        char why[256] = {0};
        const clock_iface_t *prior = clock_default();
        g_ic_defer_clock.prior = prior;
        g_ic_defer_clock.monotonic_ns = prior->now_monotonic_ns(prior->self);
        g_ic_defer_clock.reads = 0;
        clock_set_default(&g_ic_defer_clock_iface);
        int claimed = zcl_dev_proof_queue_run_next(f.root, why, sizeof(why));
        clock_set_default(prior);
        bool clock_restored = clock_default() == prior;
        bool unchanged = ic_landing_request_unchanged(&f);
        ASSERT(flock(lock, LOCK_UN) == 0);
        ASSERT(close(lock) == 0);
        ASSERT(g_ic_defer_clock.reads >= 2);
        ASSERT(clock_restored);
        ASSERT_EQ(claimed, 0);
        ASSERT_STR_EQ(why, "proof_landing_preparation_busy");
        ASSERT(unchanged);
        ASSERT_EQ(zcl_dev_proof_queue_run_next(f.root, why, sizeof(why)), 1);
        ASSERT(access(f.request, F_OK) != 0);
        ASSERT(access(f.failure, F_OK) == 0);
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_landing_proof_refuses_unsafe_lock(void)
{
    int failures = 0;
    TEST("landing proof: unsafe step lock refuses before publishing an attempt") {
        struct ic_landing_proof_fixture f = {0};
        ASSERT(ic_landing_proof_prepare(&f, "landing_lock_shape"));
        ASSERT(unlink(f.step) == 0);
        ASSERT(symlink("queue.lock", f.step) == 0);
        char why[256] = {0};
        ASSERT_EQ(zcl_dev_proof_queue_run_next(f.root, why, sizeof(why)), -1);
        ASSERT_STR_EQ(why, "proof_landing_step_lock_failed");
        ASSERT(ic_landing_request_unchanged(&f));
        ASSERT(unlink(f.step) == 0);
        ASSERT(mkdir(f.step, 0700) == 0);
        ASSERT_EQ(zcl_dev_proof_queue_run_next(f.root, why, sizeof(why)), -1);
        ASSERT_STR_EQ(why, "proof_landing_step_lock_failed");
        ASSERT(ic_landing_request_unchanged(&f));
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Fake Git pauses the real worker at its first source check, after queue
 * claim. FIFOs synchronize the observation without a timing sleep. */
static bool ic_landing_blocking_git(const char *root, int channels[2],
                                    char path[8192])
{
    if (!ic_write(root, "bin/git", "#!/bin/sh\nprintf r > .proof-ready\n"
                  "IFS= read -r release < .proof-release\nexit 1\n"))
        return false;
    char file[4096], canonical[4096];
    snprintf(file, sizeof(file), "%s/bin/git", root);
    if (chmod(file, 0700) != 0 || !realpath(root, canonical)) return false;
    const char *prior = getenv("PATH");
    int len = snprintf(path, 8192, "%s/bin:%s", canonical, prior ? prior : "");
    if (len <= 0 || len >= 8192) return false;
    static const char *const names[] = {".proof-ready", ".proof-release"};
    for (size_t i = 0; i < 2; i++) {
        snprintf(file, sizeof(file), "%s/%s", root, names[i]);
        if (mkfifo(file, 0600) != 0) return false;
        channels[i] = open(file, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (channels[i] < 0) return false;
    }
    return true;
}

static pid_t ic_landing_worker_start(const char *root, const char *path,
                                     const int channels[2])
{
    pid_t worker = fork();
    if (worker != 0) return worker;
    (void)close(channels[0]);
    (void)close(channels[1]);
    if (setpgid(0, 0) != 0 || setenv("PATH", path, 1) != 0 ||
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) _exit(2);
    char why[256] = {0};
    _exit(zcl_dev_proof_queue_run_next(root, why, sizeof(why)) == 1 ? 0 : 3);
}

struct ic_landing_worker_observation {
    bool ready, released, settled;
    int during, during_errno, after, status, execution_during;
};

static bool ic_landing_worker_observe(const char *root, const char *step, pid_t worker,
                                       const int channels[2],
                                       struct ic_landing_worker_observation *out)
{
    struct pollfd ready = {.fd = channels[0], .events = POLLIN};
    out->ready = poll(&ready, 1, 10000) == 1 && (ready.revents & POLLIN);
    int execution = -1;
    char why[160] = {0};
    out->execution_during = zcl_dev_proof_execution_acquire(root, &execution,
                                                             why, sizeof(why));
    if (out->execution_during > 0) zcl_dev_proof_execution_release(execution);
    int lock = open(step, O_RDWR | O_CLOEXEC);
    out->during = lock >= 0 ? flock(lock, LOCK_EX | LOCK_NB) : -1;
    out->during_errno = errno;
    if (out->during == 0) (void)flock(lock, LOCK_UN);
    out->released = write(channels[1], "done\n", 5) == 5;
    if (!out->ready) {
        (void)kill(-worker, SIGTERM);
        (void)kill(worker, SIGTERM);
    }
    out->settled = waitpid(worker, &out->status, 0) == worker;
    (void)close(channels[0]);
    (void)close(channels[1]);
    out->after = lock >= 0 ? flock(lock, LOCK_EX | LOCK_NB) : -1;
    if (out->after == 0) (void)flock(lock, LOCK_UN);
    if (lock >= 0) (void)close(lock);
    return lock >= 0;
}

static int test_ic_landing_proof_holds_lock_through_worker(void)
{
    int failures = 0;
    TEST("landing proof: shared step lock survives claim through worker completion") {
        struct ic_landing_proof_fixture f = {0};
        ASSERT(ic_landing_proof_prepare(&f, "landing_lifetime"));
        int channels[2] = {-1, -1};
        char path[8192];
        ASSERT(ic_landing_blocking_git(f.root, channels, path));
        pid_t worker = ic_landing_worker_start(f.root, path, channels);
        ASSERT(worker >= 0);
        struct ic_landing_worker_observation observed = {0};
        ASSERT(ic_landing_worker_observe(f.root, f.step, worker, channels, &observed));
        ASSERT(observed.ready);
        ASSERT_EQ(observed.execution_during, 0);
        ASSERT(observed.during != 0 && (observed.during_errno == EWOULDBLOCK ||
                                        observed.during_errno == EAGAIN));
        ASSERT(observed.released && observed.settled &&
                WIFEXITED(observed.status) && WEXITSTATUS(observed.status) == 0);
        ASSERT_EQ(observed.after, 0);
        ASSERT(access(f.failure, F_OK) == 0);
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
static bool ic_foreground_ancestry(struct ic_landing_proof_fixture *f,
                                    char local[41], char other[41], char base[41])
{
    char command[8192];
    if (snprintf(command, sizeof(command),
        "git -C %s init -q && git -C %s -c user.name=fixture "
        "-c user.email=fixture@example.invalid -c commit.gpgsign=false "
        "commit -qm base --allow-empty && "
        "git -C %s rev-parse HEAD && git -C %s "
        "-c user.name=fixture -c user.email=fixture@example.invalid "
        "-c commit.gpgsign=false commit -qm older --allow-empty && "
        "git -C %s rev-parse HEAD && git -C %s "
        "-c user.name=fixture -c user.email=fixture@example.invalid "
        "-c commit.gpgsign=false commit -qm selected --allow-empty && "
        "git -C %s rev-parse HEAD", f->root, f->root, f->root, f->root,
        f->root, f->root, f->root) >= (int)sizeof(command)) return false;
    FILE *input = popen(command, "r");
    if (!input) return false;
    bool ok = fscanf(input, "%40s\n%40s\n%40s", base, other, local) == 3;
    return pclose(input) == 0 && ok;
}

static int test_ic_proof_enqueue_requires_commit_objects(void)
{
    int failures = 0;
    TEST("proof enqueue: malformed and missing commit objects never enter the queue") {
        static const char missing_local[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char missing_base[] =
            "1111111111111111111111111111111111111111";
        struct ic_landing_proof_fixture f = {0};
        struct zcl_dev_proof_status status = {0};
        char local[41], other[41], base[41], tree[41], request[4096];
        test_make_tmpdir(f.parent, sizeof(f.parent), "impact_composition",
                         "enqueue-object-identity");
        ASSERT(snprintf(f.root, sizeof(f.root), "%s/repo", f.parent) <
               (int)sizeof(f.root));
        ASSERT(mkdir(f.root, 0700) == 0);
        ASSERT(ic_foreground_ancestry(&f, local, other, base));
        char command[4096];
        ASSERT(snprintf(command, sizeof(command),
                        "git -C %s rev-parse HEAD^{tree}", f.root) <
               (int)sizeof(command));
        FILE *input = popen(command, "r");
        ASSERT(input != NULL);
        bool tree_read = fscanf(input, "%40s", tree) == 1;
        ASSERT(pclose(input) == 0 && tree_read);
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        ASSERT(!zcl_dev_proof_ensure(f.root, "not-an-oid", base, &status));
        ASSERT_STR_EQ(status.detail, "local_commit_invalid");
        ASSERT(!zcl_dev_proof_ensure(f.root, missing_local, base, &status));
        ASSERT_STR_EQ(status.detail, "local_commit_object_missing");
        ASSERT(!zcl_dev_proof_ensure(f.root, missing_local, missing_local, &status));
        ASSERT_STR_EQ(status.detail, "local_commit_object_missing");
        ASSERT(!zcl_dev_proof_ensure(f.root, tree, base, &status));
        ASSERT_STR_EQ(status.detail, "local_commit_object_missing");
        ASSERT(!zcl_dev_proof_ensure(f.root, local, missing_base, &status));
        ASSERT_STR_EQ(status.detail, "remote_base_object_missing");
        ASSERT(snprintf(request, sizeof(request),
                        "%s/.cache/zcl-dev-proof/requests/%s-%s.request",
                        f.root, local, missing_base) < (int)sizeof(request));
        ASSERT(access(request, F_OK) != 0);
        ASSERT(zcl_dev_proof_ensure(f.root, local, local, &status));
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_RUNNING);
        char why[256] = {0};
        ASSERT_EQ(zcl_dev_proof_queue_run_next(f.root, why, sizeof(why)), 1);
        ASSERT_STR_EQ(why, "changed_set_empty");
        ASSERT(zcl_dev_proof_status_read(f.root, local, local, &status));
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT_STR_EQ(status.detail, "changed_set_empty");
        ASSERT(snprintf(request, sizeof(request), "%s/original-plan.log",
                        status.log_dir) < (int)sizeof(request));
        ASSERT(access(request, F_OK) != 0);
        ASSERT(zcl_dev_proof_ensure(f.root, local, base, &status));
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT_STR_EQ(status.detail, "resident_proof_request_queued");
        ASSERT(unsetenv("ZCL_DEVLOOP_TEST_PROCESS") == 0);
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    return failures;
}

#endif
static const struct zcl_command_reply *ic_proof_captured_reply;

static void ic_proof_captured_handler(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    (void)request;
    json_free(&reply->data);
    *reply = *ic_proof_captured_reply;
    json_init(&reply->data);
    json_copy(&reply->data, &ic_proof_captured_reply->data);
}

static bool ic_proof_reply_serializes(const struct zcl_command_reply *reply)
{
    const struct zcl_command_spec *registered = zcl_command_registry_find(
        zcl_command_catalog(), "dev.proof.step", NULL);
    if (!registered) return false;
    struct zcl_command_spec spec = *registered;
    spec.handler = ic_proof_captured_handler;
    struct json_value input, doc;
    json_init(&input);
    json_init(&doc);
    json_set_object(&input);
    bool ready = json_push_kv_str(&input, "root", json_get_str(json_get(&reply->data, "root"))) &&
        json_push_kv_str(&input, "local_commit", json_get_str(json_get(&reply->data, "local_commit"))) &&
        json_push_kv_str(&input, "remote_base", json_get_str(json_get(&reply->data, "remote_base")));
    char wire[8192];
    enum zcl_command_exit code;
    ic_proof_captured_reply = reply;
    size_t len = ready ? zcl_command_registry_execute_json(zcl_command_catalog(),
        &spec, NULL, &input, false, spec.path, NULL, 0, 0, NULL,
        wire, sizeof(wire), &code) : 0;
    ic_proof_captured_reply = NULL;
    bool ok = len > 0 && code == reply->exit_code && json_read(&doc, wire, len);
    const char *error = json_get_str(json_get(json_get(&doc, "error"), "code"));
    ok = ok && error && strcmp(error, reply->error.code) == 0;
    json_free(&doc);
    json_free(&input);
    return ok;
}

#if !defined(_WIN32)
static int test_ic_foreground_selected_pair(void)
{
    int failures = 0;
    char *saved_process_env = NULL;
    bool process_env_changed = false;
    TEST("proof step: only selected pair runs; failed worker stays failed without watcher") {
        const char *process_env = getenv("ZCL_DEVLOOP_TEST_PROCESS");
        if (process_env) {
            saved_process_env = zcl_strdup(process_env, "foreground fixture process environment");
            ASSERT(saved_process_env != NULL);
        }
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        process_env_changed = true;
        struct ic_landing_proof_fixture f = {0};
        ASSERT(ic_landing_proof_prepare(&f, "foreground-selected"));
        ASSERT(unlink(f.request) == 0);
        char local[41], other[41], base[41];
        ASSERT(ic_foreground_ancestry(&f, local, other, base));
        const char *ancestor_argv[] = {"git", "merge-base", "--is-ancestor", other, local, NULL};
        struct zcl_devloop_process_result ancestor = {0};
        ASSERT(zcl_devloop_process_run(f.root, ancestor_argv, 5000, &ancestor));
        ASSERT_EQ(ancestor.exit_code, 0);
        snprintf(f.request, sizeof(f.request),
                 "%s/.cache/zcl-dev-proof/requests/%s-%s.request", f.root, local, base);
        snprintf(f.failure, sizeof(f.failure),
                 "%s/.cache/zcl-dev-proof/%s-%s.failed", f.root, local, base);
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_ensure(f.root, other, base, &status));
        char request[4096], watcher[4096];
        snprintf(request, sizeof(request), "%s/.cache/zcl-dev-proof/requests/%s-%s.request", f.root, other, base);
        uint8_t bytes[320];
        FILE *input = fopen(request, "rb");
        ASSERT(input != NULL);
        size_t size = fread(bytes, 1, sizeof(bytes), input);
        ASSERT(fclose(input) == 0 && size > 0 && size < sizeof(bytes));
        ASSERT_EQ(zcl_dev_proof_step(f.root, local, base, &status), 1);
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(access(f.failure, F_OK) == 0 && access(f.request, F_OK) != 0);
        ASSERT(ic_bytes_equal(request, bytes, size));
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_step_conclude(&reply, 1, &status);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "PROOF_FAILED");
        ASSERT_EQ(reply.next_count, 2);
        ASSERT_STR_EQ(reply.next[0].command, "dev.proof.status");
        ASSERT_STR_EQ(reply.next[1].command, "dev.proof.retry");
        ASSERT(ic_proof_reply_serializes(&reply));
        zcl_command_reply_free(&reply);
        ASSERT_EQ(zcl_dev_proof_step(f.root, local, base, &status), 1);
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(access(f.request, F_OK) != 0);
        ASSERT(zcl_dev_proof_retry(f.root, local, base, &status));
        ASSERT_EQ(zcl_dev_proof_step(f.root, local, base, &status), 1);
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(ic_bytes_equal(request, bytes, size));
        snprintf(watcher, sizeof(watcher), "%s/.cache/zcl-dev-watch.lock", f.root);
        ASSERT(ic_watcher_lock_unowned(watcher));
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    if (process_env_changed) {
        int restored = saved_process_env
            ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved_process_env, 1)
            : unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        if (restored != 0) {
            fprintf(stderr, "foreground fixture: cannot restore process environment\n");
            failures++;
        }
    }
    free(saved_process_env);
    return failures;
}

/* The proof worker must not hand the operator's credentials to candidate
 * code: API keys, tokens and the ssh-agent socket are unset, while Z23's own
 * registered knobs and ordinary variables survive. */
static int test_ic_proof_env_scrubs_credentials(void)
{
    int failures = 0;
    TEST("proof step: worker environment drops operator credentials") {
        static const char *const gone[] = {
            "IC_FAKE_API_KEY", "IC_FAKE_TOKEN", "IC_FAKE_SECRET",
            "IC_FAKE_PASSWORD", "SSH_AUTH_SOCK", "ZCC_DISPATCH_TIMING",
        };
        static const char *const kept[] = {
            "ZCL_PROCESS_START_TOKEN", "IC_FAKE_TOKENIZER", "IC_PLAIN_VALUE",
        };
        char *saved_sock = getenv("SSH_AUTH_SOCK")
            ? strdup(getenv("SSH_AUTH_SOCK")) : NULL;
        char *saved_start = getenv("ZCL_PROCESS_START_TOKEN")
            ? strdup(getenv("ZCL_PROCESS_START_TOKEN")) : NULL;
        for (size_t i = 0; i < sizeof(gone) / sizeof(gone[0]); i++)
            ASSERT_EQ(setenv(gone[i], "secret", 1), 0);
        for (size_t i = 0; i < sizeof(kept) / sizeof(kept[0]); i++)
            ASSERT_EQ(setenv(kept[i], "keep", 1), 0);
        ASSERT(zcl_dev_proof_test_prepare_environment());
        for (size_t i = 0; i < sizeof(gone) / sizeof(gone[0]); i++)
            ASSERT(getenv(gone[i]) == NULL);
        for (size_t i = 0; i < sizeof(kept) / sizeof(kept[0]); i++)
            ASSERT(getenv(kept[i]) != NULL);
        (void)unsetenv("IC_FAKE_TOKENIZER");
        (void)unsetenv("IC_PLAIN_VALUE");
        if (saved_start) (void)setenv("ZCL_PROCESS_START_TOKEN", saved_start, 1);
        else (void)unsetenv("ZCL_PROCESS_START_TOKEN");
        if (saved_sock) (void)setenv("SSH_AUTH_SOCK", saved_sock, 1);
        free(saved_start);
        free(saved_sock);
    } _test_next:;
    return failures;
}

static int test_ic_foreground_execution_busy(void)
{
    int failures = 0;
    TEST("proof step: foreground and resident consumers share execution exclusion") {
        struct ic_landing_proof_fixture f = {0};
        ASSERT(ic_landing_proof_prepare(&f, "foreground-busy"));
        int execution = -1;
        char why[256] = {0};
        ASSERT_EQ(zcl_dev_proof_execution_acquire(f.root, &execution, why, sizeof(why)), 1);
        struct zcl_dev_proof_status status = {0};
        int result = zcl_dev_proof_step(f.root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1111111111111111111111111111111111111111", &status);
        int resident = zcl_dev_proof_queue_run_next(f.root, why, sizeof(why));
        bool edit_deferred = zcl_dev_proof_test_edit_busy(f.root);
        zcl_dev_proof_execution_release(execution);
        ASSERT(edit_deferred);
        ASSERT_EQ(result, 0);
        ASSERT_EQ(resident, 0);
        ASSERT_STR_EQ(status.detail, "proof_execution_busy");
        ASSERT_STR_EQ(why, "proof_execution_busy");
        ASSERT(zcl_dev_proof_test_edit_lifetime(f.root));
        ASSERT(zcl_dev_proof_test_edit_stop_cancels(f.root));
        ASSERT(ic_landing_request_unchanged(&f));
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_step_conclude(&reply, result, &status);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT(reply.error.retryable && !reply.error.mutated);
        ASSERT_STR_EQ(reply.error.code, "PROOF_STEP_BUSY");
        ASSERT_EQ(reply.next_count, 0);
        ASSERT(strstr(reply.error.next_action, "retry dev.proof.step") != NULL);
        ASSERT(ic_proof_reply_serializes(&reply));
        zcl_command_reply_free(&reply);
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_foreground_refuses_watcher(void)
{
    int failures = 0;
    TEST("proof step: live watcher refuses; stale lock file can resume proof") {
        struct ic_landing_proof_fixture f = {0};
        ASSERT(ic_landing_proof_prepare(&f, "foreground-watcher"));
        const char marker[] = "123 verify ready proofq1\n";
        ASSERT(ic_write(f.root, ".cache/zcl-dev-watch.lock", marker));
        char path[4096];
        snprintf(path, sizeof(path), "%s/.cache/zcl-dev-watch.lock", f.root);
        int watcher = open(path, O_RDWR | O_CLOEXEC);
        ASSERT(watcher >= 0);
        ASSERT(flock(watcher, LOCK_EX | LOCK_NB) == 0);
        struct zcl_dev_proof_status status = {0};
        int result = zcl_dev_proof_step(f.root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1111111111111111111111111111111111111111", &status);
        ASSERT_EQ(result, 0);
        ASSERT_STR_EQ(status.detail, "proof_foreground_requires_unarmed_checkout");
        ASSERT(ic_landing_request_unchanged(&f));
        ASSERT(ic_bytes_equal(path, (const uint8_t *)marker, sizeof(marker) - 1));
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_proof_status.v1");
        zcl_dev_proof_step_conclude(&reply, result, &status);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(reply.error.code, "PROOF_STEP_WATCHER_PRESENT");
        ASSERT(ic_proof_reply_serializes(&reply));
        zcl_command_reply_free(&reply);
        ASSERT(flock(watcher, LOCK_UN) == 0);
        ASSERT(close(watcher) == 0);
        ASSERT_EQ(zcl_dev_proof_step(f.root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1111111111111111111111111111111111111111", &status), 1);
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(access(f.request, F_OK) != 0);
        ASSERT(access(f.failure, F_OK) == 0);
        ASSERT(ic_bytes_equal(path, (const uint8_t *)marker, sizeof(marker) - 1));
        struct stat before, after;
        ASSERT(stat(f.failure, &before) == 0);
        ASSERT_EQ(zcl_dev_proof_step(f.root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1111111111111111111111111111111111111111", &status), 1);
        ASSERT_EQ(status.state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(stat(f.failure, &after) == 0);
        ASSERT(before.st_ino == after.st_ino &&
               before.st_size == after.st_size);
        ASSERT(test_rm_rf_recursive(f.parent) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static pid_t ic_foreground_requester(const char *root, const char *path,
                                       const int channels[2], bool independent)
{
    pid_t requester = fork();
    if (requester != 0) return requester;
    (void)close(channels[0]);
    (void)close(channels[1]);
    if (setpgid(0, 0) != 0 || setenv("PATH", path, 1) != 0 ||
        (independent && (setenv("HOME", root, 1) != 0 ||
                         setenv("XDG_STATE_HOME", root, 1) != 0)) ||
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) _exit(2);
    struct zcl_dev_proof_status status = {0};
    int result = zcl_dev_proof_step(root,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "1111111111111111111111111111111111111111", &status);
    _exit(result == 1 && status.state == ZCL_DEV_PROOF_STATE_FAILED ? 0 : 3);
}

static int ic_foreground_guard(const char *root)
{
    int guard = -1;
    char why[160] = {0};
    int result = zcl_dev_proof_execution_acquire(root, &guard, why, sizeof(why));
    if (result > 0) zcl_dev_proof_execution_release(guard);
    return result;
}

static bool ic_foreground_settled(const char *root)
{
    for (size_t i = 0; i < 250; i++) {
        if (ic_foreground_guard(root) == 1) return true;
        platform_sleep_ms(20); /* real-clock: observes kernel flock release by the surviving worker; virtual time cannot settle it. */
    }
    return false;
}

static bool ic_foreground_landing_locked(const char *path)
{
    int guard = open(path, O_RDWR | O_CLOEXEC);
    if (guard < 0) return false;
    int result = flock(guard, LOCK_EX | LOCK_NB);
    bool held = result < 0 && (errno == EWOULDBLOCK || errno == EAGAIN);
    if (result == 0) (void)flock(guard, LOCK_UN);
    (void)close(guard);
    return held;
}

static bool ic_foreground_reap(pid_t requester, int *status)
{
    for (size_t i = 0; i < 500; i++) {
        if (waitpid(requester, status, WNOHANG) == requester) return true;
        platform_sleep_ms(20); /* real-clock: bounds waitpid observation after signal delivery; virtual time cannot reap the process. */
    }
    (void)kill(-requester, SIGKILL);
    (void)kill(requester, SIGKILL);
    (void)waitpid(requester, status, 0);
    return false;
}

static bool ic_foreground_owner_observe(const struct ic_landing_proof_fixture *f,
                                          pid_t requester, int ready_fd,
                                          int signal_number)
{
    struct pollfd ready = {.fd = ready_fd, .events = POLLIN};
    bool observed = poll(&ready, 1, 10000) == 1;
    int before = ic_foreground_guard(f->root);
    bool landing_before = ic_foreground_landing_locked(f->step);
    bool sent = kill(requester, signal_number) == 0;
    int status = 0;
    bool reaped = ic_foreground_reap(requester, &status);
    bool outcome = signal_number == SIGKILL
        ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL
        : WIFEXITED(status) && WEXITSTATUS(status) == 0;
    int guard_after = ic_foreground_guard(f->root);
    bool landing_after = ic_foreground_landing_locked(f->step);
    bool lifetime = signal_number == SIGKILL
        ? guard_after == 0 && landing_after : guard_after == 1 && !landing_after;
    return observed && before == 0 && landing_before && sent && reaped &&
           outcome && lifetime;
}

static bool ic_foreground_owner_case(int signal_number)
{
    struct ic_landing_proof_fixture f = {0};
    if (!ic_landing_proof_prepare(&f, "foreground-owner")) return false;
    int channels[2] = {-1, -1};
    char path[8192];
    if (!ic_landing_blocking_git(f.root, channels, path)) return false;
    pid_t requester = ic_foreground_requester(f.root, path, channels, false);
    if (requester < 0) return false;
    bool observed = ic_foreground_owner_observe(&f, requester, channels[0], signal_number);
    bool released = write(channels[1], "done\n", 5) == 5;
    bool settled = ic_foreground_settled(f.root);
    if (!settled) (void)kill(-requester, SIGKILL);
    (void)close(channels[0]);
    (void)close(channels[1]);
    bool cleaned = test_rm_rf_recursive(f.parent) == 0;
    return observed && released && settled && cleaned;
}

static int test_ic_foreground_owner_lifetime(void)
{
    int failures = 0;
    TEST("proof step: requester cancellation settles worker; requester death preserves its guard") {
        ASSERT(ic_foreground_owner_case(SIGTERM));
        ASSERT(ic_foreground_owner_case(SIGKILL));
        PASS();
    } _test_next:;
    return failures;
}

static int ic_proof_state_entries(const char *root, const char *name)
{
    char path[4096];
    if (snprintf(path, sizeof(path), "%s/.cache/zcl-dev-proof/%s", root,
                 name) >= (int)sizeof(path))
        return -1;
    DIR *directory = opendir(path);
    if (!directory) return -1;
    int count = 0;
    for (struct dirent *entry = readdir(directory); entry;
         entry = readdir(directory)) {
        if (strcmp(entry->d_name, ".") != 0 &&
            strcmp(entry->d_name, "..") != 0)
            count++;
    }
    return closedir(directory) == 0 ? count : -1;
}

struct ic_competing_proof_observation {
    bool ready, released, owner_reaped, failure_persisted, watcher_unowned;
    int attempts_during, attempts_after, loser_result, retry_result;
    int loser_state, retry_state, owner_status;
    char loser_detail[128];
    bool cleaned;
};

static void ic_competing_proof_case(struct ic_competing_proof_observation *o)
{
    static const char local[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char base[] = "1111111111111111111111111111111111111111";
    struct ic_landing_proof_fixture f = {0};
    int channels[2] = {-1, -1};
    char path[8192], watcher[4096];
    pid_t worker = -1;
    bool prepared = ic_landing_proof_prepare(&f, "competing-proof") &&
                    ic_landing_blocking_git(f.root, channels, path);
    if (prepared)
        worker = ic_foreground_requester(f.root, path, channels, true);
    if (worker > 0) {
        struct pollfd ready = {.fd = channels[0], .events = POLLIN};
        o->ready = poll(&ready, 1, 10000) == 1 &&
                   (ready.revents & POLLIN) != 0;
        if (o->ready) {
            struct zcl_dev_proof_status status = {0};
            o->attempts_during = ic_proof_state_entries(f.root, "attempts");
            o->loser_result = zcl_dev_proof_step(f.root, local, base, &status);
            o->loser_state = (int)status.state;
            (void)snprintf(o->loser_detail, sizeof(o->loser_detail), "%s",
                           status.detail);
        }
        o->released = write(channels[1], "done\n", 5) == 5;
        o->owner_reaped = ic_foreground_reap(worker, &o->owner_status);
        struct zcl_dev_proof_status status = {0};
        o->retry_result = zcl_dev_proof_step(f.root, local, base, &status);
        o->retry_state = (int)status.state;
        o->attempts_after = ic_proof_state_entries(f.root, "attempts");
        o->failure_persisted = access(f.failure, F_OK) == 0;
        (void)snprintf(watcher, sizeof(watcher),
                       "%s/.cache/zcl-dev-watch.lock", f.root);
        o->watcher_unowned = ic_watcher_lock_unowned(watcher);
    }
    if (worker > 0) (void)kill(-worker, SIGKILL);
    if (channels[0] >= 0) (void)close(channels[0]);
    if (channels[1] >= 0) (void)close(channels[1]);
    o->cleaned = prepared && test_rm_rf_recursive(f.parent) == 0;
}

static int test_ic_competing_fungible_proof_workers(void)
{
    int failures = 0;
    TEST("proof step: independent worker owns one claim; loser retries terminal verdict") {
        struct ic_competing_proof_observation o = {0};
        ic_competing_proof_case(&o);
        ASSERT(o.ready);
        ASSERT_EQ(o.attempts_during, 1);
        ASSERT_EQ(o.loser_result, 0);
        ASSERT_EQ(o.loser_state, ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT_STR_EQ(o.loser_detail, "proof_execution_busy");
        ASSERT(o.released && o.owner_reaped);
        ASSERT(WIFEXITED(o.owner_status));
        ASSERT_EQ(WEXITSTATUS(o.owner_status), 0);
        ASSERT_EQ(o.retry_result, 1);
        ASSERT_EQ(o.retry_state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT_EQ(o.attempts_after, 1);
        ASSERT(o.failure_persisted && o.watcher_unowned && o.cleaned);
        PASS();
    } _test_next:;
    return failures;
}

/* Hard death of the guard-owning worker itself: the requester stays alive
 * while the forked worker named by the published pair lease takes SIGKILL at
 * its first blocked source check — after claim, with both guards owned and
 * the request already consumed into the attempt. An unrelated older pair
 * sits in the same queue the whole time. Every post-condition is observed
 * into the struct, then asserted one invariant per line; the driver always
 * reaches its kill backstop and fixture cleanup, whatever fails. */
struct ic_worker_death_observation {
    bool ready, guard_busy_during, landing_held_during;
    bool lease_read, lease_pid_alive;
    long long worker_pid;
    char token[192];
    bool kill_sent, requester_reaped;
    int requester_exit;
    int guard_after;
    bool landing_free_after, worker_gone, lease_intact;
    bool attempt_request_preserved;
    int killed_state;
    bool receipt_absent, retry_refused;
    char retry_detail[128];
    bool unrelated_intact, requeued;
    int requeued_state;
    int held_consumer;
    char held_why[64];
    int first_drain, killed_settled;
    bool killed_receipt_absent;
    int second_drain;
    bool unrelated_failed, leases_empty, attempt_request_preserved_end;
    int queue_empty;
    bool retry_admitted;
    int retry_admitted_state, final_drain, final_state;
    bool cleaned;
};

struct ic_worker_death_ctx {
    struct ic_landing_proof_fixture f;
    char other_request[4096], other_failure[4096], receipt[4096];
    char dead_request[4096];
    int channels[2];
    pid_t requester;
};

/* Oldest admissible clocks: queue consumers always prefer pair A, so this
 * unrelated request is never claimed until pair A has settled. */
static const char ic_worker_other_body[] =
    "zcl.dev_proof_request.v1\n"
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    "2222222222222222222222222222222222222222\n1\n1\n";
static const char ic_worker_other_leaf[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-"
    "2222222222222222222222222222222222222222";

static bool ic_worker_lease_read(const char *root, char token[192],
                                 long long *pid_out)
{
    char path[4096], text[384];
    if (snprintf(path, sizeof(path),
                 "%s/.cache/zcl-dev-proof/leases/"
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-"
                 "1111111111111111111111111111111111111111.lease",
                 root) >= (int)sizeof(path))
        return false;
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t size = fread(text, 1, sizeof(text) - 1, file);
    bool ok = !ferror(file);
    if (fclose(file) != 0) ok = false;
    if (!ok || size == 0) return false;
    text[size] = 0;
    long long pid = 0, started = 0;
    if (sscanf(text, "%191s %lld %lld", token, &pid, &started) != 3 ||
        pid <= 1 || started <= 0)
        return false;
    *pid_out = pid;
    return true;
}

static bool ic_worker_death_setup(struct ic_worker_death_ctx *c)
{
    c->channels[0] = -1;
    c->channels[1] = -1;
    c->requester = -1;
    if (!ic_landing_proof_prepare(&c->f, "worker-hard-death")) return false;
    char other_rel[4096];
    snprintf(other_rel, sizeof(other_rel),
             ".cache/zcl-dev-proof/requests/%s.request",
             ic_worker_other_leaf);
    snprintf(c->other_request, sizeof(c->other_request), "%s/%s",
             c->f.root, other_rel);
    snprintf(c->other_failure, sizeof(c->other_failure),
             "%s/.cache/zcl-dev-proof/%s.failed", c->f.root,
             ic_worker_other_leaf);
    snprintf(c->receipt, sizeof(c->receipt),
             "%s/.cache/zcl-dev-proof/receipts/"
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-"
             "1111111111111111111111111111111111111111.receipt", c->f.root);
    char path[8192];
    if (!ic_proof_private_write(c->f.root, other_rel,
                                ic_worker_other_body) ||
        !ic_landing_blocking_git(c->f.root, c->channels, path))
        return false;
    c->requester = ic_foreground_requester(c->f.root, path, c->channels,
                                           false);
    return c->requester >= 0;
}

static void ic_worker_death_kill(struct ic_worker_death_ctx *c,
                                 struct ic_worker_death_observation *o)
{
    struct pollfd ready = {.fd = c->channels[0], .events = POLLIN};
    o->ready = poll(&ready, 1, 10000) == 1 && (ready.revents & POLLIN) != 0;
    o->guard_busy_during = ic_foreground_guard(c->f.root) == 0;
    o->landing_held_during = ic_foreground_landing_locked(c->f.step);
    o->lease_read = ic_worker_lease_read(c->f.root, o->token, &o->worker_pid);
    o->lease_pid_alive = o->lease_read && o->worker_pid > 1 &&
        o->worker_pid != (long long)c->requester &&
        kill((pid_t)o->worker_pid, 0) == 0;
    if (o->ready && o->lease_pid_alive)
        o->kill_sent = kill((pid_t)o->worker_pid, SIGKILL) == 0;
     TEST_DISCARD(write(c->channels[1], "done\n", 5));
    int status = 0;
    o->requester_reaped = ic_foreground_reap(c->requester, &status);
    o->requester_exit = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    (void)kill(-c->requester, SIGKILL);
}

static void ic_worker_death_observe(struct ic_worker_death_ctx *c,
                                    struct ic_worker_death_observation *o)
{
    static const char local[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char base[] = "1111111111111111111111111111111111111111";
    o->guard_after = ic_foreground_guard(c->f.root);
    o->landing_free_after = !ic_foreground_landing_locked(c->f.step);
    o->worker_gone = o->lease_read &&
        kill((pid_t)o->worker_pid, 0) != 0 && errno == ESRCH;
    char token_after[192] = {0};
    long long pid_after = 0;
    o->lease_intact = o->lease_read &&
        ic_worker_lease_read(c->f.root, token_after, &pid_after) &&
        strcmp(token_after, o->token) == 0 && pid_after == o->worker_pid;
    snprintf(c->dead_request, sizeof(c->dead_request),
             "%s/.cache/zcl-dev-proof/attempts/%s/request",
             c->f.root, o->token);
    o->attempt_request_preserved = o->lease_intact &&
        ic_bytes_equal(c->dead_request, c->f.request_bytes,
                       c->f.request_size);
    struct zcl_dev_proof_status st;
    memset(&st, 0, sizeof(st));
    o->killed_state = zcl_dev_proof_status_read(c->f.root, local, base, &st)
        ? (int)st.state : -1;
    o->receipt_absent = access(c->receipt, F_OK) != 0;
    memset(&st, 0, sizeof(st));
    o->retry_refused = !zcl_dev_proof_retry(c->f.root, local, base, &st);
    snprintf(o->retry_detail, sizeof(o->retry_detail), "%s", st.detail);
    o->unrelated_intact = ic_bytes_equal(c->other_request,
        (const uint8_t *)ic_worker_other_body,
        sizeof(ic_worker_other_body) - 1);
}

static void ic_worker_death_recover(struct ic_worker_death_ctx *c,
                                    struct ic_worker_death_observation *o)
{
    static const char local[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static const char base[] = "1111111111111111111111111111111111111111";
    struct zcl_dev_proof_status st;
    memset(&st, 0, sizeof(st));
    o->requeued = zcl_dev_proof_ensure(c->f.root, local, base, &st);
    o->requeued_state = (int)st.state;
    int guard = -1;
    char why[256] = {0};
    bool held = zcl_dev_proof_execution_acquire(c->f.root, &guard, why,
                                                sizeof(why)) == 1;
    why[0] = 0;
    o->held_consumer = held
        ? zcl_dev_proof_queue_run_next(c->f.root, why, sizeof(why)) : -1;
    snprintf(o->held_why, sizeof(o->held_why), "%s", why);
    if (held) zcl_dev_proof_execution_release(guard);
    why[0] = 0;
    o->first_drain = zcl_dev_proof_queue_run_next(c->f.root, why,
                                                  sizeof(why));
    memset(&st, 0, sizeof(st));
    o->killed_settled = zcl_dev_proof_status_read(c->f.root, local, base,
                                                  &st)
        ? (int)st.state : -1;
    o->killed_receipt_absent = access(c->receipt, F_OK) != 0;
    o->second_drain = zcl_dev_proof_queue_run_next(c->f.root, why,
                                                   sizeof(why));
    o->unrelated_failed = access(c->other_failure, F_OK) == 0;
    o->queue_empty = zcl_dev_proof_queue_run_next(c->f.root, why,
                                                  sizeof(why));
    o->leases_empty = ic_landing_state_empty(c->f.root, "leases");
    o->attempt_request_preserved_end =
        ic_bytes_equal(c->dead_request, c->f.request_bytes,
                       c->f.request_size);
    memset(&st, 0, sizeof(st));
    o->retry_admitted = zcl_dev_proof_retry(c->f.root, local, base, &st);
    o->retry_admitted_state = (int)st.state;
    o->final_drain = zcl_dev_proof_queue_run_next(c->f.root, why,
                                                  sizeof(why));
    memset(&st, 0, sizeof(st));
    o->final_state = zcl_dev_proof_status_read(c->f.root, local, base, &st)
        ? (int)st.state : -1;
}

static void ic_worker_hard_death(struct ic_worker_death_observation *o)
{
    struct ic_worker_death_ctx c;
    memset(&c, 0, sizeof(c));
    bool live = ic_worker_death_setup(&c);
    if (live) {
        ic_worker_death_kill(&c, o);
        ic_worker_death_observe(&c, o);
        ic_worker_death_recover(&c, o);
    }
    if (c.requester >= 0) (void)kill(-c.requester, SIGKILL);
    if (c.channels[0] >= 0) (void)close(c.channels[0]);
    if (c.channels[1] >= 0) (void)close(c.channels[1]);
    o->cleaned = live && test_rm_rf_recursive(c.f.parent) == 0;
}

static int test_ic_worker_hard_death_containment(void)
{
    int failures = 0;
    TEST("proof step: worker SIGKILL frees guards, preserves evidence, admits no completion") {
        struct ic_worker_death_observation o = {0};
        ic_worker_hard_death(&o);
        ASSERT(o.ready);
        ASSERT(o.guard_busy_during);
        ASSERT(o.landing_held_during);
        ASSERT(o.lease_read);
        ASSERT(o.lease_pid_alive);
        ASSERT(o.kill_sent);
        ASSERT(o.requester_reaped);
        ASSERT_EQ(o.requester_exit, 3);
        ASSERT_EQ(o.guard_after, 1);
        ASSERT(o.landing_free_after);
        ASSERT(o.worker_gone);
        ASSERT(o.lease_intact);
        ASSERT(o.attempt_request_preserved);
        ASSERT_EQ(o.killed_state, ZCL_DEV_PROOF_STATE_MISSING);
        ASSERT(o.receipt_absent);
        ASSERT(o.retry_refused);
        ASSERT_STR_EQ(o.retry_detail, "proof_retry_requires_settled_failure");
        ASSERT(o.unrelated_intact);
        ASSERT(o.requeued);
        ASSERT_EQ(o.requeued_state, ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT_EQ(o.held_consumer, 0);
        ASSERT_STR_EQ(o.held_why, "proof_execution_busy");
        ASSERT_EQ(o.first_drain, 1);
        ASSERT_EQ(o.killed_settled, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(o.killed_receipt_absent);
        ASSERT_EQ(o.second_drain, 1);
        ASSERT(o.unrelated_failed);
        ASSERT_EQ(o.queue_empty, 0);
        ASSERT(o.leases_empty);
        ASSERT(o.attempt_request_preserved_end);
        ASSERT(o.retry_admitted);
        ASSERT_EQ(o.retry_admitted_state, ZCL_DEV_PROOF_STATE_RUNNING);
        ASSERT_EQ(o.final_drain, 1);
        ASSERT_EQ(o.final_state, ZCL_DEV_PROOF_STATE_FAILED);
        ASSERT(o.cleaned);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_ic_foreground_proof_command(void)
{
    int failures = 0;
    TEST("proof step: exact foreground execution is discoverable without a watcher") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "dev.proof.step", NULL);
        ASSERT(spec != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── harness-file routing (agent_impact_harness.h) ──────────────────────
 *
 * The shared rule table above (agent_impact_rules.def) only fires on a
 * compiled-source dependency edge or a hand-written glob; a file under
 * tests/harness/src/ is never #included by anything, so it earns neither.
 * These cover the three structural conventions agent_impact_harness.c
 * resolves instead of a fourth per-file rule row: test_<group>.c naming,
 * the Windows-acceptance sources table (including a helper two rows
 * share), a string-literal name reference, and the genuine no-owner
 * case that must stay unmatched rather than guess. */

static int ic_landing_production_route(void)
{
    int failures = 0;
    TEST("landing production-only impact retains its UTF-8 regression group") {
        const char *files[] = { "tools/command/native_dev_land.c" };
        struct agent_impact_acc impact = {0};
        ASSERT(agent_impact_apply_shared_rules(files[0], &impact));
        ASSERT(!impact.groups_lost);
        ASSERT(ic_acc_has_group(&impact, "dev_land"));
        ASSERT(ic_acc_has_group(&impact, "make_lint_gates"));
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));
        ASSERT(ic_planned(&plan, "dev_land"));
        ASSERT(ic_planned(&plan, "make_lint_gates"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_harness_test_group_naming(void)
{
    int failures = ic_landing_production_route();
    TEST("harness routing: test_<group>.c resolves from the catalog, not a "
         "listed AGENT_IMPACT_RULE row") {
        char group[ZCL_AGENT_IMPACT_GROUP_MAX];
        ASSERT(agent_impact_harness_test_group_name(
            "tests/harness/src/test_dev_land.c", group));
        ASSERT_STR_EQ(group, "dev_land");

        struct zcl_command_reply reply;
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path",
                                "tests/harness/src/test_dev_land.c"));
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.tests",
        };
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&request, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")), "dev_land");
        ASSERT(json_get_bool(json_get(&reply.data, "matched")));
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_harness_windows_acceptance_table(void)
{
    int failures = 0;
    TEST("harness routing: a Windows-acceptance SOURCES row is read from "
         "the table — including a helper file two rows share") {
        static const char synthetic_table[] =
            "ZCL_WINDOWS_ACCEPTANCE_alpha_SOURCES := \\\n"
            "\ttests/harness/src/alpha_windows_acceptance.c \\\n"
            "\ttests/harness/src/shared_helper.c\n"
            "ZCL_WINDOWS_ACCEPTANCE_beta_SOURCES := \\\n"
            "\ttests/harness/src/beta_windows_acceptance.c \\\n"
            "\ttests/harness/src/shared_helper.c\n";
        ASSERT(agent_impact_windows_acceptance_table_lists(
            synthetic_table, "tests/harness/src/alpha_windows_acceptance.c"));
        ASSERT(agent_impact_windows_acceptance_table_lists(
            synthetic_table, "tests/harness/src/beta_windows_acceptance.c"));
        /* the shared helper is linked into BOTH rows. */
        ASSERT(agent_impact_windows_acceptance_table_lists(
            synthetic_table, "tests/harness/src/shared_helper.c"));
        /* a file present nowhere in the table is not a false positive. */
        ASSERT(!agent_impact_windows_acceptance_table_lists(
            synthetic_table, "tests/harness/src/unrelated.c"));

        /* the real table: process_group_exec_windows_acceptance.c carries
         * no per-file AGENT_IMPACT_RULE row (unlike most of its acceptance
         * siblings), yet code.tests now matches it via this table alone. */
        struct zcl_command_reply reply;
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path",
            "tests/harness/src/process_group_exec_windows_acceptance.c"));
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.tests",
        };
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&request, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")),
                     "make_lint_gates");
        ASSERT(json_get_bool(json_get(&reply.data, "matched")));
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_harness_name_reference_secondary_candidate(void)
{
    int failures = 0;
    TEST("harness routing: a string-literal reference to a tools/ source "
         "file adds its referencer's own group as a secondary candidate") {
        ASSERT(agent_impact_string_literal_contains(
            "ASSERT(strstr(buf, \"zcl-rpc\") != NULL);\n", "zcl-rpc"));
        ASSERT(agent_impact_string_literal_contains(
            "fprintf(stderr, \"blocked \\\"binary_missing_zcl_rpc\\\"\");\n",
            "zcl_rpc"));
        /* an identifier or comment occurrence outside any string literal
         * never counts — this is a name-REFERENCE signal, not a grep. */
        ASSERT(!agent_impact_string_literal_contains(
            "/* zcl-rpc is mentioned only here, in a comment */\n"
            "int zcl_rpc_unrelated(void);\n", "zcl-rpc"));

        struct zcl_command_reply reply;
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path", "tools/zcl-rpc.c"));
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.tests",
        };
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&request, &reply);
        const struct json_value *groups = json_get(&reply.data, "test_groups");
        ASSERT(groups && groups->type == JSON_ARR);
        bool saw_no_hardcoded_home = false, saw_replay_canary = false;
        for (size_t i = 0; i < groups->num_children; i++) {
            const char *g = json_get_str(&groups->children[i]);
            if (g && strcmp(g, "no_hardcoded_home") == 0)
                saw_no_hardcoded_home = true;
            if (g && strcmp(g, "replay_canary_verdict") == 0)
                saw_replay_canary = true;
        }
        ASSERT(saw_no_hardcoded_home);
        ASSERT(saw_replay_canary);
        /* a secondary candidate never displaces the structural route. */
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")),
                     "make_lint_gates");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_name_reference_single_word_stem_is_bounded(void)
{
    int failures = 0;
    TEST("harness routing: a single-word basename (no '-' or '_') only "
         "counts a whole-token, full-path match — never an unbounded "
         "substring of an unrelated identifier or the wrong extension") {
        /* Synthetic needle/text pairs below (never a real repo path) so this
         * test's own source cannot become a live self-match for a real
         * query — see the split-literal note on the E2E path below. "gad"
         * stands in for a query stem like "main": a substring of the
         * unrelated word "domain" the same way "main" is a substring of
         * "domain". An unbounded scan would wrongly treat the identifier
         * "domain_gad" as a reference to some file named gad.c; the bounded
         * form requires the query's own repo-relative path as a whole
         * token, so this never matches at all. */
        ASSERT(!agent_impact_string_literal_contains_whole_token(
            "\"domain_gad_thing\"\n", "tools/soak/gad.c"));
        /* the query's own full path, present verbatim and bounded by '/'
         * on the left and the end of the literal on the right, matches. */
        ASSERT(agent_impact_string_literal_contains_whole_token(
            "\"a fixture lives at tools/soak/gad.c today\"\n",
            "tools/soak/gad.c"));
        /* a different extension must not count as the same file: the
         * character right after the ".c" match is an identifier char. */
        ASSERT(!agent_impact_string_literal_contains_whole_token(
            "\"see tools/soak/gad.cpp for the C++ port\"\n",
            "tools/soak/gad.c"));

        /* Use a single-word source basename with no explicit product-group
         * rule. The soak runner has its own declared groups. Split the path
         * so this test does not create its own source match. */
        struct zcl_command_reply reply;
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path", "tools/lint/lintc/" "main.c"));
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.tests",
        };
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&request, &reply);
        const struct json_value *groups = json_get(&reply.data, "test_groups");
        ASSERT(groups && groups->type == JSON_ARR && groups->num_children == 1);
        ASSERT_STR_EQ(json_get_str(&groups->children[0]), "make_lint_gates");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")),
                     "make_lint_gates");
        zcl_command_reply_free(&reply);

        /* A stem with '_' matches as a substring, so a lintc gate named in
         * another gate's self-check must stay split inside the stem: an
         * edit of it routes to the lint gates, never to the key gate's
         * engine groups. */
        json_free(&input);
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path",
                                "tools/lint/lintc/gate_" "ratchet_ports.c"));
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&request, &reply);
        groups = json_get(&reply.data, "test_groups");
        ASSERT(groups && groups->type == JSON_ARR && groups->num_children >= 1);
        for (size_t i = 0; i < groups->num_children; i++)
            ASSERT(strcmp(json_get_str(&groups->children[i]), "engine") != 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* Runs `code tests <path>` and reports whether test_groups holds `group`;
 * *count gets the number of listed groups. */
static bool ic_code_tests_has_group(const char *path, const char *group,
                                    size_t *count)
{
    struct zcl_command_reply reply;
    struct json_value input;
    json_init(&input); json_set_object(&input);
    (void)json_push_kv_str(&input, "path", path);
    struct zcl_command_request request = {
        .input = &input, .view = "normal", .invoked_name = "code.tests",
    };
    zcl_command_reply_init(&reply, "zcl.code_tests.v1");
    zcl_native_handle_code_tests(&request, &reply);
    const struct json_value *groups = json_get(&reply.data, "test_groups");
    bool seen = false;
    if (count) *count = groups ? groups->num_children : 0;
    for (size_t i = 0; groups && i < groups->num_children; i++) {
        const char *g = json_get_str(&groups->children[i]);
        if (g && group && strcmp(g, group) == 0)
            seen = true;
    }
    zcl_command_reply_free(&reply);
    json_free(&input);
    return seen;
}

static int ic_route_group_index(const struct agent_impact_acc *acc, const char *name)
{
    for (size_t i = 0; i < acc->groups_len; i++)
        if (strcmp(acc->groups[i], name) == 0)
            return (int)i;
    return -1;
}

static void ic_catalog_route_diagnostic(const char *route,
                                        const struct agent_impact_acc *acc,
                                        const struct zcl_command_reply *reply)
{
    printf("[catalog route=%s retained=%zu lost=%d positions=%d,%d,%d "
           "public status=%d listed=%zu retained=%lld lost=%d truncated=%d] ",
           route ? route : "(null)", acc->groups_len, acc->groups_lost,
           ic_route_group_index(acc, "code_ontology"),
           ic_route_group_index(acc, "dev_app_scaffold"),
           ic_route_group_index(acc, "dev_land"), (int)reply->status,
           json_size(json_get(&reply->data, "test_groups")),
           (long long)json_get_int(json_get(&reply->data, "test_groups_retained_count")),
           json_get_bool(json_get(&reply->data, "test_groups_lost")),
           json_get_bool(json_get(&reply->data, "test_groups_truncated")));
}

static bool ic_catalog_prefix(const struct agent_impact_acc *acc,
                              const struct json_value *groups)
{
    if (!groups || groups->type != JSON_ARR || json_size(groups) != 12)
        return false;
    for (size_t i = 0; i < 12; i++) {
        const char *name = json_get_str(json_at(groups, i));
        if (!name || strcmp(name, acc->groups[i]) != 0) {
            printf("[catalog prefix index=%zu actual=%s expected=%s] ", i,
                   name ? name : "(null)", acc->groups[i]);
            return false;
        }
    }
    return true;
}

static bool ic_catalog_metadata(const struct agent_impact_acc *acc,
                                const struct zcl_command_reply *reply)
{
    const struct json_value *count = json_get(&reply->data, "test_groups_retained_count");
    const struct json_value *lost = json_get(&reply->data, "test_groups_lost");
    const struct json_value *truncated = json_get(&reply->data, "test_groups_truncated");
    return reply->status == ZCL_COMMAND_STATUS_PASSED && count && count->type == JSON_INT &&
           json_get_int(count) == (int64_t)acc->groups_len && lost && lost->type == JSON_BOOL &&
           !json_get_bool(lost) && truncated && truncated->type == JSON_BOOL &&
           json_get_bool(truncated) && json_write(&reply->data, NULL, 0) <= ZCL_COMMAND_RESULT_BUDGET;
}

static bool ic_catalog_projection(void)
{
    const char *path = "tools/dev/test_group_" "catalog.def";
    struct agent_impact_acc acc = {0};
    bool consensus = false;
    const char *route = zcl_native_code_route_for_path(path, &acc, &consensus);
    int co = ic_route_group_index(&acc, "code_ontology");
    int da = ic_route_group_index(&acc, "dev_app_scaffold");
    int dl = ic_route_group_index(&acc, "dev_land");
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    (void)json_push_kv_str(&input, "path", path);
    struct zcl_command_request request = { .input = &input };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.code_tests.v1");
    zcl_native_handle_code_tests(&request, &reply);
    bool ok = route && !acc.groups_lost && acc.groups_len > 12 && co >= 0 &&
              da > co && dl > da && ic_catalog_metadata(&acc, &reply) &&
              ic_catalog_prefix(&acc, json_get(&reply.data, "test_groups"));
    if (!ok)
        ic_catalog_route_diagnostic(route, &acc, &reply);
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int test_ic_data_file_routes_to_reading_test_group(void)
{
    int failures = 0;
    TEST("code tests: a fixture/data file routes to the test group whose "
         "source names it, directory macro joined to the file name included") {
        size_t n = 0;
        /* dev_shadow_select joins a directory macro to "/weights.tsv" and
         * asserts the row order. Paths are split so this file is no
         * referrer of them. */
        ASSERT(ic_code_tests_has_group(
            "tools/dev/fixtures/shadow_select/" "weights.tsv",
            "dev_shadow_select", &n));
        ASSERT(ic_code_tests_has_group(
            "tools/dev/fixtures/shadow_select/" "corpus.tsv",
            "dev_shadow_select", &n));
        /* Check ordering in the full route and the capped public projection. */
        ASSERT(ic_catalog_projection());
        /* a data path no test names adds no group beyond the lint floor
         * (pieces split so this file is no referrer of it). */
        ASSERT(!ic_code_tests_has_group(
            "tools/dev/fixtures/shadow_" "select/zz_unread_" "fixture.tsv",
            "dev_shadow_select", &n));
        ASSERT(n <= 1);
        /* a bare "%s/weights.tsv" temp-dir join elsewhere is no evidence
         * for an unrelated directory's weights.tsv. */
        ASSERT(!ic_code_tests_has_group(
            "docs/unrel" "ated_dir/" "weights.tsv", "test_group_selector", &n));
        ASSERT(n <= 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_harness_no_owner_stays_unmatched(void)
{
    int failures = 0;
    TEST("harness routing: a harness file with no test_<group> name, no "
         "acceptance-table row, and no shared rule stays matched:false — "
         "never a guess") {
        char group[ZCL_AGENT_IMPACT_GROUP_MAX];
        ASSERT(!agent_impact_harness_test_group_name(
            "tests/harness/src/not_a_registered_group_at_all.c", group));

        struct zcl_command_reply reply;
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path",
            "tests/harness/src/not_a_registered_group_at_all.c"));
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.tests",
        };
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&request, &reply);
        ASSERT(!json_get_bool(json_get(&reply.data, "matched")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")),
                     "make_lint_gates");
        const struct json_value *groups = json_get(&reply.data, "test_groups");
        ASSERT(groups && groups->type == JSON_ARR && groups->num_children == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* ── T4b2: the INCLUDE dimension's capacity bound is capacity too ──────
 *
 * codeindex_reverse_includes() says "closure-truncated" for two different
 * facts: the dependent set outgrew the plan's cap, or the include graph cannot
 * support a narrow answer at all (a stale, dangling, or incomplete depfile).
 * Only the first is the index answering "too much to list", and it must widen
 * exactly as the SEMANTIC bound does. The second is missing evidence and must
 * keep refusing, including when both happen at once. */

/* Defined in tools/dev/devloop_plan.c under ZCL_TESTING. */
extern size_t zcl_devloop_test_closure_file_ceiling;

#define IC_FIX_INCCAP ic_fix_inccap()
#define IC_INCCAP_DEF "engine/composition/zcode_package_registry.def"
#define IC_MISSING_QUERY "core/modules/net/include/net/net.h"
#define IC_MISSING_QUERY_CAUSE \
    "query_input_regular_file_unverified " IC_MISSING_QUERY
#define IC_GONE_CAUSE \
    "prereq_not_regular build/obj/download.d -> " \
    "core/modules/net/include/net/ic_gone.h"

/* A registry both leaves were compiled against. `unsafe` adds a prerequisite
 * the checkout does not hold, which makes the index refuse every narrow
 * include answer for this tree. */
static bool ic_write_include_fanout(const char *root, bool unsafe)
{
    char rm[4096];
    (void)snprintf(rm, sizeof(rm), "rm -rf %s", root);
 TEST_DISCARD(system(rm));
    return ic_write_call_pair(root) &&
           ic_write(root, IC_INCCAP_DEF, "/* registry fixture */\n"
                                         "IC_ROW(alpha, 1)\n") &&
           ic_write(root, "build/obj/tor_integration.d",
                    "build/obj/tor_integration.o: "
                    "core/modules/net/src/tor_integration.c "
                    "core/modules/net/include/net/clp.h " IC_INCCAP_DEF
                    "\n") &&
           ic_write(root, "build/obj/download.d",
                    unsafe ? "build/obj/download.o: "
                             "core/modules/net/src/download.c "
                             "core/modules/net/include/net/clp.h "
                             IC_INCCAP_DEF " "
                             "core/modules/net/include/net/ic_gone.h\n"
                           : "build/obj/download.o: "
                             "core/modules/net/src/download.c "
                             "core/modules/net/include/net/clp.h "
                             IC_INCCAP_DEF "\n");
}

static bool ic_include_plan(size_t ceiling, struct zcl_devloop_plan *plan)
{
    const char *files[] = { IC_INCCAP_DEF };
    zcl_devloop_test_closure_file_ceiling = ceiling;
    bool built = zcl_devloop_plan_files(files, 1, plan) &&
                 zcl_devloop_plan_add_closure(IC_FIX_INCCAP, files, 1, plan);
    zcl_devloop_test_closure_file_ceiling = 0;
    return built;
}

static int test_ic_deleted_input_closes_current_graph(void)
{
    int failures = 0;
    TEST("proof changed set: real deletion closes current graph and widens") {
        ASSERT(ic_changed_fixture_build());
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, false));
        struct zcl_dev_proof_changed_set set = {0};
        char why[256] = {0};
        const struct ic_structural_case removed = {
            "add_known.sha", "del_known.sha", "del_known", IC_MISSING_QUERY, 1
        };
        ASSERT(ic_structural_capture(&removed, &set,
                                     why, sizeof why));
        static struct zcl_devloop_plan plan;
        const char *reason = "";
        bool admitted = zcl_dev_proof_test_changed_set_close(
            IC_FIX_INCCAP, &set, &plan, &reason);
        printf("invariant=deleted_input_current_graph admitted=%d reason=%s\n",
               admitted, reason);
        ASSERT(admitted);
        ASSERT(plan.closure_universal);
        ASSERT(set.current_files && set.current_count == 0);
        ASSERT(set.count == 1 && strcmp(set.files[0], IC_MISSING_QUERY) == 0);
        /* Missing path without authenticated D metadata still refuses. */
        struct zcl_dev_proof_changed_set unknown = {
            .files = set.files, .count = set.count
        };
        ASSERT(!zcl_dev_proof_test_changed_set_close(
            IC_FIX_INCCAP, &unknown, &plan, &reason));
        ASSERT_STR_EQ(reason, "closure-truncated");
        ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].cause,
                      IC_MISSING_QUERY_CAUSE);
        /* A real deletion cannot hide a dangling current prerequisite. */
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, true));
        ASSERT(!zcl_dev_proof_test_changed_set_close(
            IC_FIX_INCCAP, &set, &plan, &reason));
        ASSERT_STR_EQ(reason, "closure-truncated");
        ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].cause, IC_GONE_CAUSE);
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, false));
        ASSERT(ic_unlink_in(IC_FIX_INCCAP, "build/obj/download.d") == 0);
        ASSERT(ic_unlink_in(IC_FIX_INCCAP, "build/obj/tor_integration.d") == 0);
        ASSERT(!zcl_dev_proof_test_changed_set_close(
            IC_FIX_INCCAP, &set, &plan, &reason));
        ASSERT_STR_EQ(reason, "no-include-graph");
        zcl_dev_proof_changed_set_release(&set);
        ASSERT(set.current_files == NULL && set.current_count == 0);
        /* Git --no-renames supplies D+A; the added current input is queried. */
        const struct ic_structural_case moved = {
            "rename_base.sha", "rename_known.sha", "rename_known",
            IC_MISSING_QUERY, 2
        };
        ASSERT(ic_structural_capture(&moved, &set, why, sizeof why));
        ASSERT(set.count == 2 && set.structural_count == 2);
        ASSERT(set.current_count == 1);
        ASSERT_STR_EQ(set.current_files[0], "core/modules/net/include/net/clp.h");
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, false));
        ASSERT(zcl_dev_proof_test_changed_set_close(
            IC_FIX_INCCAP, &set, &plan, &reason));
        ASSERT(plan.closure_universal);
        zcl_dev_proof_changed_set_release(&set);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_include_capacity_runs_everything(void)
{
    int failures = 0;
    static char ic_fixture_saved[4096];
    bool ic_fixture_was_set =
        ic_host_fixture_save(ic_fixture_saved, sizeof(ic_fixture_saved));
    TEST("impact composition: an include capacity bound runs the whole catalog") {
        static struct zcl_devloop_plan plan;
        const char *why = "unset";

        /* Control: the same trustworthy graph under the production cap is an
         * exact, complete answer that names both dependents. */
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, false));
        ASSERT(ic_include_plan(0, &plan));
        ASSERT(plan.path_groups_len > 0);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_SEMANTIC].status ==
               ZCL_DEVLOOP_DIM_NOT_APPLICABLE);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(strcmp(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].reason, "") == 0);
        ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].cause, "");
        ASSERT(!plan.closure_universal);
        ASSERT(ic_planned(&plan, "download"));
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));

        /* An absent changed input was never a prerequisite in this trusted
         * graph. It must refuse with the query's actual cause, not capacity. */
        {
            const char *missing[] = { IC_MISSING_QUERY };
            char refusal[256];
            static char body[16384];
            ASSERT(zcl_devloop_plan_files(missing, 1, &plan));
            ASSERT(zcl_devloop_plan_add_closure(IC_FIX_INCCAP, missing, 1,
                                                &plan));
            ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
                   ZCL_DEVLOOP_DIM_INCOMPLETE);
            ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].cause,
                          IC_MISSING_QUERY_CAUSE);
            ASSERT(zcl_devloop_plan_refusal_text(&plan, refusal,
                                                 sizeof refusal) > 0);
            ASSERT_STR_EQ(refusal,
                          "closure-truncated: " IC_MISSING_QUERY_CAUSE);
            ASSERT(zcl_devloop_plan_json_render(&plan, missing, 1, body,
                                                sizeof body) > 0);
            ASSERT(strstr(body, "\"cause\":\"" IC_MISSING_QUERY_CAUSE
                                "\"") != NULL);
        }

        /* A single dependent makes the group-cap trigger unambiguous. */
        ASSERT(ic_unlink_in(IC_FIX_INCCAP, "build/obj/tor_integration.d") == 0);
        zcl_devloop_test_plan_group_cap = 1;
        bool group_built = ic_include_plan(0, &plan);
        zcl_devloop_test_plan_group_cap = 0;
        ASSERT(group_built);
        ASSERT(plan.closure_universal);
        ASSERT_STR_EQ(plan.capacity_origin, "include");
        ASSERT_STR_EQ(plan.capacity_cause, "group-cap");
        ASSERT_STR_EQ(plan.capacity_input, IC_INCCAP_DEF);
        ASSERT_STR_EQ(plan.capacity_node, "core/modules/net/src/download.c");
        ASSERT(ic_capacity_json_is(&plan, "include", "group-cap", IC_INCCAP_DEF,
                                   "core/modules/net/src/download.c"));
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, false));

        /* (a) two dependents, room for one: capacity. The dimension answers
         * with the universal closure and the plan is admissible proof. */
        ASSERT(ic_include_plan(1, &plan));
        ASSERT(plan.closure_universal);
        ASSERT_STR_EQ(plan.capacity_origin, "include");
        ASSERT_STR_EQ(plan.capacity_cause, "file-cap");
        ASSERT_STR_EQ(plan.capacity_input, IC_INCCAP_DEF);
        ASSERT(!plan.closure_truncated);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT(strcmp(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].reason,
                      "closure-universal") == 0);
        why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(strcmp(why, "") == 0);

        /* ... and the proof runner turns it into every registered group. */
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        memset(selector, 0, sizeof(selector));
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        ASSERT(zcl_dev_proof_test_build_test_selector(
                   &plan, IC_FIX_HOST_FULL, selector, sizeof(selector),
                   &selected, gated, sizeof(gated)));
        ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
        ASSERT(ic_selector_is_universal(selector, selected,
                                        !ic_fuzz_host_ready() + (ic_guest_host_missing() + ic_display_apps_missing())));
        ASSERT((gated[0] == '\0') == (ic_fuzz_host_ready() && (ic_guest_host_missing() + ic_display_apps_missing()) == 0));
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++)
            ASSERT(zcl_test_group_is_umbrella(zcl_test_group_catalog_at(i)) ||
                   (!ic_fuzz_host_ready() &&
                    strcmp(zcl_test_group_catalog_at(i),
                           "test_semantic_facts_fuzz") == 0) ||
                   ic_guest_group_absent(zcl_test_group_catalog_at(i)) ||
                   ic_selector_has(selector, zcl_test_group_catalog_at(i)));

        /* Reclosing the same plan under the normal cap replaces the old
         * include result and must not retain its former capacity trigger. */
        const char *again[] = { IC_INCCAP_DEF };
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_INCCAP, again, 1, &plan));
        ASSERT(!plan.closure_universal && plan.capacity_origin == NULL);

        /* (b) an untrusted graph is missing evidence: it refuses. */
        ASSERT(ic_write_include_fanout(IC_FIX_INCCAP, true));
        ASSERT(ic_include_plan(0, &plan));
        ASSERT(!plan.closure_universal);
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].status ==
               ZCL_DEVLOOP_DIM_INCOMPLETE);
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(strcmp(why, "closure-truncated") == 0);
        /* ... and names the rule and file that made the graph unsafe: in the
         * plan, in its JSON, and in the proof's refusal line. */
        ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_INCLUDE].cause, IC_GONE_CAUSE);
        {
            char refusal[256];
            static char body[16384];
            const char *files[] = { IC_INCCAP_DEF };
            ASSERT(zcl_devloop_plan_refusal_text(&plan, refusal,
                                                 sizeof refusal) > 0);
            ASSERT_STR_EQ(refusal, "closure-truncated: " IC_GONE_CAUSE);
            ASSERT(zcl_devloop_plan_json_render(&plan, files, 1, body,
                                                sizeof body) > 0);
            ASSERT(strstr(body, "\"reason\":\"closure-truncated\","
                                "\"cause\":\"" IC_GONE_CAUSE "\"") != NULL);
        }

        /* (b2) and a capacity bound on that same untrusted graph does not
         * erase the refusal: capacity is not allowed to launder it. */
        ASSERT(ic_include_plan(1, &plan));
        ASSERT(!plan.closure_universal);
        ASSERT(plan.closure_truncated);
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(strcmp(why, "closure-truncated") == 0);

        /* (b3) no include graph at all still refuses with its own word. */
        (void)test_rm_rf_recursive(IC_FIX_INCCAP);
        ASSERT(ic_write_call_pair(IC_FIX_INCCAP));
        ASSERT(ic_write(IC_FIX_INCCAP, IC_INCCAP_DEF, "IC_ROW(alpha, 1)\n"));
        ASSERT(ic_include_plan(1, &plan));
        ASSERT(!plan.closure_universal);
        why = "unset";
        ASSERT(!zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT(strcmp(why, "no-include-graph") == 0);

        (void)test_rm_rf_recursive(IC_FIX_INCCAP);
        (void)test_rm_rf_recursive(IC_FIX_HOST_FULL);
        PASS();
    } _test_next:;
    zcl_devloop_test_closure_file_ceiling = 0;
    ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
    return failures;
}

/* A path floor naming more groups than the plan can hold is capacity, the
 * same fact as a full closure: the plan widens to the whole catalog, names
 * path-group-cap as the reason, and stays admissible proof. */
#define IC_FIX_PATHCAP IC_FIX_ROOT "/path_capacity"
#define IC_PATHCAP_MAX 1024

static int test_ic_path_group_cap_runs_everything(void)
{
    int failures = 0;
    static char ic_fixture_saved[4096];
    bool ic_fixture_was_set =
        ic_host_fixture_save(ic_fixture_saved, sizeof(ic_fixture_saved));
    TEST("impact composition: a path floor over the group cap runs the whole catalog") {
        /* A tests/harness sweep: one source per registered test group. */
        static char paths[IC_PATHCAP_MAX][ZCL_TEST_GROUP_FULL_MAX + 32];
        static const char *files[IC_PATHCAP_MAX];
        size_t n = 0;
        for (size_t i = 0; i < zcl_test_group_catalog_count() &&
                           n < IC_PATHCAP_MAX; i++) {
            const char *full = zcl_test_group_catalog_at(i);
            if (strncmp(full, "test_", 5) != 0)
                continue;
            (void)snprintf(paths[n], sizeof(paths[n]),
                           "tests/harness/src/%s.c", full);
            files[n] = paths[n];
            n++;
        }
        ASSERT(n > ZCL_DEVLOOP_MAX_PLAN_GROUPS);

        static struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, n, &plan));
        ASSERT(plan.path_groups_len == ZCL_DEVLOOP_MAX_PLAN_GROUPS);
        ASSERT(plan.path_universal);
        ASSERT(plan.closure_universal);
        ASSERT_STR_EQ(plan.capacity_origin, "path");
        ASSERT_STR_EQ(plan.capacity_cause, "group-cap");
        ASSERT(plan.dims[ZCL_DEVLOOP_DIM_OPAQUE].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_OPAQUE].reason,
                      "path-group-cap");
        ASSERT(!plan.selections_truncated);

        /* Closing the plan keeps the widening and asks no graph for groups
         * the catalog already holds. */
 TEST_DISCARD(system("rm -rf " IC_FIX_PATHCAP));
        ASSERT(ic_write_call_pair(IC_FIX_PATHCAP));
        ASSERT(ic_write_depfiles(IC_FIX_PATHCAP));
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_PATHCAP, files, n, &plan));
        ASSERT(plan.closure_universal);
        ASSERT(!plan.closure_truncated);
        ASSERT_STR_EQ(plan.dims[ZCL_DEVLOOP_DIM_OPAQUE].reason,
                      "path-group-cap");
        const char *why = "unset";
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &why));
        ASSERT_STR_EQ(why, "");
        char refusal[256];
        ASSERT(zcl_devloop_plan_refusal_text(&plan, refusal,
                                             sizeof refusal) == 0);

        /* The plan document names the widening beside the universal
         * selector, so the receipt's plan digest covers the reason. */
        static char body[ZCL_DEVLOOP_PLAN_WIRE_MAX + 1];
        ASSERT(zcl_devloop_plan_json_render(&plan, files, n, body,
                                            sizeof body) > 0);
        ASSERT(strstr(body, "\"name\":\"opaque\",\"status\":\"complete\","
                            "\"reason\":\"path-group-cap\"") != NULL);
        ASSERT(strstr(body, "\"path_universal\":true") != NULL);
        ASSERT(strstr(body, "\"execution_selector\":\"universal\"") != NULL);
        ASSERT(strstr(body, "\"proof_admissible\":true") != NULL);

        /* The proof runner turns it into every registered group. */
        static char selector[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS *
                             (ZCL_TEST_GROUP_FULL_MAX + 1)];
        char gated[PROOF_HOST_GATED_MAX];
        uint32_t selected = 0;
        memset(selector, 0, sizeof(selector));
        ASSERT(ic_host_need_full_root(IC_FIX_HOST_FULL));
        ic_host_fixture_env(true);
        ASSERT(zcl_dev_proof_test_build_test_selector(
                   &plan, IC_FIX_HOST_FULL, selector, sizeof(selector),
                   &selected, gated, sizeof(gated)));
        ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
        ASSERT(ic_selector_is_universal(selector, selected,
                                        !ic_fuzz_host_ready() + (ic_guest_host_missing() + ic_display_apps_missing())));

        /* Control: under the cap the same sweep plans exactly. */
        static struct zcl_devloop_plan small;
        ASSERT(zcl_devloop_plan_files(files, 16, &small));
        ASSERT(small.path_groups_len > 0);
        ASSERT(small.path_groups_len < ZCL_DEVLOOP_MAX_PLAN_GROUPS);
        ASSERT(!small.closure_universal);
        ASSERT(!small.path_universal);
        ASSERT(small.dims[ZCL_DEVLOOP_DIM_OPAQUE].status ==
               ZCL_DEVLOOP_DIM_COMPLETE);
        ASSERT_STR_EQ(small.dims[ZCL_DEVLOOP_DIM_OPAQUE].reason, "");
        ASSERT(zcl_devloop_plan_add_closure(IC_FIX_PATHCAP, files, 16,
                                            &small));
        ASSERT(!small.closure_universal);
        ASSERT(!small.path_universal);

 TEST_DISCARD(system("rm -rf " IC_FIX_PATHCAP));
        (void)test_rm_rf_recursive(IC_FIX_HOST_FULL);
        PASS();
    } _test_next:;
    ic_host_fixture_restore(ic_fixture_saved, ic_fixture_was_set);
    return failures;
}

#if !defined(_WIN32)
/* ── proof warm start, end to end ────────────────────────────────────────
 * The production warm start (survey, pick, seed, retime) driven against a
 * fixture checkout and pool. The seam is declared here, not in dev_proof.h. */
bool zcl_dev_proof_test_warm_start(const char *root, const char *parent,
                                   const char *generation, const char *local,
                                   const char *phases, bool authoritative,
                                   char donor[33], char reason[32],
                                   uint64_t *files_linked);

/* Objects live under a compile epoch the repository's own key tool derives
 * from flags that spell the checkout root, exactly like the real Makefile's
 * epochs. a.c includes h.h and b.c includes nothing; an object is its
 * source followed by the headers it includes, so its bytes say which
 * header it saw. Every output is staged and renamed, like the real epoch
 * publishers, so a rebuild never writes through a seeded inode. */
static const char ic_warm_makefile[] =
    "Z := 0000000000000000000000000000000000000000000000000000000000000000\n"
    "EPOCH := $(shell tools/dev/build-epoch-key.sh key $(Z) fixture-v1 "
    "'-O2 -ffile-prefix-map=$(CURDIR)=/zclassic23' no-link $(Z))\n"
    "$(if $(EPOCH),,$(error no compile epoch))\n"
    "OBJ := build/obj/epochs/$(EPOCH)\n"
    "all: $(OBJ)/a.o $(OBJ)/b.o\n"
    "$(OBJ)/%.o: %.c\n"
    "\t@mkdir -p $(OBJ)\n"
    "\t@inc=$$(sed -n 's/^#include \"\\(.*\\)\"$$/\\1/p' $<); "
    "cat $< $$inc > $@.tmp && mv -f $@.tmp $@ && "
    "printf '%s: %s %s\\n' $@ $< \"$$inc\" > $(@:.o=.d).tmp && "
    "mv -f $(@:.o=.d).tmp $(@:.o=.d)\n"
    "-include $(wildcard $(OBJ)/*.d)\n";

struct ic_warm_tree {
    char root[4096], repo[4096], pool[4096], phases[4096];
    char donor[4096], gen[4096];
    char c1[65], c2[65];
    struct zcl_dev_proof_build_identity_v1 identity;
};

static bool ic_warm_run(const char *cmd, int len, size_t cap)
{
    return len > 0 && (size_t)len < cap && system(cmd) == 0;
}

/* First line of a command's output, trailing newline removed. */
static bool ic_warm_line(const char *cmd, char *out, size_t out_len)
{
    FILE *p = popen(cmd, "r");
    if (!p) return false;
    bool ok = fgets(out, (int)out_len, p) != NULL;
    int rc = pclose(p);
    size_t len = ok ? strlen(out) : 0;
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
        out[--len] = 0;
    return ok && rc == 0 && len > 0;
}

/* `make` in a fixture tree, isolated from the harness's own make. */
static bool ic_warm_make(const struct ic_warm_tree *t, const char *dir)
{
    char cmd[8192];
    int len = snprintf(cmd, sizeof(cmd),
                       "cd '%s' && env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL "
                       "-u MAKEOVERRIDES TMPDIR='%s' make -s", dir, t->root);
    return ic_warm_run(cmd, len, sizeof(cmd));
}

static bool ic_warm_worktree(const struct ic_warm_tree *t, const char *path,
                             const char *commit)
{
    char cmd[8192];
    int len = snprintf(cmd, sizeof(cmd),
                       "git -C '%s' worktree add --detach -q '%s' %s",
                       t->repo, path, commit);
    return ic_warm_run(cmd, len, sizeof(cmd));
}

/* The one epoch directory a generation's object tree holds; a second one
 * beside it (the seeds under a name this tree's make never addresses)
 * refuses. */
static bool ic_warm_epoch(const char *generation, char out[65])
{
    char cmd[8192];
    return snprintf(cmd, sizeof(cmd),
                    "set -- $(ls '%s/build/obj/epochs') && "
                    "[ $# -eq 1 ] && printf '%%s\\n' \"$1\"",
                    generation) < (int)sizeof(cmd) &&
           ic_warm_line(cmd, out, 65) && strlen(out) == 64;
}

static bool ic_warm_setup_repo(struct ic_warm_tree *t)
{
    char cmd[8192];
    int len = snprintf(cmd, sizeof(cmd),
                       "mkdir -p '%s/tools/dev' '%s' && "
                       "cp tools/dev/build-epoch-key.sh '%s/tools/dev/' && "
                       "cd '%s' && git init -q && git add -A && "
                       "git -c user.name=t -c user.email=t@t.invalid "
                       "commit -q -m c1 && printf 'header v2\\n' > h.h && "
                       "git -c user.name=t -c user.email=t@t.invalid "
                       "commit -qam c2", t->repo, t->pool, t->repo, t->repo);
    return ic_write(t->repo, "Makefile", ic_warm_makefile) &&
           ic_write(t->repo, "a.c", "#include \"h.h\"\nint a;\n") &&
           ic_write(t->repo, "b.c", "int b;\n") &&
           ic_write(t->repo, "h.h", "header v1\n") &&
           ic_write(t->repo, ".gitignore", "build/\n") &&
           ic_warm_run(cmd, len, sizeof(cmd)) &&
           snprintf(cmd, sizeof(cmd), "git -C '%s' rev-parse HEAD~1",
                    t->repo) < (int)sizeof(cmd) &&
           ic_warm_line(cmd, t->c1, sizeof(t->c1)) &&
           snprintf(cmd, sizeof(cmd), "git -C '%s' rev-parse HEAD",
                    t->repo) < (int)sizeof(cmd) &&
           ic_warm_line(cmd, t->c2, sizeof(t->c2));
}

/* A checkout at c2 whose previous proof (c1) finished in `donor`: built,
 * and sealed with a marker naming `marker_identity`. The next proof's own
 * generation `gen` is checked out at c2 and empty. */
static bool ic_warm_setup(struct ic_warm_tree *t, const char *tag,
                          const struct zcl_dev_proof_build_identity_v1
                              *marker_identity)
{
    char why[256] = {0};
    memset(t, 0, sizeof(*t));
    test_make_tmpdir(t->root, sizeof(t->root), "proof_warm_e2e", tag);
    if (snprintf(t->repo, sizeof(t->repo), "%s/checkout", t->root) >=
            (int)sizeof(t->repo) ||
        snprintf(t->pool, sizeof(t->pool), "%s/.z23p", t->root) >=
            (int)sizeof(t->pool) ||
        snprintf(t->phases, sizeof(t->phases), "%s/phases.txt", t->root) >=
            (int)sizeof(t->phases) ||
        snprintf(t->donor, sizeof(t->donor), "%s/%s", t->pool,
                 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") >= (int)sizeof(t->donor) ||
        snprintf(t->gen, sizeof(t->gen), "%s/%s", t->pool,
                 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") >= (int)sizeof(t->gen) ||
        !ic_warm_setup_repo(t) ||
        !ic_write_build_plan(t->repo,
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "-O2", NULL) ||
        !zcl_dev_proof_build_identity_v1_capture(t->repo, &t->identity, why,
                                                 sizeof(why)) ||
        !ic_warm_worktree(t, t->donor, t->c1) ||
        !ic_warm_make(t, t->donor) ||
        !ic_warm_worktree(t, t->gen, t->c2))
        return false;
    return zcl_dev_proof_warm_marker_write(
        t->donor, t->repo, t->c1, t->c1, platform_time_wall_unix(),
        marker_identity ? marker_identity : &t->identity);
}

static bool ic_warm_obj(const char *generation, const char *epoch,
                        const char *name, char *out, size_t out_len)
{
    return snprintf(out, out_len, "%s/build/obj/epochs/%s/%s", generation,
                    epoch, name) < (int)out_len;
}

/* The next proof's warm start into `gen`. The fixture opts in to the git
 * queries the survey and the retime run, as the pool fixtures above do.
 * `authoritative` is what every real proof runs; the fixture donor was
 * built by this uid, so only a non-authoritative start may seed from it. */
static bool ic_warm_start(const struct ic_warm_tree *t, bool authoritative,
                          char donor[33], char reason[32], uint64_t *files)
{
    if (setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) return false;
    bool ok = zcl_dev_proof_test_warm_start(t->repo, t->pool, t->gen, t->c2,
                                            t->phases, authoritative, donor,
                                            reason, files);
    (void)unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    return ok;
}

static int test_pw_empty_pool_skips_identity(void)
{
    int failures = 0;
    TEST("proof warm start: empty and foreign-only pools skip identity") {
        struct ic_warm_tree t = {0};
        char donor[33] = {0}, reason[32] = {0}, foreign[PATH_MAX];
        uint64_t files = 0, fresh_before = 0, hit_before = 0, fresh_after = 0, hit_after = 0;
        test_make_tmpdir(t.root, sizeof(t.root), "proof_warm_e2e", "empty");
        ASSERT(snprintf(t.pool, sizeof(t.pool), "%s/pool", t.root) < (int)sizeof(t.pool));
        ASSERT(snprintf(t.gen, sizeof(t.gen), "%s/%s", t.pool,
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") < (int)sizeof(t.gen));
        ASSERT(snprintf(foreign, sizeof(foreign), "%s/foreign", t.pool) < (int)sizeof(foreign));
        ASSERT(mkdir(t.pool, 0700) == 0 && mkdir(t.gen, 0700) == 0);
        ASSERT(mkdir(foreign, 0700) == 0);
        /* No build plan under root: a real candidate must still refuse. */
        (void)snprintf(t.repo, sizeof(t.repo), "%s", t.root);
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh_before, &hit_before);
        ASSERT(!ic_warm_start(&t, true, donor, reason, &files));
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh_after, &hit_after);
        printf("warm empty pool: toolchain fresh=%llu hits=%llu\n",
               (unsigned long long)(fresh_after - fresh_before),
               (unsigned long long)(hit_after - hit_before));
        ASSERT(strcmp(reason, "no_eligible_donor") == 0);
        ASSERT(fresh_after == fresh_before && hit_after == hit_before);
        ASSERT(ic_write(t.root, "not-pool", "file\n"));
        ASSERT(snprintf(foreign, sizeof(foreign), "%s/not-pool", t.root) < (int)sizeof(foreign));
        ASSERT(!zcl_dev_proof_test_warm_start(t.repo, foreign, t.gen, t.c2,
                                             NULL, true, donor, reason, &files));
        ASSERT(strcmp(reason, "pool_unavailable") == 0);
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh_before, &hit_before);
        ASSERT(fresh_before == fresh_after && hit_before == hit_after);
        ASSERT(snprintf(foreign, sizeof(foreign), "%s/%s", t.pool,
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") < (int)sizeof(foreign));
        ASSERT(mkdir(foreign, 0700) == 0);
        ASSERT(!ic_warm_start(&t, true, donor, reason, &files));
        ASSERT(strcmp(reason, "identity_unavailable") == 0);
        vcs_toolchain_capsule_v1_cache_stats_for_test(&fresh_before, &hit_before);
        ASSERT(fresh_before + hit_before == fresh_after + hit_after + 1);
        ASSERT(test_rm_rf_recursive(t.root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_next_proof_seeds_from_the_finished_generation(void)
{
    int failures = 0;
    TEST("proof warm start: the next proof seeds from the last finished "
         "generation, finds the seeds under its own epoch, and rebuilds "
         "only what changed") {
        struct ic_warm_tree t;
        char donor[33] = {0}, reason[32] = {0};
        char donor_epoch[65] = {0}, gen_epoch[65] = {0};
        char donor_a[8192], donor_b[8192], gen_a[8192], gen_b[8192];
        uint64_t files = 0;
        struct stat seed_a_st, seed_b_st, gen_a_st, gen_b_st, donor_b_st;
        ASSERT(ic_warm_setup(&t, "next", NULL));
        ASSERT(ic_warm_epoch(t.donor, donor_epoch));
        /* Non-authoritative: the seeding a qualified verifier account would
         * turn back on, kept proven while authoritative proofs refuse it. */
        ASSERT(ic_warm_start(&t, false, donor, reason, &files));
        ASSERT(strcmp(donor, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0);
        ASSERT(reason[0] == 0);
        ASSERT(files == 4); /* a.o, a.d, b.o, b.d */
        ASSERT(ic_warm_obj(t.gen, donor_epoch, "a.o", gen_a, sizeof(gen_a)));
        ASSERT(ic_warm_obj(t.gen, donor_epoch, "b.o", gen_b, sizeof(gen_b)));
        ASSERT(stat(gen_a, &seed_a_st) == 0);
        ASSERT(stat(gen_b, &seed_b_st) == 0);
        ASSERT(ic_warm_make(&t, t.gen));
        /* One tree, two checkout paths, one epoch: the generation's own
         * make addresses the directory it was seeded into. */
        ASSERT(ic_warm_epoch(t.gen, gen_epoch));
        ASSERT(strcmp(gen_epoch, donor_epoch) == 0);
        ASSERT(ic_warm_obj(t.donor, donor_epoch, "a.o", donor_a,
                           sizeof(donor_a)));
        ASSERT(ic_warm_obj(t.donor, donor_epoch, "b.o", donor_b,
                           sizeof(donor_b)));
        ASSERT(ic_warm_obj(t.gen, gen_epoch, "a.o", gen_a, sizeof(gen_a)));
        ASSERT(ic_warm_obj(t.gen, gen_epoch, "b.o", gen_b, sizeof(gen_b)));
        ASSERT(stat(donor_b, &donor_b_st) == 0);
        ASSERT(stat(gen_a, &gen_a_st) == 0);
        ASSERT(stat(gen_b, &gen_b_st) == 0);
        /* Reuse preserves this generation's seed, whether it was linked or
         * privately copied. Identity is device+inode, not donor inode alone. */
        ASSERT(ic_generation_stat_equal(&seed_b_st, &gen_b_st));
#if !defined(__APPLE__)
        /* The non-Apple seed path hard-links immutable objects. */
        ASSERT(gen_b_st.st_dev == donor_b_st.st_dev);
        ASSERT(gen_b_st.st_ino == donor_b_st.st_ino);
#endif
        ASSERT(gen_b_st.st_size == (off_t)(sizeof("int b;\n") - 1));
        ASSERT(donor_b_st.st_size == gen_b_st.st_size);
        ASSERT(ic_file_has(gen_b, "int b;\n"));
        ASSERT(ic_file_has(donor_b, "int b;\n"));
        /* h.h changed between the two commits, so the seeded depfile makes
         * a.o stale: it was rebuilt against the new header, into a new
         * inode, and the donor's copy kept the old header's bytes. */
        ASSERT(gen_a_st.st_dev != seed_a_st.st_dev ||
               gen_a_st.st_ino != seed_a_st.st_ino);
        ASSERT(ic_file_has(gen_a, "header v2"));
        ASSERT(!ic_file_has(gen_a, "header v1"));
        ASSERT(ic_file_has(donor_a, "header v1"));
        ASSERT(!ic_file_has(donor_a, "header v2"));
        ASSERT(test_rm_rf_recursive(t.root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_identity_mismatch_stays_cold_with_its_reason(void)
{
    int failures = 0;
    TEST("proof warm start: a donor built under other flags or another "
         "compiler stays cold, and says so") {
        static const char *const which[] = {"flags", "compiler"};
        for (size_t i = 0; i < 2; i++) {
            struct ic_warm_tree t;
            struct zcl_dev_proof_build_identity_v1 other;
            char donor[33] = {0}, reason[32] = {0}, rejected[128];
            char gen_obj[8192];
            uint64_t files = 0;
            struct stat st;
            ASSERT(ic_warm_setup(&t, which[i], NULL));
            other = t.identity;
            if (i == 0) other.flags[0] ^= 1;
            else other.compiler[0] ^= 1;
            ASSERT(zcl_dev_proof_warm_marker_write(
                t.donor, t.repo, t.c1, t.c1, platform_time_wall_unix(),
                &other));
            ASSERT(!ic_warm_start(&t, true, donor, reason, &files));
            ASSERT(strcmp(reason, "donor_identity_differs") == 0);
            ASSERT(donor[0] == 0 && files == 0);
            ASSERT(snprintf(rejected, sizeof(rejected),
                            "warm_donor_rejected=%s donor_identity_differs",
                            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") > 0);
            ASSERT(ic_file_has(t.phases, rejected));
            ASSERT(snprintf(gen_obj, sizeof(gen_obj), "%s/build/obj",
                            t.gen) > 0);
            ASSERT(stat(gen_obj, &st) != 0 && errno == ENOENT);
            ASSERT(test_rm_rf_recursive(t.root) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_pw_live_donor_is_never_seeded_from(void)
{
    int failures = 0;
    TEST("proof warm start: a donor whose proof still holds its lease is "
         "not used") {
        struct ic_warm_tree t;
        char donor[33] = {0}, reason[32] = {0}, lease_rel[256], lease[64];
        char rejected[128], gen_obj[8192];
        uint64_t files = 0;
        struct stat st;
        ASSERT(ic_warm_setup(&t, "live", NULL));
        ASSERT(snprintf(lease_rel, sizeof(lease_rel),
                        ".cache/zcl-dev-proof/leases/%s-%s.lease", t.c1,
                        t.c1) < (int)sizeof(lease_rel));
        ASSERT(snprintf(lease, sizeof(lease), "fixture-token %lld 1\n",
                        (long long)getpid()) < (int)sizeof(lease));
        ASSERT(ic_proof_private_write(t.repo, lease_rel, lease));
        ASSERT(!ic_warm_start(&t, true, donor, reason, &files));
        ASSERT(strcmp(reason, "donor_live") == 0);
        ASSERT(donor[0] == 0 && files == 0);
        ASSERT(snprintf(rejected, sizeof(rejected),
                        "warm_donor_rejected=%s donor_live",
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") > 0);
        ASSERT(ic_file_has(t.phases, rejected));
        ASSERT(snprintf(gen_obj, sizeof(gen_obj), "%s/build/obj", t.gen) >
               0);
        ASSERT(stat(gen_obj, &st) != 0 && errno == ENOENT);
        ASSERT(test_rm_rf_recursive(t.root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Every generation in the pool ran candidate code as this uid, so any of
 * them can hold an object its source never compiled to -- stamped in the
 * future so make's mtime test never finds it stale -- or have one written
 * in place through a hard link. Reuse may shape an authoritative proof
 * only when a signer outside the candidate trust domain produced it, and
 * no such verifier is qualified: the proof must build from source. */
static int test_pw_authoritative_proof_refuses_same_uid_donor(void)
{
    int failures = 0;
    TEST("proof warm start: an authoritative proof never builds on an "
         "object planted in a donor from its own trust domain") {
        struct ic_warm_tree t;
        char donor[33] = {0}, reason[32] = {0}, rejected[128];
        char donor_epoch[65] = {0}, gen_epoch[65] = {0}, planted_rel[256];
        char donor_b[8192], gen_b[8192], gen_obj[8192];
        uint64_t files = 0;
        struct stat st, donor_b_st, gen_b_st;
        ASSERT(ic_warm_setup(&t, "planted", NULL));
        ASSERT(ic_warm_epoch(t.donor, donor_epoch));
        ASSERT(ic_warm_obj(t.donor, donor_epoch, "b.o", donor_b,
                           sizeof(donor_b)));
        /* b.c is identical at c1 and c2, so a warm seed keeps this object
         * as-is: bytes b.c never compiles to, a day newer than any
         * source. */
        ASSERT(snprintf(planted_rel, sizeof(planted_rel),
                        "build/obj/epochs/%s/b.o", donor_epoch) <
               (int)sizeof(planted_rel));
        ASSERT(ic_write(t.donor, planted_rel, "planted object\n"));
        const struct timespec future[2] = {
            {.tv_sec = (time_t)platform_time_wall_unix() + 86400},
            {.tv_sec = (time_t)platform_time_wall_unix() + 86400},
        };
        ASSERT(utimensat(AT_FDCWD, donor_b, future, 0) == 0);
        ASSERT(!ic_warm_start(&t, true, donor, reason, &files));
        ASSERT(strcmp(reason, "donor_untrusted_same_uid") == 0);
        ASSERT(donor[0] == 0 && files == 0);
        ASSERT(snprintf(rejected, sizeof(rejected),
                        "warm_donor_rejected=%s donor_untrusted_same_uid",
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") > 0);
        ASSERT(ic_file_has(t.phases, rejected));
        ASSERT(ic_file_has(t.phases, "cold: donor_untrusted_same_uid"));
        ASSERT(snprintf(gen_obj, sizeof(gen_obj), "%s/build/obj", t.gen) >
               0);
        ASSERT(stat(gen_obj, &st) != 0 && errno == ENOENT);
        /* Cold: the generation's own build compiles b.c from source. */
        ASSERT(ic_warm_make(&t, t.gen));
        ASSERT(ic_warm_epoch(t.gen, gen_epoch));
        ASSERT(ic_warm_obj(t.gen, gen_epoch, "b.o", gen_b, sizeof(gen_b)));
        ASSERT(stat(donor_b, &donor_b_st) == 0);
        ASSERT(stat(gen_b, &gen_b_st) == 0);
        ASSERT(gen_b_st.st_ino != donor_b_st.st_ino);
        ASSERT(ic_file_has(gen_b, "int b;"));
        ASSERT(!ic_file_has(gen_b, "planted object"));
        ASSERT(test_rm_rf_recursive(t.root) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
static bool ic_text_record_write(const char *path, const char *prefix,
                                 bool hidden_suffix)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    size_t n = strlen(prefix);
    bool ok = fwrite(prefix, 1, n, f) == n;
    if (hidden_suffix) {
        static const char suffix[] = "\0extra record\n";
        ok = fwrite(suffix, 1, sizeof(suffix) - 1, f) == sizeof(suffix) - 1 && ok;
    }
    return fclose(f) == 0 && chmod(path, 0600) == 0 && ok;
}

static int test_ic_proof_text_readers_refuse_nul(void)
{
    int failures = 0, child_status = 0;
    pid_t child = fork();
    if (child == 0) _exit(0);
    if (child < 0 || waitpid(child, &child_status, 0) != child ||
        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        fprintf(stderr, "proof text: could not reap fixture worker\n");
        return 1;
    }
    char root[PATH_MAX], path[PATH_MAX], running[64], lease[96], settled[64];
    test_make_tmpdir(root, sizeof(root), "proof_text", "nul");
    if (snprintf(path, sizeof(path), "%s/record", root) >= (int)sizeof(path)) {
        fprintf(stderr, "proof text: fixture path exceeds capacity\n");
        (void)test_rm_rf_recursive(root);
        return 1;
    }
    (void)snprintf(running, sizeof(running), "%lld 1", (long long)getpid());
    (void)snprintf(lease, sizeof(lease), "fixture-token %lld 1", (long long)getpid());
    (void)snprintf(settled, sizeof(settled), "%lld 1", (long long)child);
    const struct { const char *name, *prefix; } cases[] = {
        {"proof text: warm status refuses NUL suffix",
         "zcl.dev_proof_warmstart.v1\nwarm=0\nreason=fixture"},
        {"proof text: running marker refuses NUL suffix", running},
        {"proof text: lease marker refuses NUL suffix", lease},
        {"proof text: request refuses NUL suffix",
         "zcl.dev_proof_request.v1\n"
         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n1\n1"},
        {"proof text: failure status refuses NUL suffix", "fixture_failure\nevidence"},
        {"proof text: settled worker refuses NUL suffix", settled},
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST(cases[i].name) {
            ASSERT(ic_text_record_write(path, cases[i].prefix, true));
            ASSERT(!zcl_dev_proof_test_text_reader(path, i));
            ASSERT(ic_text_record_write(path, cases[i].prefix, false));
            ASSERT(zcl_dev_proof_test_text_reader(path, i));
            PASS();
        } _test_next:;
    }
    if (test_rm_rf_recursive(root) != 0) {
        fprintf(stderr, "proof text: fixture cleanup failed\n");
        failures++;
    }
    return failures;
}
#endif

#if !defined(_WIN32)
static int test_pw_plan_rejects_hidden_fields(void)
{
    int failures = 0;
    TEST("proof plan: reject fields hidden after a NUL") {
        static const char mutation[] =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        char root[4096], path[4096], plan[128], why[160];
        test_make_tmpdir(root, sizeof(root), "proof_plan", "hidden_fields");
        ASSERT(snprintf(plan, sizeof(plan), "BASE_GENERATION=%s", mutation) == 80);
        ASSERT(ic_write(root, "build/dev-proof/plan.env", plan));
        struct zcl_dev_proof_build_identity_v1 identity = {0};
        ASSERT(zcl_dev_proof_build_identity_v1_capture(root, &identity, why,
                                                      sizeof(why)));
        ASSERT(zcl_dev_proof_build_plan_verify(root, &identity, mutation, why,
                                              sizeof(why)));
        ASSERT(snprintf(path, sizeof(path), "%s/build/dev-proof/plan.env",
                        root) < (int)sizeof(path));
        FILE *file = fopen(path, "ab");
        ASSERT(file != NULL);
        static const char hidden[] = "\0\nDEV_CFLAGS=changed\n";
        bool written = fwrite(hidden, 1, sizeof(hidden) - 1, file) == sizeof(hidden) - 1;
        ASSERT(fclose(file) == 0);
        ASSERT(written);
        ASSERT(!zcl_dev_proof_build_plan_verify(root, &identity, mutation, why,
                                               sizeof(why)));
        ASSERT(strcmp(why, "proof_offline_build_plan_unavailable") == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_proof_request_exact_extent(void)
{
    int failures = 0;
    TEST("proof request: refuse sixth line and trailing bytes") {
        static const char local[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        static const char base[] = "1111111111111111111111111111111111111111";
        static const char *const tails[] = {
            "\ngarbage\n", "", "\n", "\r\n", "\n\n", "junk", "\n\0garbage"
        };
        static const size_t tail_sizes[] = {9, 0, 1, 2, 2, 4, 9};
        static const bool accepted[] = {false, true, true, true, false, false, false};
        char root[4096], relative[256], path[4096], body[320];
        ASSERT(snprintf(root, sizeof(root), IC_FIX_ROOT "/request_extent_%ld",
                        (long)getpid()) > 0);
        ASSERT(snprintf(relative, sizeof(relative),
                        ".cache/zcl-dev-proof/requests/%s-%s.request", local, base) > 0);
        ASSERT(ic_proof_private_write(root, relative, ""));
        ASSERT(snprintf(path, sizeof(path), "%s/%s", root, relative) > 0);
        int n = snprintf(body, sizeof(body), "zcl.dev_proof_request.v1\n%s\n%s\n1\n1",
                         local, base);
        ASSERT(n > 0 && (size_t)n + 9 < sizeof(body));
        for (size_t i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
            FILE *file = fopen(path, "wb");
            ASSERT(file != NULL);
            ASSERT(fwrite(body, 1, (size_t)n, file) == (size_t)n);
            ASSERT(fwrite(tails[i], 1, tail_sizes[i], file) == tail_sizes[i]);
            ASSERT(fclose(file) == 0);
            ASSERT(zcl_dev_proof_queue_has_pending(root) == accepted[i]);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
static bool ic_orphan_gitdir_record_write(const char *gitfile, const char *root,
                                         const char *tag, const char *tail,
                                         size_t tail_len, bool oversized)
{
    char body[8192];
    int n = snprintf(body, sizeof(body), "gitdir: %s/missing/%s", root, tag);
    if (n <= 0 || (size_t)n >= sizeof(body)) return false;
    size_t len = (size_t)n;
    if (tail_len > sizeof(body) - len) return false;
    memcpy(body + len, tail, tail_len);
    len += tail_len;
    if (oversized) {
        memset(body + len, 'x', sizeof(body) - len);
        len = sizeof(body);
    }
    FILE *f = fopen(gitfile, "wb");
    if (!f) return false;
    size_t wrote = fwrite(body, 1, len, f);
    int close_rc = fclose(f);
    return wrote == len && close_rc == 0;
}

static int test_pw_orphan_gitdir_record_framing(void)
{
    int failures = 0;
    TEST("proof pool: malformed gitdir records retain the generation; "
         "exact final records qualify with or without a newline") {
        static const char hidden[] = "\0unverified-suffix\n";
        static const struct {
            const char *tail;
            size_t len;
        } cases[] = {
            { "", 0 }, { "\n", 1 }, { "\r\n", 2 },
            { hidden, sizeof(hidden) - 1 }, { "\nextra\n", 7 }, { "\n", 1 }
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char root[4096], pool[4096], entry[4096], gitfile[4096];
            char tag[33];
            ASSERT(test_mkdtemp(root, sizeof(root), "orphan_gitdir_record") != NULL);
            int n = snprintf(pool, sizeof(pool), "%s/.z23p", root);
            ASSERT(n > 0 && (size_t)n < sizeof(pool));
            ASSERT(mkdir(pool, 0700) == 0);
            ic_orphan_tag(tag, 'a');
            n = snprintf(entry, sizeof(entry), "%s/%s", pool, tag);
            ASSERT(n > 0 && (size_t)n < sizeof(entry));
            ASSERT(mkdir(entry, 0700) == 0);
            n = snprintf(gitfile, sizeof(gitfile), "%s/.git", entry);
            ASSERT(n > 0 && (size_t)n < sizeof(gitfile));
            ASSERT(ic_orphan_gitdir_record_write(gitfile, root, tag,
                                                  cases[i].tail, cases[i].len,
                                                  i == 5));
            const struct timespec old[2] = {
                { .tv_sec = (time_t)1 },
                { .tv_sec = (time_t)1 }
            };
            ASSERT(utimensat(AT_FDCWD, entry, old, 0) == 0);
            size_t removed = 0;
            uint64_t bytes = 0;
            ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
            zcl_dev_proof_test_generation_pool_reap(root, pool, "", &removed, &bytes);
            ASSERT(unsetenv("ZCL_DEVLOOP_TEST_PROCESS") == 0);
            struct stat st;
            int exists = lstat(entry, &st);
            ASSERT(i < 3 ? (exists != 0 && errno == ENOENT && removed == 1)
                         : (exists == 0 && removed == 0));
            ASSERT(test_rm_rf_recursive(root) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_ic_rule_group_capacity(void)
{
    int failures = 0;
    TEST("impact composition: rule group loss distinguishes duplicates from overflow") {
        for (int list = 0; list < 2; list++) {
            struct agent_impact_acc acc = {0};
            for (size_t i = 0; i < ZCL_AGENT_IMPACT_MAX_GROUPS; i++) {
                char group[16];
                snprintf(group, sizeof(group), "group_%zu", i);
                agent_impact_add_group(&acc, group);
                ASSERT(strcmp(acc.groups[i], group) == 0);
            }
            ASSERT(acc.groups_len == ZCL_AGENT_IMPACT_MAX_GROUPS);
            ASSERT(!acc.groups_lost);
            agent_impact_add_group(NULL, "ignored");
            agent_impact_add_group(&acc, "");
            agent_impact_add_group_list(&acc, NULL);
            if (list) agent_impact_add_group_list(&acc, " ,\tgroup_0,group_31 ");
            else agent_impact_add_group(&acc, "group_0");
            ASSERT(!acc.groups_lost);
            char overflow[32], last[32];
            snprintf(overflow, sizeof(overflow), "group_%zu", (size_t)ZCL_AGENT_IMPACT_MAX_GROUPS);
            snprintf(last, sizeof(last), "group_%zu", (size_t)ZCL_AGENT_IMPACT_MAX_GROUPS - 1);
            if (list) agent_impact_add_group_list(&acc, overflow);
            else agent_impact_add_group(&acc, overflow);
            ASSERT(acc.groups_lost);
            ASSERT(acc.groups_len == ZCL_AGENT_IMPACT_MAX_GROUPS);
            ASSERT(strcmp(acc.groups[ZCL_AGENT_IMPACT_MAX_GROUPS - 1], last) == 0);
            agent_impact_add_group(&acc, "group_0");
            ASSERT(acc.groups_lost);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_ic_rule_group_length(void)
{
    int failures = 0;
    TEST("impact composition: direct and parsed overlong groups report sticky loss") {
        char group[ZCL_AGENT_IMPACT_GROUP_MAX + 1];
        memset(group, 'x', sizeof(group) - 1);
        group[sizeof(group) - 1] = 0;
        for (int list = 0; list < 2; list++) {
            struct agent_impact_acc acc = {0};
            group[ZCL_AGENT_IMPACT_GROUP_MAX - 1] = 0;
            if (list) agent_impact_add_group_list(&acc, group);
            else agent_impact_add_group(&acc, group);
            ASSERT(acc.groups_len == 1 && !acc.groups_lost);
            group[ZCL_AGENT_IMPACT_GROUP_MAX - 1] = 'x';
            if (list) agent_impact_add_group_list(&acc, group);
            else agent_impact_add_group(&acc, group);
            ASSERT(acc.groups_len == 1 && acc.groups_lost);
            ASSERT(strlen(acc.groups[0]) == ZCL_AGENT_IMPACT_GROUP_MAX - 1);
            char tokens[sizeof(group) + 16];
            snprintf(tokens, sizeof(tokens), "%s ,\tvalid,valid ", group);
            agent_impact_add_group_list(&acc, tokens);
            ASSERT(acc.groups_len == 2 && acc.groups_lost);
            ASSERT(strcmp(acc.groups[1], "valid") == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* The fuzz toolchain decision is a pure function of host facts: the build
 * binds the first present of llvm-20, -21, -19, -18 headers (the Makefile's
 * CLANG_MANIFEST_LLVM_DIR) and only that LLVM's clang is judged; with none
 * present the system libclang-18 fallback decides. gcc must always accept. */
static int test_ic_fuzz_toolchain_decision_table(void)
{
    int failures = 0;
    struct row {
        const char *name;
        struct zcl_c23_fuzz_facts f;
        bool want;
    };
    /* header order: 20, 21, 19, 18; then sel file, sel c23, lib, fb c23, gcc */
    static const struct row rows[] = {
#define H19 {false, false, true, true}
#define H2018 {true, false, false, true}
#define HNONE {false, false, false, false}
/* header, sel file, sel c23, fallback lib, fallback c23, gcc, sensor present,
 * sensor bound matches */
#define F(h, sf, sc, fl, fc, g, sp, sm) \
    {h, sf, sc, fl, fc, g, sp, sm}
        {"llvm19 bound, its clang good, no good fallback",
         F(H19, true, true, false, false, true, false, false), true},
        {"llvm19 bound, clang missing, fallback all good",
         F(H19, false, false, true, true, true, false, false), false},
        {"llvm19 bound, clang rejects C23, fallback all good",
         F(H19, true, false, true, true, true, false, false), false},
        {"llvm20 and llvm18 present: judged on 20's clang, good",
         F(H2018, true, true, false, false, true, false, false), true},
        {"llvm20 and llvm18 present: 20's clang bad, 18 fallback good",
         F(H2018, true, false, true, true, true, false, false), false},
        {"no headers, fallback all good",
         F(HNONE, false, false, true, true, true, false, false), true},
        {"no headers, fallback library bad",
         F(HNONE, false, false, false, true, true, false, false), false},
        {"no headers, fallback clang rejects",
         F(HNONE, false, false, true, false, true, false, false), false},
        {"no headers, selected-clang facts are ignored",
         F(HNONE, true, true, false, false, true, false, false), false},
        {"gcc rejects, llvm19 bound and good",
         F(H19, true, true, true, true, false, false, false), false},
        {"gcc rejects, no headers, fallback good",
         F(HNONE, false, false, true, true, false, false, false), false},
        {"sensor present and bound to the selected clang",
         F(H19, true, true, false, false, true, true, true), true},
        {"sensor present but bound elsewhere (stale), all else good",
         F(H19, true, true, true, true, true, true, false), false},
        {"no headers, stale sensor present, fallback good",
         F(HNONE, false, false, true, true, true, true, false), false},
        {"no headers, sensor present and bound to the fallback clang",
         F(HNONE, false, false, true, true, true, true, true), true},
    };
#undef F
#undef HNONE
#undef H2018
#undef H19
    TEST_CASE("fuzz host gate: toolchain decision follows the bound LLVM") {
        ASSERT(!zcl_c23_fuzz_toolchain_decide(NULL));
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            bool got = zcl_c23_fuzz_toolchain_decide(&rows[i].f);
            if (got != rows[i].want)
                fprintf(stderr, "row failed: %s\n", rows[i].name);
            ASSERT(got == rows[i].want);
        }
    } TEST_END
    return failures;
}

/* A minimal ELF64 little-endian x86-64 image for the sensor reader: header,
 * a string table at 64, a dynamic section at 320, section headers at 448
 * (null, strtab, dynamic). No compiler is involved. */
struct ic_sensor_img {
    const char *name;
    uint8_t cls;            /* ELFCLASS byte; 0: 64-bit */
    uint16_t machine;       /* 0: x86-64 */
    bool no_dynamic;        /* omit the dynamic section */
    const char *str;        /* string table bytes */
    size_t strn;
    uint64_t ent[4][2];     /* dynamic entries {tag, value} */
    unsigned nent;
    uint64_t dsz;           /* dynamic size override, 0: nent * 16 */
    uint32_t link;          /* linked section override, 0: 1 */
    uint32_t strtype;       /* string table type override, 0: 3 */
    size_t cut;             /* file length override, 0: whole image */
    bool want_bound;
    const char *want_path;  /* the expected bound clang, or NULL */
    bool fifo;              /* mkfifo at the path instead of an image */
};

static size_t ic_sensor_build(const struct ic_sensor_img *s, uint8_t *w)
{
    memset(w, 0, 704);
    memcpy(w, "\177ELF", 4);
    w[4] = s->cls ? s->cls : 2;
    w[5] = 1;
    w[18] = (uint8_t)(s->machine ? s->machine : 62);
    ic_elf_u64(w + 40, 448);
    w[58] = 64;
    w[60] = s->no_dynamic ? 2 : 3;
    memcpy(w + 64, s->str, s->strn);
    for (unsigned i = 0; i < s->nent; i++) {
        ic_elf_u64(w + 320 + i * 16, s->ent[i][0]);
        ic_elf_u64(w + 320 + i * 16 + 8, s->ent[i][1]);
    }
    w[448 + 64 + 4] = (uint8_t)(s->strtype ? s->strtype : 3);
    ic_elf_u64(w + 448 + 64 + 24, 64);
    ic_elf_u64(w + 448 + 64 + 32, s->strn);
    w[448 + 128 + 4] = 6;
    ic_elf_u64(w + 448 + 128 + 24, 320);
    ic_elf_u64(w + 448 + 128 + 32, s->dsz ? s->dsz : s->nent * 16u);
    w[448 + 128 + 40] = (uint8_t)(s->link ? s->link : 1);
    return s->cut ? s->cut : 448 + (s->no_dynamic ? 128 : 192);
}

/* The sensor reader fails closed on every malformed image, and follows the
 * test group's own reader: a later RUNPATH wins and an empty one is refused. */
static int test_ic_sensor_bound_clang_reader(void)
{
    int failures = 0;
#define IC_RP IC_FIX_ROOT "/rp"
    static const struct ic_sensor_img rows[] = {
        {.name = "zero-length file", .str = "\0", .strn = 1, .cut = 0,
         .want_bound = false},
        {.name = "truncated header", .str = "\0", .strn = 1, .cut = 30,
         .want_bound = false},
        {.name = "32-bit class", .cls = 1, .str = "\0" IC_RP "/lib",
         .strn = sizeof("\0" IC_RP "/lib"), .ent = {{29, 1}}, .nent = 1,
         .want_bound = false},
        {.name = "wrong machine", .machine = 40, .str = "\0" IC_RP "/lib",
         .strn = sizeof("\0" IC_RP "/lib"), .ent = {{29, 1}}, .nent = 1,
         .want_bound = false},
        {.name = "no dynamic section", .no_dynamic = true, .str = "\0",
         .strn = 1, .want_bound = false},
        {.name = "runpath whose clang does not exist", .str = "\0/x/lib",
         .strn = sizeof("\0/x/lib"), .ent = {{29, 1}}, .nent = 1,
         .want_bound = false},
        {.name = "runpath whose clang exists", .str = "\0" IC_RP "/lib",
         .strn = sizeof("\0" IC_RP "/lib"), .ent = {{29, 1}}, .nent = 1,
         .want_bound = true, .want_path = IC_RP "/bin/clang"},
        {.name = "runpath offset past the table", .str = "\0" IC_RP "/lib",
         .strn = sizeof("\0" IC_RP "/lib"), .ent = {{29, 500}}, .nent = 1,
         .want_bound = false},
        {.name = "unterminated last string", .str = "\0" IC_RP "/lib",
         .strn = sizeof("\0" IC_RP "/lib") - 1, .ent = {{29, 1}}, .nent = 1,
         .want_bound = false},
        {.name = "dynamic size not a multiple of 16",
         .str = "\0" IC_RP "/lib", .strn = sizeof("\0" IC_RP "/lib"),
         .ent = {{29, 1}, {0, 0}}, .nent = 2, .dsz = 24,
         .want_bound = false},
        {.name = "link index out of range", .str = "\0" IC_RP "/lib",
         .strn = sizeof("\0" IC_RP "/lib"), .ent = {{29, 1}}, .nent = 1,
         .link = 9, .want_bound = false},
        {.name = "linked section is not a string table",
         .str = "\0" IC_RP "/lib", .strn = sizeof("\0" IC_RP "/lib"),
         .ent = {{29, 1}}, .nent = 1, .strtype = 1, .want_bound = false},
        {.name = "empty runpath", .str = "\0", .strn = 1,
         .ent = {{29, 0}}, .nent = 1, .want_bound = false},
        {.name = "empty runpath beside a libclang-18 need",
         .str = "\0libclang-18.so.18", .strn = sizeof("\0libclang-18.so.18"),
         .ent = {{29, 0}, {1, 1}}, .nent = 2, .want_bound = false},
        {.name = "two runpaths: the last wins (good last)",
         .str = "\0/nope/lib\0" IC_RP "/lib",
         .strn = sizeof("\0/nope/lib\0" IC_RP "/lib"),
         .ent = {{29, 1}, {29, 11}}, .nent = 2, .want_bound = true,
         .want_path = IC_RP "/bin/clang"},
        {.name = "two runpaths: the last wins (bad last)",
         .str = "\0" IC_RP "/lib\0/nope/lib",
         .strn = sizeof("\0" IC_RP "/lib\0/nope/lib"),
         .ent = {{29, 1}, {29, sizeof("\0" IC_RP "/lib") }}, .nent = 2,
         .want_bound = false},
        {.name = "no runpath, needs libclang-18: the system clang",
         .str = "\0libclang-18.so.18", .strn = sizeof("\0libclang-18.so.18"),
         .ent = {{1, 1}}, .nent = 1, .want_bound = true,
         .want_path = "/usr/lib/llvm-18/bin/clang"},
        {.name = "no runpath, needs another libclang",
         .str = "\0libclang-19.so.19", .strn = sizeof("\0libclang-19.so.19"),
         .ent = {{1, 1}}, .nent = 1, .want_bound = false},
        {.name = "DT_RPATH only, its clang exists",
         .str = "\0" IC_RP "/lib", .strn = sizeof("\0" IC_RP "/lib"),
         .ent = {{15, 1}}, .nent = 1, .want_bound = true,
         .want_path = IC_RP "/bin/clang"},
        {.name = "DT_RPATH good then DT_RUNPATH bad: the runpath wins",
         .str = "\0" IC_RP "/lib\0/nope/lib",
         .strn = sizeof("\0" IC_RP "/lib\0/nope/lib"),
         .ent = {{15, 1}, {29, sizeof("\0" IC_RP "/lib")}}, .nent = 2,
         .want_bound = false},
        {.name = "no runpath, needs a prefix of libclang-18.so.18",
         .str = "\0libclang-18.so.1", .strn = sizeof("\0libclang-18.so.1"),
         .ent = {{1, 1}}, .nent = 1, .want_bound = false},
        {.name = "FIFO at the sensor path: present, unbound, returns",
         .str = "\0", .strn = 1, .fifo = true, .want_bound = false},
    };
    TEST_CASE("sensor reader: crafted ELF images follow the platform binding contract") {
        static const char path[] = IC_FIX_ROOT "/sensor-img.elf";
        uint8_t w[704];
        bool present = false;
        char out[PATH_MAX];
        /* Start clean: a failed earlier run leaves the rp tree and sensor. */
        (void)test_rm_rf_recursive(IC_RP);
        (void)unlink(path);
        (void)mkdir("test-tmp", 0755);
        ASSERT(mkdir(IC_FIX_ROOT, 0755) == 0 || errno == EEXIST);
        ASSERT(mkdir(IC_RP, 0755) == 0 || errno == EEXIST);
        ASSERT(mkdir(IC_RP "/bin", 0755) == 0 || errno == EEXIST);
        ASSERT(ic_elf_write(IC_RP "/bin/clang", (const uint8_t *)"x", 1));
        ASSERT(chmod(IC_RP "/bin/clang", 0755) == 0);
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            size_t n = ic_sensor_build(&rows[i], w);
            if (strcmp(rows[i].name, "zero-length file") == 0)
                n = 0;
            (void)unlink(path);
            if (rows[i].fifo) {
#if defined(_WIN32)
                continue; /* no mkfifo here: the FIFO row is POSIX-only */
#else
                ASSERT(mkfifo(path, 0600) == 0);
#endif
            } else {
                ASSERT(ic_elf_write(path, w, n));
            }
            out[0] = '\0';
            present = true;
            bool got = zcl_c23_fuzz_sensor_bound_clang_for_test(
                path, out, sizeof(out), &present);
#if defined(__linux__) && defined(__x86_64__)
            bool ok = present && got == rows[i].want_bound &&
                      (!rows[i].want_path ||
                       strcmp(out, rows[i].want_path) == 0);
#else
            bool ok = !got && !present;
#endif
            if (!ok)
                fprintf(stderr, "sensor row failed: %s (got %d present %d '%s')\n",
                        rows[i].name, (int)got, (int)present, out);
            ASSERT(ok);
        }
        present = true;
        ASSERT(!zcl_c23_fuzz_sensor_bound_clang_for_test(
            IC_FIX_ROOT "/no-such-sensor", out, sizeof(out), &present));
        ASSERT(!present);
        unlink(path);
        (void)test_rm_rf_recursive(IC_RP);
    } TEST_END
#undef IC_RP
    return failures;
}

static int test_ic_fuzz_llvm_selection_table(void)
{
    int failures = 0;
    TEST_CASE("fuzz host gate: the bound LLVM is the first present header") {
        static const struct {
            bool h[ZCL_C23_FUZZ_LLVM_N];
            int want;
        } sel[] = {
            {{false, false, false, true}, 3},  /* only 18 */
            {{false, false, true, true}, 2},   /* 19 + 18 -> 19 */
            {{true, false, false, true}, 0},   /* 20 + 18 -> 20 */
            {{false, true, true, false}, 1},   /* 21 + 19 -> 21 */
            {{true, true, false, false}, 0},   /* 20 + 21 -> 20 */
            {{false, false, false, false}, -1},
        };
        for (size_t i = 0; i < sizeof(sel) / sizeof(sel[0]); i++) {
            int got = zcl_c23_fuzz_select_llvm(sel[i].h);
            if (got != sel[i].want)
                fprintf(stderr, "selection row %zu: got %d\n", i, got);
            ASSERT(got == sel[i].want);
        }
    } TEST_END
    return failures;
}

static int test_ic_proof_umbrella_union(void)
{
    int failures = 0;
    TEST("impact composition: proof folds complete umbrella across plan lists") {
        struct zcl_devloop_plan plan = {0};
        char selector[4096], gated[PROOF_HOST_GATED_MAX];
        uint32_t count = 0;
        memset(selector, 0x7f, sizeof(selector));
        selector[sizeof(selector) - 1] = '\0';
        for (int order = 0; order < 2; order++) {
            memset(&plan, 0, sizeof(plan));
            snprintf(plan.path_groups[0], ZCL_DEVLOOP_GROUP_MAX, "%s",
                     order ? "dev_land" : "test_dev_land");
            snprintf(plan.closure_groups[0], ZCL_DEVLOOP_GROUP_MAX, "%s",
                     order ? "test_dev_land" : "dev_land");
            plan.path_groups_len = plan.closure_groups_len = 1;
            ASSERT(zcl_dev_proof_test_build_test_selector(
                &plan, ".", selector, sizeof(selector), &count, gated, sizeof(gated)));
            ASSERT(count == 8);
            ASSERT_STR_EQ(selector, "test_dev_land_shard_01,test_dev_land_shard_02,"
                                    "test_dev_land_shard_03,test_dev_land_shard_04,"
                                    "test_dev_land_shard_05,test_dev_land_shard_06,"
                                    "test_dev_land_shard_07,test_dev_land_shard_08");
            ASSERT(!ic_selector_has(selector, "test_dev_land"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_01"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_02"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_03"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_04"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_05"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_06"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_07"));
            ASSERT(ic_selector_has(selector, "test_dev_land_shard_08"));
            ASSERT(!gated[0]);
        }
        memset(&plan, 0, sizeof(plan));
        ASSERT(zcl_dev_proof_test_build_test_selector(&plan, ".", selector,
            sizeof(selector), &count, gated, sizeof(gated)));
        ASSERT(count == 0 && selector[0] == '\0');
        memset(&plan, 0, sizeof(plan));
        snprintf(plan.path_groups[0], ZCL_DEVLOOP_GROUP_MAX, "test_dev_land");
        snprintf(plan.closure_groups[0], ZCL_DEVLOOP_GROUP_MAX, "test_dev_land_shard_01");
        plan.path_groups_len = plan.closure_groups_len = 1;
        ASSERT(zcl_dev_proof_test_build_test_selector(&plan, ".", selector,
            sizeof(selector), &count, gated, sizeof(gated)));
        ASSERT(count == 2 && ic_selector_has(selector, "test_dev_land"));
        plan.closure_groups_len = 0;
        ASSERT(zcl_dev_proof_test_build_test_selector(&plan, ".", selector,
            sizeof(selector), &count, gated, sizeof(gated)));
        ASSERT(count == 1 && ic_selector_has(selector, "test_dev_land"));
        snprintf(plan.path_groups[0], ZCL_DEVLOOP_GROUP_MAX, "dev_platform");
        ASSERT(zcl_dev_proof_test_build_test_selector(&plan, ".", selector,
            sizeof(selector), &count, gated, sizeof(gated)));
        ASSERT(ic_selector_has(selector, "test_dev_platform"));
        PASS();
    } _test_next:;
    return failures;
}

extern bool zcl_dev_proof_test_receipt_inputs(const char *, const char *,
    const uint8_t[32], bool, bool, bool, uint8_t[32]);

static int test_ic_receipt_input_note(void)
{
    int failures = 0;
    TEST("proof test receipt: note binds actual log and helper inputs") {
        char dir[4096], log[4352], phases[4352], missing[4352], text[512], expected[256];
        uint8_t helper[32], raw[32], root[32], calculated[32], changed[32];
        struct sha3_256_ctx sha;
        static const char body[] = "fixture test output\n";
        static const char domain[] = "zcl.dev_proof_test_child_with_helpers.v1";
        test_make_tmpdir(dir, sizeof(dir), "impact_composition", "receipt-inputs");
        ASSERT(ic_write(dir, "test.log", body));
        ASSERT(snprintf(log, sizeof(log), "%s/test.log", dir) > 0);
        ASSERT(snprintf(phases, sizeof(phases), "%s/phases.txt", dir) > 0);
        ASSERT(snprintf(missing, sizeof(missing), "%s/absent/phases.txt", dir) > 0);
        memset(helper, 0x47, sizeof(helper));
        ASSERT(zcl_dev_proof_test_receipt_inputs(phases, log, helper, true, false, true, root));
        sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)"test", sizeof("test"));
        sha3_256_write(&sha, (const uint8_t *)body, sizeof(body) - 1); sha3_256_finalize(&sha, raw);
        char raw_hex[65], helper_hex[65];
        zcl_hex_encode(raw, 32, raw_hex); zcl_hex_encode(helper, 32, helper_hex);
        ASSERT(snprintf(expected, sizeof(expected), "test_receipt_inputs=test_root=%s helper_root=%s\n", raw_hex, helper_hex) > 0);
        ASSERT(ic_union_read(dir, "phases.txt", text, sizeof(text)) && !strcmp(text, expected));
        sha3_256_init(&sha); sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
        sha3_256_write(&sha, raw, 32); sha3_256_write(&sha, helper, 32); sha3_256_finalize(&sha, calculated);
        ASSERT(!memcmp(root, calculated, 32));
        ASSERT(zcl_dev_proof_test_receipt_inputs(missing, log, helper, true, false, true, changed));
        ASSERT(!memcmp(root, changed, 32)); /* diagnostic failure cannot fail proof */
        helper[0] ^= 1;
        ASSERT(zcl_dev_proof_test_receipt_inputs(missing, log, helper, true, false, true, changed));
        ASSERT(memcmp(root, changed, 32));
        helper[0] ^= 1;
        ASSERT(ic_write(dir, "test.log", "changed\n"));
        ASSERT(zcl_dev_proof_test_receipt_inputs(missing, log, helper, true, false, true, changed));
        ASSERT(memcmp(root, changed, 32));
        ASSERT(unlink(phases) == 0);
        ASSERT(zcl_dev_proof_test_receipt_inputs(phases, log, helper, false, false, true, changed));
        ASSERT(access(phases, F_OK) != 0);
        ASSERT(zcl_dev_proof_test_receipt_inputs(phases, log, helper, true, true, true, changed));
        ASSERT(access(phases, F_OK) != 0);
        ASSERT(!zcl_dev_proof_test_receipt_inputs(phases, log, helper, true, false, false, changed));
        ASSERT(access(phases, F_OK) != 0);
        ASSERT(test_rm_rf_recursive(dir) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ic_run_bundle(void)
{
#if !defined(_WIN32)
    int failures = test_ic_worker_bundle_make_once();
    failures += test_ic_worker_bundle_union();
    failures += test_ic_receipt_input_note();
    return failures;
#else
    printf("SKIP (proof bundle fixtures require POSIX processes)\n");
    return 0;
#endif
}

static void ic_shard_cleanup(void)
{
    ic_changed_fixture_cleanup();
    ic_split_fixture_cleanup();
    (void)test_rm_rf_recursive(IC_FIX_HOST_BARE);
    (void)test_rm_rf_recursive(IC_FIX_HOST_FULL);
    (void)test_rm_rf_recursive(IC_FIX_INCCAP);
}

static int ic_run_shard_01(void)
{
    int failures = 0;
    failures += test_ic_rule_group_capacity();
    failures += test_ic_rule_group_length();
    failures += test_ic_app_event_sync_proof_mapping();
    failures += test_ic_retained_probe_proof_mapping();
    ic_isolate_state_root();
    failures += test_ic_fuzz_sensor_binding_parser();
    failures += test_ic_foreground_proof_command();
#if !defined(_WIN32)
    failures += test_ic_foreground_selected_pair();
    failures += test_ic_proof_env_scrubs_credentials();
    failures += test_ic_foreground_execution_busy();
    failures += test_ic_proof_enqueue_requires_commit_objects();
    failures += test_ic_foreground_refuses_watcher();
    failures += test_ic_foreground_owner_lifetime();
    failures += test_ic_competing_fungible_proof_workers();
    failures += test_ic_worker_hard_death_containment();
#endif
    failures += test_ic_duplicate_caller_edges();
    failures += test_ic_truncated_closure_preserves_groups();
    failures += test_ic_closure_capacity_follows_corpus();
    failures += test_ic_proof_umbrella_union();
    failures += test_ic_large_plan_preserves_groups();
    failures += test_ic_command_latency_scope_is_precise();
    failures += test_ic_jsonq_exec_contract();
    failures += test_ic_registry_def_has_dependents();
    failures += test_ic_macro_only_header_has_dependents();
    failures += test_ic_incomplete_dimension_refuses_proof();
    failures += test_ic_capacity_bound_runs_everything();
    failures += test_ic_capacity_provenance();
    failures += test_ic_universal_trigger();
    failures += test_ic_adversarial_change_shapes();
    failures += test_ic_include_capacity_runs_everything();
    failures += test_ic_path_group_cap_runs_everything();
    failures += test_ic_host_need_table_is_closed();
    failures += test_ic_every_selection_has_a_reason();
    failures += test_ic_selection_storage();
    failures += test_ic_union_never_loses_a_rule_group();
    failures += test_ic_land_path_floors();
    failures += test_ic_dimension_applicability_and_exact_execution();
    failures += test_ic_render_exact_tiers();
    failures += test_ic_render_universal_tiers();
    failures += test_ic_block_log_source_plan();
    failures += test_ic_lint_token_selects_every_shard();
    failures += test_ic_snapshot_overlays_current_symbols();
    failures += test_ic_storage_memory_profile_proof_mapping();
    failures += test_ic_pr72_rpc_routes();
    failures += test_ic_sqlq_proof_mapping();
    failures += test_ic_wallet_recovery_status_proof_mapping();
    failures += test_ic_fleet_triggers_proof_mapping();
    failures += test_ic_fleet_ledger_proof_mapping();
    failures += test_ic_utxo_snapshot_proof_mapping();
    failures += test_ic_code_capsule_stays_with_code_owner();
    failures += test_ic_generated_inventory_stays_focused();
    failures += test_ic_proof_owner_memo();
    failures += test_ic_proof_owner_memo_fallback();
    failures += test_ic_proof_owner_memo_long_paths();
    failures += test_ic_proof_owner_memo_traversal();
    failures += test_ic_fleet_task_projection_keeps_proof_owner();
    failures += test_ic_dev_proof_contract_is_direct();
    failures += test_ic_lint_helpers_exclude_onion_stress();
#if !defined(_WIN32)
    failures += test_ic_reused_proof_artifact();
#endif
    failures += test_ic_receipt_bounds();
    failures += test_ic_receipt_settlement();
    failures += test_ic_proof_latency();
    failures += test_ic_dev_proof_receipt_admission();
    failures += test_ic_dev_proof_receipt_requires_full_lint();
    failures += test_ic_dev_proof_child_action_identity();
    failures += test_ic_resident_proof_queue();
    failures += test_ic_proof_wait_reports_settled_failure();
    failures += test_ic_proof_existing_watcher_input();
    failures += test_ic_proof_retry_command_contract();
#if !defined(_WIN32)
    failures += test_ic_landing_proof_defers_preparation();
    failures += test_ic_landing_proof_refuses_unsafe_lock();
    failures += test_ic_landing_proof_holds_lock_through_worker();
    failures += test_ic_proof_environment_no_verdict();
    failures += test_ic_proof_failure_history();
    failures += test_ic_proof_repair_route();
    failures += test_ic_signed_repair();
    failures += test_ic_proof_failure_history_refusals();
    failures += test_ic_proof_failure_history_classes();
    failures += test_ic_proof_attempt_id();
    failures += test_ic_proof_attempt_retry();
    failures += test_ic_proof_attempt_legacy();
    failures += test_ic_proof_attempt_format();
    failures += test_ic_proof_attempt_worker_reset();
    failures += test_ic_proof_attempt_evidence();
    failures += test_ic_proof_attempt_passed();
    failures += test_ic_proof_attempt_unreadable();
    failures += test_ic_proof_attempt_disappears();
    failures += test_ic_proof_attempt_foreign_publish();
    failures += test_ic_proof_attempt_unwritable_publish();
    failures += test_ic_proof_attempt_binding_failure_publish();
    failures += test_ic_proof_binding_attempts();
    failures += test_ic_proof_binding_refusals();
    failures += test_ic_proof_binding_shape();
    failures += test_ic_proof_binding_capacity();
    failures += test_ic_proof_binding_legacy_edges();
    failures += test_ic_proof_binding_legacy_newlines();
    failures += test_ic_proof_failure_record_time();
    failures += test_ic_proof_failure_record_unknown_time();
    failures += test_ic_proof_failure_record_refusals();
    failures += test_ic_proof_recording_history_bound();
    failures += test_ic_proof_recording_history_shape();
    failures += test_ic_proof_recording_history_bindings();
    failures += test_ic_proof_observation_first();
    failures += test_ic_proof_observation_aged();
    failures += test_ic_proof_observation_refusals();
    failures += test_ic_proof_live_log_dir();
    failures += test_ic_proof_ensure_passed_writes_no_request();
    failures += test_ic_proof_leftover_request_never_hides_passed();
    failures += test_ic_proof_next_preserves_root();
    failures += test_ic_generation_docs_fresh_refuses_stale();
    failures += test_ic_generation_docs_fresh_overlapped();
#endif
    ic_shard_cleanup();
    return failures;
}

static int ic_run_shard_04(void)
{
    int failures = 0;
    ic_isolate_state_root();
    failures += test_ic_cycle_reuse_requires_exact_proof_inputs();
    failures += test_ic_native_compositor_selects_physical_proof();
    failures += test_pw_tag_names_pool_entries();
    failures += test_pw_classify_link_copy_skip();
    failures += test_pw_pick_newest_complete_idle();
    failures += test_pw_marker_round_trip_and_refusals();
    failures += test_pw_generation_pool_sweep();
    failures += test_pw_generation_retire_passed();
    failures += test_pw_generation_retire_wide_locked();
    failures += test_pw_memory_scope_verdict();
    failures += test_pw_generation_checkout_clears_pruned();
    failures += test_ic_checkout_diagnostics();
    failures += test_pw_abandoned_generation_reaped_by_age();
    failures += test_pw_pressure_evicts_oldest_until_satisfied();
    failures += test_pw_pressure_evicts_unclaimed_young_generation();
    failures += test_pw_orphan_shapes_reaped();
    failures += test_pw_marker_identity_invalidates_stale_donor();
    failures += test_pw_identity_survives_a_second_checkout_path();
    failures += test_pw_identity_keeps_its_four_roots_apart();
    failures += test_pw_identity_names_missing_restart_env();
    failures += test_pw_receipt_refuses_an_older_root_policy();
    failures += test_ic_proof_producer_source_qualification();
    failures += test_ic_proof_producer_recovery();
    failures += test_pw_status_line_reports_warm_or_typed_cold();
    failures += test_ic_landing_step_share_waits_out_a_step();
    failures += test_pw_seed_links_replaces_and_copies();
    failures += test_ic_wrapper_catalog_records();
    failures += test_pw_seed_room_copy_survives_a_stale_wrapper();
    failures += test_pw_seed_skips_removed_dev_source();
    failures += test_pw_seed_cold_without_seedables();
    failures += test_pw_disable_switch_forces_cold();
    failures += test_ic_fast_sync_splits_keep_proof_lane();
    failures += test_ic_merkle_verifier_selects_proof_lane();
    failures += test_ic_landing_proof_lint_argv();
    failures += test_ic_lint_diagnostic_refusals();
#if !defined(_WIN32)
    failures += test_ic_proof_environment_refuses_inherited_shortcuts();
    failures += test_ic_proof_compiles_against_a_private_store();
    failures += test_ic_candidate_zcc_stale_behavior_red();
    failures += test_ic_epoch_dep_stale_behavior_red();
#endif
    failures += test_ic_proof_lint_and_test_share_admitted_executables();
    failures += test_ic_proof_test_needs_build_the_sensor();
    failures += test_ic_proof_test_needs_leave_provided_tools();
    failures += test_ic_proof_test_needs_release_link_for_source();
    failures += test_ic_proof_test_needs_failed_need_parses_make_line();
    failures += test_ic_proof_test_needs_whole_catalog();
    failures += test_ic_build_need_umbrella_fold();
    failures += test_ic_metaverse_view_state_routes();
    failures += test_ic_snapshot_tool_routes();
    failures += test_ic_app_sync_wire_route();
    failures += test_ic_app_sync_service_route();
    failures += test_ic_pr69_sensor_routes();
    failures += test_ic_makefile_semantic_floor();
    failures += test_ic_local_selection_build_needs();
    failures += test_ic_proof_prefork_builds_the_shared_targets();
#if !defined(_WIN32)
    failures += test_ic_generation_docs_tools_builds_the_checker_binaries();
    failures += test_ic_generation_vendor_precheck_order();
#else
    printf("SKIP (generation checker and vendor fixtures require POSIX processes)\n");
#endif
    failures += test_ic_generation_hooks_configure_points_at_its_own_copy();
    ic_shard_cleanup();
    return failures;
}

static int ic_run_shard_05(void)
{
    int failures = 0;
    ic_isolate_state_root();
    failures += test_ic_changed_set_fresh_source_closure();
    failures += test_ic_watch_overlay_keeps_its_own_ceiling();
    failures += test_ic_watch_burst();
    failures += test_ic_watch_source_paths();
    failures += test_ic_watch_generations();
    failures += test_ic_watch_latency();
    failures += test_ic_harness_test_group_naming();
    failures += test_ic_harness_windows_acceptance_table();
    failures += test_ic_harness_name_reference_secondary_candidate();
    failures += test_ic_name_reference_single_word_stem_is_bounded();
    failures += test_ic_data_file_routes_to_reading_test_group();
    failures += test_ic_harness_no_owner_stays_unmatched();
    failures += test_ic_fuzz_toolchain_decision_table();
    failures += test_ic_fuzz_llvm_selection_table();
    failures += test_ic_sensor_bound_clang_reader();
    ic_shard_cleanup();
    return failures;
}

static int ic_run_shard_06(void)
{
    int failures = 0;
    ic_isolate_state_root();
    failures += test_ic_changed_set_rejects_hidden_bytes();
    failures += test_ic_changed_set_carries_a_landing_batch();
    failures += test_ic_changed_set_widens_structural_changes();
    failures += test_ic_changed_set_split_sibling_closure();
    failures += test_ic_changed_set_added_data_fixtures();
    failures += test_ic_changed_set_deleted_script_closure();
    failures += test_ic_proof_select_timing_wire();
    failures += test_ic_proof_select_timing_budget();
    failures += test_ic_proof_select_range_matches_proof_selector();
    failures += test_ic_proof_select_route_only();
    failures += test_ic_deleted_input_closes_current_graph();
    failures += test_ic_changed_set_reads_a_private_generation_worktree();
    failures += test_ic_changed_set_refuses_above_its_ceiling();
    ic_shard_cleanup();
    return failures;
}

static int ic_run_shard_07(bool include_bundle)
{
    (void)include_bundle; /* bundle cases are unavailable on Windows */
    int failures = 0;
    ic_isolate_state_root();
#if !defined(_WIN32)
    int64_t closure_fixture_started_us = platform_time_monotonic_us();
    failures += test_ic_worker_plan_generation();
    failures += test_ic_source_plan_roots();
    failures += test_ic_worker_plan_docs_before_refresh();
    failures += test_ic_worker_plan_graph_refresh_refuses();
    if (include_bundle) failures += ic_run_bundle();
    failures += test_ic_executable_materialize_stability();
    failures += test_ic_release_readmission_alias();
    printf("closure_generation_fixtures wall_us=%lld\n",
           (long long)(platform_time_monotonic_us() - closure_fixture_started_us));
    failures += test_ic_generation_docs_fresh_refuses_missing_tools();
    failures += test_ic_generation_dependencies_survive_vendor_cleanup();
    failures += test_ic_generation_refuses_forged_verdict();
    failures += test_ic_proof_test_dimension_runs_cold();
    failures += test_ic_proof_test_accounting_refuses_reuse();
    failures += test_ic_proof_failure_screen();
    failures += test_ic_preflight_parse();
    failures += test_ic_shadow_seed_note();
    failures += test_ic_preflight_skips_only_empty_store();
    failures += test_ic_capsule_argv_write();
    failures += test_ic_capsule_argv_use();
    failures += test_pw_original_plan_refreshes_before_sealing();
    failures += test_ic_timing_corrupt();
    failures += test_ic_timing_links();
#endif
    failures += test_ic_budget_invalid();
    failures += test_ic_proof_budget_grows_with_groups();
    failures += test_ic_proof_budget_learns_from_this_checkout();
    failures += test_ic_proof_ceiling_env_raises_only();
    failures += test_ic_proof_decimal_inputs();
    failures += test_ic_proof_verdict_watches_progress_not_the_clock();
    failures += test_ic_proof_ceiling_speaks_before_silence();
    failures += test_ic_proof_interruption_is_not_a_verdict();
    failures += test_ic_proof_reads_the_harness_banners();
    failures += test_ic_proof_fractional_banners();
    failures += test_ic_proof_timing_saturates();
#if !defined(_WIN32)
    failures += test_ic_proof_run_watched_kills_only_the_silent();
    failures += test_ic_proof_budget_cancellation();
    failures += test_ic_proof_base_probe_cancels_superseded_worker();
    failures += test_ic_proof_steps_run_concurrently();
    failures += test_ic_proof_lint_waits_for_exclusive_pass();
    failures += test_ic_proof_lint_waits_for_test_completion();
    failures += test_ic_proof_lint_overlap_needs_cpus();
    failures += test_ic_proof_step_inherits_no_extra_fd();
#endif
    failures += test_ic_proof_generation_prefers_ram_when_it_fits();
#if !defined(_WIN32)
#if defined(__linux__)
    failures += test_ic_platform_file_clone_contract();
#endif
    failures += test_ic_proof_dependency_crosses_filesystems();
    failures += test_ic_proof_optional_dependencies();
    failures += test_ic_proof_checker_binaries();
    failures += test_ic_proof_dependency_relative_links();
    failures += test_ic_proof_dependency_link_refusals();
    failures += test_ic_ram_scratch_reservations_hold_under_concurrency();
#endif
#if !defined(_WIN32)
    failures += test_pw_empty_pool_skips_identity();
    failures += test_pw_next_proof_seeds_from_the_finished_generation();
    failures += test_pw_identity_mismatch_stays_cold_with_its_reason();
    failures += test_pw_live_donor_is_never_seeded_from();
    failures += test_pw_authoritative_proof_refuses_same_uid_donor();
    failures += test_pw_orphan_gitdir_record_framing();
    failures += test_ic_proof_request_exact_extent();
    failures += test_ic_proof_text_readers_refuse_nul();
    failures += test_pw_plan_rejects_hidden_fields();
#endif
    ic_shard_cleanup();
    return failures;
}

static int ic_run_status(void)
{
    ic_isolate_state_root();
#if !defined(_WIN32)
    int failures = 0;
    failures += test_ic_proof_retry();
    failures += test_ic_proof_status_execution_projection();
    return failures;
#else
    printf("SKIP (proof status fixtures require POSIX processes)\n");
    return 0;
#endif
}

int test_impact_composition(void)
{
    int failures = ic_run_shard_01();
    failures += ic_run_shard_04();
    failures += ic_run_shard_07(true);
    failures += ic_run_shard_06();
    failures += ic_run_shard_05();
    failures += ic_run_status();
    return failures;
}

int test_impact_composition_shard_01(void) { return ic_run_shard_01(); }
int test_impact_composition_shard_02(void)
{
    ic_isolate_state_root();
    return ic_run_bundle();
}
int test_impact_composition_shard_03(void) { return ic_run_status(); }
int test_impact_composition_shard_04(void) { return ic_run_shard_04(); }
int test_impact_composition_shard_05(void) { return ic_run_shard_05(); }
int test_impact_composition_shard_06(void) { return ic_run_shard_06(); }
int test_impact_composition_shard_07(void) { return ic_run_shard_07(false); }
