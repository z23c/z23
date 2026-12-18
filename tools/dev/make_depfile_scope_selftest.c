/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Prove real Makefile depfile selection and header invalidation.
 */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>
#ifndef _WIN32
#include <ftw.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif
#include "make_depfile_scope_process.h"

static const char *root, *work;
static size_t text_used;
static const char *profiles[] = {"build-only", "dev", "test-fast", "test-strict", "node-c23"};
static const char source_record[] =
    "0000000000000000000000000000000000000000000000000000000000000000 1 "
    "0000000000000000000000000000000000000000000000000000000000000000";

static const char fixture_compiler[] = "BUILD_COMPILER_ID=0000000000000000000000000000000000000000000000000000000000000000";
static const char fixture_system[] = "BUILD_SYSTEM_ID=0000000000000000000000000000000000000000000000000000000000000000";
static const char fixture_epoch[] = "zcl_compile_epoch=0000000000000000000000000000000000000000000000000000000000000000";

/* Depfile and parse-guard probes need only one source per unrelated Make graph. */
#define FIXTURE_SOURCES \
    "ALL_SRCS=tools/dev/make_depfile_scope_selftest.c", \
    "TEST_SRCS_NO_MAIN=tools/dev/make_depfile_scope_selftest.c", \
    "SPEC_SRCS=tools/dev/make_depfile_scope_selftest.c", \
    "CHAOS_SIM_SRCS=tools/dev/make_depfile_scope_selftest.c"

static void fail(const char *message)
{
    fprintf(stderr, "make-depfile-scope-selftest: FAIL: %s\n", message);
    exit(1);
}

/* This bounded arena owns argv and path strings until all children finish. */
static char *text(const char *format, ...)
{
    static char arena[1024][8192];
    if (text_used == 1024) fail("fixture string arena exhausted");
    char *out = arena[text_used++];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(out, 8192, format, args);
    va_end(args);
    if (n < 0 || n >= 8192) fail("fixture string overflow");
    return out;
}

/* Phase-local paths and argv expire only after every child is reaped. */
#ifdef _WIN32
static void text_rewind(size_t mark)
{
    if (probe_count) fail("cannot reuse fixture strings with outstanding probes");
    text_used = mark;
}
#endif

/* Make syntax needs escaping even though process arguments use no shell. */
static char *make_path(const char *path)
{
    char *out = text("%s", "");
    size_t n = 0;
    for (const char *p = path; *p; ++p) {
        if (*p == '\n' || *p == '\r' || n + 3 >= 8192)
            fail("unrepresentable Make fixture path");
        if (strchr(" \\#:", *p)) out[n++] = '\\';
        if (*p == '$') out[n++] = '$';
        out[n++] = *p;
    }
    out[n] = 0;
    return out;
}

static void put(const char *path, time_t stamp, const char *format, ...)
{
    FILE *file = fopen(path, "wb");
    if (!file) fail(text("cannot create %s: %s", path, strerror(errno)));
    va_list args;
    va_start(args, format);
    int n = vfprintf(file, format, args);
    va_end(args);
    if (fclose(file) != 0 || n < 0) fail("fixture write failed");
    struct utimbuf times = {stamp, stamp};
    if (stamp && utime(path, &times) != 0) fail("fixture timestamp failed");
}

static void directory(const char *path)
{
#ifdef _WIN32
    int rc = _mkdir(path);
#else
    int rc = mkdir(path, 0700);
#endif
    if (rc != 0 && errno != EEXIST) fail(text("cannot create directory %s", path));
}

static char *output(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file || fseek(file, 0, SEEK_END) != 0) fail("cannot open probe output");
    long size = ftell(file);
    if (size < 0 || size > 128 * 1024 * 1024 || fseek(file, 0, SEEK_SET) != 0)
        fail("probe output size invalid");
    /* Standalone fixture: no node allocator/logging linkage; checked and freed by the caller. */
    char *data = malloc((size_t)size + 1); // raw-alloc-ok:standalone-test-fixture
    if (!data) fail("probe output allocation failed");
    size_t got = fread(data, 1, (size_t)size, file);
    int closed = fclose(file);
    if (got != (size_t)size || closed != 0) fail("probe output read failed");
    data[got] = 0;
    return data;
}

static void setup(void)
{
    for (size_t i = 0; i < 5; ++i) {
        char *object = text("%s/%s.o", work, profiles[i]);
        char *header = text("%s/%s.h", work, profiles[i]);
        put(object, 1577836800, "");
        put(header, 1609459200, "");
        put(text("%s/%s.d", work, profiles[i]), 1577836800,
            "%s: %s\n", make_path(object), make_path(header));
    }
    const char *ready[] = {"dev.complete", "test-fast.candidate", "test-fast.rsp",
        "test-strict.candidate", "test-strict.rsp", "node-c23.rsp"};
    for (size_t i = 0; i < 6; ++i) put(text("%s/%s", work, ready[i]), 1640995200, "");
    FILE *file = fopen(text("%s/probe.mk", work), "wb");
    if (!file) fail("cannot create probe Makefile");
    /* Make 4.4 exports command-line variables to $(shell). Only an explicit
     * probe-variable expansion should fire these lazy failure sentinels. */
    fputs("unexport ZCL_SOURCE_IDENTITY_SESSION ZCL_TOR_READY_PROBE\n", file);
    fprintf(file, "include %s/Makefile\n", make_path(root));
    for (size_t i = 0; i < 5; ++i)
        fprintf(file, "%s/%s.o:\n\t@echo ZCL_DEP_REBUILD=%s\n", make_path(work), profiles[i], profiles[i]);
    fprintf(file, "ZCL_DEP_PROBE_OBJECTS := ");
    for (size_t i = 0; i < 5; ++i) fprintf(file, "%s/%s.o ", make_path(work), profiles[i]);
    fprintf(file, "\nfast-compile build-only t-fast t-fast-exact t t-fast-locked t-fast-exact-locked t-locked t-list dev-failure-execution-id: $(ZCL_DEP_PROBE_OBJECTS)\n"
        "t-hotswap hotswap-test-so: $(ZCL_DEP_PROBE_OBJECTS)\n\t@:\n"
        "zclassic23 z23 z23-package-verify help dev-proof-bundle-prefork templates-no-touch-selftest: $(ZCL_DEP_PROBE_OBJECTS)\n"
        "presentation-macos-smoke test-guest-port native-tunnel fbsh: $(ZCL_DEP_PROBE_OBJECTS)\n"
        "zcl-depfile-unknown zcl-depfile-default: $(ZCL_DEP_PROBE_OBJECTS)\n\t@:\n"
        ".DEFAULT_GOAL := zcl-depfile-default\n"
        "$(info ZCL_EPOCH_PROBE=[$(ZCL_EPOCH_PROFILES)])\n"
        "$(info ZCL_DEP_PROFILES_PROBE=[$(ZCL_DEPFILE_PROFILES)])\n");
    if (ferror(file) || fclose(file) != 0) fail("probe Makefile write failed");
}

static bool profile_bundle_query(const char *name)
{
    return strstr(name, "bundle") != NULL || strstr(name, "union") != NULL;
}

static bool profile_probe_ok(const char *name, int rc)
{
    return rc == 0 || (rc == 1 && profile_bundle_query(name));
}

static void profile_bundle_dep_assert(const char *name, unsigned mask, const char *data)
{
    const char *expected = mask == 31 ?
        "build-only dev test-fast test-strict coverage fuzz node-c23" :
        mask == 2 ? "dev" : "dev test-fast node-c23";
    if (!strstr(data, text("ZCL_DEP_PROFILES_PROBE=[%s]", expected)))
        fail(text("probe=%s depfile profiles expected=[%s]", name, expected));
}

static void profile_rebuild_assert(const char *name, unsigned mask, const char *data)
{
    for (size_t j = 0; j < 5; ++j) {
        bool present = strstr(data, text("ZCL_DEP_REBUILD=%s", profiles[j])) != NULL;
        if (present != ((mask & (1u << j)) != 0)) {
            fprintf(stderr, "%s\n", data);
            fail(text("probe=%s profile=%s present=%d expected=%d", name, profiles[j],
                present, (mask & (1u << j)) != 0));
        }
    }
}

static void profile_assert_output(const char *name, unsigned mask, const char *epoch,
                                  const char *data)
{
    if (epoch && !strstr(data, text("ZCL_EPOCH_PROBE=[%s]", epoch))) {
        fprintf(stderr, "%s\n", data);
        fail(text("probe=%s epoch expected=[%s]", name, epoch));
    }
    if (profile_bundle_query(name))
        profile_bundle_dep_assert(name, mask, data);
    else
        profile_rebuild_assert(name, mask, data);
}

struct profile_probe {const char *name; unsigned mask; const char *goals[4]; const char *epoch;};

static void profile_batch(const struct profile_probe *probes, size_t count);

static void profile_probes(void)
{
    static const struct profile_probe probes[] = {
        {"dev", 2, {"fast-compile"}, NULL}, {"build", 1, {"build-only"}, NULL},
        {"fast-outer", 0, {"t-fast", "ONLY=boot_phase"}, NULL},
        {"fast-exact-outer", 0, {"t-fast-exact", "ONLY=test_boot_phase"}, NULL},
        {"strict-outer", 0, {"t", "ONLY=boot_phase"}, NULL},
        {"t-list", 0, {"t-list", "ONLY=boot_phase"}, NULL},
        {"fast-locked", 4, {"t-fast-locked", "ONLY=boot_phase", "ZCL_CHECKOUT_LOCK_HELD=1"}, NULL},
        {"fast-exact-locked", 4, {"t-fast-exact-locked", "EXACT_ONLY_MATCHED=test_boot_phase", "ZCL_CHECKOUT_LOCK_HELD=1"}, NULL},
        {"strict-locked", 8, {"t-locked", "ONLY=boot_phase", "ZCL_CHECKOUT_LOCK_HELD=1"}, NULL},
        {"build-fast-mixed", 31, {"build-only", "t-fast", "ONLY=boot_phase"}, NULL},
        {"failure-id", 0, {"dev-failure-execution-id"}, NULL},
        {"hot-loop", 0, {"t-hotswap", "ONLY=boot_phase"}, NULL},
        {"hot-module", 0, {"hotswap-test-so"}, NULL},
        {"hot-both", 0, {"t-hotswap", "hotswap-test-so", "ONLY=boot_phase"}, NULL},
        {"hot-mixed", 31, {"t-hotswap", "t-fast", "ONLY=boot_phase"}, NULL},
        {"node", 16, {"zclassic23"}, "node-c23"}, {"node-alias", 16, {"z23"}, "node-c23"},
        {"verifier", 16, {"z23-package-verify"}, "node-c23"},
        {"bundle", 22, {"dev-proof-bundle-prefork"}, "dev test-fast node-c23"},
        {"bundle-node", 22, {"dev-proof-bundle-prefork", "z23"}, "dev test-fast node-c23"},
        {"node-bundle", 22, {"z23", "dev-proof-bundle-prefork"}, "dev test-fast node-c23"},
        {"bundle-repeat", 22, {"z23", "dev-proof-bundle-prefork", "z23"}, "dev test-fast node-c23"},
        {"bundle-header", 22, {"dev-proof-bundle-prefork", "z23", "contexts/explorer/views/include/views/site_css.h"}, "dev test-fast node-c23"},
        {"bundle-unknown", 31, {"dev-proof-bundle-prefork", "z23", "zcl-depfile-unknown"}, "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23"},
        {"union-header", 2, {"lint-fast-preflight", "contexts/explorer/views/include/views/site_css.h"}, "dev"},
        {"union-dev-bin", 2, {"dev-bin"}, "dev"},
        {"union-z23-dev", 2, {"z23-dev"}, "dev"},
        {"union-mixed", 31, {"lint-fast-preflight", "zcl-depfile-unknown"}, "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23"},
        {"mixed", 31, {"fast-compile", "build-only"}, NULL},
        {"unknown", 31, {"zcl-depfile-unknown"}, NULL}, {"default", 16, {NULL}, NULL},
        {"header-node", 16, {"contexts/explorer/views/include/views/site_css.h", "z23"}, "node-c23"},
        {"node-header", 16, {"z23", "contexts/explorer/views/include/views/site_css.h"}, "node-c23"},
        {"stamp-node", 16, {"build/identity/gen-stamps/site_css.stamp", "z23"}, "node-c23"},
        {"node-stamp", 16, {"z23", "build/identity/gen-stamps/site_css.stamp"}, "node-c23"},
        /* Help consumes no objects, including with generated-header companions. */
        {"header-help", 0, {"contexts/explorer/views/include/views/site_css.h", "help"}, ""},
        {"help-header", 0, {"help", "contexts/explorer/views/include/views/site_css.h"}, ""},
        {"help", 0, {"help"}, ""},
        {"templates-only", 0, {"templates-no-touch-selftest"}, ""},
        {"mac-surface", 0, {"presentation-macos-smoke"}, ""},
        {"guest-port", 0, {"test-guest-port"}, ""},
        {"host-tunnel", 0, {"native-tunnel"}, ""},
        {"host-shell", 0, {"fbsh"}, ""},
        {"host-mixed", 31, {"fbsh", "z23"},
            "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23"},
        {"templates-mixed", 31, {"templates-no-touch-selftest", "zcl-depfile-unknown"},
            "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23"},
        {"header-unknown", 31, {"contexts/explorer/views/include/views/site_css.h", "zcl-depfile-unknown"}, "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23"},
        {"header-mixed", 31, {"contexts/explorer/views/include/views/site_css.h", "fast-compile", "build-only"}, "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23"}
    };
    enum { count = sizeof(probes) / sizeof(probes[0]) };
    for (size_t i = 0; i < count; i += probe_capacity) {
        size_t mark = text_used;
        size_t remaining = count - i;
        profile_batch(probes + i, remaining < probe_capacity ? remaining : probe_capacity);
        text_used = mark; /* All children reaped, paths consumed. */
    }
}

static void profile_batch(const struct profile_probe *probes, size_t count)
{
    size_t children[probe_capacity];
    const char *logs[probe_capacity];
    for (size_t i = 0; i < count; ++i) {
        char *scratch = text("%s/%s.scratch", work, probes[i].name);
        directory(scratch);
        /* native-tunnel has an order-only BIN_DIR prerequisite even in a dry run. */
        if (probes[i].goals[0] && strcmp(probes[i].goals[0], "native-tunnel") == 0) {
            directory(text("%s/build", scratch));
            directory(text("%s/build/bin", scratch));
        }
        logs[i] = text("%s/%s.out", work, probes[i].name);
        const char *argv[48] = {"make", "-f", text("%s/probe.mk", work), "--no-print-directory", profile_bundle_query(probes[i].name) ? "-q" : "-n",
            probes[i].epoch ? "BUILD_EPOCH_CLEAN_ONLY=0" : "ZCL_STANDALONE_CLEAN=1", text("BUILD_SOURCE_RECORD=%s", source_record),
            text("BUILD_DIR=%s/build", scratch), text("BIN_DIR=%s/build/bin", scratch),
            "VIEW_GEN_HEADERS=", "VIEW_GEN_HEADERS_EARLY=", "VENDOR_LIBS=", "ZCL_TOR=stub", FIXTURE_SOURCES};
        size_t n = 17;
        const char *variables[] = {"ALL_OBJS=build-only.o", "DEV_OBJS=dev.o", "DEV_OBJ_COMPLETE=dev.complete",
            "TEST_PARALLEL_FAST_OBJS=test-fast.o", "TEST_PARALLEL_FAST_CANDIDATE=test-fast.candidate",
            "TEST_PARALLEL_FAST_LINK_RSP=test-fast.rsp", "TEST_PARALLEL_REL_OBJS=test-strict.o",
            "TEST_PARALLEL_REL_CANDIDATE=test-strict.candidate", "TEST_PARALLEL_REL_LINK_RSP=test-strict.rsp",
            "NODE_C23_OBJS=node-c23.o", "NODE_C23_PACKAGE_VERIFY_OBJ=node-c23.o", "NODE_C23_LINK_RSP=node-c23.rsp"};
        for (size_t j = 0; j < 12; ++j) {
            const char *equal = strchr(variables[j], '=');
            argv[n++] = text("%.*s=%s/%s", (int)(equal - variables[j]), variables[j], work, equal + 1);
        }
        if (probes[i].epoch) {
            argv[n++] = "-o";
            argv[n++] = "contexts/explorer/views/include/views/site_css.h";
            argv[n++] = "-o";
            argv[n++] = "build/identity/gen-stamps/site_css.stamp";
            argv[n++] = fixture_compiler;
            argv[n++] = fixture_system;
            argv[n++] = fixture_epoch;
        }
        for (size_t j = 0; j < 4 && probes[i].goals[j]; ++j) argv[n++] = probes[i].goals[j];
        argv[n] = NULL;
        children[i] = probe_start(argv, logs[i], false);
    }
    bool failed = false;
    for (size_t i = 0; i < count; ++i) {
        if (!profile_probe_ok(probes[i].name, probe_wait(children[i]))) {
            char *data = output(logs[i]);
            fprintf(stderr, "%s\nMake probe failed: %s\n", data, probes[i].name);
            free(data);
            failed = true;
        }
    }
    if (failed) fail("Make profile probe failed");
    for (size_t i = 0; i < count; ++i) {
        char *data = output(logs[i]);
        profile_assert_output(probes[i].name, probes[i].mask, probes[i].epoch, data);
        free(data);
    }
    probe_count = 0; /* all profile children were reaped; reuse the bounded slots */
}

struct binding_probe { size_t child; const char *log, *exporter; };

static struct binding_probe binding_probe_start(size_t i)
{
    char *base = text("%s/binding-%zu", work, i);
    directory(base);
    char *objects = text("%s/objects", base);
    directory(objects);
    const char *parts[] = {"platform", "modules", "base", "src"};
    char *parent = objects;
    for (size_t i = 0; i < 4; ++i) {parent = text("%s/%s", parent, parts[i]); directory(parent);}
    char *object = text("%s/cleanse.o", parent);
    char *bin = text("%s/bin", base);
    directory(bin);
    char *exporter = text("%s/native-tunnel-export", bin);
    char *header = text("%s/actual-include.h", base);
    put(object, 1893456000, "");
    put(exporter, 1893456000, "");
    put(header, 0, "");
    char *generated = text("%s/generated.h", base);
    put(generated, 1577836800, "");
    if (i != 5)
        put(text("%s/cleanse.d", parent), 0, "%s: platform/modules/base/src/cleanse.c %s%s\n",
            make_path(object), make_path(header), i == 4 ? text(" %s", make_path(generated)) : "");
    char *makefile = text("%s/probe.mk", base);
    put(makefile, 0, "include %s/Makefile\n", make_path(root));
    const char *argv[48] = {"make", "-f", makefile, "--no-print-directory", "-n",
            "-o", "Makefile", "-o", "tools/native_tunnel_sources.def",
            "-o", "contexts/wallet/views/include/views/wallet_templates_gen.h",
            "-o", "contexts/explorer/views/include/views/site_css.h",
            "-o", "contexts/commons/views/include/views/install_script_gen.h",
            "ZCL_STANDALONE_CLEAN=1", text("BUILD_SOURCE_RECORD=%s", source_record),
            "ZCL_EPOCH_PROFILES=", "ZCL_DEPFILE_PROFILES=build-only", text("BUILD_DIR=%s/build", base),
            text("BIN_DIR=%s", bin), text("OBJ_DIR=%s", objects), "BUILD_ONLY_LEASE=",
            "BUILD_FAST_EPOCH_OBJECT_PREREQ=", "BUILD_FAST_EPOCH_OBJECT_COMMAND=echo ZCL_BINDING_OBJECT_REBUILD",
            object, exporter, NULL};
    size_t n = 27;
    argv[n++] = text("ALL_OBJS=%s", object);
    argv[n++] = text("VIEW_GEN_HEADERS=contexts/wallet/views/include/views/wallet_templates_gen.h "
                     "contexts/explorer/views/include/views/site_css.h "
                     "contexts/commons/views/include/views/install_script_gen.h "
                     "tools/dev/native_tunnel_export_binding.h %s", generated);
    if (i) {
        argv[n++] = "-W";
        argv[n++] = i == 1 ? "tools/dev/native_tunnel_export_binding.h" :
                    i == 2 ? header : generated;
    }
    argv[n] = NULL;
    char *log = text("%s/probe.out", base);
    return (struct binding_probe){probe_start(argv, log, false), log, exporter};
}

static void binding_probes(void)
{
    struct binding_probe probes[6];
    for (size_t i = 0; i < 6; ++i) probes[i] = binding_probe_start(i);
    for (size_t i = 0; i < 6; ++i) {
        int rc = probe_wait(probes[i].child);
        char *data = output(probes[i].log);
        bool rebuild = strstr(data, "ZCL_BINDING_OBJECT_REBUILD") != NULL;
        bool link = strstr(data, text("-o %s", probes[i].exporter)) != NULL;
        bool expected_rebuild = i == 2 || i == 4 || i == 5;
        bool expected_link = i == 1;
        if (rc != 0 || rebuild != expected_rebuild || (i < 2 && link != expected_link)) {
            fprintf(stderr, "%s\n", data);
            fail(text("binding probe %zu failed (status=%d object=%d exporter=%d)", i, rc, rebuild, link));
        }
        free(data);
    }
    probe_count = 0; /* All isolated cases were reaped. */
}

static void profile_values(char *data, char **epoch, char **depfiles)
{
    char *line = data;
    while (line && *line) {
        char *next = strchr(line, '\n');
        if (next) *next++ = 0;
        const char *names[] = {"ZCL_EPOCH_PROFILES", "ZCL_DEPFILE_PROFILES"};
        for (size_t j = 0; j < 2; ++j) {
            size_t n = strlen(names[j]);
            if (strncmp(line, names[j], n) != 0 || line[n] != ' ') continue;
            char *value = line + n + 1;
            if (*value == ':') ++value;
            if (*value++ != '=') continue;
            if (*value == ' ') ++value;
            if (j == 0) *epoch = value; else *depfiles = value;
        }
        line = next;
    }
}

static void consistency_probes(void)
{
    const char *goals[] = {"lint", "lint-preflight", "lint-fast-preflight", "ff", "dev-bin", "dev-proof-bundle",
        "fast-compile", "dev-build-only", "dev-package-verifier"};
    char *makefile = text("%s/consistency.mk", work);
    /* Read the real goal-dependent values after inclusion without dumping
     * hundreds of megabytes of unrelated Make database. On a Make restart,
     * profile_values keeps the last emitted records, as for the old -pn dump. */
    put(makefile, 0, "include %s/Makefile\n"
        "$(info ZCL_EPOCH_PROFILES := $(ZCL_EPOCH_PROFILES))\n"
        "$(info ZCL_DEPFILE_PROFILES := $(ZCL_DEPFILE_PROFILES))\n", make_path(root));
    enum { count = sizeof(goals) / sizeof(goals[0]) };
    const char *logs[count];
    for (size_t i = 0; i < count; ++i) {
        /* Query parsed profile selection without printing or running recipes.
         * Keep bootstrap vendor inputs disabled, as in the old dry-run. */
        const char *argv[] = {"make", "-f", makefile, "-q", "--no-print-directory",
                              /* Even -q remakes included headers. Use the profile
                               * fixture inputs and leave both selectors live. */
                              "VIEW_GEN_HEADERS=", "VIEW_GEN_HEADERS_EARLY=",
                              text("BUILD_SOURCE_RECORD=%s", source_record),
                              fixture_compiler, fixture_system, fixture_epoch,
                              "VENDOR_LIBS=", "ZCL_TOR=stub", FIXTURE_SOURCES, goals[i], NULL};
        logs[i] = text("%s/consistency.%s", work, goals[i]);
        /* Use the checkout build directory and serialize these queries.
         * Stale targets may give a nonzero status; the records are authoritative. */
        (void)probe_wait(probe_start(argv, logs[i], true));
    }
    for (size_t i = 0; i < count; ++i) {
        char *data = output(logs[i]);
        char *epoch = NULL, *depfiles = NULL;
        profile_values(data, &epoch, &depfiles);
        if (!epoch || !*epoch) fail(text("cannot read epoch profiles for goal %s", goals[i]));
        char *save = NULL;
        for (char *profile = strtok_r(epoch, " \t\r", &save); profile; profile = strtok_r(NULL, " \t\r", &save)) {
            char *needle = text(" %s ", profile);
            if (!depfiles || !strstr(text(" %s ", depfiles), needle))
                fail(text("goal %s builds %s but imports depfiles only for: %s", goals[i], profile, depfiles ? depfiles : "nothing"));
        }
        free(data);
    }
    probe_count = 0;
}

static const char *const tor_header_goals[] = {
    "contexts/wallet/views/include/views/wallet_templates_gen.h",
    "contexts/explorer/views/include/views/site_css.h",
    "contexts/commons/views/include/views/install_script_gen.h",
    "tools/dev/native_tunnel_export_binding.h",
    "engine/composition/include/config/native_command_handlers_gen.h",
    "build/identity/gen-stamps/wallet_templates.stamp",
    "build/identity/gen-stamps/site_css.stamp",
    "build/identity/gen-stamps/install_script.stamp",
    "build/identity/gen-stamps/native_tunnel_export_binding.stamp",
    "build/identity/gen-stamps/native_command_handlers.stamp",
};

static size_t tor_probe_start(size_t i, const char *first, const char *second,
                              bool invalid, const char *log)
{
    const char *argv[48] = {"make", "-f", text("%s/probe.mk", work),
                            "--no-print-directory", "-n", FIXTURE_SOURCES};
    size_t n = 9;
    for (size_t j = 0; j < sizeof tor_header_goals / sizeof tor_header_goals[0]; j++) {
        argv[n++] = "-o";
        argv[n++] = tor_header_goals[j];
    }
    argv[n++] = "VENDOR_LIBS=";
    argv[n++] = "VIEW_GEN_HEADERS=";
    argv[n++] = "VIEW_GEN_HEADERS_EARLY=";
    argv[n++] = text("BUILD_SOURCE_RECORD=%s", source_record);
    argv[n++] = fixture_compiler;
    argv[n++] = fixture_system;
    argv[n++] = fixture_epoch;
    argv[n++] = invalid ? "ZCL_TOR=invalid" : "ZCL_TOR=full";
    argv[n++] = "ZCL_TOR_READY_PROBE=$(error TOR_SENTINEL)";
    argv[n++] = text("BUILD_DIR=%s/tor-%zu/build", work, i);
    if (first) argv[n++] = first;
    if (second) argv[n++] = second;
    argv[n] = NULL;
    return probe_start(argv, log, false);
}

static void tor_guard_probes(void)
{
    struct { const char *first, *second; bool sentinel, invalid; } cases[17] = {0};
    for (size_t i = 0; i < 10; i++) cases[i].first = tor_header_goals[i];
    cases[10].first = tor_header_goals[1]; cases[10].second = "help";
    cases[11].first = "help"; cases[11].second = tor_header_goals[1];
    cases[12].first = tor_header_goals[1]; cases[12].second = "z23"; cases[12].sentinel = true;
    cases[13].first = "z23"; cases[13].second = tor_header_goals[1]; cases[13].sentinel = true;
    cases[14].first = "zcl-depfile-unknown"; cases[14].sentinel = true;
    cases[15].sentinel = true;
    cases[16].first = tor_header_goals[1]; cases[16].invalid = true;
    size_t children[17];
    const char *logs[17];
    probe_count = 0; /* prior probes have all been reaped */
    for (size_t i = 0; i < 17; i++) {
        logs[i] = text("%s/tor-guard-%zu.out", work, i);
        children[i] = tor_probe_start(i, cases[i].first, cases[i].second,
                                      cases[i].invalid, logs[i]);
    }
    bool failed = false;
    for (size_t i = 0; i < 17; i++) {
        int rc = probe_wait(children[i]);
        char *data = output(logs[i]);
        bool sentinel = strstr(data, "TOR_SENTINEL") != NULL;
        bool invalid = strstr(data, "ZCL_TOR must be") != NULL;
        bool ok = cases[i].invalid ? rc == 2 && invalid && !sentinel :
                  cases[i].sentinel ? rc == 2 && sentinel : rc == 0 && !sentinel;
        if (!ok) {
            fprintf(stderr, "tor guard case=%zu rc=%d sentinel=%d invalid=%d\n%s\n",
                    i, rc, sentinel, invalid, data);
            failed = true;
        }
        free(data);
    }
    if (failed) fail("Tor bootstrap guard probe failed");
    probe_count = 0;
}

struct prime_case {
    const char *first, *second;
    bool sentinel;
};

static const struct prime_case prime_cases[] = {
    {"worktree-prime", NULL, false},
    {"worktree-prime-selftest", NULL, false},
    {"worktree-prime", "worktree-prime-selftest", false},
    {"worktree-prime-selftest", "worktree-prime", false},
    {"worktree-prime", "z23", true}, {"z23", "worktree-prime", true},
    {"worktree-prime", "help", true}, {"help", "worktree-prime", true},
    {"worktree-prime", "zcl-depfile-unknown", true},
    {"zcl-depfile-unknown", "worktree-prime", true},
    {NULL, NULL, true},
};

static size_t prime_probe_start(size_t i, bool capture, const char *log)
{
    const char *argv[40] = {"make", "-f", text("%s/probe.mk", work),
                            "--no-print-directory", "-n", FIXTURE_SOURCES};
    size_t n = 9;
    const char *old[] = {"worktree-prime", "worktree-prime-selftest", "z23", "help",
                         "zcl-depfile-unknown", "zcl-depfile-default"};
    for (size_t j = 0; j < sizeof old / sizeof old[0]; j++) {
        argv[n++] = "-o";
        argv[n++] = old[j];
    }
    argv[n++] = "VENDOR_LIBS=";
    argv[n++] = "VIEW_GEN_HEADERS=";
    argv[n++] = "VIEW_GEN_HEADERS_EARLY=";
    argv[n++] = "ZCL_TOR=stub";
    argv[n++] = fixture_compiler;
    argv[n++] = fixture_system;
    argv[n++] = fixture_epoch;
    argv[n++] = text("BUILD_DIR=%s/prime-%zu/build", work, i);
    argv[n++] = capture ? "VIEW_BOOTSTRAP_MK=" :
                          text("VIEW_BOOTSTRAP_MK=%s", make_path(text("%s/prime-view-sentinel.mk", work)));
    argv[n++] = capture ? "ZCL_SOURCE_IDENTITY_SESSION=$(error PRIME_CAPTURE_SENTINEL)" :
                          text("BUILD_SOURCE_RECORD=%s", source_record);
    if (prime_cases[i].first) argv[n++] = prime_cases[i].first;
    if (prime_cases[i].second) argv[n++] = prime_cases[i].second;
    argv[n] = NULL;
    return probe_start(argv, log, false);
}

static void prime_guard_probes(void)
{
    enum { count = sizeof prime_cases / sizeof prime_cases[0] };
    size_t children[2][count];
    const char *logs[2][count];
    put(text("%s/prime-view-sentinel.mk", work), 0, "%s\n", "$(error PRIME_VIEW_SENTINEL)");
    probe_count = 0; /* all previous probes were reaped */
    for (size_t mode = 0; mode < 2; mode++) {
        for (size_t i = 0; i < count; i++) {
            logs[mode][i] = text("%s/prime-guard-%zu-%zu.out", work, mode, i);
            children[mode][i] = prime_probe_start(i, mode != 0, logs[mode][i]);
        }
        /* Both modes use the same per-case build directory. */
        for (size_t i = 0; i < count; i++) (void)probe_wait(children[mode][i]);
    }
    bool failed = false;
    for (size_t mode = 0; mode < 2; mode++)
        for (size_t i = 0; i < count; i++) {
            int rc = probe_wait(children[mode][i]);
            char *data = output(logs[mode][i]);
            const char *marker = mode ? "PRIME_CAPTURE_SENTINEL" : "PRIME_VIEW_SENTINEL";
            bool hit = strstr(data, marker) != NULL;
            bool ok = prime_cases[i].sentinel ? rc == 2 && hit : rc == 0 && !hit;
            if (!ok) {
                fprintf(stderr, "prime guard mode=%zu case=%zu rc=%d sentinel=%d\n%s\n",
                        mode, i, rc, hit, data);
                failed = true;
            }
            free(data);
        }
    if (failed) fail("worktree-prime parse guard probe failed");
    probe_count = 0;
}

/* These probes own their Make argv. A parent test build freezes its source
 * record through recursive Make flags; inheriting that override would skip
 * the source capture that the prime-guard sentinel is meant to exercise.
 * Keep explicit probe arguments and other build environment inputs intact. */
static void isolate_make_options(void)
{
    const char *const names[] = {"MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "GNUMAKEFLAGS"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
#ifdef _WIN32
        int rc = _putenv(text("%s=", names[i]));
#else
        int rc = unsetenv(names[i]);
#endif
        if (rc != 0) fail(text("cannot clear inherited %s: %s", names[i], strerror(errno)));
    }
}

/* The directly compiled engine tool must not select unrelated object epochs. */
static void engine_probe_setup(void)
{
    FILE *f = fopen(text("%s/engine.mk", work), "wb");
    if (!f) fail("cannot create engine probe Makefile");
    fprintf(f, "include %s/probe.mk\n", make_path(work));
    fputs("engine-unit $(BIN_DIR)/z23-engine-unit $(BIN_DIR)/zclassic23-engine-unit vendor-ready z23-bootstrap install-selftest $(BIN_DIR)/zcode-package-registry-check: $(ZCL_DEP_PROBE_OBJECTS)\n"
          "$(info ZCL_DEPFILES_PROBE=[$(ZCL_DEPFILE_PROFILES)])\n", f);
    bool bad = ferror(f) != 0;
    if (fclose(f) != 0) bad = true;
    if (bad) fail("engine probe Makefile write failed");
}

struct engine_probe_case {
    const char *name, *first, *second;
    bool custom, defaults, capture;
    unsigned mask;
    const char *epoch, *dep;
};

static size_t engine_source_args(const char *name, const char **argv, size_t n)
{
    const char *path = NULL;
    if (!strcmp(name, "alias")) path = "tools/engine_unit.c";
    if (!strcmp(name, "registry-source")) path = "tools/zcode_package_registry_check.c";
    if (!strcmp(name, "release-bootstrap-source")) path = "tools/install/z23_bootstrap.c";
    if (!strcmp(name, "release-install-source")) path = "tools/install/install_selftest.c";
    if (!strcmp(name, "release-install-header")) path = "tools/install/install_selftest.h";
    if (!strcmp(name, "vendor-source") || !strcmp(name, "vendor-header")) {
        argv[n++] = "HOST_CC=VENDOR_HOST_CC_SENTINEL";
        path = !strcmp(name, "vendor-source") ? "tools/dep_audit.c" :
               "platform/modules/util/src/spawn_binary_internal.h";
    }
    if (path) { argv[n++] = "-W"; argv[n++] = path; }
    return n;
}

static size_t engine_probe_start(const struct engine_probe_case *c, const char *log,
                                 bool natural_epoch, bool derived_bin,
                                 const char *extra_arg)
{
    const char *argv[52] = {"make", "-f", text("%s/engine.mk", work),
        "--no-print-directory", "-n", "-o", "/dev/null", "-o",
        "contexts/explorer/views/include/views/site_css.h", "VIEW_BOOTSTRAP_MK=/dev/null",
        "VIEW_GEN_HEADERS=", "VIEW_GEN_HEADERS_EARLY=", "VENDOR_LIBS=", "NODE_VENDOR_LIBS=",
        "ZCL_TOR=stub", "ZCL_USE_CCACHE=0", FIXTURE_SOURCES};
    size_t n = 20;
    if (!natural_epoch) argv[n++] = "BUILD_EPOCH_CLEAN_ONLY=0";
    argv[n++] = fixture_compiler;
    argv[n++] = fixture_system;
    argv[n++] = fixture_epoch;
    /* An included Makefile is remade even with -n. Keep vendor repair inert. */
    argv[n++] = "-o";
    argv[n++] = "build/identity/vendor-inputs-ready.mk";
    const char *variables[] = {"ALL_OBJS=build-only.o", "DEV_OBJS=dev.o", "DEV_OBJ_COMPLETE=dev.complete",
        "TEST_PARALLEL_FAST_OBJS=test-fast.o", "TEST_PARALLEL_FAST_CANDIDATE=test-fast.candidate",
        "TEST_PARALLEL_FAST_LINK_RSP=test-fast.rsp", "TEST_PARALLEL_REL_OBJS=test-strict.o",
        "TEST_PARALLEL_REL_CANDIDATE=test-strict.candidate", "TEST_PARALLEL_REL_LINK_RSP=test-strict.rsp",
        "NODE_C23_OBJS=node-c23.o", "NODE_C23_PACKAGE_VERIFY_OBJ=node-c23.o", "NODE_C23_LINK_RSP=node-c23.rsp"};
    for (size_t j = 0; j < sizeof(variables) / sizeof(variables[0]); ++j) {
        const char *equal = strchr(variables[j], '=');
        argv[n++] = text("%.*s=%s/%s", (int)(equal - variables[j]), variables[j], work, equal + 1);
    }
    if (c->custom) {
        argv[n++] = text("BUILD_DIR=%s/custom-build", work);
        if (!derived_bin)
            argv[n++] = text("BIN_DIR=%s/custom-bin", work);
    } else if (!c->defaults) {
        argv[n++] = text("BUILD_DIR=%s/engine-build", work);
        argv[n++] = text("BIN_DIR=%s/engine-bin", work);
    }
    argv[n++] = c->capture ? "ZCL_SOURCE_IDENTITY_SESSION=$(error ENGINE_CAPTURE_SENTINEL)" :
        "BUILD_SOURCE_RECORD=1111111111111111111111111111111111111111111111111111111111111111 1 2222222222222222222222222222222222222222222222222222222222222222";
    n = engine_source_args(c->name, argv, n);
    if (extra_arg) argv[n++] = extra_arg;
    if (c->first) argv[n++] = c->first;
    if (c->second) argv[n++] = c->second;
    argv[n] = NULL;
    return probe_start(argv, log, false);
}

static bool engine_probe_output(const struct engine_probe_case *c, const char *data,
                                int rc, bool expect_capture)
{
    if (expect_capture)
        return rc == 2 && strstr(data, "ENGINE_CAPTURE_SENTINEL") != NULL;
    if (rc != 0 || !strstr(data, text("ZCL_EPOCH_PROBE=[%s]", c->epoch)) ||
        !strstr(data, text("ZCL_DEPFILES_PROBE=[%s]", c->dep))) return false;
    for (size_t j = 0; j < 5; ++j) {
        bool present = strstr(data, text("ZCL_DEP_REBUILD=%s", profiles[j])) != NULL;
        if (present != ((c->mask & (1u << j)) != 0)) return false;
    }
    return true;
}

static void timings_scope_probes(void)
{
    const struct { struct engine_probe_case probe; bool capture, derived, bad_cc; const char *extra; } cases[] = {
        {{"timings-alias", "z23-timings", NULL, false, false, true, 0, "", ""}, false, false, false, NULL},
        {{"timings-binary", "build/bin/z23-timings", NULL, false, true, true, 0, "", ""}, false, false, false, NULL},
        {{"timings-custom-alias", "z23-timings", NULL, true, false, true, 0, "", ""}, false, false, false, NULL},
        {{"timings-custom", text("%s/custom-bin/z23-timings", work), NULL, true, false, true, 0, "", ""}, true, false, false, NULL},
        {{"timings-derived", text("%s/custom-build/bin/z23-timings", work), NULL, true, false, true, 0, "", ""}, true, true, false, NULL},
        {{"timings-node", "z23-timings", "z23", false, false, true, 0, "", ""}, true, false, false, NULL},
        {{"timings-unknown", "z23-timings", "zcl-depfile-unknown", false, false, true, 0, "", ""}, true, false, false, NULL},
        {{"timings-spoof", "z23-timings", "zcl-depfile-unknown", false, false, true, 0, "", ""}, true, false, false, "ZCL_TIMINGS_HELPER_ONLY=1"},
        {{"timings-toolchain", "z23-timings", NULL, false, false, true, 0, "", ""}, false, false, true, "CC=false"},
        {{"timings-first-build", "first-build-timing", NULL, false, false, true, 0, "", ""}, true, false, false, NULL},
        {{"timings-pr-check", "pr-check", NULL, false, false, true, 0, "", ""}, true, false, false, NULL},
        {{"nodectl-bundle", "bundle-bootstrap", NULL, false, false, true, 0, "", ""}, false, false, false, NULL},
        {{"nodectl-alias", "zcl-nodectl", NULL, false, false, true, 0, "", ""}, false, false, false, NULL},
        {{"nodectl-binary", "build/bin/zcl-nodectl", NULL, false, true, true, 0, "", ""}, false, false, false, NULL},
        {{"nodectl-custom", text("%s/custom-bin/zcl-nodectl", work), NULL, true, false, true, 0, "", ""}, true, false, false, NULL},
        {{"nodectl-node", "zcl-nodectl", "z23", false, false, true, 0, "", ""}, true, false, false, NULL},
        {{"nodectl-spoof", "zcl-nodectl", "zcl-depfile-unknown", false, false, true, 0, "", ""}, true, false, false, "ZCL_NODECTL_HELPER_ONLY=1"},
    };
    enum { count = sizeof(cases) / sizeof(cases[0]) };
    size_t children[count]; const char *logs[count];
    for (size_t i = 0; i < count; ++i) {
        logs[i] = text("%s/%s.out", work, cases[i].probe.name);
        children[i] = engine_probe_start(&cases[i].probe, logs[i], true, cases[i].derived, cases[i].extra);
    }
    for (size_t i = 0; i < count; ++i) {
        int rc = probe_wait(children[i]); char *data = output(logs[i]);
        bool ok = cases[i].bad_cc ? rc == 2 && strstr(data, "C23 toolchain check failed") :
            engine_probe_output(&cases[i].probe, data, rc, cases[i].capture);
        if (!strcmp(cases[i].probe.name, "timings-alias"))
            ok = ok && strstr(data, "-std=c23") && strstr(data, "-DZCL_TIMINGS_STANDALONE") &&
                strstr(data, "tools/dev/timings.c") && strstr(data, " -lm");
        if (!ok) {
            fprintf(stderr, "timings scope case=%s rc=%d\n%s\n", cases[i].probe.name, rc, data);
            free(data); fail("timings scope probe failed");
        }
        free(data);
    }
    probe_count = 0;
}

static bool vendor_audit_output(const char *data)
{
    const char *build = strstr(data, "tools/scripts/build_vendor.sh");
    const char *audit = strstr(data, "NODE_SECP_ARCHIVE=");
    return strstr(data, "VENDOR_HOST_CC_SENTINEL") && build && audit &&
        !strstr(build + 1, "tools/scripts/build_vendor.sh") &&
        !strstr(audit + 1, "NODE_SECP_ARCHIVE=") && strstr(audit, "/dep_audit");
}

static bool release_compile_output(const char *name, const char *data)
{
    if (!strcmp(name, "release-bootstrap-source"))
        return strstr(data, text(" -o %s/engine-bin/z23-bootstrap", work)) && strstr(data, "tools/install/z23_bootstrap.c") &&
            strstr(data, "vendor/lib/libssl.a") && strstr(data, "vendor/lib/libcrypto.a");
    if (!strcmp(name, "release-install-source") || !strcmp(name, "release-install-header"))
        return strstr(data, text("-o %s/engine-bin/install_selftest", work)) && strstr(data, "tools/install/install_selftest.c") &&
            strstr(data, "tools/install/install_selftest_proc.c");
    return true;
}

static void engine_scope_probes(void)
{
    static const char all_epoch[] = "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23";
    static const char all_dep[] = "build-only dev test-fast test-strict coverage fuzz node-c23";
    const char *header = "contexts/explorer/views/include/views/site_css.h";
    const struct engine_probe_case cases[] = {
        {"alias", "engine-unit", NULL, false, true, false, 0, "", ""},
        {"binary", "build/bin/z23-engine-unit", NULL, false, true, false, 0, "", ""},
        {"legacy", "build/bin/zclassic23-engine-unit", NULL, false, true, false, 0, "", ""},
        {"custom", text("%s/custom-bin/z23-engine-unit", work), NULL, true, false, false, 0, "", ""},
        {"custom-legacy", text("%s/custom-bin/zclassic23-engine-unit", work), NULL, true, false, false, 0, "", ""},
        {"custom-derived", text("%s/custom-build/bin/z23-engine-unit", work), NULL, true, false, false, 0, "", ""},
        {"header-first", header, "engine-unit", false, false, false, 0, "", ""},
        {"header-last", "engine-unit", header, false, false, false, 0, "", ""},
        {"mixed-node", "engine-unit", "z23", false, false, false, 31, all_epoch, all_dep},
        {"mixed-unknown", "engine-unit", "zcl-depfile-unknown", false, false, false, 31, all_epoch, all_dep},
        {"capture", "engine-unit", NULL, false, false, true, 0, "", ""},
        {"vendor-source", "vendor-ready", NULL, false, false, false, 0, "", ""},
        {"vendor-header", "vendor-ready", NULL, false, false, false, 0, "", ""},
        {"vendor-header-first", header, "vendor-ready", false, false, false, 0, "", ""},
        {"vendor-header-last", "vendor-ready", header, false, false, false, 0, "", ""},
        {"vendor-node", "vendor-ready", "z23", false, false, false, 31, all_epoch, all_dep},
        {"vendor-unknown", "vendor-ready", "zcl-depfile-unknown", false, false, false, 31, all_epoch, all_dep},
        {"vendor-default", NULL, NULL, false, false, false, 16, "node-c23", "node-c23"},
        {"vendor-capture", "vendor-ready", NULL, false, false, true, 0, "", ""},
        {"release-bootstrap-source", "z23-bootstrap", NULL, false, false, false, 0, "", ""},
        {"release-install-source", "install-selftest", NULL, false, false, false, 0, "", ""},
        {"release-install-header", "install-selftest", NULL, false, false, false, 0, "", ""},
        {"release-both", "z23-bootstrap", "install-selftest", false, false, false, 0, "", ""},
        {"release-both-reverse", "install-selftest", "z23-bootstrap", false, false, false, 0, "", ""},
        {"release-node", "z23-bootstrap", "z23", false, false, false, 31, all_epoch, all_dep},
        {"release-unknown", "install-selftest", "zcl-depfile-unknown", false, false, false, 31, all_epoch, all_dep},
        {"release-header", header, "z23-bootstrap", false, false, false, 31, all_epoch, all_dep},
        {"release-bootstrap-capture", "z23-bootstrap", NULL, false, false, true, 0, "", ""},
        {"release-install-capture", "install-selftest", NULL, false, false, true, 0, "", ""},
    };
    directory(text("%s/engine-bin", work));
    put(text("%s/engine-bin/dep_audit", work), 0, "fixture\n");
    put(text("%s/engine-bin/z23-bootstrap", work), 0, "fixture\n");
    put(text("%s/engine-bin/install_selftest", work), 0, "fixture\n");
    probe_count = 0;
    enum { count = sizeof(cases) / sizeof(cases[0]) };
    size_t children[count];
    const char *logs[count];
    for (size_t i = 0; i < count; ++i) {
        logs[i] = text("%s/engine-%s.out", work, cases[i].name);
        children[i] = engine_probe_start(&cases[i], logs[i], false,
                                         strcmp(cases[i].name, "custom-derived") == 0, NULL);
    }
    for (size_t i = 0; i < count; ++i) {
        int rc = probe_wait(children[i]);
        char *data = output(logs[i]);
        if (!engine_probe_output(&cases[i], data, rc, cases[i].capture)) {
            fprintf(stderr, "engine scope case=%s rc=%d\n%s\n", cases[i].name, rc, data);
            free(data); fail("engine scope probe failed");
        }
        if ((!strcmp(cases[i].name, "vendor-source") || !strcmp(cases[i].name, "vendor-header")) &&
            !vendor_audit_output(data)) {
            fprintf(stderr, "vendor audit case=%s output:\n%s\n", cases[i].name, data);
            free(data); fail("vendor source/header dry-run lost audit or vendor recipe");
        }
        if (!release_compile_output(cases[i].name, data)) {
            fprintf(stderr, "release compile case=%s output:\n%s\n", cases[i].name, data);
            free(data); fail("release dry compile lost source, header, or arguments");
        }
        if (!strcmp(cases[i].name, "alias") &&
            (!strstr(data, "-DZCL_BUILD_SOURCE_ID=") ||
             !strstr(data, "1111111111111111111111111111111111111111111111111111111111111111") ||
             !strstr(data, "-DZCL_BUILD_CLEAN=1") ||
             !strstr(data, "vendor/lib/libssl.a") || !strstr(data, "vendor/lib/libcrypto.a"))) {
            free(data); fail("engine dry compile lost source identity or TLS inputs");
        }
        free(data);
    }
    probe_count = 0; /* all engine probes were reaped */
}

static bool registry_compile_output(const char *data)
{
    return strstr(data, "tools/zcode_package_registry_check.c") &&
        strstr(data, "libsecp256k1") && strstr(data, "-std=c23") &&
        strstr(data, "-lpthread") && strstr(data, " -lm");
}
static void registry_scope_probes(void)
{
    static const char all_epoch[] = "build-only dev dev-asan dev-tsan test-fast test-strict test-asan test-tsan coverage node-c23";
    static const char all_dep[] = "build-only dev test-fast test-strict coverage fuzz node-c23";
    const char *header = "contexts/explorer/views/include/views/site_css.h";
    const char *tool = text("%s/engine-bin/zcode-package-registry-check", work);
    const struct engine_probe_case cases[] = {
        {"registry-source", "build/bin/zcode-package-registry-check", NULL, false, true, false, 0, "", ""},
        {"registry-alias", "zcode-package-registry-check", NULL, false, false, false, 0, "", ""},
        {"registry-custom", text("%s/custom-bin/zcode-package-registry-check", work), NULL, true, false, false, 0, "", ""},
        {"registry-header-first", header, tool, false, false, false, 0, "", ""},
        {"registry-header-last", tool, header, false, false, false, 0, "", ""},
        {"registry-node", tool, "z23", false, false, false, 31, all_epoch, all_dep},
        {"registry-unknown", tool, "zcl-depfile-unknown", false, false, false, 31, all_epoch, all_dep},
        {"registry-capture", tool, NULL, false, false, true, 0, "", ""},
    };
    enum { count = sizeof(cases) / sizeof(cases[0]) };
    size_t children[count]; const char *logs[count];
    for (size_t i = 0; i < count; ++i) {
        logs[i] = text("%s/%s.out", work, cases[i].name);
        children[i] = engine_probe_start(&cases[i], logs[i], false, false, NULL);
    }
    for (size_t i = 0; i < count; ++i) {
        int rc = probe_wait(children[i]); char *data = output(logs[i]);
        bool ok = engine_probe_output(&cases[i], data, rc, cases[i].capture);
        if (!strcmp(cases[i].name, "registry-source")) ok = ok && registry_compile_output(data);
        if (!ok) { fprintf(stderr, "registry scope case=%s rc=%d\n%s\n", cases[i].name, rc, data); free(data); fail("registry scope probe failed"); }
        free(data);
    }
    probe_count = 0;
}

/* Exercise the actual generated-handler rule against an isolated catalog. */
static int handler_make(const char *input, const char *catalog, const char *header,
                        const char *stamp, const char *compiler, bool force, const char *cc)
{
    const char *log = text("%s/handlers.log", work);
    const char *argv[] = {"make", "--no-print-directory", "-f", text("%s/Makefile", root),
        "ZCL_STANDALONE_CLEAN=1", "ZCL_GENERATED_HEADER_ONLY=1",
        "BUILD_COMPILER_ID=1111111111111111111111111111111111111111111111111111111111111111",
        text("NATIVE_HANDLERS_INPUT=%s", input), text("NATIVE_HANDLERS_DEFS=%s", catalog),
        text("NATIVE_HANDLERS=%s", header), text("NATIVE_HANDLERS_STAMP=%s", stamp),
        text("NATIVE_HANDLERS_COMPILER=%s", compiler),
        text("CC=%s", cc), header, force ? "-W" : NULL,
        force ? catalog : NULL, NULL};
    size_t child = probe_start(argv, log, false);
    int rc = probe_wait(child);
    probe_count = 0;
    return rc;
}

static void handler_row(const char *catalog, const char *description, bool extra)
{
    put(catalog, 0,
        "ZCL_COMMAND_READY_READ(a,b,c,\"%s\",e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,fixture_one)\n%s",
        description, extra ?
        "ZCL_COMMAND_READY_READ(a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r,s,t,u,fixture_two)\n" : "");
}

static bool handler_stat_same(const struct stat *a, const struct stat *b)
{
    if (a->st_dev != b->st_dev || a->st_ino != b->st_ino || a->st_size != b->st_size ||
        a->st_mtime != b->st_mtime || a->st_ctime != b->st_ctime) return false;
#if defined(__APPLE__)
    return a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
           a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
#elif defined(_WIN32)
    return true; /* CRT stat exposes only whole seconds. */
#else
    return a->st_mtim.tv_nsec == b->st_mtim.tv_nsec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
#endif
}

static void handler_metadata_probes(const char *input, const char *catalog, const char *header,
                                    const char *stamp, const char *compiler, const char *first,
                                    const struct stat *original)
{
    struct stat next;
    if (handler_make(input, catalog, header, stamp, compiler, false, "cc") || stat(header, &next) ||
        !handler_stat_same(original, &next)) fail("handler no-op changed header");
    handler_row(catalog, "changed metadata", false);
    if (handler_make(input, catalog, header, stamp, compiler, true, "cc") || stat(header, &next))
        fail("handler metadata generation");
    char *metadata = output(header);
    if (strcmp(first, metadata) || !handler_stat_same(original, &next))
        fail("handler metadata changed declarations");
    free(metadata);
}

static void handler_failure_probes(const char *input, const char *catalog, const char *header,
                                   const char *stamp, const char *compiler, const char *added)
{
    struct stat before_stamp, after_stamp;
    if (stat(stamp, &before_stamp)) fail("handler stamp missing");
    handler_row(catalog, "failure metadata", false);
    const char *commands[] = {"false", "true"};
    for (size_t i = 0; i < 2; i++) {
        if (!handler_make(input, catalog, header, stamp, compiler, true, commands[i]))
            fail("handler failed or empty compiler output accepted");
        char *after_failure = output(header);
        if (strcmp(added, after_failure) || stat(stamp, &after_stamp) ||
            !handler_stat_same(&before_stamp, &after_stamp))
            fail("handler failed or empty output replaced header or stamp");
        free(after_failure);
    }
}

static void handler_generator_probes(void)
{
    const char *dir = text("%s/handler-fixture", work);
    const char *tools = text("%s/tools", dir), *command = text("%s/command", tools);
    const char *engine = text("%s/engine", dir), *composition = text("%s/composition", engine);
    const char *commands = text("%s/commands", composition);
    directory(dir); directory(tools); directory(command); directory(engine);
    directory(composition); directory(commands);
    const char *input = text("%s/native_command_handlers.h", command);
    const char *catalog = text("%s/catalog.def", commands);
    const char *header = text("%s/native_command_handlers_gen.h", command);
    const char *stamp = text("%s/generated.stamp", dir);
    const char *compiler = text("%s/compiler.stamp", dir);
    char *source = output(text("%s/tools/command/native_command_handlers.h", root));
    put(input, 0, "%s", source); free(source);
    handler_row(catalog, "first metadata", false);
    if (handler_make(input, catalog, header, stamp, compiler, false, "cc")) fail("handler initial generation");
    char *first = output(header); struct stat original;
    if (!strstr(first, "fixture_one") || stat(header, &original)) fail("handler initial content");
    handler_metadata_probes(input, catalog, header, stamp, compiler, first, &original);
    handler_row(catalog, "changed metadata", true);
    if (handler_make(input, catalog, header, stamp, compiler, true, "cc")) fail("handler addition generation");
    char *added = output(header);
    if (!strcmp(first, added) || !strstr(added, "fixture_two")) fail("handler addition not reflected");
    free(first);
    if (unlink(header) || handler_make(input, catalog, header, stamp, compiler, false, "cc"))
        fail("handler missing output recovery");
    char *restored = output(header);
    if (strcmp(added, restored)) fail("handler recovery changed content");
    free(restored);
    handler_failure_probes(input, catalog, header, stamp, compiler, added);
    free(added);
}

enum { PROFILE_FIXTURE = 1, ENGINE_FIXTURE = 2, CHECKOUT_BOOTSTRAP = 4 };

static const struct probe_suite {
    const char *name;
    void (*run)(void);
    unsigned flags;
} suites[] = {
    {"consistency", consistency_probes, CHECKOUT_BOOTSTRAP},
    {"handlers", handler_generator_probes, 0},
    {"profiles", profile_probes, PROFILE_FIXTURE | CHECKOUT_BOOTSTRAP},
    {"engine", engine_scope_probes, PROFILE_FIXTURE | ENGINE_FIXTURE},
    {"prime", prime_guard_probes, PROFILE_FIXTURE},
    {"tor", tor_guard_probes, PROFILE_FIXTURE | CHECKOUT_BOOTSTRAP},
    {"timings", timings_scope_probes, PROFILE_FIXTURE | ENGINE_FIXTURE},
    {"registry", registry_scope_probes, PROFILE_FIXTURE | ENGINE_FIXTURE},
    {"binding", binding_probes, 0},
};

enum { suite_count = sizeof suites / sizeof suites[0] };

static void run_suite(size_t index)
{
    if (suites[index].flags & PROFILE_FIXTURE) setup();
    if (suites[index].flags & ENGINE_FIXTURE) engine_probe_setup();
    suites[index].run();
    if (probe_count) fail("suite left outstanding Make probes");
    if (probe_signal) fail("fixture interrupted");
}

#ifndef _WIN32
struct suite_worker {
    pid_t pid;
    const char *dir;
    const char *log;
    bool started;
    bool passed;
};

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *position)
{
    (void)st;
    (void)type;
    (void)position;
    return remove(path);
}

static bool remove_suite(const char *dir)
{
    if (nftw(dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0) return true;
    fprintf(stderr, "make-depfile-scope-selftest: FAIL: cannot clean %s: %s\n",
            dir, strerror(errno));
    return false;
}

static void suite_child(size_t index, const char *dir, int log)
{
    if (dup2(log, STDERR_FILENO) < 0) _exit(1);
    if (log != STDERR_FILENO) close(log);
    if (setpgid(0, 0) != 0) fail("cannot contain suite processes");
    if (probe_signal) fail("fixture interrupted");
    work = dir;
    /* Only one Make at a time should try to bootstrap the view marker. */
    if ((suites[index].flags & CHECKOUT_BOOTSTRAP) &&
        access("build/identity/view-inputs-ready.mk", F_OK) != 0)
        probe_window = 1;
    run_suite(index);
    _exit(0);
}

static bool start_suite(size_t index, struct suite_worker *worker)
{
    worker->started = true;
    char *dir = text("%s/%s.XXXXXX", work, suites[index].name);
    if (!mkdtemp(dir)) {
        fprintf(stderr, "make-depfile-scope-selftest: FAIL: cannot create %s: %s\n",
                dir, strerror(errno));
        return false;
    }
    worker->dir = dir;
    const char *path = text("%s/stderr.log", dir);
    int log = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (log >= 0) {
        worker->pid = fork();
        if (worker->pid == 0) suite_child(index, worker->dir, log);
        int saved = errno;
        close(log);
        errno = saved;
    }
    if (worker->pid > 0) {
        worker->log = path;
        (void)setpgid(worker->pid, worker->pid);
        return true;
    }
    fprintf(stderr, "make-depfile-scope-selftest: FAIL: cannot start %s: %s\n",
            suites[index].name, strerror(errno));
    worker->pid = 0;
    return false;
}

static bool replay_suite_log(const char *path)
{
    FILE *log = fopen(path, "rb");
    if (!log) return false;
    char buffer[8192];
    size_t n;
    bool ok = true;
    while ((n = fread(buffer, 1, sizeof buffer, log)) != 0) {
        if (fwrite(buffer, 1, n, stderr) != n) {
            ok = false;
            break;
        }
    }
    if (ferror(log)) ok = false;
    return fclose(log) == 0 && ok;
}

static bool suite_passed(int status)
{
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void suite_pause(void)
{
    struct timespec slice = {.tv_nsec = 10000000};
    while (nanosleep(&slice, &slice) != 0 && errno == EINTR) {}
}

static pid_t wait_suite(int *status)
{
    while (!probe_signal) {
        pid_t pid = waitpid(-1, status, WNOHANG);
        if (pid > 0 || (pid < 0 && errno != EINTR)) return pid;
        suite_pause();
    }
    return 0;
}

static size_t find_suite(const struct suite_worker workers[], pid_t pid)
{
    for (size_t i = 0; i < suite_count; ++i)
        if (workers[i].pid == pid) return i;
    return suite_count;
}

static void signal_suite(pid_t pid, int signal_number)
{
    if (kill(-pid, signal_number) != 0 && waitpid(pid, NULL, WNOHANG) == 0)
        (void)kill(pid, signal_number);
}

static bool suite_stopped(pid_t pid)
{
    pid_t child = waitpid(pid, NULL, WNOHANG);
    if (child == 0 || (child < 0 && errno != ECHILD)) return false;
    /* On Linux, reap descendants orphaned into the fixture subreaper. */
    while (waitpid(-pid, NULL, WNOHANG) > 0) {}
    return kill(-pid, 0) == -1 && errno == ESRCH;
}

static void terminate_suite(pid_t pid)
{
    /* Give the worker 300 ms to handle TERM and reap its Make children. */
    for (unsigned i = 0; i < 30; ++i) {
        suite_pause();
        if (suite_stopped(pid)) return;
    }
    signal_suite(pid, SIGKILL);
    /* Even after KILL, descendants may still be exiting or awaiting reap. */
    while (!suite_stopped(pid)) suite_pause();
}

static void settle_suite(struct suite_worker *worker, bool terminating)
{
    if (!suite_stopped(worker->pid)) {
        worker->passed = false;
        if (!terminating) signal_suite(worker->pid, SIGTERM);
        terminate_suite(worker->pid);
    }
    worker->pid = 0;
}

static bool suites_any_running(struct suite_worker workers[])
{
    bool running = false;
    for (size_t i = 0; i < suite_count; ++i) {
        if (!workers[i].pid) continue;
        if (suite_stopped(workers[i].pid)) workers[i].pid = 0;
        else running = true;
    }
    return running;
}

static void stop_suites(struct suite_worker workers[])
{
    for (size_t i = 0; i < suite_count; ++i) {
        if (!workers[i].pid) continue;
        workers[i].passed = false;
        signal_suite(workers[i].pid, SIGTERM);
    }
    /* One shared 300 ms grace window from the initial SIGTERM for all suites. */
    for (unsigned i = 0; i < 30 && suites_any_running(workers); ++i) suite_pause();
    for (size_t i = 0; i < suite_count; ++i)
        if (workers[i].pid) signal_suite(workers[i].pid, SIGKILL);
    while (suites_any_running(workers)) suite_pause();
}

static size_t fill_suite_slots(struct suite_worker workers[], size_t active, size_t jobs)
{
    bool checkout_busy = false;
    for (size_t i = 0; i < suite_count; ++i)
        if (workers[i].pid && (suites[i].flags & CHECKOUT_BOOTSTRAP)) checkout_busy = true;

    /* GNU Make can remake included files with -n or -q. Take turns on the
     * checkout bootstrap while the independent suites use other slots. */
    for (size_t i = 0; i < suite_count && active < jobs && !probe_signal; ++i) {
        bool checkout = (suites[i].flags & CHECKOUT_BOOTSTRAP) != 0;
        if (workers[i].started || (checkout && checkout_busy)) continue;
        if (start_suite(i, &workers[i])) {
            ++active;
            if (checkout) checkout_busy = true;
        }
    }
    return active;
}

static bool report_suites(const struct suite_worker workers[])
{
    bool ok = !probe_signal;
    for (size_t i = 0; i < suite_count; ++i) {
        if (workers[i].passed) continue;
        ok = false;
        if (!workers[i].log) continue;
        if (!replay_suite_log(workers[i].log))
            fprintf(stderr, "make-depfile-scope-selftest: FAIL: cannot replay %s\n", workers[i].log);
        fprintf(stderr, "make-depfile-scope-selftest: FAIL: %s suite\n", suites[i].name);
    }
    for (size_t i = 0; i < suite_count; ++i)
        if (workers[i].dir && !remove_suite(workers[i].dir)) ok = false;
    return ok;
}

static bool run_suites(bool serial)
{
#ifdef __linux__
    if (prctl(PR_SET_CHILD_SUBREAPER, 1L, 0L, 0L, 0L) != 0)
        fail("cannot adopt orphaned suite processes");
#endif
    size_t jobs = serial ? 1 : 6;
    /* Keep the total Make fan-out within the old 32-child ceiling. */
    probe_window = serial ? 1 : probe_capacity / jobs;
    struct suite_worker workers[suite_count] = {0};
    size_t active = 0;
    while (!probe_signal) {
        active = fill_suite_slots(workers, active, jobs);
        if (!active) break;
        int status;
        pid_t pid = wait_suite(&status);
        if (pid <= 0) {
            if (pid < 0)
                fprintf(stderr, "make-depfile-scope-selftest: FAIL: cannot reap suite workers: %s\n",
                        strerror(errno));
            break;
        }
        size_t index = find_suite(workers, pid);
        if (index == suite_count) continue;
        --active;
        workers[index].passed = suite_passed(status);
        settle_suite(&workers[index], false);
    }
    stop_suites(workers);
    return report_suites(workers);
}
#else
static const char *windows_suite_dir;

static bool remove_windows_tree(const char *path);

static bool remove_windows_children(const char *path)
{
    char child[8192];
    int n = snprintf(child, sizeof child, "%s/*", path);
    if (n < 0 || (size_t)n >= sizeof child) return false;
    WIN32_FIND_DATAA entry;
    HANDLE cursor = FindFirstFileA(child, &entry);
    if (cursor == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
    bool ok = true;
    do {
        if (!strcmp(entry.cFileName, ".") || !strcmp(entry.cFileName, "..")) continue;
        n = snprintf(child, sizeof child, "%s/%s", path, entry.cFileName);
        ok = n >= 0 && (size_t)n < sizeof child && remove_windows_tree(child);
    } while (ok && FindNextFileA(cursor, &entry));
    ok = ok && GetLastError() == ERROR_NO_MORE_FILES;
    return FindClose(cursor) && ok;
}

static bool remove_windows_tree(const char *path)
{
    DWORD attributes = GetFileAttributesA(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) return false;
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) return DeleteFileA(path) != 0;
    if (!(attributes & FILE_ATTRIBUTE_REPARSE_POINT) && !remove_windows_children(path))
        return false;
    return RemoveDirectoryA(path) != 0;
}

static bool remove_windows_suite(void)
{
    if (!windows_suite_dir) return true;
    bool ok = remove_windows_tree(windows_suite_dir);
    if (!ok)
        fprintf(stderr, "make-depfile-scope-selftest: FAIL: cannot clean %s\n", windows_suite_dir);
    windows_suite_dir = NULL;
    return ok;
}

static void cleanup_windows_suite(void)
{
    (void)remove_windows_suite();
}

static bool run_suites(bool serial)
{
    (void)serial; /* The native Windows fixture runs suites serially. */
    const char *scratch = work;
    size_t persistent = text_used; /* Windows environment strings stay alive. */
    for (size_t i = 0; i < suite_count; ++i) {
        work = text("%s/%s-%lu", scratch, suites[i].name, (unsigned long)GetCurrentProcessId());
        if (_mkdir(work) != 0) fail(text("cannot create directory %s: %s", work, strerror(errno)));
        windows_suite_dir = work;
        run_suite(i);
        if (!remove_windows_suite()) return false;
        text_rewind(persistent);
    }
    return !probe_signal;
}
#endif

int main(int argc, char **argv)
{
    bool serial = argc == 4 && strcmp(argv[3], "--serial") == 0;
    if (argc != 3 && !serial) fail("usage: make-depfile-scope-selftest ROOT WORK [--serial]\n"
                        "Provide the repository root and a separate directory for generated test fixtures.");
    root = argv[1]; work = argv[2];
    if (chdir(root) != 0) fail("cannot enter repository root; check that ROOT names an accessible checkout directory");
    isolate_make_options();
#ifdef _WIN32
    /* On failure, reap Make children before removing their fixtures. */
    if (atexit(cleanup_windows_suite) != 0) fail("cannot register suite cleanup");
#endif
    probe_install_cleanup();
    if (!run_suites(serial)) return 1;
    puts("make-depfile-scope-selftest: PASS header_rebuild=true single_goal_scoped=true node_c23_scoped=true hot_module_scoped=true mixed_unknown_all=true default_node_c23=true epoch_depfile_consistent=true tunnel_binding_scoped=true engine_scoped=true engine_source_capture=true");
    return 0;
}
