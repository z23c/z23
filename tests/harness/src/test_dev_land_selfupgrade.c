/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the dev.land driver self-upgrade module
 * (tools/command/native_dev_land_selfupgrade.c). Two fake driver binaries
 * (shell scripts) answer the same read-only decision args: first they agree
 * and the slot pointer switches, then they disagree and it does not. */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "test/test_core.h"

#include "command/native_dev_land_selfupgrade.h"
#include "util/spawn.h"

#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <fcntl.h>
#include <sys/mman.h>
#endif

#define SHA_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define SHA_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define PLAN_X "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define PLAN_Y "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static const char *const g_args[] = {"dev", "land", "decision", "--seq=7", NULL};
static const char *const g_args8[] = {"dev", "land", "decision", "--seq=8", NULL};
static const char *const g_args9[] = {"dev", "land", "decision", "--seq=9", NULL};
static const char *const g_args10[] = {"dev", "land", "decision", "--seq=10", NULL};

/* The sequence follows the request; optional padding reaches the capture edge. */
static bool sul_script_mode(const char *path, const char *decision, bool padded)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    if (decision[0])
        fprintf(f, "#!/bin/sh\nv='{\"schema\":\"zcl.result.v1\",\"command\":\"dev.land.decision\",\"request_id\":\"%s\",\"elapsed_ms\":'\"$$\"',\"ok\":true,\"status\":\"passed\",\"data_schema\":\"zcl.land.v1\",\"data\":{\"dispatch\":\"prepare\",\"scope\":\"observed_next_dispatch_only\",\"seq\":'\"${4#--seq=}\"',\"priority_seq\":1,\"state\":\"queued\",\"phase\":\"\",\"tip\":\"%s\",\"base\":\"%s\",\"local\":\"%s\",\"row_schema\":\"zcl.land.decision.row.v1\",\"row_sha3\":\"%s\"}}'\n%s\n", path, SHA_A, SHA_B, SHA_A, decision,
                padded ? "printf '%*s%s' \"$((8191-${#v}))\" '' \"$v\"" : "printf '%s\\n' \"$v\"");
    else
        fprintf(f, "#!/bin/sh\nexit 0\n");
    return fclose(f) == 0 && chmod(path, 0755) == 0;
}

static bool sul_script(const char *path, const char *decision)
{
    return sul_script_mode(path, decision, false);
}

struct sul_rig {
    char root[512];
    char cur[640];
    char src_x[640];
    char src_y[640];
};

static bool sul_rig_open(struct sul_rig *r)
{
    if (!test_mkdtemp(r->root, sizeof(r->root), "selfupgrade"))
        return false;
    snprintf(r->cur, sizeof(r->cur), "%s/cur.sh", r->root);
    snprintf(r->src_x, sizeof(r->src_x), "%s/x.sh", r->root);
    snprintf(r->src_y, sizeof(r->src_y), "%s/y.sh", r->root);
    return sul_script(r->cur, PLAN_X) && sul_script(r->src_x, PLAN_X) &&
           sul_script(r->src_y, PLAN_Y);
}

/* The probe is compiled only inside the Linux self-upgrade trial. Other
 * hosts must not reference it: the fast harness links every group at once. */
#if defined(__linux__)
bool zcl_native_dev_land_test_su_env_has(const char *prefix);

/* The trial child answers `dev land drive --json`; dl_su_next needs a reason on
 * every next item, so Z23_OUTPUT=compact must not reach it. Other variables
 * pass through. */
static int sul_environment_cases(void)
{
    int failures = 0;
    TEST("selfupgrade: the trial child environment drops Z23_OUTPUT and keeps the rest") {
        ASSERT(setenv("Z23_OUTPUT", "compact", 1) == 0);
        ASSERT(setenv("Z23_SUL_KEEP", "kept", 1) == 0);
        bool dropped = !zcl_native_dev_land_test_su_env_has("Z23_OUTPUT=");
        bool kept = zcl_native_dev_land_test_su_env_has("Z23_SUL_KEEP=kept");
        bool source = zcl_native_dev_land_test_su_env_has("ZCL_DEV_SOURCE_ROOT=/src");
        (void)unsetenv("Z23_OUTPUT");
        (void)unsetenv("Z23_SUL_KEEP");
        ASSERT(dropped);
        ASSERT(kept);
        ASSERT(source);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int sul_pure_cases(void)
{
    int failures = 0;
    char out[256];
    TEST("selfupgrade: off unless ZCL_LAND_SELFUPGRADE=1") {
        unsetenv(ZCL_LAND_SELFUPGRADE_ENV);
        ASSERT(!zcl_land_selfupgrade_enabled());
        setenv(ZCL_LAND_SELFUPGRADE_ENV, "yes", 1);
        ASSERT(!zcl_land_selfupgrade_enabled());
        setenv(ZCL_LAND_SELFUPGRADE_ENV, "1", 1);
        ASSERT(zcl_land_selfupgrade_enabled());
        unsetenv(ZCL_LAND_SELFUPGRADE_ENV);
        PASS();
    }
    TEST("selfupgrade: only the driver's own sources trigger") {
        ASSERT(zcl_land_selfupgrade_touches_driver(
            "docs/a.md\ntools/command/native_dev_land_train.c\n"));
        ASSERT(zcl_land_selfupgrade_touches_driver("tools/dev/dev_land_x.c"));
        ASSERT(!zcl_land_selfupgrade_touches_driver(
            "docs/a.md\ntools/command/native_dev_agent.c\n"));
        ASSERT(!zcl_land_selfupgrade_touches_driver(""));
        PASS();
    }
    TEST("selfupgrade: the slot path holds the full sha and nothing else") {
        ASSERT(zcl_land_selfupgrade_slot_path("/r", SHA_A, out, sizeof(out)));
        ASSERT_STR_EQ(out, "/r/slots/" SHA_A "/z23-dev");
        ASSERT(!zcl_land_selfupgrade_slot_path("/r", "abc", out, sizeof(out)));
        ASSERT(!zcl_land_selfupgrade_slot_path(
            "/r", "../../etc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", out,
            sizeof(out)));
        ASSERT(!zcl_land_selfupgrade_slot_path(
            "/r", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", out,
            sizeof(out)));
        PASS();
    }
_test_next:;
    return failures;
}

static int sul_switch_cases(void)
{
    int failures = 0;
    struct sul_rig r;
    char slot[700], ptr[700];
    if (!sul_rig_open(&r)) {
        printf("selfupgrade: rig failed\n");
        return 1;
    }
    TEST("selfupgrade: agreeing decisions switch the pointer on row N") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_A, slot,
                                              sizeof(slot)));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 2),
                  (int)ZCL_LAND_SU_AGREE);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 2),
                  (int)ZCL_LAND_SU_DISAGREE);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args8, 2),
                  (int)ZCL_LAND_SU_AGREE);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 2),
                  (int)ZCL_LAND_SU_DISAGREE);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args9, 2),
                  (int)ZCL_LAND_SU_AGREE);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args10, 2),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot);
        PASS();
    }
    TEST("selfupgrade: a failed row restores the unpinned driver") {
        ASSERT(zcl_land_selfupgrade_row_result(r.root, false));
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        PASS();
    }
    TEST("selfupgrade: a failed row restores the previous pointer") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_x));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_B, slot,
                                              sizeof(slot)));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_row_result(r.root, true) == false);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot);
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_row_result(r.root, false));
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(r.root);
    return failures;
}

static int sul_disagree_cases(void)
{
    int failures = 0;
    struct sul_rig r;
    char ptr[700];
    if (!sul_rig_open(&r)) {
        printf("selfupgrade: rig failed\n");
        return 1;
    }
    TEST("selfupgrade: a disagreeing candidate never switches") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_y));
        for (int i = 0; i < 4; i++)
            ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                        g_args, 2),
                      (int)ZCL_LAND_SU_DISAGREE);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        PASS();
    }
    TEST("selfupgrade: one disagreement resets the agree count") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B,
                                                    g_args, 2),
                  (int)ZCL_LAND_SU_AGREE);
        ASSERT(sul_script(r.cur, PLAN_Y)); /* the current driver changes */
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B,
                                                    g_args8, 2),
                  (int)ZCL_LAND_SU_DISAGREE);
        ASSERT(sul_script(r.cur, PLAN_X));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B,
                                                    g_args9, 2),
                  (int)ZCL_LAND_SU_AGREE);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        PASS();
    }
    TEST("selfupgrade: a missing slot or empty output is not agreement") {
        const char *sha_c = "cccccccccccccccccccccccccccccccccccccccc";
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_c,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT(sul_script(r.src_x, ""));
        ASSERT(sul_script(r.cur, ""));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, sha_c, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_c,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_DISAGREE);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(r.root);
    return failures;
}

static bool sul_body(const char *path, const char *body)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    bool ok = fprintf(f, "#!/bin/sh\n%s\n", body) > 0;
    return fclose(f) == 0 && ok && chmod(path, 0755) == 0;
}

static bool sul_capture(const char *path, const char *seq, char *out, size_t cap)
{
    const char *argv[] = {path, "dev", "land", "decision", seq, NULL};
    struct zcl_spawn_evidence e;
    int rc = zcl_spawn_capture_evidence(argv, out, cap, 5000, &e);
    return rc == 0 && e.exit_observed && e.exit_code == 0 && e.stdout_complete &&
        !e.stdout_truncated && !e.timed_out && strlen(out) == e.stdout_observed;
}

static int sul_invalid_decisions(void)
{
    static const char *const edits[] = {
        "s/\"ok\":true/\"ok\":true,\"ok\":true/",
        "s/\"scope\":/\"scope\":\"observed_next_dispatch_only\",\"scope\":/",
        "s/\"seq\":[0-9]*/\"seq\":0/",
        "s/\"row_schema\":\"zcl.land.decision.row.v1\"/\"row_schema\":null/",
        "s/\"dispatch\":\"prepare\"/\"dispatch\":\"none\"/",
        "s/}$/}garbage/",
        "s/.*/{/",
    };
    static const char *const needles[] = {
        "\"ok\":true,\"ok\":true", "\"scope\":\"observed_next_dispatch_only\",\"scope\":",
        "\"seq\":0", "\"row_schema\":null", "\"dispatch\":\"none\"", "}garbage", "{\n"
    };
    int failures = 0;
    struct sul_rig r;
    char body[1600], ptr[700], a[8192], b[8192];
    if (!sul_rig_open(&r)) return 1;
    TEST("selfupgrade: malformed or unscoped decisions cannot agree") {
        for (size_t i = 0; i < sizeof edits / sizeof edits[0]; i++) {
            char seq[32], sha[41], slot[700];
            snprintf(seq, sizeof seq, "--seq=%zu", i + 10);
            snprintf(sha, sizeof sha, "%040zx", i + 1);
            const char *args[] = {"dev", "land", "decision", seq, NULL};
            snprintf(body, sizeof body, "sh '%s' \"$@\" | sed -e 's/\"elapsed_ms\":[0-9]*/\"elapsed_ms\":0/' -e '%s'", r.src_x, edits[i]);
            ASSERT(sul_body(r.cur, body));
            ASSERT(sul_body(r.src_y, body));
            ASSERT(zcl_land_selfupgrade_slot_install(r.root, sha, r.src_y));
            ASSERT(zcl_land_selfupgrade_slot_path(r.root, sha, slot, sizeof slot));
            ASSERT(sul_capture(r.cur, seq, a, sizeof a));
            ASSERT(sul_capture(slot, seq, b, sizeof b));
            ASSERT_STR_EQ(a, b);
            ASSERT(strstr(a, needles[i]) != NULL);
            ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha, args, 1),
                      (int)ZCL_LAND_SU_DISAGREE);
            ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof ptr));
        }
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(r.root);
    return failures;
}

static int sul_incomplete_cases(void)
{
    int failures = 0;
    struct sul_rig r;
    char ptr[700];
    if (!sul_rig_open(&r)) return 1;
    TEST("selfupgrade: mutating or ambiguous argv cannot spawn a driver") {
        static const char *const bad[] = {"dev", "land", "submit", "--seq=7", NULL};
        static const char *const extra[] = {"dev", "land", "decision", "--seq=7", "--unknown", NULL};
        static const char *const duplicate[] = {"dev", "land", "decision", "--seq=7", "--seq=7", NULL};
        const char *sha_d = "dddddddddddddddddddddddddddddddddddddddd";
        char marker[700], body[800];
        snprintf(marker, sizeof marker, "%s/spawned", r.root);
        snprintf(body, sizeof body, "touch '%s'", marker);
        ASSERT(sul_body(r.cur, body));
        ASSERT(sul_body(r.src_x, body));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, sha_d, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_d, bad, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_d, extra, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_d, duplicate, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT(access(marker, F_OK) != 0);
        PASS();
    }
    TEST("selfupgrade: truncated matching prefixes never switch") {
        ASSERT(sul_body(r.cur, "printf '%08192dA' 0"));
        ASSERT(sul_body(r.src_x, "printf '%08192dB' 0"));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args, 1),
                  (int)ZCL_LAND_SU_DISAGREE);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        PASS();
    }
    TEST("selfupgrade: embedded NUL cannot hide disagreement") {
        ASSERT(sul_body(r.cur, "printf 'same\\000A'"));
        ASSERT(sul_body(r.src_y, "printf 'same\\000B'"));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_y));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B, g_args, 1),
                  (int)ZCL_LAND_SU_DISAGREE);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        PASS();
    }
    TEST("selfupgrade: complete output at buffer boundary agrees") {
        const char *sha_c = "cccccccccccccccccccccccccccccccccccccccc";
        ASSERT(sul_script_mode(r.cur, PLAN_X, true));
        ASSERT(sul_script_mode(r.src_x, PLAN_X, true));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, sha_c, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_c, g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(r.root);
    return failures;
}
static bool sul_write_state(const struct sul_rig *r, const char *body)
{
    char path[700];
    FILE *f;
    snprintf(path, sizeof(path), "%s/upgrade.state", r->root);
    f = fopen(path, "w");
    if (!f)
        return false;
    /* Match the owner-private mode of the native state writer even when the
     * test process starts with a group-writable umask. */
    bool ok = fchmod(fileno(f), 0600) == 0 && fputs(body, f) >= 0;
    return fclose(f) == 0 && ok;
}

static int sul_legacy_cases(void)
{
    int failures = 0;
    struct sul_rig r;
    char ptr[700];
    if (!sul_rig_open(&r)) return 1;
    TEST("selfupgrade: legacy overflow counter cannot advance to a switch") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT(sul_write_state(&r, "candidate=" SHA_A "\nmatches=9999999999999999999999\nprevious=\ntrial=\n"));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args, 2),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof ptr));
        PASS();
    }
    TEST("selfupgrade: duplicate state metadata cannot authorize a switch") {
        ASSERT(sul_write_state(&r, "candidate=" SHA_A "\ncandidate=" SHA_A
            "\nmatches=2\nlast_seq=100\nprevious=\ntrial=\n"));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof ptr));
        PASS();
    }
    TEST("selfupgrade: valid legacy matches restart before distinct rows progress") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT(sul_write_state(&r, "candidate=" SHA_A "\nmatches=1\nprevious=\ntrial=\n"));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args, 2),
                  (int)ZCL_LAND_SU_AGREE);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof ptr));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args8, 2),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof ptr));
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(r.root);
    return failures;
}

static int sul_durable_cases(void)
{
    int failures = 0;
    struct sul_rig r;
    char slot_a[700], slot_b[700], ptr[700], st[700], body[2048];
    if (!sul_rig_open(&r)) {
        printf("selfupgrade: rig failed\n");
        return 1;
    }
    (void)zcl_land_selfupgrade_slot_path(r.root, SHA_A, slot_a, sizeof(slot_a));
    (void)zcl_land_selfupgrade_slot_path(r.root, SHA_B, slot_b, sizeof(slot_b));
    snprintf(st, sizeof(st), "%s/upgrade.state", r.root);
    TEST("selfupgrade: a state-write failure leaves the pointer unchanged") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT_EQ(mkdir(st, 0700), 0); /* a directory: the state cannot be replaced */
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT(!zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_EQ(rmdir(st), 0);
        PASS();
    }
    TEST("selfupgrade: a crash before the pointer recovers to the real old target") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(!zcl_land_selfupgrade_row_result(r.root, true));
        /* state as the crash left it: trial A and previous B written, the
         * pointer still B */
        snprintf(body, sizeof(body),
                 "candidate=\nmatches=0\nprevious=%s\ntrial=%s\n", slot_b,
                 SHA_A);
        ASSERT(sul_write_state(&r, body));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_row_result(r.root, false));
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot_b); /* never the candidate itself */
        PASS();
    }
    TEST("selfupgrade: observe is blocked while a trial is pending") {
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_ERROR);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot_a);
        ASSERT(!zcl_land_selfupgrade_row_result(r.root, true));
        PASS();
    }
    TEST("selfupgrade: a nonzero exit with the same stdout is a disagree") {
        char bad[700];
        const char *sha_c = "cccccccccccccccccccccccccccccccccccccccc";
        FILE *f;
        snprintf(bad, sizeof(bad), "%s/bad.sh", r.root);
        ASSERT(sul_script(bad, PLAN_X));
        f = fopen(bad, "a");
        ASSERT(f != NULL);
        fprintf(f, "exit 3\n");
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(chmod(bad, 0755), 0);
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, sha_c, bad));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, sha_c,
                                                    g_args, 1),
                  (int)ZCL_LAND_SU_DISAGREE);
        PASS();
    }
    TEST("selfupgrade: an existing slot must match the source bytes") {
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT(!zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_y));
        ASSERT(truncate(slot_a, 0) == 0);
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(r.root);
    return failures;
}
static bool sul_state_bytes(const char *path, char *out, size_t cap, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    *len = fread(out, 1, cap, f);
    bool ok = feof(f) && !ferror(f);
    if (fclose(f) != 0) ok = false;
    return ok;
}

static int sul_foreign_pointer_case(void)
{
    int failures = 0;
    struct sul_rig r = {0};
    char slot_b[700], link[700], state[700], ptr[700], before[2048], after[2048];
    size_t before_len = 0, after_len = 0;
    TEST("selfupgrade: recovery refuses a foreign pointer and preserves bound trial") {
        ASSERT(sul_rig_open(&r));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_y));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_B, slot_b, sizeof(slot_b)));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 7, PLAN_X));
        ASSERT(snprintf(link, sizeof(link), "%s/current", r.root) < (int)sizeof(link));
        ASSERT(snprintf(state, sizeof(state), "%s/upgrade.state", r.root) < (int)sizeof(state));
        ASSERT(unlink(link) == 0 && symlink(slot_b, link) == 0);
        ASSERT(sul_state_bytes(state, before, sizeof(before), &before_len));
        ASSERT(!zcl_land_selfupgrade_recover(r.root));
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot_b);
        ASSERT(sul_state_bytes(state, after, sizeof(after), &after_len));
        ASSERT(before_len == after_len && memcmp(before, after, before_len) == 0);
        PASS();
    } _test_next:;
    if (r.root[0]) (void)test_rm_rf_recursive(r.root);
    return failures;
}
#endif

#if !defined(_WIN32)
static int sul_bound_row_case(void)
{
    int failures = 0;
    struct sul_rig r = {0};
    char slot[700], ptr[700], state[700], before[2048], after[2048];
    size_t before_len = 0, after_len = 0;
    TEST("selfupgrade: only the bound real row can complete a trial") {
        ASSERT(sul_rig_open(&r));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_A, slot, sizeof(slot)));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        /* Shadow sequence 7 does not authorize completion of the actual row 42. */
        ASSERT(!zcl_land_selfupgrade_trial_matches(r.root, SHA_A, 7, PLAN_X));
        ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 42, PLAN_X));
        ASSERT(zcl_land_selfupgrade_trial_matches(r.root, SHA_A, 42, PLAN_X));
        ASSERT(snprintf(state, sizeof(state), "%s/upgrade.state", r.root) < (int)sizeof(state));
        ASSERT(sul_state_bytes(state, before, sizeof(before), &before_len));
        ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 42, PLAN_X));
        ASSERT(!zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 7, PLAN_X));
        ASSERT(!zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 42, PLAN_Y));
        ASSERT(!zcl_land_selfupgrade_finish(r.root, SHA_A, 7, PLAN_X, true));
        ASSERT(!zcl_land_selfupgrade_finish(r.root, SHA_A, 42, PLAN_Y, false));
        ASSERT(!zcl_land_selfupgrade_finish(r.root, SHA_B, 42, PLAN_X, true));
        ASSERT(sul_state_bytes(state, after, sizeof(after), &after_len));
        ASSERT(before_len == after_len && memcmp(before, after, before_len) == 0);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot);
        ASSERT(zcl_land_selfupgrade_finish(r.root, SHA_A, 42, PLAN_X, true));
        ASSERT(!zcl_land_selfupgrade_trial_matches(r.root, SHA_A, 42, PLAN_X));
        ASSERT(!zcl_land_selfupgrade_finish(r.root, SHA_A, 42, PLAN_X, true));
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot);
        PASS();
    } _test_next:;
    if (r.root[0]) (void)test_rm_rf_recursive(r.root);
    return failures;
}

static int sul_bound_recovery_case(void)
{
    int failures = 0;
    struct sul_rig r = {0};
    char slot_b[700], ptr[700], state[700], before[2048], after[2048];
    size_t before_len = 0, after_len = 0;
    TEST("selfupgrade: bound recovery restores the previous driver exactly once") {
        ASSERT(sul_rig_open(&r));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_x));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_B, slot_b, sizeof(slot_b)));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B, g_args, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_B, 41, PLAN_X));
        ASSERT(zcl_land_selfupgrade_finish(r.root, SHA_B, 41, PLAN_X, true));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_A, r.src_x));
        ASSERT_EQ((int)zcl_land_selfupgrade_observe(r.root, r.cur, SHA_A, g_args8, 1),
                  (int)ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 42, PLAN_Y));
        ASSERT(zcl_land_selfupgrade_recover(r.root));
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot_b);
        ASSERT(!zcl_land_selfupgrade_trial_matches(r.root, SHA_A, 42, PLAN_Y));
        ASSERT(!zcl_land_selfupgrade_finish(r.root, SHA_A, 42, PLAN_Y, true));
        ASSERT(snprintf(state, sizeof(state), "%s/upgrade.state", r.root) < (int)sizeof(state));
        ASSERT(sul_state_bytes(state, before, sizeof(before), &before_len));
        ASSERT(zcl_land_selfupgrade_recover(r.root));
        ASSERT(sul_state_bytes(state, after, sizeof(after), &after_len));
        ASSERT(before_len == after_len && memcmp(before, after, before_len) == 0);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, slot_b);
        PASS();
    } _test_next:;
    if (r.root[0]) (void)test_rm_rf_recursive(r.root);
    return failures;
}
#endif

#if defined(__linux__)
static int sul_sealed_candidate(void)
{
    static const char bytes[] = "admitted candidate image";
    int fd = memfd_create("selfupgrade-fixture", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return -1;
    if (write(fd, bytes, sizeof(bytes)) == (ssize_t)sizeof(bytes) &&
        fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0)
        return fd;
    close(fd);
    return -1;
}

enum sul_slot_change {
    SUL_SLOT_CLEAN,
    SUL_SLOT_BINARY,
    SUL_SLOT_SOURCE,
    SUL_SLOT_DIRECTORY_LINK,
    SUL_SLOT_TRIAL_SYNC_FAILURE,
};

static bool sul_change_file(const char *path, const char *bytes, off_t offset)
{
    int target = open(path, O_WRONLY | O_CLOEXEC);
    if (target < 0) return false;
    size_t len = strlen(bytes);
    ssize_t written = pwrite(target, bytes, len, offset);
    return close(target) == 0 && written == (ssize_t)len;
}

static bool sul_change_slot(char *slot, enum sul_slot_change change)
{
    if (change == SUL_SLOT_CLEAN || change == SUL_SLOT_TRIAL_SYNC_FAILURE) return true;
    if (change == SUL_SLOT_BINARY) {
        /* Preserve length and mode, changing only the admitted bytes. */
        return chmod(slot, 0700) == 0 && sul_change_file(slot, "X", 0) &&
            chmod(slot, 0500) == 0;
    }
    char *leaf = strrchr(slot, '/');
    *leaf = '\0';
    char path[750];
    const char *name = change == SUL_SLOT_SOURCE ? "/proof.locator" : ".moved";
    int n = snprintf(path, sizeof(path), "%s%s", slot, name);
    bool ok = n > 0 && (size_t)n < sizeof(path);
    if (ok && change == SUL_SLOT_SOURCE)
        ok = sul_change_file(path, SHA_A, 41); /* Change only the proof's base. */
    else if (ok)
        ok = rename(slot, path) == 0 && symlink(path, slot) == 0;
    *leaf = '/';
    return ok;
}

static int sul_captured_slot_case(enum sul_slot_change change)
{
    int failures = 0, fd = -1;
    struct sul_rig r = {0};
    struct zcl_land_selfupgrade_binding binding = {.commit = SHA_A, .base = SHA_B};
    char old[700], slot[700], ptr[700], decision[2048], state[700], before[2048], after[2048];
    size_t before_len = 0, after_len = 0;
    static const char *const names[] = {
        [SUL_SLOT_CLEAN] = "selfupgrade: exact admitted slot atomically replaces the active driver",
        [SUL_SLOT_BINARY] = "selfupgrade: corrupt slot refuses captured promotion and keeps the active driver",
        [SUL_SLOT_SOURCE] = "selfupgrade: mismatched source identity keeps the active driver",
        [SUL_SLOT_DIRECTORY_LINK] = "selfupgrade: a symlinked slot directory keeps the active driver",
        [SUL_SLOT_TRIAL_SYNC_FAILURE] = "selfupgrade: trial sync failure restores prior state and keeps the active driver",
    };
    TEST(names[change]) {
        ASSERT(sul_rig_open(&r));
        ASSERT(zcl_land_selfupgrade_slot_install(r.root, SHA_B, r.src_x));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_B, old, sizeof(old)));
        ASSERT_EQ(zcl_land_selfupgrade_observe(r.root, r.cur, SHA_B, g_args, 1), ZCL_LAND_SU_SWITCHED);
        ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_B, 7, PLAN_X));
        ASSERT(zcl_land_selfupgrade_finish(r.root, SHA_B, 7, PLAN_X, true));
        memcpy(binding.proof_root, r.root, strlen(r.root) + 1);
        ASSERT((fd = sul_sealed_candidate()) >= 0);
        ASSERT(zcl_land_selfupgrade_prepare(r.root, &binding, fd));
        ASSERT(zcl_land_selfupgrade_slot_path(r.root, SHA_A, slot, sizeof(slot)));
        ASSERT(sul_capture(r.cur, "--seq=8", decision, sizeof(decision)));
        int n = snprintf(state, sizeof(state), "%s/upgrade.state", r.root);
        ASSERT(n > 0 && (size_t)n < sizeof(state));
        ASSERT(sul_state_bytes(state, before, sizeof(before), &before_len));
        ASSERT(sul_change_slot(slot, change));
        zcl_land_selfupgrade_test_trial_sync_failure(change == SUL_SLOT_TRIAL_SYNC_FAILURE);
        enum zcl_land_selfupgrade_verdict result =
            zcl_land_selfupgrade_observe_captured(r.root, SHA_A, 8, decision, decision, 1);
        zcl_land_selfupgrade_test_trial_sync_failure(false);
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        if (change == SUL_SLOT_CLEAN) {
            ASSERT_EQ(result, ZCL_LAND_SU_SWITCHED);
            ASSERT_STR_EQ(ptr, slot);
            ASSERT(zcl_land_selfupgrade_bind_trial(r.root, SHA_A, 8, PLAN_X));
            ASSERT(zcl_land_selfupgrade_finish(r.root, SHA_A, 8, PLAN_X, true));
        } else {
            ASSERT_EQ(result, ZCL_LAND_SU_ERROR);
            ASSERT_STR_EQ(ptr, old);
            ASSERT(sul_state_bytes(state, after, sizeof(after), &after_len));
            ASSERT(before_len == after_len && memcmp(before, after, before_len) == 0);
        }
        ASSERT(zcl_land_selfupgrade_recover(r.root));
        ASSERT(zcl_land_selfupgrade_pointer_read(r.root, ptr, sizeof(ptr)));
        ASSERT_STR_EQ(ptr, change == SUL_SLOT_CLEAN ? slot : old);
        PASS();
    } _test_next:;
    if (fd >= 0 && close(fd) != 0) {
        perror("selfupgrade: close sealed candidate fixture");
        failures++;
    }
    if (r.root[0] && test_rm_rf_recursive(r.root) != 0) {
        fprintf(stderr, "selfupgrade: failed to remove fixture %s\n", r.root);
        failures++;
    }
    return failures;
}
#endif

int test_dev_land_selfupgrade(void);
int test_dev_land_selfupgrade(void)
{
    int failures = 0;
#if !defined(_WIN32)
    failures += sul_pure_cases();
#if defined(__linux__)
    failures += sul_environment_cases();
    failures += sul_captured_slot_case(SUL_SLOT_BINARY);
    failures += sul_captured_slot_case(SUL_SLOT_SOURCE);
    failures += sul_captured_slot_case(SUL_SLOT_DIRECTORY_LINK);
    failures += sul_captured_slot_case(SUL_SLOT_TRIAL_SYNC_FAILURE);
    failures += sul_captured_slot_case(SUL_SLOT_CLEAN);
#endif
    failures += sul_switch_cases();
    failures += sul_disagree_cases();
    failures += sul_invalid_decisions();
    failures += sul_incomplete_cases();
    failures += sul_legacy_cases();
    failures += sul_durable_cases();
    failures += sul_foreign_pointer_case();
    failures += sul_bound_row_case();
    failures += sul_bound_recovery_case();
#endif
    if (failures == 0)
        printf("test_dev_land_selfupgrade: all passed\n");
    else
        printf("test_dev_land_selfupgrade: %d FAILED\n", failures);
    return failures;
}
