/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land acceptance tests: a red stacked lint-land drops only the train
 * members its failure names (native_dev_land_train_culprit.c), and falls
 * back to halving the stack when the failure does not name them.
 * Part of the test_dev_land group; shared fixtures live in
 * test/test_dev_land_common.h. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_dev_land_common.h"
#include "command/native_dev_land_internal.h"
#include "dev/devloop.h"

#if !defined(_WIN32)

#include <signal.h>

extern unsigned zcl_dev_land_train_preparations(void);
extern void zcl_dev_land_lint_helper_for_test(const char *);

static int test_dev_land_group_parser(void)
{
    int failures = 0;
    char groups[8][128] = {{0}};
    TEST("land: failing group parser only accepts complete test lines") {
        ASSERT(dl_group_parse("child_proof_failed_exit_1\ntest test_wallet_home: "
                              "clicking the private balance copies it... FAIL\n"
                              "test_other: exit code=1\nlogs: ./attempt/logs", groups, 8) == 2);
        ASSERT(strcmp(groups[0], "test_wallet_home") == 0);
        ASSERT(strcmp(groups[1], "test_other") == 0);
        ASSERT(dl_group_hit("test_alpha,test_wallet_home,test_other", groups, 2));
        ASSERT(!dl_group_hit("test_wallet_home_extra,test_otherwise", groups, 2));
        bool exact[] = {false, dl_group_hit("test_wallet_home", groups, 2)};
        size_t order[2];
        ASSERT(dl_group_partition(2, 2, exact, order) == 1);
        ASSERT(order[0] == 0 && order[1] == 1);
        ASSERT(dl_group_parse("FAIL check-x: something failed", groups, 8) == 0);
        ASSERT(dl_group_parse("test test_fake_not_a_verdict\n", groups, 8) == 0);
        ASSERT(dl_group_parse("test test_a: FAIL at a.c:5 (x)\n"
                              "cause change=0123456789012345678901234567890123456789"
                              " file=a.c gate=test\n"
                              "test_a: other check FAIL\nlogs: ./attempt/logs", groups, 8) == 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_bound_digest(void)
{
    int failures = 0;
    struct dlx_rig rig;
    struct dl_dirs d = {0};
    struct dl_row row = {.state = "inflight", .phase = "prove"};
    char groups[DL_GROUP_MAX][128] = {{0}}, why[256];
    const char *argv[] = {"/bin/sh", "-c",
        "printf '%s\\n' '==================== test_zcode_package_dev_shard_02 (FAIL, 3s) ====================' "
        "'FAIL at tests/harness/src/test_zcode_package_dev.c:5457 (seeded)' "
        "'SOME TESTS FAILED - 1/1 groups failed' 'Failed groups:' "
        "'  - test_zcode_package_dev_shard_02: exit code=1 log=./test-tmp/failure.log'\nexit 1\n", NULL};
    TEST("land: only the bare test exit may take split hints from a bound failure") {
        dlx_isolate("cu_bound_digest");
        ASSERT(dlx_rig_make(&rig, "cu_bound_digest_rig"));
        ASSERT(realpath(rig.clone, d.wt) != NULL);
        ASSERT(dlx_origin_main(&rig, row.base));
        (void)snprintf(row.local, sizeof(row.local), "%s", rig.tip);
        ASSERT_EQ(setenv("ZCL_LAND_PROOF_STUB", "status", 1), 0);
        ASSERT(zcl_dev_proof_test_settle_child(d.wt, row.local, row.base,
               ZCL_DEV_PROOF_TEST, argv, why, sizeof(why)));
        ASSERT_STR_EQ(why, "child_proof_failed_exit_1");
        ASSERT_EQ(dl_train_failure_evidence(&d, &row, why, groups), 0);
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(d.wt, row.local, row.base, &status));
        const struct zcl_dev_proof_failure_identity *id = &status.failure_identity;
        ASSERT(id->valid);
        memcpy(row.failed_proof.root, id->canonical_root, sizeof(row.failed_proof.root));
        memcpy(row.failed_proof.attempt, id->attempt, sizeof(row.failed_proof.attempt));
        memcpy(row.failed_proof.request, id->request_sha3, sizeof(row.failed_proof.request));
        memcpy(row.failed_proof.archive, id->archive_sha3, sizeof(row.failed_proof.archive));
        char *fields[] = {row.failed_proof.root, row.failed_proof.attempt,
                          row.failed_proof.request, row.failed_proof.archive};
        for (size_t i = 0; i < sizeof fields / sizeof fields[0]; i++) {
            ASSERT(fields[i][0]);
            char *last = fields[i] + strlen(fields[i]) - 1;
            char saved = *last;
            *last = saved == '0' ? '1' : '0';
            ASSERT_EQ(dl_train_failure_evidence(&d, &row, why, groups), 0);
            *last = saved;
        }
        ASSERT_EQ(dl_train_failure_evidence(&d, &row, why, groups), 1);
        ASSERT_STR_EQ(groups[0], "test_zcode_package_dev_shard_02");
        ASSERT_EQ(dl_train_failure_evidence(&d, &row, "child_proof_failed_exit_124", groups), 0);
        ASSERT_EQ(dl_train_failure_evidence(&d, &row, "child_proof_failed_exit_1\ntest cut: FAIL", groups), 0);
        ASSERT_EQ(dl_train_failure_evidence(&d, &row, "test direct: FAIL\nlogs: ./attempt/logs", groups), 1);
        ASSERT_STR_EQ(groups[0], "direct");
        char request[4608];
        (void)snprintf(request, sizeof(request), "%s/.cache/zcl-dev-proof/attempts/%s/request",
                       d.wt, status.failure_identity.attempt);
        ASSERT_EQ(unlink(request), 0);
        ASSERT_EQ(dl_train_failure_evidence(&d, &row, why, groups), 0);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_group_refuses_bad_evidence(void)
{
    static const char *const bad[] = {
        "child_proof_failed_exit_1\ntest test_a: FAIL",
        "test test_a: FAIL\nlogs: ",
        "test test_a: FAIL\nlogs: ./attempt/logs [detail truncated]",
        "test test_a: FAIL\nlogs: ./attempt/lo",
        "test test_a: PASS\nlogs: ./attempt/logs",
        "test test_a: no FAIL line in its log\nlogs: ./attempt/logs",
        "test test_a: exit code=0\nlogs: ./attempt/logs",
        "test test_a: exit code=0 FAIL\nlogs: ./attempt/logs",
        "test test_a: exit code=1garbage\nlogs: ./attempt/logs",
        "test test_a: exit code=124\nlogs: ./attempt/logs",
        "test test_a: exit code=999\nlogs: ./attempt/logs",
        "test test_a: FAIL\ncause change=bad file=x gate=test\nlogs: ./attempt/logs",
        "test test_a: FAIL\ntest_b: PASS\nlogs: ./attempt/logs",
        "test test_a: FAIL\n[verdict omitted]\nlogs: ./attempt/logs",
        "lint check-example: FAIL\ntest test_a: FAIL\nlogs: ./attempt/logs",
        ZCL_DEV_PROOF_INTERRUPTED_PREFIX "child_proof_failed_exit_1\n"
        "test test_a: FAIL\nlogs: ./attempt/logs",
    };
    char groups[2][128] = {{0}};
    int failures = 0;
    TEST("land: malformed, truncated and non-test proof evidence has no suspects") {
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            if (dl_group_parse(bad[i], groups, 2) != 0) {
                printf("[accepted evidence case %zu] ", i);
                ASSERT(false);
            }
        }
        ASSERT(dl_group_parse("test test_a: FAIL\ntest_b: FAIL\nlogs: ./attempt/logs",
                              groups, 1) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_refuses_possible_omission(void)
{
    int failures = 0;
    char groups[2][128] = {{0}};
    char digest[1024];
    TEST("land: a logs footer can survive a skipped verdict") {
        /* Four whole verdicts leave room for the footer, but a fifth
         * verdict with a long group label and message could be skipped. */
        int n = snprintf(digest, sizeof(digest),
                         "test test_a: %0180d FAIL\ntest_a: %0180d FAIL\n"
                         "test_a: %0180d FAIL\ntest_a: %0180d FAIL\n"
                         "logs: ./attempt/logs", 1, 2, 3, 4);
        ASSERT(n > 0 && (size_t)n < sizeof(digest));
        ASSERT(dl_group_parse(digest, groups, 2) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_culprit_bad_range(void)
{
    int failures = 0;
    struct dlx_rig rig;
    struct dl_culprit found;
    char detail[] = "FAIL lint-fixture: [lint-fixture] FAIL: change.txt is wrong";
    char base[64];
    const char *from[] = {base, rig.tip};
    const char *to[] = {rig.tip, "0123456789012345678901234567890123456789"};
    TEST("land: a failed range lookup discards all lint attribution") {
        dlx_isolate("cu_bad_range");
        ASSERT(dlx_rig_make(&rig, "cu_bad_range_rig"));
        ASSERT(dlx_origin_main(&rig, base));
        ASSERT(dl_train_culprits(rig.clone, detail, from, to, 0, &found) == 0);
        ASSERT(dl_train_culprits(rig.clone, detail, from, to, 1, &found) == 0);
        ASSERT(dl_train_culprits(rig.clone, detail, from, to, 2, &found) == 0);
        ASSERT(!found.hit[0] && !found.hit[1] && !found.gate[0]);
        to[1] = rig.tip;
        ASSERT(dl_train_culprits(rig.clone, detail, from, to, 2, &found) == 1);
        ASSERT(found.hit[0] && !found.hit[1]);
        char unframed[] = "FAIL lint-fixture: change.txt";
        ASSERT(dl_train_culprits(rig.clone, unframed, from, to, 2, &found) == 0);
        ASSERT(!found.hit[0] && !found.hit[1] && !found.gate[0]);
        struct sigaction ignored = { .sa_handler = SIG_IGN }, previous;
        ASSERT(sigemptyset(&ignored.sa_mask) == 0);
        ASSERT(sigaction(SIGCHLD, &ignored, &previous) == 0);
        size_t named = dl_train_culprits(rig.clone, detail, from, to, 2, &found);
        ASSERT(sigaction(SIGCHLD, &previous, NULL) == 0);
        ASSERT(named == 0 && !found.hit[0]);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int test_dev_land_group_partition_boundaries(void)
{
    int failures = 0;
    const bool suspect[DL_CULPRIT_MAX] = {false, true};
    const bool none[DL_CULPRIT_MAX] = {false};
    size_t order[DL_CULPRIT_MAX] = {42};
    TEST("land: only bounded partitions of multi-row trains reorder candidates") {
        ASSERT(dl_group_partition(0, 1, NULL, order) == 0);
        ASSERT(dl_group_partition(1, 1, suspect, order) == 0);
        ASSERT(dl_group_partition(DL_CULPRIT_MAX + 1, 1, NULL, order) == 0);
        ASSERT(dl_group_partition(2, 1, none, order) == 0);
        ASSERT(dl_group_partition(DL_CULPRIT_MAX, 1, suspect, order) == 0);
        ASSERT(order[0] == 42);
        ASSERT(dl_group_partition(2, 1, suspect, order) == 1);
        ASSERT(order[0] == 0 && order[1] == 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_partition(void)
{
    int failures = 0;
    size_t order[4];
    TEST("land: group partition preserves queue order and bounds suspect count") {
        const bool one[] = {false, false, true, false};
        const bool most[] = {true, false, true, true};
        const bool pair[] = {false, true};
        const bool none[] = {false, false, false};
        const bool two[] = {false, true, false, true};
        ASSERT(dl_group_partition(4, 1, one, order) == 3);
        ASSERT(order[0] == 0 && order[1] == 1 && order[2] == 3 && order[3] == 2);
        printf("[4600: 4598,4599,4601 + 4600] ");
        ASSERT(dl_group_partition(4, 1, most, order) == 0);
        printf("[4598,4600,4601: halve] ");
        ASSERT(dl_group_partition(2, 1, pair, order) == 1);
        ASSERT(order[0] == 0 && order[1] == 1);
        printf("[second of two: 1+1] ");
        ASSERT(dl_group_partition(3, 1, none, order) == 0);
        printf("[none of three: halve] ");
        ASSERT(dl_group_partition(4, 1, two, order) == 2);
        ASSERT(order[0] == 0 && order[1] == 2 && order[2] == 1 && order[3] == 3);
        printf("[4599,4601: 4598,4600 + 4599,4601] ");
        ASSERT(dl_group_partition(4, 0, two, order) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static void dlx_group_rows(struct dl_row *rows, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        rows[i].seq = rows[i].priority_seq = 4598 + (long long)i;
        (void)snprintf(rows[i].state, sizeof(rows[i].state), "%s", i ? "queued" : "inflight");
        (void)snprintf(rows[i].tip, sizeof(rows[i].tip), "%040zu", i + 1);
        (void)snprintf(rows[i].train_commit, sizeof(rows[i].train_commit), "%040zu", i + 5);
        (void)snprintf(rows[i].base, sizeof(rows[i].base), "%040d", 10);
        (void)snprintf(rows[i].local, sizeof(rows[i].local), "%040d", 11);
        (void)snprintf(rows[i].tree, sizeof(rows[i].tree), "%040d", 12);
        (void)snprintf(rows[i].proof_intent, sizeof(rows[i].proof_intent), "fixture");
    }
}

static bool dlx_group_before(const char *group, const char *a, const char *b)
{
    const char *left = strstr(group, a), *right = strstr(group, b);
    return left && right && left < right;
}

static int test_dev_land_group_queue_order(void)
{
    int failures = 0;
    struct dl_row *rows = calloc(4, sizeof(*rows));
    TEST("land: descriptor order follows the actual priority-selected head") {
        const bool head[] = {true, false, false, false};
        const bool alternating[] = {false, true, false, true};
        ASSERT(rows != NULL);
        dlx_group_rows(rows, 4);
        ASSERT(dl_group_test_split(rows, 4, head));
        ASSERT(rows[0].train_solo && !rows[0].train_group[0]);
        ASSERT(dl_queued_precedes(&rows[0], &rows[1]));
        ASSERT(rows[1].train_group[0] && strcmp(rows[1].train_group, rows[2].train_group) == 0);
        ASSERT(strcmp(rows[1].train_group, rows[3].train_group) == 0);
        ASSERT(dlx_group_before(rows[1].train_group, "4599=", "4600="));
        memset(rows, 0, 4 * sizeof(*rows));
        dlx_group_rows(rows, 4);
        ASSERT(dl_group_test_split(rows, 4, alternating));
        ASSERT(strcmp(rows[0].train_group, rows[2].train_group) == 0);
        ASSERT(strcmp(rows[1].train_group, rows[3].train_group) == 0);
        ASSERT(strcmp(rows[0].train_group, rows[1].train_group) != 0);
        ASSERT(dlx_group_before(rows[0].train_group, "4598=", "4600="));
        ASSERT(dlx_group_before(rows[1].train_group, "4599=", "4601="));
        PASS();
    }
_test_next:;
    free(rows);
    return failures;
}

static int test_dev_land_group_budget_spent(void)
{
    int failures = 0;
    const int64_t times[] = {1, 1, 1, 1, 1, 120000001};
    const bool route[] = {true, true, true, true}, exact_in[] = {false, false, false, false};
    bool hits[4] = {0}, exact[4] = {0};
    size_t calls = 0;
    TEST("land: group budget stops before the next member") {
        ASSERT(dl_group_test_budget(times, sizeof(times) / sizeof(times[0]), 4,
                                    route, exact_in, hits, exact, &calls));
        ASSERT(calls == 2);
        ASSERT(hits[0] && hits[1] && !hits[2] && !hits[3]);
        ASSERT(!exact[0] && !exact[1] && !exact[2] && !exact[3]);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_clock_failure(void)
{
    int failures = 0;
    const int64_t times[] = {1, 1, 1, 0};
    const bool route[] = {true, true, true}, exact_in[] = {false, false, false};
    bool hits[3] = {0}, exact[3] = {0};
    size_t calls = 0;
    TEST("land: failed group clock stops later planner calls") {
        ASSERT(dl_group_test_budget(times, sizeof(times) / sizeof(times[0]), 3,
                                    route, exact_in, hits, exact, &calls));
        ASSERT(calls == 1);
        ASSERT(hits[0] && !hits[1] && !hits[2]);
        ASSERT(!exact[0] && !exact[1] && !exact[2]);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_route_fallback(void)
{
    int failures = 0;
    const int64_t times[] = {1, 1, 1, 1, 1, 1, 1, 1, 1, 120000001};
    const bool route[] = {true, true, true}, exact_in[] = {false, false, false};
    bool hits[3] = {0}, exact[3] = {0};
    size_t calls = 0;
    TEST("land: interrupted exact pass keeps route answers") {
        ASSERT(dl_group_test_budget(times, sizeof(times) / sizeof(times[0]), 3,
                                    route, exact_in, hits, exact, &calls));
        ASSERT(calls == 4);
        ASSERT(!hits[0] && hits[1] && hits[2]);
        ASSERT(exact[0] && !exact[1] && !exact[2]);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_cancelled(void)
{
    int failures = 0;
    const int64_t times[] = {1, 1};
    const bool route[] = {true}, exact_in[] = {true};
    bool hits[1] = {0}, exact[1] = {0};
    const struct dl_group_member members[2] = {{0}};
    const struct dl_row head = {0};
    char groups[1][128] = {"test_failure"};
    bool suspect[2] = {true, true};
    size_t calls = 0;
    bool prior = zcl_devloop_process_cancel_requested();
    zcl_devloop_process_cancel_request();
    TEST("land: already cancelled group planner makes no calls") {
        ASSERT(dl_group_test_budget(times, sizeof(times) / sizeof(times[0]), 1,
                                    route, exact_in, hits, exact, &calls));
        ASSERT(calls == 0 && !hits[0] && !exact[0]);
        ASSERT(!dl_group_select("", "", members, 2, groups, 1, suspect, &head));
        ASSERT(!suspect[0] && !suspect[1]);
        PASS();
    }
_test_next:;
    if (!prior)
        zcl_devloop_process_cancel_clear();
    return failures;
}

#define DLX_CU_ROWS 8

/* A lint-land stand-in: it logs the tip it linted, then fails with the gate
 * frame and one attributed FAIL line per `note` the rules raise, as the real
 * lint-land prints a failed gate. */
static bool dlx_cu_helper(const char *rules, char *calls, size_t calls_cap)
{
    static char helper[1200]; /* the seam keeps the pointer */
    char body[3200], frame[256];
    size_t used = (size_t)snprintf(frame, sizeof(frame),
                                   "\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80 FAIL log: lint-fixture ");
    for (int i = 0; i < 28 && used + 4 < sizeof(frame); i++)
        used += (size_t)snprintf(frame + used, sizeof(frame) - used, "\xe2\x94\x80");
    if (snprintf(helper, sizeof(helper), "%s/cu-lint-helper", g_dlx_state) >= (int)sizeof(helper) ||
        snprintf(calls, calls_cap, "%s/cu-lint-calls", g_dlx_state) >= (int)calls_cap)
        return false;
    (void)unlink(calls);
    if (snprintf(body, sizeof(body),
                 "#!/bin/sh\n"
                 "git -C \"$1\" rev-parse HEAD >> '%s' || exit 1\n"
                 "has() { git -C \"$1\" cat-file -e \"HEAD:$2\" 2>/dev/null; }\n"
                 "out=\"\"\n"
                 "note() { out=\"$out[lint-fixture] FAIL: $1\\n\"; }\n"
                 "%s\n"
                 "if [ -n \"$out\" ]; then printf '%%s\\n' '%s'; printf '%%b' \"$out\"; exit 1; fi\n"
                 "exit 0\n", calls, rules, frame) >= (int)sizeof(body))
        return false;
    if (!dlx_write(helper, body) || chmod(helper, 0700) != 0)
        return false;
    zcl_dev_land_lint_helper_for_test(helper);
    return true;
}

/* Lint-land runs so far. */
static unsigned dlx_cu_lints(const char *calls)
{
    char text[2048];
    size_t len = 0;
    unsigned n = 0;
    if (!dlx_slurp(calls, text, sizeof(text) - 1, &len))
        return 0;
    for (size_t i = 0; i < len; i++)
        n += text[i] == '\n';
    return n;
}

/* A (the rig tip, change.txt) is seq 1; seqs 2..8 each add fN.txt. */
static bool dlx_cu_rig(struct dlx_rig *rig, const char *tag)
{
    char path[32], branch[32], tip[64];
    if (!dlx_rig_make(rig, tag))
        return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    setenv("ZCL_LAND_TRAIN_WIDTH", "8", 1);
    if (!dlx_qp_submit(rig, rig->tip, 1))
        return false;
    for (int seq = 2; seq <= DLX_CU_ROWS; seq++) {
        (void)snprintf(path, sizeof(path), "f%d.txt", seq);
        (void)snprintf(branch, sizeof(branch), "cu-f%d", seq);
        if (!dlx_qp_branch(rig, branch, path, "x\n", NULL, NULL, tip) ||
            !dlx_qp_submit(rig, tip, seq))
            return false;
    }
    return true;
}

/* One step: its state, the train members it reports and the lints it cost. */
static bool dlx_cu_beat(const char *calls, const char *state, int members,
                        unsigned lints, const char *what)
{
    struct dlx_call c;
    unsigned before = dlx_cu_lints(calls), preps = zcl_dev_land_train_preparations();
    dlx_begin(&c, "step");
    bool ok = dlx_run(&c) && strcmp(dlx_str(&c, "state"), state) == 0 &&
              dlx_int(&c, "train_members") == (members ? members : -1);
    unsigned spent = dlx_cu_lints(calls) - before;
    printf("[%s: state=%s train_members=%lld lints=%u stacked_preparations=%u code=%s detail=%.80s] ",
           what, dlx_str(&c, "state"), (long long)dlx_int(&c, "train_members"),
           spent, zcl_dev_land_train_preparations() - preps,
           dlx_err_code(&c), dlx_str(&c, "detail"));
    dlx_end(&c);
    return ok && spent == lints;
}

/* Is the queued row `seq` marked train_solo, and does its detail say why? */
static bool dlx_cu_solo(long long seq, bool *solo, bool *named)
{
    static char text[262144];
    char land[1200], path[1400], anchor[48];
    size_t len = 0;
    const char *last = NULL;
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    if (!dlx_slurp(path, text, sizeof(text) - 1, &len))
        return false;
    text[len] = '\0';
    (void)snprintf(anchor, sizeof(anchor), "{\"seq\":%lld,", seq);
    for (char *line = text; line && *line;) {
        char *end = strchr(line, '\n');
        if (end)
            *end = '\0';
        if (strncmp(line, anchor, strlen(anchor)) == 0)
            last = line;
        line = end ? end + 1 : NULL;
    }
    *solo = last && strstr(last, "\"train_solo\":1");
    *named = last && strstr(last, "dropped from the train: lint gate lint-fixture names");
    return last != NULL;
}

/* Exactly the rows listed in `solo` (a "," list of seqs among 2..8) carry the
 * mark, and each says which gate and path dropped it. */
static bool dlx_cu_marks(const char *solo)
{
    for (long long seq = 2; seq <= DLX_CU_ROWS; seq++) {
        char one[8];
        bool marked = false, named = false;
        (void)snprintf(one, sizeof(one), "%lld", seq);
        if (!dlx_cu_solo(seq, &marked, &named))
            return false;
        bool want = strstr(solo, one) != NULL;
        if (marked != want || (want && !named)) {
            printf("[seq=%lld marked=%d named=%d want=%d] ", seq, marked, named, want);
            return false;
        }
    }
    return true;
}

struct dlx_cu_case {
    const char *tag, *rules;
    const char *first;       /* the first step's state */
    int members;             /* train_members it reports */
    unsigned lints;          /* lint-land runs it costs (stacked, then solo) */
    const char *solo;        /* rows marked train_solo afterwards */
    int next_members;        /* the next step's train_members; -1: no next step */
    unsigned next_lints;
};

static bool dlx_cu_case_run(const struct dlx_cu_case *k)
{
    struct dlx_rig rig;
    char calls[1300], tag[64];
    dlx_isolate(k->tag);
    (void)snprintf(tag, sizeof(tag), "%s_rig", k->tag);
    bool ok = dlx_cu_rig(&rig, tag) && dlx_cu_helper(k->rules, calls, sizeof(calls)) &&
              dlx_cu_beat(calls, k->first, k->members, k->lints, k->tag) &&
              dlx_cu_marks(k->solo);
    if (ok && k->next_members >= 0)
        ok = dlx_cu_beat(calls, "started", k->next_members, k->next_lints, "next");
    zcl_dev_land_lint_helper_for_test(NULL);
    dlx_restore();
    return ok;
}

static int test_dev_land_train_culprit_drops_named_rows(void)
{
    static const struct dlx_cu_case cases[] = {
        /* The head's own file is red: the stacked lint says so once. The head
         * proves alone (and fails on its own named cause); the other seven
         * lead the next train. Halving spent 3 stacked lints + 1 solo. */
        { "cu_head", "has \"$1\" change.txt && note \"change.txt is wrong\"",
          "failed", 0, 2, "", 6, 1 },
        /* A middle row only: just it leaves. Halving: 7 red, 3 red, 1 green
         * and a train of two rows. */
        { "cu_middle", "has \"$1\" f4.txt && note \"f4.txt is wrong\"",
          "started", 6, 2, "4", -1, 0 },
        /* Two culprits. */
        { "cu_two", "has \"$1\" f3.txt && note \"f3.txt is wrong\"\n"
                    "has \"$1\" f6.txt && note \"f6.txt is wrong\"",
          "started", 5, 2, "3,6", -1, 0 },
    };
    int failures = 0;
    TEST("land: a red stacked lint drops only the members it names") {
        bool all = true;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
            all = dlx_cu_case_run(&cases[i]) && all;
        ASSERT(all);
        PASS();
    }
_test_next:;
    zcl_dev_land_lint_helper_for_test(NULL);
    dlx_restore();
    return failures;
}

static int test_dev_land_train_culprit_halves_when_unnamed(void)
{
    static const struct dlx_cu_case cases[] = {
        /* A failure that names no path: bisect skips only f4, untouched. */
        { "cu_nopath", "has \"$1\" f4.txt && note \"something broke\"",
          "started", 6, 5, "", -1, 0 },
        /* A shared ratchet file: the sum of members breaks it, no one member
         * is marked solo, and skip-bad isolates and skips f4 untouched. */
        { "cu_ratchet", "has \"$1\" f4.txt && note \"tools/lint/shell_line_budget.txt grew past its budget\"",
          "started", 6, 5, "", -1, 0 },
        /* A path no stacked member changed: skip-bad skips f4 untouched. */
        { "cu_untouched", "has \"$1\" f4.txt && note \"nothing_here.c is wrong\"",
          "started", 6, 5, "", -1, 0 },
        /* A one-shot failure with no named owner leaves all rows eligible. */
        { "cu_flaky", "if [ ! -f \"$0.marker\" ]; then "
                      ": > \"$0.marker\"; note \"transient failure\"; fi",
          "started", 6, 4, "", -1, 0 },
        /* More than half of the stack is named: bisection first, then the pair
         * (head and seq 2) names seq 2 with confidence; remaining probes stop
         * at DL_TRAIN_LINT_PROBE_MAX (6 stacked + 1 solo). */
        { "cu_most", "for n in 2 3 4 5 6; do has \"$1\" f$n.txt && note \"f$n.txt is wrong\"; done",
          "started", 0, 7, "2", -1, 0 },
    };
    int failures = 0;
    TEST("land: a red stacked lint that does not name its rows isolates and skips the bad row") {
        bool all = true;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
            all = dlx_cu_case_run(&cases[i]) && all;
        ASSERT(all);
        PASS();
    }
_test_next:;
    zcl_dev_land_lint_helper_for_test(NULL);
    dlx_restore();
    return failures;
}

static int test_dev_land_train_culprit_unowned_with_owner(void)
{
    static const struct dlx_cu_case k = {
        "cu_mixed", "has \"$1\" f2.txt && note \"a_registry.def lacks f2.txt\"",
        "started", 6, 2, "2", -1, 0
    };
    int failures = 0;
    TEST("land: an unowned path does not hide the named member") {
        char land[1200], path[1400], text[262144];
        size_t len = 0;
        ASSERT(dlx_cu_case_run(&k));
        dlx_landdir(land, sizeof(land));
        (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
        ASSERT(dlx_slurp(path, text, sizeof(text) - 1, &len));
        text[len] = '\0';
        ASSERT(strstr(text, "dropped from the train: lint gate lint-fixture names f2.txt; proves alone next"));
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_train_culprit_only_unowned(void)
{
    static const struct dlx_cu_case k = {
        "cu_only_unowned", "has \"$1\" f4.txt && note \"a_registry.def is wrong\"",
        "started", 6, 5, "", -1, 0
    };
    int failures = 0;
    TEST("land: only an unowned path skips the bad row without marking solo") {
        ASSERT(dlx_cu_case_run(&k));
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_train_culprit_one_owner(void)
{
    static const struct dlx_cu_case k = {
        "cu_one_owner", "has \"$1\" f2.txt && note \"f2.txt is wrong\"",
        "started", 6, 2, "2", -1, 0
    };
    int failures = 0;
    TEST("land: one owned path still drops exactly its member") {
        ASSERT(dlx_cu_case_run(&k));
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_train_culprit_most_with_unowned(void)
{
    static const struct dlx_cu_case k = {
        "cu_most_unowned", "has \"$1\" f6.txt && note \"a_registry.def is wrong\"\n"
        "for n in 2 3 4 5 6; do has \"$1\" f$n.txt && note \"f$n.txt is wrong\"; done",
        "started", 0, 7, "2", -1, 0
    };
    int failures = 0;
    TEST("land: unowned paths do not bypass the more-than-half guard") {
        ASSERT(dlx_cu_case_run(&k));
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_train_culprit_unnamed_red_head(void)
{
    static const struct dlx_cu_case k = {
        "cu_head_unnamed", "note \"head itself broke without naming a file\"",
        "failed", 0, 5, "", -1, 0
    };
    int failures = 0;
    TEST("land: unnamed lint-red head falls back solo without falsely skipping followers") {
        char land[1200], path[1400], text[262144];
        size_t len = 0;
        ASSERT(dlx_cu_case_run(&k));
        dlx_landdir(land, sizeof(land));
        (void)snprintf(path, sizeof(path), "%s/logs/land-1-a1.log", land);
        ASSERT(dlx_slurp(path, text, sizeof(text) - 1, &len));
        text[len] = '\0';
        ASSERT(strstr(text, "train: skipping lint-red") == NULL);
        PASS();
    }
_test_next:;
    return failures;
}

int test_dev_land_train_culprit_cases(void)
{
    int failures = 0;
    failures += test_dev_land_group_parser();
    failures += test_dev_land_group_bound_digest();
    failures += test_dev_land_group_refuses_bad_evidence();
    failures += test_dev_land_group_refuses_possible_omission();
    failures += test_dev_land_culprit_bad_range();
    failures += test_dev_land_group_partition();
    failures += test_dev_land_group_partition_boundaries();
    failures += test_dev_land_group_queue_order();
    failures += test_dev_land_group_budget_spent();
    failures += test_dev_land_group_clock_failure();
    failures += test_dev_land_group_route_fallback();
    failures += test_dev_land_group_cancelled();
    failures += test_dev_land_train_culprit_drops_named_rows();
    failures += test_dev_land_train_culprit_halves_when_unnamed();
    failures += test_dev_land_train_culprit_unowned_with_owner();
    failures += test_dev_land_train_culprit_only_unowned();
    failures += test_dev_land_train_culprit_one_owner();
    failures += test_dev_land_train_culprit_most_with_unowned();
    failures += test_dev_land_train_culprit_unnamed_red_head();
    return failures;
}

#endif /* !defined(_WIN32) */
