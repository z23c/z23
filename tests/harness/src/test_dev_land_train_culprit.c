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
#include "platform/time_compat.h"
#if defined(__linux__)
#include <poll.h>
#include <sys/prctl.h>
#endif

#if !defined(_WIN32)

extern unsigned zcl_dev_land_train_preparations(void);
extern void zcl_dev_land_lint_helper_for_test(const char *);

extern size_t dl_group_parse(const char *, char groups[][128], size_t);
extern bool dl_group_hit(const char *, char groups[][128], size_t);
extern size_t dl_group_partition(size_t, size_t, const bool [], size_t []);
extern bool dl_group_test_reap_deadline(long, char *, size_t);

static int test_dev_land_group_parser(void)
{
    int failures = 0;
    char groups[8][128] = {{0}};
    TEST("land: failing group parser only accepts complete test lines") {
        ASSERT(dl_group_parse("child_proof_failed_exit_1\ntest test_wallet_home: "
                              "clicking the private balance copies it... FAIL\n"
                              "test test_other: FAIL\nlogs: ...", groups, 8) == 2);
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

static int test_dev_land_group_timeout_cleanup(void)
{
    int failures = 0;
    char pidfile[1300];
    dlx_isolate("group_timeout");
    const char *prior = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = prior ? strdup(prior) : NULL;
    bool enabled = false;
    TEST("land: planner cancellation reaps a TERM-ignoring detached session") {
        ASSERT(!prior || saved);
        ASSERT(mkdir(g_dlx_state, 0700) == 0);
        ASSERT(snprintf(pidfile, sizeof(pidfile), "%s/group-timeout-pid", g_dlx_state) < (int)sizeof(pidfile));
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        enabled = true;
        ASSERT(dl_group_test_timeout(pidfile));
        PASS();
    }
_test_next:;
    if (enabled && (saved ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved, 1)
                          : unsetenv("ZCL_DEVLOOP_TEST_PROCESS")) != 0) {
        fprintf(stderr, "land: cannot restore isolated process fixture setting\n");
        failures++;
    }
    free(saved);
    dlx_restore();
    return failures;
}

#if defined(__linux__)
static void dlx_group_hard_planner(int read_fd, int write_fd)
{
    (void)close(read_fd);
    if (setpgid(0, 0) != 0 || signal(SIGTERM, SIG_IGN) == SIG_ERR)
        _exit(2);
    pid_t child = fork();
    if (child < 0)
        _exit(2);
    if (child == 0) {
        if (setsid() < 0 || signal(SIGTERM, SIG_IGN) == SIG_ERR)
            _exit(2);
        pid_t me = getpid();
        if (write(write_fd, &me, sizeof(me)) != (ssize_t)sizeof(me))
            _exit(2);
        for (;;) pause();
    }
    for (;;) pause();
}

static bool dlx_group_hard_cleanup(pid_t planner, pid_t helper, int fds[2],
                                   bool custody, int old)
{
    if (planner > 1) {
        char line[256];
        (void)dl_group_test_hard(planner, line, sizeof(line));
    }
    if (helper > 1 && waitpid(helper, NULL, WNOHANG) == 0) {
        (void)kill(helper, SIGKILL);
        (void)waitpid(helper, NULL, 0);
    }
    if (fds[0] >= 0) (void)close(fds[0]);
    if (fds[1] >= 0) (void)close(fds[1]);
    return !custody || prctl(PR_SET_CHILD_SUBREAPER, old) == 0;
}

static int test_dev_land_group_hard_cleanup(void)
{
    int failures = 0, old = 0, fds[2] = {-1, -1};
    bool custody = false;
    pid_t planner = -1, helper = -1;
    char line[256];
    TEST("land: hard planner timeout kills and reaps its detached helper") {
        ASSERT(prctl(PR_GET_CHILD_SUBREAPER, &old) == 0);
        ASSERT(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
        custody = true;
        ASSERT(pipe(fds) == 0);
        planner = fork();
        ASSERT(planner >= 0);
        if (planner == 0)
            dlx_group_hard_planner(fds[0], fds[1]);
        (void)close(fds[1]); fds[1] = -1;
        struct pollfd ready = {.fd = fds[0], .events = POLLIN};
        ASSERT(poll(&ready, 1, 10000) > 0);
        ASSERT(read(fds[0], &helper, sizeof(helper)) == (ssize_t)sizeof(helper));
        bool cleaned = dl_group_test_hard(planner, line, sizeof(line));
        planner = -1;
        printf("[%s] ", line);
        ASSERT(cleaned);
        ASSERT(strcmp(line, "helper_after_hard_kill=gone n=1") == 0);
        ASSERT(kill(helper, 0) < 0 && errno == ESRCH);
        helper = -1;
        PASS();
    }
_test_next:;
    if (!dlx_group_hard_cleanup(planner, helper, fds, custody, old))
        failures++;
    return failures;
}

static int test_dev_land_group_identity_guard(void)
{
    int failures = 0;
    char line[128];
    TEST("land: wrong helper start time refuses to signal") {
        ASSERT(!dl_group_test_guard((long)getpid(), UINT64_MAX, (long)getpgrp(),
                                    line, sizeof(line)));
        ASSERT(strstr(line, "helper_identity_refused pid=") == line);
        printf("[%s] ", line);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_dev_land_group_untracked(void)
{
    int failures = 0;
    char line[128];
    TEST("land: an already reaped planner is untracked, not gone") {
        pid_t planner = fork();
        ASSERT(planner >= 0);
        if (planner == 0)
            _exit(1);
        ASSERT(waitpid(planner, NULL, 0) == planner);
        ASSERT(!dl_group_test_hard(planner, line, sizeof(line)));
        ASSERT(strcmp(line, "helper_after_hard_kill=untracked") == 0);
        printf("[%s] ", line);
        PASS();
    }
_test_next:;
    return failures;
}

static void dlx_group_fixture_process(int read_fd, int write_fd, pid_t group, char ready)
{
    (void)close(read_fd);
    if (setpgid(0, group) != 0 ||
        (ready == 'p' && signal(SIGTERM, SIG_IGN) == SIG_ERR) ||
        write(write_fd, &ready, 1) != 1)
        _exit(2);
    for (;;) pause();
}

static void dlx_group_fixture_reap(pid_t pid)
{
    if (pid > 1) {
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
    }
}

static int test_dev_land_group_unsnapshotted(void)
{
    int failures = 0, fds[2] = {-1, -1};
    pid_t planner = -1, outsider = -1;
    char line[256], ready;
    TEST("land: hard cleanup does not signal an unsnapshotted group member") {
        ASSERT(pipe(fds) == 0);
        planner = fork();
        ASSERT(planner >= 0);
        if (planner == 0)
            dlx_group_fixture_process(fds[0], fds[1], 0, 'p');
        struct pollfd p = {.fd = fds[0], .events = POLLIN};
        ASSERT(poll(&p, 1, 10000) > 0 && read(fds[0], &ready, 1) == 1 && ready == 'p');
        outsider = fork();
        ASSERT(outsider >= 0);
        if (outsider == 0)
            dlx_group_fixture_process(fds[0], fds[1], planner, 'o');
        ASSERT(poll(&p, 1, 10000) > 0 && read(fds[0], &ready, 1) == 1 && ready == 'o');
        (void)dl_group_test_hard(planner, line, sizeof(line));
        planner = -1;
        (void)poll(NULL, 0, 200);
        pid_t seen = waitpid(outsider, NULL, WNOHANG);
        if (seen == outsider)
            outsider = -1;
        ASSERT(seen == 0);
        PASS();
    }
_test_next:;
    dlx_group_fixture_reap(planner);
    dlx_group_fixture_reap(outsider);
    if (fds[0] >= 0) (void)close(fds[0]);
    if (fds[1] >= 0) (void)close(fds[1]);
    return failures;
}

static int test_dev_land_group_reap_deadline(void)
{
    int failures = 0, fds[2] = {-1, -1};
    pid_t planner = -1;
    char line[256], ready;
    TEST("land: unreapable planner returns a typed reap timeout") {
        ASSERT(pipe(fds) == 0);
        planner = fork();
        ASSERT(planner >= 0);
        if (planner == 0)
            dlx_group_fixture_process(fds[0], fds[1], 0, 'p');
        struct pollfd p = {.fd = fds[0], .events = POLLIN};
        ASSERT(poll(&p, 1, 10000) > 0 && read(fds[0], &ready, 1) == 1 && ready == 'p');
        int64_t start = platform_time_monotonic_us();
        ASSERT(!dl_group_test_reap_deadline(planner, line, sizeof(line)));
        int64_t elapsed = platform_time_monotonic_us() - start;
        printf("[%s elapsed_us=%lld] ", line, (long long)elapsed);
        ASSERT(strstr(line, "reap_timeout pid=") == line);
        ASSERT(elapsed >= 50000 && elapsed < 5000000);
        PASS();
    }
_test_next:;
    dlx_group_fixture_reap(planner);
    if (fds[0] >= 0) (void)close(fds[0]);
    if (fds[1] >= 0) (void)close(fds[1]);
    return failures;
}
#endif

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
            continue;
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
        /* A failure that names no path. */
        { "cu_nopath", "has \"$1\" f4.txt && note \"something broke\"",
          "started", 1, 3, "", -1, 0 },
        /* A shared ratchet file: the sum of members breaks it, no one member
         * does, and the reader never counts ratchet files. */
        { "cu_ratchet", "has \"$1\" f4.txt && note \"tools/lint/shell_line_budget.txt grew past its budget\"",
          "started", 1, 3, "", -1, 0 },
        /* A path no stacked member changed. */
        { "cu_untouched", "has \"$1\" f4.txt && note \"nothing_here.c is wrong\"",
          "started", 1, 3, "", -1, 0 },
        /* More than half of the stack is named: halving first, then the last pair
         * (head and seq 2) names seq 2 with confidence. */
        { "cu_most", "for n in 2 3 4 5 6; do has \"$1\" f$n.txt && note \"f$n.txt is wrong\"; done",
          "started", 0, 4, "2", -1, 0 },
    };
    int failures = 0;
    TEST("land: a red stacked lint that does not name its rows halves the stack as before") {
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
        "started", 1, 3, "", -1, 0
    };
    int failures = 0;
    TEST("land: only an unowned path still halves the stack") {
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
        "started", 0, 4, "2", -1, 0
    };
    int failures = 0;
    TEST("land: unowned paths do not bypass the more-than-half guard") {
        ASSERT(dlx_cu_case_run(&k));
        PASS();
    }
_test_next:;
    return failures;
}

int test_dev_land_train_culprit_cases(void)
{
    int failures = 0;
    failures += test_dev_land_group_parser();
    failures += test_dev_land_group_partition();
    failures += test_dev_land_group_queue_order();
    failures += test_dev_land_group_timeout_cleanup();
#if defined(__linux__)
    failures += test_dev_land_group_hard_cleanup();
    failures += test_dev_land_group_identity_guard();
    failures += test_dev_land_group_untracked();
    failures += test_dev_land_group_unsnapshotted();
    failures += test_dev_land_group_reap_deadline();
#endif
    failures += test_dev_land_train_culprit_drops_named_rows();
    failures += test_dev_land_train_culprit_halves_when_unnamed();
    failures += test_dev_land_train_culprit_unowned_with_owner();
    failures += test_dev_land_train_culprit_only_unowned();
    failures += test_dev_land_train_culprit_one_owner();
    failures += test_dev_land_train_culprit_most_with_unowned();
    return failures;
}

#endif /* !defined(_WIN32) */
