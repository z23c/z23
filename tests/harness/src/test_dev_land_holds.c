/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land acceptance tests: holds, priority, outcome strings and case registration.
 * Part of the test_dev_land group; shared fixtures live in
 * test/test_dev_land_common.h. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_dev_land_common.h"
#include "command/native_dev_land_red_breaker.h"
#include "platform/clock.h"

#if !defined(_WIN32)
#if defined(__APPLE__)
extern size_t dl_precheck_plan(struct dl_row *, size_t, const char *,
                               struct dl_row **, size_t) __attribute__((weak_import));
#else
extern size_t dl_precheck_plan(struct dl_row *, size_t, const char *,
                               struct dl_row **, size_t) __attribute__((weak));
#endif

static int dlx_train_unheld_head_case(void);
static int dlx_train_held_solo_case(void);
static int dlx_precheck_next_beat_case(void);

static int dlx_precheck_plan_case(void)
{
    int failures = 0;
    TEST("land: precheck plans due rows once in pick order with a bounded cap") {
        const char *main = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        struct dl_row rows[] = {
            {.seq = 2, .priority_seq = 2, .state = "queued"},
            {.seq = 3, .priority_seq = 3, .state = "queued", .publication_hold = true},
            {.seq = 4, .priority_seq = 4, .state = "queued"},
            {.seq = 1, .priority_seq = 1, .state = "queued",
             .prechecked = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
            {.seq = 5, .priority_seq = 5, .state = "inflight"}
        };
        struct dl_row *order[3], *next[3];
        ASSERT(dl_precheck_plan != NULL);
        ASSERT_EQ(dl_precheck_plan(rows, 5, main, order, 3), 3);
        ASSERT_EQ(order[0]->seq, 2); ASSERT_EQ(order[1]->seq, 4);
        ASSERT_EQ(order[2]->seq, 3);
        rows[1].publication_hold = false;
        ASSERT(order[0] == &rows[0] && order[1] == &rows[2] && order[2] == &rows[1]);
        ASSERT_EQ(dl_precheck_plan(rows, 5, main, next, 3), 3);
        ASSERT_EQ(next[0]->seq, 2); ASSERT_EQ(next[1]->seq, 3);
        ASSERT_EQ(next[2]->seq, 4);
        rows[1].publication_hold = true;
        ASSERT_EQ(dl_precheck_plan(rows, 5, main, next, 2), 2);
        ASSERT_EQ(next[0]->seq, 2); ASSERT_EQ(next[1]->seq, 4);
        PASS();
    } _test_next:;
    return failures;
}

struct dlx_precheck_hold_race {
    struct dlx_rig rig;
    char a[64], b[64], c[64], main[64], land[1200], ready[1400], done[1400];
};

/* A private merge driver pauses the conflicting replay until a child releases
 * the fixture hold; no timing assumption decides which queue edit wins. */
static bool dlx_precheck_hold_race_driver(struct dlx_precheck_hold_race *r)
{
    char wt[1400], script[1400], body[6000], driver[1600];
    dlx_landdir(r->land, sizeof(r->land));
    dlx_land_wt(wt, sizeof(wt));
    if (snprintf(r->ready, sizeof(r->ready), "%s/precheck-ready", r->land) >= (int)sizeof(r->ready) ||
        snprintf(r->done, sizeof(r->done), "%s/precheck-release", r->land) >= (int)sizeof(r->done) ||
        snprintf(script, sizeof(script), "%s/precheck-driver", r->land) >= (int)sizeof(script))
        return false;
    int n = snprintf(body, sizeof(body), "#!/bin/sh\n: > '%s'\ni=0\n"
                     "while [ ! -f '%s' ]; do i=$((i+1)); "
                     "[ \"$i\" -lt 300 ] || exit 2; sleep 0.05; done\nexit 1\n",
                     r->ready, r->done);
    if (n <= 0 || (size_t)n >= sizeof(body) || !dlx_write(script, body) ||
        snprintf(driver, sizeof(driver), "sh %s", script) >= (int)sizeof(driver))
        return false;
    const char *cfg[] = {"config", "merge.heldrace.driver", driver, NULL};
    return dlx_git(wt, cfg) == 0;
}

static bool dlx_precheck_hold_race_branches(struct dlx_precheck_hold_race *r)
{
    char attrs[64];
    return dlx_rig_make(&r->rig, "picker_plan_race_rig") &&
        dlx_qp_branch(&r->rig, "plan-a", "a.txt", "a\n", NULL, NULL, r->a) &&
        dlx_qp_branch(&r->rig, "plan-b", "seed.txt", "mine\n", NULL, NULL, r->b) &&
        dlx_qp_branch(&r->rig, "plan-c", "c.txt", "c\n", NULL, NULL, r->c) &&
        dlx_qp_push_main(&r->rig, ".gitattributes", "seed.txt merge=heldrace\n", attrs) &&
        dlx_qp_push_main(&r->rig, "seed.txt", "theirs\n", r->main);
}

static bool dlx_precheck_hold_race_setup(struct dlx_precheck_hold_race *r)
{
    struct dlx_call call;
    if (!dlx_precheck_hold_race_branches(r)) return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    if (!dlx_qp_submit(&r->rig, r->rig.tip, 1)) return false;
    dlx_begin(&call, "step");
    bool ok = dlx_run(&call) && dlx_ok(&call) && !strcmp(dlx_str(&call, "state"), "started");
    dlx_end(&call);
    if (!ok || !dlx_precheck_hold_race_driver(r) ||
        !dlx_qp_submit(&r->rig, r->a, 2) || !dlx_qp_submit(&r->rig, r->b, 3) ||
        !dlx_qp_submit(&r->rig, r->c, 4))
        return false;
    dlx_begin(&call, "hold"); (void)json_push_kv_int(&call.input, "seq", 3);
    ok = dlx_run(&call) && dlx_ok(&call);
    dlx_end(&call);
    return ok;
}

static void dlx_precheck_hold_race_release(const struct dlx_precheck_hold_race *r)
{
    for (int i = 0; i < 1500 && !dlx_file_exists(r->ready); i++)
        platform_sleep_ms(10); /* fixture driver signals the active replay */
    if (!dlx_file_exists(r->ready)) _exit(1);
    struct dlx_call call;
    dlx_begin(&call, "release"); (void)json_push_kv_int(&call.input, "seq", 3);
    bool ok = dlx_run(&call) && dlx_ok(&call);
    dlx_end(&call);
    if (!dlx_write(r->done, "released\n")) ok = false;
    _exit(ok ? 0 : 1);
}

static bool dlx_precheck_hold_race_log(const struct dlx_precheck_hold_race *r)
{
    char path[1400], log[16384];
    size_t len = 0;
    if (snprintf(path, sizeof(path), "%s/logs/precheck.log", r->land) >= (int)sizeof(path) ||
        !dlx_slurp(path, log, sizeof(log) - 1, &len))
        return false;
    log[len] = '\0';
    const char *a = strstr(log, " seq=2 "), *c = strstr(log, " seq=4 ");
    const char *b = strstr(log, " seq=3 ");
    return a && b && c && a < c && c < b &&
           !strstr(a + 1, " seq=2 ") && !strstr(b + 1, " seq=3 ") &&
           !strstr(c + 1, " seq=4 ");
}

static int dlx_precheck_hold_race_case(void)
{
    int failures = 0;
    TEST("land: precheck keeps its planned order when a held conflict is released") {
        struct dlx_precheck_hold_race r;
        struct dlx_call call;
        char detail[512];
        int status = 0;
        dlx_isolate("picker_plan_race");
        ASSERT(dlx_precheck_hold_race_setup(&r));
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) dlx_precheck_hold_race_release(&r);
        dlx_begin(&call, "step");
        bool ran = dlx_run(&call) && dlx_ok(&call);
        long long checked = dlx_int(&call, "queued_prechecked");
        long long unchecked = dlx_int(&call, "queued_unchecked");
        dlx_end(&call);
        pid_t waited = dlx_wait_child(child, &status);
        printf("[queued_prechecked=%lld queued_unchecked=%lld] ", checked, unchecked);
        ASSERT(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(ran);
        ASSERT_EQ(unchecked, 0);
        ASSERT_EQ(checked, 3);
        ASSERT(dlx_qp_outcome(r.b, "conflict", detail, sizeof(detail)));
        ASSERT(dlx_precheck_hold_race_log(&r));
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}
#endif

static int dlx_picker_pass_held(void)
{
    int failures = 0;
    TEST("land: the picker passes a held queued row when an unheld queued row exists") {
        struct dl_row rows[] = {
            {.seq = 410, .priority_seq = 410, .state = "queued", .publication_hold = true},
            {.seq = 411, .priority_seq = 411, .state = "queued"}
        }, pick;
        bool inflight = false;
        ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
        ASSERT_EQ(pick.seq, 411);
        ASSERT(!inflight);
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_held_alone(void)
{
    int failures = 0;
    TEST("land: a held queued row is picked when it is the only pickable row") {
        struct dl_row rows[] = {
            {.seq = 410, .priority_seq = 410, .state = "queued", .publication_hold = true},
            {.seq = 411, .priority_seq = 411, .state = "queued", .publication_hold = true}
        }, pick;
        bool inflight = false;
        ASSERT(dl_step_pick_row(rows, 1, &pick, &inflight));
        ASSERT_EQ(pick.seq, 410); ASSERT(!inflight);
        ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
        ASSERT_EQ(pick.seq, 410); ASSERT(!inflight);
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_inflight(void)
{
    int failures = 0;
    TEST("land: the in-flight row is returned before any queued row, held or not") {
        struct dl_row rows[] = {
            {.seq = 409, .priority_seq = 409, .state = "inflight"},
            {.seq = 410, .priority_seq = 410, .state = "queued"}
        }, pick;
        bool inflight = false;
        ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
        ASSERT_EQ(pick.seq, 409); ASSERT(inflight);
        rows[0].publication_hold = true; inflight = false;
        ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
        ASSERT_EQ(pick.seq, 409); ASSERT(inflight);
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_parked(void)
{
    int failures = 0;
    TEST("land: a parked queued row is still passed over") {
        struct dl_row rows[] = {
            {.seq = 409, .priority_seq = 409, .state = "queued", .phase = DLRB_PHASE},
            {.seq = 410, .priority_seq = 410, .state = "queued", .publication_hold = true}
        }, pick;
        bool inflight = false;
        ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
        ASSERT_EQ(pick.seq, 410); ASSERT(!inflight);
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_priority(void)
{
    int failures = 0;
    TEST("land: within held rows and within unheld rows the order stays priority then seq") {
        struct dl_row rows[] = {
            {.seq = 411, .priority_seq = 9, .state = "queued"},
            {.seq = 412, .priority_seq = 5, .state = "queued"}
        }, pick;
        bool inflight = false;
        for (int held = 0; held < 2; held++) {
            rows[0].publication_hold = held; rows[1].publication_hold = held;
            ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
            ASSERT_EQ(pick.seq, 412); ASSERT(!inflight);
            rows[0].priority_seq = 5;
            ASSERT(dl_step_pick_row(rows, 2, &pick, &inflight));
            ASSERT_EQ(pick.seq, 411); ASSERT(!inflight);
            rows[0].priority_seq = 9;
        }
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_order(void)
{
    int failures = 0;
    TEST("land: an unheld row precedes a held one whatever their sequences") {
        struct dl_row rows[] = {
            {.seq = 411, .priority_seq = 411},
            {.seq = 409, .priority_seq = 409, .publication_hold = true},
            {.seq = 410, .priority_seq = 410}
        };
        struct dl_row held = {.seq = 410, .priority_seq = 410, .publication_hold = true};
        struct dl_row equal = held;
        ASSERT(dl_pick_precedes(&rows[0], &held));
        ASSERT(!dl_pick_precedes(&held, &rows[0]));
        ASSERT(!dl_pick_precedes(&held, &held));
        ASSERT(!dl_pick_precedes(&held, &equal));
        ASSERT(!dl_pick_precedes(&equal, &held));
        for (size_t i = 0; i < 3; i++)
            for (size_t j = 0; j < 3; j++)
                for (size_t k = 0; k < 3; k++)
                    if (dl_pick_precedes(&rows[i], &rows[j]) &&
                        dl_pick_precedes(&rows[j], &rows[k]))
                        ASSERT(dl_pick_precedes(&rows[i], &rows[k]));
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_step_held(void)
{
    int failures = 0;
    TEST("land: step starts an unheld row ahead of a held queued row") {
        struct dlx_rig rig;
        struct dlx_call c;
        char second[64];
        dlx_isolate("picker_pass_held");
        ASSERT(dlx_rig_make(&rig, "picker_pass_held_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_commit(rig.clone, "second.txt", "second\n", second));
        dlx_submit(&c, &rig, second);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 2);
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started"); dlx_end(&c);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int dlx_picker_cohort_order(void)
{
    int failures = 0;
    TEST("land: cohort order remains priority then seq regardless of holds") {
        struct dl_row held = {.seq = 410, .priority_seq = 410, .publication_hold = true};
        struct dl_row later = {.seq = 411, .priority_seq = 411};
        ASSERT(!dl_queued_precedes(&later, &held));
        ASSERT(dl_queued_precedes(&held, &later));
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_picker_held_flight(void)
{
    int failures = 0;
    TEST("land: a held in-flight head precedes queued rows in step and status") {
        struct dlx_rig rig;
        struct dlx_call c;
        char second[64];
        dlx_isolate("picker_held_flight");
        ASSERT(dlx_rig_make(&rig, "picker_held_flight_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 1); dlx_end(&c);
        dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_commit(rig.clone, "second.txt", "second\n", second));
        dlx_submit(&c, &rig, second);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_status_json(&c));
        const struct json_value *flight = json_get(&c.reply.data, "in_flight");
        const struct json_value *steer = json_get(&c.reply.data, "steer");
        ASSERT(flight && steer);
        ASSERT_EQ(json_get_int(json_get(flight, "seq")), 1);
        ASSERT(json_get_bool(json_get(flight, "publication_hold")));
        ASSERT_EQ(json_get_int(json_get(steer, "seq")), 1); dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 1); dlx_end(&c);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int dlx_picker_precheck_order(void)
{
    int failures = 0;
    struct dl_row *rows = NULL;
    TEST("land: queued precheck visits unheld rows then the held row in one beat") {
        struct dlx_rig rig;
        struct dlx_call c;
        char a[64], b[64], later[64], main[64], land[1200], path[1400];
        char log[16384], why[512];
        size_t nrows = 0, len = 0;
        const struct dl_row *picked[3] = {NULL, NULL, NULL};
        dlx_isolate("picker_precheck_order");
        ASSERT(dlx_rig_make(&rig, "picker_precheck_order_rig"));
        ASSERT(dlx_origin_main(&rig, main));
        ASSERT(dlx_qp_branch(&rig, "qp-a", "a.txt", "a\n", NULL, NULL, a));
        ASSERT(dlx_qp_branch(&rig, "qp-b", "b.txt", "b\n", NULL, NULL, b));
        ASSERT(dlx_qp_branch(&rig, "qp-c", "c.txt", "c\n", NULL, NULL, later));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1));
        ASSERT(dlx_qp_submit(&rig, a, 2));
        ASSERT(dlx_qp_submit(&rig, b, 3));
        ASSERT(dlx_qp_submit(&rig, later, 4));
        dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 3);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        long long checked = dlx_int(&c, "queued_prechecked");
        long long unchecked = dlx_int(&c, "queued_unchecked");
        printf("[queued_prechecked=%lld queued_unchecked=%lld] ", checked, unchecked);
        dlx_end(&c);
        dlx_landdir(land, sizeof(land));
        ASSERT(snprintf(path, sizeof(path), "%s/queue.jsonl", land) < (int)sizeof(path));
        ASSERT(dl_load_rows(path, &rows, &nrows, why, sizeof(why)));
        for (size_t i = 0; i < nrows; i++)
            if (rows[i].seq >= 2 && rows[i].seq <= 4)
                picked[rows[i].seq - 2] = &rows[i];
        ASSERT(picked[0] && picked[1] && picked[2]);
        ASSERT_STR_EQ(picked[0]->prechecked, main);
        ASSERT_STR_EQ(picked[1]->prechecked, main);
        ASSERT_STR_EQ(picked[2]->prechecked, main);
        ASSERT_EQ(unchecked, 0);
        ASSERT_EQ(checked, 3);
        ASSERT(snprintf(path, sizeof(path), "%s/logs/precheck.log", land) < (int)sizeof(path));
        ASSERT(dlx_slurp(path, log, sizeof(log) - 1, &len));
        log[len] = '\0';
        const char *first = strstr(log, " seq=2 ");
        const char *second = strstr(log, " seq=4 ");
        const char *third = strstr(log, " seq=3 ");
        ASSERT(first && second && third && first < second && second < third);
        ASSERT(!strstr(first + 1, " seq=2 "));
        ASSERT(!strstr(second + 1, " seq=4 "));
        ASSERT(!strstr(third + 1, " seq=3 "));
        PASS();
    } _test_next:;
    free(rows);
    dlx_restore();
    return failures;
}

/* Change the native fixture's one empty pushed-tip field, without adding
 * a duplicate key or changing any publication/signature field. */
static bool dlx_hold_pushed_fixture(const char *tip)
{
    static const char empty[] = "\"tip_pushed\":\"\"";
    char body[16384], changed[16384], land[1200], path[1400];
    size_t len = 0;
    if (!dlx_queue_bytes(body, sizeof(body), &len)) return false;
    char *field = strstr(body, empty);
    if (!field || strstr(field + sizeof(empty) - 1, "\"tip_pushed\":")) return false;
    int n = snprintf(changed, sizeof(changed), "%.*s\"tip_pushed\":\"%s\"%s",
                     (int)(field - body), body, tip,
                     field + sizeof(empty) - 1);
    dlx_landdir(land, sizeof(land));
    (void)snprintf(path, sizeof(path), "%s/queue.jsonl", land);
    return n > 0 && (size_t)n < sizeof(changed) && dlx_write(path, changed);
}

int dlx_hold_pushed_case(void)
{
    int failures = 0;
    TEST("land: held row with a pushed tip refuses as contradictory without effects") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[16384], after[16384], origin[64], current[64];
        size_t first = 0, second = 0;
        dlx_isolate("hold_pushed");
        ASSERT(dlx_rig_make(&rig, "hold_pushed_rig"));
        ASSERT(dlx_origin_main(&rig, origin));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_hold_field_replace(",\"publication_hold\":true"));
        ASSERT(dlx_hold_pushed_fixture(rig.tip));
        ASSERT(dlx_queue_bytes(before, sizeof(before), &first));
        ASSERT(strstr(before, "\"phase\":\"\"") != NULL);
        ASSERT(strstr(before, "\"publication_signature\":\"\"") != NULL);
        ASSERT(strstr(before, "\"publication_bundle\":\"\"") != NULL);
        ASSERT(strstr(before, "\"push_diagnostic_pending\":0") != NULL);
        ASSERT(strstr(before, "\"fence_peer\":0") != NULL);
        const char *actions[] = {"status", "step", "hold", "release"};
        for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); i++) {
            dlx_begin(&c, actions[i]);
            if (i >= 2) (void)json_push_kv_int(&c.input, "seq", 1);
            ASSERT(dlx_run(&c) && !dlx_ok(&c));
            ASSERT_STR_EQ(c.reply.error.code, "QUEUE_READ_FAILED"); dlx_end(&c);
            ASSERT(dlx_queue_bytes(after, sizeof(after), &second));
            ASSERT(first == second && memcmp(before, after, first) == 0);
            ASSERT(dlx_origin_main(&rig, current));
            ASSERT_STR_EQ(origin, current);
        }
        PASS();
    }
_test_next:
    dlx_restore();
    return failures;
}

int dlx_hold_malformed_case(void)
{
    int failures = 0;
    TEST("land: malformed or duplicate hold refuses without rewriting the queue") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[16384], after[16384], origin[64], current[64];
        size_t first = 0, second = 0;
        dlx_isolate("hold_malformed");
        ASSERT(dlx_rig_make(&rig, "hold_malformed_rig"));
        ASSERT(dlx_origin_main(&rig, origin));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        const char *bad[] = {",\"publication_hold\":\"true\"", ",\"publication_hold\":1",
            ",\"publication_hold\":null", ",\"publication_hold\":true,\"publication_hold\":false",
            ",\"publication_hold\":true,\"publication_hold\":true",
            ",\"publication_hold\":true,\"\\u0070ublication_hold\":true"};
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(dlx_hold_field_replace(bad[i]));
            ASSERT(dlx_queue_bytes(before, sizeof(before), &first));
            dlx_begin(&c, "step");
            ASSERT(dlx_run(&c) && !dlx_ok(&c));
            ASSERT_STR_EQ(c.reply.error.code, "QUEUE_READ_FAILED"); dlx_end(&c);
            ASSERT(dlx_queue_bytes(after, sizeof(after), &second));
            ASSERT(first == second && memcmp(before, after, first) == 0);
            ASSERT(dlx_origin_main(&rig, current));
            ASSERT_STR_EQ(origin, current);
        }
        PASS();
    }
_test_next:
    dlx_restore();
    return failures;
}

int dlx_hold_sealed_case(void)
{
    int failures = 0;
    TEST("land: hold and release refuse sealed and unknown sequences without changing bytes") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], current[64], before[16384], after[16384];
        size_t first = 0, second = 0;
        dlx_isolate("hold_sealed");
        ASSERT(dlx_attach_proven_pair(&rig, "hold_sealed", base));
        dlx_begin(&c, "attach");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_queue_bytes(before, sizeof(before), &first));
        const char *actions[] = {"hold", "release"};
        for (size_t i = 0; i < 2; i++) {
            for (long long seq = 1; seq <= 2; seq++) {
                dlx_begin(&c, actions[i]);
                (void)json_push_kv_int(&c.input, "seq", seq);
                ASSERT(dlx_run(&c) && !dlx_ok(&c));
                ASSERT_STR_EQ(c.reply.error.code, seq == 1 ? "PUBLICATION_ALREADY_SEALED" : "UNKNOWN_SEQUENCE");
                dlx_end(&c);
                ASSERT(dlx_queue_bytes(after, sizeof(after), &second));
                ASSERT(first == second && memcmp(before, after, first) == 0);
                ASSERT(dlx_origin_main(&rig, current));
                ASSERT_STR_EQ(current, base);
            }
        }
        PASS();
    }
_test_next:
    dlx_restore();
    return failures;
}

int dlx_hold_lock_case(void)
{
    int failures = 0;
    int lock = -1;
    TEST("land: hold and release do not need the native step slot") {
        struct dlx_rig rig;
        struct dlx_call c;
        char land[1200], before[16384], after[16384];
        size_t first = 0, second = 0;
        dlx_isolate("hold_lock");
        ASSERT(dlx_rig_make(&rig, "hold_lock_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_queue_bytes(before, sizeof(before), &first));
        dlx_landdir(land, sizeof(land));
        lock = dlx_step_lock_take(land);
        ASSERT(lock >= 0);
        /* Deliberate contract change: a hold is admissible while a step
         * holds step.lock. The slot is never reported busy, and the
         * release round trip restores the untouched row byte for byte. */
        const char *actions[] = {"hold", "release"};
        for (size_t i = 0; i < 2; i++) {
            dlx_begin(&c, actions[i]);
            (void)json_push_kv_int(&c.input, "seq", 1);
            ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        }
        ASSERT(dlx_queue_bytes(after, sizeof(after), &second));
        ASSERT(first == second && memcmp(before, after, first) == 0);
        PASS();
    }
_test_next:
    if (lock >= 0) { (void)flock(lock, LOCK_UN); (void)close(lock); }
    dlx_restore();
    return failures;
}

static bool dlx_row_hold_is(bool held)
{
    return dlx_priority_is(held ? "\"publication_hold\":true"
                                : "\"publication_hold\":false");
}

int dlx_hold_admissible_during_step(void)
{
    int failures = 0;
    int lock = -1;
    TEST("land: a hold is admissible while step.lock is held and release clears it") {
        struct dlx_rig rig;
        struct dlx_call c;
        char land[1200];
        dlx_isolate("hold_during_step");
        ASSERT(dlx_rig_make(&rig, "hold_during_step_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_landdir(land, sizeof(land));
        lock = dlx_step_lock_take(land);
        ASSERT(lock >= 0);
        dlx_begin(&c, "hold");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_row_hold_is(true));
        dlx_begin(&c, "release");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_row_hold_is(false));
        PASS();
    }
_test_next:
    if (lock >= 0) { (void)flock(lock, LOCK_UN); (void)close(lock); }
    dlx_restore();
    return failures;
}

/* A hold written while a step is between picking its row and driving it must
 * survive the step's next queue rewrite and stop publication. */
int dlx_hold_survives_step_rewrite(void)
{
    int failures = 0;
    TEST("land: a hold set during a running step survives its rewrite and stops publication") {
        struct dlx_rig rig;
        struct dlx_call c;
        pid_t child;
        int st = 0;
        dlx_isolate("hold_lost_update");
        ASSERT(dlx_rig_make(&rig, "hold_lost_update_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        setenv("ZCL_LAND_TEST_PICK_DELAY_MS", "400", 1);
        child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            struct dlx_call cc;
            dlx_begin(&cc, "step");
            (void)dlx_run(&cc);
            _exit(0);
        }
        {
            struct timespec ts = { 0, 60 * 1000 * 1000L };
            (void)nanosleep(&ts, NULL);
        }
        dlx_begin(&c, "hold");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        while (waitpid(child, &st, 0) < 0)
            ;
        ASSERT(WIFEXITED(st));
        ASSERT(dlx_row_hold_is(true));
        {
            char landdir[1200], opath[1400], body[8192] = {0};
            FILE *f;
            dlx_landdir(landdir, sizeof(landdir));
            (void)snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir);
            f = fopen(opath, "r");
            if (f) {
                size_t n = fread(body, 1, sizeof(body) - 1, f);
                body[n] = '\0';
                (void)fclose(f);
            }
            ASSERT(strstr(body, "\"landed\"") == NULL);
        }
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int dlx_held_green_cases(void);

static bool dlx_hold_upgrade_duplicate(struct dlx_rig *rig)
{
    struct dlx_call c;
    if (!dlx_priority_is("\"priority_seq\":\"held:1\"")) return false;
    /* Legacy integer holds remain readable; idempotent hold upgrades them. */
    if (!dlx_priority_replace("1")) return false;
    dlx_begin(&c, "hold");
    (void)json_push_kv_int(&c.input, "seq", 1);
    bool ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    if (!ok || !dlx_priority_is("\"priority_seq\":\"held:1\"")) return false;
    dlx_submit(&c, rig, rig->tip);
    ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    return ok && dlx_priority_is("\"priority_seq\":\"held:1\"");
}

int dlx_publication_hold_cases(void)
{
    int failures = dlx_picker_pass_held();
#if !defined(_WIN32)
    failures += dlx_precheck_plan_case();
    failures += dlx_precheck_hold_race_case();
    failures += dlx_train_unheld_head_case();
    failures += dlx_train_held_solo_case();
    failures += dlx_precheck_next_beat_case();
#endif
    failures += dlx_picker_held_alone();
    failures += dlx_picker_inflight();
    failures += dlx_picker_parked();
    failures += dlx_picker_priority();
    failures += dlx_picker_order();
    failures += dlx_picker_step_held();
    failures += dlx_picker_cohort_order();
    failures += dlx_picker_held_flight();
    failures += dlx_picker_precheck_order();
    failures += dlx_held_green_cases();
    TEST("land: retained hold permits proof but refuses step/drive publication; release restores flow") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], after[64], landed[64];
        dlx_isolate("publication_hold");
        ASSERT(dlx_rig_make(&rig, "publication_hold_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "hold");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(json_get_bool(json_get(&c.reply.data, "publication_hold")));
        dlx_end(&c);
        ASSERT(dlx_hold_upgrade_duplicate(&rig));
        dlx_begin(&c, "status");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        const struct json_value *queued = dlx_arr(&c, "queued");
        ASSERT(queued && queued->num_children == 1);
        ASSERT(json_get_bool(json_get(&queued->children[0], "publication_hold")));
        ASSERT(strstr(dlx_str(&c, "screen"), "publication HELD") != NULL);
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        const char *beats[] = {"step", "drive"};
        for (size_t i = 0; i < 2; i++) {
            dlx_begin(&c, beats[i]);
            ASSERT(dlx_run(&c) && !dlx_ok(&c));
            ASSERT(strcmp(c.reply.error.code, "PUBLICATION_HELD") == 0);
            dlx_end(&c);
            ASSERT(dlx_origin_main(&rig, after));
            ASSERT(strcmp(before, after) == 0);
        }
        dlx_begin(&c, "status");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        const struct json_value *flight = json_get(&c.reply.data, "in_flight");
        ASSERT(flight != NULL);
        ASSERT(json_get_bool(json_get(flight, "publication_hold")));
        ASSERT(dlx_priority_is("\"priority_seq\":\"held:1\""));
        ASSERT(strstr(dlx_str(&c, "screen"), "publication HELD") != NULL);
        ASSERT_EQ((long long)dlx_arr(&c, "outcomes")->num_children, 0);
        dlx_end(&c);
        const char *attachments[] = {"attach", "attach_publish"};
        for (size_t i = 0; i < 2; i++) {
            dlx_begin(&c, attachments[i]);
            (void)json_push_kv_int(&c.input, "seq", 1);
            ASSERT(dlx_run(&c) && !dlx_ok(&c));
            ASSERT(strcmp(c.reply.error.code, "PUBLICATION_HELD") == 0);
            dlx_end(&c);
            ASSERT(dlx_origin_main(&rig, after));
            ASSERT(strcmp(before, after) == 0);
        }
        dlx_begin(&c, "release");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(!json_get_bool(json_get(&c.reply.data, "publication_hold")));
        dlx_end(&c);
        ASSERT(dlx_priority_is("\"priority_seq\":1,"));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        (void)snprintf(landed, sizeof(landed), "%s", dlx_str(&c, "tip_pushed"));
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, landed) == 0 && strcmp(after, before) != 0);
        dlx_begin(&c, "hold");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && !dlx_ok(&c));
        ASSERT(strcmp(c.reply.error.code, "UNKNOWN_SEQUENCE") == 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:
    dlx_restore();
    return failures;
}

/* Reopen an otherwise-valid failed outcome through the actual native reader. */
static bool dlx_outcome_detail_matches(struct dlx_call *c, const char *expected)
{
    const struct json_value *outcomes = dlx_arr(c, "outcomes");
    if (!outcomes || outcomes->num_children != 1) return false;
    const char *observed = json_get_str(json_get(&outcomes->children[0], "detail"));
    return observed && strcmp(expected, observed) == 0;
}

static bool dlx_outcome_detail_wire(const char *wire, const char *expected)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char land[1200], queue[1400], outcome[1400], body[16384], changed[16384];
    size_t length = 0;
    dlx_isolate("escaped_outcome");
    bool ok = dlx_rig_make(&rig, "escaped_outcome_rig");
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    if (!ok) goto done;
    dlx_submit(&c, &rig, rig.tip);
    ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    if (!ok || !dlx_queue_bytes(body, sizeof(body), &length)) {
        ok = false;
        goto done;
    }
    char *state = strstr(body, "\"state\":\"queued\"");
    char *field = strstr(body, "\"detail\":\"\"");
    if (!state || !field) { ok = false; goto done; }
    memcpy(state + strlen("\"state\":\""), "failed", 6);
    int n = snprintf(changed, sizeof(changed), "%.*s\"detail\":%s%s",
                     (int)(field - body), body, wire,
                     field + strlen("\"detail\":\"\""));
    dlx_landdir(land, sizeof(land));
    (void)snprintf(queue, sizeof(queue), "%s/queue.jsonl", land);
    (void)snprintf(outcome, sizeof(outcome), "%s/outcomes.jsonl", land);
    ok = n > 0 && (size_t)n < sizeof(changed) &&
         dlx_write(outcome, changed) && dlx_write(queue, "");
    if (!ok) goto done;
    dlx_begin_status(&c);
    ok = dlx_run(&c) && dlx_ok(&c) && dlx_outcome_detail_matches(&c, expected);
    dlx_end(&c);
done:
    dlx_restore();
    return ok;
}

int dlx_outcome_escape_cases(void)
{
    int failures = 0;
    TEST("land: status reopens escaped outcome diagnostics with exact identity") {
        const char *wire[] = {
            "\"repair\\ncommand\\tpath\\u0001suffix\"",
            "\"carriage\\rback\\bform\\f\"",
            "\"quote\\\"slash\\\\solidus\\/\"",
            "\"\\u00e9\\uD83D\\uDE00\"",
            "\"\""
        };
        const char *expected[] = {
            "repair\ncommand\tpath\001suffix",
            "carriage\rback\bform\f",
            "quote\"slash\\solidus/",
            "\xc3\xa9\xf0\x9f\x98\x80",
            ""
        };
        for (size_t i = 0; i < sizeof(wire) / sizeof(wire[0]); i++)
            ASSERT(dlx_outcome_detail_wire(wire[i], expected[i]));
        PASS();
    } _test_next:;
    return failures;
}

/* Independent review witnesses, one TEST per case: an early failure must not
 * hide the other baseline failures. These touch only private native rigs. */
static int dlx_string_refusal_case(unsigned index, const char *label,
                                  const char *needle, const char *replacement)
{
    int failures = 0;
    TEST(label) {
        struct dlx_rig rig; struct dlx_call c;
        char tag[64], rig_tag[64], land[1200], queue[1400], original[16384];
        char changed[16384], after[16384], base[80], remote[80];
        size_t length = 0, after_length = 0;
        ASSERT(snprintf(tag, sizeof(tag), "string_refusal_%u", index) < (int)sizeof(tag));
        dlx_isolate(tag);
        ASSERT(snprintf(rig_tag, sizeof(rig_tag), "string_refusal_rig_%u", index) < (int)sizeof(rig_tag));
        ASSERT(dlx_rig_make(&rig, rig_tag));
        ASSERT(dlx_origin_main(&rig, base));
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "manual", 1) == 0);
        ASSERT(setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1) == 0);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_queue_bytes(original, sizeof(original), &length));
        dlx_landdir(land, sizeof(land));
        ASSERT(snprintf(queue, sizeof(queue), "%s/queue.jsonl", land) < (int)sizeof(queue));
        char *field = strstr(original, needle);
        ASSERT(field != NULL);
        int n = snprintf(changed, sizeof(changed), "%.*s%s%s",
            (int)(field - original), original, replacement, field + strlen(needle));
        ASSERT(n > 0 && (size_t)n < sizeof(changed));
        ASSERT(dlx_write(queue, changed));
        const char *actions[] = { "status", "submit", "step" };
        for (size_t j = 0; j < sizeof(actions) / sizeof(actions[0]); j++) {
            if (j == 1) dlx_submit(&c, &rig, rig.tip);
            else dlx_begin(&c, actions[j]);
            ASSERT(dlx_run(&c));
            ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_READ_FAILED");
            ASSERT_STR_EQ(dlx_err_evidence(&c), "malformed_queue_record_1");
            dlx_end(&c);
            ASSERT(dlx_queue_bytes(after, sizeof(after), &after_length));
            ASSERT(after_length == (size_t)n && memcmp(after, changed, after_length) == 0);
        }
        ASSERT(dlx_origin_main(&rig, remote)); ASSERT_STR_EQ(remote, base);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

int dlx_optional_string_refusal_cases(void)
{
    static const struct { const char *label, *needle, *replacement; } cases[] = {
        { "land: single oversized phase refuses", "\"phase\":\"\"", "\"phase\":\"0123456789abcdef\"" },
        { "land: duplicate null phase refuses", "\"phase\":\"\"", "\"phase\":null,\"phase\":\"push\"" },
        { "land: nested phase refuses", "\"phase\":\"\"", "\"extra\":{\"phase\":\"push\"}" },
        { "land: wrong-type and nested phase refuse", "\"phase\":\"\"", "\"phase\":{},\"extra\":{\"phase\":\"push\"}" },
        { "land: unique oversized base refuses", "\"base\":\"\"", "\"base\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"" },
        { "land: displaced publication signature refuses", "\"phase\":\"\"", "\"phase\":\"\",\"extra\":{\"publication_signature\":\"aa\"}" },
        { "land: duplicate null detail refuses", "\"detail\":\"\"", "\"detail\":null,\"detail\":\"repair\"" },
        { "land: unique null phase refuses", "\"phase\":\"\"", "\"phase\":null" },
        { "land: decoded-equivalent duplicate keys refuse", "\"phase\":\"\"", "\"phase\":\"\",\"ph\\u0061se\":\"push\"" }
    };
    int failures = 0;
    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += dlx_string_refusal_case(i, cases[i].label, cases[i].needle, cases[i].replacement);
    return failures;
}

/* Exercise the native serializer, not a parallel wire encoder. */
extern bool zcl_native_dev_land_test_encode_detail(const char *, bool, char *, size_t);

static bool dlx_native_detail_matches(struct dlx_call *c, const char *detail,
                                      bool terminal)
{
    const struct json_value *rows = dlx_arr(c, terminal ? "outcomes" : "queued");
    if (!rows || rows->num_children != 1) return false;
    if (!terminal) return true; /* Real row reader checked detail in the seam. */
    const char *observed = json_get_str(json_get(&rows->children[0], "detail"));
    return observed && strcmp(observed, detail) == 0;
}

static bool dlx_native_detail_roundtrip(const char *detail, bool terminal)
{
    struct dlx_call c;
    char land[1200], path[1400], body[16384];
    dlx_isolate("native_detail_boundary");
    dlx_landdir(land, sizeof(land));
    bool ok = dlx_mkdir_p(land) &&
        zcl_native_dev_land_test_encode_detail(detail, terminal, body, sizeof(body));
    int n = snprintf(path, sizeof(path), "%s/%s.jsonl", land,
                     terminal ? "outcomes" : "queue");
    ok = ok && n > 0 && (size_t)n < sizeof(path) && dlx_write(path, body);
    if (ok) {
        dlx_begin_status(&c);
        ok = dlx_run(&c) && dlx_ok(&c);
        ok = ok && dlx_native_detail_matches(&c, detail, terminal);
        dlx_end(&c);
    }
    dlx_restore();
    return ok;
}

static int dlx_native_detail_boundary_case(unsigned kind)
{
    int failures = 0;
    TEST("land: maximum native detail survives queue and outcome decoding") {
        char detail[1024];
        for (size_t i = 0; i < sizeof(detail) - 1; i++)
            detail[i] = kind == 0 ? 'a' : kind == 1 ? '\001' :
                i == 1022 ? 'x' : i % 2 == 0 ? (char)0xc3 : (char)0xa9;
        detail[1023] = '\0';
        ASSERT(dlx_native_detail_roundtrip(detail, false));
        ASSERT(dlx_native_detail_roundtrip(detail, true));
        PASS();
    } _test_next:;
    return failures;
}

static bool dlx_extended_native_row(char *body, size_t cap, unsigned members)
{
    char native[16384];
    if (!zcl_native_dev_land_test_encode_detail("", false, native, sizeof(native)))
        return false;
    struct json_value doc; json_init(&doc);
    bool ok = json_read(&doc, native, strlen(native)) && doc.type == JSON_OBJ;
    size_t native_members = doc.num_children;
    json_free(&doc);
    char *end = strrchr(native, '}');
    if (!ok || !end || members < native_members) return false;
    printf("land: native row members=%zu, requested members=%u\n", native_members, members);
    size_t used = (size_t)(end - native);
    if (used >= cap) return false;
    memcpy(body, native, used);
    for (size_t i = native_members; i < members; i++) {
        int n = snprintf(body + used, cap - used, ",\"extension_%zu\":0", i);
        if (n <= 0 || (size_t)n >= cap - used) return false;
        used += (size_t)n;
    }
    if (cap - used < 3) return false;
    memcpy(body + used, "}\n", 3);
    return true;
}

static int dlx_row_member_boundary_case(unsigned members, bool accepted)
{
    int failures = 0;
    TEST("land: row member bound accepts 64 and refuses larger inventories") {
        char body[100000], after[100000], land[1200], path[1400];
        size_t after_length = 0;
        struct dlx_call c;
        dlx_isolate("member_boundary");
        dlx_landdir(land, sizeof(land));
        ASSERT(dlx_mkdir_p(land));
        ASSERT(snprintf(path, sizeof(path), "%s/queue.jsonl", land) < (int)sizeof(path));
        ASSERT(dlx_extended_native_row(body, sizeof(body), members));
        struct json_value row; json_init(&row);
        bool exact_members = json_read(&row, body, strlen(body)) &&
                            row.type == JSON_OBJ && row.num_children == members;
        json_free(&row);
        ASSERT(exact_members);
        ASSERT(dlx_write(path, body));
        dlx_begin_status(&c); ASSERT(dlx_run(&c));
        if (accepted) ASSERT(dlx_ok(&c));
        else ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_READ_FAILED");
        dlx_end(&c);
        ASSERT(dlx_queue_bytes(after, sizeof(after), &after_length));
        ASSERT(after_length == strlen(body) && memcmp(after, body, after_length) == 0);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int dlx_absent_optional_case(void)
{
    int failures = 0;
    TEST("land: absent optional fields remain valid legacy row fields") {
        struct dlx_call c;
        char land[1200], path[1400];
        dlx_isolate("absent_optional"); dlx_landdir(land, sizeof(land));
        ASSERT(dlx_mkdir_p(land));
        ASSERT(snprintf(path, sizeof(path), "%s/queue.jsonl", land) < (int)sizeof(path));
        ASSERT(dlx_write(path, "{\"seq\":1,\"tip\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                              "\"state\":\"queued\",\"attempt\":1}\n"));
        dlx_begin_status(&c); ASSERT(dlx_run(&c) && dlx_ok(&c));
        const struct json_value *rows = dlx_arr(&c, "queued");
        ASSERT(rows && rows->num_children == 1);
        dlx_end(&c); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

int dlx_string_compatibility_cases(void)
{
    int failures = dlx_absent_optional_case();
    for (unsigned i = 0; i < 3; i++) failures += dlx_native_detail_boundary_case(i);
    failures += dlx_row_member_boundary_case(64, true);
    failures += dlx_row_member_boundary_case(65, false);
    failures += dlx_row_member_boundary_case(4096, false);
    return failures;
}
static const struct zcl_command_spec *dlx_leaf(const char *verb)
{
    char path[64];
    (void)snprintf(path, sizeof(path), "%s.%s", DLX_PATH, verb);
    return zcl_command_registry_find(zcl_command_catalog(), path, NULL);
}

int dlx_case_registration(void)
{
    int failures = 0;
    TEST("land: every verb is a nested leaf with its row keys") {
        static const char *const verbs[] = {
            "submit", "drive", "status", "step", "attach", "attach_publish",
            "hold", "release", "cancel", "fence_replace", "attest_only" };
        const struct zcl_command_spec *branch =
            zcl_command_registry_find(zcl_command_catalog(), DLX_PATH, NULL);
        ASSERT(branch != NULL && branch->mode == ZCL_COMMAND_MODE_BRANCH);
        for (size_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++) {
            const struct zcl_command_spec *leaf = dlx_leaf(verbs[i]);
            ASSERT(leaf != NULL);
            ASSERT_STR_EQ(leaf->parent, DLX_PATH);
        }
        ASSERT(strstr(dlx_leaf("submit")->input_keys, "tip") != NULL);
        ASSERT(strstr(dlx_leaf("submit")->input_keys, "worktree") != NULL);
        ASSERT(strstr(dlx_leaf("submit")->input_keys, "note") != NULL);
        ASSERT(strstr(dlx_leaf("drive")->input_keys, "seq") != NULL);
        ASSERT(strstr(dlx_leaf("drive")->input_keys, "max_rows") != NULL);
        ASSERT(strstr(dlx_leaf("drive")->input_keys, "prove") != NULL);
        ASSERT(strstr(dlx_leaf("cancel")->input_keys, "seq") != NULL);
        ASSERT(strstr(dlx_leaf("status")->input_keys, "json") != NULL);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_unknown_action(void)
{
    int failures = 0;
    TEST("land: an unknown action and a missing one are refused") {
        struct dlx_call c;
        dlx_isolate("route");
        dlx_begin(&c, "launch");
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, NULL);
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

#if !defined(_WIN32)

int dlx_case_unsigned_tip(void)
{
    int failures = 0;
    TEST("land: unsigned fixture is refused when the proof stub is absent") {
        struct dlx_rig rig;
        struct dlx_call c;
        dlx_isolate("unsigned_no_stub");
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        /* TIP_UNSIGNED requires the proof stub to be absent. */
        unsetenv("ZCL_LAND_PROOF_STUB");
        ASSERT(dlx_rig_make(&rig, "unsigned_no_stub_rig"));
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "TIP_UNSIGNED");
        /* The refusal keeps today's first clause and the leading %G? letter,
         * then names the committer. The rig commits as land@z23.invalid,
         * which is fixture-shaped, so the detail also carries the shared
         * .git/config hint and its repair. --reset-author because --amend
         * keeps the fixture author and the push refuses that (2026-12-01). */
        ASSERT_STR_EQ(c.reply.error.message,
                      "main takes signed commits only; sign the tip and resubmit; "
                      "author and committer must both be the configured user.email, "
                      "or the push refuses it (PUSH_IDENTITY_PRIVATE)");
        ASSERT(strstr(dlx_err_evidence(&c), "N committer=land@z23.invalid: ") ==
               dlx_err_evidence(&c));
        ASSERT(strstr(dlx_err_evidence(&c), "shared .git/config") != NULL);
        ASSERT(strstr(dlx_err_evidence(&c), "git config --local --unset user.name") != NULL);
        ASSERT(strstr(dlx_err_evidence(&c), "git config --local --unset user.email") != NULL);
        ASSERT(strstr(dlx_err_evidence(&c), "git commit --amend --no-edit -S --reset-author") != NULL);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
    TEST("land: an unsigned tip under a real identity names the committer without the fixture hint") {
        struct dlx_rig rig;
        struct dlx_call c;
        char tip[64];
        /* Ephemeral -c only, never git config: in a real worktree that
         * writes the repository's shared .git/config (the 2026-12-01 incident). */
        const char *owner[] = { "-c", "user.name=owner", "-c", "user.email=owner@example.org",
                                "-c", "commit.gpgsign=false", "commit", "--quiet",
                                "--allow-empty", "--no-verify", "--no-gpg-sign",
                                "-m", "owner", NULL };
        const char *head[] = { "rev-parse", "HEAD", NULL };
        dlx_isolate("unsigned_owner_identity");
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        unsetenv("ZCL_LAND_PROOF_STUB");
        ASSERT(dlx_rig_make(&rig, "unsigned_owner_identity_rig"));
        ASSERT_EQ(dlx_git(rig.clone, owner), 0);
        ASSERT_EQ(dlx_git_out(rig.clone, head, tip, sizeof(tip)), 0);
        ASSERT_EQ((long long)strlen(tip), 40LL);
        dlx_submit(&c, &rig, tip);
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "TIP_UNSIGNED");
        ASSERT(strstr(dlx_err_evidence(&c), "N committer=owner@example.org: ") ==
               dlx_err_evidence(&c));
        ASSERT(strstr(dlx_err_evidence(&c),
                      "git commit --amend --no-edit -S --reset-author (series: git "
                      "rebase --gpg-sign --exec 'git commit --amend --no-edit "
                      "-S --reset-author' origin/main), then resubmit") != NULL);
        ASSERT(strstr(dlx_err_evidence(&c), "shared .git/config") == NULL);
        ASSERT(strstr(dlx_err_evidence(&c), "--unset") == NULL);
        /* A known committer under either shape carries the author clause. */
        ASSERT(strstr(c.reply.error.message,
                      "author and committer must both be the configured user.email") != NULL);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
    TEST("land: isolated fixture accepts an unsigned tip with the default stub") {
        struct dlx_rig rig;
        struct dlx_call c;
        dlx_isolate("unsigned_default_stub");
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        ASSERT(dlx_rig_make(&rig, "unsigned_default_stub_rig"));
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
    TEST("land: submit distinguishes unsigned, untrusted and unknown tips") {
        struct dlx_rig rig;
        struct dlx_call c;
        const char *sign[] = { "commit", "--amend", "-S", "--no-edit", "--no-verify", NULL };
        const char *head[] = { "rev-parse", "HEAD", NULL };
        const char *signers[] = { "config", "--local", "--get", "gpg.ssh.allowedSignersFile", NULL };
        const char *signature[] = { "log", "-1", "--format=%G?", NULL };
        char allowed[1024], status[128];
        dlx_isolate("refuse");
        ASSERT(dlx_rig_make(&rig, "refuse_rig"));
        /* The fixture commits are --no-gpg-sign, so this IS the unsigned
         * case, and the bypass is not set. */
        ASSERT_EQ(dlx_git_out(rig.clone, signature, status, sizeof(status)), 0);
        ASSERT_STR_EQ(status, "N");
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "TIP_UNSIGNED");
        dlx_end(&c);
        /* Remove the fixture key from its private allowed-signers file.
         * Git still verifies the signature but reports unknown trust. */
        ASSERT(dlx_sign_arm(rig.clone, "untrusted_tip"));
        ASSERT_EQ(dlx_git(rig.clone, sign), 0);
        ASSERT_EQ(dlx_git_out(rig.clone, head, rig.tip, sizeof(rig.tip)), 0);
        ASSERT_EQ(dlx_git_out(rig.clone, signers, allowed, sizeof(allowed)), 0);
        ASSERT(dlx_write(allowed, ""));
        ASSERT_EQ(dlx_git_out(rig.clone, signature, status, sizeof(status)), 0);
        ASSERT_STR_EQ(status, "U");
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "TIP_SIGNER_UNTRUSTED");
        /* That refusal is untouched: the bare %G? letter and its own message. */
        ASSERT_STR_EQ(dlx_err_evidence(&c), "U");
        ASSERT_STR_EQ(c.reply.error.message,
                      "Git verified the signature but could not establish signer trust "
                      "on the queue host. Ask the queue operator to verify the signer.");
        dlx_end(&c);
        /* A commit id nobody can resolve. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, "0123456789abcdef0123456789abcdef01234567");
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        dlx_end(&c);
        /* Not a commit id at all. */
        dlx_submit(&c, &rig, "main");
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        dlx_end(&c);
        /* None of the refused submissions entered the queue. */
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(dlx_arr(&c, "queued") != NULL);
        ASSERT_EQ((long long)dlx_arr(&c, "queued")->num_children, 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_checkout_location(void)
{
    int failures = 0;
    TEST("land: queue survives outside HOME from checkout and nested cwd") {
        ASSERT(dlx_run_in_child(dlx_queue_outside_home));
        PASS();
    }
    TEST("land: submit discovers the absolute checkout from its root") {
        ASSERT(dlx_run_in_child(dlx_discovery_checkout));
        PASS();
    }
    TEST("land: a step admits a worktree beside the checkout outside HOME") {
        ASSERT(dlx_run_in_child(dlx_step_beside_checkout));
        PASS();
    }
    TEST("land: submit from a nested directory discovers the checkout, and refuses outside one") {
        ASSERT(dlx_run_in_child(dlx_discovery_nested));
        PASS();
    }
    TEST("land: the nested-directory case holds with the temp directory inside a checkout") {
        ASSERT(dlx_run_in_child(dlx_discovery_nested_in_tree));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_submit_status(void)
{
    int failures = 0;
    TEST("land: submit queues the tip and status lists it, without waiting") {
        struct dlx_rig rig;
        struct dlx_call c;
        const struct json_value *rows;
        char full[64];
        time_t t0, t1;
        dlx_isolate("queue");
        ASSERT(dlx_rig_make(&rig, "queue_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        (void)snprintf(full, sizeof(full), "%s", rig.tip);
        t0 = time(NULL);
        dlx_submit(&c, &rig, full);
        (void)json_push_kv_str(&c.input, "note", "the first landing");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 1);
        ASSERT(strcmp(dlx_str(&c, "state"), "queued") == 0);
        ASSERT(strcmp(dlx_str(&c, "tip"), full) == 0);
        dlx_end(&c);
        t1 = time(NULL);
        /* Submit is a file append. It cannot have proved anything. */
        ASSERT((long long)(t1 - t0) < 20);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        rows = dlx_arr(&c, "queued");
        ASSERT(rows != NULL);
        ASSERT_EQ((long long)rows->num_children, 1);
        ASSERT(json_get_str(json_get(&rows->children[0], "tip")) &&
               strcmp(json_get_str(json_get(&rows->children[0], "tip")),
                      full) == 0);
        /* Nothing is in flight before a step runs. */
        ASSERT(json_get(&c.reply.data, "in_flight") == NULL);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_duplicate_submit(void)
{
    int failures = 0;
    TEST("land: retrying the exact tip in one checkout attaches to its live row") {
        ASSERT(dlx_exact_submit_retry());
        ASSERT(dlx_exact_submit_mid_rebase_refused());
        ASSERT(dlx_submit_operation_markers_refused());
        ASSERT(dlx_marker_batch_clean());
        ASSERT(dlx_marker_batch_fallback());
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* ── dev land precheck ────────────────────────────────────────────────────
 *
 * The lint precheck submit runs before it queues. The fixture lane carries
 * its own build/bin/z23-lint, a shell script that answers --list from
 * build/precheck-known, fails (exit 1, a violation) the gate named in
 * build/precheck-fail, reports it cannot decide (exit 2) for the gate named in
 * build/precheck-unproven, and logs each gate it ran to build/precheck-ran.
 * Every file is read relative to the cwd the script was started in, so a
 * precheck that ran in the wrong directory finds nothing and the tests fail. */
#define DLX_PC_SCRIPT                                                        \
    "#!/bin/sh\n"                                                            \
    "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"    \
    "if [ \"$1\" = run ]; then [ -f build/print-command ] || exit 127; sh build/print-command; exit $?; fi\n" \
    "echo \"$1\" >> build/precheck-ran\n"                                    \
    "if [ -f build/precheck-fail ] && [ \"$1\" = \"$(cat build/precheck-fail)\" ]; then\n" \
    "  echo \"first line of $1\"; echo \"second line\"; echo \"stderr line\" >&2; exit 1\n" \
    "fi\n"                                                                   \
    "if [ -f build/precheck-unproven ] && [ \"$1\" = \"$(cat build/precheck-unproven)\" ]; then\n" \
    "  echo \"cannot decide $1 here\"; exit 2\n"                             \
    "fi\n"                                                                   \
    "exit 0\n"

bool dlx_pc_file(const struct dlx_rig *rig, const char *name,
                        const char *text)
{
    char path[1400];
    (void)snprintf(path, sizeof(path), "%s/build", rig->clone);
    (void)dlx_mkdir_p(path);
    (void)snprintf(path, sizeof(path), "%s/build/bin", rig->clone);
    (void)dlx_mkdir_p(path);
    (void)snprintf(path, sizeof(path), "%s/build/%s", rig->clone, name);
    return dlx_write(path, text);
}

#define DLX_PC_NOW INT64_C(1700000000)

bool dlx_pc_rig(struct dlx_rig *rig, const char *tag, bool with_lint,
                       const char *known)
{
    char path[1400];
    dlx_isolate(tag);
    if (!dlx_rig_make(rig, tag))
        return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    zcl_dev_land_precheck_test_force(true);
    zcl_dev_land_precheck_test_now(DLX_PC_NOW);
    if (!dlx_pc_file(rig, "precheck-known", known))
        return false;
    if (!with_lint)
        return true;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig->clone);
    return dlx_write(path, DLX_PC_SCRIPT) && chmod(path, 0755) == 0;
}

/* submit through the in-process path, where `precheck` is an ordinary key. */
void dlx_pc_submit(struct dlx_call *c, const struct dlx_rig *rig,
                          const char *mode, const char *note)
{
    dlx_begin(c, NULL);
    (void)json_push_kv_str(&c->input, "action", "submit");
    (void)json_push_kv_str(&c->input, "tip", rig->tip);
    (void)json_push_kv_str(&c->input, "worktree", rig->clone);
    if (mode)
        (void)json_push_kv_str(&c->input, "precheck", mode);
    if (note)
        (void)json_push_kv_str(&c->input, "note", note);
}

bool dlx_pc_has(const struct json_value *arr, const char *name)
{
    for (size_t i = 0; arr && i < arr->num_children; i++) {
        if (arr->children[i].type == JSON_STR &&
            strcmp(json_get_str(&arr->children[i]), name) == 0)
            return true;
    }
    return false;
}

bool dlx_pc_ran(const struct dlx_rig *rig, const char *gate)
{
    char path[1400], text[1024] = "";
    FILE *f;
    (void)snprintf(path, sizeof(path), "%s/build/precheck-ran", rig->clone);
    f = fopen(path, "rb");
    if (f) {
        size_t n = fread(text, 1, sizeof(text) - 1, f);
        text[n] = '\0';
        (void)fclose(f);
    }
    return strstr(text, gate) != NULL;
}

/* Seed <land state>/outcomes.jsonl; false when it cannot be written. */
bool dlx_pc_outcomes(const char *rows)
{
    char root[512], dir[640], path[704];
    if (!platform_state_root(root, sizeof(root)))
        return false;
    (void)snprintf(dir, sizeof(dir), "%s/land", root);
    (void)dlx_mkdir_p(dir);
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", dir);
    return dlx_write(path, rows);
}

static long dlx_pc_outcomes_size(void)
{
    char root[512], path[704];
    struct stat st;
    if (!platform_state_root(root, sizeof(root)))
        return -2;
    (void)snprintf(path, sizeof(path), "%s/land/outcomes.jsonl", root);
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

/* A ledger row dated `days_ago`, as outcomes.jsonl carries it. */
void dlx_pc_row(char *out, size_t cap, int seq, const char *state,
                       const char *dim, int days_ago, const char *detail)
{
    char ts[64];
    time_t t = (time_t)DLX_PC_NOW - (time_t)days_ago * 86400;
    struct tm tm_utc;
    (void)gmtime_r(&t, &tm_utc);
    (void)strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);
    (void)snprintf(out, cap,
                   "{\"seq\":%d,\"ts\":\"%s\",\"state\":\"%s\","
                   "\"tip\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"attempt\":1,"
                   "\"dimension\":\"%s\",\"detail\":\"%s\",\"note\":\"\"}\n",
                   seq, ts, state, dim, detail);
}

static bool dlx_pc_owned_file(const char *root, const char *relative,
                               const char *text, mode_t mode)
{
    char path[1600], parent[1600];
    if (snprintf(path, sizeof(path), "%s/%s", root, relative) >= (int)sizeof(path))
        return false;
    (void)snprintf(parent, sizeof(parent), "%s", path);
    char *slash = strrchr(parent, '/');
    if (!slash) return false;
    *slash = 0;
    return dlx_mkdir_p(parent) && chmod(parent, 0700) == 0 &&
           dlx_write(path, text) && chmod(path, mode) == 0;
}

static bool dlx_pc_history_archive(const char *suffix, int days_ago,
                                   const char *reason, char archive[1600])
{
    /* Fixed request/window clocks exercise ages without host elapsed time. */
    char root[512], wt[768], attempt[1200], request[320], failure[1200];
    if (!platform_state_root(root, sizeof(root))) return false;
    (void)snprintf(wt, sizeof(wt), "%s/land/wt", root);
    const char *parts[] = {"", ".cache", ".cache/zcl-dev-proof", ".cache/zcl-dev-proof/attempts"};
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        char path[1000];
        (void)snprintf(path, sizeof(path), "%s/%s", wt, parts[i]);
        if (!dlx_mkdir_p(path) || chmod(path, 0700) != 0) return false;
    }
    (void)snprintf(attempt, sizeof(attempt),
        ".cache/zcl-dev-proof/attempts/1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.%s", suffix);
    (void)snprintf(request, sizeof(request), "zcl.dev_proof_request.v1\n"
        "1111111111111111111111111111111111111111\n"
        "2222222222222222222222222222222222222222\n%lld\n1\n",
        (long long)DLX_PC_NOW - (long long)days_ago * 86400);
    char relative[1300];
    (void)snprintf(relative, sizeof(relative), "%s/request", attempt);
    if (!dlx_pc_owned_file(wt, relative, request, 0600)) return false;
    (void)snprintf(relative, sizeof(relative), "%s/logs/failure.txt", attempt);
    (void)snprintf(failure, sizeof(failure), "%s\n"
        "lint check-ship-remote-transaction: FAIL check-ship-remote-transaction 3445 ms (rc=1)\n", reason);
    return dlx_pc_owned_file(wt, relative, failure, 0600) &&
           snprintf(archive, 1600, "%s/%s", wt, relative) < 1600;
}

#define DLX_DEPFILE_GATE "check-make-depfile-scope-selftest"
#define DLX_DEPFILE_UNKNOWN "check-make-depfile-scope-selftest-extra"

static bool dlx_pc_depfile_history(int mode)
{
    if (mode == 4) return true; /* No matching history. */
    char archive[1600], failure[1024];
    if (!dlx_pc_history_archive("cccccc", 1, "child_proof_failed_exit_2", archive))
        return false;
    const char *gate = mode == 5 ? DLX_DEPFILE_UNKNOWN : DLX_DEPFILE_GATE;
    int n = snprintf(failure, sizeof(failure),
        "child_proof_failed_exit_2\nlint %s: FAIL %s 1 ms (rc=1)\n%s",
        gate, gate, mode == 5 ? "lint check-build-epoch-integrity: FAIL check-build-epoch-integrity 1 ms (rc=1)\n" : "");
    return n > 0 && (size_t)n < sizeof(failure) && dlx_write(archive, failure);
}

static bool dlx_pc_depfile_files(const struct dlx_rig *rig, int mode)
{
    static const char script[] =
        "#!/bin/sh\nprintf '%s\\n' \"$0\" >> build/depfile-ran\n"
        "if [ -f build/depfile-timeout ]; then\n"
        "  attempts=0\n"
        "  while [ ! -f build/depfile-release ]; do\n"
        "    attempts=$((attempts + 1)); [ \"$attempts\" -le 600 ] || break; sleep 0.05\n"
        "  done\n"
        "  sleep 2; touch build/depfile-completed\nfi\n"
        "if [ -f build/depfile-exit ]; then exit \"$(cat build/depfile-exit)\"; fi\nexit 0\n";
    char old[1400]; struct stat st;
    if (snprintf(old, sizeof(old), "%s/tools/dev/make-depfile-scope-selftest.sh", rig->clone) >= (int)sizeof(old) ||
        lstat(old, &st) == 0 || errno != ENOENT) return false;
    if ((mode != 7 && !dlx_pc_owned_file(rig->clone, "build/bin/depfile-scope-launch", script, 0755)) ||
        !dlx_pc_owned_file(rig->clone, "Makefile", "# private precheck fixture\n", 0644) ||
        !dlx_pc_owned_file(rig->clone, "tools/dev/make_depfile_scope_selftest.c", "/* fixture */\n", 0644))
        return false;
    if (mode == 3) return true; /* The last prerequisite is missing. */
    return dlx_pc_owned_file(rig->clone, "tools/dev/make_depfile_scope_process.h", "/* fixture */\n", 0644);
}

static int dlx_pc_depfile_calls(const struct dlx_rig *rig)
{
    char path[1400], line[160];
    if (snprintf(path, sizeof(path), "%s/build/depfile-ran", rig->clone) >= (int)sizeof(path)) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT ? 0 : -1;
    int count = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strcmp(line, "./build/bin/depfile-scope-launch\n") != 0) { count = -1; break; }
        count++;
    }
    if (ferror(f)) count = -1;
    if (fclose(f) != 0) return -1;
    return count;
}

static bool dlx_pc_depfile_timeout(struct dlx_call *c, int calls)
{
    const struct json_value *facts = json_get(&c->reply.data, "failure_facts");
    const struct json_value *gate = json_get(facts, "gate");
    const struct json_value *partial = json_get(facts, "partial");
    return !dlx_ok(c) && dlx_queue_empty() && calls == 1 &&
           !strcmp(dlx_err_code(c), "PRECHECK_TIMEOUT") &&
           !strcmp(c->reply.error.evidence, DLX_DEPFILE_GATE) &&
           gate && gate->type == JSON_STR && !strcmp(json_get_str(gate), DLX_DEPFILE_GATE) &&
           partial && partial->type == JSON_BOOL && json_get_bool(partial);
}

static bool dlx_pc_depfile_failure(struct dlx_call *c, int mode, int calls)
{
    if (mode == 6) return dlx_pc_depfile_timeout(c, calls);
    return !dlx_ok(c) && dlx_queue_empty() && calls == 1 &&
           !strcmp(dlx_err_code(c), "PRECHECK_FAILED") &&
           !strcmp(dlx_str(c, "gate"), DLX_DEPFILE_GATE);
}

static bool dlx_pc_depfile_missing(struct dlx_call *c, int mode, int calls)
{
    const char *missing = mode == 3 ? "tools/dev/make_depfile_scope_process.h" :
                                      "build/bin/depfile-scope-launch";
    return dlx_ok(c) && dlx_queue_has_one() && calls == 0 &&
           dlx_pc_has(dlx_arr(c, "precheck_skipped"), DLX_DEPFILE_GATE) &&
           strstr(dlx_str(c, "precheck_unproven"), missing) != NULL;
}

static bool dlx_pc_depfile_unselected(struct dlx_call *c, int mode, int calls)
{
    if (!dlx_ok(c) || !dlx_queue_has_one() || calls != 0 ||
        dlx_pc_has(dlx_arr(c, "precheck_ran"), DLX_DEPFILE_GATE)) return false;
    if (mode == 4) return !dlx_pc_has(dlx_arr(c, "precheck_skipped"), DLX_DEPFILE_GATE);
    return dlx_pc_has(dlx_arr(c, "precheck_skipped"), DLX_DEPFILE_UNKNOWN) &&
           dlx_pc_has(dlx_arr(c, "precheck_skipped"), "check-build-epoch-integrity");
}

static bool dlx_pc_depfile_verdict(struct dlx_call *c, const struct dlx_rig *rig, int mode)
{
    int calls = dlx_pc_depfile_calls(rig);
    if (mode == 0)
        return dlx_ok(c) && dlx_queue_has_one() && calls == 1 &&
               dlx_pc_has(dlx_arr(c, "precheck_ran"), DLX_DEPFILE_GATE);
    if (mode == 1 || mode == 2 || mode == 6)
        return dlx_pc_depfile_failure(c, mode, calls);
    if (mode == 3 || mode == 7 || mode == 8 || mode == 9)
        return dlx_pc_depfile_missing(c, mode, calls);
    return dlx_pc_depfile_unselected(c, mode, calls);
}

/* Move the executable or its containing directory outside the checkout,
 * keeping it runnable through the lane spelling if the guard is missing. */
static bool dlx_pc_depfile_noncanonical(const struct dlx_rig *rig, int mode)
{
    char path[1400], dest[1400];
    const char *suffix = mode == 8 ? "build/bin/depfile-scope-launch" : "build/bin";
    const char *external = mode == 8 ? "external-launcher" : "external-bin";
    if (snprintf(path, sizeof(path), "%s/%s", rig->clone, suffix) >= (int)sizeof(path) ||
        snprintf(dest, sizeof(dest), "%s/../%s", rig->clone, external) >= (int)sizeof(dest)) return false;
    if (rename(path, dest) != 0) return false;
    char *target = realpath(dest, NULL);
    if (!target) return false;
    bool ok = symlink(target, path) == 0;
    free(target);
    return ok;
}

static bool dlx_pc_depfile_setup(struct dlx_rig *rig, int mode)
{
    static const char *const tags[] = {"dep_pass", "dep_fail1", "dep_fail2", "dep_missing",
                                      "dep_no_history", "dep_unknown", "dep_timeout", "dep_missing_launcher",
                                      "dep_symlink_launcher", "dep_symlink_bin"};
    if (mode < 0 || (size_t)mode >= sizeof(tags) / sizeof(tags[0])) return false;
    if (!dlx_pc_rig(rig, tags[mode], true, "check-arm-symbol-single\n") ||
        !dlx_pc_depfile_history(mode) || !dlx_pc_depfile_files(rig, mode)) return false;
    if (mode == 8 || mode == 9) return dlx_pc_depfile_noncanonical(rig, mode);
    if (mode == 1 || mode == 2)
        return dlx_pc_file(rig, "depfile-exit", mode == 1 ? "1\n" : "2\n");
    if (mode == 6) return dlx_pc_file(rig, "depfile-timeout", "1\n");
    return true;
}

static bool dlx_pc_depfile_no_completion(const struct dlx_rig *rig)
{
    char path[1400];
    if (!dlx_pc_file(rig, "depfile-release", "1\n")) return false;
    platform_sleep_ms(2300); /* The killed script's two-second marker window. */
    int n = snprintf(path, sizeof(path), "%s/build/depfile-completed", rig->clone);
    return n > 0 && (size_t)n < sizeof(path) && !dlx_file_exists(path);
}

/* Only the forked timeout fixture installs this clock. The shell records its
 * complete call before time advances, and waits for release so scheduling
 * cannot let it finish before the parent observes the timeout. */
struct dlx_depfile_clock {
    const clock_iface_t *prior;
    char marker[1400];
    int64_t start_ns;
};

static int64_t dlx_depfile_mono(void *self)
{
    const struct dlx_depfile_clock *clock = self;
    int64_t now = clock->prior->now_monotonic_ns(clock->prior->self);
    int saved_errno = errno;
    struct stat marker;
    bool started = stat(clock->marker, &marker) == 0 &&
        marker.st_size >= (off_t)(sizeof("./build/bin/depfile-scope-launch\n") - 1);
    errno = saved_errno;
    if (started)
        return now + INT64_C(500000000);
    /* A broken launcher still reaches its real timeout after this watchdog. */
    return now - clock->start_ns < INT64_C(30000000000) ? clock->start_ns : now;
}

static int64_t dlx_depfile_wall(void *self)
{
    const struct dlx_depfile_clock *clock = self;
    return clock->prior->now_wall_ms(clock->prior->self);
}

static bool dlx_pc_depfile_timeout_run(struct dlx_call *call, const struct dlx_rig *rig)
{
    struct dlx_depfile_clock state = { .prior = clock_default() };
    const clock_iface_t clock = { dlx_depfile_mono, dlx_depfile_wall, &state };
    int n = snprintf(state.marker, sizeof(state.marker), "%s/build/depfile-ran", rig->clone);
    if (n < 0 || (size_t)n >= sizeof(state.marker)) return false;
    state.start_ns = state.prior->now_monotonic_ns(state.prior->self);
    zcl_dev_land_precheck_test_budget(500);
    clock_set_default(&clock);
    bool ran = dlx_run(call);
    clock_set_default(state.prior);
    zcl_dev_land_precheck_test_budget(0);
    return ran;
}

static bool dlx_pc_depfile_run_case(int mode)
{
    struct dlx_rig rig; struct dlx_call c;
    if (!dlx_pc_depfile_setup(&rig, mode)) { dlx_restore(); return false; }
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = mode == 6 ? dlx_pc_depfile_timeout_run(&c, &rig) : dlx_run(&c);
    bool ok = ran && dlx_pc_depfile_verdict(&c, &rig, mode);
    if (mode == 6) ok = dlx_pc_depfile_no_completion(&rig) && ok;
    if (!ok) fprintf(stderr, "depfile precheck mode=%d ran=%d error=%s gate=%s calls=%d\n",
                     mode, ran, dlx_err_code(&c), dlx_str(&c, "gate"), dlx_pc_depfile_calls(&rig));
    dlx_end(&c);
    dlx_restore();
    return ok;
}

bool dlx_pc_depfile_case(int mode)
{
    if (mode != 6) return dlx_pc_depfile_run_case(mode);
    pid_t child = fork();
    if (child == 0) _exit(dlx_pc_depfile_run_case(mode) ? 0 : 1);
    if (child < 0) return false;
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool dlx_pc_ship_files(const struct dlx_rig *rig, bool ready)
{
    static const char script[] = "#!/bin/sh\n"
        "echo \"ship-adapter:$0 $*\" >> build/precheck-ran\n"
        "if [ -f build/ship-exit ]; then exit \"$(cat build/ship-exit)\"; fi\nexit 0\n";
    /* The remote-transaction gate is native: the fixture's z23-lint answers
     * --list and logs the gate like DLX_PC_SCRIPT, and for the ship gate it
     * logs a ship-adapter line and exits by build/ship-exit. */
    static const char lint_stub[] = "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "if [ \"$1\" = check-ship-remote-transaction ]; then\n"
        "  echo \"ship-adapter:$0 $*\" >> build/precheck-ran\n"
        "  if [ -f build/ship-exit ]; then exit \"$(cat build/ship-exit)\"; fi\n"
        "  exit 0\nfi\n"
        "echo \"$1\" >> build/precheck-ran\nexit 0\n";
    const char *scripts[] = {"tools/ship.sh", "tools/ship_selftest.sh"};
    const char *tools[] = {"build/bin/z23-tor-provenance", "build/bin/check_no_hardlink_seeding"};
    for (size_t i = 0; i < sizeof(scripts) / sizeof(scripts[0]); i++)
        if (!dlx_pc_owned_file(rig->clone, scripts[i], script, 0755)) return false;
    for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++)
        if (!dlx_pc_owned_file(rig->clone, tools[i], "#!/bin/sh\nexit 0\n", 0755)) return false;
    if (!dlx_pc_owned_file(rig->clone, "build/bin/z23-lint", lint_stub, 0755)) return false;
    if (ready && !dlx_pc_owned_file(rig->clone, "build/bin/jsonq", "#!/bin/sh\nexit 0\n", 0755))
        return false;
    return dlx_pc_owned_file(rig->clone, "tools/scripts/ship_progress_lib.sh", "# isolated fixture\n", 0600);
}

static size_t dlx_pc_ship_calls(const struct dlx_rig *rig)
{
    char path[1400], line[512];
    (void)snprintf(path, sizeof(path), "%s/build/precheck-ran", rig->clone);
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t count = 0;
    while (fgets(line, sizeof(line), f))
        if (strncmp(line, "ship-adapter:", 13) == 0) count++;
    (void)fclose(f);
    return count;
}

static bool dlx_pc_ship_selftest_ran(const struct dlx_rig *rig, const char *absolute)
{
    return dlx_pc_ran(rig, absolute) ||
           dlx_pc_ran(rig, "ship-adapter:./tools/ship.sh --selftest");
}

bool dlx_pc_history_ship_pass(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600], landed[512], ship[1600];
    if (!dlx_pc_rig(&rig, "precheck_history_ship", true, "check-arm-symbol-single\n") ||
        !dlx_pc_history_archive("aaaaaa", 1, "child_proof_failed_exit_2", archive) ||
        !dlx_pc_history_archive("bbbbbb", 1, "child_proof_failed_exit_2", archive) ||
        !dlx_pc_ship_files(&rig, true) ||
        snprintf(ship, sizeof(ship), "%s/tools/ship.sh --selftest", rig.clone) >= (int)sizeof(ship)) return false;
    dlx_pc_row(landed, sizeof(landed), 9, "landed", "", 0, "solo success");
    if (!dlx_pc_outcomes(landed)) return false;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.dev_land.v1");
    char note[64] = "fixture";
    bool ok = zcl_dev_land_precheck("dev.land", rig.clone, NULL, "run",
        rig.tip, false, note, sizeof(note), &reply) &&
        dlx_pc_has(json_get(&reply.data, "precheck_ran"), "check-ship-remote-transaction") &&
        dlx_pc_ship_calls(&rig) == 3;
    zcl_command_reply_free(&reply);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = ok && dlx_run(&c) && dlx_ok(&c) &&
        dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-ship-remote-transaction") &&
        dlx_pc_ship_calls(&rig) == 6 &&
        dlx_pc_ship_selftest_ran(&rig, ship);
    dlx_end(&c);
    ok = ok && dlx_queue_has_one();
    dlx_restore();
    return ok;
}

static bool dlx_pc_ship_failed(struct dlx_call *c, const struct dlx_rig *rig)
{
    return !dlx_ok(c) && strcmp(dlx_err_code(c), "PRECHECK_FAILED") == 0 &&
           strcmp(dlx_str(c, "gate"), "check-ship-remote-transaction") == 0 &&
           dlx_pc_ship_calls(rig) == 1 && dlx_queue_empty();
}

static bool dlx_pc_ship_missing(struct dlx_call *c, const struct dlx_rig *rig)
{
    return dlx_ok(c) && dlx_queue_has_one() &&
           dlx_pc_has(dlx_arr(c, "precheck_skipped"), "check-ship-remote-transaction") &&
           strstr(dlx_str(c, "precheck_unproven"), "build/bin/jsonq") != NULL &&
           dlx_pc_ship_calls(rig) == 0;
}

bool dlx_pc_history_ship_refusal(const char *exit_code, bool ready)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600];
    if (!dlx_pc_rig(&rig, ready ? "precheck_ship_failure" : "precheck_ship_missing", true,
                    "check-arm-symbol-single\n") ||
        !dlx_pc_history_archive("aaaaaa", 1, "child_proof_failed_exit_2", archive) ||
        !dlx_pc_ship_files(&rig, ready)) return false;
    if (ready && !dlx_pc_file(&rig, "ship-exit", exit_code)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    bool ok = ran && (ready ? dlx_pc_ship_failed(&c, &rig) : dlx_pc_ship_missing(&c, &rig));
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_no_ship(struct dlx_call *c, const struct dlx_rig *rig)
{
    return dlx_ok(c) &&
        dlx_pc_has(dlx_arr(c, "precheck_ran"), "check-learned-one") &&
        !dlx_pc_has(dlx_arr(c, "precheck_ran"), "check-ship-remote-transaction") &&
        !dlx_pc_has(dlx_arr(c, "precheck_skipped"), "check-ship-remote-transaction") &&
        dlx_pc_ship_calls(rig) == 0;
}

static bool dlx_pc_history_reason(struct dlx_call *c, const char *suffix,
                                  const char *reason)
{
    char expected[320];
    int n = snprintf(expected, sizeof expected,
        "proof-history: attempt=1111111111111111111111111111111111111111-"
        "2222222222222222222222222222222222222222.%s reason=%s; lint history remains uncertain",
        suffix, reason);
    const char *actual = dlx_str(c, "precheck_unproven");
    bool ok = n > 0 && (size_t)n < sizeof expected && strstr(actual, expected) != NULL;
    if (!ok) fprintf(stderr, "history reason expected=%s actual=%s\n", expected, actual);
    return ok;
}

static void dlx_pc_recording_hash(const char *domain, const char *text, char out[65]);

static bool dlx_pc_request_bound(const char *suffix, int days_ago)
{
    static const char failure[] = "child_proof_failed_exit_2\n"
        "lint check-ship-remote-transaction: FAIL check-ship-remote-transaction 3445 ms (rc=1)\n";
    char state[512], wt[800], canonical[1600], leaf[144], request[320];
    char reqhash[65], failhash[65], path[1600], body[1024];
    if (!platform_state_root(state, sizeof state)) return false;
    (void)snprintf(wt, sizeof wt, "%s/land/wt", state);
    (void)snprintf(leaf, sizeof leaf, "1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.%s", suffix);
    int64_t started = DLX_PC_NOW - (int64_t)days_ago * 86400;
    int64_t recorded = started > DLX_PC_NOW ? started : DLX_PC_NOW;
    (void)snprintf(request, sizeof request, "zcl.dev_proof_request.v1\n1111111111111111111111111111111111111111\n2222222222222222222222222222222222222222\n%lld\n1\n", (long long)started);
    dlx_pc_recording_hash("zcl.dev_proof_failure_recorded.request.v1", request, reqhash);
    dlx_pc_recording_hash("zcl.dev_proof_failure_recorded.failure.v1", failure, failhash);
    (void)snprintf(path, sizeof path, ".cache/zcl-dev-proof/attempts/%s/logs/failure-time.v1", leaf);
    (void)snprintf(body, sizeof body, "zcl.dev_proof_failure_recorded.v1\nattempt=%s\nlocal=1111111111111111111111111111111111111111\nbase=2222222222222222222222222222222222222222\nrequest_sha3=%s\nfailure_sha3=%s\nrecorded_unix=%lld\nrecorded_monotonic_us=2\n", leaf, reqhash, failhash, (long long)recorded);
    if (!dlx_pc_owned_file(wt, path, body, 0600) ||
        !platform_directory_canonical_real(wt, canonical, sizeof canonical)) return false;
    struct zcl_dev_proof_history_failure row;
    bool ok = zcl_dev_proof_history_failure_read(canonical, leaf, &row) &&
              row.classification == ZCL_PROOF_HISTORY_FAILURE && row.digest[0] &&
              row.request_started_unix == started &&
              row.time_state == ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING &&
              row.recorded_unix == recorded &&
              row.observation_state == ZCL_PROOF_HISTORY_OBSERVATION_MISSING;
    if (!ok) fprintf(stderr, "history request bound invalid suffix=%s days=%d\n", suffix, days_ago);
    return ok;
}

static bool dlx_pc_history_ignored_setup(struct dlx_rig *rig, const char *tag,
                                         int days_ago, const char *reason, bool unsafe)
{
    char archive[1600], failed[512];
    if (!dlx_pc_rig(rig, tag, true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", days_ago, reason, archive)) return false;
    if (!unsafe && (days_ago > 7 || days_ago < 0) &&
        !dlx_pc_request_bound("aaaaaa", days_ago)) return false;
    if (unsafe) {
        if (!dlx_pc_history_archive("bbbbbb", 1, "child_proof_failed_exit_2", archive) ||
            unlink(archive) != 0 || symlink("../request", archive) != 0) return false;
    }
    dlx_pc_row(failed, sizeof(failed), 8, "failed", "lint", 1, "check-learned-one failed");
    return dlx_pc_outcomes(failed);
}

bool dlx_pc_history_ignored(const char *tag, int days_ago,
                                  const char *reason, bool unsafe)
{
    struct dlx_rig rig;
    struct dlx_call c;
    if (!dlx_pc_history_ignored_setup(&rig, tag, days_ago, reason, unsafe)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = dlx_run(&c) && dlx_pc_no_ship(&c, &rig);
    if (unsafe || days_ago > 7 || days_ago < 0)
        ok = ok && strstr(dlx_str(&c, "precheck_unproven"), "proof-history:") != NULL;
    if (!unsafe && (days_ago > 7 || days_ago < 0))
        ok = dlx_pc_history_reason(&c, "aaaaaa", days_ago > 7 ?
                                   "old-request-start" : "future-request-start") && ok;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

bool dlx_pc_history_allocation_unproven(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600], failed[512];
    if (!dlx_pc_rig(&rig, "history_allocation", true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", 1, "child_proof_failed_exit_2", archive))
        return false;
    dlx_pc_row(failed, sizeof(failed), 8, "failed", "lint", 1, "check-learned-one failed");
    if (!dlx_pc_outcomes(failed)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    zcl_alloc_fault_fail_next("dev_land_precheck.history");
    bool ran = dlx_run(&c);
    bool consumed = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    bool ok = ran && consumed && dlx_pc_no_ship(&c, &rig) &&
        strstr(dlx_str(&c, "precheck_unproven"), "history allocation unavailable") != NULL &&
        dlx_queue_has_one();
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_observation_rig(struct dlx_rig *rig, const char *tag,
                                   char canonical[1600], char metadata[1600], char lock[1600])
{
    char archive[1600], root[512], wt[800], failed[512];
    if (!dlx_pc_rig(rig, tag, true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", 10, "child_proof_failed_exit_2", archive) ||
        !platform_state_root(root, sizeof(root))) return false;
    (void)snprintf(wt, sizeof(wt), "%s/land/wt", root);
    if (!platform_directory_canonical_real(wt, canonical, 1600)) return false;
    const char *slash = strrchr(archive, '/');
    if (!slash) return false;
    int n = snprintf(metadata, 1600, "%.*s/failure-observed.v1", (int)(slash - archive), archive);
    int l = snprintf(lock, 1600, "%s/.cache/zcl-dev-proof/queue.lock", canonical);
    dlx_pc_row(failed, sizeof(failed), 8, "failed", "lint", 1, "check-learned-one failed");
    return n > 0 && n < 1600 && l > 0 && l < 1600 && dlx_pc_outcomes(failed);
}

bool dlx_pc_observation_busy(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char root[1600], metadata[1600], lock[1600];
    if (!dlx_pc_observation_rig(&rig, "observation_busy", root, metadata, lock)) return false;
    int guard = open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (guard < 0) return false;
    if (flock(guard, LOCK_EX | LOCK_NB) != 0) { (void)close(guard); return false; }
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    (void)flock(guard, LOCK_UN); (void)close(guard);
    bool ok = ran && dlx_pc_no_ship(&c, &rig) && dlx_queue_has_one() &&
        strstr(dlx_str(&c, "precheck_unproven"), "legacy observation incomplete") != NULL &&
        access(metadata, F_OK) != 0;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_observation_age(const char *root, const char *metadata, int64_t *age)
{
    struct zcl_dev_proof_observation_report report;
    if (!zcl_dev_proof_observe_legacy_failures(root, &report)) return false;
    char record[1024], changed[1024];
    FILE *file = fopen(metadata, "rb");
    if (!file) return false;
    size_t n = fread(record, 1, sizeof(record) - 1, file);
    bool ok = !ferror(file) && feof(file) && n > 0;
    if (fclose(file) != 0) ok = false;
    if (!ok) return false;
    record[n] = 0;
    const char *start = strstr(record, "\nobserved_upper_unix=");
    if (!start) return false;
    start += strlen("\nobserved_upper_unix=");
    const char *end = strchr(start, '\n');
    if (!end) return false;
    *age = DLX_PC_NOW - 8 * 86400;
    int size = snprintf(changed, sizeof(changed), "%.*s%lld%s", (int)(start - record),
        record, (long long)*age, end);
    return size > 0 && size < (int)sizeof(changed) && dlx_write(metadata, changed);
}

static void dlx_pc_recording_hash(const char *domain, const char *text, char out[65])
{
    struct sha3_256_ctx sha;
    uint8_t hash[32];
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, strlen(domain) + 1);
    sha3_256_write(&sha, (const uint8_t *)text, strlen(text));
    sha3_256_finalize(&sha, hash);
    zcl_hex_encode(hash, sizeof(hash), out);
}

static bool dlx_pc_future_observation(void)
{
    static const char leaf[] = "1111111111111111111111111111111111111111-"
                               "2222222222222222222222222222222222222222.aaaaaa";
    static const char failure[] = "child_proof_failed_exit_2\n"
        "lint check-ship-remote-transaction: FAIL check-ship-remote-transaction 3445 ms (rc=1)\n";
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600], state[512], wt[800], request[320], reqhash[65], failhash[65];
    char path[1600], body[1024], outcome[512], canonical[1600];
    if (!dlx_pc_rig(&rig, "future_observation", true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", 1, "child_proof_failed_exit_2", archive) ||
        !platform_state_root(state, sizeof state)) return false;
    (void)snprintf(wt, sizeof wt, "%s/land/wt", state);
    (void)snprintf(request, sizeof request, "zcl.dev_proof_request.v1\n1111111111111111111111111111111111111111\n2222222222222222222222222222222222222222\n%lld\n1\n", (long long)DLX_PC_NOW - 86400);
    dlx_pc_recording_hash("zcl.dev_proof_failure_observed.request.v1", request, reqhash);
    dlx_pc_recording_hash("zcl.dev_proof_failure_observed.failure.v1", failure, failhash);
    (void)snprintf(path, sizeof path, ".cache/zcl-dev-proof/attempts/%s/logs/failure-observed.v1", leaf);
    (void)snprintf(body, sizeof body, "zcl.dev_proof_failure_observed.v1\nattempt=%s\nlocal=1111111111111111111111111111111111111111\nbase=2222222222222222222222222222222222222222\nrequest_sha3=%s\nfailure_sha3=%s\nobserved_upper_unix=%lld\nobserved_upper_monotonic_us=2\n", leaf, reqhash, failhash, (long long)DLX_PC_NOW + 86400);
    if (!dlx_pc_owned_file(wt, path, body, 0600) || !dlx_pc_ship_files(&rig, true) ||
        !platform_directory_canonical_real(wt, canonical, sizeof canonical)) return false;
    struct zcl_dev_proof_history_failure row;
    bool bound = zcl_dev_proof_history_failure_read(canonical, leaf, &row) &&
                 row.observation_state == ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER &&
                 row.observed_upper_unix == DLX_PC_NOW + 86400;
    dlx_pc_row(outcome, sizeof outcome, 8, "failed", "lint", 1, "check-learned-one failed");
    if (!dlx_pc_outcomes(outcome)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    bool reason_ok = dlx_pc_history_reason(&c, "aaaaaa", "future-observation-bound");
    bool ok = bound && ran && dlx_ok(&c) && reason_ok &&
              dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-ship-remote-transaction");
    dlx_end(&c); dlx_restore();
    return ok;
}

static bool dlx_pc_multiple_uncertain(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600], outcome[512];
    if (!dlx_pc_rig(&rig, "multiple_uncertain", true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", 10, "child_proof_failed_exit_2", archive) ||
        !dlx_pc_history_archive("bbbbbb", -1, "child_proof_failed_exit_2", archive) ||
        !dlx_pc_request_bound("aaaaaa", 10) ||
        !dlx_pc_request_bound("bbbbbb", -1)) return false;
    dlx_pc_row(outcome, sizeof outcome, 8, "failed", "lint", 1, "check-learned-one failed");
    if (!dlx_pc_outcomes(outcome)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    const char *actual = dlx_str(&c, "precheck_unproven");
    bool old = strstr(actual, ".aaaaaa reason=old-request-start;") != NULL;
    bool future = strstr(actual, ".bbbbbb reason=future-request-start;") != NULL;
    bool ok = ran && dlx_pc_no_ship(&c, &rig) && (old || future) &&
              strstr(actual, "proof-history: attempt=1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.") != NULL;
    if (!ok) fprintf(stderr, "multiple history actual=%s\n", actual);
    dlx_end(&c); dlx_restore();
    return ok;
}

static bool dlx_pc_recording_case(int days_ago, int record_days, bool corrupt, bool bad_observation,
                                  bool expect_uncertain, bool expect_ship)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600], root[512], wt[800], request[320], failure[1200];
    char reqhash[65], failhash[65], metadata[1600], body[1024], row[512];
    const char *leaf = "1111111111111111111111111111111111111111-2222222222222222222222222222222222222222.aaaaaa";
    if (!dlx_pc_rig(&rig, "recording_window", true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", days_ago, "child_proof_failed_exit_2", archive) ||
        !platform_state_root(root, sizeof(root))) return false;
    (void)snprintf(wt, sizeof(wt), "%s/land/wt", root);
    (void)snprintf(request, sizeof(request), "zcl.dev_proof_request.v1\n1111111111111111111111111111111111111111\n2222222222222222222222222222222222222222\n%lld\n1\n", (long long)DLX_PC_NOW - (long long)days_ago * 86400);
    (void)snprintf(failure, sizeof(failure), "child_proof_failed_exit_2\nlint check-ship-remote-transaction: FAIL check-ship-remote-transaction 3445 ms (rc=1)\n");
    dlx_pc_recording_hash("zcl.dev_proof_failure_recorded.request.v1", request, reqhash);
    dlx_pc_recording_hash("zcl.dev_proof_failure_recorded.failure.v1", failure, failhash);
    if (corrupt) reqhash[0] = reqhash[0] == '0' ? '1' : '0';
    (void)snprintf(metadata, sizeof(metadata), ".cache/zcl-dev-proof/attempts/%s/logs/failure-time.v1", leaf);
    (void)snprintf(body, sizeof(body), "zcl.dev_proof_failure_recorded.v1\nattempt=%s\nlocal=1111111111111111111111111111111111111111\nbase=2222222222222222222222222222222222222222\nrequest_sha3=%s\nfailure_sha3=%s\nrecorded_unix=%lld\nrecorded_monotonic_us=2\n", leaf, reqhash, failhash, (long long)DLX_PC_NOW - (long long)record_days * 86400);
    if (!dlx_pc_owned_file(wt, metadata, body, 0600) || !dlx_pc_ship_files(&rig, true)) return false;
    if (bad_observation) {
        (void)snprintf(metadata, sizeof(metadata), ".cache/zcl-dev-proof/attempts/%s/logs/failure-observed.v1", leaf);
        if (!dlx_pc_owned_file(wt, metadata, "invalid observation\n", 0600)) return false;
    }
    dlx_pc_row(row, sizeof(row), 8, "failed", "lint", 1, "check-learned-one failed");
    if (!dlx_pc_outcomes(row)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    bool ok = ran && dlx_ok(&c) &&
        (strstr(dlx_str(&c, "precheck_unproven"), "proof-history:") != NULL) == expect_uncertain &&
        dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-ship-remote-transaction") == expect_ship;
    if (!ok) fprintf(stderr, "recording case request_days=%d record_days=%d corrupt=%d bad_observation=%d ran=%d uncertain=%d ship=%d\n",
        days_ago, record_days, corrupt, bad_observation, ran,
        strstr(dlx_str(&c, "precheck_unproven"), "proof-history:") != NULL,
        dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-ship-remote-transaction"));
    dlx_end(&c); dlx_restore();
    return ok;
}

enum dlx_empty_bound { DLX_EMPTY_NONE, DLX_EMPTY_RECORDED, DLX_EMPTY_OBSERVED,
                       DLX_EMPTY_CORRUPT, DLX_EMPTY_BAD_OBSERVATION,
                       DLX_EMPTY_REC_BAD_OBS };

static bool dlx_pc_empty_metadata(const char *wt, const char *leaf,
                                  enum dlx_empty_bound kind, int days)
{
    if (kind == DLX_EMPTY_NONE)
        return true;
    if (kind == DLX_EMPTY_REC_BAD_OBS)
        return dlx_pc_empty_metadata(wt, leaf, DLX_EMPTY_RECORDED, days) &&
               dlx_pc_empty_metadata(wt, leaf, DLX_EMPTY_BAD_OBSERVATION, days);
    char request[320], reqhash[65], failhash[65], path[1600], body[1024];
    bool observed = kind == DLX_EMPTY_OBSERVED || kind == DLX_EMPTY_BAD_OBSERVATION;
    (void)snprintf(request, sizeof request, "zcl.dev_proof_request.v1\n1111111111111111111111111111111111111111\n2222222222222222222222222222222222222222\n%lld\n1\n",
                   (long long)DLX_PC_NOW - 10LL * 86400);
    dlx_pc_recording_hash(observed ? "zcl.dev_proof_failure_observed.request.v1" :
                          "zcl.dev_proof_failure_recorded.request.v1", request, reqhash);
    dlx_pc_recording_hash(observed ? "zcl.dev_proof_failure_observed.failure.v1" :
                          "zcl.dev_proof_failure_recorded.failure.v1",
                          "child_proof_failed_exit_2\n", failhash);
    if (kind == DLX_EMPTY_CORRUPT)
        reqhash[0] = reqhash[0] == '0' ? '1' : '0';
    (void)snprintf(path, sizeof path, ".cache/zcl-dev-proof/attempts/%s/logs/%s", leaf,
                   observed ? "failure-observed.v1" : "failure-time.v1");
    (void)snprintf(body, sizeof body, "zcl.dev_proof_failure_%s.v1\nattempt=%s\nlocal=1111111111111111111111111111111111111111\nbase=2222222222222222222222222222222222222222\nrequest_sha3=%s\nfailure_sha3=%s\n%s=%lld\n%s=2\n",
                   observed ? "observed" : "recorded", leaf, reqhash, failhash,
                   observed ? "observed_upper_unix" : "recorded_unix",
                   (long long)DLX_PC_NOW - (long long)days * 86400,
                   observed ? "observed_upper_monotonic_us" : "recorded_monotonic_us");
    if (kind == DLX_EMPTY_BAD_OBSERVATION)
        return dlx_pc_owned_file(wt, path, "invalid observation\n", 0600);
    return dlx_pc_owned_file(wt, path, body, 0600);
}

static bool dlx_pc_empty_typed(const struct zcl_dev_proof_history_failure *row,
                               enum dlx_empty_bound kind, int days)
{
    int64_t stamp = DLX_PC_NOW - (int64_t)days * 86400;
    if (row->classification != ZCL_PROOF_HISTORY_FAILURE || row->digest[0])
        return false;
    switch (kind) {
    case DLX_EMPTY_RECORDED:
        return row->time_state == ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING &&
               row->recorded_unix == stamp;
    case DLX_EMPTY_OBSERVED:
        return row->observation_state == ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER &&
               row->observed_upper_unix == stamp;
    case DLX_EMPTY_CORRUPT:
        return row->time_state == ZCL_PROOF_HISTORY_TIME_UNUSABLE;
    case DLX_EMPTY_BAD_OBSERVATION:
        return row->observation_state == ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE;
    case DLX_EMPTY_REC_BAD_OBS:
        return row->time_state == ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING &&
               row->recorded_unix == stamp &&
               row->observation_state == ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE;
    case DLX_EMPTY_NONE:
        return row->time_state == ZCL_PROOF_HISTORY_TIME_MISSING &&
               row->observation_state == ZCL_PROOF_HISTORY_OBSERVATION_MISSING;
    }
    return false;
}

static bool dlx_pc_empty_case(enum dlx_empty_bound kind, int days, bool uncertain,
                              const char *expected_reason)
{
    static const char leaf[] = "1111111111111111111111111111111111111111-"
                               "2222222222222222222222222222222222222222.aaaaaa";
    struct dlx_rig rig;
    struct dlx_call c;
    char archive[1600], state[512], wt[800], canonical[1600], outcome[512];
    if (!dlx_pc_rig(&rig, "empty_failure_window", true, "check-learned-one\n") ||
        !dlx_pc_history_archive("aaaaaa", 10, "child_proof_failed_exit_2", archive) ||
        !dlx_write(archive, "child_proof_failed_exit_2\n") ||
        !platform_state_root(state, sizeof state)) return false;
    (void)snprintf(wt, sizeof wt, "%s/land/wt", state);
    if (!platform_directory_canonical_real(wt, canonical, sizeof canonical) ||
        !dlx_pc_empty_metadata(wt, leaf, kind, days)) return false;
    struct zcl_dev_proof_history_failure row;
    bool read = zcl_dev_proof_history_failure_read(canonical, leaf, &row);
    bool bound = read && dlx_pc_empty_typed(&row, kind, days);
    dlx_pc_row(outcome, sizeof outcome, 8, "failed", "lint", 1, "check-learned-one failed");
    if (!dlx_pc_outcomes(outcome)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    bool actual = strstr(dlx_str(&c, "precheck_unproven"), "proof-history:") != NULL;
    bool ok = bound && ran && dlx_ok(&c) && actual == uncertain;
    if (expected_reason)
        ok = dlx_pc_history_reason(&c, "aaaaaa", expected_reason) && ok;
    if (!ok) fprintf(stderr, "empty history kind=%d days=%d read=%d bound=%d ran=%d uncertain=%d expected=%d\n",
                     kind, days, read, bound, ran, actual, uncertain);
    dlx_end(&c); dlx_restore();
    return ok;
}

static bool dlx_pc_empty_cases(void)
{
    bool ok = true;
    const struct { enum dlx_empty_bound kind; int days; bool uncertain; const char *reason; } cases[] = {
        {DLX_EMPTY_RECORDED, 8, false, NULL}, {DLX_EMPTY_OBSERVED, 8, false, NULL},
        {DLX_EMPTY_RECORDED, 7, true, "missing-failure-detail"},
        {DLX_EMPTY_RECORDED, 1, true, "missing-failure-detail"},
        {DLX_EMPTY_RECORDED, -1, true, "missing-failure-detail"},
        {DLX_EMPTY_NONE, 0, true, "missing-failure-detail"},
        {DLX_EMPTY_OBSERVED, 7, true, "missing-failure-detail"},
        {DLX_EMPTY_OBSERVED, 1, true, "missing-failure-detail"},
        {DLX_EMPTY_OBSERVED, -1, true, "missing-failure-detail"},
        {DLX_EMPTY_CORRUPT, 8, true, NULL}, {DLX_EMPTY_BAD_OBSERVATION, 8, true, NULL},
        {DLX_EMPTY_REC_BAD_OBS, 8, true, NULL},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        if (!dlx_pc_empty_case(cases[i].kind, cases[i].days, cases[i].uncertain,
                               cases[i].reason))
            ok = false;
    return ok;
}

static bool dlx_pc_recording_cases(void)
{
    return dlx_pc_recording_case(10, 8, false, false, false, false) &&
        dlx_pc_recording_case(7, 7, false, false, false, true) &&
        dlx_pc_recording_case(10, 1, false, false, true, false) &&
        dlx_pc_recording_case(10, -1, false, false, true, false) &&
        dlx_pc_recording_case(10, 8, true, false, true, false) &&
        dlx_pc_recording_case(10, 8, false, true, true, false);
}

bool dlx_pc_observation_aged(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char root[1600], metadata[1600], lock[1600];
    int64_t age;
    if (!dlx_pc_observation_rig(&rig, "observation_aged", root, metadata, lock) ||
        !dlx_pc_observation_age(root, metadata, &age)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = dlx_run(&c) && dlx_pc_no_ship(&c, &rig) && dlx_queue_has_one() &&
        !strstr(dlx_str(&c, "precheck_unproven"), "proof-history:");
    struct zcl_dev_proof_history_failure row;
    static const char leaf[] = "1111111111111111111111111111111111111111-"
        "2222222222222222222222222222222222222222.aaaaaa";
    ok = ok && zcl_dev_proof_history_failure_read(root, leaf, &row) &&
        row.observation_state == ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER && row.observed_upper_unix == age;
    dlx_end(&c);
    dlx_restore();
    bool empty_ok = dlx_pc_empty_cases();
    bool future_ok = dlx_pc_future_observation();
    bool multiple_ok = dlx_pc_multiple_uncertain();
    return ok && empty_ok && future_ok && multiple_ok && dlx_pc_recording_cases();
}

bool dlx_pc_gate_set_learns(void)
{
    char rows[2048], one[512];
    char path[704], root[512];
    struct zcl_land_precheck_gates g;
    bool ok;
    dlx_isolate("precheck_gate_set");
    if (!platform_state_root(root, sizeof(root)))
        return false;
    rows[0] = '\0';
    dlx_pc_row(one, sizeof(one), 1, "failed", "lint", 1,
               "check-learned-one failed [x]");
    (void)strcat(rows, one);
    dlx_pc_row(one, sizeof(one), 2, "failed", "lint", 30,
               "check-too-old failed");
    (void)strcat(rows, one);
    dlx_pc_row(one, sizeof(one), 3, "failed", "lint", 1,
               "check-superseded failed");
    (void)strcat(rows, one);
    dlx_pc_row(one, sizeof(one), 3, "landed", "", 1, "");
    (void)strcat(rows, one);
    dlx_pc_row(one, sizeof(one), 4, "failed", "proof", 1,
               "check-wrong-dimension failed");
    (void)strcat(rows, one);
    if (!dlx_pc_outcomes(rows))
        return false;
    (void)snprintf(path, sizeof(path), "%s/land/outcomes.jsonl", root);
    zcl_land_precheck_gate_set(path, DLX_PC_NOW, &g);
    ok = g.count == 8;
    for (size_t i = 0; i < g.count; i++) {
        ok = ok && strcmp(g.name[i], "check-too-old") != 0 &&
             strcmp(g.name[i], "check-superseded") != 0 &&
             strcmp(g.name[i], "check-wrong-dimension") != 0;
    }
    ok = ok && g.count == 8 && strcmp(g.name[0], "check-file-size-ceiling") == 0 &&
         strcmp(g.name[7], "check-learned-one") == 0;
    zcl_land_precheck_gate_set("/nonexistent/outcomes.jsonl",
                               DLX_PC_NOW, &g);
    ok = ok && g.count == 7;
    dlx_restore();
    return ok;
}

static bool dlx_pc_model_sql_setup(struct dlx_rig *rig, int mode)
{
    if (mode == 0) return true;
    char dir[1400];
    (void)snprintf(dir, sizeof(dir), "%s/engine/models/include/models", rig->clone);
    if (!dlx_mkdir_p(dir) || !dlx_commit(rig->clone, "engine/models/include/models/new.h",
            "static const char sql[] = \"SELECT * FROM t\";\n", rig->tip)) return false;
    if (mode == 1) return dlx_pc_file(rig, "precheck-fail", "check-model-sql-literals");
    if (mode == 3) return dlx_pc_file(rig, "precheck-unproven", "check-model-sql-literals");
    if (mode == 4) return true;
    char row[512];
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1, "check-model-sql-literals failed");
    return dlx_pc_outcomes(row);
}

static bool dlx_pc_model_sql_once(struct dlx_call *c, const char *gate)
{
    const struct json_value *ran = dlx_arr(c, "precheck_ran");
    size_t count = 0;
    for (size_t i = 0; ran && i < ran->num_children; i++)
        if (ran->children[i].type == JSON_STR && strcmp(json_get_str(&ran->children[i]), gate) == 0) count++;
    return count == 1;
}

static bool dlx_pc_model_sql_deferred(struct dlx_call *c, const char *gate, int mode)
{
    if (mode == 3 || mode == 4) {
        if (!dlx_pc_has(dlx_arr(c, "precheck_skipped"), gate)) return false;
    }
    return mode != 3 || strstr(dlx_str(c, "precheck_unproven"), gate) != NULL;
}

static bool dlx_pc_model_sql_route(int mode)
{
    struct dlx_rig rig;
    struct dlx_call c;
    const char *gate = "check-model-sql-literals";
    const char *tags[] = {"model_clean", "model_red", "model_history", "model_unproven", "model_missing"};
    if (!dlx_pc_rig(&rig, tags[mode], true,
                    mode == 4 ? "check-core-seal\n" : "check-model-sql-literals\n")) return false;
    bool ok = dlx_pc_model_sql_setup(&rig, mode);
    dlx_pc_submit(&c, &rig, NULL, "model-route");
    bool called = dlx_run(&c);
    ok = ok && called && (mode == 1 ? !dlx_ok(&c) && strcmp(dlx_err_code(&c), "PRECHECK_FAILED") == 0
                                      : dlx_ok(&c));
    ok = ok && dlx_pc_ran(&rig, gate) == (mode != 0 && mode != 4);
    if (mode == 2) ok = ok && dlx_pc_model_sql_once(&c, gate);
    ok = ok && dlx_pc_model_sql_deferred(&c, gate, mode);
    if (!ok) printf("model precheck fixture failed mode=%d error=%s\n", mode, dlx_err_code(&c));
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_model_sql_routes(void)
{
    return dlx_pc_model_sql_route(1) && dlx_pc_model_sql_route(0) && dlx_pc_model_sql_route(2) &&
           dlx_pc_model_sql_route(3) && dlx_pc_model_sql_route(4);
}

bool dlx_pc_failing_gate_refused(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char head[64];
    const char *rev[] = { "rev-parse", "HEAD", NULL };
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_fail", true,
                    "check-file-size-ceiling\ncheck-cyclomatic-complexity\n"
                    "check-core-seal\ncheck-arm-symbol-single\n") ||
        !dlx_pc_file(&rig, "precheck-fail", "check-core-seal"))
        return false;
    long before = dlx_pc_outcomes_size();
    dlx_pc_submit(&c, &rig, NULL, "n");
    ok = dlx_run(&c) && !dlx_ok(&c) &&
         strcmp(dlx_err_code(&c), "PRECHECK_FAILED") == 0 &&
         strstr(c.reply.error.message, "check-core-seal") != NULL &&
         strstr(c.reply.error.message, "fix and resubmit") != NULL &&
         strstr(c.reply.error.evidence, "first line of check-core-seal") &&
         strstr(c.reply.error.evidence, "stderr line") != NULL &&
         strcmp(dlx_str(&c, "gate"), "check-core-seal") == 0;
    dlx_end(&c);
    ok = ok && dlx_queue_empty() && dlx_pc_outcomes_size() == before &&
         dlx_git_out(rig.clone, rev, head, sizeof(head)) == 0 &&
         strcmp(head, rig.tip) == 0;
    dlx_restore();
    return ok && dlx_pc_model_sql_routes();
}

/* A gate exiting 2 cannot decide here: it is skipped and named, the gates
 * after it still run, and the submit still queues. */
bool dlx_pc_unproven_gate_skipped(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_unproven", true,
                    "check-file-size-ceiling\ncheck-cyclomatic-complexity\n"
                    "check-arm-symbol-single\n") ||
        !dlx_pc_file(&rig, "precheck-unproven", "check-cyclomatic-complexity"))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "u");
    ok = dlx_run(&c) && dlx_ok(&c) && dlx_int(&c, "seq") == 1 &&
         dlx_pc_has(dlx_arr(&c, "precheck_skipped"),
                    "check-cyclomatic-complexity") &&
         !dlx_pc_has(dlx_arr(&c, "precheck_ran"),
                     "check-cyclomatic-complexity") &&
         dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-arm-symbol-single") &&
         dlx_pc_has(dlx_arr(&c, "precheck_skipped"), "check-core-seal") &&
         strstr(dlx_str(&c, "precheck_unproven"),
                "check-core-seal: absent from the captured gate list; seal was not checked") != NULL &&
         strstr(dlx_str(&c, "precheck_unproven"),
                "check-cyclomatic-complexity: cannot decide") != NULL;
    dlx_end(&c);
    ok = ok && dlx_queue_has_one() && !dlx_pc_ran(&rig, "check-core-seal") &&
         dlx_pc_ran(&rig, "check-arm-symbol-single");
    dlx_restore();
    return ok;
}

static bool dlx_pc_named_train_note(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char named[sizeof(rig.clone) + 16], nested[sizeof(named) + 16];
    if (!dlx_pc_rig(&rig, "precheck_named", true, "check-core-seal\n"))
        return false;
    (void)snprintf(named, sizeof(named), "%s-offline-retry", rig.clone);
    bool ok = rename(rig.clone, named) == 0;
    if (ok) (void)snprintf(nested, sizeof(nested), "%s/nested", named);
    if (ok) ok = mkdir(nested, 0700) == 0;
    if (ok) (void)snprintf(rig.clone, sizeof(rig.clone), "%s/.", nested);
    if (ok) {
        dlx_pc_submit(&c, &rig, "skip", NULL);
        ok = dlx_run(&c) && dlx_ok(&c) && dlx_int(&c, "seq") == 1;
        dlx_end(&c);
    }
    ok = ok && dlx_pc_queued_note("clone-offline-retry [precheck skipped]");
    dlx_restore();
    return ok;
}

/* The strict-compile gate only runs in a lane that has a test object tree. */
static bool dlx_pc_strict_lane(const struct dlx_rig *rig)
{
    char mk[1400];
    (void)snprintf(mk, sizeof(mk), "%s/Makefile", rig->clone);
    return dlx_write(mk, "proof-compile-changed:\n\t@echo proof-compile-changed: OK\n") &&
           dlx_write_dep(rig->clone, "build/test-obj/epochs/.keep", "x");
}

bool dlx_pc_clean_lane_queued(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_clean", true,
                    "check-file-size-ceiling\ncheck-cyclomatic-complexity\n"
                    "check-core-seal\ncheck-arm-symbol-single\n"
                    "check-kpi-floor\ncheck-describe-budget\n"
                    "check-hardening-ratchet\ncheck-no-new-bash\ncheck-capability-closure\n"))
        return false;
    if (!dlx_pc_strict_lane(&rig))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && dlx_ok(&c) && dlx_int(&c, "seq") == 1 &&
         dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-arm-symbol-single") &&
         dlx_arr(&c, "precheck_skipped") &&
         dlx_arr(&c, "precheck_skipped")->num_children == 0;
    dlx_end(&c);
    ok = ok && dlx_queue_has_one() && dlx_pc_ran(&rig, "check-core-seal") &&
         dlx_pc_queued_note("");
    dlx_restore();
    return ok && dlx_pc_named_train_note();
}

bool dlx_pc_queued_note(const char *want)
{
    struct dlx_call c;
    bool ok;
    dlx_begin_status(&c);
    ok = dlx_run(&c) && dlx_ok(&c);
    const struct json_value *rows = dlx_arr(&c, "queued");
    const struct json_value *n =
        rows && rows->num_children == 1 ? json_get(&rows->children[0], "note")
                                        : NULL;
    ok = ok && n && n->type == JSON_STR && strcmp(json_get_str(n), want) == 0;
    dlx_end(&c);
    return ok;
}

bool dlx_pc_skip_marks_note(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char longnote[520];
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_skip", true, "check-core-seal\n") ||
        !dlx_pc_file(&rig, "precheck-fail", "check-core-seal"))
        return false;
    memset(longnote, 'n', 500);
    longnote[500] = '\0';
    dlx_pc_submit(&c, &rig, "skip", longnote);
    ok = dlx_run(&c) && !dlx_ok(&c) &&
         strcmp(dlx_err_code(&c), "PRECHECK_NOTE_TOO_LONG") == 0;
    dlx_end(&c);
    dlx_pc_submit(&c, &rig, "bogus", NULL);
    ok = ok && dlx_run(&c) && strcmp(dlx_err_code(&c), "BAD_INPUT") == 0;
    dlx_end(&c);
    dlx_pc_submit(&c, &rig, "sent", NULL);
    ok = ok && dlx_run(&c) && strcmp(dlx_err_code(&c), "BAD_INPUT") == 0 &&
         strstr(c.reply.error.message, "skip") != NULL;
    dlx_end(&c);
    ok = ok && dlx_queue_empty();
    dlx_pc_submit(&c, &rig, "skip", "why");
    ok = ok && dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    ok = ok && dlx_pc_queued_note("why [precheck skipped]") &&
         !dlx_pc_ran(&rig, "check-core-seal");
    dlx_restore();
    return ok;
}

static int dlx_train_unheld_head_case(void)
{
    int failures = 0;
    TEST("land: enabled train picks an unheld head and excludes the earlier held row") {
        struct dlx_rig rig;
        struct dlx_call c;
        char b[64], later[64];
        dlx_isolate("picker_train_unheld");
        ASSERT(dlx_rig_make(&rig, "picker_train_unheld_rig"));
        ASSERT(dlx_qp_branch(&rig, "picker-tr-b", "b.txt", "b\n", NULL, NULL, b));
        ASSERT(dlx_qp_branch(&rig, "picker-tr-c", "c.txt", "c\n", NULL, NULL, later));
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "running", 1) == 0);
        ASSERT(setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1) == 0);
        ASSERT(setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1) == 0);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1));
        ASSERT(dlx_qp_submit(&rig, b, 2));
        ASSERT(dlx_qp_submit(&rig, later, 3));
        dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_EQ(dlx_int(&c, "seq"), 2);
        ASSERT_EQ(dlx_int(&c, "train_members"), 1); dlx_end(&c);
        ASSERT(dlx_status_json(&c));
        const struct json_value *flight = json_get(&c.reply.data, "in_flight");
        const struct json_value *members = flight ? json_get(flight, "train_members") : NULL;
        const struct json_value *queued = dlx_arr(&c, "queued");
        ASSERT(flight && json_get_int(json_get(flight, "seq")) == 2);
        ASSERT(members && members->num_children == 1);
        ASSERT_EQ(json_get_int(&members->children[0]), 3);
        ASSERT(queued && queued->num_children == 2);
        const struct json_value *held = NULL;
        for (size_t i = 0; i < queued->num_children; i++)
            if (json_get_int(json_get(&queued->children[i], "seq")) == 1)
                held = &queued->children[i];
        ASSERT(held && json_get_bool(json_get(held, "publication_hold")));
        const struct json_value *intent = json_get(held, "train_intent");
        const struct json_value *commit = json_get(held, "train_commit");
        ASSERT(intent && intent->type == JSON_STR);
        ASSERT_STR_EQ(json_get_str(intent), "");
        ASSERT(commit && commit->type == JSON_STR);
        ASSERT_STR_EQ(json_get_str(commit), "");
        dlx_end(&c);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

/* Submit the joinable row after the held head was picked, but before its
 * train is formed. This makes both picker precedence and the guard observable. */
static void dlx_train_solo_arrival(struct dlx_rig *rig, const char *tip,
                                   int ready[2], int release[2])
{
    char marker = 0;
    (void)alarm(120);
    (void)close(ready[1]);
    (void)close(release[0]);
    bool ok = read(ready[0], &marker, 1) == 1 && marker == 'R';
    zcl_native_dev_land_test_pick_barrier(-1, -1);
    if (ok) ok = dlx_qp_submit(rig, tip, 2);
    if (write(release[1], "G", 1) != 1) ok = false;
    _exit(ok ? 0 : 1);
}

static void dlx_train_solo_cleanup(int ready[2], int release[2], pid_t child)
{
    zcl_native_dev_land_test_pick_barrier(-1, -1);
    for (size_t i = 0; i < 2; i++) {
        if (ready[i] >= 0) (void)close(ready[i]);
        if (release[i] >= 0) (void)close(release[i]);
    }
    if (child > 0) (void)waitpid(child, NULL, 0);
}

static int dlx_train_held_solo_case(void)
{
    int failures = 0;
    int ready[2] = {-1, -1}, release[2] = {-1, -1}, status = 0;
    pid_t child = -1;
    TEST("land: the only held row starts solo although a joinable row is queued") {
        struct dlx_rig rig;
        struct dlx_call c;
        char later[64];
        dlx_isolate("picker_train_held_solo");
        ASSERT(dlx_rig_make(&rig, "picker_train_held_solo_rig"));
        ASSERT(dlx_qp_branch(&rig, "picker-solo-b", "b.txt", "b\n", NULL, NULL, later));
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "running", 1) == 0);
        ASSERT(setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1) == 0);
        ASSERT(setenv("ZCL_LAND_TRAIN_WIDTH", "3", 1) == 0);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1));
        dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        ASSERT(dlx_pick_barrier_open(ready, release));
        zcl_native_dev_land_test_pick_barrier(ready[1], release[0]);
        child = fork();
        ASSERT(child >= 0);
        if (child == 0) dlx_train_solo_arrival(&rig, later, ready, release);
        (void)close(ready[0]); ready[0] = -1;
        (void)close(release[1]); release[1] = -1;
        dlx_begin(&c, "step");
        bool ran = dlx_run(&c) && dlx_ok(&c);
        zcl_native_dev_land_test_pick_barrier(-1, -1);
        (void)close(ready[1]); ready[1] = -1;
        (void)close(release[0]); release[0] = -1;
        pid_t waited = dlx_wait_child(child, &status);
        child = -1;
        ASSERT(waited > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(ran);
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_EQ(dlx_int(&c, "seq"), 1);
        ASSERT(json_get(&c.reply.data, "train_members") == NULL); dlx_end(&c);
        ASSERT(dlx_status_json(&c));
        const struct json_value *flight = json_get(&c.reply.data, "in_flight");
        const struct json_value *members = flight ? json_get(flight, "train_members") : NULL;
        ASSERT(flight && json_get_int(json_get(flight, "seq")) == 1);
        ASSERT(json_get_bool(json_get(flight, "publication_hold")));
        ASSERT(members == NULL);
        const struct json_value *queued = dlx_arr(&c, "queued");
        ASSERT(queued && queued->num_children == 1);
        const struct json_value *joinable = &queued->children[0];
        ASSERT_EQ(json_get_int(json_get(joinable, "seq")), 2);
        const struct json_value *hold = json_get(joinable, "publication_hold");
        ASSERT(hold && hold->type == JSON_BOOL);
        ASSERT(!json_get_bool(hold));
        const struct json_value *intent = json_get(joinable, "train_intent");
        const struct json_value *commit = json_get(joinable, "train_commit");
        ASSERT(intent && intent->type == JSON_STR);
        ASSERT_STR_EQ(json_get_str(intent), "");
        ASSERT(commit && commit->type == JSON_STR);
        ASSERT_STR_EQ(json_get_str(commit), "");
        dlx_end(&c);
        PASS();
    } _test_next:;
    dlx_train_solo_cleanup(ready, release, child);
    dlx_restore();
    return failures;
}

static bool dlx_precheck_next_beat_setup(struct dlx_precheck_hold_race *r)
{
    struct dlx_call c;
    if (!dlx_precheck_hold_race_branches(r)) return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    if (!dlx_qp_submit(&r->rig, r->rig.tip, 1)) return false;
    dlx_begin(&c, "step");
    bool ok = dlx_run(&c) && dlx_ok(&c) && !strcmp(dlx_str(&c, "state"), "started");
    dlx_end(&c);
    if (!ok || !dlx_precheck_hold_race_driver(r) ||
        !dlx_qp_submit(&r->rig, r->b, 2) || !dlx_qp_submit(&r->rig, r->a, 3) ||
        !dlx_qp_submit(&r->rig, r->c, 4)) return false;
    dlx_begin(&c, "hold"); (void)json_push_kv_int(&c.input, "seq", 3);
    ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    return ok;
}

/* Make the same two fixture rows due again on the same main, without moving
 * main and thereby requeuing the in-flight row before the next precheck. */
static bool dlx_precheck_next_beat_due(const struct dlx_precheck_hold_race *r)
{
    char body[16384], path[1400], anchor[32];
    size_t len = 0;
    if (!dlx_queue_bytes(body, sizeof(body), &len)) return false;
    body[len] = '\0';
    for (int seq = 3; seq <= 4; seq++) {
        (void)snprintf(anchor, sizeof(anchor), "{\"seq\":%d,", seq);
        char *row = strstr(body, anchor), *end = row ? strchr(row, '\n') : NULL;
        char *field = row ? strstr(row, "\"prechecked_main\":\"") : NULL;
        if (!end || !field || field >= end) return false;
        field += strlen("\"prechecked_main\":\"");
        if (field + 40 >= end || field[40] != '"' || strncmp(field, r->main, 40))
            return false;
        memset(field, '0', 40);
    }
    return snprintf(path, sizeof(path), "%s/queue.jsonl", r->land) < (int)sizeof(path) &&
           dlx_write(path, body);
}

static int dlx_precheck_next_beat_case(void)
{
    int failures = 0;
    TEST("land: a hold released after planning changes only the next beat's order") {
        struct dlx_precheck_hold_race r;
        struct dlx_call c;
        char path[1400], log[16384];
        size_t first_len = 0, next_len = 0;
        int status = 0;
        dlx_isolate("picker_next_beat");
        ASSERT(dlx_precheck_next_beat_setup(&r));
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) dlx_precheck_hold_race_release(&r);
        dlx_begin(&c, "step");
        bool ran = dlx_run(&c) && dlx_ok(&c);
        long long checked = dlx_int(&c, "queued_prechecked");
        dlx_end(&c);
        pid_t waited = dlx_wait_child(child, &status);
        ASSERT(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(ran);
        ASSERT_EQ(checked, 3);
        ASSERT(dlx_precheck_hold_race_log(&r));
        ASSERT(snprintf(path, sizeof(path), "%s/logs/precheck.log", r.land) < (int)sizeof(path));
        ASSERT(dlx_slurp(path, log, sizeof(log) - 1, &first_len));
        ASSERT(dlx_precheck_next_beat_due(&r));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "queued_prechecked"), 2); dlx_end(&c);
        ASSERT(dlx_slurp(path, log, sizeof(log) - 1, &next_len));
        ASSERT(next_len > first_len);
        log[next_len] = '\0';
        const char *released = strstr(log + first_len, " seq=3 ");
        const char *later = strstr(log + first_len, " seq=4 ");
        ASSERT(released && later && released < later);
        ASSERT(!strstr(released + 1, " seq=3 "));
        ASSERT(!strstr(later + 1, " seq=4 "));
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

#endif /* !defined(_WIN32) */

#if !defined(_WIN32)
/* Weak on the base: the red run must compile before the helper exists. */
extern bool dlhg_park(const struct dl_dirs *, long long, const char *,
                      const char *, struct dl_row *) __attribute__((weak));

static bool hg_row(long long seq, struct dl_row *out)
{
    char dir[1200], path[1400];
    struct dl_row *rows = NULL;
    size_t n = 0;
    bool found = false;
    dlx_landdir(dir, sizeof(dir));
    if (snprintf(path, sizeof(path), "%s/queue.jsonl", dir) >= (int)sizeof(path) ||
        !dl_load_rows(path, &rows, &n, NULL, 0))
        return false;
    for (size_t i = 0; i < n; i++)
        if (rows[i].seq == seq) { *out = rows[i]; found = true; break; }
    free(rows);
    return found;
}

/* Exactly one outcome row for `seq`: state landed, tip `tip`. */
static bool hg_landed_outcome(long long seq, const char *tip)
{
    struct dlx_call c;
    dlx_begin_status(&c);
    bool ok = dlx_run(&c) && dlx_ok(&c);
    const struct json_value *rows = dlx_arr(&c, "outcomes");
    unsigned count = 0;
    if (!rows) ok = false;
    for (size_t i = 0; ok && i < rows->num_children; ++i) {
        const struct json_value *row = &rows->children[i];
        if (json_get_int(json_get(row, "seq")) != seq) continue;
        const char *state = json_get_str(json_get(row, "state"));
        const char *got = json_get_str(json_get(row, "tip"));
        ok = state && strcmp(state, "landed") == 0 && tip && got && strcmp(got, tip) == 0;
        ++count;
    }
    dlx_end(&c);
    return ok && count == 1;
}

static bool hg_action(const char *action, long long seq)
{
    struct dlx_call c;
    dlx_begin(&c, action);
    (void)json_push_kv_int(&c.input, "seq", seq);
    bool ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    return ok;
}

static bool hg_start(void)
{
    struct dlx_call c;
    setenv("ZCL_LAND_TRAIN_WIDTH", "1", 1);
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    dlx_begin(&c, "step");
    bool ok = dlx_run(&c) && dlx_ok(&c) && dlx_int(&c, "seq") == 1 &&
              strcmp(dlx_str(&c, "state"), "started") == 0;
    dlx_end(&c);
    setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
    return ok && hg_action("hold", 1);
}

static bool hg_setup(struct dlx_prove_rig *p, const char *tag)
{
    return dlx_prove_rig(p, tag, DLX_PRODUCER_OK) && hg_start();
}

/* Keep the producer counter out of a later fixture commit and checkout. */
static bool hg_ignore_counter(const struct dlx_prove_rig *p)
{
    char path[1400];
    return snprintf(path, sizeof(path), "%s/.git/info/exclude", p->rig.clone) <
           (int)sizeof(path) && dlx_write(path, "producer-runs\nproducer-runs.env\n");
}

static bool hg_setup_rebased(struct dlx_prove_rig *p)
{
    char main[64];
    return dlx_prove_rig(p, "held_green_same_rig", DLX_PRODUCER_OK) &&
        hg_ignore_counter(p) &&
        dlx_qp_push_main(&p->rig, "prior.txt", "prior\n", main) &&
        setenv("GIT_COMMITTER_DATE", "2001-01-01T00:00:00Z", 1) == 0 &&
        hg_start();
}

static bool hg_park(void)
{
    struct dlx_call c;
    bool ok = dlx_drive_seq(&c, 1) && dlx_ok(&c) &&
              strcmp(dlx_str(&c, "outcome"), "parked") == 0 &&
              c.reply.exit_code == 0;
    dlx_end(&c);
    return ok;
}

static bool hg_prove_and_park(const struct dlx_prove_rig *p)
{
    struct dlx_call c;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    bool ok = dlx_prove_drive(&c, 1) &&
              strcmp(dlx_err_code(&c), "DRIVE_STOPPED") == 0;
    dlx_end(&c);
    setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
    return ok && dlx_runs(p->count) == 1 && hg_park();
}

static int hg_batch_park_case(void)
{
    int failures = 0;
    TEST("held-green 1: park the proven pair and start the next row in one drive") {
        struct dlx_prove_rig p;
        struct dl_row before, after;
        struct dlx_call c;
        dlx_isolate("held_green_batch");
        ASSERT(hg_setup(&p, "held_green_batch_rig"));
        ASSERT(hg_row(1, &before));
        ASSERT(dlx_prove_drive(&c, 2) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "rows_parked"), 1);
        const struct json_value *rows = dlx_arr(&c, "rows");
        ASSERT(rows && rows->num_children == 2);
        ASSERT_EQ(json_get_int(json_get(&rows->children[1], "seq")), 2);
        dlx_end(&c);
        ASSERT(hg_row(1, &after));
        ASSERT_STR_EQ(after.state, "queued"); ASSERT_STR_EQ(after.phase, "held_green");
        ASSERT(after.publication_hold); ASSERT_EQ(before.priority_seq, after.priority_seq);
        ASSERT_STR_EQ(before.local, after.local); ASSERT_STR_EQ(before.base, after.base);
        ASSERT_STR_EQ(before.tree, after.tree); ASSERT_STR_EQ(before.proof_intent, after.proof_intent);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_idle_case(void)
{
    int failures = 0;
    TEST("held-green 2: an only parked row leaves the batch idle") {
        struct dlx_prove_rig p; struct dlx_call c;
        dlx_isolate("held_green_idle");
        ASSERT(hg_setup(&p, "held_green_idle_rig"));
        ASSERT(hg_action("cancel", 2)); ASSERT(hg_park());
        ASSERT(dlx_prove_drive(&c, 2) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "outcome"), "idle");
        ASSERT_EQ(c.reply.exit_code, 0); ASSERT_EQ(dlx_int(&c, "rows_parked"), 0);
        dlx_end(&c); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_release_same_case(void)
{
    int failures = 0;
    TEST("held-green 3: release on unchanged main reuses the exact proof") {
        struct dlx_prove_rig p; struct dlx_call c; struct dl_row row, parked;
        dlx_isolate("held_green_same");
        ASSERT(hg_setup_rebased(&p));
        ASSERT(hg_action("cancel", 2)); ASSERT(hg_prove_and_park(&p));
        ASSERT(hg_row(1, &parked)); ASSERT(strcmp(parked.local, parked.tip) != 0);
        size_t runs = dlx_runs(p.count);
        ASSERT_EQ(runs, 1);
        ASSERT(setenv("GIT_COMMITTER_DATE", "2002-01-01T00:00:00Z", 1) == 0);
        ASSERT(hg_action("release", 1)); ASSERT(hg_row(1, &row));
        ASSERT_STR_EQ(row.phase, "rebase"); ASSERT(!row.publication_hold);
        ASSERT(dlx_prove_drive(&c, 1) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "rows_landed"), 1);
        const struct json_value *rows = dlx_arr(&c, "rows");
        ASSERT(rows && rows->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&rows->children[0], "head")), parked.local);
        ASSERT_STR_EQ(json_get_str(json_get(&rows->children[0], "base")), parked.base);
        dlx_end(&c);
        ASSERT_EQ(dlx_runs(p.count), runs); PASS();
    } _test_next:;
    unsetenv("GIT_COMMITTER_DATE");
    dlx_restore();
    return failures;
}

static int hg_release_moved_case(void)
{
    int failures = 0;
    TEST("held-green 4: release after main moves rebases and proves again") {
        struct dlx_prove_rig p; struct dlx_call c; char main[64];
        dlx_isolate("held_green_moved");
        ASSERT(hg_setup(&p, "held_green_moved_rig"));
        ASSERT(hg_ignore_counter(&p));
        ASSERT(hg_action("cancel", 2)); ASSERT(hg_prove_and_park(&p));
        size_t runs = dlx_runs(p.count);
        ASSERT_EQ(runs, 1);
        ASSERT(dlx_qp_push_main(&p.rig, "moved.txt", "moved\n", main));
        ASSERT(hg_action("release", 1));
        ASSERT(dlx_prove_drive(&c, 1) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "rows_landed"), 1); dlx_end(&c);
        ASSERT_EQ(dlx_runs(p.count), runs + 1); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_cancel_case(void)
{
    int failures = 0;
    TEST("held-green 5: cancel accepts the parked row") {
        struct dlx_prove_rig p; struct dl_row row;
        dlx_isolate("held_green_cancel");
        ASSERT(hg_setup(&p, "held_green_cancel_rig")); ASSERT(hg_park());
        ASSERT(hg_action("cancel", 1)); ASSERT(!hg_row(1, &row)); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_train_case(void)
{
    int failures = 0;
    TEST("held-green 6: a parked row never joins the next train") {
        struct dlx_prove_rig p; struct dl_row before, after; struct dlx_call c;
        char third[64];
        dlx_isolate("held_green_train");
        ASSERT(hg_setup(&p, "held_green_train_rig")); ASSERT(hg_park());
        ASSERT(hg_row(1, &before));
        ASSERT(dlx_qp_branch(&p.rig, "held-green-third", "third.txt", "third\n",
                             NULL, NULL, third));
        ASSERT(dlx_qp_submit(&p.rig, third, 3));
        setenv("ZCL_LAND_TRAIN_WIDTH", "4", 1);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 2);
        ASSERT_EQ(dlx_int(&c, "train_members"), 1); dlx_end(&c);
        ASSERT(dlx_status_json(&c));
        const struct json_value *flight = json_get(&c.reply.data, "in_flight");
        const struct json_value *members = flight ? json_get(flight, "train_members") : NULL;
        ASSERT(members && members->num_children == 1);
        ASSERT_EQ(json_get_int(&members->children[0]), 3); dlx_end(&c);
        ASSERT(hg_row(1, &after)); ASSERT_STR_EQ(after.phase, "held_green");
        ASSERT_STR_EQ(after.proof_intent, before.proof_intent);
        ASSERT_STR_EQ(after.train_commit, before.train_commit); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_idempotent_case(void)
{
    int failures = 0;
    TEST("held-green 7: later drives do not count or rewrite an already parked row") {
        struct dlx_prove_rig p; struct dlx_call c; char before[16384], after[16384];
        size_t n = 0, m = 0;
        dlx_isolate("held_green_idempotent");
        ASSERT(hg_setup(&p, "held_green_idempotent_rig"));
        ASSERT(hg_action("cancel", 2)); ASSERT(hg_park());
        ASSERT(dlx_queue_bytes(before, sizeof(before), &n));
        ASSERT(hg_action("hold", 1));
        ASSERT(dlx_prove_drive(&c, 2) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "rows_parked"), 0); dlx_end(&c);
        ASSERT(dlx_queue_bytes(after, sizeof(after), &m));
        ASSERT(n == m && memcmp(before, after, n) == 0); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_release_race_case(void)
{
    int failures = 0;
    TEST("held-green 8: release before the locked decision refuses parking and permits attach") {
        struct dlx_prove_rig p; struct dlx_call c; struct dl_row row, out;
        struct dl_dirs d = {0};
        char before[16384], after[16384]; size_t n = 0, m = 0;
        dlx_isolate("held_green_race");
        ASSERT(hg_setup(&p, "held_green_race_rig"));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && !dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "PUBLICATION_HELD"); dlx_end(&c);
        ASSERT(hg_row(1, &row));
        ASSERT(hg_action("release", 1));
        ASSERT(dlx_queue_bytes(before, sizeof(before), &n));
        dlx_landdir(d.land, sizeof(d.land));
        ASSERT(dlhg_park != NULL);
        ASSERT(!dlhg_park(&d, 1, row.local, row.base, &out));
        ASSERT(dlx_queue_bytes(after, sizeof(after), &m));
        ASSERT(n == m && memcmp(before, after, n) == 0);
        dlx_begin(&c, "attach"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_manual_case(void)
{
    int failures = 0;
    TEST("held-green 9: manual attach still refuses an in-flight held row") {
        struct dlx_prove_rig p; struct dlx_call c;
        dlx_isolate("held_green_manual");
        ASSERT(hg_setup(&p, "held_green_manual_rig"));
        dlx_begin(&c, "attach"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && !dlx_ok(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "PUBLICATION_HELD"); dlx_end(&c); PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}

static int hg_held_train_head_case(void)
{
    int failures = 0;
    TEST("held-green 10: a held formed train head stays in flight until release") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dl_row head, member, after_head, after_member;
        char second[64];
        dlx_isolate("held_green_train_head");
        ASSERT(dlx_rig_make(&rig, "held_green_train_head_rig"));
        ASSERT(dlx_qp_branch(&rig, "held-head-member", "member.txt", "member\n",
                             NULL, NULL, second));
        ASSERT(setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1) == 0);
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "running", 1) == 0);
        ASSERT(setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1) == 0);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1)); ASSERT(dlx_qp_submit(&rig, second, 2));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_EQ(dlx_int(&c, "seq"), 1); ASSERT_EQ(dlx_int(&c, "train_members"), 1);
        dlx_end(&c);
        ASSERT(hg_row(1, &head)); ASSERT(hg_row(2, &member));
        ASSERT_STR_EQ(head.state, "inflight"); ASSERT_STR_EQ(head.phase, "prove");
        ASSERT_STR_EQ(head.train_group, ""); ASSERT(head.train_commit[0]);
        ASSERT_STR_EQ(member.state, "queued"); ASSERT(member.train_commit[0]);
        ASSERT_STR_EQ(member.proof_intent, head.proof_intent);
        ASSERT(hg_action("hold", 1)); setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        ASSERT(dlx_drive_seq(&c, 1));
        ASSERT_STR_EQ(dlx_str(&c, "outcome"), "refused");
        ASSERT(!dlx_ok(&c)); ASSERT_STR_EQ(dlx_err_code(&c), "DRIVE_REFUSED");
        ASSERT(strstr(dlx_str(&c, "reason"), "PUBLICATION_HELD") != NULL);
        dlx_end(&c);
        ASSERT(hg_row(1, &after_head)); ASSERT(hg_row(2, &after_member));
        ASSERT_STR_EQ(after_head.state, "inflight"); ASSERT_STR_EQ(after_head.phase, head.phase);
        ASSERT(after_head.publication_hold); ASSERT_STR_EQ(after_head.proof_intent, head.proof_intent);
        ASSERT_STR_EQ(after_member.state, "queued"); ASSERT(after_member.train_commit[0]);
        ASSERT_STR_EQ(after_member.proof_intent, head.proof_intent);
        ASSERT_STR_EQ(after_member.train_commit, member.train_commit);
        ASSERT(hg_action("release", 1));
        dlx_begin(&c, "drive"); (void)json_push_kv_int(&c.input, "max_rows", 2);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "rows_landed"), 2);
        ASSERT_STR_EQ(dlx_str(&c, "outcome"), "landed"); dlx_end(&c);
        ASSERT(hg_landed_outcome(1, head.tip));
        ASSERT(hg_landed_outcome(2, member.tip));
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}
static bool hg_prioritize_call(long long seq, long long prio, const char *want_state,
                               const char *want_err, bool *changed_out)
{
    struct dlx_call c;
    dlx_begin(&c, "prioritize");
    if (seq >= 0) (void)json_push_kv_int(&c.input, "seq", seq);
    if (prio >= 0) (void)json_push_kv_int(&c.input, "priority", prio);
    bool ok = dlx_run(&c);
    if (want_err) {
        ok = ok && !dlx_ok(&c) && strcmp(dlx_err_code(&c), want_err) == 0;
    } else {
        ok = ok && dlx_ok(&c) && strcmp(dlx_str(&c, "state"), want_state) == 0 &&
             dlx_int(&c, "priority_seq") == prio;
        if (changed_out) *changed_out = json_get_bool(json_get(&c.reply.data, "changed"));
    }
    dlx_end(&c);
    return ok;
}

static int hg_prioritize_case(void)
{
    int failures = 0;
    TEST("land prioritize: promotes queued row, is idempotent, and refuses inflight/train/bad inputs") {
        struct dlx_rig rig;
        struct dlx_call c;
        struct dl_row r2, r4;
        char b2[64], b3[64], b4[64];
        bool changed = false;
        dlx_isolate("land_prioritize");
        ASSERT(dlx_rig_make(&rig, "land_prioritize_rig"));
        ASSERT(dlx_qp_branch(&rig, "prio-b2", "b2.txt", "b2\n", NULL, NULL, b2));
        ASSERT(dlx_qp_branch(&rig, "prio-b3", "b3.txt", "b3\n", NULL, NULL, b3));
        ASSERT(dlx_qp_branch(&rig, "prio-b4", "b4.txt", "b4\n", NULL, NULL, b4));
        ASSERT(setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1) == 0);
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "running", 1) == 0);
        ASSERT(setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1) == 0);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1));
        ASSERT(dlx_qp_submit(&rig, b2, 2));
        ASSERT(dlx_qp_submit(&rig, b3, 3));
        ASSERT(dlx_qp_submit(&rig, b4, 4));
        /* Cancel seq=1 so active queue starts at seq=2 (priority_seq=2). */
        dlx_begin(&c, "cancel"); (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        /* Transport rejects priority=0 before handler; handler rejects >seq, missing, unknown. */
        dlx_begin(&c, "prioritize");
        (void)json_push_kv_int(&c.input, "seq", 4);
        (void)json_push_kv_int(&c.input, "priority", 0);
        ASSERT(!dlx_run(&c)); dlx_end(&c);
        ASSERT(hg_prioritize_call(4, 5, NULL, "BAD_INPUT", NULL));
        ASSERT(hg_prioritize_call(4, -1, NULL, "BAD_INPUT", NULL));
        ASSERT(hg_prioritize_call(99, 1, NULL, "UNKNOWN_SEQUENCE", NULL));
        ASSERT(hg_prioritize_call(4, 1, "prioritized", NULL, &changed) && changed);
        ASSERT(hg_prioritize_call(4, 1, "unchanged", NULL, &changed) && !changed);
        ASSERT(hg_row(4, &r4) && r4.priority_seq == 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_EQ(dlx_int(&c, "seq"), 4);
        ASSERT_EQ(dlx_int(&c, "train_members"), 1);
        dlx_end(&c);
        ASSERT(hg_row(2, &r2) && r2.train_commit[0]);
        ASSERT(hg_prioritize_call(4, 1, NULL, "ROW_NOT_QUEUED", NULL));
        ASSERT(hg_prioritize_call(2, 1, NULL, "TRAIN_MEMBER_BOUND", NULL));
        ASSERT(hg_prioritize_call(3, 1, "prioritized", NULL, &changed) && changed);
        /* Verify dl_commit_merge_durable preserves an on-disk priority_seq edit. */
        struct dl_row stale = {.seq = 3, .priority_seq = 3}, durable = {.seq = 3, .priority_seq = 1};
        ASSERT(dl_commit_merge_durable(&stale, &durable, false) && stale.priority_seq == 1);
        PASS();
    } _test_next:;
    dlx_restore();
    return failures;
}
#endif

static int dlx_held_green_cases(void)
{
#if !defined(_WIN32)
    return hg_batch_park_case() + hg_idle_case() + hg_release_same_case() +
        hg_release_moved_case() + hg_cancel_case() + hg_train_case() +
        hg_idempotent_case() + hg_release_race_case() + hg_manual_case() +
        hg_held_train_head_case() + hg_prioritize_case();
#else
    return 0;
#endif
}
