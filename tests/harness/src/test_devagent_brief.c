/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * lab.brief against fixture sub-leaf outputs: no node, land queue, plan or
 * stats ledger is read. The leaf runs through the real registry, so the
 * 3072-byte bound is measured on the whole envelope a caller receives.
 */

#include "test/test_core.h"

#include "command/native_devagent_brief.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

#define DBX_PATH "lab.brief"
#define DBX_CAP 3072

enum dbx_mode { DBX_HEALTHY, DBX_HUGE, DBX_FAIL, DBX_EMPTY };
static enum dbx_mode g_mode;
/* One fetch mode for the card alone: all cards owned. */
static bool g_card_taken;
/* One land fixture without a failure, so next falls through to its default. */
static bool g_land_clean;
/* One stats fixture for a window that held nothing to measure. */
static bool g_stats_empty;

static void dbx_push_outcome(struct json_value *arr, const char *state,
                             const char *tip, const char *ts, const char *detail)
{
    struct json_value o;
    json_init(&o);
    json_set_object(&o);
    (void)json_push_kv_str(&o, "state", state);
    (void)json_push_kv_str(&o, "tip", tip);
    (void)json_push_kv_str(&o, "ts", ts);
    (void)json_push_kv_str(&o, "detail", detail);
    (void)json_push_back(arr, &o);
    json_free(&o);
}

static void dbx_land(struct json_value *d, const char *detail)
{
    struct json_value q, outs, row;
    json_set_object(d);
    json_init(&q);
    json_set_array(&q);
    json_init(&row);
    json_set_str(&row, "row");
    (void)json_push_back(&q, &row);
    json_free(&row);
    (void)json_push_kv(d, "queued", &q);
    json_free(&q);
    json_init(&outs);
    json_set_array(&outs);
    dbx_push_outcome(&outs, "landed", "aaaaaaaaaaaaaaaaaaaa", "2026-11-04T01:00:00Z", "");
    if (!g_land_clean)
        dbx_push_outcome(&outs, "failed", "bbbbbbbbbbbbbbbbbbbb", "2026-11-04T02:00:00Z", detail);
    (void)json_push_kv(d, "outcomes", &outs);
    json_free(&outs);
}

static void dbx_plan(struct json_value *d, const char *title)
{
    struct json_value items, s;
    json_set_object(d);
    json_init(&items);
    json_set_array(&items);
    for (int i = 0; i < 5; i++) {
        json_init(&s);
        json_set_str(&s, title);
        (void)json_push_back(&items, &s);
        json_free(&s);
    }
    (void)json_push_kv(d, "items", &items);
    json_free(&items);
}

/* The yield of notes as one object: the brief copies two of its fields. */
static void dbx_first_pass(struct json_value *d)
{
    struct json_value o;
    bool big = g_mode == DBX_HUGE;
    json_init(&o);
    json_set_object(&o);
    (void)json_push_kv_int(&o, "notes", big ? 100000 : 49);
    (void)json_push_kv_int(&o, "landed_first", big ? 99999 : 38);
    (void)json_push_kv_int(&o, "permille", big ? 1000 : 776);
    (void)json_push_kv_int(&o, "unlanded", big ? 1 : 2);
    (void)json_push_kv_int(&o, "lead_rows", big ? 99999 : 47);
    (void)json_push_kv_int(&o, "lead_median_s", big ? 86400 : 14088);
    (void)json_push_kv(d, "first_pass", &o);
    json_free(&o);
}

/* dev.loop.land_stats as the leaf reports it: totals always, and the
 * durations, waits, resubmits and failure rows only when the window held
 * something to measure. The failure rows are out of order on purpose: the
 * top failure is the dimension with the most rows, not the first listed. */
static void dbx_stats(struct json_value *d, const char *big)
{
    struct json_value t, o, by, r;
    json_init(&t);
    json_set_object(&t);
    (void)json_push_kv_int(&t, "landed", g_stats_empty ? 0 : 42);
    (void)json_push_kv_int(&t, "failed", g_stats_empty ? 0 : 6);
    (void)json_push_kv_int(&t, "conflict", g_stats_empty ? 0 : 2);
    (void)json_push_kv_int(&t, "cancelled", 0);
    (void)json_push_kv_int(&t, "failure_rate_permille", g_stats_empty ? 0 : 125);
    (void)json_push_kv_int(&t, "failure_target_permille", 50);
    (void)json_push_kv(d, "totals", &t);
    json_free(&t);
    if (g_stats_empty)
        return;
    json_init(&o);
    json_set_object(&o);
    (void)json_push_kv_int(&o, "n", 40);
    (void)json_push_kv_int(&o, "median_s", 711);
    (void)json_push_kv_int(&o, "p90_s", 1136);
    (void)json_push_kv(d, "landed_duration", &o);
    json_free(&o);
    json_init(&o);
    json_set_object(&o);
    (void)json_push_kv_int(&o, "rows", 49);
    (void)json_push_kv_int(&o, "median_s", 160);
    (void)json_push_kv_int(&o, "p90_s", 1633);
    (void)json_push_kv(d, "queue_wait", &o);
    json_free(&o);
    json_init(&o);
    json_set_object(&o);
    (void)json_push_kv_int(&o, "distinct", 38);
    (void)json_push_kv_int(&o, "repeated", 11);
    (void)json_push_kv_int(&o, "rows_in_repeated", 23);
    (void)json_push_kv(d, "notes", &o);
    json_free(&o);
    dbx_first_pass(d);
    json_init(&by);
    json_set_array(&by);
    for (int i = 0; i < 2; i++) {
        json_init(&r);
        json_set_object(&r);
        (void)json_push_kv_str(&r, "phase", "prove");
        (void)json_push_kv_str(&r, "dimension",
                               i == 0 ? "lint"
                                      : g_mode == DBX_HUGE ? big
                                                           : "generation-vendor-ready");
        (void)json_push_kv_int(&r, "rows", i == 0 ? 1 : 3);
        (void)json_push_kv_int(&r, "slot_min", i == 0 ? 17 : 5);
        (void)json_push_back(&by, &r);
        json_free(&r);
    }
    (void)json_push_kv(d, "failures_by", &by);
    json_free(&by);
}

static void dbx_checkout(struct json_value *d, const char *big)
{
    struct json_value sit, wt;
    json_init(&sit);
    json_set_object(&sit);
    (void)json_push_kv_str(&sit, "branch", g_mode == DBX_HUGE ? big : "work/fixture-1201");
    (void)json_push_kv_str(&sit, "head", "0123456789abcdef0123456789abcdef01234567");
    json_init(&wt);
    json_set_object(&wt);
    (void)json_push_kv_int(&wt, "dirty_tracked", 2);
    (void)json_push_kv_int(&wt, "untracked", 3);
    (void)json_push_kv(d, "situation", &sit);
    (void)json_push_kv(d, "worktree", &wt);
    json_free(&sit);
    json_free(&wt);
    (void)json_push_kv_int(d, "behind", 40);
    (void)json_push_kv_int(d, "ahead", 0);
}

static void dbx_fill_source(enum zcl_devagent_brief_source src,
                            struct json_value *d, const char *big)
{
    json_set_object(d);
    switch (src) {
    case ZCL_BRIEF_CHECKOUT:
        dbx_checkout(d, big);
        break;
    case ZCL_BRIEF_NODE:
        (void)json_push_kv_int(d, "hstar", 3308054);
        (void)json_push_kv_int(d, "gap", 0);
        (void)json_push_kv_str(d, "sync_state", g_mode == DBX_HUGE ? big : "at_tip");
        (void)json_push_kv_int(d, "peer_count", 32);
        (void)json_push_kv_int(d, "rss_mb", 1234);
        (void)json_push_kv_bool(d, "healthy", false);
        (void)json_push_kv_str(d, "primary_blocker", g_mode == DBX_HUGE ? big : "review_required_progress_store_busy");
        break;
    case ZCL_BRIEF_LAND:
        dbx_land(d, big);
        break;
    case ZCL_BRIEF_PLAN:
        dbx_plan(d, big);
        break;
    case ZCL_BRIEF_GOALS: {
        struct json_value sum, goals;
        json_init(&sum);
        json_set_object(&sum);
        (void)json_push_kv_int(&sum, "pass", 0);
        (void)json_push_kv_int(&sum, "partial", 7);
        (void)json_push_kv_int(&sum, "fail", 6);
        (void)json_push_kv_int(&sum, "unmeasured", 16);
        json_init(&goals);
        json_set_array(&goals);
        /* Six failing goals (two more than the brief lists) and one pass. */
        for (int i = 0; i < 7; i++) {
            struct json_value g, id, title;
            char idbuf[8];
            json_init(&g);
            json_set_object(&g);
            (void)snprintf(idbuf, sizeof(idbuf), "G%d", i + 1);
            json_init(&id);
            json_set_str(&id, idbuf);
            json_init(&title);
            json_set_str(&title, g_mode == DBX_HUGE ? big : "A fixture goal");
            (void)json_push_kv(&g, "id", &id);
            (void)json_push_kv_str(&g, "grade", i == 6 ? "pass" : "fail");
            (void)json_push_kv(&g, "title", &title);
            (void)json_push_back(&goals, &g);
            json_free(&id);
            json_free(&title);
            json_free(&g);
        }
        (void)json_push_kv(d, "summary", &sum);
        (void)json_push_kv(d, "goals", &goals);
        json_free(&sum);
        json_free(&goals);
        break;
    }
    case ZCL_BRIEF_CARD:
        (void)json_push_kv_str(d, "name", "objective-fixture");
        (void)json_push_kv_str(d, "level", "opus");
        (void)json_push_kv_str(d, "outcome", g_mode == DBX_HUGE ? big : "A fixture outcome");
        (void)json_push_kv_bool(d, "all_taken", false);
        break;
    case ZCL_BRIEF_AGENTS: {
        struct json_value q;
        json_init(&q);
        json_set_array(&q);
        (void)json_push_kv(d, "queued", &q);
        (void)json_push_kv(d, "running", &q);
        json_free(&q);
        break;
    }
    case ZCL_BRIEF_THROUGHPUT:
        dbx_stats(d, big);
        break;
    default:
        (void)json_push_kv_int(d, "now", 1000);
        (void)json_push_kv_int(d, "soonest_expiry", 4600);
        (void)json_push_kv_int(d, "active_count", 1);
        (void)json_push_kv_bool(d, "renew_due", false);
        break;
    }
}

static bool dbx_fetch(const struct zcl_command_request *rq,
                      enum zcl_devagent_brief_source src, struct json_value *d,
                      char *code, size_t ccap, char *why, size_t wcap)
{
    static char big[4001];
    (void)rq;
    if (src == ZCL_BRIEF_CARD && g_card_taken) {
        json_set_object(d);
        (void)json_push_kv_bool(d, "all_taken", true);
        return true;
    }
    if (g_mode == DBX_FAIL) {
        (void)snprintf(code, ccap, "FIXTURE_DOWN");
        (void)snprintf(why, wcap, "fixture source %d is down", (int)src);
        return false;
    }
    if (g_mode == DBX_EMPTY) {
        json_set_object(d);
        return true;
    }
    for (size_t i = 0; i < sizeof(big) - 1; i++)
        big[i] = (i % 7 == 0) ? '"' : (i % 11 == 0 ? '\\' : 'x');
    big[sizeof(big) - 1] = '\0';
    dbx_fill_source(src, d, g_mode == DBX_HUGE ? big : "A fixture title");
    return true;
}

/* Run the real leaf through the registry; returns the envelope length. */
static size_t dbx_run(char *out, size_t cap, struct json_value *env)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, DBX_PATH, NULL);
    struct zcl_command_context ctx = {
        .registry = reg, .operator_lane = "dev",
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER, .dev_build = true};
    struct json_value in;
    enum zcl_command_exit ec = ZCL_COMMAND_EXIT_INTERNAL;
    size_t n;
    if (!spec)
        return 0;
    json_init(&in);
    json_set_object(&in);
    n = zcl_command_registry_execute_json(reg, spec, &ctx, &in, false, DBX_PATH,
                                          "full", 0, 0, NULL, out, cap, &ec);
    json_free(&in);
    json_init(env);
    if (n == 0 || !json_read(env, out, n))
        return 0;
    return n;
}

static const char *dbx_sec(const struct json_value *env, const char *sec,
                           const char *key)
{
    const struct json_value *s = json_get(json_get(env, "data"), sec);
    const struct json_value *v = json_get(s, key);
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static const char *dbx_code(const struct json_value *env, const char *sec)
{
    const struct json_value *u =
        json_get(json_get(json_get(env, "data"), sec), "unavailable");
    const struct json_value *c = json_get(u, "code");
    return c && c->type == JSON_STR ? json_get_str(c) : "";
}

static long long dbx_int(const struct json_value *env, const char *sec,
                         const char *key)
{
    const struct json_value *v = json_get(json_get(json_get(env, "data"), sec), key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

static size_t dbx_arr_len(const struct json_value *env, const char *sec,
                          const char *key)
{
    const struct json_value *v = json_get(json_get(json_get(env, "data"), sec), key);
    return v && v->type == JSON_ARR ? v->num_children : 0;
}

/* throughput: the queue's own reading of its ledger, copied as it reports
 * it, with the top failure being the dimension that failed the most rows.
 * Returns its failures so the case that calls it stays under the cap. */
static int dbx_check_throughput(const struct json_value *env)
{
    int failures = 0;
    ASSERT_STR_EQ(dbx_sec(env, "throughput", "leaf"), "dev.loop.land_stats");
    ASSERT_STR_EQ(dbx_code(env, "throughput"), "");
    ASSERT_EQ(dbx_int(env, "throughput", "landed"), 42);
    ASSERT_EQ(dbx_int(env, "throughput", "failed"), 6);
    ASSERT_EQ(dbx_int(env, "throughput", "conflict"), 2);
    ASSERT_EQ(dbx_int(env, "throughput", "cancelled"), 0);
    ASSERT_EQ(dbx_int(env, "throughput", "fail_permille"), 125);
    ASSERT_EQ(dbx_int(env, "throughput", "target_permille"), 50);
    ASSERT_EQ(dbx_int(env, "throughput", "window_h"), 24);
    ASSERT_EQ(dbx_int(env, "throughput", "median_s"), 711);
    ASSERT_EQ(dbx_int(env, "throughput", "p90_s"), 1136);
    ASSERT_EQ(dbx_int(env, "throughput", "wait_s"), 160);
    ASSERT_EQ(dbx_int(env, "throughput", "resubmits"), 23);
    ASSERT_EQ(dbx_int(env, "throughput", "first_pass_permille"), 776);
    ASSERT_EQ(dbx_int(env, "throughput", "lead_s"), 14088);
    ASSERT_STR_EQ(dbx_sec(env, "throughput", "top_failure"), "generation-vendor-ready");
_test_next:;
    return failures;
}

/* The healthy fixture, section by section: every leaf name, and the fields
 * each section must carry under their short names. Returns its failures so
 * the test that calls it stays under the complexity cap. */
static int dbx_case_healthy(char *out, size_t cap, struct json_value *env)
{
    int failures = 0;
    size_t n;
    g_mode = DBX_HEALTHY;
    g_card_taken = false;
    g_land_clean = false;
    n = dbx_run(out, cap, env);
    ASSERT(n > 0 && n <= DBX_CAP);
    ASSERT(json_get_bool(json_get(env, "ok")));
    ASSERT_STR_EQ(dbx_sec(env, "node", "leaf"), "core.status.brief");
    ASSERT_STR_EQ(dbx_sec(env, "land", "leaf"), "dev.land.status");
    ASSERT_STR_EQ(dbx_sec(env, "plan", "source"), "docs/work/FORWARD_PLAN.md@HEAD");
    ASSERT_STR_EQ(dbx_sec(env, "goals", "leaf"), "fleet.goals");
    ASSERT_STR_EQ(dbx_sec(env, "card", "leaf"), "fleet.objectives.brief");
    ASSERT_STR_EQ(dbx_sec(env, "agents", "leaf"), "dev.agent.queue");
    ASSERT_STR_EQ(dbx_sec(env, "deadlines", "leaf"), "ops.mesh.device.pair.status");
    ASSERT_STR_EQ(dbx_sec(env, "checkout", "leaf"), "dev.agent.start");
    /* node: the leaf's sync_state, peer_count, health and blocker reach
     * the brief under their short names */
    ASSERT_STR_EQ(dbx_sec(env, "node", "sync"), "at_tip");
    ASSERT_EQ(dbx_int(env, "node", "peers"), 32);
    ASSERT_EQ(dbx_int(env, "node", "rss_mb"), 1234);
    ASSERT_STR_EQ(dbx_sec(env, "node", "blocker"), "review_required_progress_store_busy");
    {
        const struct json_value *h = json_get(json_get(json_get(env, "data"), "node"), "healthy");
        ASSERT(h && h->type == JSON_BOOL && !json_get_bool(h));
    }
    {
        const struct json_value *d = json_get(env, "data");
        const struct json_value *now = json_get(json_get(d, "plan"), "now");
        ASSERT(now != NULL && now->num_children == 3);
        ASSERT(json_get(json_get(d, "land"), "last_landed") != NULL);
        ASSERT_STR_EQ(dbx_sec(env, "land", "unavailable"), "");
        ASSERT(json_get(json_get(d, "land"), "last_failure") != NULL);
        /* checkout: the fixture is 40 behind, clean apart from 5 files */
        ASSERT_STR_EQ(dbx_sec(env, "checkout", "branch"), "work/fixture-1201");
        ASSERT_STR_EQ(dbx_sec(env, "checkout", "head"), "0123456789ab...");
        ASSERT_EQ(dbx_int(env, "checkout", "behind"), 40);
        ASSERT_EQ(dbx_int(env, "checkout", "ahead"), 0);
        ASSERT_EQ(dbx_int(env, "checkout", "dirty"), 5);
        /* goals: the tally, and at most three failing names */
        ASSERT_EQ(dbx_int(env, "goals", "pass"), 0);
        ASSERT_EQ(dbx_int(env, "goals", "partial"), 7);
        ASSERT_EQ(dbx_int(env, "goals", "fail"), 6);
        ASSERT_EQ(dbx_int(env, "goals", "unmeasured"), 16);
        ASSERT_STR_EQ(dbx_sec(env, "goals", "lookup"), "pass");
        ASSERT_EQ((long long)dbx_arr_len(env, "goals", "fails"), 3);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(json_get(json_get(env, "data"), "goals"), "fails"), 0)),
                      "G1 A fixture goal");
        /* card: the one unclaimed objective */
        ASSERT_STR_EQ(dbx_sec(env, "card", "name"), "objective-fixture");
        ASSERT_STR_EQ(dbx_sec(env, "card", "level"), "opus");
        ASSERT_STR_EQ(dbx_sec(env, "card", "outcome"), "A fixture outcome");
    }
    failures += dbx_check_throughput(env);
    /* The failure is newer than the last landing: next points at it. */
    ASSERT_STR_EQ(dbx_sec(env, "next", "command"), "z23 dev land status");
    json_free(env);
_test_next:;
    return failures;
}

/* All cards owned is a card (all_taken), never an unavailable section; and
 * with nothing urgent, the default next offers a card only when one is open. */
static int dbx_case_card_owned(char *out, size_t cap, struct json_value *env)
{
    int failures = 0;
    size_t n;
    g_mode = DBX_HEALTHY;
    g_land_clean = true;
    g_card_taken = true;
    n = dbx_run(out, cap, env);
    ASSERT(n > 0 && n <= DBX_CAP);
    ASSERT_STR_EQ(dbx_code(env, "card"), "");
    ASSERT_STR_EQ(dbx_sec(env, "card", "name"), "");
    {
        const struct json_value *all = json_get(json_get(json_get(env, "data"), "card"), "all_taken");
        ASSERT(all && all->type == JSON_BOOL && json_get_bool(all));
    }
    /* Nothing urgent and no open card: the default next offers none. */
    ASSERT_STR_EQ(dbx_sec(env, "next", "command"), "z23 dev agent start");
    ASSERT_STR_EQ(dbx_sec(env, "next", "why"),
                  "nothing urgent; orient and take the first free Now item");
    json_free(env);
    /* Nothing urgent and an open card: the default next offers it. */
    g_card_taken = false;
    n = dbx_run(out, cap, env);
    ASSERT(n > 0 && n <= DBX_CAP);
    ASSERT_STR_EQ(dbx_sec(env, "card", "name"), "objective-fixture");
    ASSERT_STR_EQ(dbx_sec(env, "next", "why"),
                  "nothing urgent; take the card or the first free Now item");
    json_free(env);
_test_next:;
    g_land_clean = false;
    g_card_taken = false;
    return failures;
}

/* A window with nothing to measure keeps its totals and omits the
 * durations, the wait, the resubmits and the top failure: an absent field
 * says "not measured", where a zero would read as a measurement. */
static int dbx_case_throughput_empty(char *out, size_t cap, struct json_value *env)
{
    int failures = 0;
    size_t n;
    const struct json_value *s;
    g_mode = DBX_HEALTHY;
    g_stats_empty = true;
    n = dbx_run(out, cap, env);
    ASSERT(n > 0 && n <= DBX_CAP);
    ASSERT(json_get_bool(json_get(env, "ok")));
    ASSERT_STR_EQ(dbx_code(env, "throughput"), "");
    ASSERT_EQ(dbx_int(env, "throughput", "landed"), 0);
    ASSERT_EQ(dbx_int(env, "throughput", "fail_permille"), 0);
    ASSERT_EQ(dbx_int(env, "throughput", "target_permille"), 50);
    s = json_get(json_get(env, "data"), "throughput");
    ASSERT(json_get(s, "median_s") == NULL);
    ASSERT(json_get(s, "p90_s") == NULL);
    ASSERT(json_get(s, "wait_s") == NULL);
    ASSERT(json_get(s, "resubmits") == NULL);
    ASSERT(json_get(s, "top_failure") == NULL);
    json_free(env);
_test_next:;
    g_stats_empty = false;
    return failures;
}

int test_devagent_brief(void);
int test_devagent_brief(void)
{
    int failures = 0;
    static char out[16384];
    struct json_value env;

    zcl_devagent_brief_set_fetch(dbx_fetch);

    TEST("brief: registered with a 3072-byte response budget") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), DBX_PATH, NULL);
        ASSERT(spec != NULL);
        ASSERT(spec->handler != NULL);
        ASSERT(spec->budget_bytes == DBX_CAP);
        PASS();
    }

    TEST("brief: every section names the leaf it came from") {
        int bad = dbx_case_healthy(out, sizeof(out), &env);
        failures += bad;
        if (bad == 0)
            PASS();
    }

    TEST("brief: the worst case stays within 3072 bytes and shows its cuts") {
        g_mode = DBX_HUGE;
        size_t n = dbx_run(out, sizeof(out), &env);
        ASSERT(n > 0 && n <= DBX_CAP);
        ASSERT(json_get_bool(json_get(&env, "ok")));
        {
            const struct json_value *now =
                json_get(json_get(json_get(&env, "data"), "plan"), "now");
            const char *first = now ? json_get_str(json_at(now, 0)) : "";
            size_t len = first ? strlen(first) : 0;
            ASSERT(len >= 4 && strcmp(first + len - 3, "...") == 0);
            ASSERT(strchr(first, '"') == NULL && strchr(first, '\\') == NULL);
        }
        {
            /* The longest failure name is cut to its 24-byte cap, visibly. */
            const char *top = dbx_sec(&env, "throughput", "top_failure");
            ASSERT(strlen(top) == 24 && strcmp(top + 21, "...") == 0);
        }
        json_free(&env);
        PASS();
    }

    TEST("brief: every failing source is a typed unavailable, not an error") {
        static const char *const sec[] = {"checkout", "node", "land", "plan",
                                          "goals", "card", "agents", "deadlines",
                                          "throughput"};
        g_mode = DBX_FAIL;
        g_card_taken = false;
        size_t n = dbx_run(out, sizeof(out), &env);
        ASSERT(n > 0 && n <= DBX_CAP);
        ASSERT(json_get_bool(json_get(&env, "ok")));
        for (size_t i = 0; i < sizeof(sec) / sizeof(sec[0]); i++)
            ASSERT_STR_EQ(dbx_code(&env, sec[i]), "FIXTURE_DOWN");
        ASSERT_STR_EQ(dbx_sec(&env, "next", "command"), "z23 core status brief");
        json_free(&env);
        PASS();
    }

    TEST("brief: a source that answers without its fields is FIELDS_MISSING") {
        g_mode = DBX_EMPTY;
        g_card_taken = false;
        size_t n = dbx_run(out, sizeof(out), &env);
        ASSERT(n > 0 && n <= DBX_CAP);
        ASSERT_STR_EQ(dbx_code(&env, "checkout"), "FIELDS_MISSING");
        ASSERT_STR_EQ(dbx_code(&env, "node"), "FIELDS_MISSING");
        ASSERT_STR_EQ(dbx_code(&env, "land"), "FIELDS_MISSING");
        ASSERT_STR_EQ(dbx_code(&env, "plan"), "FIELDS_MISSING");
        ASSERT_STR_EQ(dbx_code(&env, "goals"), "FIELDS_MISSING");
        ASSERT_STR_EQ(dbx_code(&env, "card"), "FIELDS_MISSING");
        ASSERT_STR_EQ(dbx_code(&env, "throughput"), "FIELDS_MISSING");
        json_free(&env);
        PASS();
    }

    TEST("brief: every card owned is a card, not an unavailable section") {
        int bad = dbx_case_card_owned(out, sizeof(out), &env);
        failures += bad;
        if (bad == 0)
            PASS();
    }

    TEST("brief: an empty throughput window omits what it cannot measure") {
        int bad = dbx_case_throughput_empty(out, sizeof(out), &env);
        failures += bad;
        if (bad == 0)
            PASS();
    }

_test_next:;
    zcl_devagent_brief_set_fetch(NULL);
    if (failures == 0) printf("test_devagent_brief: all passed\n");
    else printf("test_devagent_brief: %d FAILED\n", failures);
    return failures;
}
