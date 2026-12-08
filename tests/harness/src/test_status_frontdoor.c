/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_status_frontdoor — Program O2 proof.
 *
 * The old `z23 status` front door made TWELVE sequential RPC calls, some
 * of which recomputed H* under progress_store_tx_lock — so a `status` issued
 * while the reducer owned that lock queued behind the fold and the whole
 * observability front door went dark exactly when the node was busiest.
 *
 * The rewrite composes the body from lock-free / trylock-guarded in-process
 * snapshot sources (status_frontdoor_dump_state_json). This test PROVES the
 * composition never blocks behind progress_store_tx_lock: a writer thread grabs
 * that lock and holds it, and on the main thread we call the composition and
 * assert it RETURNS — fully populated, with labeled-stale fields — while the
 * writer still holds the lock, in a small fraction of the writer's hold time. A
 * regression that reintroduced a blocking read would instead complete only when
 * the writer's ceiling released, tripping the latency bound below (it cannot
 * hang forever: the holder auto-releases at its ceiling). */

#include "test/windows_compat.h"
#include "controllers/status_frontdoor.h"
#include "controllers/status_native_helpers.h"
#include "jobs/reducer_frontier.h"
#include "services/https_deferred_start.h"
#include "storage/progress_store.h"

#include "json/json.h"
#include "platform/time_compat.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Writer contention parameters. The holder keeps progress_store_tx_lock for up
 * to HOLD_CEILING_US unless released sooner; the composition must complete in
 * well under that (COMPLETE_BOUND_US) to prove it never waited for the lock. */
#define HOLD_CEILING_US   4000000  /* 4 s hard ceiling — no infinite hang */
#define COMPLETE_BOUND_US 1000000  /* 1 s: >> real (µs) cost, << the 4 s hold */
#define ACQUIRE_WAIT_US   30000000  /* wait up to 30 s for the writer to acquire; bounds a hang */

struct hold_ctx {
    _Atomic bool acquired;
    _Atomic bool release;
};

static void tiny_sleep_us(int64_t us)
{
    struct timespec ts = { .tv_sec = us / 1000000,
                           .tv_nsec = (us % 1000000) * 1000 };
    nanosleep(&ts, NULL);
}

static void *lock_holder_main(void *arg)
{
    struct hold_ctx *c = arg;
    progress_store_tx_lock();
    atomic_store(&c->acquired, true);
    int64_t start = platform_time_monotonic_us();
    /* Hold until the main thread releases us OR the safety ceiling elapses, so
     * a genuine regression fails loudly on the latency bound rather than
     * deadlocking the whole test group forever. */
    while (!atomic_load(&c->release) &&
           platform_time_monotonic_us() - start < HOLD_CEILING_US)
        tiny_sleep_us(1000);
    progress_store_tx_unlock();
    return NULL;
}

static int check_body_blockers_shape(const struct json_value *body,
                                     const char *ctx)
{
    int fails = 0;
#define REQ(cond, what)                                                    \
    do {                                                                   \
        if (!(cond)) {                                                      \
            printf("  FAIL [%s]: missing/invalid %s\n", ctx, what);        \
            fails++;                                                        \
        }                                                                  \
    } while (0)

    const struct json_value *blockers = json_get(body, "blockers");
    REQ(blockers && blockers->type == JSON_OBJ, "blockers");
    const struct json_value *active = json_get(body, "active_blocker_count");
    REQ(active && active->type == JSON_INT, "active_blocker_count");
    const struct json_value *core_bl = json_get(body, "core_blocker_count");
    REQ(core_bl && core_bl->type == JSON_INT, "core_blocker_count");
    const struct json_value *opt_bl =
        json_get(body, "optional_service_blocker_count");
    REQ(opt_bl && opt_bl->type == JSON_INT, "optional_service_blocker_count");
    const struct json_value *core_ok = json_get(body, "core_chain_healthy");
    REQ(core_ok && core_ok->type == JSON_BOOL, "core_chain_healthy");
#undef REQ
    return fails;
}

/* Assert the composed body carries the load-bearing labeled members. Returns
 * the number of failed checks. */
static int check_body_shape(const struct json_value *body, const char *ctx)
{
    int fails = 0;
#define REQ(cond, what)                                                    \
    do {                                                                   \
        if (!(cond)) {                                                      \
            printf("  FAIL [%s]: missing/invalid %s\n", ctx, what);        \
            fails++;                                                        \
        }                                                                  \
    } while (0)

    const struct json_value *height = json_get(body, "height");
    REQ(height && height->type == JSON_INT, "height");
    const struct json_value *tip = json_get(body, "provable_tip");
    REQ(tip && tip->type == JSON_INT, "provable_tip");
    const struct json_value *pub = json_get(body, "provable_tip_published");
    REQ(pub && pub->type == JSON_BOOL, "provable_tip_published");
    const struct json_value *floor = json_get(body, "reducer_floor");
    REQ(floor && floor->type == JSON_INT, "reducer_floor");

    const struct json_value *conn = json_get(body, "connections");
    REQ(conn && conn->type == JSON_OBJ, "connections");
    if (conn && conn->type == JSON_OBJ) {
        const struct json_value *stale = json_get(conn, "stale");
        REQ(stale && stale->type == JSON_BOOL, "connections.stale");
        const struct json_value *reason = json_get(conn, "warning_reason");
        REQ(reason && reason->type == JSON_STR, "connections.warning_reason");
    }

    fails += check_body_blockers_shape(body, ctx);

    const struct json_value *degraded = json_get(body, "degraded");
    REQ(degraded && degraded->type == JSON_ARR, "degraded[]");
    const struct json_value *fresh = json_get(body, "all_members_fresh");
    REQ(fresh && fresh->type == JSON_BOOL, "all_members_fresh");
#undef REQ
    return fails;
}

static int test_basic_shape(void)
{
    int failures = 0;
    printf("status_frontdoor: composes a labeled body... ");
    struct json_value body;
    json_init(&body);
    bool ok = status_frontdoor_dump_state_json(&body, NULL);
    if (!ok) {
        printf("FAIL (dump returned false)\n");
        json_free(&body);
        return 1;
    }
    failures += check_body_shape(&body, "basic");
    json_free(&body);
    if (failures == 0)
        printf("OK\n");
    return failures;
}

/* Test seam state for the Explorer running probe: the member must be
 * provable in BOTH listener states without binding a socket. */
static bool fd_explorer_running;
static bool fd_explorer_probe(void)
{
    return fd_explorer_running;
}

/* The Explorer URL member is live-gated: it carries the announced URL only
 * while the HTTPS listener actually runs, and is absent the moment it does
 * not — a stopped Explorer must never leave a stale URL in the body. */
static int test_explorer_url_member(void)
{
    int failures = 0;
    printf("status_frontdoor: explorer_url only while the listener runs... ");

    https_explorer_set_running_probe_for_testing(fd_explorer_probe);
    https_explorer_clear_ready();
    https_explorer_announce_ready("node.example", NULL, 18443);

    fd_explorer_running = true;
    struct json_value body;
    json_init(&body);
    bool ok = status_frontdoor_dump_state_json(&body, NULL);
    const struct json_value *url = ok ? json_get(&body, "explorer_url") : NULL;
    if (!ok || !url || url->type != JSON_STR ||
        strcmp(json_get_str(url), "https://node.example:18443/explorer") != 0) {
        printf("FAIL (running: explorer_url is %s)\n",
               url ? json_get_str(url) : "missing");
        failures++;
    }
    json_free(&body);

    fd_explorer_running = false;
    json_init(&body);
    ok = status_frontdoor_dump_state_json(&body, NULL);
    url = ok ? json_get(&body, "explorer_url") : NULL;
    if (!ok || url != NULL) {
        printf("FAIL (stopped: explorer_url is %s)\n",
               url ? json_get_str(url) : "unexpectedly present");
        failures++;
    }
    json_free(&body);

    /* Leave the process clean for every group that runs after this one. */
    https_explorer_set_running_probe_for_testing(NULL);
    https_explorer_clear_ready();

    if (failures == 0)
        printf("OK\n");
    return failures;
}

static int test_completes_under_held_lock(void)
{
    int failures = 0;
    printf("status_frontdoor: composes while a writer holds "
           "progress_store_tx_lock... ");

    /* Warm the self-anchor / floor cache OUTSIDE the timed section, exactly as
     * production does at boot, so the timed composition is the steady-state
     * lock-free read path (the first call does a one-shot datadir probe, never
     * the progress lock). */
    (void)reducer_frontier_floor();

    struct hold_ctx ctx = { 0 };
    pthread_t th;
    if (pthread_create(&th, NULL, lock_holder_main, &ctx) != 0) {
        printf("FAIL (pthread_create)\n");
        return 1;
    }

    /* Wait until the writer actually owns the lock. */
    int64_t waited = 0;
    while (!atomic_load(&ctx.acquired) && waited < ACQUIRE_WAIT_US) {
        tiny_sleep_us(1000);
        waited += 1000;
    }
    if (!atomic_load(&ctx.acquired)) {
        printf("FAIL (writer never acquired the lock)\n");
        atomic_store(&ctx.release, true);
        pthread_join(th, NULL);
        return 1;
    }

    struct json_value body;
    json_init(&body);
    int64_t t0 = platform_time_monotonic_us();
    bool ok = status_frontdoor_dump_state_json(&body, NULL);
    int64_t elapsed = platform_time_monotonic_us() - t0;

    /* The decisive assertions: the composition returned while the writer STILL
     * holds the lock (release is still false), and it did so far faster than
     * the writer's hold ceiling — it never waited for the lock. */
    bool still_held = !atomic_load(&ctx.release);
    if (!ok) { printf("FAIL (dump returned false under load)\n"); failures++; }
    if (!still_held) {
        printf("FAIL (writer released before the call returned — "
               "cannot attribute non-blocking)\n");
        failures++;
    }
    if (elapsed >= COMPLETE_BOUND_US) {
        printf("FAIL (composition took %lldus >= %dus bound — it blocked "
               "behind the held lock)\n",
               (long long)elapsed, COMPLETE_BOUND_US);
        failures++;
    }
    failures += check_body_shape(&body, "under-load");

    atomic_store(&ctx.release, true);
    pthread_join(th, NULL);
    json_free(&body);
    if (failures == 0)
        printf("OK (%lldus under a held writer lock)\n", (long long)elapsed);
    return failures;
}

static int test_peer_survey_counts_sync_states_as_ready(void)
{
    static const char *const operational[] = {
        "handshake_complete", "active", "syncing_headers",
        "syncing_blocks", "snapshot_serving", "snapshot_receiving",
    };
    static const char *const terminal[] = {
        "connected", "stale", "disconnecting", "banned",
    };
    struct json_value peers = {0};
    struct peer_survey survey;

    printf("status_frontdoor: peer survey keeps sync states relay-ready... ");
    json_set_array(&peers);
    for (size_t i = 0; i < sizeof(operational) / sizeof(operational[0]); i++) {
        struct json_value peer = {0};
        json_set_object(&peer);
        json_push_kv_str(&peer, "state", operational[i]);
        json_push_back(&peers, &peer);
        json_free(&peer);
    }
    for (size_t i = 0; i < sizeof(terminal) / sizeof(terminal[0]); i++) {
        struct json_value peer = {0};
        json_set_object(&peer);
        json_push_kv_str(&peer, "state", terminal[i]);
        json_push_back(&peers, &peer);
        json_free(&peer);
    }

    status_peer_survey(&peers, &survey);
    json_free(&peers);
    if (!survey.ready_known || survey.ready != 6) {
        printf("FAIL (ready_known=%d ready=%d want=6)\n",
               survey.ready_known, survey.ready);
        return 1;
    }
    printf("OK\n");
    return 0;
}

static int test_peer_survey_heights(void)
{
    static const struct {
        const char *json;
        bool known;
        int height;
    } cases[] = {
        {"[{\"startingheight\":3318238,\"best_height\":3318273}]", true, 3318273},
        {"[{\"startingheight\":100,\"best_height\":90},{\"best_height\":110}]", true, 110},
        {"[{\"startingheight\":100},{\"best_height\":-1}]", true, 100},
        {"[{\"startingheight\":\"999\",\"best_height\":2147483648}]", false, 0},
        {"[{\"startingheight\":-1,\"best_height\":null}]", false, 0},
        {"[{\"startingheight\":1,\"best_height\":2147483647}]", true, 2147483647},
    };
    printf("status_frontdoor: peer survey reports valid highest height... ");
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct json_value peers = {0};
        struct peer_survey survey;
        if (!status_parse_json(&peers, cases[i].json)) return 1;
        status_peer_survey(&peers, &survey);
        json_free(&peers);
        if (survey.max_height_known != cases[i].known ||
            (cases[i].known && survey.max_height != cases[i].height)) {
            printf("FAIL (case %zu)\n", i);
            return 1;
        }
    }
    printf("OK\n");
    return 0;
}

static bool frontdoor_push_blocker(struct json_value *arr, const char *id,
                                   const char *cls, bool capability_only,
                                   int64_t age_us)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "id", id) &&
              json_push_kv_str(&row, "class", cls) &&
              json_push_kv_int(&row, "age_us", age_us) &&
              json_push_kv_bool(&row, "capability_only", capability_only) &&
              json_push_back(arr, &row);
    json_free(&row);
    return ok;
}

/* A capability-only blocker is listed but is never named the dominant one
 * ahead of a DEPENDENCY or TRANSIENT blocker, however old it is. */
static int test_dominant_blocker_skips_capability_only(void)
{
    printf("status_frontdoor: dominant blocker ignores capability-only... ");
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    bool ok = frontdoor_push_blocker(&rows, "shielded_spend_unavailable",
                                     "permanent", true, 9000000) &&
              frontdoor_push_blocker(&rows, "sync.peer_wait", "transient",
                                     false, 10);
    const struct json_value *dominant = status_dominant_blocker(&rows);
    ok = ok && dominant &&
         strcmp(json_get_str(json_get(dominant, "id")), "sync.peer_wait") == 0;
    json_free(&rows);
    json_init(&rows);
    json_set_array(&rows);
    ok = ok && frontdoor_push_blocker(&rows, "shielded_spend_unavailable",
                                      "permanent", true, 9000000);
    dominant = status_dominant_blocker(&rows);
    ok = ok && dominant &&
         strcmp(json_get_str(json_get(dominant, "id")),
                "shielded_spend_unavailable") == 0;
    json_free(&rows);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok ? 0 : 1;
}

long zcl_status_test_front_door_deadline_ms(void);

static int test_status_deadline_decimal(void)
{
    static const struct { const char *text; long want; } cases[] = {
        {"abc", 250}, {"5junk", 250}, {"+50", 250}, {" 50", 250},
        {"99999999999999999999999", 250}, {"", 250}, {"-50", 250},
        {"9", 250}, {"60001", 250}, {"10", 10}, {"50", 50},
        {"60000", 60000}, {"050", 50}, {"50 ", 250}
    };
    const char *old = getenv("ZCL_STATUS_DEADLINE_MS");
    char saved[8192];
    if (old && strlen(old) >= sizeof(saved)) return 1;
    if (old) strcpy(saved, old);
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (setenv("ZCL_STATUS_DEADLINE_MS", cases[i].text, 1) != 0 ||
            zcl_status_test_front_door_deadline_ms() != cases[i].want)
            failures++;
    }
    int restored = old ? setenv("ZCL_STATUS_DEADLINE_MS", saved, 1)
                       : unsetenv("ZCL_STATUS_DEADLINE_MS");
    if (restored != 0) failures++;
    printf("status_frontdoor: strict decimal deadline... %s\n",
           failures ? "FAIL" : "OK");
    return failures;
}

static int test_status_helper_object_keys(void)
{
    struct json_value a = {0}, b = {0};
    int failures = 0;
    if (!status_parse_json(&a, "{\"a\":[1]}") ||
        !status_parse_json(&b, "{\"b\":[1]}"))
        failures++;
    else if (status_json_equal(&a, &b))
        failures++;
    json_free(&a);
    json_free(&b);
    return failures;
}

static int test_status_helper_bounds(void);
static int test_status_helper_bounds(void)
{
    struct json_value a = {0}, b = {0};
    int failures = 0;
    if (status_parse_json(NULL, "{}") ||
        status_parse_rpc_json(NULL, "{}", JSON_OBJ))
        failures++;
    if (!status_parse_json(&a, "[1,{\"peers\":[true,null,\"tor\"]}]") ||
        !status_parse_json(&b, "[1,{\"peers\":[true,null,\"tor\"]}]"))
        failures++;
    else if (!status_json_equal(&a, &b))
        failures++;
    /* Borrow the parsed children without optional array key storage. */
    struct json_value borrowed = a;
    borrowed.keys = NULL;
    if (!status_json_equal(&borrowed, &b) ||
        !status_json_equal(&b, &borrowed))
        failures++;
    json_free(&b);
    if (!status_parse_json(&b, "[1,{\"peers\":[false,null,\"tor\"]}]"))
        failures++;
    else if (status_json_equal(&a, &b))
        failures++;
    json_free(&a);
    json_free(&b);
    failures += test_status_helper_object_keys();
    printf("status_frontdoor: helper bounds... %s\n", failures ? "FAIL" : "OK");
    return failures;
}

static bool frontdoor_push_owned_blocker(struct json_value *arr, const char *id,
                                         const char *owner, const char *cls,
                                         bool capability_only, int64_t age_us)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "id", id) &&
              json_push_kv_str(&row, "owner", owner) &&
              json_push_kv_str(&row, "class", cls) &&
              json_push_kv_int(&row, "age_us", age_us) &&
              json_push_kv_bool(&row, "capability_only", capability_only) &&
              json_push_back(arr, &row);
    json_free(&row);
    return ok;
}

static int test_optional_service_blocker_separation(void)
{
    printf("status_frontdoor: separates optional-service blockers from core... ");
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    bool ok = frontdoor_push_owned_blocker(
                  &rows, "zcode_dht.own_delegation_expired", "zcode_dht",
                  "dependency", false, 9000000) &&
              frontdoor_push_owned_blocker(
                  &rows, "op_return_index.partial_coverage", "op_return_index",
                  "dependency", false, 8000000) &&
              frontdoor_push_owned_blocker(
                  &rows, "bundle_exporter.degraded", "bundle_exporter",
                  "dependency", false, 7000000) &&
              frontdoor_push_owned_blocker(
                  &rows, "bg_validation.full_history_unproven", "bg_validation",
                  "dependency", false, 6000000);
    int64_t core_n = -1, opt_n = -1;
    status_blocker_partition_counts(&rows, &core_n, &opt_n);
    ok = ok && core_n == 0 && opt_n == 4 &&
         status_dominant_blocker(&rows) != NULL &&
         status_dominant_core_blocker(&rows) == NULL;

    ok = ok && frontdoor_push_owned_blocker(
                   &rows, "sync.peer_wait", "sync", "transient", false, 50);
    status_blocker_partition_counts(&rows, &core_n, &opt_n);
    const struct json_value *core_dom = status_dominant_core_blocker(&rows);
    ok = ok && core_n == 1 && opt_n == 4 && core_dom != NULL &&
         strcmp(json_get_str(json_get(core_dom, "id")), "sync.peer_wait") == 0;

    json_free(&rows);
    printf(ok ? "OK\n" : "FAIL\n");
    return ok ? 0 : 1;
}

int test_status_frontdoor(void);
int test_status_frontdoor(void)
{
    printf("\n=== status_frontdoor (Program O2 single-round-trip status) ===\n");
    int failures = 0;
    failures += test_status_helper_bounds();
    failures += test_status_deadline_decimal();
    failures += test_basic_shape();
    failures += test_explorer_url_member();
    failures += test_completes_under_held_lock();
    failures += test_peer_survey_counts_sync_states_as_ready();
    failures += test_peer_survey_heights();
    failures += test_dominant_blocker_skips_capability_only();
    failures += test_optional_service_blocker_separation();
    return failures;
}
