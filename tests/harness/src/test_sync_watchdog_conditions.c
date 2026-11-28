/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "conditions/download_queue_starved.h"
#include "conditions/header_stall_at_height.h"
#include "conditions/local_header_refill_needed.h"
#include "conditions/sync_state_stuck.h"
#include "framework/condition.h"
#include "json/json.h"
#include "jobs/reducer_frontier.h"
#include "net/download.h"
#include "net/protocol.h"
#include "net/tip_watchdog.h"
#include "platform/clock.h"
#include "services/sync_monitor.h"
#include "util/blocker.h"
#include "validation/chainstate.h"

#include <stdatomic.h>
#include <string.h>

#define SYNC_WATCHDOG_CHECK(name, expr) do { \
    printf("sync_watchdog_conditions: %s... ", (name)); \
    if (expr) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

struct fake_clock {
    _Atomic int64_t wall_ms;
};

static int64_t fake_now_mono(void *self)
{
    (void)self;
    return 1;
}

static int64_t fake_now_wall(void *self)
{
    struct fake_clock *c = (struct fake_clock *)self;
    return atomic_load(&c->wall_ms);
}

static void fake_clock_install(struct fake_clock *c, int64_t unix_s)
{
    atomic_store(&c->wall_ms, unix_s * 1000);
    static clock_iface_t iface;
    iface.now_monotonic_ns = fake_now_mono;
    iface.now_wall_ms = fake_now_wall;
    iface.self = c;
    clock_set_default(&iface);
}

static void fake_clock_set(struct fake_clock *c, int64_t unix_s)
{
    atomic_store(&c->wall_ms, unix_s * 1000);
}

static void reset_sync_watchdog(struct connman *cm,
                                struct download_manager *dm,
                                struct main_state *ms)
{
    condition_engine_reset_for_testing();
    /* download_queue_starved now reads the global typed-blocker registry
     * (permanent_fold_blocker_active()); reset it too so a PERMANENT blocker
     * left behind by an unrelated test group elsewhere in this process can
     * never leak into (or out of) these tests. */
    blocker_reset_for_testing();
    header_stall_at_height_test_reset();
    sync_state_stuck_test_reset();
    download_queue_starved_test_reset();
    local_header_refill_needed_test_reset();
    memset(cm, 0, sizeof(*cm));
    memset(dm, 0, sizeof(*dm));
    zcl_mutex_init(&cm->manager.cs_nodes);
    zcl_mutex_init(&dm->cs);
    /* main_state_init sets up cs_main (locked by active_chain_move_window_tip
     * and the IBD latch) and the chain. A zero-filled mutex is not valid on
     * Darwin or Windows, so never memset the state. */
    main_state_init(ms);
    sync_monitor_init();
    sync_monitor_set_context(cm, dm, ms);
    condition_engine_set_main_state(ms);
}

static void cleanup_sync_watchdog(void)
{
    condition_engine_reset_for_testing();
    blocker_reset_for_testing();
    sync_monitor_set_context(NULL, NULL, NULL);
    clock_reset_default();
}

static struct block_index *insert_watchdog_block(struct main_state *ms,
                                                 struct uint256 *hash,
                                                 uint8_t salt,
                                                 int height,
                                                 struct block_index *prev,
                                                 unsigned status)
{
    memset(hash, 0, sizeof(*hash));
    hash->data[0] = salt;
    hash->data[1] = (uint8_t)(height & 0xff);
    hash->data[2] = (uint8_t)((height >> 8) & 0xff);
    struct block_index *bi =
        chainstate_insert_block_index((struct chainstate *)ms, hash);
    if (!bi)
        return NULL;
    bi->nHeight = height;
    bi->pprev = prev;
    bi->nStatus = status;
    bi->nTx = (status & BLOCK_HAVE_DATA) ? 1 : 0;
    bi->nChainTx = prev ? prev->nChainTx + bi->nTx : bi->nTx;
    return bi;
}

static const struct json_value *sync_watchdog_condition_json(
    const struct json_value *conditions,
    const char *name)
{
    if (!conditions || !name)
        return NULL;
    for (size_t i = 0; i < json_size(conditions); i++) {
        const struct json_value *cond = json_at(conditions, i);
        const struct json_value *n = cond ? json_get(cond, "name") : NULL;
        if (n && strcmp(json_get_str(n), name) == 0)
            return cond;
    }
    return NULL;
}

static bool sync_watchdog_dump_exposes_tip_fields(const struct json_value *state)
{
    bool ok = json_get(state, "last_block_connected_height") != NULL;
    ok = ok && json_get(state, "last_block_connected_time") != NULL;
    ok = ok && json_get(state, "tip_advance_age_seconds") != NULL;
    ok = ok && json_get(state, "download_queued") != NULL;
    ok = ok && json_get(state, "download_in_flight") != NULL;
    ok = ok && json_get(state, "download_timed_out") != NULL;
    return ok;
}

static bool sync_watchdog_starved_refill_progress_ok(
    const struct json_value *detail)
{
    bool ok = detail != NULL;
    ok = ok && strcmp(json_get_str(json_get(detail, "sync_state")),
                      "blocks_download") == 0;
    ok = ok && json_get_int(json_get(detail, "peer_count")) == 1;
    ok = ok && json_get_int(json_get(detail, "detect_age_s")) == 121;
    ok = ok && json_get_int(json_get(
        detail, "requested_at_detect")) == 0;
    ok = ok && json_get_int(json_get(detail, "current_requested")) == 0;
    ok = ok && json_get_int(json_get(detail, "current_queued")) == 1;
    ok = ok && json_get_bool(json_get(detail, "pending_download_work"));
    return ok;
}

static bool sync_watchdog_starved_refill_witness_ok(
    const struct json_value *detail)
{
    bool ok = json_get_int(json_get(
        detail, "last_witness_requested")) == 0;
    ok = ok && !json_get_bool(json_get(
        detail, "witness_request_counter_advanced"));
    ok = ok && !json_get_bool(json_get(
        detail, "witness_download_work_drained"));
    ok = ok && json_get(detail, "last_assign_result") != NULL;
    ok = ok && json_get(detail, "remedy_contract") != NULL;
    return ok;
}

static bool sync_watchdog_permanent_blocker_active_ok(
    const struct json_value *detail)
{
    bool ok = detail != NULL;
    ok = ok && json_get_bool(json_get(detail, "permanent_blocker_active"));
    ok = ok && strcmp(json_get_str(json_get(
                          detail, "permanent_blocker_id")),
                      "utxo_apply.fold_hole") == 0;
    return ok;
}

static bool sync_watchdog_permanent_blocker_deferred_ok(const char *deferred)
{
    return deferred &&
           strstr(deferred, "permanent fold blocker") &&
           strstr(deferred, "utxo_apply.fold_hole");
}

static bool sync_watchdog_starved_cap_snapshot_reached(
    const struct condition_runtime_snapshot *snap)
{
    bool ok = snap->max_attempts == 5;
    ok = ok && snap->attempts == 5;
    ok = ok && snap->last_outcome == COND_REMEDY_UNWITNESSED;
    ok = ok && snap->operator_needed_emitted;
    return ok;
}

static bool sync_watchdog_refill_rotated_all_peers(const struct p2p_node *p1,
                                                   const struct p2p_node *p2,
                                                   const struct p2p_node *p3)
{
    bool ok = p1->state == PEER_SYNCING_HEADERS;
    ok = ok && p2->state == PEER_SYNCING_HEADERS;
    ok = ok && p3->state == PEER_SYNCING_HEADERS;
    ok = ok && p1->last_getheaders_time == 0;
    return ok;
}

static bool sync_watchdog_refill_rotation_detail_ok(
    const struct json_value *detail)
{
    bool ok = detail != NULL;
    ok = ok && strcmp(json_get_str(json_get(detail, "sync_state")),
                      "headers_download") == 0;
    ok = ok && json_get_int(json_get(
        detail, "tip_height_at_detect")) == 10;
    ok = ok && json_get_int(json_get(detail, "missing_height")) == 11;
    ok = ok && json_get_int(json_get(detail, "peer_max_at_detect")) == 20;
    ok = ok && json_get_bool(json_get(
        detail, "local_recovery_active"));
    ok = ok && json_get_int(json_get(
        detail, "local_recovery_missing_height")) == 11;
    ok = ok && json_get_int(json_get(detail, "retry_count")) == 1;
    ok = ok && json_get_int(json_get(
        detail, "distinct_peer_count")) == 3;
    ok = ok && strcmp(json_get_str(json_get(
        detail, "local_recovery_mode")), "next-child-missing") == 0;
    ok = ok && json_get(detail, "remedy_contract") != NULL;
    return ok;
}

static bool sync_watchdog_fork_body_queued(const struct download_manager *dm,
                                           const struct block_index *fork_tip,
                                           const struct main_state *ms)
{
    return local_header_refill_needed_test_remedy_calls() == 1 &&
        sync_get_state() == SYNC_BLOCKS_DOWNLOAD &&
        dm->queue_len == 2 &&
        dm->queue_heights && dm->queue_heights[0] == 10 &&
        dm->queue_heights[1] == 11 && dm->queue &&
        uint256_eq(&dm->queue[0], fork_tip->phashBlock) &&
        uint256_eq(&dm->queue[1], ms->pindex_best_header->phashBlock);
}

static int sync_watchdog_case_hstar_backpressure(void)
{
    int failures = 0;
    {
        /* C3: verified reducer progress must reach the network backpressure
         * clock even without a legacy block-connected event. Queue pressure
         * and controlled time are inputs; never force the sync FSM. */
        struct fake_clock clock;
        fake_clock_install(&clock, 9000);
        reducer_frontier_provable_tip_reset();
        sync_monitor_init();
        tip_watchdog_test_reset();
        tip_watchdog_test_set_now_ns(1000000000LL);
        tip_watchdog_init();
        reducer_frontier_provable_tip_set(100);
        (void)sync_monitor_tip_advance_age();
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_set_now_ns(62000000000LL);
        reducer_frontier_provable_tip_set(101);
        (void)sync_monitor_tip_advance_age();
        SYNC_WATCHDOG_CHECK(
            "verified Hstar advance prevents false body backpressure",
            !tip_watchdog_tick());

        /* Controls: observing an unchanged frontier or a rewind must not
         * manufacture forward progress to suppress genuine backpressure. */
        tip_watchdog_test_reset();
        tip_watchdog_test_set_now_ns(1000000000LL);
        tip_watchdog_init();
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_set_now_ns(62000000000LL);
        (void)sync_monitor_tip_advance_age();
        SYNC_WATCHDOG_CHECK("unchanged Hstar retains stall protection",
                            tip_watchdog_tick());
        tip_watchdog_test_reset();
        tip_watchdog_test_set_now_ns(1000000000LL);
        tip_watchdog_init();
        tip_watchdog_test_set_queue_bytes(DOWNLOAD_QUEUE_HIGH_WATER + 1);
        tip_watchdog_test_set_now_ns(62000000000LL);
        reducer_frontier_provable_tip_set(99);
        (void)sync_monitor_tip_advance_age();
        SYNC_WATCHDOG_CHECK("rewind does not count as forward body progress",
                            tip_watchdog_tick());
        tip_watchdog_test_reset();
        cleanup_sync_watchdog();
        reducer_frontier_provable_tip_reset();
    }
    return failures;
}

static int sync_watchdog_case_monitor_dump(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 6000);
        reducer_frontier_provable_tip_reset();
        sync_monitor_init();

        struct json_value state;
        json_init(&state);
        bool ok = sync_monitor_dump_state_json(&state, NULL);
        ok = ok && sync_watchdog_dump_exposes_tip_fields(&state);
        ok = ok && json_get_int(json_get(
            &state, "last_block_connected_height")) == -1;
        ok = ok && json_get_int(json_get(
            &state, "last_block_connected_time")) == 0;
        ok = ok && json_get_int(json_get(
            &state, "tip_advance_age_seconds")) == -1;
        json_free(&state);

        sync_monitor_on_block_connected(42);
        fake_clock_set(&clock, 6015);
        json_init(&state);
        ok = ok && sync_monitor_dump_state_json(&state, NULL);
        ok = ok && json_get_int(json_get(
            &state, "last_block_connected_height")) == 42;
        ok = ok && json_get_int(json_get(
            &state, "last_block_connected_time")) == 6000;
        ok = ok && json_get_int(json_get(
            &state, "tip_advance_age_seconds")) == 15;
        json_free(&state);

        SYNC_WATCHDOG_CHECK("sync monitor dump exposes tip advance input",
                            ok);
        cleanup_sync_watchdog();
        reducer_frontier_provable_tip_reset();
    }
    return failures;
}

static int sync_watchdog_case_reducer_progress(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 7000);
        reducer_frontier_provable_tip_reset();
        sync_monitor_init();

        reducer_frontier_provable_tip_set(100);
        bool ok = sync_monitor_tip_advance_age() == 0;

        fake_clock_set(&clock, 7008);
        ok = ok && sync_monitor_tip_advance_age() == 8;

        reducer_frontier_provable_tip_set(101);
        ok = ok && sync_monitor_tip_advance_age() == 0;

        /* P2P intake cannot replace the reducer-owned progress witness after
         * H* is published. */
        sync_monitor_on_block_connected(500);
        fake_clock_set(&clock, 7013);

        struct json_value state;
        json_init(&state);
        ok = ok && sync_monitor_dump_state_json(&state, NULL);
        ok = ok && json_get_int(json_get(
            &state, "last_block_connected_height")) == 101;
        ok = ok && json_get_int(json_get(
            &state, "last_block_connected_time")) == 7008;
        ok = ok && json_get_int(json_get(
            &state, "tip_advance_age_seconds")) == 5;
        json_free(&state);

        /* A verified rewind is reducer activity and starts a fresh stall
         * interval while the replacement branch advances. */
        reducer_frontier_provable_tip_set(99);
        ok = ok && sync_monitor_tip_advance_age() == 0;

        SYNC_WATCHDOG_CHECK(
            "sync monitor follows authoritative reducer progress", ok);
        cleanup_sync_watchdog();
        reducer_frontier_provable_tip_reset();
    }
    return failures;
}

static int sync_watchdog_case_header_stall(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 1000);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        bool ok = true;
        register_header_stall_at_height();

        struct block_index header = {0};
        header.nHeight = 2000;
        ms.pindex_best_header = &header;
        struct p2p_node peer = {0};
        peer.id = 1;
        peer.starting_height = 2600;
        peer.state = PEER_ACTIVE;
        peer.services = NODE_NETWORK;
        peer.last_getheaders_time = 999;
        peer.getheaders_stale_count = 3;
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "test");

        condition_engine_tick();
        fake_clock_set(&clock, 1301);
        condition_engine_tick();
        ok = ok && header_stall_at_height_test_remedy_calls() == 1;
        ok = ok && peer.last_getheaders_time == 0;
        ok = ok && peer.getheaders_stale_count == 0;
        header.nHeight = 2001;
        fake_clock_set(&clock, 1302);
        condition_engine_tick();
        ok = ok && condition_engine_get_active_count() == 0;
        SYNC_WATCHDOG_CHECK("header stall kicks header fetch", ok);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_sync_state_stuck(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 2000);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        bool ok = true;
        register_sync_state_stuck();
        /* Honest witness (Law 7) requires the tip to ACTUALLY advance, not
         * just the FSM to flip. Stand the tip at height 100 before detect. */
        struct block_index tip = {0};
        tip.nHeight = 100;
        ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
        sync_set_state(SYNC_FINDING_PEERS, "test");
        sync_state_test_set_entered_unix(2000);
        fake_clock_set(&clock, 2601);

        condition_engine_tick();
        ok = ok && sync_state_stuck_test_remedy_calls() == 1;
        ok = ok && sync_get_state() == SYNC_HEADERS_DOWNLOAD;
        /* The kicked FSM made real forward progress: the tip advanced. Only
         * then may the witness honestly deactivate the condition. */
        struct block_index next = {0};
        next.nHeight = 101;
        ok = ok && active_chain_move_window_tip(&ms.chain_active, &next);
        condition_engine_tick();
        ok = ok && condition_engine_get_active_count() == 0;
        SYNC_WATCHDOG_CHECK("sync state stuck kicks FSM", ok);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_empty_window(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 3000);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");
        condition_engine_tick();
        fake_clock_set(&clock, 3121);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 0;
        ok = ok && condition_engine_get_active_count() == 0;
        SYNC_WATCHDOG_CHECK(
            "download queue starved ignores empty drained window", ok);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_refill_detail(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 3200);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 qh = {0};
        qh.data[0] = 0xd0;
        int32_t qheight = 77;
        ok = ok && dl_queue_blocks(&dm, &qh, &qheight, 1) == 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");
        condition_engine_tick();
        fake_clock_set(&clock, 3321);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 1;
        struct json_value dump;
        json_init(&dump);
        json_set_object(&dump);
        ok = ok && condition_engine_dump_state_json(&dump, NULL);
        const struct json_value *conditions = json_get(&dump, "conditions");
        const struct json_value *cond = sync_watchdog_condition_json(
            conditions, "download_queue_starved");
        const struct json_value *detail = cond ? json_get(cond, "detail")
                                               : NULL;
        ok = ok && sync_watchdog_starved_refill_progress_ok(detail);
        ok = ok && sync_watchdog_starved_refill_witness_ok(detail);
        json_free(&dump);
        SYNC_WATCHDOG_CHECK(
            "download queue starved kicks refill with detail json", ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_ignores_capability_blocker(void)
{
    int failures = 0;
    {
        /* A capability-only PERMANENT blocker (no shielded proving
         * parameters) does not hold H*: a genuinely starved queue still
         * starts an episode and kicks its refill. */
        struct fake_clock clock;
        fake_clock_install(&clock, 3200);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 qh = {0};
        qh.data[0] = 0xd5;
        int32_t qheight = 78;
        ok = ok && dl_queue_blocks(&dm, &qh, &qheight, 1) == 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        struct blocker_record rec;
        ok = ok && blocker_init(&rec, "shielded_spend_unavailable",
                                "crypto.params", BLOCKER_PERMANENT, "fixture");
        rec.capability_only = true;
        ok = ok && blocker_set(&rec) >= 0;

        condition_engine_tick();
        fake_clock_set(&clock, 3321);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 1;
        blocker_clear("shielded_spend_unavailable");

        SYNC_WATCHDOG_CHECK(
            "download queue starved still kicks refill with only a "
            "capability-only blocker active", ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_permanent_blocker(void)
{
    int failures = 0;
    {
        /* R3 fix (false-page class): a PERMANENT typed blocker (bad PoW,
         * malformed block, an irreducible fold hole) means H* cannot advance
         * no matter how much download work is kept in flight — kick_refill
         * can never clear it. This condition must never even START an
         * episode while one is active; it is a symptom, not the cause. */
        struct fake_clock clock;
        fake_clock_install(&clock, 3700);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 qh = {0};
        qh.data[0] = 0xd4;
        int32_t qheight = 123;
        ok = ok && dl_queue_blocks(&dm, &qh, &qheight, 1) == 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        struct blocker_record rec;
        ok = ok && blocker_init(
            &rec, "utxo_apply.fold_hole", "utxo_apply", BLOCKER_PERMANENT,
            "utxo_apply permanent store failure at height=3176326: fixture");
        ok = ok && blocker_set(&rec) >= 0;

        condition_engine_tick();
        fake_clock_set(&clock, 3821);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 0;
        ok = ok && condition_engine_get_active_count() == 0;

        struct json_value dump;
        json_init(&dump);
        json_set_object(&dump);
        ok = ok && condition_engine_dump_state_json(&dump, NULL);
        const struct json_value *conditions = json_get(&dump, "conditions");
        const struct json_value *cond = sync_watchdog_condition_json(
            conditions, "download_queue_starved");
        const struct json_value *detail = cond ? json_get(cond, "detail")
                                               : NULL;
        ok = ok && sync_watchdog_permanent_blocker_active_ok(detail);
        const struct json_value *deferred_v =
            detail ? json_get(detail, "deferred_reason") : NULL;
        const char *deferred = deferred_v ? json_get_str(deferred_v) : NULL;
        ok = ok && sync_watchdog_permanent_blocker_deferred_ok(deferred);
        json_free(&dump);

        SYNC_WATCHDOG_CHECK(
            "download queue starved never starts an episode while a "
            "permanent fold blocker is active, and reports it honestly",
            ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_defer_episode(void)
{
    int failures = 0;
    {
        /* R3 fix, second half: an episode that is ALREADY active when the
         * permanent fold blocker is diagnosed must be DEFERRED (cleared,
         * unwitnessed-but-honest) rather than paged further — detect() only
         * gates episode START, so this exercises the witness-side defer. */
        struct fake_clock clock;
        fake_clock_install(&clock, 4100);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 qh = {0};
        qh.data[0] = 0xd5;
        int32_t qheight = 200;
        ok = ok && dl_queue_blocks(&dm, &qh, &qheight, 1) == 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        fake_clock_set(&clock, 4221);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 1;
        ok = ok && condition_engine_get_active_count() == 1;

        /* The real cause is now diagnosed: name a PERMANENT fold blocker,
         * exactly as utxo_apply_stage.c / reducer_frontier_replay.c etc do
         * live. The already-active episode must defer, not re-fire. */
        struct blocker_record rec;
        ok = ok && blocker_init(
            &rec, "utxo_apply.fold_hole", "utxo_apply", BLOCKER_PERMANENT,
            "utxo_apply permanent store failure at height=3176326: fixture");
        ok = ok && blocker_set(&rec) >= 0;

        fake_clock_set(&clock, 4222);
        condition_engine_tick();
        ok = ok && condition_engine_get_active_count() == 0;
        /* No further remedy attempt was made past the one before the
         * blocker appeared, and — critically — no forever-re-arm page. */
        ok = ok && download_queue_starved_test_remedy_calls() == 1;

        struct condition_runtime_snapshot snap;
        memset(&snap, 0, sizeof(snap));
        ok = ok && condition_engine_get_registered_snapshot(
            "download_queue_starved", &snap);
        ok = ok && !snap.operator_needed_emitted;

        SYNC_WATCHDOG_CHECK(
            "download queue starved defers an already-active episode once "
            "a permanent fold blocker is diagnosed (no page, no re-arm)",
            ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_orphaned_requests(void)
{
    int failures = 0;
    {
        /* Regression: a request that left flight
         * without a body (disconnect-requeue / backpressure drain) must not
         * read as pending work once the queue is empty. The old
         * requested > received+timed_out arm turned that residue into a
         * permanent re-detect at tip — 5 unwitnessed kicks, then an
         * operator page with nothing wrong. */
        struct fake_clock clock;
        fake_clock_install(&clock, 3400);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;

        struct uint256 rh = {0};
        rh.data[0] = 0xd7;
        ok = ok && dl_mark_requested(&dm, &rh, 88, 1);
        ok = ok && dl_drain_for_backpressure(&dm) == 1;

        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");
        condition_engine_tick();
        fake_clock_set(&clock, 3521);
        condition_engine_tick();
        fake_clock_set(&clock, 3650);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 0;
        ok = ok && condition_engine_get_active_count() == 0;
        SYNC_WATCHDOG_CHECK(
            "download queue starved ignores settled orphaned requests", ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_clears_leaving_download(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 3500);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 qh = {0};
        qh.data[0] = 0xd1;
        int32_t qheight = 88;
        ok = ok && dl_queue_blocks(&dm, &qh, &qheight, 1) == 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        fake_clock_set(&clock, 3621);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 1;
        ok = ok && condition_engine_get_active_count() == 1;

        sync_set_state(SYNC_AT_TIP, "test-at-tip");
        fake_clock_set(&clock, 3622);
        condition_engine_tick();
        ok = ok && condition_engine_get_active_count() == 0;

        SYNC_WATCHDOG_CHECK(
            "download queue starved clears after leaving block download", ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_clears_when_drained(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 3900);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 h = {0};
        h.data[0] = 0xd2;
        ok = ok && dl_mark_requested(&dm, &h, 99, 1);
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        fake_clock_set(&clock, 4021);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 1;
        ok = ok && condition_engine_get_active_count() == 1;

        ok = ok && dl_mark_received(&dm, &h) == 1;
        fake_clock_set(&clock, 4022);
        condition_engine_tick();
        ok = ok && condition_engine_get_active_count() == 0;

        SYNC_WATCHDOG_CHECK(
            "download queue starved clears when pending work drains", ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_starved_pages_then_rearms(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 5000);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_download_queue_starved();

        struct p2p_node peer = {0};
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        struct uint256 qh = {0};
        qh.data[0] = 0xd3;
        int32_t qheight = 111;
        ok = ok && dl_queue_blocks(&dm, &qh, &qheight, 1) == 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        for (int i = 1; i <= 5; i++) {
            fake_clock_set(&clock, 5121 + ((int64_t)(i - 1) * 120));
            condition_engine_tick();
        }

        struct condition_runtime_snapshot snap;
        memset(&snap, 0, sizeof(snap));
        ok = ok &&
             condition_engine_get_registered_snapshot(
                 "download_queue_starved", &snap);
        ok = ok && download_queue_starved_test_remedy_calls() == 5;
        ok = ok && sync_watchdog_starved_cap_snapshot_reached(&snap);
        ok = ok && condition_engine_get_unresolved_count() == 1;

        /* Never-give-up contract (changed): at the attempt cap this
         * EXTERNAL-resource fault pages ONCE (operator_needed_emitted above)
         * but RE-ARMS on the cooldown instead of latching forever — a node
         * with no peers / an empty fetch window must resume automatically when
         * the resource returns. After the cooldown the budget resets to 0 and
         * the remedy runs again (a 6th call), so escalation happens without a
         * permanent give-up. Mirrors peer_floor_violated. */
        fake_clock_set(&clock, 5721);
        condition_engine_tick();
        ok = ok && download_queue_starved_test_remedy_calls() == 6;
        memset(&snap, 0, sizeof(snap));
        ok = ok &&
             condition_engine_get_registered_snapshot(
                 "download_queue_starved", &snap);
        ok = ok && snap.attempts < 5;   /* re-armed: budget reset, not latched */
        SYNC_WATCHDOG_CHECK(
            "download queue starved pages then re-arms (never latches)", ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_refill_rotates_peers(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 4000);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        bool ok = true;
        register_local_header_refill_needed();

        struct block_index tip = {0};
        tip.nHeight = 10;
        ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
        struct p2p_node p1 = {0}, p2 = {0}, p3 = {0};
        p1.id = 1; p1.starting_height = 20; p1.state = PEER_ACTIVE;
        p2.id = 2; p2.starting_height = 20; p2.state = PEER_ACTIVE;
        p3.id = 3; p3.starting_height = 20; p3.state = PEER_ACTIVE;
        p1.services = p2.services = p3.services = NODE_NETWORK;
        p1.last_getheaders_time = p2.last_getheaders_time =
            p3.last_getheaders_time = 3999;
        struct p2p_node *peers[3] = { &p1, &p2, &p3 };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 3;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        ok = ok && local_header_refill_needed_test_remedy_calls() == 1;
        ok = ok && sync_watchdog_refill_rotated_all_peers(&p1, &p2, &p3);
        struct watchdog_local_recovery_stats lr;
        sync_monitor_get_local_recovery_stats(&lr);
        ok = ok && lr.active && lr.missing_height == 11;
        struct json_value dump;
        json_init(&dump);
        json_set_object(&dump);
        ok = ok && condition_engine_dump_state_json(&dump, NULL);
        const struct json_value *conditions = json_get(&dump, "conditions");
        const struct json_value *cond = sync_watchdog_condition_json(
            conditions, "local_header_refill_needed");
        const struct json_value *detail = cond ? json_get(cond, "detail")
                                               : NULL;
        ok = ok && sync_watchdog_refill_rotation_detail_ok(detail);
        json_free(&dump);
        SYNC_WATCHDOG_CHECK(
            "local header refill rotates peers with detail json", ok);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_refill_fork_body(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 4300);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        zcl_mutex_destroy(&dm.cs);
        dl_init(&dm);
        sync_monitor_set_context(&cm, &dm, &ms);
        bool ok = true;
        register_local_header_refill_needed();

        struct uint256 common_h, active_h10, active_h11, fork_h, best_h;
        struct block_index *common = insert_watchdog_block(
            &ms, &common_h, 0x90, 9, NULL,
            BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA);
        struct block_index *active10 = insert_watchdog_block(
            &ms, &active_h10, 0xA0, 10, common,
            BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA);
        struct block_index *tip = insert_watchdog_block(
            &ms, &active_h11, 0xA1, 11, active10,
            BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA);
        struct block_index *fork_tip = insert_watchdog_block(
            &ms, &fork_h, 0xF0, 10, common, BLOCK_VALID_TREE);
        struct block_index *best = insert_watchdog_block(
            &ms, &best_h, 0xF1, 11, fork_tip,
            BLOCK_VALID_TREE);
        ms.pindex_best_header = best;
        ok = ok && common && active10 && tip && fork_tip && best &&
             active_chain_move_window_tip(&ms.chain_active, tip);

        struct p2p_node p1 = {0}, p2 = {0}, p3 = {0};
        p1.id = 1; p1.starting_height = 20; p1.state = PEER_ACTIVE;
        p2.id = 2; p2.starting_height = 20; p2.state = PEER_ACTIVE;
        p3.id = 3; p3.starting_height = 20; p3.state = PEER_ACTIVE;
        p1.services = p2.services = p3.services = NODE_NETWORK;
        struct p2p_node *peers[3] = { &p1, &p2, &p3 };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 3;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();

        bool queued = sync_watchdog_fork_body_queued(&dm, fork_tip, &ms);
        fake_clock_set(&clock, 4306);
        condition_engine_tick();
        queued = queued && local_header_refill_needed_test_remedy_calls() == 1;
        struct watchdog_stats wd;
        sync_monitor_get_stats(&wd);
        bool recorded = wd.last_recovery == WATCHDOG_BODY_FRONTIER_MISSING &&
            wd.last_recovery_peer_height == 11;
        ok = ok && queued && recorded;
        SYNC_WATCHDOG_CHECK("local header refill queues fork body hash",
                            queued);
        SYNC_WATCHDOG_CHECK("local header refill records fork body recovery",
                            recorded);
        SYNC_WATCHDOG_CHECK(
            "local header refill queues earliest missing same-height fork body",
            ok);
        dl_free(&dm);
        zcl_mutex_destroy(&dm.cs);
        main_state_free(&ms);
        cleanup_sync_watchdog();
    }
    return failures;
}

static int sync_watchdog_case_refill_waits_for_outbound(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 4500);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        bool ok = true;
        register_local_header_refill_needed();

        struct block_index tip = {0};
        tip.nHeight = 10;
        ok = ok && active_chain_move_window_tip(&ms.chain_active, &tip);
        struct p2p_node inbound = {0};
        inbound.id = 7;
        inbound.inbound = true;
        inbound.starting_height = 20;
        inbound.state = PEER_ACTIVE;
        inbound.services = NODE_NETWORK;
        inbound.last_getheaders_time = 4499;
        struct p2p_node *peers[1] = { &inbound };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        ok = ok && local_header_refill_needed_test_remedy_calls() == 1;
        ok = ok && inbound.state == PEER_ACTIVE;
        ok = ok && inbound.last_getheaders_time == 4499;
        ok = ok && sync_get_state() == SYNC_BLOCKS_DOWNLOAD;
        struct watchdog_local_recovery_stats lr;
        sync_monitor_get_local_recovery_stats(&lr);
        ok = ok && lr.active && lr.missing_height == 11;
        ok = ok && lr.retry_count == 1;
        ok = ok && lr.distinct_peer_count == 0;
        ok = ok && !lr.retries_exhausted;
        ok = ok && lr.mirror_repair_gated;
        SYNC_WATCHDOG_CHECK("local header refill waits for outbound peer", ok);
        cleanup_sync_watchdog();
        main_state_free(&ms);
    }
    return failures;
}

static int sync_watchdog_case_refill_clears_on_tip_advance(void)
{
    int failures = 0;
    {
        struct fake_clock clock;
        fake_clock_install(&clock, 4700);
        struct connman cm;
        struct download_manager dm;
        struct main_state ms;
        reset_sync_watchdog(&cm, &dm, &ms);
        reducer_frontier_provable_tip_set(100);
        bool ok = true;
        register_local_header_refill_needed();

        struct block_index tip = {0};
        tip.nHeight = 10;
        ok &= active_chain_move_window_tip(&ms.chain_active, &tip);
        struct p2p_node peer = {0};
        peer.id = 1;
        peer.starting_height = 20;
        peer.state = PEER_ACTIVE;
        peer.services = NODE_NETWORK;
        peer.last_getheaders_time = 4699;
        struct p2p_node *peers[1] = { &peer };
        cm.manager.nodes = peers;
        cm.manager.num_nodes = 1;
        sync_set_state(SYNC_HEADERS_DOWNLOAD, "setup");
        sync_set_state(SYNC_BLOCKS_DOWNLOAD, "test");

        condition_engine_tick();
        ok &= local_header_refill_needed_test_remedy_calls() == 1;
        ok &= condition_engine_get_active_count() == 1;

        struct block_index advanced = {0};
        struct uint256 advanced_hash = {0};
        advanced_hash.data[0] = 1;
        advanced.nHeight = 11;
        advanced.phashBlock = &advanced_hash;
        ok &= active_chain_move_window_tip(&ms.chain_active, &advanced);
        condition_engine_tick();
        ok &= condition_engine_get_active_count() == 0;
        struct watchdog_local_recovery_stats lr;
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= !lr.active;
        fake_clock_set(&clock, 4706);
        condition_engine_tick();
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= condition_engine_get_active_count() == 1;
        ok &= lr.active && lr.missing_height == 12 && lr.retry_count == 1;
        struct block_index replacement = {0};
        struct uint256 replacement_hash = {0};
        replacement_hash.data[0] = 2;
        replacement.nHeight = 11;
        replacement.phashBlock = &replacement_hash;
        ok &= active_chain_move_window_tip(&ms.chain_active, &replacement);
        condition_engine_tick();
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= condition_engine_get_active_count() == 0 && !lr.active;
        fake_clock_set(&clock, 4712);
        condition_engine_tick();
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= condition_engine_get_active_count() == 1;
        ok &= lr.active && lr.missing_height == 12 && lr.retry_count == 1;
        struct block_index rewound = {0};
        rewound.nHeight = 8;
        ok &= active_chain_move_window_tip(&ms.chain_active, &rewound);
        condition_engine_tick();
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= condition_engine_get_active_count() == 0 && !lr.active;
        fake_clock_set(&clock, 4718);
        condition_engine_tick();
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= condition_engine_get_active_count() == 1;
        ok &= lr.active && lr.missing_height == 9 && lr.retry_count == 1;
        peer.starting_height = 8;
        condition_engine_tick();
        sync_monitor_get_local_recovery_stats(&lr);
        ok &= condition_engine_get_active_count() == 0 && !lr.active;
        SYNC_WATCHDOG_CHECK(
            "local header refill clears after active tip advances", ok);
        cleanup_sync_watchdog();
        main_state_free(&ms);
        reducer_frontier_provable_tip_reset();
    }
    return failures;
}

static int sync_watchdog_case_refill_progress_scope(void)
{
    int failures = 0;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    reducer_frontier_provable_tip_reset();
    reset_sync_watchdog(&cm, &dm, &ms);
    struct p2p_node peers[2] = {0};
    struct p2p_node *nodes[] = { &peers[0], &peers[1] };
    for (int i = 0; i < 2; i++) {
        peers[i].id = (uint32_t)(i + 1);
        peers[i].starting_height = 100;
        peers[i].state = PEER_ACTIVE;
    }
    cm.manager.nodes = nodes;
    cm.manager.num_nodes = 2;
    struct watchdog_local_recovery_stats lr;
    sync_monitor_test_set_local_recovery(true, true, 11, 3, "next-child-missing");
    (void)sync_monitor_local_header_refill(&cm, 12, "new gap");
    sync_monitor_get_local_recovery_stats(&lr);
    bool ok = lr.active && lr.missing_height == 12 && lr.retry_count == 1 &&
              lr.peer_rotation_count == 0 && !lr.retries_exhausted;
    (void)sync_monitor_local_header_refill(&cm, 12, "same gap");
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= lr.retry_count == 2 && lr.peer_rotation_count == 1 &&
         !lr.retries_exhausted;
    (void)sync_monitor_local_header_refill(&cm, 12, "same gap again");
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= lr.retry_count == 3 && lr.retries_exhausted;

    reducer_frontier_provable_tip_set(12);
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= lr.active && lr.retries_exhausted;
    sync_monitor_local_header_refill_witnessed(12);
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= !lr.active && !lr.retries_exhausted && !lr.mirror_repair_gated;
    reducer_frontier_provable_tip_set(9);
    (void)sync_monitor_local_header_refill(&cm, 10, "rewound gap");
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= lr.active && lr.missing_height == 10 && lr.retry_count == 1;
    sync_monitor_on_block_connected(100);
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= lr.active && lr.missing_height == 10;
    reducer_frontier_provable_tip_reset();
    sync_monitor_on_block_connected(10);
    sync_monitor_get_local_recovery_stats(&lr);
    ok &= !lr.active;
    SYNC_WATCHDOG_CHECK("refill follows target and authoritative progress", ok);
    cleanup_sync_watchdog();
    main_state_free(&ms);
    reducer_frontier_provable_tip_reset();
    return failures;
}

static void sync_watchdog_refill_cancel_witness(int phase)
{
    if (phase == 0) sync_monitor_local_header_refill_witnessed(20);
}

static void sync_watchdog_refill_boot_progress(int phase)
{
    if (phase == 0) sync_monitor_on_block_connected(20);
}

static void sync_watchdog_refill_cancel_after_scan(int phase)
{
    if (phase == 1) sync_monitor_local_header_refill_witnessed(20);
}

static int sync_watchdog_case_refill_cancellation(void)
{
    int failures = 0;
    struct connman cm;
    struct download_manager dm;
    struct main_state ms;
    reducer_frontier_provable_tip_reset();
    reset_sync_watchdog(&cm, &dm, &ms);
    struct p2p_node peer = {0};
    peer.id = 1;
    peer.starting_height = 30;
    peer.state = PEER_ACTIVE;
    peer.last_getheaders_time = 123;
    struct p2p_node peer2 = {0};
    peer2.id = 2;
    peer2.starting_height = 30;
    peer2.state = PEER_ACTIVE;
    peer2.last_getheaders_time = 124;
    struct p2p_node *nodes[] = { &peer, &peer2 };
    cm.manager.nodes = nodes;
    cm.manager.num_nodes = 2;
    struct watchdog_local_recovery_stats lr;
    sync_monitor_test_set_local_recovery(true, false, 20, 1, "next-child-missing");
    sync_monitor_test_set_refill_phase(sync_watchdog_refill_cancel_witness);
    int rc = sync_monitor_local_header_refill(&cm, 20, "cancelled refill");
    sync_monitor_get_local_recovery_stats(&lr);
    bool ok = rc < 0 && !lr.active && peer.last_getheaders_time == 123 &&
              peer2.last_getheaders_time == 124 && !peer.disconnect && !peer2.disconnect;
    reducer_frontier_provable_tip_reset();
    sync_monitor_test_set_local_recovery(true, false, 20, 1, "next-child-missing");
    sync_monitor_test_set_refill_phase(sync_watchdog_refill_boot_progress);
    rc = sync_monitor_local_header_refill(&cm, 20, "boot progress");
    sync_monitor_get_local_recovery_stats(&lr);
    ok = ok && rc < 0 && !lr.active && peer.last_getheaders_time == 123;
    sync_monitor_test_set_local_recovery(true, false, 20, 1, "next-child-missing");
    sync_monitor_test_set_refill_phase(sync_watchdog_refill_cancel_after_scan);
    rc = sync_monitor_local_header_refill(&cm, 20, "cancelled after scan");
    sync_monitor_get_local_recovery_stats(&lr);
    ok = ok && rc < 0 && !lr.active;
    sync_monitor_test_set_refill_phase(NULL);
    SYNC_WATCHDOG_CHECK("refill cannot restore an episode after progress", ok);
    cleanup_sync_watchdog();
    main_state_free(&ms);
    reducer_frontier_provable_tip_reset();
    return failures;
}

static bool sync_watchdog_higher_best_child(struct main_state *ms,
                                            struct block_index *tip,
                                            struct block_index *child,
                                            struct block_index *unregistered)
{
    struct block_index higher = {0};
    higher.nHeight = 1000;
    higher.pskip = child;
    ms->pindex_best_header = &higher;
    bool ok = sync_monitor_active_next_child_exists(ms, tip, 11);
    child->nStatus = BLOCK_FAILED_VALID;
    ok = ok && !sync_monitor_active_next_child_exists(ms, tip, 11);
    child->nStatus = 0;
    higher.pskip = unregistered;
    unregistered->nStatus = 0;
    ok = ok && sync_monitor_active_next_child_exists(ms, tip, 11);
    higher.pskip = NULL;
    ok = ok && sync_monitor_active_next_child_exists(ms, tip, 11);
    struct block_index sparse[65] = {0};
    for (int i = 0; i < 65; i++) {
        sparse[i].nHeight = 12 + i;
        sparse[i].pprev = i ? &sparse[i - 1] : child;
    }
    ms->pindex_best_header = &sparse[64];
    ok = ok && sync_monitor_active_next_child_exists(ms, tip, 11);
    ms->pindex_best_header = NULL;
    return ok;
}

static int sync_watchdog_case_mapped_next_child(void)
{
    int failures = 0;
    struct main_state ms;
    struct uint256 tip_hash, other_hash, child_hash;
    main_state_init(&ms);
    struct block_index *tip = insert_watchdog_block(&ms, &tip_hash, 11, 10, NULL, 0);
    struct block_index *other = insert_watchdog_block(&ms, &other_hash, 12, 10, NULL, 0);
    struct block_index *child = insert_watchdog_block(&ms, &child_hash, 13, 11, tip, 0);
    bool ok = tip && other && child;
    if (ok) {
        zcl_mutex_lock(&ms.cs_main);
        ms.pindex_best_header = child;
        ok = sync_monitor_active_next_child_exists(&ms, tip, 11);
        SYNC_WATCHDOG_CHECK("mapped best next child", ok);

        struct block_index unregistered = *child;
        child->nStatus = BLOCK_FAILED_VALID;
        unregistered.nStatus = 0;
        ms.pindex_best_header = &unregistered;
        ok = !sync_monitor_active_next_child_exists(&ms, tip, 11);
        SYNC_WATCHDOG_CHECK("unmapped same hash cannot replace failed mapped child", ok);

        ms.pindex_best_header = child;
        ok = !sync_monitor_active_next_child_exists(&ms, tip, 11);
        child->nStatus = 0;
        child->nHeight = 12;
        ok = ok && !sync_monitor_active_next_child_exists(&ms, tip, 11);
        child->nHeight = 11;
        child->pprev = other;
        ok = ok && !sync_monitor_active_next_child_exists(&ms, tip, 11);
        child->pprev = tip;
        const struct uint256 *saved_hash = child->phashBlock;
        child->phashBlock = NULL;
        ok = ok && !sync_monitor_active_next_child_exists(&ms, tip, 11);
        child->phashBlock = saved_hash;
        SYNC_WATCHDOG_CHECK("failed, wrong height, wrong parent and null hash", ok);

        ok = sync_watchdog_higher_best_child(&ms, tip, child, &unregistered);
        SYNC_WATCHDOG_CHECK("higher best child and conservative fallback", ok);

        unregistered.nStatus = BLOCK_FAILED_VALID;
        ms.pindex_best_header = &unregistered;
        ok = sync_monitor_active_next_child_exists(&ms, tip, 11);
        ms.pindex_best_header = NULL;
        ok = ok && sync_monitor_active_next_child_exists(&ms, tip, 11);
        ok = ok && !sync_monitor_active_next_child_exists(NULL, tip, 11);
        ok = ok && !sync_monitor_active_next_child_exists(&ms, NULL, 11);
        SYNC_WATCHDOG_CHECK("fallback scan finds mapped child", ok);
        ms.pindex_best_header = NULL;
        zcl_mutex_unlock(&ms.cs_main);
    } else {
        SYNC_WATCHDOG_CHECK("mapped next-child fixture allocation", ok);
    }
    main_state_free(&ms);
    return failures;
}

int test_sync_watchdog_conditions(void)
{
    printf("\n=== sync watchdog condition tests ===\n");
    int failures = 0;

    failures += sync_watchdog_case_mapped_next_child();
    failures += sync_watchdog_case_hstar_backpressure();
    failures += sync_watchdog_case_monitor_dump();
    failures += sync_watchdog_case_reducer_progress();
    failures += sync_watchdog_case_header_stall();
    failures += sync_watchdog_case_sync_state_stuck();
    failures += sync_watchdog_case_starved_empty_window();
    failures += sync_watchdog_case_starved_refill_detail();
    failures += sync_watchdog_case_starved_ignores_capability_blocker();
    failures += sync_watchdog_case_starved_permanent_blocker();
    failures += sync_watchdog_case_starved_defer_episode();
    failures += sync_watchdog_case_starved_orphaned_requests();
    failures += sync_watchdog_case_starved_clears_leaving_download();
    failures += sync_watchdog_case_starved_clears_when_drained();
    failures += sync_watchdog_case_starved_pages_then_rearms();
    failures += sync_watchdog_case_refill_rotates_peers();
    failures += sync_watchdog_case_refill_fork_body();
    failures += sync_watchdog_case_refill_waits_for_outbound();
    failures += sync_watchdog_case_refill_clears_on_tip_advance();
    failures += sync_watchdog_case_refill_progress_scope();
    failures += sync_watchdog_case_refill_cancellation();

    cleanup_sync_watchdog();
    return failures;
}
