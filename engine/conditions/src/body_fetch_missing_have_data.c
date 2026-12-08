/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "conditions/body_fetch_missing_have_data.h"

#include "conditions/block_height_census.h"
#include "framework/condition.h"
#include "jobs/body_fetch_stage.h"
#include "jobs/reducer_frontier.h"
#include "jobs/stage_repair.h"
#include "jobs/utxo_apply_stage.h"
#include "net/download.h"
#include "platform/time_compat.h"
#include "services/sync_monitor.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/util.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <limits.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <string.h>

static _Atomic int g_target_at_detect = -1;
static _Atomic int g_remedy_calls = 0;
static _Atomic bool g_last_queued;

enum bfmhd_target_route {
    BFMHD_TARGET_NONE = 0,
    BFMHD_TARGET_ACTIVE_FRONTIER,
    BFMHD_TARGET_BEST_HEADER,
};

static _Atomic int g_target_route = BFMHD_TARGET_NONE;
static _Atomic bool g_target_hash_valid;
static struct uint256 g_target_hash;

static _Atomic int g_last_skip_state = BODY_FETCH_EXACT_READY;

/* The condition runner owns this observation. A new frontier hash gets
 * its own grace period even when it takes over at the same height. */
static struct {
    int height;
    struct uint256 hash;
    int64_t since_ms;
    int64_t grace_ms;
} g_missing_frontier = { .height = -1 };

/* Test seam: the mid-chain candidate reads utxo_apply's own select-idle
 * record (see jobs/utxo_apply_stage.h) — real side effects a unit test
 * cannot manufacture without driving the whole reducer pipeline, so route
 * through overridable function pointers (same seam as the sibling
 * have_data_unreadable Condition, kept file-local rather than shared since
 * each condition file is a self-contained unit). */
typedef int64_t (*bfmhd_select_idle_height_fn)(void);
typedef bool (*bfmhd_select_idle_is_read_failure_fn)(void);

static bfmhd_select_idle_height_fn g_select_idle_height_fn =
    utxo_apply_stage_select_idle_height;
static bfmhd_select_idle_is_read_failure_fn g_select_idle_is_read_failure_fn =
    utxo_apply_stage_select_idle_is_read_failure;

#ifdef ZCL_TESTING
static void (*g_before_remedy_recheck_fn)(void);
static void (*g_before_remedy_queue_fn)(void);
#endif

/* A candidate target-height entry: the exact height, hashed, carrying no
 * recorded failure, and — when a parent height is expected and known —
 * linked to that parent. */
static bool block_index_is_target_candidate(const struct block_index *bi,
                                            int target,
                                            const struct block_index *prev)
{
    return bi && bi->nHeight == target && bi->phashBlock &&
        !block_has_any_failure(bi) &&
        (target == 0 || !prev || bi->pprev == prev);
}

struct target_candidate_ctx {
    int target;
    const struct block_index *prev;
};

static bool target_candidate_pred(const struct block_index *bi, void *arg)
{
    const struct target_candidate_ctx *ctx = arg;
    return block_index_is_target_candidate(bi, ctx->target, ctx->prev);
}

/* First census entry at the target height passing the active-chain checks. */
static struct block_index *block_map_find_target_candidate(
    struct main_state *ms, int target, struct block_index *prev)
{
    struct target_candidate_ctx ctx = { .target = target, .prev = prev };
    return block_height_find(ms, target, target_candidate_pred, &ctx);
}

static struct block_index *active_target_index_locked(struct main_state *ms,
                                                      int target)
{
    if (!ms || target < 0)
        return NULL;

    struct block_index *bi = active_chain_at(&ms->chain_active, target);
    struct block_index *prev = target > 0
        ? active_chain_at(&ms->chain_active, target - 1)
        : NULL;
    if (block_index_is_target_candidate(bi, target, prev))
        return bi;

    return block_map_find_target_candidate(ms, target, prev);
}

static struct block_index *active_target_for_hash_locked(
    struct main_state *ms, int target,
    const struct uint256 *expected_hash)
{
    struct block_index *bi = active_target_index_locked(ms, target);
    if (!bi || !bi->phashBlock ||
        (expected_hash && !uint256_eq(bi->phashBlock, expected_hash)))
        return NULL;
    return bi;
}

static bool best_target_has_data(sqlite3 *db, struct main_state *ms,
    int target, const struct uint256 *hash, struct block_index **resolved,
    bool *busy)
{
    enum body_fetch_exact_authority_state state = BODY_FETCH_EXACT_BEST_ABSENT;
    *resolved = body_fetch_exact_authority_resolve(db, ms, target, hash, &state);
    *busy = state == BODY_FETCH_EXACT_BUSY;
    return *resolved && state == BODY_FETCH_EXACT_HAVE_DATA;
}

static bool best_header_identity_matches(enum bfmhd_target_route route,
    struct block_index *bi, struct block_index *resolved,
    const struct uint256 *expected_hash)
{
    if (route != BFMHD_TARGET_BEST_HEADER)
        return true;
    return bi == resolved && bi && bi->phashBlock &&
        !block_has_any_failure(bi) &&
        uint256_eq(bi->phashBlock, expected_hash);
}

static bool target_has_readable_data(
    sqlite3 *db, struct main_state *ms, int target,
    enum bfmhd_target_route route,
    const struct uint256 *expected_hash, bool *busy)
{
    *busy = false;
    struct block_index *resolved = NULL;
    if (route == BFMHD_TARGET_BEST_HEADER &&
        !best_target_has_data(db, ms, target, expected_hash, &resolved, busy))
        return false;

    bool readable = false;
    if (!zcl_mutex_trylock(&ms->cs_main)) {
        *busy = true;
        return false;
    }
    struct block_index *bi = NULL;
    if (route == BFMHD_TARGET_BEST_HEADER) {
        if (ms->pindex_best_header &&
            target <= ms->pindex_best_header->nHeight)
            bi = block_index_get_ancestor(ms->pindex_best_header, target);
    } else {
        bi = active_target_for_hash_locked(ms, target, expected_hash);
    }
    if (!best_header_identity_matches(route, bi, resolved, expected_hash))
        bi = NULL;
    if (bi && (bi->nStatus & BLOCK_HAVE_DATA)) {
        char datadir[2048];
        GetDataDir(true, datadir, sizeof(datadir));
        readable = block_index_have_data_readable(bi, datadir);
    }
    zcl_mutex_unlock(&ms->cs_main);
    return readable;
}

static bool active_target_missing_data(struct main_state *ms, int target,
                                       struct uint256 *out_hash)
{
    bool missing = false;
    zcl_mutex_lock(&ms->cs_main);
    struct block_index *bi = active_target_index_locked(ms, target);
    if (bi) {
        missing = (bi->nStatus & BLOCK_HAVE_DATA) == 0;
        if (missing && out_hash)
            *out_hash = *bi->phashBlock;
    }
    zcl_mutex_unlock(&ms->cs_main);
    return missing;
}

enum bfmhd_frontier_result {
    BFMHD_FRONTIER_NONE = -1,
    BFMHD_FRONTIER_BUSY = -2,
};

/* The download manager already handles timeout and notfound settlement.
 * A priority requeue here would erase the failed peer's cooldown. Check
 * under one lock so a native move between the queue and a slot cannot
 * make an outstanding transfer look abandoned. */
static bool download_tracks_body(struct download_manager *dm,
                                 const struct uint256 *hash)
{
    if (!dm)
        return false;
    if (!zcl_mutex_trylock(&dm->cs))
        return true;

    bool tracked = false;
    for (size_t i = 0; i < dm->queue_len && !tracked; i++)
        tracked = uint256_eq(&dm->queue[i], hash);

    int64_t now = platform_time_wall_unix();
    for (size_t i = 0; i < dm->num_slots && !tracked; i++) {
        const struct dl_in_flight *slot = &dm->slots[i];
        bool pending = slot->received_time != 0 &&
            now - slot->received_time < DL_RECEIVED_PENDING_SECS;
        tracked = (slot->active || pending) && uint256_eq(&slot->hash, hash);
    }
    zcl_mutex_unlock(&dm->cs);
    return tracked;
}

static bool frontier_repair_due(int height, const struct uint256 *hash,
                                 bool tip_recent)
{
    if (height < 0 || download_tracks_body(sync_monitor_download_manager(),
                                          hash)) {
        g_missing_frontier.height = -1;
        return false;
    }
    int64_t now = platform_time_monotonic_ms();
    if (g_missing_frontier.height != height ||
        !uint256_eq(&g_missing_frontier.hash, hash)) {
        if (!tip_recent) {
            g_missing_frontier.height = -1;
            return true;
        }
        g_missing_frontier.height = height;
        g_missing_frontier.hash = *hash;
        g_missing_frontier.since_ms = now;
        g_missing_frontier.grace_ms =
            (int64_t)dl_get_request_timeout_secs() * 1000;
    }
    if (now < g_missing_frontier.since_ms)
        g_missing_frontier.since_ms = now;

    return now - g_missing_frontier.since_ms >= g_missing_frontier.grace_ms;
}

/* A negative result distinguishes no candidate from contended authority. */
static int frontier_missing_target(sqlite3 *db, struct main_state *ms,
                                    struct uint256 *target_hash)
{
    struct stage_repair_body_fetch_gap gap;
    if (!stage_repair_body_fetch_missing_have_data_frontier_candidate(db, &gap) ||
        gap.body_observed) return BFMHD_FRONTIER_NONE;
    enum body_fetch_exact_authority_state state = BODY_FETCH_EXACT_BEST_ABSENT;
    if (gap.has_target_hash) {
        struct block_index *bi = body_fetch_exact_authority_resolve(
            db, ms, gap.target_height, &gap.target_hash, &state);
        if (bi && state == BODY_FETCH_EXACT_READY) {
            *target_hash = gap.target_hash;
            return gap.target_height;
        }
    }
    atomic_store(&g_last_skip_state, state);
    if (state == BODY_FETCH_EXACT_BUSY) return BFMHD_FRONTIER_BUSY;
    LOG_WARN("condition",
        "[condition:body_fetch_missing_have_data] canonical validated target "
        "h=%d skip_reason=%s", gap.target_height,
        body_fetch_exact_authority_state_name(state));
    return BFMHD_FRONTIER_NONE;
}

/* Candidate 2 evaluation: adopt the reducer's select-idle height when it is
 * lower than any frontier target already found. */
static void consider_select_idle_candidate(struct main_state *ms,
    bool tip_recent, int *target, struct uint256 *target_hash,
    enum bfmhd_target_route *route)
{
    if (!tip_recent && g_select_idle_is_read_failure_fn()) {
        int64_t ua_h = g_select_idle_height_fn();
        if (ua_h >= 0 && ua_h <= INT_MAX && (*target < 0 || ua_h < *target) &&
            active_target_missing_data(ms, (int)ua_h, target_hash)) {
            *target = (int)ua_h;
            *route = BFMHD_TARGET_ACTIVE_FRONTIER;
        }
    }
}

/* Candidate 3 evaluation: adopt a recorded body-read failure when its height
 * is lower than the current target and the active entry still lacks data. */
static void consider_recorded_read_failure_candidate(
    struct main_state *ms, int *target, struct uint256 *target_hash,
    enum bfmhd_target_route *route)
{
    struct reducer_frontier_body_read_note note;
    if (reducer_frontier_body_read_note_snapshot(&note)) {
        struct uint256 active_hash;
        if (note.height >= 0 && (*target < 0 || note.height < *target) &&
            active_target_missing_data(ms, note.height, &active_hash) &&
            uint256_eq(&active_hash, &note.block_hash)) {
            *target = note.height;
            *target_hash = note.block_hash;
            *route = BFMHD_TARGET_ACTIVE_FRONTIER;
        }
    }
}

static bool detect_body_fetch_missing_have_data(void)
{
    int64_t tip_age = sync_monitor_tip_advance_age();
    bool tip_recent = tip_age >= 0 && tip_age < 60;

    sqlite3 *db = progress_store_db();
    struct main_state *ms = sync_monitor_main_state();
    if (!db || !ms)
        return false;

    int target = -1;
    enum bfmhd_target_route route = BFMHD_TARGET_NONE;
    struct uint256 target_hash;
    memset(&target_hash, 0, sizeof(target_hash));

    /* Candidate 1: the body_fetch stage's own frontier cursor — the class
     * this Condition originally healed (validate_headers led body_fetch with
     * no observed body). */
    int frontier = frontier_missing_target(db, ms, &target_hash);
    if (frontier == BFMHD_FRONTIER_BUSY && !tip_recent)
        return false;
    if (frontier != BFMHD_FRONTIER_BUSY &&
        frontier_repair_due(frontier, &target_hash, tip_recent)) {
        target = frontier;
        route = BFMHD_TARGET_BEST_HEADER;
    }

    /* Candidate 2: an ARBITRARY mid-chain height the reducer is stuck
     * re-reading — utxo_apply's select-idle record, the same signal the
     * sibling have_data_unreadable Condition targets. Once that Condition
     * clears the provably-bogus HAVE_DATA flag there, the frontier-cursor
     * candidate above never matches it (body_fetch's own cursor has long
     * since passed that height), so this is the path that re-queues the P2P
     * fetch for it. Prefer the lower of the two candidates. */
    consider_select_idle_candidate(ms, tip_recent, &target, &target_hash,
                                   &route);

    /* Candidate 3: a canonical read failure explicitly recorded by the
     * reducer or background full validator. The sibling
     * have_data_unreadable Condition retains this note after clearing the
     * false HAVE_DATA flag, so it is the durable handoff to peer refetch.
     * Explicit disk-failure evidence is actionable without a grace period. */
    consider_recorded_read_failure_candidate(ms, &target, &target_hash,
                                             &route);

    if (target < 0)
        return false;

    atomic_store(&g_target_at_detect, target);
    g_target_hash = target_hash;
    atomic_store(&g_target_hash_valid, true);
    atomic_store(&g_target_route, route);
    return true;
}

static bool target_converged_or_busy(sqlite3 *db, struct main_state *ms,
    int target, enum bfmhd_target_route route, const struct uint256 *hash)
{
    bool busy = false;
    bool converged = (route == BFMHD_TARGET_BEST_HEADER && db &&
        stage_repair_body_fetch_observed_hash(db, target, hash)) ||
        target_has_readable_data(db, ms, target, route, hash, &busy);
    return converged || busy;
}

static bool remedy_capture_usable(int *target, enum bfmhd_target_route *route)
{
    *target = atomic_load(&g_target_at_detect);
    *route = (enum bfmhd_target_route)atomic_load(&g_target_route);
    return *target >= 0 && *route != BFMHD_TARGET_NONE &&
        atomic_load(&g_target_hash_valid);
}

/* Re-prove detect's exact identity before asking the shared queue path.
 * A concurrent best-header switch is safe but belongs to the next detect
 * tick, never to this captured remedy. */
static bool remedy_identity_still_exact(struct main_state *ms, int target,
    enum bfmhd_target_route route)
{
    if (route == BFMHD_TARGET_BEST_HEADER) {
        enum body_fetch_exact_authority_state state =
            BODY_FETCH_EXACT_BEST_ABSENT;
        return body_fetch_exact_authority_resolve(
            progress_store_db(), ms, target, &g_target_hash, &state) != NULL;
    }
    zcl_mutex_lock(&ms->cs_main);
    bool exact = active_target_for_hash_locked(ms, target, &g_target_hash) != NULL;
    zcl_mutex_unlock(&ms->cs_main);
    return exact;
}

static struct zcl_result remedy_queue_checked(int target,
    enum bfmhd_target_route route, bool *queued)
{
    if (route == BFMHD_TARGET_BEST_HEADER)
        return sync_monitor_queue_best_header_body_checked(
            target, &g_target_hash,
            "condition:body_fetch_missing_have_data untracked frontier",
            queued);
    return sync_monitor_queue_active_frontier_body_checked(
        target, "condition:body_fetch_missing_have_data mid-chain", queued);
}

static void remedy_log_outcome(int target, enum bfmhd_target_route route,
    bool queued)
{
    LOG_WARN("condition",
             "[condition:body_fetch_missing_have_data] %s h=%d route=%s",
             queued ? "queued" : "skipped (body already present, nothing "
                                 "queued)",
             target, route == BFMHD_TARGET_BEST_HEADER ? "untracked_frontier"
                                                       : "active_read_failure");
}

static enum condition_remedy_result remedy_body_fetch_missing_have_data(void)
{
    int target;
    enum bfmhd_target_route route;
    if (!remedy_capture_usable(&target, &route))
        return COND_REMEDY_SKIP;

    struct main_state *ms = sync_monitor_main_state();
    if (!ms)
        return COND_REMEDY_FAILED;
    if (!remedy_identity_still_exact(ms, target, route))
        return COND_REMEDY_SKIP;

    /* Body receipt and this Condition run concurrently. Close the
     * detect-to-remedy race before entering sync_monitor's deliberately
     * forceful recovery path (peer wakeups, sync kick, and recovery
     * accounting). The exact durable body row witnesses only the canonical
     * best-header route; an active-frontier disk-failure note must still
     * ignore a stale height-keyed row and require readable bytes. */
#ifdef ZCL_TESTING
    if (g_before_remedy_recheck_fn)
        g_before_remedy_recheck_fn();
#endif
    sqlite3 *db = progress_store_db();
    if (target_converged_or_busy(db, ms, target, route, &g_target_hash))
        return COND_REMEDY_SKIP;

#ifdef ZCL_TESTING
    if (g_before_remedy_queue_fn)
        g_before_remedy_queue_fn();
#endif
    if (download_tracks_body(sync_monitor_download_manager(), &g_target_hash))
        return COND_REMEDY_SKIP;
    atomic_fetch_add(&g_remedy_calls, 1);
    bool queued = false;
    struct zcl_result r = remedy_queue_checked(target, route, &queued);
    if (!r.ok) {
        LOG_WARN("condition",
                 "[condition:body_fetch_missing_have_data] queue failed "
                 "h=%d code=%d msg=%s",
                 target, r.code, r.message);
        return COND_REMEDY_FAILED;
    }

    atomic_store(&g_last_queued, queued);
    remedy_log_outcome(target, route, queued);
    return COND_REMEDY_OK;
}

static bool witness_body_fetch_missing_have_data(int64_t target_at_detect)
{
    (void)target_at_detect;

    int target = atomic_load(&g_target_at_detect);
    enum bfmhd_target_route route =
        (enum bfmhd_target_route)atomic_load(&g_target_route);
    sqlite3 *db = progress_store_db();
    if (route == BFMHD_TARGET_BEST_HEADER && db && target >= 0 &&
        atomic_load(&g_target_hash_valid) &&
        stage_repair_body_fetch_observed_hash(
            db, target, &g_target_hash))
        return true;

    struct main_state *ms = sync_monitor_main_state();
    if (!ms || target < 0)
        return false;
    bool busy = false;
    return atomic_load(&g_target_hash_valid) &&
        target_has_readable_data(db, ms, target, route, &g_target_hash, &busy);
}

static struct condition c_body_fetch_missing_have_data = {
    .name = "body_fetch_missing_have_data",
    .severity = COND_CRITICAL,
    .poll_secs = 5,
    .backoff_secs = 30,
    .max_attempts = 5,
    .detect = detect_body_fetch_missing_have_data,
    .remedy = remedy_body_fetch_missing_have_data,
    .witness = witness_body_fetch_missing_have_data,
    .witness_window_secs = 60,
    /* External-resource fault (a present-but-unreadable/missing body must be
     * re-fetched from peers): re-arm on a cooldown so the re-queue keeps
     * retrying until the body lands, instead of latching operator_needed
     * forever. Pages once at the cap; never gives up. Mirrors peer_floor_violated. */
    .cooldown_secs = 600,
    .cooldown_max_rearms = 0,
};

void register_body_fetch_missing_have_data(void)
{
    if (!condition_register(&c_body_fetch_missing_have_data))
        LOG_WARN("condition", "body_fetch_missing_have_data registration failed");
}

#ifdef ZCL_TESTING
static int64_t bfmhd_test_no_select_idle_height(void) { return -1; } // raw-return-ok:test-stub-no-signal-sentinel
static bool bfmhd_test_no_select_idle_read_failure(void) { return false; }

struct block_index *body_fetch_missing_have_data_test_find_target_candidate(
    struct main_state *ms, int target, struct block_index *prev)
{
    return block_map_find_target_candidate(ms, target, prev);
}

void body_fetch_missing_have_data_test_reset(void)
{
    atomic_store(&g_target_at_detect, -1);
    atomic_store(&g_remedy_calls, 0);
    atomic_store(&g_last_queued, false);
    atomic_store(&g_target_route, BFMHD_TARGET_NONE);
    atomic_store(&g_target_hash_valid, false);
    atomic_store(&g_last_skip_state, BODY_FETCH_EXACT_READY);
    g_missing_frontier.height = -1;
    memset(&g_target_hash, 0, sizeof(g_target_hash));
    g_select_idle_height_fn = bfmhd_test_no_select_idle_height;
    g_select_idle_is_read_failure_fn = bfmhd_test_no_select_idle_read_failure;
    g_before_remedy_recheck_fn = NULL;
    g_before_remedy_queue_fn = NULL;
    condition_reset_state(&c_body_fetch_missing_have_data);
}

int body_fetch_missing_have_data_test_remedy_calls(void)
{
    return atomic_load(&g_remedy_calls);
}

bool body_fetch_missing_have_data_test_last_queued(void)
{
    return atomic_load(&g_last_queued);
}

const char *body_fetch_missing_have_data_test_last_skip_reason(void)
{
    return body_fetch_exact_authority_state_name(
        (enum body_fetch_exact_authority_state)
            atomic_load(&g_last_skip_state));
}

void body_fetch_missing_have_data_test_set_select_idle_stubs(
    int64_t (*height_fn)(void), bool (*is_read_failure_fn)(void))
{
    g_select_idle_height_fn =
        height_fn ? height_fn : bfmhd_test_no_select_idle_height;
    g_select_idle_is_read_failure_fn =
        is_read_failure_fn ? is_read_failure_fn
                           : bfmhd_test_no_select_idle_read_failure;
}

void body_fetch_missing_have_data_test_set_before_remedy_recheck(
    void (*fn)(void))
{
    g_before_remedy_recheck_fn = fn;
}

void body_fetch_missing_have_data_test_set_before_remedy_queue(
    void (*fn)(void))
{
    g_before_remedy_queue_fn = fn;
}
#endif
