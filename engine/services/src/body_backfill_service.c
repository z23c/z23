// one-result-type-ok:body-backfill-pass-returns-a-count — both exported
// functions return a COUNT, not a status: body_backfill_pass returns the
// number of bodies it handed to the download manager, body_backfill_catch_up
// the number of census slices it ran. Both are measurements. Neither has a
// failure return to carry a reason in: every path that could not do its job
// publishes the fail-closed BODY_HISTORY_UNKNOWN verdict
// (storage/body_history.h) and logs, which is a louder and longer-lived
// signal than a zcl_result the caller would discard. The fallible surfaces
// they call (body_history_census_fold, body_history_save) route through
// LOG_FAIL in engine/modules/storage/src/body_history.c.
//
// repair-rung-ok:test_bh_at_tip_requires_proven_history — this is a backfill
// rung and there is no writer to fix instead. The missing bodies were never
// written by anything: a checkpoint- or snapshot-seeded datadir legitimately
// starts above them, so refetching from peers is the only way they can ever
// exist locally. What WAS a producer defect is the false claim built on top
// of that hole — syncsvc_plan_periodic_tip_state must not publish AT_TIP for a
// node missing bodies. It refuses to emit the claim unless coverage is
// positively COMPLETE, and the cited test pins it for a known hole AND for
// unmeasured coverage.

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * body_backfill_service — the below-tip half of block-body acquisition.
 *
 * gap_fill_service walks [tip+1, best_header]: strictly ABOVE the tip, by
 * construction. This file is the other direction: heights below the tip.
 *
 * It is a DRIVER, not a second downloader. The census algebra is
 * storage/body_history.h, the have-data record is body_coverage's one
 * global map, and the download primitives are dl_queue_blocks /
 * dl_is_in_flight — the same ones gap_fill uses. It runs on gap_fill's
 * worker thread (see gap_fill_thread_main) so there is no second cadence,
 * no second supervisor child, and no second cursor discipline.
 */

#include "services/body_backfill_service.h"

#include "platform/time_compat.h"
#include "chain/chain.h"
#include "core/uint256.h"
#include "event/event.h"
#include "jobs/node_pace.h"
#include "jobs/tip_finalize_stage.h"
#include "net/download.h"
#include "storage/body_coverage.h"
#include "storage/body_history.h"
#include "storage/progress_store.h"
#include "support/log_throttle.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/sync.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Locking: cs_main is held only across the probe loop (array indexing and
 * flag reads, no allocation, no download-manager call). The coverage locks
 * are taken after it is released, and every dl_* call happens outside both.
 */

/* Additional producer-side throttle. The download manager independently
 * enforces the hard history lane limits and forward-first assignment. */
#define BODY_HISTORY_QUEUE_HEADROOM 256

enum bb_backfill_mode {
    BB_BACKFILL_THROTTLED = 0,
    BB_BACKFILL_OFF,
    BB_BACKFILL_NORMAL,
};

static enum bb_backfill_mode bb_backfill_mode(void)
{
    const char *mode = body_history_backfill_policy();
    if (strcmp(mode, "off") == 0)
        return BB_BACKFILL_OFF;
    if (strcmp(mode, "normal") == 0)
        return BB_BACKFILL_NORMAL;
    return BB_BACKFILL_THROTTLED;
}

struct bb_probe_ctx {
    struct main_state *ms; /* cs_main is held by the caller for the walk */
    struct block_index *anchor; /* the authority tip row, resolved pre-lock */
};

/* Resolve one height of the active chain. The published chain[] window is
 * the first authority; where it has holes the tip's own ancestry answers.
 * A restore whose disk ancestry rebuild stops early leaves the container
 * holed two ways at once — the tip slot empty while the height stays
 * published, or the window retracted to the seed — while the tip authority
 * still names the tip and the block index still holds every row of its
 * pprev chain. The anchor is that authority's tip row (active_chain_tip,
 * the same source the pass's window bound comes from), handed in by the
 * caller because resolving it can enter progress_store_tx_lock on the
 * unregistered-authority fallback, which must not nest inside cs_main.
 * block_index_get_ancestor walks the anchor's chain by skip pointer — the
 * same O(log n) lookup gap_fill_window_walk_start uses — so the census
 * measures those heights instead of reporting the whole below-tip range
 * unmeasured and never requesting the bodies. */
static struct block_index *bb_resolve_height(const struct main_state *ms,
                                             struct block_index *anchor,
                                             int height)
{
    struct block_index *bi = active_chain_at(&ms->chain_active, height);
    if (bi && bi->nHeight == height)
        return bi;

    if (!anchor || anchor->nHeight < height)
        return NULL;
    struct block_index *anc = block_index_get_ancestor(anchor, height);
    return anc && anc->nHeight == height ? anc : NULL;
}

/* The anchor a hollow restore leaves unanswered. active_chain_tip answers
 * NULL when the registered authority names no map row and no chain[] slot
 * holds the tip, yet active_chain_height still publishes the tip — the same
 * boot a kill-restore leaves when its disk ancestry rebuild stops early: the
 * height survives through the authority's get_height or the durable
 * MAX(tip_finalize_log ok=1) fallback while the container never filled. The
 * window bound already trusts that durable authority, so resolve the row it
 * names (tip_finalize_stage_resolve_durable_tip — the same resolver
 * rebuild_seed_tip uses at boot) and let the census walk that row's
 * ancestry. Fail-closed throughout: no progress store, no resolvable pair,
 * a pair above the window bound, or a row whose height disagrees with the
 * map leaves the anchor NULL and the window honestly unmeasured. Outside
 * cs_main by contract: the resolver takes progress_store_tx_lock. */
static struct block_index *bb_durable_anchor(const struct main_state *ms,
                                             int tip_h)
{
    sqlite3 *db = progress_store_db();
    int h = -1;
    uint8_t hash[32];
    if (!db || tip_h < 0)
        return NULL;
    if (!tip_finalize_stage_resolve_durable_tip(db, &h, hash))
        return NULL;
    if (h < 0 || h > tip_h)
        return NULL;
    struct uint256 th;
    memcpy(th.data, hash, 32);
    struct block_index *row = block_map_find(&ms->map_block_index, &th);
    return (row && row->nHeight == h) ? row : NULL;
}

/* Probe one height against the in-memory active chain — the same authority
 * `z23 dumpstate block_index <h>` reports, and the only one that
 * distinguishes a body on disk from a header row.
 *
 * Anything that is not a positive read returns INDETERMINATE. A height
 * neither window nor ancestry resolves, or a missing block hash, is
 * "I could not look", and body_history_census_fold leaves those heights
 * unmeasured. It must never fall through to MISSING (which would invent
 * holes) or to HAVE (which would invent coverage). */
static enum body_history_probe bb_probe(int64_t height,
                                        struct uint256 *out_hash,
                                        void *ctx)
{
    struct bb_probe_ctx *pc = (struct bb_probe_ctx *)ctx;
    if (!pc || !pc->ms || height < 0 || height > INT32_MAX)
        return BODY_HISTORY_PROBE_INDETERMINATE;

    struct block_index *bi = bb_resolve_height(pc->ms, pc->anchor,
                                               (int)height);
    if (!bi || bi->nHeight != (int)height || !bi->phashBlock)
        return BODY_HISTORY_PROBE_INDETERMINATE;

    if (bi->nStatus & BLOCK_HAVE_DATA)
        return BODY_HISTORY_PROBE_HAVE;

    if (out_hash)
        *out_hash = *bi->phashBlock; /* value copy under cs_main */
    return BODY_HISTORY_PROBE_MISSING;
}

static bool bb_queue_has_room(struct download_manager *dm,
                              enum bb_backfill_mode mode)
{
    uint64_t in_flight = 0, queued = 0;

    if (mode == BB_BACKFILL_NORMAL)
        return true;
    dl_get_stats(dm, NULL, NULL, NULL, &in_flight, &queued);
    return queued <= BODY_HISTORY_QUEUE_HEADROOM &&
           in_flight < dl_get_max_in_flight_total() / 4;
}

/* Birthday floor: bodies below this height are never requested. Default 0
 * (whole chain). Set once at wiring time by a caller that knows a wallet
 * birthday; read atomically by every pass. */
static _Atomic int64_t g_bb_floor_height;

void body_backfill_set_floor_height(int64_t height)
{
    atomic_store(&g_bb_floor_height, height > 0 ? height : 0);
}

int64_t body_backfill_floor_height(void)
{
    return atomic_load(&g_bb_floor_height);
}

/* Collect missing entries of the window at or above the floor only: the
 * below-floor prefix is skipped BEFORE the collect cap applies, so heights
 * under the floor can never consume the enqueue budget. */
static size_t bb_collect_above_floor(int64_t lo, const uint8_t *classes,
                                     const struct uint256 *hashes, size_t n,
                                     struct uint256 *eh, int32_t *ehh,
                                     size_t cap)
{
    int64_t floor_h = body_backfill_floor_height();
    size_t skip = 0;

    if (lo < floor_h) {
        int64_t gap = floor_h - lo;
        if (gap >= (int64_t)n)
            return 0;
        skip = (size_t)gap;
    }
    return body_history_census_collect_missing(lo + (int64_t)skip,
                                               classes + skip, hashes + skip,
                                               n - skip, eh, ehh, cap);
}

static size_t bb_drop_in_flight(struct download_manager *dm,
                                struct uint256 *hashes, int32_t *heights,
                                size_t n)
{
    size_t keep = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        if (dl_is_in_flight(dm, &hashes[i]))
            continue;
        hashes[keep] = hashes[i];
        heights[keep] = heights[i];
        keep++;
    }
    return keep;
}

/* node_pace: history is optional work. A host that asked the node to cool
 * (gentle or pause) gets no new below-tip requests; the census still runs so
 * the verdict stays fresh, and requests already in flight finish. */
static bool bb_pace_allows(void)
{
    node_pace_poll();
    return node_pace_get() == NODE_PACE_NORMAL;
}

static bool bb_may_enqueue(enum bb_backfill_mode mode, bool folded, bool held)
{
    return mode != BB_BACKFILL_OFF && folded && !held && bb_pace_allows();
}

/* One enqueue line per minute; the count is the enqueue passes so far. */
#define BB_ENQUEUE_LOG_SECS 60
static struct log_throttle g_bb_enqueue_log = LOG_THROTTLE_INIT;

static void bb_note_enqueued(size_t added, int64_t lo, size_t n, int tip_h,
                             const char *why, body_backfill_wake_fn wake,
                             void *wake_ctx)
{
    const char *label = why ? why : "census";

    body_history_global_lock();
    body_history_global_census()->blocks_enqueued += (uint64_t)added;
    body_history_global_unlock();
    uint64_t reps = 0;
    if (log_throttle_should_emit(&g_bb_enqueue_log, 0, platform_time_wall_unix(),
                                 BB_ENQUEUE_LOG_SECS, &reps))
        LOG_INFO("body_backfill",
                 "[body-history] backfill queued %zu below-tip "
                 "bodies (%s window [%lld..%lld] tip=%d, passes=%llu)",
                 added, label, (long long)lo,
                 (long long)(lo + (int64_t)n - 1), tip_h,
                 (unsigned long long)reps);
    event_emitf(EV_BLOCK_REQUESTED, 0,
                "body_history backfill queued=%zu lo=%lld "
                "hi=%lld tip=%d why=%s",
                added, (long long)lo,
                (long long)(lo + (int64_t)n - 1), tip_h, label);
    if (wake)
        wake(wake_ctx);
}

/* Hand a probed window's missing hashes to the history download lane.
 * Returns the number actually accepted by the download manager. */
static int bb_try_enqueue(struct download_manager *dm,
                          const uint8_t *classes,
                          const struct uint256 *hashes, size_t n, int64_t lo,
                          int tip_h, enum bb_backfill_mode mode,
                          const char *why, body_backfill_wake_fn wake,
                          void *wake_ctx)
{
    size_t enq_cap;
    struct uint256 *eh;
    int32_t *ehh;
    size_t keep;
    size_t added;

    if (!dm || !classes || !hashes || n == 0 || lo < 0)
        return 0;
    if (!bb_queue_has_room(dm, mode))
        return 0;

    enq_cap = (mode == BB_BACKFILL_NORMAL)
                  ? BODY_HISTORY_ENQUEUE_MAX_NORMAL
                  : BODY_HISTORY_ENQUEUE_MAX;
    eh = zcl_malloc(enq_cap * sizeof(*eh), "body_history_enq_h");
    ehh = zcl_malloc(enq_cap * sizeof(*ehh), "body_history_enq_n");
    if (!eh || !ehh) {
        free(eh);
        free(ehh);
        LOG_WARN("body_backfill",
                 "[body-history] backfill alloc failed — census "
                 "verdict still published");
        return 0;
    }

    keep = bb_drop_in_flight(
        dm, eh, ehh,
        bb_collect_above_floor(lo, classes, hashes, n, eh, ehh,
                               enq_cap));
    added = 0;
    if (keep > 0)
        added = dl_queue_blocks_class(dm, eh, ehh, keep, DL_WORK_HISTORY);
    if (added > 0)
        bb_note_enqueued(added, lo, n, tip_h, why, wake, wake_ctx);
    free(eh);
    free(ehh);
    return (int)added;
}

/* Probe [fill_lo, fill_hi] against the live index and enqueue missing
 * bodies. Does not move the census cursor — this is a fill of a hole the
 * census already named, not a measurement step. */
static int bb_enqueue_range(struct main_state *ms, struct download_manager *dm,
                            struct block_index *anchor,
                            int64_t fill_lo, int64_t fill_hi, int tip_h,
                            enum bb_backfill_mode mode, const char *why,
                            body_backfill_wake_fn wake, void *wake_ctx)
{
    if (!ms || !dm || fill_lo < 0 || fill_lo > fill_hi)
        return 0;

    size_t cap = (size_t)(fill_hi - fill_lo + 1);
    uint8_t *classes = zcl_malloc(cap, "body_history_fill_cls");
    struct uint256 *hashes =
        zcl_malloc(cap * sizeof(*hashes), "body_history_fill_h");
    if (!classes || !hashes) {
        free(classes);
        free(hashes);
        LOG_WARN("body_backfill",
                 "[body-history] %s fill [%lld..%lld]: not enough memory to request missing block bodies; free memory and let sync retry",
                 why ? why : "range", (long long)fill_lo,
                 (long long)fill_hi);
        return 0;
    }

    struct bb_probe_ctx pc = { .ms = ms, .anchor = anchor };
    zcl_mutex_lock(&ms->cs_main);
    size_t n = body_history_census_probe_window(fill_lo, fill_hi, bb_probe,
                                                &pc, classes, hashes, cap);
    zcl_mutex_unlock(&ms->cs_main);
    /* The hole-directed probe is fresh evidence too. Without folding it,
     * repaired bodies leave lowest_missing pinned to an already-held window
     * until the descending census returns. Keep its cursor unchanged. */
    struct body_history_pass_result res;
    struct body_history_verdict verdict;
    body_history_global_lock();
    bool folded = body_history_census_fold(body_history_global_census(),
                                           body_coverage_global_map(),
                                           body_history_global_measured(),
                                           fill_lo, classes, n, &res);
    bool evaluated = folded && body_history_evaluate(
        body_coverage_global_map(), body_history_global_measured(),
        0, (int64_t)tip_h, &verdict);
    body_history_global_unlock();
    body_history_publish(evaluated ? &verdict : NULL);
    int enqueued = evaluated
        ? bb_try_enqueue(dm, classes, hashes, n, fill_lo, tip_h,
                          mode, why, wake, wake_ctx) : 0;
    free(classes);
    free(hashes);
    return enqueued;
}

/* A hole below the birthday floor is not ours to fill: aim at the floor. */
static int64_t bb_clamp_lowest(int64_t lowest)
{
    int64_t floor_h = body_backfill_floor_height();
    return (lowest >= 0 && lowest < floor_h) ? floor_h : lowest;
}

/* Request missing bodies after one census pass. Prefer the current window
 * when it contains the lowest hole; otherwise probe that hole without
 * moving the census cursor. */
static int bb_enqueue_after_census(
    struct main_state *ms, struct download_manager *dm,
    struct block_index *anchor, bool may_enqueue,
    const uint8_t *classes, const struct uint256 *hashes, size_t n,
    int64_t lo, int64_t hi, int tip_h, enum bb_backfill_mode mode,
    const struct body_history_pass_result *res,
    const struct body_history_verdict *verdict,
    body_backfill_wake_fn wake, void *wake_ctx)
{
    int64_t lowest;
    int64_t fill_hi;
    int enqueued = 0;
    bool lowest_in_window;

    if (!may_enqueue || !res)
        return 0;
    lowest = bb_clamp_lowest(verdict ? verdict->lowest_missing : -1);
    if (lowest > (int64_t)tip_h)
        return 0; /* floor above the tip: nothing to request */
    lowest_in_window = lowest >= lo && lowest <= hi;
    if (res->missing > 0 && (lowest < 0 || lowest_in_window))
        enqueued = bb_try_enqueue(dm, classes, hashes, n, lo, tip_h, mode,
                                  "census", wake, wake_ctx);
    if (enqueued > 0 || lowest < 0 || lowest_in_window)
        return enqueued;
    fill_hi = lowest + BODY_HISTORY_CENSUS_BUDGET - 1;
    if (fill_hi > (int64_t)tip_h)
        fill_hi = (int64_t)tip_h;
    return bb_enqueue_range(ms, dm, anchor, lowest, fill_hi, tip_h, mode,
                            "lowest_missing", wake, wake_ctx);
}

/* Case predicates for bb_plan_pass, split out to keep its cyclomatic
 * complexity under the repo ceiling. */

/* Case A shape: a sweep already completed this boot and a small unmeasured
 * delta exists (a new tip block, or a height a BLOCK_HAVE_DATA clear site
 * put back to unmeasured via body_history_invalidate_height()). */
static bool bb_case_unmeasured_delta(const struct body_history_verdict *pre,
                                     const struct body_history_census *census)
{
    return census->sweeps_completed > 0 && pre->unmeasured_count > 0 &&
           pre->lowest_unmeasured >= 0;
}

/* Case B shape: the whole window is positively proven COMPLETE this boot. */
static bool bb_case_proven_complete(const struct body_history_verdict *pre)
{
    return pre->status == BODY_HISTORY_COMPLETE &&
           pre->missing_count == 0 && pre->unmeasured_count == 0;
}

/* Plan one census pass: the [lo, hi] window to probe and whether the
 * descending cursor drives it. Three shapes, in priority order:
 *
 *   A. A completed sweep plus an unmeasured delta (new tip block, or an
 *      invalidated height). Probe a budget window STARTING at the lowest
 *      unmeasured height. Driving the descending cursor to reach it is the
 *      objective-node-rss-mb regression: the cursor sits mid-chain in cold
 *      history, so healing one new tip height re-walked (and re-faulted,
 *      64 KB page at a time) the whole 640 MB cold prefix of
 *      .block_index.arena on every ~75 s block.
 *
 *   B. The window is 100% proven COMPLETE. Re-verify only the hot tip band
 *      [tip-BUDGET+1, tip]: the newest ~4,096 rows (~884 KB, well inside
 *      the arena's 64 MB hot window), zero cold pages.
 *
 *   C. Anything else: the initial boot sweep (sweeps_completed == 0), a
 *      window with positively-missing bodies, or a pre-evaluation that
 *      could not run, keeps the exact existing descending census_plan
 *      walk, cursor and all: the shape that hunts for holes the node has
 *      not named yet.
 *
 * Called under body_history_global_lock(); the caller owns the bracket. */
static bool bb_plan_pass(struct body_history_census *census, int64_t tip_h,
                         int64_t *lo, int64_t *hi, bool *advance_cursor)
{
    struct body_history_verdict pre_v;
    bool pre_ok;

    if (!census || !lo || !hi || !advance_cursor || tip_h < 0)
        return false;
    *advance_cursor = false;

    pre_ok = body_history_evaluate(body_coverage_global_map(),
                                   body_history_global_measured(),
                                   0, tip_h, &pre_v);

    if (pre_ok && bb_case_unmeasured_delta(&pre_v, census)) {
        *lo = pre_v.lowest_unmeasured;
        *hi = *lo + BODY_HISTORY_CENSUS_BUDGET - 1;
        if (*hi > tip_h)
            *hi = tip_h;
        return true;
    }

    if (pre_ok && bb_case_proven_complete(&pre_v)) {
        *lo = tip_h >= BODY_HISTORY_CENSUS_BUDGET
                  ? tip_h - BODY_HISTORY_CENSUS_BUDGET + 1
                  : 0;
        *hi = tip_h;
        return true;
    }

    if (!body_history_census_plan(census, 0, tip_h,
                                  BODY_HISTORY_CENSUS_BUDGET, lo, hi))
        return false;
    *advance_cursor = true;
    return true;
}

/* Count a pass that probed a targeted window (Case A or B of bb_plan_pass)
 * WITHOUT driving the descending cursor: the cursor is a sweep position
 * over cold-prefix evidence, not a work pointer to burn, so only the pass
 * bookkeeping and the window bounds move. Called under
 * body_history_global_lock() after a successful fold. Keeping passes++
 * here (not in the plan step) is what lets body_backfill_catch_up's
 * passes_now == passes stall guard keep ticking when one burst heals
 * several unmeasured deltas back-to-back. */
static void bb_note_fold_without_advance(struct body_history_census *census,
                                         int64_t lo, int64_t hi, int64_t tip_h)
{
    census->passes++;
    census->last_pass_lo = lo;
    census->last_pass_hi = hi;
    census->window_lo = 0;
    census->window_hi = tip_h;
}

/* One bounded census pass over [0, tip], plus a rate-limited enqueue of the
 * missing bodies it found. `tip_work_pending` is true when the above-tip
 * pass still has work; the census still RUNS (the report must stay fresh)
 * but the backfill holds off so live sync keeps the queue. `census_only`
 * does the same for the boot catch-up burst, which runs slices back-to-back.
 *
 * The enqueue half prefers the published lowest known hole over the current
 * census window. Otherwise a descending cursor (and the census-only burst)
 * can spend every enqueue-capable pass in a held tip band and never request
 * the hole that is pausing background validation.
 *
 * Returns the number of below-tip bodies handed to the download manager. */
int body_backfill_pass(struct main_state *ms, struct download_manager *dm,
                       bool tip_work_pending, bool census_only,
                       body_backfill_wake_fn wake, void *wake_ctx)
{
    if (!ms || !dm) {
        body_history_publish(NULL); /* not wired == not measured */
        return 0;
    }

    /* The window bound and the ancestry anchor name the SAME tip — the
     * authority — and both are read OUTSIDE cs_main: the authority path can
     * enter progress_store_tx_lock on its unregistered fallback, which must
     * never nest inside cs_main (the reducer reconcile order; see the lock
     * note in chain_restore_finalize). When no tip row answers (authority
     * names none, container hollow), the durable tip_finalize pair the bound
     * itself falls back to names the anchor — same lock rule, same source. */
    int tip_h = active_chain_height(&ms->chain_active);
    if (tip_h < 0) {
        body_history_publish(NULL);
        return 0;
    }
    struct block_index *anchor = active_chain_tip(&ms->chain_active);
    if (!anchor)
        anchor = bb_durable_anchor(ms, tip_h);

    int64_t lo = 0, hi = 0;
    bool advance_cursor = false;
    body_history_global_lock();
    bool planned = bb_plan_pass(body_history_global_census(),
                                (int64_t)tip_h, &lo, &hi, &advance_cursor);
    body_history_global_unlock();
    if (!planned) {
        body_history_publish(NULL);
        return 0;
    }

    size_t cap = (size_t)(hi - lo + 1);
    uint8_t *classes = zcl_malloc(cap, "body_history_classes");
    struct uint256 *hashes =
        zcl_malloc(cap * sizeof(*hashes), "body_history_hashes");
    if (!classes || !hashes) {
        free(classes);
        free(hashes);
        /* Out of memory is "could not look", not "nothing missing". */
        body_history_publish(NULL);
        LOG_WARN("body_backfill",
                 "[body-history] census pass [%lld..%lld] alloc failed — "
                 "coverage reported unknown",
                 (long long)lo, (long long)hi);
        return 0;
    }

    struct bb_probe_ctx pc = { .ms = ms, .anchor = anchor };
    zcl_mutex_lock(&ms->cs_main);
    size_t n = body_history_census_probe_window(lo, hi, bb_probe,
                                                &pc, classes, hashes, cap);
    zcl_mutex_unlock(&ms->cs_main);

    struct body_history_pass_result res;
    struct body_history_verdict verdict;
    memset(&res, 0, sizeof(res));
    memset(&verdict, 0, sizeof(verdict));
    verdict.lowest_missing = -1;
    verdict.lowest_unmeasured = -1;
    body_history_global_lock();
    struct body_history_census *census = body_history_global_census();
    bool folded = body_history_census_fold(census,
                                           body_coverage_global_map(),
                                           body_history_global_measured(),
                                           lo, classes, n, &res);
    if (folded) {
        if (advance_cursor)
            body_history_census_advance(census, lo, hi);
        else
            bb_note_fold_without_advance(census, lo, hi, (int64_t)tip_h);
    }
    bool evaluated = body_history_evaluate(body_coverage_global_map(),
                                           body_history_global_measured(),
                                           0, (int64_t)tip_h, &verdict);
    body_history_global_unlock();

    /* Publish outside the bracket (body_history_publish takes the lock).
     * A fold OR an evaluate that failed publishes UNKNOWN, never silence and
     * never the verdict.
     *
     * `folded` has to be in this condition, not just `evaluated`. A fold that
     * failed part-way (an allocation failure inside a range insert or split)
     * leaves the two maps holding a partially applied pass, and evaluating
     * those maps still succeeds — it would publish a confident verdict
     * derived from state the node knows is half-written. "The measurement
     * aborted" is a could-not-determine, exactly like a probe that could not
     * read the index. */
    body_history_publish((folded && evaluated) ? &verdict : NULL);

    enum bb_backfill_mode mode = bb_backfill_mode();
    bool may_enqueue = bb_may_enqueue(mode, folded, tip_work_pending || census_only);
    int enqueued = bb_enqueue_after_census(
        ms, dm, anchor, may_enqueue, classes, hashes, n, lo, hi, tip_h, mode,
        &res, evaluated ? &verdict : NULL, wake, wake_ctx);
    free(classes);
    free(hashes);
    return enqueued;
}

/* Snapshot what the census has actually DONE: passes folded, heights walked
 * (definite answers AND indeterminate ones — "looked at", not
 * "established"), and how wide the window it is walking is. The burst uses
 * it for its made-no-progress and one-window-per-burst bounds. */
static void bb_census_progress(uint64_t *passes, uint64_t *walked,
                               int64_t *window_heights)
{
    body_history_global_lock();
    const struct body_history_census *c = body_history_global_census();
    if (passes)
        *passes = c->passes;
    if (walked)
        *walked = c->heights_examined + c->heights_indeterminate;
    if (window_heights)
        *window_heights = (c->window_lo >= 0 && c->window_hi >= c->window_lo)
                              ? c->window_hi - c->window_lo + 1
                              : 0;
    body_history_global_unlock();
}

int body_backfill_catch_up(struct main_state *ms, struct download_manager *dm,
                           bool tip_work_pending,
                           body_backfill_abort_fn should_abort, void *abort_ctx,
                           body_backfill_wake_fn heartbeat, void *hb_ctx)
{
    /* The burst is pure catch-up work; it waits for a normal pace. */
    if (!bb_pace_allows())
        return 0;
    int64_t deadline_us =
        platform_time_monotonic_us() + BODY_HISTORY_CENSUS_BURST_MS * 1000;
    uint64_t passes = 0, walked_at_start = 0, walked = 0;
    int64_t window = 0;
    bb_census_progress(&passes, &walked_at_start, &window);

    int slices = 0;
    while (!body_history_window_fully_measured() &&
           !(should_abort && should_abort(abort_ctx)) &&
           platform_time_monotonic_us() < deadline_us) {
        (void)body_backfill_pass(ms, dm, tip_work_pending, true, NULL, NULL);
        slices++;

        uint64_t passes_now = 0;
        bb_census_progress(&passes_now, &walked, &window);
        /* A pass that folded nothing (no chain yet, unusable window,
         * allocation failure) will fold nothing on the next call either.
         * Stop rather than spin the thread against the deadline. */
        if (passes_now == passes)
            break;
        passes = passes_now;
        /* Once the burst has walked a whole window's worth of heights and
         * coverage is STILL not fully measured, more slices add nothing —
         * the shortfall is unreadable index entries, not un-run passes.
         * Leave it to the next tick and to the named blocker. */
        if (window > 0 && (int64_t)(walked - walked_at_start) >= window)
            break;
        if (heartbeat)
            heartbeat(hb_ctx);
    }
    return slices;
}
