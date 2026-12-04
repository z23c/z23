/* purpose: Select a complete, heavier local header fork for reducer repair. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "jobs/header_admit_adopt.h"
#include "header_admit_forward_rewind.h"
#include "jobs/stage_helpers.h"
#include "jobs/utxo_apply_delta.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "core/arith_uint256.h"
#include "event/event.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/log_throttle.h"
#include "util/stage.h"
#include "util/util.h"
#include "validation/main_state.h"
#include <limits.h>
#include <stdatomic.h>

static _Atomic uint64_t g_adoptions;

uint64_t header_admit_adoption_count(void)
{
    return atomic_load(&g_adoptions);
}

static bool refuse(const char *reason)
{
    static struct log_throttle throttle = LOG_THROTTLE_INIT;
    uint64_t repeats = 0;
    if (log_throttle_should_emit(&throttle, 0, platform_time_wall_unix(),
                                 60, &repeats))
        LOG_WARN("header_admit", "[header_admit] fork adoption refused: %s repeats=%llu; "
                 "the current chain is kept. If sync remains stalled, "
                 "check the reason above and earlier recovery messages.",
                 reason, (unsigned long long)repeats);
    return true;
}

static bool branch_bodies_available(struct block_index *best,
                                    struct block_index *fork)
{
    char datadir[2048];
    GetDataDir(true, datadir, sizeof(datadir));
    for (struct block_index *bi = best; bi && bi->nHeight > fork->nHeight;
         bi = bi->pprev) {
        if (!(bi->nStatus & BLOCK_HAVE_DATA) || block_has_any_failure(bi))
            return false;
        struct block body;
        block_init(&body);
        bool read = stage_default_block_reader(&body, bi, datadir, NULL);
        struct uint256 actual;
        if (read) block_get_hash(&body, &actual);
        bool match = read && bi->phashBlock && uint256_eq(&actual, bi->phashBlock);
        block_free(&body);
        if (!match) return false;
    }
    return true;
}

static void adoption_observe(struct block_index *tip, struct block_index *fork,
                             struct block_index *best)
{
    char th[65], fh[65], bh[65], tw[65], fw[65], bw[65];
    uint256_get_hex(tip->phashBlock, th);
    uint256_get_hex(fork->phashBlock, fh);
    uint256_get_hex(best->phashBlock, bh);
    arith_uint256_get_hex(&tip->nChainWork, tw);
    arith_uint256_get_hex(&fork->nChainWork, fw);
    arith_uint256_get_hex(&best->nChainWork, bw);
    atomic_fetch_add(&g_adoptions, 1);
    LOG_WARN("header_admit", "[header_admit] adopt tip=%s h=%d work=%s fork=%s h=%d work=%s target=%s h=%d work=%s",
             th, tip->nHeight, tw, fh, fork->nHeight, fw, bh, best->nHeight, bw);
    event_emitf(EV_REORG_START, 0,
                "header_admit adopt tip=%s h=%d work=%s fork=%s h=%d work=%s target=%s h=%d work=%s",
                th, tip->nHeight, tw, fh, fork->nHeight, fw, bh, best->nHeight, bw);
}

static const char *adoption_early_refusal(struct block_index *best,
                                           struct block_index *tip)
{
    if (!best || !tip || !best->phashBlock || !tip->phashBlock)
        return "missing best header or tip";
    if (arith_uint256_compare(&best->nChainWork, &tip->nChainWork) <= 0)
        return "work not strictly greater";
    if (best->nHeight <= tip->nHeight)
        return "target not taller";
    return NULL;
}

bool header_admit_adopt_heavier_fork(struct main_state *ms, sqlite3 *db,
                                     uint64_t cursor)
{
    if (!ms || !db) return refuse("missing state or database");
    if (utxo_reorg_reconcile_blocks_finalize(db))
        return refuse("reconcile pending");
    struct block_index *best = ms->pindex_best_header;
    struct block_index *tip = active_chain_cached_tip(&ms->chain_active);
    const char *early = adoption_early_refusal(best, tip);
    if (early) return refuse(early);
    struct block_index *fork = fork_point_below_tip(best, tip);
    if (!fork || !fork->phashBlock) return refuse("no fork below tip");
    if (!branch_bodies_available(best, fork)) return refuse("fork body missing or failed");
    uint64_t c = 0;
    if (!stage_cursor_read_or_zero(db, "utxo_apply", "header_admit", &c))
        return false; /* raw-return-ok:stage cursor reader logs the failure */
    if (c > INT_MAX) return refuse("utxo cursor out of range");
    const char *reason = NULL;
    if (!utxo_apply_reorg_gate((int)c, fork->nHeight, &reason))
        return refuse(reason ? reason : "unwind gate");
    if (header_admit_rewind_target_above_anchor(fork->nHeight + 1, cursor) < 0)
        return refuse("header rewind not permitted");
    if (!active_chain_move_window_tip(&ms->chain_active, fork))
        return refuse("window move refused");
    adoption_observe(tip, fork, best);
    return true;
}
