/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: rewind the node.db projection cursor below a connected `blocks`
 * row that a reorg left off the active chain, so the catchup walk re-indexes
 * the winners.
 *
 * node_db_catchup_fork_rewind: the catchup cursor only ever advanced, so a
 * block indexed as tip and then reorged away kept its connected row while the
 * winner at that height never got one. Rewinding below the lowest such row
 * lets the ascending walk write the winners (db_block_save_canonical demotes
 * each same-height loser).
 */

// one-result-type-ok:cursor-rewind-predicates — every function here answers
// "was the cursor rewound" as a bool; each failure path logs its context, and
// the callers (catchup entry, backfill tick) only branch on the answer.

#include "node_db_catchup_internal.h"
#include "services/node_db_catchup_service.h"

#include "chain/chain.h"
#include "controllers/sync_controller.h" // shape-layer-ok:relocated-catchup-debt
#include "models/block.h"
#include "models/database.h"
#include "services/explorer_unwind_service.h"
#include "models/explorer_index.h"
#include "primitives/block.h"
#include "storage/disk_block_io.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/chainstate.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Maximum heights below the cursor inspected for a reorged-away row; a reorg
 * deeper than this is outside the node's reorg limit. The scan also stops
 * after CATCHUP_FORK_SCAN_EMPTY consecutive heights without a row (lean or
 * sparse tip), so an unindexed region costs a handful of lookups. */
#define CATCHUP_FORK_SCAN_DEPTH 4096
#define CATCHUP_FORK_SCAN_EMPTY 32

/* Is the connected row at h a loser the walk can replace? Only a hash
 * mismatch against an EXISTING active entry that has body data counts: no
 * entry (cursor above the active tip) has nothing to compare, and an entry
 * without BLOCK_HAVE_DATA would be re-walked as a lean hole without ever
 * replacing the loser, rewinding on every tick. */
static bool fork_row_is_stale(const struct active_chain *chain, int h,
                              const struct db_block *row, bool *agrees)
{
    *agrees = false;
    const struct block_index *pindex = active_chain_at(chain, h);
    if (!pindex || !pindex->phashBlock ||
        !(pindex->nStatus & BLOCK_HAVE_DATA))
        return false;
    *agrees = memcmp(row->hash, pindex->phashBlock->data, 32) == 0;
    return !*agrees;
}

/* Lowest stale connected row at or below `cursor`, walking down until the
 * first agreeing row; -1 when none. */
static int fork_lowest_stale_row(struct node_db *ndb,
                                 const struct active_chain *chain, int cursor)
{
    int floor_h = cursor > CATCHUP_FORK_SCAN_DEPTH
                      ? cursor - CATCHUP_FORK_SCAN_DEPTH : 0;
    int lowest_stale = -1;
    int empty_run = 0;
    for (int h = cursor; h >= floor_h && empty_run < CATCHUP_FORK_SCAN_EMPTY;
         h--) {
        struct db_block row;
        if (!db_block_find_by_height(ndb, h, &row)) {
            empty_run++;
            continue;
        }
        empty_run = 0;
        bool agrees = false;
        if (fork_row_is_stale(chain, h, &row, &agrees))
            lowest_stale = h;
        else if (agrees)
            break;
    }
    return lowest_stale;
}

/* What the unwind needs from the chain and the cursor it moves. The unwind
 * replays ZNAM / ZID / ZDIR operations from the common prefix, so it reads
 * blocks of the ACTIVE chain at or below the fork height; it prunes
 * `transactions` rows by comparing block hashes against the active chain
 * above it; and it moves the projection cursor to the fork before it lets
 * the catalog backfills run again. */
struct fork_block_source {
    struct node_db *ndb;
    const struct active_chain *chain;
    const char *datadir;
    const struct block_index *fork; /* NULL when the fork is genesis' parent */
    bool cursor_moved;
};

static bool fork_read_block(void *ctx, int height, struct block *out)
{
    const struct fork_block_source *r = ctx;
    const struct block_index *pindex = active_chain_at(r->chain, height);
    if (!pindex || !(pindex->nStatus & BLOCK_HAVE_DATA))
        return false;
    return read_block_from_disk_index(out, pindex, r->datadir);
}

static bool fork_active_hash(void *ctx, int height, uint8_t out[32])
{
    const struct fork_block_source *r = ctx;
    const struct block_index *pindex = active_chain_at(r->chain, height);
    if (!pindex || !pindex->phashBlock)
        return false;
    memcpy(out, pindex->phashBlock->data, 32);
    return true;
}

/* Rewind the projection cursor to the fork. Runs inside the unwind's fold
 * guard window (see explorer_unwind_chain.after_commit). */
static bool fork_move_cursor(void *ctx, int fork_h)
{
    struct fork_block_source *r = ctx;
    int current = -1;
    if (!node_db_sync_get_tip_height_checked(r->ndb, &current))
        return false; /* raw-return-ok:checked reader logs the error */
    if (current < fork_h) {
        r->cursor_moved = true; /* already below the fork: preserve the gap */
        return true;
    }
    if (fork_h < 0)
        r->cursor_moved = node_db_sync_reset_tip(r->ndb);
    else
        r->cursor_moved = r->fork && r->fork->phashBlock &&
                          node_db_sync_set_tip(r->ndb, r->fork->phashBlock->data,
                                               fork_h);
    return r->cursor_moved;
}

/* The history window of the derived catalogs must cover every reorg this scan
 * can detect, or an exact rewind would be impossible for a depth the
 * projection itself rewinds. The scan finds a stale row as deep as
 * cursor - CATCHUP_FORK_SCAN_DEPTH and the fork is the height below it. */
static_assert(CATCHUP_FORK_SCAN_DEPTH + 1 <= CATALOG_HISTORY_DEPTH,
              "catalog digest history must cover the deepest fork the scan "
              "can rewind to");

#ifdef ZCL_TESTING
static void (*g_before_fork_unwind)(struct node_db *);
void node_db_catchup_test_before_fork_unwind(void (*hook)(struct node_db *))
{
    g_before_fork_unwind = hook;
}
#endif

/* Shared failure policy: busy changes nothing and must be retried. Other
 * failures retain the pre-existing cursor/blocker policy. */
static bool fork_apply_unwind(struct fork_block_source *source, int fork_h,
                              struct explorer_unwind_chain *src, bool *deferred)
{
    struct explorer_unwind_report report;
    struct zcl_result unwound =
        explorer_index_unwind_above_chain(source->ndb, fork_h, src, &report);
    if (!unwound.ok && unwound.code == EXPLORER_UNWIND_ERR_BUSY) {
        *deferred = true;
        LOG_WARN("catchup", "reorg unwind to height %d deferred: %s", fork_h,
                 unwound.message);
        return false;
    }
    if (!unwound.ok)
        LOG_ERROR("catchup", "reorg unwind to height %d failed (%s): ZNAM/"
                  "ZID/ZDIR and token tables may still hold the losing "
                  "branch; run a reindex-explorer to rebuild them", fork_h,
                  unwound.message);
    if (!source->cursor_moved && unwound.code != EXPLORER_UNWIND_ERR_HOOK)
        (void)fork_move_cursor(source, fork_h);
    return source->cursor_moved;
}

/* Rewind the cursor to the highest height below `stale_h` that has an
 * active-chain slot (a sparse chain may lack the slot right below); none ->
 * from genesis. *fork_out receives the height rewound to.
 *
 * Before the cursor moves, everything the losing branch left in the
 * projection and the overlays is unwound to the fork (see
 * explorer_index_unwind_above_chain), and the cursor moves inside the same
 * fold-guard window. The unwind is one transaction. When it fails the cursor
 * is still rewound so the winner is indexed (the pre-fix behaviour) and the
 * failure is logged and raised as the named explorer.unwind_failed blocker.
 * When it cannot start because a catalog fold still holds its guard it
 * changed nothing: the cursor is NOT moved (a rewind without the unwind would
 * re-walk the winner over the loser's rows) and the next tick retries;
 * *deferred is set. */
static bool fork_rewind_below(struct node_db *ndb,
                              const struct active_chain *chain,
                              const char *datadir, int stale_h, int *fork_out,
                              bool *deferred)
{
    int fork_h = stale_h - 1;
    const struct block_index *fork = NULL;
    while (fork_h >= 0 && !(fork = active_chain_at(chain, fork_h)))
        fork_h--;
    *fork_out = fork_h;
    struct fork_block_source source = { ndb, chain, datadir,
                                        fork_h >= 0 ? fork : NULL, false };
    struct explorer_unwind_chain src = {
        .read = datadir ? fork_read_block : NULL,
        .active_hash = fork_active_hash,
        .after_commit = fork_move_cursor,
        .ctx = &source,
    };
#ifdef ZCL_TESTING
    if (g_before_fork_unwind) {
        void (*hook)(struct node_db *) = g_before_fork_unwind;
        g_before_fork_unwind = NULL;
        hook(ndb);
    }
#endif
    return fork_apply_unwind(&source, fork_h, &src, deferred);
}

struct known_fork_source {
    struct fork_block_source base; /* callbacks may use the shared prefix */
    struct block_index *const *displaced;
    int depth;
    const struct block_index **ancestors;
};

/* Replay requests ascending heights but pprev only goes down. Cache the
 * ancestor path in one walk so all subsequent lookups are constant time. */
static bool known_cache_ancestors(struct known_fork_source *r)
{
    const struct block_index *fork = r->base.fork;
    if (!fork || fork->nHeight < 0) return false;
    size_t n = (size_t)fork->nHeight + 1;
    r->ancestors = zcl_calloc(n, sizeof(*r->ancestors),
                              "known fork ancestors");
    if (!r->ancestors) return false; /* raw-return-ok:allocation logged */
    const struct block_index *p = fork;
    while (p && p->nHeight >= 0 && p->nHeight <= fork->nHeight) {
        r->ancestors[p->nHeight] = p;
        if (p->pprev && p->pprev->nHeight >= p->nHeight) break;
        p = p->pprev;
    }
    return true;
}

static bool known_read_block(void *ctx, int height, struct block *out)
{
    struct known_fork_source *r = ctx;
    if (!r->base.fork || height < 0 || height > r->base.fork->nHeight)
        return false;
    if (!r->ancestors && !known_cache_ancestors(r))
        return false;
    const struct block_index *p = r->ancestors[height];
    if (!p || !(p->nStatus & BLOCK_HAVE_DATA)) return false;
    return read_block_from_disk_index(out, p, r->base.datadir);
}

static bool known_displaced_hash(void *ctx, int height, uint8_t out[32])
{
    const struct known_fork_source *r = ctx;
    int fork_h = r->base.fork ? r->base.fork->nHeight : -1;
    int64_t i = (int64_t)height - fork_h - 1;
    if (i < 0 || i >= r->depth || !r->displaced[i]->phashBlock) return false;
    memcpy(out, r->displaced[i]->phashBlock->data, 32);
    return true;
}

static bool known_path_valid(const struct block_index *fork,
                             struct block_index *const *path, int depth)
{
    if (!path || depth < 1 || (fork && (fork->nHeight < 0 || !fork->phashBlock)))
        return false;
    const struct block_index *prev = fork;
    int64_t expected = fork ? (int64_t)fork->nHeight + 1 : 0;
    for (int i = 0; i < depth; i++, expected++) {
        if (!path[i] || !path[i]->phashBlock || path[i]->pprev != prev ||
            expected > INT_MAX || path[i]->nHeight != expected)
            return false;
        prev = path[i];
    }
    return true;
}

bool node_db_catchup_unwind_known_fork(struct node_db *ndb, const char *datadir,
                                       const struct block_index *fork,
                                       struct block_index *const *displaced,
                                       int depth, bool *deferred)
{
    if (!deferred) LOG_FAIL("catchup", "known fork unwind: missing deferred output");
    *deferred = false;
    if (!ndb || !ndb->open || !known_path_valid(fork, displaced, depth))
        LOG_FAIL("catchup", "known fork unwind: invalid db or displaced path "
                 "(fork=%d depth=%d)", fork ? fork->nHeight : -1, depth);
    int fork_h = fork ? fork->nHeight : -1;
    struct known_fork_source source = {
        .base = {.ndb = ndb, .datadir = datadir, .fork = fork},
        .displaced = displaced, .depth = depth,
    };
    struct explorer_unwind_chain src = {
        .read = datadir ? known_read_block : NULL,
        .displaced_hash = known_displaced_hash,
        .after_commit = fork_move_cursor,
        .ctx = &source,
    };
    bool ok = fork_apply_unwind(&source.base, fork_h, &src, deferred);
    free(source.ancestors);
    return ok;
}

int node_db_catchup_fork_rewind_at(struct node_db *ndb,
                                   const struct active_chain *chain, int cursor,
                                   const char *datadir)
{
    if (!ndb || !ndb->open || !chain || cursor < 0)
        return 0;
    int stale_h = fork_lowest_stale_row(ndb, chain, cursor);
    if (stale_h < 0)
        return 0;
    int fork_h = -1;
    bool deferred = false;
    bool ok = fork_rewind_below(ndb, chain, datadir, stale_h, &fork_h,
                                &deferred);
    if (deferred)
        return -1;  // raw-return-ok:fork_rewind_below logged the deferral
    LOG_WARN("catchup", "projection row at height %d is off the active "
             "chain (reorg); projection cursor %d -> %d %s", stale_h, cursor,
             fork_h, ok ? "rewound so the winner is re-indexed"
                        : "rewind FAILED");
    return ok ? 1 : 0;
}

bool node_db_catchup_service_rewind_stale_fork(struct node_db *ndb,
                                               const struct active_chain *chain,
                                               const char *datadir)
{
    int cursor = -1;
    if (!ndb || !ndb->open || !chain ||
        !node_db_sync_get_tip_height_checked(ndb, &cursor))
        return false;
    return node_db_catchup_fork_rewind_at(ndb, chain, cursor, datadir) > 0;
}
