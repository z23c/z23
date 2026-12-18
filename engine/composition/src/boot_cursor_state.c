/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * OS-S2 boot cursors — see config/boot_cursor_state.h. Owns the node_state
 * cursor keys, the reorg clamp, the block-index fingerprint, and the
 * cursor-gated wrappers for the height-repair (#1) and nChainTx-propagation
 * (#2) boot passes. Keeping this logic here (not inline in boot.c) holds
 * boot.c under its line ceiling.
 */

#include "config/boot_cursor_state.h"

#include "services/block_index_integrity.h"
#include "services/block_index_loader.h"
#include "models/database.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/chain.h"
#include "core/uint256.h"
#include "core/arith_uint256.h"
#include "controllers/wallet_scan.h"
#include "jobs/tip_finalize_stage.h"
#include "util/safe_alloc.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Comparator for sorting block_index pointers by height (ascending). */
static int bcs_cmp_height(const void *a, const void *b)
{
    const struct block_index *pa = *(const struct block_index *const *)a;
    const struct block_index *pb = *(const struct block_index *const *)b;
    return (pa->nHeight > pb->nHeight) - (pa->nHeight < pb->nHeight);
}

uint64_t boot_block_index_fingerprint(const struct main_state *ms)
{
    if (!ms)
        return 0;
    uint64_t fp = 0;
    size_t it = 0;
    struct block_index *bi = NULL;
    while (block_map_next(&ms->map_block_index, &it, NULL, &bi)) {
        if (!bi)
            continue;
        uint64_t h = 0;
        if (bi->phashBlock)
            memcpy(&h, bi->phashBlock->data, sizeof(h)); /* first 8 hash bytes */
        h ^= (uint64_t)bi->nStatus;
        h ^= arith_uint256_get_low64(&bi->nChainWork);
        h ^= (uint64_t)(uint32_t)bi->nHeight << 1;
        h ^= (uint64_t)bi->nChainTx << 17;
        /* Order-independent accumulate (map iteration order is not stable). */
        fp += h;
        fp ^= (h << 7) | (h >> 57);
    }
    return fp;
}

void boot_cursor_clamp_on_reorg(struct node_db *ndb, int fork_height)
{
    if (!ndb || !ndb->open || fork_height < 0)
        return;
    int64_t floor = (int64_t)fork_height - 1;
    static const char *const int_keys[] = {
        BOOT_CUR_HEIGHTS, BOOT_CUR_NCHAINTX, BOOT_CUR_WALLET,
    };
    for (size_t i = 0; i < sizeof(int_keys) / sizeof(int_keys[0]); i++) {
        int64_t cur = -1;
        if (node_db_state_get_int(ndb, int_keys[i], &cur) && cur > floor)
            node_db_state_set_int(ndb, int_keys[i], floor);
    }
    /* The heights-count guard must not fast-skip a clamped index next boot;
     * zero it so #1 re-derives above the clamped high-water. */
    node_db_state_set_int(ndb, BOOT_CUR_HEIGHTS_CNT, 0);
}

/* ── Runtime reorg-clamp injection into tip_finalize ─────────────────── */

static struct node_db *g_reorg_clamp_ndb = NULL;

static void bcs_reorg_clamp_cb(int fork_height, void *user)
{
    (void)user;
    boot_cursor_clamp_on_reorg(g_reorg_clamp_ndb, fork_height);
}

void boot_cursor_install_reorg_clamp(struct node_db *ndb)
{
    g_reorg_clamp_ndb = ndb;
    tip_finalize_stage_set_reorg_clamp(ndb ? bcs_reorg_clamp_cb : NULL, NULL);
}

/* ── #1 — cursor-gated height repair ─────────────────────────────────── */

int boot_cursor_repair_heights(struct main_state *ms, struct node_db *ndb)
{
    if (!ms)
        return 0;

    int64_t heights_done = -1, heights_cnt = -1;
    if (ndb && ndb->open) {
        node_db_state_get_int(ndb, BOOT_CUR_HEIGHTS, &heights_done);
        node_db_state_get_int(ndb, BOOT_CUR_HEIGHTS_CNT, &heights_cnt);
    }

    /* Fast-skip only when the persisted count matches the live map size (no
     * entries added/removed since) AND a high-water is recorded. Any change
     * (import, reorg-clamp zeroing the count) falls through to a range walk. */
    int repaired = 0;
    int hmax = -1;
    bool covered = (heights_cnt == (int64_t)ms->map_block_index.size &&
                    heights_done >= 0);
    if (!covered)
        repaired = block_index_repair_heights_range(ms, (int)heights_done,
                                                    &hmax);
    else
        printf("[height-repair] cursor covers all %zu entries "
               "(upto=%lld) — skipping\n",
               ms->map_block_index.size, (long long)heights_done);

    if (repaired >= 0 && ndb && ndb->open && hmax > (int)heights_done) {
        node_db_state_set_int(ndb, BOOT_CUR_HEIGHTS, hmax);
        node_db_state_set_int(ndb, BOOT_CUR_HEIGHTS_CNT,
                              (int64_t)ms->map_block_index.size);
    }
    return repaired;
}

/* ── #2 — cursor-gated nChainTx propagation ──────────────────────────── */

/* True when `bi` carries transactions whose cumulative nChainTx is missing or
 * disagrees with its already-computed parent. */
static bool bcs_entry_needs_nchaintx(const struct block_index *bi)
{
    if (!bi || bi->nTx == 0)
        return false;
    if (bi->nChainTx == 0)
        return true;
    if (bi->nHeight > 0 && bi->pprev && bi->pprev->nChainTx > 0)
        return bi->nChainTx != bi->pprev->nChainTx + bi->nTx;
    return false;
}

/* Snapshot the live map entries into sorted[] (capacity cap, map iteration
 * order) and return how many pointers were stored. */
static size_t bcs_collect_block_indexes(struct main_state *ms,
                                        struct block_index **sorted,
                                        size_t cap)
{
    size_t it = 0, idx = 0;
    struct block_index *sp;
    while (block_map_next(&ms->map_block_index, &it, NULL, &sp))
        if (sp && idx < cap)
            sorted[idx++] = sp;
    return idx;
}

/* Linear-time height sort for dense non-negative height ranges (cold boots).
 * Returns false on allocation refusal so the caller falls back to qsort. */
static bool bcs_counting_sort_by_height(struct block_index **arr, size_t n,
                                        int min_h, int max_h)
{
    size_t span = (size_t)(max_h - min_h) + 1u;
    size_t *counts = zcl_calloc(span, sizeof(*counts),
                                "boot_cursor.nchaintx_counts");
    struct block_index **tmp = zcl_malloc(n * sizeof(*tmp),
                                          "boot_cursor.nchaintx_tmp");
    if (!counts || !tmp) {
        free(counts);
        free(tmp);
        return false; // raw-return-ok:fallback-to-qsort
    }
    for (size_t i = 0; i < n; i++)
        counts[(size_t)(arr[i]->nHeight - min_h)]++;
    size_t pos = 0;
    for (size_t h = 0; h < span; h++) {
        size_t c = counts[h];
        counts[h] = pos;
        pos += c;
    }
    for (size_t i = 0; i < n; i++)
        tmp[counts[(size_t)(arr[i]->nHeight - min_h)]++] = arr[i];
    memcpy(arr, tmp, n * sizeof(*arr));
    free(tmp);
    free(counts);
    return true;
}

static void bcs_sort_by_height(struct block_index **arr, size_t n)
{
    if (n <= 1)
        return;
    if (n > 4096) {
        int min_h = arr[0]->nHeight;
        int max_h = min_h;
        for (size_t i = 1; i < n; i++) {
            int h = arr[i]->nHeight;
            if (h < min_h) min_h = h;
            if (h > max_h) max_h = h;
        }
        if (min_h >= 0 && max_h >= min_h &&
            (uint64_t)(max_h - min_h) <= (uint64_t)n * 2u &&
            (max_h - min_h) < 20000000 &&
            bcs_counting_sort_by_height(arr, n, min_h, max_h))
            return;
    }
    qsort(arr, n, sizeof(*arr), bcs_cmp_height);
}

struct bcs_delta_buf {
    struct block_index **items;
    size_t len;
    size_t cap;
};

static bool bcs_delta_push(struct bcs_delta_buf *buf, struct block_index *bi)
{
    if (buf->len == buf->cap) {
        size_t max_items = SIZE_MAX / sizeof(*buf->items);
        if (buf->cap > max_items / 2u) {
            LOG_WARN("boot_cursor",
                     "nChainTx delta capacity overflow (%zu)", buf->cap);
            return false;
        }
        size_t next_cap = buf->cap ? buf->cap * 2u : 64u;
        struct block_index **grown = zcl_realloc(
            buf->items, next_cap * sizeof(*grown), "boot_cursor.nchaintx_delta");
        if (!grown) {
            LOG_WARN("boot_cursor",
                     "nChainTx delta alloc failed (cap=%zu)", next_cap);
            return false;
        }
        buf->items = grown;
        buf->cap = next_cap;
    }
    buf->items[buf->len++] = bi;
    return true;
}

static bool bcs_visit_above(struct block_index *bi, int64_t cursor,
                            struct bcs_delta_buf *buf, bool *needs,
                            size_t *inspected)
{
    (*inspected)++;
    if ((int64_t)bi->nHeight <= cursor)
        return true;
    if (bcs_entry_needs_nchaintx(bi))
        *needs = true;
    return bcs_delta_push(buf, bi);
}

static bool bcs_in_cold_span(const struct block_index *bi,
                             const struct block_index_flat_cold_span *span)
{
    uintptr_t addr = (uintptr_t)bi;
    return addr >= span->lo && addr < span->hi;
}

static bool bcs_collect_cold_exceptions(
    const struct block_index_flat_cold_span *span, int64_t cursor,
    struct bcs_delta_buf *buf, bool *needs, size_t *inspected)
{
    for (size_t i = 0; i < span->n_exceptions; i++) {
        struct block_index *ex = span->exceptions[i];
        if (!ex || !bcs_in_cold_span(ex, span))
            continue;
        if (!bcs_visit_above(ex, cursor, buf, needs, inspected))
            return false;
    }
    return true;
}

/* Single-pass O(delta) collection above `cursor`. When the boot-recorded cold
 * prefix has max_height <= cursor, cold entries are skipped without touching
 * their arena pages and only cold-span exceptions are inspected. */
static bool bcs_collect_above(struct main_state *ms, int64_t cursor,
                              struct bcs_delta_buf *buf, bool *needs,
                              size_t *inspected, bool *used_cold)
{
    struct block_index_flat_cold_span span;
    bool have_span = cursor >= 0 && block_index_flat_cold_span_view(ms, &span);
    bool skip_cold = have_span && span.valid && cursor >= (int64_t)span.max_height;
    *used_cold = skip_cold;
    *needs = false;
    *inspected = 0;

    bool ok = true;
    size_t it = 0;
    struct block_index *bi = NULL;
    while (ok && block_map_next(&ms->map_block_index, &it, NULL, &bi)) {
        if (!bi || (skip_cold && bcs_in_cold_span(bi, &span)))
            continue;
        ok = bcs_visit_above(bi, cursor, buf, needs, inspected);
    }
    if (ok && skip_cold)
        ok = bcs_collect_cold_exceptions(&span, cursor, buf, needs, inspected);
    if (have_span)
        block_index_flat_cold_span_release(&span);
    return ok;
}

/* True when a delta entry still lacks nChainTx because an ancestor at/below
 * the cursor was itself missing nChainTx (corrupted/stale cursor). */
static bool bcs_has_unresolved_parent(struct block_index *const *arr, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        const struct block_index *b = arr[i];
        if (b->nTx > 0 && b->nChainTx == 0 &&
            b->pprev && b->pprev->nChainTx == 0)
            return true;
    }
    return false;
}

/* Apply the per-entry nChainTx rule to one height-sorted block; returns 1
 * when the entry was stamped and 0 when it already held the right value. */
static int bcs_update_entry_nchaintx(struct block_index *b)
{
    if (b->nHeight == 0) {
        if (b->nChainTx == 0 && b->nTx > 0) {
            b->nChainTx = b->nTx;
            return 1;
        }
    } else if (b->pprev && b->pprev->nChainTx > 0 && b->nTx > 0) {
        unsigned int expected = b->pprev->nChainTx + b->nTx;
        if (b->nChainTx != expected) {
            b->nChainTx = expected;
            return 1;
        }
    }
    return 0;
}

/* Run up to five ascending-height propagation passes over sorted[0..n);
 * returns the total number of entries stamped. */
static int bcs_propagate_nchaintx_passes(struct block_index **sorted,
                                         size_t n,
                                         const struct block_index_flat_cold_span *span,
                                         bool *cold_dirtied)
{
    int total = 0;
    for (int pass = 0; pass < 5; pass++) {
        int propagated = 0;
        for (size_t i = 0; i < n; i++) {
            int updated = bcs_update_entry_nchaintx(sorted[i]);
            propagated += updated;
            if (updated && span && span->valid &&
                bcs_in_cold_span(sorted[i], span))
                *cold_dirtied = true;
        }
        total += propagated;
        if (propagated == 0)
            break;
    }
    return total;
}

static bool bcs_propagate_full(struct main_state *ms,
                               const struct block_index_flat_cold_span *span,
                               bool *cold_dirtied, size_t *out_sorted,
                               int *out_total)
{
    size_t n = ms->map_block_index.size;
    struct block_index **sorted =
        zcl_malloc(n * sizeof(*sorted), "boot_cursor.nchaintx_sorted");
    if (!sorted) {
        LOG_WARN("boot_cursor",
                 "nChainTx full sort alloc failed for %zu entries", n);
        return false;
    }
    n = bcs_collect_block_indexes(ms, sorted, n);
    bcs_sort_by_height(sorted, n);
    *out_sorted = n;
    *out_total = bcs_propagate_nchaintx_passes(sorted, n, span, cold_dirtied);
    free(sorted);
    return true;
}

static void bcs_stamp_nchaintx_cursor(struct main_state *ms,
                                      struct node_db *ndb, bool complete,
                                      int64_t nct_upto)
{
    /* Stamp the cursor to the active tip height once the index is proven
     * contiguous-complete above the old cursor. */
    int tip_h = active_chain_height(&ms->chain_active);
    if (complete && ndb && ndb->open && (int64_t)tip_h > nct_upto)
        node_db_state_set_int(ndb, BOOT_CUR_NCHAINTX, tip_h);
}

#ifdef ZCL_TESTING
static struct boot_cursor_nchaintx_stats g_bcs_nchaintx_stats;

void boot_cursor_nchaintx_last_stats(struct boot_cursor_nchaintx_stats *out)
{
    if (out)
        *out = g_bcs_nchaintx_stats;
}
#endif

void boot_cursor_propagate_nchaintx(struct main_state *ms, struct node_db *ndb)
{
    if (!ms || ms->map_block_index.size <= 100)
        return;

    int64_t nct_upto = -1;
    if (ndb && ndb->open)
        node_db_state_get_int(ndb, BOOT_CUR_NCHAINTX, &nct_upto);

    struct bcs_delta_buf delta = {0};
    bool needs = false, used_cold = false, fell_back_full = false;
    size_t inspected = 0, sorted_n = 0;
    int total = 0;

    bool complete = bcs_collect_above(ms, nct_upto, &delta, &needs,
                                      &inspected, &used_cold);
    if (complete && !needs) {
        printf("nChainTx already computed above cursor h=%lld, skipping "
               "propagation\n", (long long)nct_upto);
    } else if (complete) {
        struct block_index_flat_cold_span span = {0};
        (void)block_index_flat_cold_span_view(ms, &span);
        bool cold_dirtied = false;
        bcs_sort_by_height(delta.items, delta.len);
        sorted_n = delta.len;
        total = bcs_propagate_nchaintx_passes(delta.items, delta.len, &span,
                                              &cold_dirtied);
        if (nct_upto >= 0 && bcs_has_unresolved_parent(delta.items, delta.len)) {
            fell_back_full = true;
            int full_total = 0;
            complete = bcs_propagate_full(ms, &span, &cold_dirtied, &sorted_n,
                                          &full_total);
            total += full_total;
        }
        if (cold_dirtied)
            block_index_flat_cold_span_mark_scan_dirty(ms, NULL);
        block_index_flat_cold_span_release(&span);
        if (complete && total > 0)
            printf("nChainTx propagated for %d blocks\n", total);
    }
    free(delta.items);

#ifdef ZCL_TESTING
    g_bcs_nchaintx_stats = (struct boot_cursor_nchaintx_stats){
        .inspected = inspected,
        .sorted = sorted_n,
        .propagated = total,
        .used_cold_span = used_cold,
        .fell_back_full = fell_back_full,
    };
#else
    (void)inspected; (void)sorted_n; (void)used_cold; (void)fell_back_full;
#endif

    bcs_stamp_nchaintx_cursor(ms, ndb, complete, nct_upto);
}

/* ── #4 — cursor-gated wallet block scan ─────────────────────────────── */

int boot_cursor_wallet_scan_start(bool have_cursor, int64_t cursor,
                                  bool have_ks, uint64_t stored_fp,
                                  uint64_t cur_fp, int tip_h)
{
    /* No durable cursor (an old wallet datadir predating this cursor) or a
     * changed keyset (a key import/removal makes prior partial scans incomplete
     * for the new keys): one full scan from genesis. Otherwise re-scan only the
     * delta above the cursor. */
    if (!have_cursor || cursor < 0 || !have_ks || stored_fp != cur_fp)
        return 0;
    if (cursor >= (int64_t)tip_h)
        return tip_h + 1;                 /* already scanned to tip → skip */
    return (int)cursor + 1;
}

int boot_cursor_scan_wallet(struct node_db *ndb,
                            const struct active_chain *chain,
                            struct wallet *w,
                            const char *datadir, int tip_h)
{
    if (!ndb || !ndb->open || !chain || !w || !datadir || tip_h <= 0)
        return 0;

    uint64_t cur_fp = wallet_scan_keyset_fp(w);
    int64_t cursor = -1, stored_fp_i = 0;
    bool have_cursor = node_db_state_get_int(ndb, BOOT_CUR_WALLET, &cursor);
    bool have_ks = node_db_state_get_int(ndb, BOOT_CUR_WALLET_KS, &stored_fp_i);

    int start = boot_cursor_wallet_scan_start(have_cursor, cursor, have_ks,
                                              (uint64_t)stored_fp_i, cur_fp,
                                              tip_h);
    if (start > tip_h)
        return 0;                         /* delta already covered — nothing to do */

    int found = wallet_scan_blocks(ndb, chain, w, datadir, start, tip_h);
    if (found < 0)
        return found;   /* scan error: leave the cursor unstamped, retry next boot */

    /* Persist the O(delta) cursor + keyset fp so the next boot scans only the
     * new tip delta (mirrors boot_cursor_repair_heights' high-water stamp). */
    node_db_state_set_int(ndb, BOOT_CUR_WALLET, tip_h);
    node_db_state_set_int(ndb, BOOT_CUR_WALLET_KS, (int64_t)cur_fp);
    return found;
}
