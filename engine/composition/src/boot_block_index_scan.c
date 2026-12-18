/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Single-pass block-index scan helpers: the per-entry visitor that clears
 * BLOCK_FAILED and tracks the best header, restore fallback, reindex target
 * and body coverage, plus the batched cold-span-skipping map driver. */
#include "config/boot_internal.h"
#include "boot_block_index_scan_internal.h"
#include "services/block_index_loader.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>

#ifdef ZCL_TESTING
static _Atomic bool g_boot_scan_last_used_cold;
#endif

/* Track the most-work header, with a height tiebreak when either side's work
 * is zero (a rebuild-from-blocks data gap must not silently cap best_header —
 * same rule as promote_best_header_after_load). */
static void boot_scan_track_best_header(struct boot_index_scan *scan,
                                        struct block_index *sp)
{
    if (!scan->best_header || (arith_uint256_is_zero(&sp->nChainWork) || arith_uint256_is_zero(&scan->best_header->nChainWork)
         ? sp->nHeight > scan->best_header->nHeight
         : arith_uint256_compare(&sp->nChainWork, &scan->best_header->nChainWork) > 0))
        scan->best_header = sp;
}

/* Track the restore fallback and the reindex target. */
static void boot_scan_track_restore_targets(struct boot_index_scan *scan,
                                            struct block_index *sp)
{
    /* Fallback: most work with HAVE_DATA + nChainTx */
    if ((sp->nStatus & BLOCK_HAVE_DATA) && sp->nChainTx > 0) {
        if (!scan->fallback ||
            arith_uint256_compare(&sp->nChainWork,
                                  &scan->fallback->nChainWork) > 0)
            scan->fallback = sp;
    }
    /* Reindex target: highest with pprev + nChainTx */
    if (sp->pprev && sp->nHeight > 0 && sp->nChainTx > 0) {
        if (!scan->reindex_best ||
            sp->nHeight > scan->reindex_best->nHeight)
            scan->reindex_best = sp;
    }
}

/* Max HAVE_DATA height + aggregate body-coverage count (gates the
 * reindex-target decision below; no extra O(chain) pass). */
static void boot_scan_track_body_coverage(struct boot_index_scan *scan,
                                          struct block_index *sp)
{
    if (sp->nStatus & BLOCK_HAVE_DATA) {
        scan->have_data_count++;
        if (sp->nHeight > scan->max_have_data_h)
            scan->max_have_data_h = sp->nHeight;
    }
    if ((sp->nStatus & BLOCK_HAVE_DATA) && sp->nDataPos > 0 &&
        sp->nHeight > 0 &&
        (sp->nVersion == 0 || sp->nTime == 0 || sp->nBits == 0))
        scan->missing_header_data++;
}

/* One entry of the single-pass block-index scan. */
void boot_scan_visit_index_entry(struct boot_index_scan *scan,
                                        struct block_index *sp)
{
    /* Clear BLOCK_FAILED */
    if ((sp->nStatus & BLOCK_FAILED_MASK) && !(sp->nStatus & BLOCK_OPERATOR_INVALID)) {
        sp->nStatus = block_status_strip_failed(sp->nStatus);
        scan->cleared_failed++;
    }
    boot_scan_track_best_header(scan, sp);
    boot_scan_track_restore_targets(scan, sp);
    boot_scan_track_body_coverage(scan, sp);
}

static bool boot_scan_in_cold(const struct block_index *sp,
                              const struct block_index_flat_cold_span *cold)
{
    uintptr_t addr = (uintptr_t)sp;
    return addr >= cold->lo && addr < cold->hi;
}

static void boot_scan_merge_best_header(
    struct boot_index_scan *scan,
    const struct block_index_cold_scan_summary *sum)
{
    if (!sum->best_header)
        return;
    if (!scan->best_header) {
        scan->best_header = sum->best_header;
        return;
    }
    struct arith_uint256 cold_work;
    memcpy(cold_work.pn, sum->best_header_work, sizeof(cold_work.pn));
    bool cold_wins =
        (arith_uint256_is_zero(&cold_work) ||
         arith_uint256_is_zero(&scan->best_header->nChainWork))
            ? sum->best_header_height > scan->best_header->nHeight
            : arith_uint256_compare(&cold_work,
                                    &scan->best_header->nChainWork) > 0;
    if (cold_wins)
        scan->best_header = sum->best_header;
}

static void boot_scan_merge_restore_targets(
    struct boot_index_scan *scan,
    const struct block_index_cold_scan_summary *sum)
{
    if (sum->fallback) {
        struct arith_uint256 cold_work;
        memcpy(cold_work.pn, sum->fallback_work, sizeof(cold_work.pn));
        if (!scan->fallback ||
            arith_uint256_compare(&cold_work,
                                  &scan->fallback->nChainWork) > 0)
            scan->fallback = sum->fallback;
    }
    if (sum->reindex_best &&
        (!scan->reindex_best ||
         sum->reindex_best_height > scan->reindex_best->nHeight))
        scan->reindex_best = sum->reindex_best;
}

static void boot_scan_merge_cold_summary(
    struct boot_index_scan *scan,
    const struct block_index_cold_scan_summary *sum)
{
    boot_scan_merge_best_header(scan, sum);
    boot_scan_merge_restore_targets(scan, sum);
    scan->have_data_count += sum->have_data_count;
    if (sum->max_have_data_h > scan->max_have_data_h)
        scan->max_have_data_h = sum->max_have_data_h;
    scan->missing_header_data += sum->missing_header_data;
}

static void boot_scan_reset_on_resize(struct boot_index_scan *scan,
                                      bool *saw_zero_work, size_t prior_cap)
{
    if (prior_cap == 0)
        return;
    int prior_cleared = scan->cleared_failed;
    memset(scan, 0, sizeof(*scan));
    scan->cleared_failed = prior_cleared;
    *saw_zero_work = false;
}

/* Scan buckets under 4096-bucket batched read locks (eliminating 3.35M
 * per-entry rwlock transitions), skipping [cold->lo, cold->hi) by address
 * before dereferencing when skip_cold is active. */
static void boot_scan_buckets_batched(
    struct block_map *map, struct boot_index_scan *scan,
    const struct block_index_flat_cold_span *cold, bool skip_cold,
    bool *saw_zero_work)
{
    enum { BUCKET_BATCH = 4096 };
    size_t index = 0;
    size_t capacity = 0;
    const void *buckets = NULL;
    for (;;) {
        pthread_rwlock_rdlock(&map->rwlock);
        if (capacity != map->capacity || buckets != map->buckets) {
            boot_scan_reset_on_resize(scan, saw_zero_work, capacity);
            index = 0;
            capacity = map->capacity;
            buckets = map->buckets;
        }
        size_t end = map->capacity;
        if (index < end && end - index > BUCKET_BATCH)
            end = index + BUCKET_BATCH;
        while (index < end) {
            struct block_index *sp = map->buckets[index++].index;
            if (!sp || (skip_cold && boot_scan_in_cold(sp, cold)))
                continue;
            if (arith_uint256_is_zero(&sp->nChainWork))
                *saw_zero_work = true;
            boot_scan_visit_index_entry(scan, sp);
        }
        bool done = index >= map->capacity;
        pthread_rwlock_unlock(&map->rwlock);
        if (done)
            break;
    }
}

static bool boot_scan_cold_step_can_shortcut(
    const struct block_index *walk, int guard, int limit,
    const struct block_index_flat_cold_span *cold)
{
    return boot_scan_in_cold(walk, cold) &&
           (int64_t)guard + (int64_t)cold->max_height + 1 <= (int64_t)limit;
}

static int boot_scan_best_header_height(
    const struct block_index *best_header,
    const struct block_index_flat_cold_span *cold)
{
    if (boot_scan_in_cold(best_header, cold) &&
        best_header == cold->scan_summary.best_header)
        return cold->scan_summary.best_header_height;
    return best_header->nHeight;
}

static bool boot_scan_cold_contiguous_available(
    const struct block_index_flat_cold_span *cold, bool skip_cold)
{
    return skip_cold &&
           (cold->scan_summary.all_have_data_to_genesis ||
            cold->scan_summary.have_data_closed_to_genesis);
}

static int boot_scan_contiguous_finish(const struct block_index *walk,
                                       const struct block_index *bottom,
                                       int best_h)
{
    if (walk && walk->pprev && (walk->pprev->nStatus & BLOCK_HAVE_DATA))
        return walk->pprev->nHeight;
    if (!walk)
        return bottom->nHeight == 0 ? best_h : 0;
    return -1;
}

static int boot_scan_contiguous_data_height(
    struct block_index *best_header, size_t map_size,
    const struct block_index_flat_cold_span *cold, bool skip_cold)
{
    if (!best_header)
        return -1;
    if (!boot_scan_cold_contiguous_available(cold, skip_cold))
        return scan_compute_contiguous_data_height(best_header, map_size);

    int best_h = boot_scan_best_header_height(best_header, cold);
    struct block_index *walk = best_header;
    struct block_index *bottom = NULL;
    int guard = 0;
    int limit = map_size > 0 ? (int)map_size : 1;
    while (walk && guard < limit) {
        if (boot_scan_cold_step_can_shortcut(walk, guard, limit, cold)) {
            if (cold->scan_summary.all_have_data_to_genesis ||
                (walk->nStatus & BLOCK_HAVE_DATA))
                return best_h;
            break;
        }
        if (!(walk->nStatus & BLOCK_HAVE_DATA))
            break;
        guard++;
        bottom = walk;
        walk = walk->pprev;
    }
    return boot_scan_contiguous_finish(walk, bottom, best_h);
}

void boot_scan_block_index_map(struct main_state *ms,
                               struct boot_index_scan *scan)
{
    if (!ms || !scan)
        return;
    memset(scan, 0, sizeof(*scan));
    struct block_index_flat_cold_span cold = {0};
    (void)block_index_flat_cold_span_view(ms, &cold);
    bool skip_cold = cold.valid && cold.has_scan_summary &&
                     !cold.scan_dirtied &&
                     !cold.scan_summary.has_clearable_failed &&
                     !cold.scan_summary.has_zero_work;
    bool saw_zero_work = false;
    boot_scan_buckets_batched(&ms->map_block_index, scan, &cold, skip_cold,
                              &saw_zero_work);
    if (skip_cold && saw_zero_work) {
        int prior_cleared = scan->cleared_failed;
        memset(scan, 0, sizeof(*scan));
        boot_scan_buckets_batched(&ms->map_block_index, scan, &cold, false,
                                  &saw_zero_work);
        scan->cleared_failed += prior_cleared;
        skip_cold = false;
    }
    if (skip_cold)
        boot_scan_merge_cold_summary(scan, &cold.scan_summary);
    scan->contiguous_data_h = boot_scan_contiguous_data_height(
        scan->best_header, ms->map_block_index.size, &cold, skip_cold);
#ifdef ZCL_TESTING
    atomic_store_explicit(&g_boot_scan_last_used_cold, skip_cold,
                          memory_order_relaxed);
#endif
    block_index_flat_cold_span_release(&cold);
}

#ifdef ZCL_TESTING
void boot_scan_block_index_map_full_for_test(struct main_state *ms,
                                             struct boot_index_scan *scan)
{
    if (!ms || !scan)
        return;
    memset(scan, 0, sizeof(*scan));
    size_t si = 0;
    struct block_index *sp;
    while (block_map_next(&ms->map_block_index, &si, NULL, &sp))
        if (sp)
            boot_scan_visit_index_entry(scan, sp);
    scan->contiguous_data_h = scan_compute_contiguous_data_height(
        scan->best_header, ms->map_block_index.size);
}

bool boot_scan_block_index_last_used_cold_for_test(void)
{
    return atomic_load_explicit(&g_boot_scan_last_used_cold,
                                memory_order_relaxed);
}
#endif
