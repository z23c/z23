/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Chain Restore Integrity — post-restore validation and health checks. */

// one-result-type-ok:diagnostic-out-structs — E2 (one way out): both public
// entry points return void and produce a single domain output struct each
// (struct chain_restore_validation, struct chain_integrity_result). Each
// struct carries its own ok/all_ok verdict plus the per-check diagnostic
// breakdown (zero_nbits_count, hole/mismatch heights, ...) used by callers and
// exposed through `z23 dumpstate boot`. There is no fallible bool/int surface;
// rich verdict to zcl_result would discard the breakdown the boot fail-fast
// gate switches on. chain_integrity records via
// chain_restore_record_integrity_result() for diagnostics.

#include "services/chain_restore_integrity.h"
#include "services/chain_restore_boot_snapshot.h"
#include "services/block_index_loader.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/chain.h"
#include "core/zcl_ids.h"
#include "sha3/sha3.h"
#include "util/sync.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Pointer digest of chain[0 .. verified_height]. Matching it proves those
 * slots still name the blocks verified while the arena was resident, so a
 * later pass does not read the cold prefix. */
struct cold_chain_prefix {
    const struct main_state *owner;
    uintptr_t span_lo;
    uintptr_t span_hi;
    int verified_height;
    int prefix_holes;
    int first_hole_height;
    struct zcl_sha3_digest ptr_hash;
    bool valid;
};

static zcl_once_t g_prefix_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_prefix_mu;
static struct cold_chain_prefix g_prefix;

static void prefix_mu_init(void)
{
    zcl_mutex_init(&g_prefix_mu);
}

static void prefix_lock(void)
{
    (void)zcl_once_call(&g_prefix_once, prefix_mu_init);
    zcl_mutex_lock(&g_prefix_mu);
}

static void prefix_unlock(void)
{
    zcl_mutex_unlock(&g_prefix_mu);
}

void chain_restore_validate(struct chain_restore_validation *out,
                            const struct main_state *ms,
                            const struct uint256 *expected_hash,
                            int expected_height)
{
    memset(out, 0, sizeof(*out));

    out->coins_hash_valid = expected_hash && !uint256_is_null(expected_hash);

    if (expected_hash) {
        struct block_index *found = block_map_find(
            &ms->map_block_index, expected_hash);
        out->anchor_in_map = (found != NULL);
    }

    struct block_index *tip = active_chain_tip(&ms->chain_active);
    out->chain_tip_set = (tip != NULL);

    if (tip && expected_height >= 0)
        out->tip_matches_expected = (tip->nHeight == expected_height);

    out->all_ok = out->coins_hash_valid
               && out->anchor_in_map
               && out->chain_tip_set
               && out->tip_matches_expected
               && tip->phashBlock
               && uint256_eq(tip->phashBlock, expected_hash);
}

static bool index_in_clean_cold(const struct block_index *pi,
                                const struct block_index_flat_cold_span *cold)
{
    uintptr_t addr;
    if (!pi || !cold || !cold->valid || !cold->cold_nbits_clean)
        return false;
    addr = (uintptr_t)pi;
    return addr >= cold->lo && addr < cold->hi;
}

static void note_zero_nbits(struct chain_integrity_result *out,
                            const struct block_index *pi)
{
    out->zero_nbits_count++;
    if (out->first_nbits_zero_height < 0 ||
        pi->nHeight < out->first_nbits_zero_height)
        out->first_nbits_zero_height = pi->nHeight;
}

static void scan_block_map_zero_nbits(struct chain_integrity_result *out,
                                      struct block_index **indices,
                                      size_t index_count,
                                      const struct block_index_flat_cold_span *cold)
{
    /* every pindex with on-disk data must have nBits != 0.
     *
     * skip nBits=0 entries that have no BLOCK_HAVE_DATA bit.
     * Those are metadata-anchor placeholders left by chain_restore when
     * coins_best_block was unrecoverable from disk. They never enter
     * validation walks (no header is loaded), so a zero nBits on them
     * is harmless. Failing the integrity gate on such an entry —
     * which is the only thing we ever WRITE during the anchor-recovery
     * path - would crash-loop the node forever.
     * A cold entry inside a span recorded nbits-clean at boot is skipped
     * before any field read, so MADV_DONTNEED pages stay discarded. */
    for (size_t i = 0; i < index_count; i++) {
        struct block_index *pi = indices[i];
        if (index_in_clean_cold(pi, cold))
            continue;
        if (!pi || pi->nHeight <= 0)
            continue;
        if (!(pi->nStatus & BLOCK_HAVE_DATA))
            continue;
        if (pi->nBits == 0)
            note_zero_nbits(out, pi);
    }
}

static void record_chain_hole(struct chain_integrity_result *out, int h,
                              int window_lo)
{
    out->active_chain_holes++;
    if (out->first_hole_height < 0 || h < out->first_hole_height)
        out->first_hole_height = h;
    if (h >= window_lo) {
        out->tip_window_holes++;
        if (out->first_tip_window_hole < 0 ||
            h < out->first_tip_window_hole)
            out->first_tip_window_hole = h;
    }
}

static void record_chain_mismatch(struct chain_integrity_result *out, int h)
{
    out->active_chain_mismatches++;
    if (out->first_mismatch_height < 0 || h < out->first_mismatch_height)
        out->first_mismatch_height = h;
}

static bool ptr_in_cold(const struct block_index *p,
                        const struct block_index_flat_cold_span *cold)
{
    uintptr_t addr;
    if (!p || !cold || !cold->valid)
        return false;
    addr = (uintptr_t)p;
    return addr >= cold->lo && addr < cold->hi;
}

/* Present-slot disagreement is a mismatch with no field read. A parent that
 * still names the verified cold slot is not re-read: that page stays cold. */
static bool parent_link_bad(struct block_index *at, struct block_index *prev,
                            int h, const struct block_index_flat_cold_span *cold)
{
    if (prev && at->pprev != prev)
        return true;
    if (!at->pprev || ptr_in_cold(at->pprev, cold))
        return false;
    return at->pprev->nHeight != h - 1;
}

static void scan_one_chain_slot(struct chain_integrity_result *out,
                                struct active_chain *chain, int h,
                                int window_lo,
                                const struct block_index_flat_cold_span *cold)
{
    struct block_index *at = active_chain_at(chain, h);
    if (!at) {
        record_chain_hole(out, h, window_lo);
        return;
    }
    /* Cache-hit only: `cold` is set. A slot that still names a cold row was
     * checked while resident; reading it would fault the discarded prefix. */
    if (ptr_in_cold(at, cold))
        return;
    if (at->nHeight != h) {
        record_chain_mismatch(out, h);
        return;
    }
    if (h > 0 && parent_link_bad(at, active_chain_at(chain, h - 1), h, cold))
        record_chain_mismatch(out, h);
}

static void scan_active_chain_slots(struct chain_integrity_result *out,
                                    struct active_chain *chain, int window_lo,
                                    int start_h, int carried_holes,
                                    int carried_first,
                                    const struct block_index_flat_cold_span *cold)
{
    out->active_chain_holes = carried_holes;
    if (carried_first >= 0)
        out->first_hole_height = carried_first;
    for (int h = start_h; h <= out->tip_height; h++)
        scan_one_chain_slot(out, chain, h, window_lo, cold);
}

static void hash_chain_prefix_ptrs(const struct active_chain *chain,
                                   int verified_height,
                                   struct zcl_sha3_digest *digest)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    for (int h = 0; h <= verified_height; h++) {
        uintptr_t ptr = (uintptr_t)active_chain_at(chain, h);
        sha3_256_write(&ctx, (const unsigned char *)&ptr, sizeof(ptr));
    }
    sha3_256_finalize(&ctx, digest->bytes);
}

static int cold_prefix_height(const struct block_index_flat_cold_span *cold,
                              int tip_height, int window_lo)
{
    int prefix_h;
    if (!cold || !cold->valid || cold->max_height <= 0 ||
        tip_height <= cold->max_height)
        return -1; /* raw-return-ok:no-cold-prefix */
    prefix_h = cold->max_height;
    if (prefix_h >= window_lo)
        prefix_h = window_lo - 1;
    if (prefix_h < 0)
        return -1; /* raw-return-ok:prefix-inside-tip-window */
    return prefix_h;
}

static void measure_prefix(const struct active_chain *chain, int prefix_h,
                           uintptr_t lo, uintptr_t hi, int *holes,
                           int *first_hole, bool *in_span)
{
    *holes = 0;
    *first_hole = -1;
    *in_span = true;
    for (int h = 0; h <= prefix_h; h++) {
        struct block_index *at = active_chain_at(chain, h);
        uintptr_t addr;
        if (!at) {
            (*holes)++;
            if (*first_hole < 0)
                *first_hole = h;
            continue;
        }
        addr = (uintptr_t)at;
        if (addr < lo || addr >= hi)
            *in_span = false;
    }
}

static bool prefix_matches(const struct cold_chain_prefix *cached,
                           const struct main_state *ms,
                           const struct block_index_flat_cold_span *cold,
                           int prefix_h, const struct zcl_sha3_digest *digest)
{
    return cached->valid && cached->owner == ms &&
           cached->span_lo == cold->lo && cached->span_hi == cold->hi &&
           cached->verified_height == prefix_h &&
           memcmp(cached->ptr_hash.bytes, digest->bytes,
                  sizeof(digest->bytes)) == 0;
}

static void prefix_fill(struct cold_chain_prefix *dst, const struct main_state *ms,
                        const struct block_index_flat_cold_span *cold,
                        int prefix_h, int holes, int first_hole,
                        const struct zcl_sha3_digest *digest)
{
    dst->owner = ms;
    dst->span_lo = cold->lo;
    dst->span_hi = cold->hi;
    dst->verified_height = prefix_h;
    dst->prefix_holes = holes;
    dst->first_hole_height = first_hole;
    dst->ptr_hash = *digest;
    dst->valid = true;
}

static void scan_chain_guarded(struct chain_integrity_result *out,
                               struct active_chain *chain, int window_lo,
                               const struct block_index_flat_cold_span *cold,
                               const struct main_state *ms,
                               const struct cold_chain_prefix *cached,
                               struct cold_chain_prefix *store)
{
    int prefix_h = cold_prefix_height(cold, out->tip_height, window_lo);
    int start_h = 0;
    int holes = 0;
    int first = -1;
    struct zcl_sha3_digest digest;
    const struct block_index_flat_cold_span *tail_cold = NULL;
    memset(&digest, 0, sizeof(digest));
    store->valid = false;
    if (prefix_h >= 0) {
        hash_chain_prefix_ptrs(chain, prefix_h, &digest);
        if (prefix_matches(cached, ms, cold, prefix_h, &digest)) {
            start_h = prefix_h + 1;
            holes = cached->prefix_holes;
            first = cached->first_hole_height;
            tail_cold = cold;
        }
    }
    scan_active_chain_slots(out, chain, window_lo, start_h, holes, first,
                            tail_cold);
    if (prefix_h >= 0 && start_h == 0 && out->active_chain_mismatches == 0) {
        bool in_span = false;
        measure_prefix(chain, prefix_h, cold->lo, cold->hi,
                       &holes, &first, &in_span);
        if (in_span)
            prefix_fill(store, ms, cold, prefix_h, holes, first, &digest);
    }
}

static bool tip_counts_as_real(const struct block_index *tip)
{
    return !tip || ((tip->nStatus & BLOCK_HAVE_DATA) && tip->nBits != 0);
}

static bool integrity_verdict_passes(const struct chain_integrity_result *out)
{
    return out->zero_nbits_count == 0 &&
           out->tip_window_holes == 0 &&
           out->active_chain_mismatches == 0 &&
           out->tip_slot_ok && out->tip_real;
}

static void integrity_check_body(struct chain_integrity_result *out,
                                 const struct main_state *ms,
                                 const struct block_index_flat_cold_span *cold)
{
    struct block_index **indices = NULL;
    size_t index_count = 0;
    struct block_index *tip;
    struct active_chain *chain;
    struct cold_chain_prefix cached;
    struct cold_chain_prefix store;
    int window_lo;
    prefix_lock();
    cached = g_prefix;
    prefix_unlock();
    if (!block_map_snapshot_indices(&ms->map_block_index, &indices,
                                    &index_count)) {
        out->ok = false;
        return;
    }
    scan_block_map_zero_nbits(out, indices, index_count, cold);
    free(indices);

    /* chain_active.chain[h] non-NULL for h in [0, tip].
     *
     * The reducer widens and collapses this window while the condition engine
     * polls it. Reading every slot lock-free is memory-safe (retired arrays
     * remain alive), but it is not a coherent observation: a poll can combine
     * the old height/slots with the new window and manufacture one transient
     * pprev mismatch. `chain_integrity_failed` classifies any mismatch as
     * unrecoverable and launches a disk restore under cs_main, pausing live
     * sync for minutes. Capture the finalized height/tip before taking the
     * leaf writer lock, then hold that lock only for the bounded pointer scan.
     * No other lock or authority lookup occurs inside the critical section. */
    out->tip_height = active_chain_height(&ms->chain_active);
    tip = active_chain_tip(&ms->chain_active);
    window_lo = out->tip_height - CHAIN_INTEGRITY_TIP_WINDOW;
    if (window_lo < 0)
        window_lo = 0;
    chain = (struct active_chain *)&ms->chain_active;
    zcl_mutex_lock(&chain->write_lock);
    scan_chain_guarded(out, chain, window_lo, cold, ms, &cached, &store);
    out->tip_slot_ok =
        (out->tip_height < 0) ||
        (active_chain_at(chain, out->tip_height) == tip);
    zcl_mutex_unlock(&chain->write_lock);
    if (store.valid) {
        prefix_lock();
        g_prefix = store;
        prefix_unlock();
    }
    out->tip_real = tip_counts_as_real(tip);
    out->ok = integrity_verdict_passes(out);
    chain_restore_record_integrity_result(out);
}

void chain_integrity_check_post_restore(struct chain_integrity_result *out,
                                        const struct main_state *ms)
{
    struct block_index_flat_cold_span cold = {0};
    memset(out, 0, sizeof(*out));
    out->first_nbits_zero_height = -1;
    out->first_hole_height = -1;
    out->first_mismatch_height = -1;
    out->first_tip_window_hole = -1;
    if (!ms) {
        out->ok = false;
        return;
    }
    (void)block_index_flat_cold_span_view(ms, &cold);
    integrity_check_body(out, ms, &cold);
    block_index_flat_cold_span_release(&cold);
}

void chain_integrity_prime_cold_prefix(const struct main_state *ms)
{
    struct chain_integrity_result primed;
    if (!ms)
        return;
    chain_integrity_check_post_restore(&primed, ms);
}

#ifdef ZCL_TESTING
void chain_integrity_cold_prefix_test_reset(void)
{
    prefix_lock();
    memset(&g_prefix, 0, sizeof(g_prefix));
    prefix_unlock();
}
#endif

enum chain_integrity_class
chain_integrity_classify(const struct chain_integrity_result *r)
{
    if (!r)
        return CHAIN_INTEGRITY_UNRECOVERABLE;   /* fail closed */
    if (r->zero_nbits_count > 0 || r->active_chain_mismatches > 0)
        return CHAIN_INTEGRITY_UNRECOVERABLE;
    if (r->tip_window_holes > 0)
        return CHAIN_INTEGRITY_RECONCILABLE;
    return CHAIN_INTEGRITY_CLEAN;
}
