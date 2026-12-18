// one-result-type-ok:atomic-flag-getter — chain_restore_trust_index_fastpath is a lock-free atomic read with no failure path; chain_restore_finalize already returns zcl_result.
/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Chain Restore Repair - post-restore block index and active-chain repair.
 * This seam rebuilds the active chain from disk-backed candidates and keeps
 * repair decisions separate from restore-plan execution. */

#include "services/chain_restore_repair.h"
#include "chain_restore_repair_internal.h"
#include "services/chain_restore_boot_snapshot.h"
#include "services/chain_restore_disk_repair.h"
#include "services/chain_restore_executor.h"
#include "services/chain_restore_integrity.h"
#include "services/chain_state_service.h"
#include "services/block_index_integrity.h"
#include "services/block_index_loader.h"
#include "services/utxo_recovery_service.h"
#include "validation/main_state.h"
#include "validation/chainstate.h"
#include "chain/chain.h"
#include "chain/pow.h"
#include "primitives/block.h"
#include "storage/boot_auto_reindex.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "net/snapshot_sync_contract.h"
#include <limits.h>
#include <stdint.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/sync.h"
#include "util/thread_registry.h"

#include <stdatomic.h>

/* ── Post-restore repair ────────────────── */

/* Tier-2 P2 fast restart (see header). Boot-time toggle. */
static _Atomic bool g_trust_index_fastpath = false;
static _Atomic uint64_t g_active_chain_rebuild_count = 0;

struct chain_restore_fast_publish {
    bool valid;
    const struct main_state *owner;
    int tip_height;
    int populated;
    struct uint256 tip_hash;
    struct uint256 genesis_hash;
};

static zcl_once_t g_fast_publish_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_fast_publish_mu;
static struct chain_restore_fast_publish g_fast_publish;

static void chain_restore_fast_publish_mu_init(void)
{
    zcl_mutex_init(&g_fast_publish_mu);
}

static void chain_restore_fast_publish_lock(void)
{
    (void)zcl_once_call(&g_fast_publish_once,
                        chain_restore_fast_publish_mu_init);
    zcl_mutex_lock(&g_fast_publish_mu);
}

static void chain_restore_fast_publish_unlock(void)
{
    zcl_mutex_unlock(&g_fast_publish_mu);
}

static void chain_restore_fast_publish_clear(void)
{
    chain_restore_fast_publish_lock();
    memset(&g_fast_publish, 0, sizeof(g_fast_publish));
    chain_restore_fast_publish_unlock();
}

void chain_restore_set_trust_index_fastpath(bool on)
{
    chain_restore_fast_publish_clear();
    atomic_store(&g_trust_index_fastpath, on);
}

bool chain_restore_trust_index_fastpath(void)
{
    return atomic_load(&g_trust_index_fastpath);
}

static bool chain_restore_fast_tip_matches(
    const struct active_chain *c,
    const struct block_index *tip,
    const struct uint256 *expected_tip_hash)
{
    if (!c || !tip || tip->nHeight < 0 || !tip->phashBlock ||
        !expected_tip_hash)
        return false; // raw-return-ok:fast-publish-predicate
    struct block_index *slot = active_chain_at(c, tip->nHeight);
    return slot == tip && slot->nHeight == tip->nHeight &&
           slot->phashBlock != NULL &&
           uint256_eq(tip->phashBlock, expected_tip_hash) &&
           uint256_eq(slot->phashBlock, expected_tip_hash);
}

static bool chain_restore_fast_genesis_matches(
    const struct active_chain *c,
    const struct uint256 *expected_genesis_hash)
{
    if (!c || !expected_genesis_hash)
        return false; // raw-return-ok:fast-publish-predicate
    struct block_index *gen = active_chain_at(c, 0);
    return gen != NULL && gen->nHeight == 0 && gen->pprev == NULL &&
           gen->phashBlock != NULL &&
           uint256_eq(gen->phashBlock, expected_genesis_hash);
}

void chain_restore_note_fast_restart_publish(
    const struct main_state *ms,
    const struct block_index *tip,
    const struct uint256 *expected_tip_hash,
    const struct uint256 *expected_genesis_hash,
    int populated)
{
    chain_restore_fast_publish_clear();
    if (!chain_restore_trust_index_fastpath() || !ms || !tip ||
        tip->nHeight < 0 || populated != tip->nHeight + 1)
        return;
    if (!chain_restore_fast_tip_matches(&ms->chain_active, tip,
                                        expected_tip_hash) ||
        !chain_restore_fast_genesis_matches(&ms->chain_active,
                                            expected_genesis_hash))
        return;

    chain_restore_fast_publish_lock();
    g_fast_publish.valid = true;
    g_fast_publish.owner = ms;
    g_fast_publish.tip_height = tip->nHeight;
    g_fast_publish.populated = populated;
    g_fast_publish.tip_hash = *expected_tip_hash;
    g_fast_publish.genesis_hash = *expected_genesis_hash;
    chain_restore_fast_publish_unlock();
}

static bool chain_restore_consume_fast_publish(
    const struct main_state *ms,
    const struct block_index *tip)
{
    struct chain_restore_fast_publish snap;
    chain_restore_fast_publish_lock();
    snap = g_fast_publish;
    memset(&g_fast_publish, 0, sizeof(g_fast_publish));
    chain_restore_fast_publish_unlock();

    if (!snap.valid || !chain_restore_trust_index_fastpath() ||
        !ms || snap.owner != ms || !tip || tip->nHeight < 0)
        return false; // raw-return-ok:fast-publish-predicate
    if (snap.tip_height != tip->nHeight || snap.populated != tip->nHeight + 1)
        return false; // raw-return-ok:fast-publish-predicate
    return chain_restore_fast_tip_matches(&ms->chain_active, tip,
                                          &snap.tip_hash) &&
           chain_restore_fast_genesis_matches(&ms->chain_active,
                                              &snap.genesis_hash);
}

uint64_t chain_restore_active_chain_rebuild_count(void)
{
    return atomic_load_explicit(&g_active_chain_rebuild_count,
                                memory_order_relaxed);
}

#ifdef ZCL_TESTING
void chain_restore_active_chain_rebuild_count_reset_for_test(void)
{
    atomic_store_explicit(&g_active_chain_rebuild_count, 0u,
                          memory_order_relaxed);
}
#endif

static bool chain_restore_candidate_matches_disk(
    const struct block_index *cand,
    const char *datadir)
{
    if (!datadir || !datadir[0])
        return false;
    return chain_restore_block_is_consensus_backed_on_disk(cand, datadir);
}

static int chain_restore_block_index_height_cmp(const void *a, const void *b)
{
    const struct block_index *ia = *(const struct block_index * const *)a;
    const struct block_index *ib = *(const struct block_index * const *)b;
    int ha = ia ? ia->nHeight : -1;
    int hb = ib ? ib->nHeight : -1;
    return (ha > hb) - (ha < hb);
}

static bool chain_restore_fixed_list_push(struct block_index ***items,
                                          size_t *count,
                                          size_t *cap,
                                          struct block_index *p)
{
    if (!items || !count || !cap || !p)
        return false;
    if (*count == *cap) {
        size_t new_cap = *cap ? *cap * 2 : 64;
        if (new_cap < *cap ||
            new_cap > ((size_t)-1) / sizeof(struct block_index *))
            return false;
        struct block_index **grown = zcl_realloc(
            *items, new_cap * sizeof(struct block_index *),
            "chain_restore/fixed_nbits");
        if (!grown)
            return false;
        *items = grown;
        *cap = new_cap;
    }
    (*items)[(*count)++] = p;
    return true;
}

static void chain_restore_recompute_chainwork_sorted(
    struct block_index **items,
    size_t count)
{
    if (!items || count == 0)
        return;
    qsort(items, count, sizeof(*items), chain_restore_block_index_height_cmp);
    for (size_t i = 0; i < count; i++) {
        struct block_index *p = items[i];
        if (!p)
            continue;
        if (p->pprev) {
            block_index_build_skip(p);
            struct arith_uint256 proof = GetBlockProof(p);
            arith_uint256_add(&p->nChainWork, &p->pprev->nChainWork, &proof);
        } else {
            p->nChainWork = GetBlockProof(p);
        }
    }
}

/* Slot store under the active_chain writer lock: a concurrent window grow
 * republishes c->chain, so an unlocked store could land in a just-retired
 * array and be lost. The store itself stays a plain pointer write per the
 * active_chain contract. */
static void chain_restore_store_slot(struct active_chain *c, int h,
                                     struct block_index *bi)
{
    zcl_mutex_lock(&c->write_lock);
    c->chain[h] = bi;
    zcl_mutex_unlock(&c->write_lock);
}

static bool chain_restore_active_slot_is_canonical(
    const struct active_chain *c,
    int h)
{
    struct block_index *slot = active_chain_at(c, h);
    if (!slot || slot->nHeight != h)
        return false;
    if (h == 0)
        return true;
    return slot->pprev == active_chain_at(c, h - 1);
}

static void chain_restore_copy_index_hash_hex(char out[65],
                                              const struct block_index *bi)
{
    if (bi && bi->phashBlock)
        uint256_get_hex(bi->phashBlock, out);
}

static struct block_index *chain_restore_load_mismatch_hashes(
    const struct active_chain *c,
    int h,
    const struct block_index *at,
    char at_hash[65],
    char pprev_hash[65],
    char prev_slot_hash[65])
{
    struct block_index *prev_slot =
        h > 0 ? active_chain_at(c, h - 1) : NULL;
    chain_restore_copy_index_hash_hex(at_hash, at);
    chain_restore_copy_index_hash_hex(pprev_hash, at ? at->pprev : NULL);
    chain_restore_copy_index_hash_hex(prev_slot_hash, prev_slot);
    return prev_slot;
}

static void chain_restore_log_first_mismatch(
    const struct active_chain *c,
    int h)
{
    if (!c || h < 0)
        return;

    struct block_index *at = active_chain_at(c, h);
    char at_hash[65] = {0};
    char pprev_hash[65] = {0};
    char prev_slot_hash[65] = {0};
    struct block_index *prev_slot = chain_restore_load_mismatch_hashes(
        c, h, at, at_hash, pprev_hash, prev_slot_hash);
    LOG_WARN("chain", "[chain-integrity] first mismatch detail: h=%d at=%p " "at_h=%d at_hash=%s pprev=%p pprev_h=%d pprev_hash=%s " "prev_slot=%p prev_slot_h=%d prev_slot_hash=%s", h, (void *)at, at ? at->nHeight : -1, at_hash[0] ? at_hash : "<null>", at ? (void *)at->pprev : NULL, (at && at->pprev) ? at->pprev->nHeight : -1, pprev_hash[0] ? pprev_hash : "<null>", (void *)prev_slot, prev_slot ? prev_slot->nHeight : -1, prev_slot_hash[0] ? prev_slot_hash : "<null>");
}

/* Publish the container tip after a successful full ancestry rebuild: the
 * rebuilds store slots directly into c->chain[] (bypassing the height bound)
 * and may have REPLACED the tip entry with the disk-verified one, but only
 * active_chain_install_tip_slot raises c->height. Without this, a rebuild
 * that healed every slot can still leave c->height low, so every reader
 * bounded by it (active_chain_at) sees a phantom hole at the tip. Container
 * repair only — never publishes the durable authority. Idempotent. */
static void chain_restore_publish_rebuilt_tip(struct active_chain *c,
                                              int tip_h)
{
    if (!c || tip_h < 0 || tip_h >= c->capacity || !c->chain)
        return;
    /* RAISE-ONLY: at runtime (chain_integrity_failed remedy path) the window
     * is routinely EXTENDED above the finalized tip (c->height = tip_h + K)
     * for tip_finalize's one-block lookahead; install_tip_slot would SHRINK
     * it to tip_h and kneecap the lookahead mid-tick. A window at or above
     * tip_h already exposes the rebuilt slot to every reader — nothing to
     * publish. */
    if (c->height > tip_h)
        return;
    struct block_index *slot = c->chain[tip_h];
    if (!slot)
        return;
    if (c->height == tip_h && active_chain_cached_tip(c) == slot)
        return;
    (void)active_chain_install_tip_slot(c, slot);
}

/* The tip must already be installed as the chain tip (so
 * active_chain's capacity covers [0..tip_h]); if a caller hands us
 * a tip that isn't installed, install it via the standard path
 * first. Idempotent when already set.
 *
 * Compare RAW container state (c->height + the raw tip slot), NOT
 * active_chain_tip()/active_chain_height(): those resolve through the
 * tip_finalize AUTHORITY (durable cursor -> block-map hash lookup), so
 * when the container lags the authority (a placeholder-tip rewind left
 * c->height at tip_h-1) they echo the authority's answer, this guard
 * reads "already installed" and never fires, the rebuilds below fill
 * arr[0..tip_h] but nothing raises c->height, and every
 * active_chain_at(tip_h) stays NULL (bounded by c->height) — the
 * post-restore integrity check then fails with a phantom tip-window
 * hole and the node boots DEGRADED until the NEXT process start.
 *
 * RAISE-ONLY: c->height > tip_h is the normal RUNTIME shape (the
 * window is extended above the finalized tip for tip_finalize's
 * lookahead, and this function also runs as the chain_integrity_failed
 * remedy) — installing there would SHRINK the window and starve the
 * lookahead. Only fire when the container is BEHIND the tip or the
 * exact tip slot is wrong. */
static bool chain_restore_rebuild_ensure_tip(struct main_state *ms,
                                             struct active_chain *c,
                                             struct block_index *tip)
{
    const int tip_h = tip->nHeight;
    bool installed = c->height > tip_h ||
        (c->height == tip_h && active_chain_cached_tip(c) == tip);
    if (installed)
        return true;
    if (tip_h > 1000000) {
        /* The slot grow adds 1024 to the requested height. */
        if (tip_h >= c->capacity && tip_h > INT_MAX - 1024)
            LOG_RETURN(false, "chain_restore",
                       "live tip height exceeds slot grow limit (tip_h=%d)",
                       tip_h);
        /* The grow must go through the chainstate retire-not-free
         * helper — an in-place realloc here would free an array that
         * lock-free readers (RPC is already serving) may still hold. */
        if (!active_chain_install_tip_slot(c, tip))
            LOG_RETURN(false, "chain_restore",
                       "live tip install failed (tip_h=%d)", tip_h);
        LOG_INFO("chain_restore",
                 "[chain-restore] installed live tip without full "
                 "active_chain walk: h=%d", tip_h);
        return true;
    }
    struct zcl_result cr = chain_restore_commit_tip_via_csr(
            ms, tip, false, "rebuild_active_chain_full");
    return cr.ok;
}

/* Tier-2 P2: under a verified-clean binding, drop the datadir so the
 * disk-backed rebuilds are skipped and only the in-memory pprev walk runs
 * (integrity check downstream stays the fail-safe). */
static const char *chain_restore_rebuild_effective_datadir(const char *datadir)
{
    if (chain_restore_trust_index_fastpath())
        return NULL;
    return datadir;
}

static int chain_restore_rebuild_try_block_files(struct main_state *ms,
                                                 struct active_chain *c,
                                                 struct block_index *tip,
                                                 const char *datadir,
                                                 int tip_h)
{
    int populated = chain_restore_rebuild_active_chain_from_block_files(
        ms, tip, datadir);
    if (populated == tip_h + 1)
        chain_restore_publish_rebuilt_tip(c, tip_h);
    return populated;
}

static int chain_restore_rebuild_from_disk_sources(struct main_state *ms,
                                                   struct active_chain *c,
                                                   struct block_index *tip,
                                                   const char *datadir,
                                                   int tip_h)
{
    if (!datadir || !datadir[0])
        return 0;

    int populated = chain_restore_rebuild_active_chain_from_disk(
        ms, tip, datadir);
    if (populated != tip_h + 1)
        return chain_restore_rebuild_try_block_files(
            ms, c, tip, datadir, tip_h);

    chain_restore_publish_rebuilt_tip(c, tip_h);
    struct chain_integrity_result r;
    chain_integrity_check_post_restore(&r, ms);
    if (r.active_chain_mismatches == 0 &&
        r.tip_window_holes == 0)
        return populated;
    return chain_restore_rebuild_try_block_files(ms, c, tip, datadir, tip_h);
}

static bool chain_restore_rebuild_store_pprev_node(struct active_chain *c,
                                                   struct block_index *p,
                                                   const char *datadir,
                                                   int tip_h,
                                                   int *deepest)
{
    int h = p->nHeight;
    if (h < 0 || h > tip_h)
        return false;
    bool disk_ok = true;
    if (datadir && datadir[0] &&
        (p->nStatus & BLOCK_HAVE_DATA) && p->nDataPos != 0)
        disk_ok = chain_restore_candidate_matches_disk(p, datadir);
    if (disk_ok) {
        if (c->chain[h] != p)
            chain_restore_store_slot(c, h, p);
    } else if (c->chain[h] == p) {
        chain_restore_store_slot(c, h, NULL);
    }
    if (h < *deepest)
        *deepest = h;
    return true;
}

struct pprev_locked_walk {
    int tip_h;
    int expected_h;
    int budget;
    int deepest;
    int populated;
    bool cycled;
    bool needs_skip;
};

/* Advance one in-memory pprev node while active_chain.write_lock is held.
 * Returns true to continue walking p->pprev, false to stop. */
static bool chain_restore_pprev_step_locked(struct active_chain *c,
                                            struct block_index *p,
                                            struct pprev_locked_walk *w)
{
    if (--w->budget < 0) {
        w->cycled = true;
        return false; // raw-return-ok:pprev-walk-stop
    }
    int h = p->nHeight;
    if (h < 0 || h > w->tip_h || h != w->expected_h)
        return false; // raw-return-ok:pprev-walk-stop
    if (h == 0) {
        if (p->pprev != NULL) {
            w->cycled = true;
            return false; // raw-return-ok:pprev-walk-stop
        }
        if (c->chain[0] != p)
            c->chain[0] = p;
        w->deepest = 0;
        w->populated++;
        return false; // raw-return-ok:pprev-walk-stop
    }
    if (p->pskip == NULL)
        w->needs_skip = true;
    if (c->chain[h] != p)
        c->chain[h] = p;
    if (h < w->deepest)
        w->deepest = h;
    w->populated++;
    if (!p->pprev || p->pprev->nHeight != h - 1)
        return false; // raw-return-ok:pprev-walk-stop
    w->expected_h--;
    return true;
}

/* Single-lock in-memory pprev publish (no disk I/O): acquires active_chain's
 * write_lock ONCE across [0..tip_h] instead of per-slot lock/unlock pairs,
 * validates strict height/parent continuity, and tracks whether any h>=1 slot
 * still has pskip==NULL. Any discontinuity breaks out cleanly with *deepest > 0
 * so the residual by-height / projection repair fallback still runs. */
static int chain_restore_rebuild_pprev_walk_locked(struct active_chain *c,
                                                   struct block_index *tip,
                                                   int tip_h,
                                                   int populated,
                                                   int *deepest,
                                                   bool *cycled,
                                                   bool *needs_skip)
{
    struct pprev_locked_walk w = {
        .tip_h = tip_h,
        .expected_h = tip_h,
        .budget = tip_h + 1,
        .deepest = tip_h + 1,
        .populated = populated,
        .cycled = false,
        .needs_skip = false,
    };

    zcl_mutex_lock(&c->write_lock);
    if (c->chain && tip_h < c->capacity) {
        for (struct block_index *p = tip;
             p != NULL && !thread_registry_shutdown_requested();
             p = p->pprev) {
            if (!chain_restore_pprev_step_locked(c, p, &w))
                break;
        }
    }
    zcl_mutex_unlock(&c->write_lock);

    *deepest = w.deepest;
    *cycled = w.cycled;
    *needs_skip = w.needs_skip;
    return w.populated;
}

/* Fast path — walk pprev from tip and slot each ancestor. Covers
 * the happy case (real chain, pprev intact) in O(tip_h). */
static int chain_restore_rebuild_pprev_walk(struct active_chain *c,
                                            struct block_index *tip,
                                            const char *datadir,
                                            int tip_h,
                                            int populated,
                                            int *deepest,
                                            bool *cycled,
                                            bool *needs_skip)
{
    if (!datadir || !datadir[0])
        return chain_restore_rebuild_pprev_walk_locked(
            c, tip, tip_h, populated, deepest, cycled, needs_skip);

    *deepest = tip_h + 1;
    *cycled = false;
    *needs_skip = true;
    int pprev_walk_budget = tip_h + 1;
    /* Shutdown poll per ancestor: with a datadir this walk preads every
     * chain block; an atomic load per step is noise against that and lets
     * the zcl_chain_fix join complete instead of hanging shutdown. */
    for (struct block_index *p = tip;
         p != NULL && !thread_registry_shutdown_requested(); p = p->pprev) {
        if (--pprev_walk_budget < 0) {
            *cycled = true;
            break;
        }
        if (!chain_restore_rebuild_store_pprev_node(
                c, p, datadir, tip_h, deepest))
            break;
        populated++;
    }
    return populated;
}

void chain_restore_rebuild_skip_from_genesis(struct active_chain *c,
                                              int tip_h)
{
    for (int h = 1; h <= tip_h; h++) {
        struct block_index *cur = c->chain[h];
        if (cur && cur->pprev && cur->pskip == NULL)
            block_index_build_skip(cur);
    }
}

/* Returns 1 to prefer cand, -1 to keep best, 0 when disk does not decide. */
static int chain_restore_rebuild_disk_tiebreak(const struct block_index *cand,
                                               const struct block_index *best,
                                               const char *datadir)
{
    bool cand_disk = chain_restore_candidate_matches_disk(cand, datadir);
    bool best_disk = chain_restore_candidate_matches_disk(best, datadir);
    if (cand_disk && !best_disk)
        return 1;
    if (best_disk && !cand_disk)
        return -1; // raw-return-ok:tiebreak-preference-not-an-error
    return 0;
}

/* Prefer BLOCK_HAVE_DATA, then highest nChainWork — matches
 * the tie-break rules so we don't slot a stale
 * fork over a real ancestor. */
static bool chain_restore_rebuild_prefer_candidate(const struct block_index *cand,
                                                   const struct block_index *best,
                                                   const char *datadir)
{
    bool best_data = (best->nStatus & BLOCK_HAVE_DATA) != 0;
    bool cand_data = (cand->nStatus & BLOCK_HAVE_DATA) != 0;
    if (cand_data && !best_data)
        return true;
    if (best_data && !cand_data)
        return false;
    if (datadir && datadir[0] && cand_data && best_data) {
        int disk = chain_restore_rebuild_disk_tiebreak(cand, best, datadir);
        if (disk != 0)
            return disk > 0;
    }
    return arith_uint256_compare(&cand->nChainWork,
                                 &best->nChainWork) > 0;
}

static void chain_restore_rebuild_pick_by_height(
    const struct active_chain *c,
    const char *datadir,
    int tip_h,
    struct block_index **map_indices,
    size_t map_count,
    struct block_index **by_height)
{
    for (size_t i = 0; i < map_count; i++) {
        struct block_index *cand = map_indices[i];
        if (!cand)
            continue;
        int h = cand->nHeight;
        if (h < 0 || h > tip_h)
            continue;
        if (chain_restore_active_slot_is_canonical(c, h))
            continue;
        if (cand->nStatus & BLOCK_FAILED_MASK)
            continue;

        struct block_index *best = by_height[h];
        if (!best ||
            chain_restore_rebuild_prefer_candidate(cand, best, datadir))
            by_height[h] = cand;
    }
}

static int chain_restore_rebuild_apply_height_slots(struct active_chain *c,
                                                    int tip_h,
                                                    struct block_index **by_height,
                                                    int populated)
{
    /* One write_lock hold across the whole no-I/O sweep (vs per-slot):
     * the lock-free at()/canonical reads stay valid under it. */
    zcl_mutex_lock(&c->write_lock);
    for (int h = 0; h <= tip_h; h++) {
        if (chain_restore_active_slot_is_canonical(c, h))
            continue;
        if (by_height[h]) {
            c->chain[h] = by_height[h];
            populated++;
        } else {
            c->chain[h] = NULL;
        }
    }
    zcl_mutex_unlock(&c->write_lock);
    return populated;
}

/* wire pprev + pskip across the rebuilt chain. The anchor
 * path leaves tip->pprev=NULL and flat-file loads can leave pskip
 * unpopulated, which forces block_index_get_ancestor to fall back
 * to O(N) pprev walks (or NULL on the anchor). Walking bottom-up
 * lets block_index_build_skip reuse each parent's already-built
 * pskip, keeping this pass O(tip_h · log tip_h) — about 1.7M
 * operations at live tip (3M), well under a second.
 *
 * Only wire pprev when it is currently NULL. Forked entries
 * promoted into chain_active by the bucketing step may legitimately
 * point at a different parent — but if we only fill NULLs we can't
 * stomp on an existing ancestry relationship. Same rule for pskip. */
static void chain_restore_rebuild_wire_ancestry(struct active_chain *c,
                                                int tip_h)
{
    for (int h = 1; h <= tip_h; h++) {
        struct block_index *cur = c->chain[h];
        if (!cur)
            continue;
        if (cur->pprev == NULL) {
            struct block_index *prev = c->chain[h - 1];
            if (prev)
                cur->pprev = prev;
        }
        if (cur->pskip == NULL && cur->pprev)
            block_index_build_skip(cur);
    }
}

int chain_restore_rebuild_active_chain(struct main_state *ms,
                                       struct block_index *tip,
                                       const char *datadir)
{
    /* The walk and its return value must represent tip height plus one. */
    if (!ms || !tip || tip->nHeight < 0 || tip->nHeight == INT_MAX)
        return 0;

    atomic_fetch_add_explicit(&g_active_chain_rebuild_count, 1u,
                              memory_order_relaxed);

    datadir = chain_restore_rebuild_effective_datadir(datadir);

    struct active_chain *c = &ms->chain_active;
    const int tip_h = tip->nHeight;

    if (!chain_restore_rebuild_ensure_tip(ms, c, tip))
        return 0;

    int populated = chain_restore_rebuild_from_disk_sources(
        ms, c, tip, datadir, tip_h);
    if (populated == tip_h + 1)
        return populated;

    int deepest = 0;
    bool pprev_cycled = false;
    bool pprev_needs_skip = true;
    populated = chain_restore_rebuild_pprev_walk(
        c, tip, datadir, tip_h, populated, &deepest, &pprev_cycled,
        &pprev_needs_skip);
    if (pprev_cycled)
        LOG_WARN("chain_restore",
                 "[chain-restore] stopped cyclic pprev walk during live boot: "
                 "tip_h=%d deepest=%d populated=%d",
                 tip_h, deepest, populated);

    if (deepest != 0 && thread_registry_shutdown_requested())
        LOG_WARN("chain_restore",
                 "[chain-restore] pprev rebuild walk aborted on shutdown: "
                 "tip_h=%d populated=%d", tip_h, populated);

    /* If the pprev walk reached genesis, no residual slot work remains,
     * but flat-file loads may still have left pskip empty. Rebuild
     * missing skip pointers bottom-up so ancestor lookups stay O(log N),
     * skipping the pass when every h>=1 node already has a non-NULL pskip. */
    if (deepest == 0) {
        if (pprev_needs_skip)
            chain_restore_rebuild_skip_from_genesis(c, tip_h);
        return populated;
    }

    /* Residual holes/mismatches. The capped pprev walk fixes the common
     * high-tip path, but a stale chain_active slot can still contain a
     * non-NULL block_index from a different height. Scan the block_map
     * once across the full active range, then repair every invalid slot
     * in one sweep. This keeps boot O(N) while guaranteeing a bad pointer
     * is not left behind as canonical state. */
    struct block_index **by_height =
        zcl_calloc((size_t)(tip_h + 1), sizeof(struct block_index *),
                   "chain_restore/by_height");
    if (!by_height) {
        LOG_RETURN(populated, "chain_restore",
                   "rebuild_active_chain: by_height calloc failed (tip_h=%d)",
                   tip_h);
    }

    struct block_index **map_indices = NULL;
    size_t map_count = 0;
    if (!block_map_snapshot_indices(&ms->map_block_index, &map_indices,
                                    &map_count)) {
        free(by_height);
        LOG_RETURN(populated, "chain_restore",
                   "rebuild_active_chain: block-map snapshot failed");
    }
    chain_restore_rebuild_pick_by_height(
        c, datadir, tip_h, map_indices, map_count, by_height);
    free(map_indices);

    populated = chain_restore_rebuild_apply_height_slots(
        c, tip_h, by_height, populated);
    free(by_height);

    chain_restore_rebuild_wire_ancestry(c, tip_h);

    populated += chain_restore_repair_active_projection(c, tip_h);

    return populated;
}
static bool chain_restore_backfill_args_ok(const struct main_state *ms,
                                           const char *datadir)
{
    return ms && datadir && datadir[0];
}

static bool chain_restore_backfill_entry_eligible(const struct block_index *p)
{
    if (!p)
        return false;
    if (p->nBits != 0)
        return false;
    if (p->nHeight <= 0)
        return false;   /* genesis nBits is set elsewhere */
    if (p->nDataPos == 0)
        return false;  /* synthetic anchor; no disk data */
    return (p->nStatus & BLOCK_HAVE_DATA) != 0;
}

struct backfill_scan_state {
    size_t index;
    size_t capacity;
    const void *buckets;
    uintptr_t cold_lo;
    uintptr_t cold_hi;
    bool skip_cold;
};

static bool cr_in_cold_span(const struct block_index *p,
                            uintptr_t lo, uintptr_t hi)
{
    uintptr_t addr = (uintptr_t)p;
    return addr >= lo && addr < hi;
}

/* Scan buckets in the same order as block_map_next, amortizing its read lock
 * across non-candidates. Bound each hold even across empty buckets, restart
 * from bucket 0 if a concurrent grow/reserve rehashes the table between holds,
 * skip verified nBits-clean cold-arena pointers without dereferencing them,
 * and release the lock before any disk read or index repair. */
static struct block_index *chain_restore_backfill_next(
    struct block_map *map, struct backfill_scan_state *scan)
{
    enum { BUCKET_BATCH = 4096 };
    while (!thread_registry_shutdown_requested()) {
        pthread_rwlock_rdlock(&map->rwlock);
        if (scan->capacity != map->capacity || scan->buckets != map->buckets) {
            scan->index = 0;
            scan->capacity = map->capacity;
            scan->buckets = map->buckets;
        }
        size_t end = map->capacity;
        if (scan->index < end && end - scan->index > BUCKET_BATCH)
            end = scan->index + BUCKET_BATCH;
        struct block_index *candidate = NULL;
        while (scan->index < end) {
            struct block_index *p = map->buckets[scan->index++].index;
            if (!p || (scan->skip_cold &&
                       cr_in_cold_span(p, scan->cold_lo, scan->cold_hi)))
                continue;
            if (chain_restore_backfill_entry_eligible(p)) {
                candidate = p;
                break;
            }
        }
        bool exhausted = scan->index >= map->capacity;
        pthread_rwlock_unlock(&map->rwlock);
        if (candidate || exhausted)
            return candidate;
    }
    return NULL;
}

static void chain_restore_backfill_record_read_miss(
    struct main_state *ms,
    int tip_h,
    struct block_index *p,
    int *read_errors,
    int *invalidated_off_chain)
{
    /* Disk read failed despite BLOCK_HAVE_DATA. The data file
     * is missing or truncated. If this entry is not on the
     * active chain, drop BLOCK_HAVE_DATA so the integrity gate
     * stops flagging it and the download path can re-fetch.
     * Never touch entries on the active chain — those are
     * load-bearing for chainwork accounting. */
    bool on_active = false;
    if (tip_h >= 0 && p->nHeight <= tip_h) {
        struct block_index *at = active_chain_at(
            &ms->chain_active, p->nHeight);
        if (at == p)
            on_active = true;
    }
    if (!on_active) {
        p->nStatus &= ~(unsigned)BLOCK_HAVE_DATA;
        (*invalidated_off_chain)++;
    } else {
        (*read_errors)++;
    }
}

static bool chain_restore_backfill_store_header(struct block_index *p,
                                               const struct block *blk)
{
    if (!block_index_set_merkle_nonce(p, &blk->header.hashMerkleRoot,
                                     &blk->header.nNonce))
        LOG_FAIL("chain", "[nbits-backfill] header extension alloc failed h=%d",
                 p->nHeight);
    p->nVersion = blk->header.nVersion;
    p->hashFinalSaplingRoot = blk->header.hashFinalSaplingRoot;
    p->nTime = blk->header.nTime;
    p->nBits = blk->header.nBits;
    return true;
}

int chain_restore_backfill_nbits_from_disk(struct main_state *ms,
                                           const char *datadir)
{
    if (!chain_restore_backfill_args_ok(ms, datadir))
        return 0;

    /* collect the active tip height once so we can
     * cheaply identify entries that are "off-chain" — i.e. block-index
     * entries not on the current active chain. If those entries have
     * unrecoverable nBits, we can safely clear BLOCK_HAVE_DATA: the
     * data will be re-fetched from a peer if the chain ever activates
     * through them. Doing this lets the integrity gate pass without
     * leaving 34 corrupt nBits=0 entries blocking healthy boots. */
    int tip_h = active_chain_height(&ms->chain_active);

    int fixed = 0, read_errors = 0, invalidated_off_chain = 0;
    struct block_index **fixed_items = NULL;
    size_t fixed_count = 0, fixed_cap = 0;
    struct block_index_flat_cold_span cold = {0};
    (void)block_index_flat_cold_span_view(ms, &cold);
    struct backfill_scan_state scan = {
        .cold_lo = cold.lo,
        .cold_hi = cold.hi,
        .skip_cold = cold.valid && cold.cold_nbits_clean,
    };
    struct block_index *p;
    /* Poll between batches and before starting each candidate's disk read. */
    while ((p = chain_restore_backfill_next(&ms->map_block_index, &scan)) &&
           !thread_registry_shutdown_requested()) {
        struct block blk;
        if (!read_block_from_disk_index_pread(&blk, p, datadir)) {
            chain_restore_backfill_record_read_miss(
                ms, tip_h, p, &read_errors, &invalidated_off_chain);
            continue;
        }

        if (blk.header.nBits != 0) {
            if (!chain_restore_fixed_list_push(&fixed_items, &fixed_count,
                                               &fixed_cap, p)) {
                LOG_WARN("chain",
                         "[nbits-backfill] could not track repaired entry "
                         "h=%d for ordered chainwork recompute; leaving it "
                         "unchanged",
                         p->nHeight);
                read_errors++;
                block_free(&blk);
                continue;
            }
            if (chain_restore_backfill_store_header(p, &blk)) {
                fixed++;
            } else {
                fixed_count--;
                read_errors++;
            }
        }
        block_free(&blk);
    }

    chain_restore_recompute_chainwork_sorted(fixed_items, fixed_count);
    free(fixed_items);
    block_index_flat_cold_span_release(&cold);

    if (thread_registry_shutdown_requested())
        LOG_INFO("chain_restore",
                 "[nbits-backfill] aborted on shutdown: fixed=%d so far",
                 fixed);

    if (fixed > 0 || read_errors > 0 || invalidated_off_chain > 0)
        LOG_INFO("chain_restore",
                 "[nbits-backfill] fixed=%d pindex entries (read_errors=%d "
                 "off_chain_cleared=%d)",
                 fixed, read_errors, invalidated_off_chain);

    chain_restore_record_backfill_result(fixed, read_errors,
                                         invalidated_off_chain);

    return fixed;
}

static void chain_restore_clear_failed_entry(struct block_index *p, int tip_h,
                                             int *cleared, int *refetch)
{
    if (!p || p->nHeight <= tip_h) return;
    if (p->nStatus & (unsigned)BLOCK_OPERATOR_INVALID) return;
    if (!(p->nStatus & (unsigned)BLOCK_FAILED_MASK)) return;
    p->nStatus = block_status_strip_failed(p->nStatus);
    (*cleared)++;
    /* Drop HAVE_DATA at H*+1 so body-fetch re-downloads fresh bytes instead
     * of re-folding the same failed body on every restart. */
    if (p->nHeight == tip_h + 1 && (p->nStatus & (unsigned)BLOCK_HAVE_DATA)) {
        p->nStatus &= ~(unsigned)BLOCK_HAVE_DATA;
        (*refetch)++;
    }
}

static bool cr_clear_failed_batch(struct block_map *map, size_t *index,
                                  size_t *capacity, const void **buckets,
                                  const struct block_index_flat_cold_span *cold,
                                  bool skip_cold, int tip_h,
                                  int *cleared, int *refetch)
{
    enum { BUCKET_BATCH = 4096 };
    pthread_rwlock_rdlock(&map->rwlock);
    if (*capacity != map->capacity || *buckets != map->buckets) {
        *index = 0;
        *capacity = map->capacity;
        *buckets = map->buckets;
    }
    size_t end = map->capacity;
    if (*index < end && end - *index > BUCKET_BATCH)
        end = *index + BUCKET_BATCH;
    while (*index < end) {
        struct block_index *p = map->buckets[(*index)++].index;
        if (!p || (skip_cold && cr_in_cold_span(p, cold->lo, cold->hi)))
            continue;
        chain_restore_clear_failed_entry(p, tip_h, cleared, refetch);
    }
    bool done = *index >= map->capacity;
    pthread_rwlock_unlock(&map->rwlock);
    return done;
}

int chain_restore_clear_failed_above_tip(struct main_state *ms)
{
    if (!ms)
        return 0;

    int tip_h = active_chain_height(&ms->chain_active);
    if (tip_h < 0)
        return 0;

    struct block_index_flat_cold_span cold = {0};
    (void)block_index_flat_cold_span_view(ms, &cold);
    bool skip_cold = cold.valid && cold.max_height <= tip_h;

    int cleared = 0, refetch = 0;
    size_t index = 0, capacity = 0;
    const void *buckets = NULL;
    while (!cr_clear_failed_batch(&ms->map_block_index, &index, &capacity,
                                  &buckets, &cold, skip_cold, tip_h,
                                  &cleared, &refetch)) {
    }
    if (skip_cold) {
        for (size_t i = 0; i < cold.n_exceptions; i++)
            chain_restore_clear_failed_entry(cold.exceptions[i], tip_h,
                                             &cleared, &refetch);
    }
    block_index_flat_cold_span_release(&cold);

    if (cleared > 0)
        LOG_INFO("chain_restore",
                 "[chain-restore] cleared %d stale BLOCK_FAILED_VALID "
                 "flags above tip h=%d%s", cleared, tip_h,
                 refetch ? " (and dropped HAVE_DATA at H*+1 to force a peer "
                           "body re-fetch instead of re-folding the same "
                           "failed body)" : "");

    return cleared;
}

static bool chain_restore_served_floor(int64_t *out)
{
    *out = -1;
    sqlite3 *db = progress_store_db();
    if (!db)
        return true;

    progress_store_tx_lock();
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT COALESCE(MAX(height), -1) "
            "FROM tip_finalize_log WHERE ok=1",
            -1, &st, NULL) != SQLITE_OK) {
        const char *msg = sqlite3_errmsg(db);
        if (msg && strstr(msg, "no such table") != NULL) {
            progress_store_tx_unlock();
            return true;
        }
        LOG_WARN("chain",
                 "[chain-restore] served floor prepare failed: %s",
                 msg ? msg : "(no message)");
        progress_store_tx_unlock();
        return false;
    }

    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        *out = sqlite3_column_int64(st, 0);
    } else if (rc != SQLITE_DONE) {
        LOG_WARN("chain",
                 "[chain-restore] served floor step failed: %s",
                 sqlite3_errmsg(db));
        sqlite3_finalize(st);
        progress_store_tx_unlock();
        return false;
    }
    sqlite3_finalize(st);
    progress_store_tx_unlock();
    return true;
}

static struct block_index *chain_restore_synthetic_tip_replacement(
    struct block_index *tip,
    const char *datadir)
{
    if (datadir && datadir[0]) {
        if (chain_restore_block_is_consensus_backed_on_disk(tip, datadir))
            return NULL;
        return chain_restore_nearest_consensus_backed_ancestor_on_disk(
            tip, datadir);
    }
    if (chain_restore_block_is_consensus_backed(tip))
        return NULL;
    return chain_restore_nearest_consensus_backed_ancestor(tip);
}

static void chain_restore_quarantine_synthetic_tip(struct main_state *ms,
                                                   const char *datadir)
{
    if (!ms)
        return;

    struct block_index *tip = active_chain_tip(&ms->chain_active);
    if (!tip)
        return;

    struct block_index *replacement =
        chain_restore_synthetic_tip_replacement(tip, datadir);
    if (!replacement || replacement == tip)
        return;

    int64_t served_floor = -1;
    if (!chain_restore_served_floor(&served_floor))
        return;
    if (served_floor >= 0 && replacement->nHeight < served_floor) {
        LOG_WARN("chain",
                 "[chain-restore] refusing synthetic-tip quarantine below "
                 "durable finalized floor: replacement_h=%d served_floor=%lld "
                 "tip_h=%d; public tip remains floored at served finality",
                 replacement->nHeight, (long long)served_floor, tip->nHeight);
        return;
    }

    char old_hash[65] = {0};
    char new_hash[65] = {0};
    chain_restore_copy_index_hash_hex(old_hash, tip);
    chain_restore_copy_index_hash_hex(new_hash, replacement);

    LOG_INFO("chain", "[chain-restore] quarantining non-consensus active tip " "h=%d hash=%s status=%u file=%d pos=%u tx=%u chaintx=%lld; " "restoring nearest data-backed ancestor h=%d hash=%s", tip->nHeight, old_hash[0] ? old_hash : "<null>", tip->nStatus, tip->nFile, tip->nDataPos, tip->nTx, (long long)tip->nChainTx, replacement->nHeight, new_hash[0] ? new_hash : "<null>");

    struct zcl_result qr = chain_restore_commit_tip_via_csr(
            ms, replacement, ms->pindex_best_header == tip,
            "quarantine_synthetic_tip");
    if (!qr.ok) {
        LOG_WARN("chain", "[chain-restore] failed to quarantine synthetic tip via csr");
    }
}

static void chain_restore_clear_resolved_anchor(struct main_state *ms,
                                               const char *datadir)
{
    if (!ms)
        return;

    struct block_index *tip = active_chain_tip(&ms->chain_active);
    struct block_index *anchor = snapsync_get_anchor();
    bool backed = (datadir && datadir[0])
        ? chain_restore_block_is_consensus_backed_on_disk(tip, datadir)
        : chain_restore_block_is_consensus_backed(tip);
    if (!anchor || !tip || !backed)
        return;
    if (tip->nHeight < anchor->nHeight)
        return;

    LOG_INFO("chain", "[chain-restore] clearing restore anchor h=%d after resolving " "active consensus tip h=%d", anchor->nHeight, tip->nHeight);
    snapsync_set_anchor(NULL);
}

/* (c) the rebuild cascade below mutates shared block_index node
 * fields (nStatus/nFile/nDataPos/phashBlock/pprev/pskip/nBits/...) and the
 * active_chain slot array. bg_hash_verification_service reads EXACTLY those
 * fields under ms->cs_main, so this rebuild MUST hold cs_main too —
 * otherwise it tears block_index/active_chain state out from under a
 * concurrent reader (the malloc_trim-during-free heap-corruption SEGV, same
 * class as the fixed phashBlock UAF). The tip read inside this lock uses
 * active_chain_cached_tip(), not active_chain_tip(): the latter can consult
 * the tip authority and, before that authority is registered, fall back
 * through active_chain_height() into progress_store_tx_lock(). Taking that
 * path under cs_main would invert the reducer reconcile order
 * (progress_store_tx_lock -> cs_main). active_chain_cached_tip() is the raw,
 * lock-free container read and keeps this section on cs_main only, followed
 * by cs_main -> csr->lock (small-tip commit) or cs_main ->
 * active_chain.write_lock. Released before the lock-free post-restore
 * integrity reader below. The rebuild path takes no coins_kv, so the
 * LOCK-ORDER LAW (drive's coins_kv never crosses cs_main) is preserved.
 * The band-hole note is recorded after cs_main is released: it reads the
 * reducer log frontier under progress_store_tx_lock, and a blocking progress
 * wait while owning cs_main closes an ABBA cycle with the reducer drain, which
 * holds progress and takes cs_main in its steps. The note is record-only and
 * walks pprev links of entries that live for the process lifetime. */
static struct block_index *chain_restore_finalize_repair_locked(
    struct main_state *ms,
    const char *datadir)
{
    zcl_mutex_lock(&ms->cs_main);
    struct block_index *tip = active_chain_cached_tip(&ms->chain_active);
    if (tip && !chain_restore_consume_fast_publish(ms, tip))
        (void)chain_restore_rebuild_active_chain(ms, tip, datadir);

    if (datadir && datadir[0])
        (void)chain_restore_backfill_nbits_from_disk(ms, datadir);

    zcl_mutex_unlock(&ms->cs_main);

    /* Catch-all band-hole scan: a tip not contiguously linked to its
     * trust root means headers below it were installed above the
     * frontier — record the fact loudly (record-only) so the header
     * planner backfills the band. Covers every producer path that
     * reaches finalize, including ones not enumerated above. No-op for
     * trust-rooted chains and at band closure. */
    if (tip)
        utxo_recovery_note_band_unrooted_tip(tip, "chain_restore_finalize");
    return tip;
}

static bool chain_restore_finalize_note_csr(struct chain_state_view *view)
{
    struct chain_state_repository *csr = csr_instance();
    if (!csr || !csr->initialized)
        return false;
    csr_snapshot(csr, view);
    chain_restore_record_csr_consistency(
        view->consistent, view->tip_height, view->header_height);
    return !view->consistent;
}

struct zcl_result chain_restore_finalize(struct main_state *ms, const char *datadir)
{
    if (!ms) return ZCL_ERR(-1, "chain_restore_finalize: null main_state");

    chain_restore_quarantine_synthetic_tip(ms, datadir);
    chain_restore_clear_resolved_anchor(ms, datadir);

    struct block_index *tip = chain_restore_finalize_repair_locked(ms, datadir);

    struct chain_integrity_result r;
    chain_integrity_check_post_restore(&r, ms);

    /* also record csr-side tip ↔ coins_best_block
     * consistency in the boot snapshot. csr_snapshot is idempotent
     * and returns tip_height=-1 if csr isn't initialized (some test
     * paths), in which case we leave csr_consistency_checked=false. */
    {
        struct chain_state_view view;
        if (chain_restore_finalize_note_csr(&view)) {
            LOG_INFO("chain", "[chain-integrity] CSR tip/coins divergence at boot: " "tip_h=%d header_h=%d — first reducer activation " "pass should reconcile", view.tip_height, view.header_height);
        }
    }

    if (!r.ok) {
        /* `r.ok` also folds in tip_slot_ok / tip_real (the tip block being
         * data-backed), which are NOT in the counter message — so a benign
         * header-only / live-tip-only boot can flip r.ok false with every
         * counter at zero. Classify first so the log names the real state:
         * only zero-nbits or active-chain height/pprev mismatches are
         * UNRECOVERABLE corruption; everything else is RECONCILABLE and the
         * reducer fixes it forward. (Logging only — the return below is
         * unchanged.) */
        if (chain_integrity_classify(&r) == CHAIN_INTEGRITY_UNRECOVERABLE) {
            LOG_WARN("chain", "[chain-integrity] post-restore check FAILED "
                "(UNRECOVERABLE): zero_nbits=%d (first_h=%d) tip_window_holes=%d "
                "(first_h=%d) total_holes=%d mismatches=%d (first_h=%d) tip_h=%d",
                r.zero_nbits_count, r.first_nbits_zero_height, r.tip_window_holes,
                r.first_tip_window_hole, r.active_chain_holes,
                r.active_chain_mismatches, r.first_mismatch_height, r.tip_height);
            chain_restore_log_first_mismatch(&ms->chain_active,
                                             r.first_mismatch_height);
        } else {
            LOG_WARN("chain",
                     "[chain-integrity] post-restore check RECONCILABLE: tip_h=%d "
                     "(zero_nbits=%d tip_window_holes=%d mismatches=%d; tip not "
                     "yet data-backed) — reducer will reconcile forward",
                     r.tip_height, r.zero_nbits_count, r.tip_window_holes,
                     r.active_chain_mismatches);
        }
    } else if (tip) {
        /* Holes below tip-WINDOW are expected (live-tip-only boot)
         * and not corruption — report them at INFO so operators
         * can see the chain shape without alarm. */
        if (r.active_chain_holes > 0)
            LOG_INFO("chain",
                     "[chain-integrity] post-restore check OK: "
                     "tip_h=%d tip_window clean, "
                     "%d expected holes below tip-%d (live-tip-only boot)",
                     r.tip_height, r.active_chain_holes,
                     CHAIN_INTEGRITY_TIP_WINDOW);
        else
            LOG_INFO("chain",
                     "[chain-integrity] post-restore check OK: "
                     "tip_h=%d nbits clean, active_chain full",
                     r.tip_height);
        bii_record_recovery_status(
            BII_OK, BII_RECOVERY_ACCEPTED,
            "post-restore integrity clean; active chain reconciled",
            false, false);
        /* Integrity is verifiably clean — any auto-reindex sentinel is
         * stale (already served, or written for a state that no longer
         * exists). Without this, a stale pending sentinel makes every
         * subsequent healthy boot re-run a full -reindex-chainstate
         * forever. The TERMINAL marker must clear here too: it means
         * "budget exhausted at a stall that needs a human", but the node
         * is now provably healthy, so leaving it would permanently poison
         * the reindex path for the NEXT genuine episode — a clear gated only
         * on pending() never fires for a terminal marker. */
        if (datadir && datadir[0]) {
            bool was_terminal = boot_auto_reindex_is_terminal(datadir);
            if (was_terminal || boot_auto_reindex_pending(datadir)) {
                boot_auto_reindex_clear(datadir);
                LOG_INFO("chain",
                         "[chain-integrity] cleared stale auto-reindex "
                         "sentinel (%s): post-restore integrity is clean",
                         was_terminal ? "terminal" : "pending");
            }
            /* Clean integrity ends the repair episode, so the durable
             * per-finding attempt ledger goes with it. Retiring it anywhere
             * else would reset the budget the boot gate uses to stop
             * restarting on an unchanging finding. */
            boot_repair_episode_clear(datadir);
        }
    }

    if (!r.ok)
        return ZCL_ERR(-2,
                       "post-restore integrity FAILED: zero_nbits=%d "
                       "tip_window_holes=%d total_holes=%d mismatches=%d "
                       "tip_h=%d tip_slot_ok=%d tip_real=%d",
                       r.zero_nbits_count, r.tip_window_holes,
                       r.active_chain_holes, r.active_chain_mismatches,
                       r.tip_height, (int)r.tip_slot_ok, (int)r.tip_real);
    return ZCL_OK;
}
