/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: FlySync island header-window verification, seeding, projection
 * rehydration, and fallen-back detachment. See config/flysync_island.h. */

#include "flysync_island_internal.h"

#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "core/uint256.h"
#include "jobs/block_header_emit.h"
#include "jobs/validate_headers_stage.h"
#include "primitives/block.h"
#include "services/block_index_loader.h"
#include "services/block_row_verify.h"
#include "services/chain_state_service.h"
#include "services/island_anchor.h"
#include "storage/block_index_projection.h"
#include "storage/event_log_singleton.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -- Window verification --------------------------------------------------- */

const struct rom_state_rung *fsi_rung_at(int32_t height)
{
#ifdef ZCL_TESTING
    if (atomic_load(&g_fsi_test_rung_set))
        return g_fsi_test_rung.cp.height == height ? &g_fsi_test_rung : NULL;
#endif
    size_t n = get_rom_state_rung_count();
    for (size_t i = 0; i < n; i++) {
        const struct rom_state_rung *r = get_rom_state_rung_at(i);
        if (r && r->cp.height == height)
            return r;
    }
    return NULL;
}

static bool fsi_frozen_verify(const struct uint256 *hash,
                              const struct block_header *hdr)
{
#ifdef ZCL_TESTING
    flysync_frozen_verify_fn ov = atomic_load(&g_fsi_test_verify);
    if (ov)
        return ov(hash, hdr);
#endif
    const struct chain_params *cp = chain_params_get();
    return cp && block_row_verify(hash->data, hdr->nBits, hdr, cp, true) ==
                     BLOCK_ROW_VERIFY_OK;
}

static struct arith_uint256 fsi_header_proof(const struct block_header *h)
{
    struct block_index tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.nBits = h->nBits;
    return GetBlockProof(&tmp);
}

/* Links, then frozen PoW + Equihash, top first. */
static bool fsi_check_links(const struct block_header *w, int n,
                            const struct uint256 *top_hash, int32_t top_h,
                            char *why, size_t why_cap)
{
    struct uint256 expect = *top_hash;
    for (int i = 0; i < n; i++) {
        struct uint256 got;
        block_header_get_hash(&w[i], &got);
        if (!uint256_eq(&got, &expect)) {
            snprintf(why, why_cap, "header h=%d does not hash to its link",
                     (int)(top_h - i));
            return false;
        }
        if (!fsi_frozen_verify(&got, &w[i])) {
            snprintf(why, why_cap, "header h=%d fails PoW/Equihash",
                     (int)(top_h - i));
            return false;
        }
        expect = w[i].hashPrevBlock;
    }
    return true;
}

bool flysync_island_verify_window(const struct block_header *w, int n,
                                  int32_t top_h, struct island_anchor *out,
                                  char *why, size_t why_cap)
{
    char sink[8];
    if (!why || why_cap == 0) {
        why = sink;
        why_cap = sizeof(sink);
    }
    why[0] = '\0';
    const struct rom_state_rung *rung = fsi_rung_at(top_h);
    if (!w || !out || n != ISLAND_ANCHOR_WINDOW || !rung) {
        snprintf(why, why_cap, "window of %d at h=%d is not a %d-row window "
                 "at a baked rung", n, (int)top_h, ISLAND_ANCHOR_WINDOW);
        return false;
    }
    struct uint256 rung_hash;
    memcpy(rung_hash.data, rung->cp.block_hash, 32);
    if (!fsi_check_links(w, n, &rung_hash, top_h, why, why_cap))
        return false;

    struct arith_uint256 work, above;
    island_anchor_work_from_be(&work, rung->chainwork);
    arith_uint256_set_zero(&above);
    for (int i = 0; i < n - 1; i++) {
        struct arith_uint256 p = fsi_header_proof(&w[i]), sum;
        arith_uint256_add(&sum, &above, &p);
        above = sum;
    }
    struct arith_uint256 root_proof = fsi_header_proof(&w[n - 1]);
    struct arith_uint256 root_work;
    arith_uint256_sub(&root_work, &work, &above);
    if (arith_uint256_compare(&work, &above) <= 0 ||
        arith_uint256_compare(&root_work, &root_proof) < 0) {
        snprintf(why, why_cap, "window work exceeds the compiled rung "
                 "chainwork");
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->rung_height = top_h;
    out->rung_hash = rung_hash;
    out->root_height = top_h - (n - 1);
    block_header_get_hash(&w[n - 1], &out->root_hash);
    out->root_work = root_work;
    return true;
}

/* -- Seeding --------------------------------------------------------------- */

static bool fsi_fill_row(struct block_index *bi, const struct block_header *h,
                         int32_t height, struct block_index *prev,
                         const struct arith_uint256 *root_work)
{
    bi->nVersion = h->nVersion;
    bi->hashFinalSaplingRoot = h->hashFinalSaplingRoot;
    bi->nTime = h->nTime;
    bi->nBits = h->nBits;
    if (!block_index_set_hdrext(bi, &h->hashMerkleRoot, &h->nNonce,
                                h->nSolution, h->nSolutionSize))
        return false;
    bi->nHeight = height;
    bi->pprev = prev;
    if (prev) {
        struct arith_uint256 proof = GetBlockProof(bi);
        arith_uint256_add(&bi->nChainWork, &prev->nChainWork, &proof);
        block_index_build_skip(bi);
    } else {
        bi->nChainWork = *root_work;
    }
    if ((bi->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TREE)
        bi->nStatus = (bi->nStatus & ~BLOCK_VALID_MASK) | BLOCK_VALID_TREE;
    return true;
}

/* The durable row: the same EV_BLOCK_HEADER the header-admit stage writes.
 * The root carries its real hashPrevBlock (a parent this node never holds). */
static bool fsi_emit_row(struct block_index *bi, const struct block_header *h)
{
    if (bi->pprev)
        return block_index_emit_header_event(bi, FSI_SUBSYS, NULL, NULL);
    struct block_index parent;
    memset(&parent, 0, sizeof(parent));
    struct uint256 parent_hash = h->hashPrevBlock;
    parent.phashBlock = &parent_hash;
    parent.nHeight = bi->nHeight - 1;
    bi->pprev = &parent;   /* not yet published: the row is not in any chain */
    bool ok = block_index_emit_header_event(bi, FSI_SUBSYS, NULL, NULL);
    bi->pprev = NULL;
    return ok;
}

static struct block_index *fsi_insert_window(struct main_state *ms,
                                             const struct block_header *w,
                                             int n,
                                             const struct island_anchor *a,
                                             bool emit)
{
    struct block_index *prev = NULL;
    for (int i = n - 1; i >= 0; i--) {
        struct uint256 hash;
        block_header_get_hash(&w[i], &hash);
        struct block_index *bi = block_map_find(&ms->map_block_index, &hash);
        if (!bi)
            bi = chainstate_insert_block_index((struct chainstate *)ms, &hash);
        int32_t height = a->rung_height - i;
        if (!bi || !fsi_fill_row(bi, &w[i], height, prev, &a->root_work)) {
            LOG_WARN(FSI_SUBSYS, "island row h=%d could not be inserted",
                     (int)height);
            return NULL;
        }
        if (emit && !fsi_emit_row(bi, &w[i])) {
            LOG_WARN(FSI_SUBSYS, "island header event missing at h=%d", (int)height);
            return NULL;
        }
        prev = bi;
    }
    return prev;
}

static bool fsi_flush_window(const struct block_header *window,
                             const struct island_anchor *anchor)
{
    event_log_t *log = event_log_singleton();
    block_index_projection_t *projection = block_index_projection_singleton();
    if (!log || !projection || !event_log_flush(log) ||
        block_index_projection_catch_up(projection) == UINT64_MAX)
        return false;
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW; ++i) {
        struct uint256 hash;
        struct disk_block_index disk;
        block_header_get_hash(&window[i], &hash);
        if (!block_index_projection_get_strict(projection, hash.data, &disk) ||
            disk.nHeight != anchor->rung_height - i)
            return false;
    }
    return true;
}

bool fsi_anchor_equal(const struct island_anchor *a,
                      const struct island_anchor *b)
{
    return a->root_height == b->root_height && a->rung_height == b->rung_height &&
        uint256_eq(&a->root_hash, &b->root_hash) && uint256_eq(&a->rung_hash, &b->rung_hash) &&
        arith_uint256_compare(&a->root_work, &b->root_work) == 0;
}

static bool fsi_work_matches_rung(const struct block_index *top,
                                  const struct island_anchor *a)
{
    const struct rom_state_rung *rung = fsi_rung_at(a->rung_height);
    if (!top || !rung)
        return false;
    struct arith_uint256 want;
    island_anchor_work_from_be(&want, rung->chainwork);
    return arith_uint256_compare(&top->nChainWork, &want) == 0;
}

bool fsi_disk_to_header(const struct disk_block_index *row,
                        struct block_header *header)
{
    if (!row || !header || row->nSolutionSize > sizeof(header->nSolution)) return false;
    block_header_init(header);
    header->nVersion = row->nVersion;
    header->hashPrevBlock = row->hashPrev;
    header->hashMerkleRoot = row->hashMerkleRoot;
    header->hashFinalSaplingRoot = row->hashFinalSaplingRoot;
    header->nTime = row->nTime; header->nBits = row->nBits; header->nNonce = row->nNonce;
    header->nSolutionSize = row->nSolutionSize;
    memcpy(header->nSolution, row->nSolution, row->nSolutionSize);
    return true;
}

/* Startup is quiescent: no concurrent map insertion may race this preflight. */
struct block_index *flysync_island_prepare_terminal_window(
    struct main_state *ms, const struct block_header *w, int n, int32_t top_h)
{
    struct island_anchor anchor;
    char why[160];
    if (!ms || island_anchor_registered() ||
        !flysync_island_verify_window(w, n, top_h, &anchor, why, sizeof(why)))
        return NULL;
    for (int i = 0; i < n; i++) {
        struct uint256 hash;
        block_header_get_hash(&w[i], &hash);
        if (block_map_find(&ms->map_block_index, &hash)) return NULL;
    }
    struct block_index *top = fsi_insert_window(ms, w, n, &anchor, false);
    return top && fsi_work_matches_rung(top, &anchor) ? top : NULL;
}

/* -- Detaching a fallen-back island ------------------------------------------
 * Off-chain island rows and their descendants must not steer sync above the
 * rung. Detach clears parent/skip and assigns FSI_DETACHED_WORK, below real
 * entries but nonzero so height-only scans cannot make the rung best again.
 * Re-delivery from a real parent restores links and work. The durable fact
 * selects listed rows by exact height/hash, or every off-chain row at its
 * heights when the list is unreadable. It runs at fall-back and each
 * FELL_BACK boot after the canonical forward pass, repairing crashes before
 * a saved rejoin. The fact retires when the rung rejoins; idempotent. */

#define FSI_DETACHED_WORK 1u

struct fsi_rows {
    struct block_index **v;
    size_t n, cap;
};

static bool fsi_work_is_detached(const struct block_index *bi)
{
    return arith_uint256_equal_u64(&bi->nChainWork, FSI_DETACHED_WORK);
}

static bool fsi_rows_push(struct fsi_rows *r, struct block_index *bi)
{
    if (r->n == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 64;
        struct block_index **v =
            zcl_realloc(r->v, cap * sizeof(*v), "flysync_detach_rows");
        if (!v)
            return false;
        r->v = v;
        r->cap = cap;
    }
    r->v[r->n++] = bi;
    return true;
}

/* Off the chain: its ancestor at the island root's height is missing or has no
 * parent. A row that rejoined sits on its real parent's chain; a row the
 * island seeded, or a flushed detach stored parentless (all of them, or after
 * a crash mid-flush one parentless row with the rows above still linked to
 * it), does not, and loads with work. */
static bool fsi_off_chain(struct block_index *bi, int32_t root_h)
{
    struct block_index *anc = block_index_get_ancestor(bi, root_h);
    return !anc || !anc->pprev;
}

static void fsi_detach_row(struct block_index *bi)
{
    bi->pprev = NULL;
    bi->pskip = NULL;
    arith_uint256_set_u64(&bi->nChainWork, FSI_DETACHED_WORK);
}

/* The window's rows, each by the exact (height, hash) in the durable row list,
 * whether or not the root reached the index. False with *have = false when
 * the list is missing or unreadable. */
static bool fsi_collect_listed(struct main_state *ms,
                               const struct island_anchor *a,
                               struct fsi_rows *rows, bool *have)
{
    struct island_anchor_rows list;
    bool found = false;
    struct zcl_result r = island_anchor_rows_load(progress_store_db(), &list,
                                                  &found);
    if (!r.ok)
        LOG_ERROR(FSI_SUBSYS, "%s", r.message);
    *have = r.ok && found;
    for (int i = 0; *have && i < ISLAND_ANCHOR_WINDOW; i++) {
        struct block_index *bi = block_map_find(&ms->map_block_index,
                                                &list.hash[i]);
        if (bi && bi->nHeight == a->root_height + i &&
            fsi_off_chain(bi, a->root_height) && !fsi_rows_push(rows, bi))
            return false;
    }
    return *have;
}

/* Fail closed when the row list cannot be read: every off-chain entry at the
 * fact's heights is taken as an island row (an unrelated one rejoins the same
 * way when its header is delivered again). */
static bool fsi_collect_range(struct main_state *ms,
                              const struct island_anchor *a,
                              struct fsi_rows *rows)
{
    LOG_ERROR(FSI_SUBSYS, "island row list missing or unreadable; detaching "
              "every off-chain entry at the fact's heights h=%d .. %d",
              (int)a->root_height, (int)a->rung_height);
    size_t it = 0;
    struct block_index *bi = NULL;
    while (block_map_next(&ms->map_block_index, &it, NULL, &bi)) {
        if (bi && bi->nHeight >= a->root_height &&
            bi->nHeight <= a->rung_height &&
            fsi_off_chain(bi, a->root_height) && !fsi_rows_push(rows, bi))
            return false;
    }
    return true;
}

static int fsi_cmp_height(const void *x, const void *y)
{
    const struct block_index *a = *(struct block_index *const *)x;
    const struct block_index *b = *(struct block_index *const *)y;
    return (a->nHeight > b->nHeight) - (a->nHeight < b->nHeight);
}

/* Collect descendants before mutating seeds so allocation failure is atomic. */
static bool fsi_collect_descendants(struct main_state *ms, int32_t root_h,
                                    struct fsi_rows *up)
{
    size_t it = 0;
    struct block_index *bi = NULL;
    bool ok = true;
    while (ok && block_map_next(&ms->map_block_index, &it, NULL, &bi)) {
        if (bi && bi->nHeight > root_h && bi->pprev && !fsi_work_is_detached(bi))
            ok = fsi_rows_push(up, bi);
    }
    if (ok && up->n)
        qsort(up->v, up->n, sizeof(*up->v), fsi_cmp_height);
    return ok;
}

/* In height order, an entry whose parent carries the detached token is
 * detached in turn, so its re-delivered header relinks it with real work. */
static void fsi_detach_descendants(struct fsi_rows *up, size_t *above)
{
    for (size_t i = 0; i < up->n; i++) {
        if (!up->v[i]->pprev || !fsi_work_is_detached(up->v[i]->pprev))
            continue;
        fsi_detach_row(up->v[i]);
        (*above)++;
    }
}

/* The most-work entry that still has real work, else the active tip. */
static struct block_index *fsi_best_remaining(struct main_state *ms)
{
    struct block_index *best = active_chain_tip(&ms->chain_active);
    size_t it = 0;
    struct block_index *bi = NULL;
    while (block_map_next(&ms->map_block_index, &it, NULL, &bi)) {
        if (!bi || arith_uint256_is_zero(&bi->nChainWork) ||
            fsi_work_is_detached(bi))
            continue;
        if (!best || arith_uint256_compare(&bi->nChainWork,
                                           &best->nChainWork) > 0)
            best = bi;
    }
    return best;
}

static void fsi_reset_best_header(struct main_state *ms)
{
    struct block_index *cur = ms->pindex_best_header;
    if (cur && !arith_uint256_is_zero(&cur->nChainWork) &&
        !fsi_work_is_detached(cur))
        return;
    struct block_index *best = fsi_best_remaining(ms);
    if (!best)
        return;
    struct chain_state_rollback_authorization auth = {
        .source = CSR_ROLLBACK_SOURCE_HEADER_SYNC,
        .decision = POLICY_ALLOW,
        .from_height = cur ? cur->nHeight : -1,
        .to_height = best->nHeight,
        .max_depth = INT64_MAX,
        .evidence_class = "flysync_island_fallback",
        .reason = "the fallen-back island is not a chain to sync from",
    };
    struct chain_state_header_commit commit = {
        .new_header_tip = best,
        .rollback_auth = &auth,
        .reason = "flysync_island_fallback",
    };
    enum csr_result rc = csr_commit_header_tip(csr_instance(), &commit);
    if (rc != CSR_OK)
        LOG_ERROR(FSI_SUBSYS, "best header not moved off the fallen-back "
                  "island (h=%d -> h=%d): %s", cur ? cur->nHeight : -1,
                  best->nHeight, csr_result_name(rc));
}

size_t flysync_island_detach(struct main_state *ms,
                             const struct island_anchor *a)
{
    if (!ms || !a)
        return 0;
    zcl_mutex_lock(&ms->cs_main);
    struct fsi_rows rows = {0}, up = {0};
    bool have = false;
    bool ok = fsi_collect_listed(ms, a, &rows, &have) ||
              (!have && fsi_collect_range(ms, a, &rows));
    if (ok)
        ok = fsi_collect_descendants(ms, a->root_height, &up);
    size_t seeds = ok ? rows.n : 0, above = 0;
    for (size_t i = 0; i < seeds; i++)
        fsi_detach_row(rows.v[i]);
    if (ok)
        fsi_detach_descendants(&up, &above);
    zcl_mutex_unlock(&ms->cs_main);
    free(up.v);
    free(rows.v);
    size_t n = seeds + above;
    if (n)
        fsi_reset_best_header(ms);
    if (!ok)
        LOG_ERROR(FSI_SUBSYS, "fallen-back island not fully detached: out of "
                  "memory listing its rows (%zu detached)", n);
    else if (n)
        LOG_WARN(FSI_SUBSYS, "fallen-back island detached: %zu rows from h=%d "
                 "(%zu above the window) no longer steer header sync; they "
                 "rejoin when normal sync reaches their parent", n,
                 (int)a->root_height, above);
    return n;
}

bool fsi_detach_no_oom(struct main_state *ms,
                       const struct island_anchor *a)
{
    uint64_t before = zcl_alloc_failure_count();
    (void)flysync_island_detach(ms, a);
    return zcl_alloc_failure_count() == before;
}

/* Recompute pointer-derived fields at/above root_h before detach, leaving
 * lower entries untouched; return false without mutation on allocation failure. */
static bool fsi_forward_pass_from(struct main_state *ms, int32_t root_h)
{
    struct fsi_rows up = {0};
    size_t it = 0;
    struct block_index *bi = NULL;
    bool ok = true;
    zcl_mutex_lock(&ms->cs_main);
    while (ok && block_map_next(&ms->map_block_index, &it, NULL, &bi)) {
        if (bi && bi->phashBlock && bi->nHeight >= root_h)
            ok = fsi_rows_push(&up, bi);
    }
    if (ok && up.n) {
        qsort(up.v, up.n, sizeof(*up.v), fsi_cmp_height);
        block_index_forward_pass(up.v, up.n);
    }
    zcl_mutex_unlock(&ms->cs_main);
    if (!ok)
        LOG_ERROR(FSI_SUBSYS, "fallen-back island: forward-pass allocation "
                  "failed from h=%d; refusing boot with stale work",
                  (int)root_h);
    free(up.v);
    return ok;
}

/* Every FELL_BACK boot recomputes work before retiring or detaching;
 * missing facts are a no-op and allocation failure refuses boot. */
bool fsi_boot_detach_fallen_back(struct main_state *ms)
{
    sqlite3 *db = progress_store_db();
    if (!ms || island_anchor_state_load(db) != ISLAND_ANCHOR_STATE_FELL_BACK)
        return true;
    struct island_anchor a;
    bool found = false;
    struct zcl_result r = island_anchor_load(db, &a, &found);
    if (!r.ok)
        LOG_ERROR(FSI_SUBSYS, "fallen-back island not detached this boot: %s",
                  r.message);
    if (!r.ok || !found)
        return true;
    if (!fsi_forward_pass_from(ms, a.root_height))
        return false;
    struct block_index *rung = block_map_find(&ms->map_block_index,
                                              &a.rung_hash);
    if (rung && rung->nHeight == a.rung_height &&
        !fsi_off_chain(rung, a.root_height)) {
        struct zcl_result r = island_anchor_retire(db);
        if (!r.ok)
            LOG_ERROR(FSI_SUBSYS, "%s", r.message);
        return true;
    }
    return fsi_detach_no_oom(ms, &a);
}

static bool fsi_save_verified_window(const struct block_header *w, int n,
                                     const struct island_anchor *a)
{
    struct island_anchor verified; char why[160];
    if (!flysync_island_verify_window(w, n, a->rung_height, &verified, why, sizeof(why)) ||
        !fsi_anchor_equal(a, &verified)) return false;
    struct island_anchor_rows rows;
    for (int i = 0; i < n; i++)
        block_header_get_hash(&w[n - 1 - i], &rows.hash[i]);
    bool recover = atomic_load(&g_fsi_recovering);
    if (recover && !fsi_recovery_lease_and_marker(fsi_datadir())) return false;
    struct zcl_result saved = recover ?
        island_anchor_save_window_recover(progress_store_db(), a, &rows, w) :
        island_anchor_save_window(progress_store_db(), a, &rows, w);
    if (!saved.ok) {
        LOG_WARN(FSI_SUBSYS, "island seed refused: %s", saved.message);
        return false;
    }
    struct zcl_result reg = island_anchor_register(a);
    if (!reg.ok) LOG_WARN(FSI_SUBSYS, "island seed refused: %s", reg.message);
    return reg.ok;
}

bool flysync_island_seed(struct main_state *ms, const struct block_header *w,
                         int n, const struct island_anchor *a)
{
    if (!ms || !w || !a || n != ISLAND_ANCHOR_WINDOW)
        return false;
    if (!fsi_save_verified_window(w, n, a)) return false;
    zcl_mutex_lock(&ms->cs_main);
    struct block_index *top = fsi_insert_window(ms, w, n, a, true);
    zcl_mutex_unlock(&ms->cs_main);
    if (!top || !fsi_work_matches_rung(top, a)) {
        LOG_WARN(FSI_SUBSYS, "island seed refused: %s (the caller falls "
                 "back and detaches the rows)",
                 top ? "rung chainwork mismatch" : "insert failed");
        return false;
    }
    if (!fsi_flush_window(w, a)) {
        LOG_ERROR(FSI_SUBSYS, "island derived storage failed; recovery required");
        return false;
    }
    bool promoted = false;
    enum csr_result rc = csr_promote_header_tip(
        csr_instance(), &ms->chain_active, &ms->pindex_best_header, top,
        "flysync_island", &promoted);
    if (rc != CSR_OK)
        LOG_WARN(FSI_SUBSYS, "island top not promoted to best header: %s",
                 csr_result_name(rc));
    if (!validate_headers_stage_ensure_pass_record(ms, a->rung_height))
        LOG_WARN(FSI_SUBSYS, "pass row at rung h=%d not minted yet",
                 (int)a->rung_height);
    atomic_store(&g_fsi_window_headers_seeded, (uint64_t)n);
    LOG_WARN(FSI_SUBSYS,
             "FlySync island seeded: %d headers h=%d..%d, each passing PoW and "
             "Equihash, hash-linked down from the compiled rung hash (root "
             "work is set from the compiled rung chainwork)", n,
             (int)a->root_height, (int)a->rung_height);
    return true;
}

/* -- Boot reconciliation and projection rehydration ------------------------ */

static bool fsi_reconcile_walk(struct main_state *ms,
                               const struct island_anchor *a,
                               const char **why)
{
    struct uint256 rung_hash = a->rung_hash;
    struct block_index *top = block_map_find(&ms->map_block_index, &rung_hash);
    if (!top || top->nHeight != a->rung_height) {
        *why = "the rung header is not in the loaded block index";
        return false;
    }
    const struct block_index *p = top;
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW - 1; i++) {
        if (!p->pprev || p->pprev->nHeight != p->nHeight - 1) {
            *why = "the rung does not link down to the island root";
            return false;
        }
        p = p->pprev;
    }
    if (!island_anchor_is_root(p) || p->pprev) {
        *why = "the island root does not match the recorded fact";
        return false;
    }
    if (!fsi_work_matches_rung(top, a)) {
        *why = "the rung header's chainwork is not the compiled rung chainwork";
        return false;
    }
    return true;
}

bool flysync_island_boot_reconcile(struct main_state *ms)
{
    struct island_anchor a;
    if (!ms || !island_anchor_get(&a))
        return false;
    const char *why = NULL;
    if (fsi_reconcile_walk(ms, &a, &why)) {
        LOG_INFO(FSI_SUBSYS, "island reloaded: the compiled rung hash links "
                 "down to the recorded root, h=%d .. %d", (int)a.root_height,
                 (int)a.rung_height);
        return true;
    }
    if (island_anchor_state_load(progress_store_db()) ==
        ISLAND_ANCHOR_STATE_INSTALLED) {
        /* Installed state stands on the bundle; keep registration and report. */
        LOG_ERROR(FSI_SUBSYS, "installed island: %s; recovery required", why);
        return false;
    }
    LOG_WARN(FSI_SUBSYS, "island does not stand after load: %s", why);
    (void)fsi_fall_back_at(ms, why, false);
    return false;
}

bool fsi_boot_reconcile_checked(struct main_state *ms)
{
    uint64_t before = zcl_alloc_failure_count();
    bool reconciled = !island_anchor_registered() ||
        flysync_island_boot_reconcile(ms);
    if (!reconciled && zcl_alloc_failure_count() != before)
        return false;
    return reconciled ||
        island_anchor_state_load(progress_store_db()) != ISLAND_ANCHOR_STATE_INSTALLED;
}

bool fsi_rebuild_window_projection(const struct block_header *boot_window,
                                   const struct island_anchor *anchor)
{
    event_log_t *log = event_log_singleton();
    block_index_projection_t *projection = block_index_projection_singleton();
    if (!log || !projection || block_index_projection_catch_up(projection) == UINT64_MAX)
        return false;
    struct block_index rows[ISLAND_ANCHOR_WINDOW];
    struct uint256 hashes[ISLAND_ANCHOR_WINDOW];
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW; ++i) block_index_init(&rows[i]);
    bool ok = true;
    struct block_index *prev = NULL;
    for (int i = ISLAND_ANCHOR_WINDOW - 1; ok && i >= 0; --i) {
        block_header_get_hash(&boot_window[i], &hashes[i]);
        rows[i].phashBlock = &hashes[i];
        ok = fsi_fill_row(&rows[i], &boot_window[i], anchor->rung_height - i,
                          prev, &anchor->root_work);
        struct disk_block_index disk;
        enum bip_lookup_result state = ok ?
            block_index_projection_lookup_strict(projection, hashes[i].data, &disk) : BIP_LOOKUP_ERROR;
        if (state == BIP_LOOKUP_PRESENT) {
            struct block_header recovered;
            struct uint256 actual;
            ok = disk.nHeight == anchor->rung_height - i && fsi_disk_to_header(&disk, &recovered);
            if (ok) { block_header_get_hash(&recovered, &actual); ok = uint256_eq(&actual, &hashes[i]); }
        } else if (state == BIP_LOOKUP_ABSENT) {
            ok = fsi_emit_row(&rows[i], &boot_window[i]);
        } else ok = false;
        prev = &rows[i];
    }
    if (ok) ok = fsi_flush_window(boot_window, anchor);
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW; ++i) block_index_hdrext_free(&rows[i]);
    return ok;
}

bool fsi_materialize_boot_window(struct main_state *ms,
                                 const struct island_anchor *anchor,
                                 const struct block_header *boot_window,
                                 const char **why)
{
    *why = NULL;
    zcl_mutex_lock(&ms->cs_main);
    struct block_index *top = fsi_insert_window(ms, boot_window,
                                                ISLAND_ANCHOR_WINDOW, anchor, false);
    bool ok = top && fsi_work_matches_rung(top, anchor) &&
              fsi_reconcile_walk(ms, anchor, why);
    zcl_mutex_unlock(&ms->cs_main);
    return ok;
}
