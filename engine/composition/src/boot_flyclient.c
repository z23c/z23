/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "config/boot_flyclient.h"
#include "boot_timing_marks_internal.h"

#include "config/boot_background_workers.h"
#include "config/boot_consensus_bundle_marker.h"
#include "config/boot_internal.h"
#include "config/consensus_state_install_runtime.h"
#include "base/serialize_le.h"
#include "chain/chain.h"
#include "chain/mmb.h"
#include "chain/mmr.h"
#include "crypto/sha3.h"
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#include "coins/utxo_commitment.h"
#include "controllers/blockchain_controller.h"
#include "models/block.h"
#include "models/mmb_leaf_store.h"
#include "models/utxo.h"
#include "net/snapshot_sync_contract.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mmb_leaf_store g_mmb_leaf_store = {0};
static _Atomic bool g_mmb_leaf_available;
static zcl_once_t g_mmb_binding_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_mmb_binding_lock;
static const struct active_chain *g_mmb_chain;
static int g_mmb_height;
static uint8_t g_mmb_hash[32];
static uint64_t g_mmb_count;

#ifdef ZCL_TESTING
static void (*g_mmb_height_hook)(void);
static int g_mmb_verify_parallel_min = 16384;
void boot_mmb_test_height_hook(void (*hook)(void))
{
    g_mmb_height_hook = hook;
}
void boot_mmb_test_set_parallel_min(int min_tip)
{
    g_mmb_verify_parallel_min = min_tip > 0 ? min_tip : 16384;
}
#endif

static int boot_mmb_authority_height(const struct active_chain *chain)
{
#ifdef ZCL_TESTING
    if (g_mmb_height_hook) g_mmb_height_hook();
#endif
    return active_chain_height(chain);
}

static void boot_mmb_binding_init(void)
{
    zcl_mutex_init(&g_mmb_binding_lock);
}

bool boot_build_flyclient_proof(struct fc_response *resp,
                                const struct fc_challenge *challenge,
                                const struct active_chain *chain_active,
                                void *ctx)
{
    (void)ctx;

    if (!resp || !challenge || !chain_active)
        LOG_FAIL("boot",
                 "FlyClient proof build missing resp=%p challenge=%p chain=%p",
                 (void *)resp, (const void *)challenge,
                 (const void *)chain_active);

    uint64_t mmb_leaves = 0;
    rpc_blockchain_mmb_snapshot(NULL, &mmb_leaves, NULL);
    if (!boot_mmb_leaf_store_available(chain_active) || mmb_leaves == 0)
        return false;
    const uint8_t (*all_hashes)[32] = mmb_leaf_store_all(&g_mmb_leaf_store);
    if (!all_hashes) return false;

    return snapsync_build_fc_response(resp, challenge, chain_active,
                                      &g_mmb_leaf_store).ok;
}

int boot_load_block_hashes_range(int32_t start_height,
                                 int32_t end_height,
                                 uint8_t (*hashes_out)[32],
                                 size_t max,
                                 void *ctx)
{
    struct boot_svc_ctx *svc = ctx;

    if (!svc || !svc->node_db || !hashes_out || max == 0) {
        LOG_WARN("boot",
                 "block hash range load missing svc=%p ndb=%p out=%p max=%zu",
                 (void *)svc, svc ? (void *)svc->node_db : NULL,
                 (void *)hashes_out, max);
        return 0;
    }

    if (end_height >= start_height && svc->state) {
        int32_t needed_i32 = end_height - start_height + 1;
        if (needed_i32 > 0 && (size_t)needed_i32 <= max) {
            size_t count = 0;
            for (int32_t h = start_height; h <= end_height; h++) {
                const struct block_index *bi =
                    active_chain_at(&svc->state->chain_active, h);
                if (!bi || !bi->phashBlock ||
                    !(bi->nStatus & BLOCK_HAVE_DATA)) {
                    count = 0;
                    break;
                }
                memcpy(hashes_out[count], bi->phashBlock->data, 32);
                count++;
            }
            if (count == (size_t)needed_i32)
                return (int)count;
        }
    }

    return db_block_hashes_in_range(svc->node_db, start_height, end_height,
                                    hashes_out, max);
}

bool boot_compute_utxo_sha3(uint8_t out[32],
                            uint64_t *utxo_count,
                            void *ctx)
{
    struct boot_svc_ctx *svc = ctx;

    if (!svc || !svc->node_db || !svc->node_db->db || !out || !utxo_count) {
        LOG_WARN("boot",
                 "UTXO SHA3 compute missing svc=%p ndb=%p out=%p count=%p",
                 (void *)svc, svc ? (void *)svc->node_db : NULL,
                 (void *)out, (void *)utxo_count);
        return false;
    }

    utxo_commitment_sha3_compute(svc->node_db->db, out, utxo_count);
    return true;
}

int64_t boot_serialize_utxo_snapshot(void *ctx,
                                     const char *path,
                                     uint32_t chunk_size,
                                     uint8_t sha3_out[32])
{
    struct node_db *ndb = ctx;

    if (sha3_out)
        memset(sha3_out, 0, 32);
    if (!ndb || !ndb->open || !path || !sha3_out) {
        LOG_WARN("boot",
                 "UTXO snapshot serialize missing ndb=%p path=%p sha3=%p",
                 (void *)ndb, (const void *)path, (void *)sha3_out);
        return -1;
    }

    return db_utxo_serialize_snapshot(ndb, path, chunk_size, sha3_out);
}

static bool boot_mmb_leaf_store_catchup_legacy(
    struct mmb_leaf_store *store,
    int tip_height,
    boot_mmb_leaf_loader_fn load_legacy_leaf)
{
    if (!store || !store->open || tip_height < 0 || !load_legacy_leaf)
        return false;

    uint64_t target = (uint64_t)tip_height + 1;
    if (store->num_leaves >= target)
        return true;

    uint64_t start = store->num_leaves;
    for (uint64_t i = start; i < target; i++) {
        struct mmb_leaf leaf;
        uint8_t hash[32];

        if (!load_legacy_leaf((int)i, &leaf)) {
            printf("[FlyClient] MMB leaf legacy catchup stopped at h=%llu\n",
                   (unsigned long long)i);
            break;
        }
        mmb_hash_leaf(&leaf, hash);
        if (!mmb_leaf_store_append(store, hash)) {
            printf("[FlyClient] Could not save light-client proof data at block %llu. Check free disk space and data-folder permissions.\n",
                   (unsigned long long)i);
            break;
        }
    }

    if (!mmb_leaf_store_remap(store)) {
        printf("[FlyClient] Could not open the updated light-client proof data after catchup. Check available memory and data-folder permissions.\n");
        return false;
    }

    printf("[FlyClient] MMB leaf store legacy catchup: %llu -> %llu/%llu\n",
           (unsigned long long)start,
           (unsigned long long)store->num_leaves,
           (unsigned long long)target);
    return store->num_leaves >= target;
}

static bool boot_mmb_leaf_store_repair_prefix_legacy(
    struct mmb_leaf_store *store,
    uint64_t count,
    boot_mmb_leaf_loader_fn load_legacy_leaf)
{
    if (!store || !store->open || store->fd < 0 || count == 0 ||
        !load_legacy_leaf)
        return false;
    if (count > store->num_leaves)
        count = store->num_leaves;

    for (uint64_t i = 0; i < count; i++) {
        struct mmb_leaf leaf;
        uint8_t hash[32];

        if (!load_legacy_leaf((int)i, &leaf)) {
            printf("[FlyClient] MMB leaf prefix repair stopped at h=%llu\n",
                   (unsigned long long)i);
            return false;
        }
        mmb_hash_leaf(&leaf, hash);
        if (!mmb_leaf_store_write_at(store, i, hash)) {
            printf("[FlyClient] MMB leaf prefix repair write failed at h=%llu\n",
                   (unsigned long long)i);
            return false;
        }
    }

    if (!mmb_leaf_store_remap(store)) {
        printf("[FlyClient] Could not open the updated light-client proof data after repair. Check available memory and data-folder permissions.\n");
        return false;
    }

    printf("[FlyClient] MMB leaf store prefix repaired: %llu leaves\n",
           (unsigned long long)count);
    return true;
}

/* A compacted list of sparse heights is not a height-indexed MMB prefix. */
static bool boot_mmb_chain_dense(const struct active_chain *chain)
{
    if (!chain) return false;
    int tip = boot_mmb_authority_height(chain);
    struct active_chain *c = (struct active_chain *)chain;
    zcl_mutex_lock(&c->write_lock);
    const struct block_index *prev = NULL;
    bool ok = tip >= 0;
    for (int64_t h = 0; ok && h <= tip; h++) {
        const struct block_index *p = active_chain_at(chain, (int)h);
        ok = p && p->phashBlock && p->nHeight == h && (h == 0 || p->pprev == prev);
        prev = p;
    }
    zcl_mutex_unlock(&c->write_lock);
    return ok;
}

bool boot_mmb_leaf_store_available(const struct active_chain *chain)
{
    if (!chain || !atomic_load(&g_mmb_leaf_available) ||
        !zcl_once_call(&g_mmb_binding_once, boot_mmb_binding_init)) return false;
    zcl_mutex_lock(&g_mmb_binding_lock);
    const struct active_chain *bound = g_mmb_chain;
    int height = g_mmb_height;
    uint64_t count = g_mmb_count;
    uint8_t hash[32];
    memcpy(hash, g_mmb_hash, sizeof(hash));
    zcl_mutex_unlock(&g_mmb_binding_lock);
    if (bound != chain) return false;
    struct active_chain *c = (struct active_chain *)chain;
    zcl_mutex_lock(&c->write_lock);
    const struct block_index *tip = active_chain_at(chain, height);
    bool ok = atomic_load(&g_mmb_leaf_available) && tip && tip->phashBlock &&
        tip->nHeight == height && !memcmp(tip->phashBlock->data, hash, sizeof(hash)) &&
        g_mmb_leaf_store.open && g_mmb_leaf_store.num_leaves == count;
    zcl_mutex_unlock(&c->write_lock);
    return ok;
}

/* A stored leaf is trusted only if the active chain reproduces it. Checks the
 * last leaf plus older samples (last-1, last-100, last-2048) when present. */
static bool boot_mmb_leaf_store_prefix_matches(
    const struct mmb_leaf_store *store, const struct active_chain *chain)
{
    static const uint64_t back[] = {0, 1, 100, 2048};
    for (size_t i = 0; i < sizeof(back) / sizeof(back[0]); i++) {
        if (store->num_leaves <= back[i]) continue;
        uint64_t idx = store->num_leaves - 1 - back[i];
        uint8_t want[32];
        const uint8_t *have = mmb_leaf_store_get(store, idx);
        if (!have || idx > (uint64_t)INT32_MAX ||
            !mmb_leaf_store_hash_at(chain, (int)idx, want) ||
            memcmp(have, want, 32) != 0)
            return false;
    }
    return true;
}

/* Bring the leaf store to the active chain with the least work: append only the
 * missing tail when the stored prefix still matches the chain, else rebuild. */
bool boot_reconcile_mmb_leaf_store(struct mmb_leaf_store *store,
                                   const struct active_chain *chain,
                                   uint64_t mmb_leaves)
{
    int tip_h = active_chain_height(chain);
    if (!store || !store->open || tip_h < 0 || !boot_mmb_chain_dense(chain)) return false;
    uint64_t chain_leaves = (uint64_t)tip_h + 1;
    uint64_t target = mmb_leaves < chain_leaves ? mmb_leaves : chain_leaves;
    uint64_t have = store->num_leaves;
    if (mmb_leaves > chain_leaves)
        printf("[FlyClient] MMB state %llu leaves ahead of active chain; "
               "store follows the chain (state %llu, chain %llu)\n",
               (unsigned long long)(mmb_leaves - chain_leaves),
               (unsigned long long)mmb_leaves,
               (unsigned long long)chain_leaves);

    const char *reason = NULL;
    if (have > chain_leaves)
        reason = "store longer than chain";
    else if (have >= target)
        return true;
    else if (have == 0)
        reason = "store empty";
    else if (!boot_mmb_leaf_store_prefix_matches(store, chain))
        reason = "stored prefix does not match chain";

    if (!reason) {
        uint64_t added = mmb_leaf_store_extend(store, chain, (int)have);
        if (have + added == chain_leaves) {
            printf("[FlyClient] MMB leaf store: extended %llu leaves from "
                   "h=%llu\n", (unsigned long long)added,
                   (unsigned long long)have);
            return true;
        }
        reason = "extend fell short";
    }
    printf("[FlyClient] MMB leaf store: full rebuild (%s; %llu -> %llu)\n",
           reason, (unsigned long long)have, (unsigned long long)target);
    mmb_leaf_store_rebuild(store, chain);
    return true;
}

#define BOOT_MMB_VERIFY_CHUNK 1024u
#define BOOT_MMB_VERIFY_SHARDS 4u
#define BOOT_MMB_VERIFY_PARALLEL_MIN 16384

/* Copy up to BOOT_MMB_VERIFY_CHUNK contiguous leaves under ONE write_lock
 * acquisition instead of taking the mutex once per block (3.35M times). */
static size_t boot_mmb_copy_chunk(const struct active_chain *chain,
                                  int64_t start_height, int tip,
                                  const struct block_index **prev,
                                  const struct coins_kv_boundary_roots *roots,
                                  bool have_roots,
                                  struct mmb_leaf out[BOOT_MMB_VERIFY_CHUNK])
{
    struct active_chain *c = (struct active_chain *)chain;
    size_t want = (size_t)((int64_t)tip - start_height + 1);
    if (want > BOOT_MMB_VERIFY_CHUNK)
        want = BOOT_MMB_VERIFY_CHUNK;

    zcl_mutex_lock(&c->write_lock);
    size_t copied = 0;
    for (size_t i = 0; i < want; i++) {
        int h = (int)(start_height + (int64_t)i);
        const struct block_index *p = active_chain_at(chain, h);
        if (!p || !p->phashBlock || p->nHeight != h ||
            (h > 0 && p->pprev != *prev)) {
            copied = 0;
            break;
        }
        uint8_t utxo_root[32] = {0};
        if (have_roots && h > 0 && h % MMR_COMMITMENT_INTERVAL == 0) {
            if (!coins_kv_boundary_roots_find(roots, h, utxo_root))
                memset(utxo_root, 0, sizeof(utxo_root));
        }
        mmb_leaf_from_block(&out[i], p->phashBlock->data, p->nHeight, p->nTime,
                            p->nBits, p->hashFinalSaplingRoot.data,
                            (const uint8_t *)p->nChainWork.pn, utxo_root);
        *prev = p;
        copied++;
    }
    zcl_mutex_unlock(&c->write_lock);
    return copied;
}

static bool boot_mmb_batch_matches(const struct mmb_leaf leaves[4],
                                   const uint8_t *const stored[4], size_t lanes,
                                   int64_t first_height, int tip,
                                   const uint8_t frontier[32])
{
    uint8_t expected[4][32];
    if (lanes == 4) {
        mmb_hash_leaves_x4(leaves, expected);
    } else {
        for (size_t lane = 0; lane < lanes; lane++)
            mmb_hash_leaf(&leaves[lane], expected[lane]);
    }
    for (size_t lane = 0; lane < lanes; lane++) {
        if (memcmp(stored[lane], expected[lane], 32) != 0)
            return false;
        if (first_height + (int64_t)lane == (int64_t)tip &&
            memcmp(leaves[lane].block_hash, frontier, 32) != 0)
            return false;
    }
    return true;
}

static bool boot_mmb_verify_chunk(const struct mmb_leaf_store *store,
                                  const struct mmb_leaf *leaves, size_t n,
                                  int64_t start_height, int tip,
                                  const uint8_t frontier[32])
{
    size_t idx = 0;
    while (idx < n) {
        size_t lanes = n - idx >= 4u ? 4u : n - idx;
        const uint8_t *stored[4];
        for (size_t l = 0; l < lanes; l++) {
            stored[l] = mmb_leaf_store_get(
                store, (uint64_t)(start_height + (int64_t)(idx + l)));
            if (!stored[l])
                return false;
        }
        if (!boot_mmb_batch_matches(leaves + idx, stored, lanes,
                                    start_height + (int64_t)idx, tip, frontier))
            return false;
        idx += lanes;
    }
    return true;
}

struct boot_mmb_verify_shard {
    const struct mmb_leaf_store *store;
    const struct active_chain *chain;
    const struct coins_kv_boundary_roots *roots;
    const uint8_t *frontier;
    _Atomic bool *failed;
    int64_t start_height;
    int64_t end_height;
    int tip;
    bool have_roots;
};

static bool boot_mmb_verify_shard_seed_prev(const struct active_chain *chain,
                                            int64_t start_height,
                                            const struct block_index **prev_out)
{
    if (start_height <= 0) {
        *prev_out = NULL;
        return true;
    }
    struct active_chain *c = (struct active_chain *)chain;
    zcl_mutex_lock(&c->write_lock);
    const struct block_index *p = active_chain_at(chain, (int)(start_height - 1));
    bool ok = p && p->phashBlock && p->nHeight == start_height - 1;
    zcl_mutex_unlock(&c->write_lock);
    *prev_out = ok ? p : NULL;
    return ok;
}

static void boot_mmb_verify_shard_run(struct boot_mmb_verify_shard *s)
{
    struct mmb_leaf *chunk = zcl_calloc(BOOT_MMB_VERIFY_CHUNK, sizeof(*chunk),
                                        "boot_mmb_verify_chunk");
    if (!chunk) {
        atomic_store(s->failed, true);
        return;
    }
    const struct block_index *prev = NULL;
    if (!boot_mmb_verify_shard_seed_prev(s->chain, s->start_height, &prev)) {
        atomic_store(s->failed, true);
        free(chunk);
        return;
    }
    int64_t height = s->start_height;
    while (height <= s->end_height && !atomic_load(s->failed)) {
        size_t n = boot_mmb_copy_chunk(s->chain, height, (int)s->end_height,
                                       &prev, s->roots, s->have_roots, chunk);
        if (n == 0 ||
            !boot_mmb_verify_chunk(s->store, chunk, n, height, s->tip,
                                   s->frontier)) {
            atomic_store(s->failed, true);
            break;
        }
        height += (int64_t)n;
    }
    free(chunk);
}

static void *boot_mmb_verify_shard_thread(void *arg)
{
    boot_mmb_verify_shard_run((struct boot_mmb_verify_shard *)arg);
    return NULL;
}

static size_t boot_mmb_verify_shard_count(int tip)
{
#ifdef ZCL_TESTING
    int min_tip = g_mmb_verify_parallel_min;
#else
    int min_tip = BOOT_MMB_VERIFY_PARALLEL_MIN;
#endif
    if (tip < min_tip || (uint64_t)tip + 1u < BOOT_MMB_VERIFY_SHARDS)
        return 1u;
    return BOOT_MMB_VERIFY_SHARDS;
}

static bool boot_mmb_store_matches_chain(const struct mmb_leaf_store *store,
                                         const struct active_chain *chain, int tip,
                                         const uint8_t frontier[32])
{
    if (!store || !store->open || tip < 0 || store->num_leaves != (uint64_t)tip + 1)
        return false;
    struct coins_kv_boundary_roots roots = {0};
    sqlite3 *pdb = progress_store_db();
    bool have_roots = false;
    if (pdb) {
        if (!coins_kv_boundary_roots_load_all(pdb, &roots))
            return false;
        have_roots = true;
    }

    size_t shard_count = boot_mmb_verify_shard_count(tip);
    struct boot_mmb_verify_shard shards[BOOT_MMB_VERIFY_SHARDS];
    pthread_t threads[BOOT_MMB_VERIFY_SHARDS];
    bool started[BOOT_MMB_VERIFY_SHARDS] = {0};
    _Atomic bool failed = false;
    int64_t total = (int64_t)tip + 1;

    for (size_t i = 0; i < shard_count; i++) {
        shards[i] = (struct boot_mmb_verify_shard){
            .store = store,
            .chain = chain,
            .roots = &roots,
            .frontier = frontier,
            .failed = &failed,
            .start_height = (total * (int64_t)i) / (int64_t)shard_count,
            .end_height = (total * (int64_t)(i + 1)) / (int64_t)shard_count - 1,
            .tip = tip,
            .have_roots = have_roots,
        };
    }
    for (size_t i = 1; i < shard_count; i++)
        (void)boot_start_thread_service(&threads[i], &started[i],
                                        boot_mmb_verify_shard_thread,
                                        &shards[i]);

    boot_mmb_verify_shard_run(&shards[0]);
    for (size_t i = 1; i < shard_count; i++) {
        if (!started[i])
            boot_mmb_verify_shard_run(&shards[i]);
    }
    for (size_t i = 1; i < shard_count; i++)
        boot_join_thread_service_named(&threads[i], &started[i],
                                       "mmb_verify_shard", 120);

    coins_kv_boundary_roots_free(&roots);
    return !atomic_load(&failed);
}

static bool boot_mmb_validate_and_bind(const struct active_chain *chain)
{
    if (!chain || !zcl_once_call(&g_mmb_binding_once, boot_mmb_binding_init)) return false;
    int tip = boot_mmb_authority_height(chain);
    struct active_chain *c = (struct active_chain *)chain;
    zcl_mutex_lock(&c->write_lock);
    const struct block_index *p = tip >= 0 ? active_chain_at(chain, tip) : NULL;
    uint8_t frontier[32];
    bool ok = p && p->phashBlock && p->nHeight == tip;
    if (ok) memcpy(frontier, p->phashBlock->data, sizeof(frontier));
    zcl_mutex_unlock(&c->write_lock);
    if (!ok || !boot_mmb_store_matches_chain(&g_mmb_leaf_store, chain, tip, frontier)) return false;
    zcl_mutex_lock(&c->write_lock);
    p = active_chain_at(chain, tip);
    ok = p && p->phashBlock && p->nHeight == tip &&
         !memcmp(p->phashBlock->data, frontier, sizeof(frontier));
    if (ok) {
        zcl_mutex_lock(&g_mmb_binding_lock);
        g_mmb_chain = chain; g_mmb_height = tip; g_mmb_count = (uint64_t)tip + 1;
        memcpy(g_mmb_hash, frontier, sizeof(g_mmb_hash));
        atomic_store(&g_mmb_leaf_available, true);
        zcl_mutex_unlock(&g_mmb_binding_lock);
    }
    zcl_mutex_unlock(&c->write_lock);
    return ok;
}

#ifdef ZCL_TESTING
bool boot_mmb_leaf_store_test_verify(const struct active_chain *chain)
{
    atomic_store(&g_mmb_leaf_available, false);
    return boot_mmb_validate_and_bind(chain);
}
#endif

static void boot_mmb_legacy_finish(int tip, boot_mmb_leaf_loader_fn loader)
{
    if (tip < 0 || g_mmb_leaf_store.num_leaves >= (uint64_t)tip + 1) return;
    uint64_t count = g_mmb_leaf_store.num_leaves < 2048 ? g_mmb_leaf_store.num_leaves : 2048;
    bool ok = count == 0 || boot_mmb_leaf_store_repair_prefix_legacy(&g_mmb_leaf_store, count, loader);
    if (ok) boot_mmb_leaf_store_catchup_legacy(&g_mmb_leaf_store, tip, loader);
}


static void boot_mmb_finish_catchup(struct main_state *ms, bool complete)
{
    if (complete && g_mmb_leaf_store.open)
        rpc_blockchain_mmb_catchup_from_hashes(
            ms, mmb_leaf_store_all(&g_mmb_leaf_store),
            g_mmb_leaf_store.num_leaves);
    else
        rpc_blockchain_mmb_catchup(ms);
}

static bool boot_prepare_mmb_leaf_store_impl(
    struct boot_svc_ctx *svc,
    const char *datadir,
    boot_mmb_leaf_loader_fn legacy_loader,
    bool catchup_mmb)
{
    atomic_store(&g_mmb_leaf_available, false);
    if (!svc || !svc->state || !datadir || !*datadir)
        LOG_FAIL("boot", "MMB leaf store prepare missing svc=%p datadir=%p",
                 (void *)svc, (const void *)datadir);

    /* The store keeps its own copy of the path and refuses one that does not
     * fit; check against that limit so a refusal is named here, before the
     * global store is touched. */
    char leaf_path[512];
    int n = snprintf(leaf_path, sizeof(leaf_path), "%s/mmb_leaves.bin",
                     datadir);
    if (n <= 0 || (size_t)n >= sizeof(leaf_path) ||
        (size_t)n >= sizeof(g_mmb_leaf_store.path))
        LOG_FAIL("boot", "MMB leaf store path too long (%d bytes, store "
                 "holds %zu) for datadir '%s'", n,
                 sizeof(g_mmb_leaf_store.path) - 1, datadir);

    if (!boot_mmb_chain_dense(&svc->state->chain_active)) {
        printf("[FlyClient] MMB leaf proof unavailable: sparse active chain\n");
        if (catchup_mmb)
            rpc_blockchain_mmb_catchup(svc->state);
        return true;
    }

    int64_t timing = boot_clock_ms();
    if (!mmb_leaf_store_open(&g_mmb_leaf_store, leaf_path))
        LOG_FAIL("boot", "MMB leaf store open failed at '%s'", leaf_path);
    timing = boot_submark("svc.mmb.prepare.open", timing);
    int tip_h = active_chain_height(&svc->state->chain_active);
    uint64_t target_leaves = tip_h >= 0 ? (uint64_t)tip_h + 1u : 0u;
    if (!catchup_mmb)
        rpc_blockchain_mmb_snapshot(NULL, &target_leaves, NULL);
    (void)boot_reconcile_mmb_leaf_store(&g_mmb_leaf_store,
                                        &svc->state->chain_active,
                                        target_leaves);
    timing = boot_submark("svc.mmb.prepare.reconcile", timing);

    boot_mmb_legacy_finish(tip_h, legacy_loader);
    timing = boot_submark("svc.mmb.prepare.legacy", timing);
    bool complete = boot_mmb_validate_and_bind(&svc->state->chain_active);
    (void)boot_submark("svc.mmb.prepare.validate", timing);
    if (catchup_mmb)
        boot_mmb_finish_catchup(svc->state, complete);
    printf("[FlyClient] MMB leaf store: %llu hashes, proof %s\n",
           (unsigned long long)g_mmb_leaf_store.num_leaves,
           complete ? "available" : "unavailable");
    /* Validation just read every leaf into the mapping. After boot the map is
     * read only by a peer FlyClient challenge (a few pages per proof) and the
     * opt-in snapshot-offer replay, so the ~32 B x leaves it faulted are not
     * held resident between them: the next reader refaults the same bytes. */
    printf("[FlyClient] MMB leaf map residency released: %zu bytes\n",
           mmb_leaf_store_release_residency(&g_mmb_leaf_store));
    return g_mmb_leaf_store.open;
}

bool boot_prepare_mmb_leaf_store(struct boot_svc_ctx *svc,
                                 const char *datadir,
                                 boot_mmb_leaf_loader_fn legacy_loader)
{
    return boot_prepare_mmb_leaf_store_impl(svc, datadir, legacy_loader, false);
}

bool boot_prepare_mmb_leaf_store_and_catchup(
    struct boot_svc_ctx *svc,
    const char *datadir,
    boot_mmb_leaf_loader_fn legacy_loader)
{
    return boot_prepare_mmb_leaf_store_impl(svc, datadir, legacy_loader, true);
}

bool boot_mmr_mmb_should_defer_for_staged_bundle(const char *datadir,
                                                 int64_t coins_count)
{
    if (!datadir || !datadir[0] || coins_count != 0)
        return false; // raw-return-ok:non-fresh-coins-or-missing-datadir
    if (boot_consensus_bundle_marker_exists(datadir))
        return false; // raw-return-ok:already-sovereign
    char *staged = boot_autodetect_consensus_bundle(datadir);
    if (!staged)
        return false; // raw-return-ok:no-staged-bundle
    free(staged);
    return true;
}
