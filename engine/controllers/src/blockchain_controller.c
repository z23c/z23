/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* Blockchain controller — public surface, shared context, MMR/MMB
 * commitment globals, RPC command registration. The route handlers live
 * in the sibling files:
 *
 *   blockchain_controller_blocks.c       — block accessor RPCs
 *   blockchain_controller_chain.c        — chain info + commitments
 *   blockchain_controller_admin.c        — reindex / import
 *
 * See blockchain_controller_internal.h for cross-sibling declarations. */

#include "platform/time_compat.h"
#include "controllers/blockchain_controller.h"
#include "blockchain_controller_compact_blocks.h"
#include "blockchain_controller_internal.h"
#include "chain/chain.h"
#include "chain/mmr.h"
#include "chain/mmb.h"
#include "core/uint256.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "models/database.h"
#include "models/mmb_leaf_store.h"
#include "primitives/block.h"
#include "storage/coins_kv.h"           /* boundary utxo_root read */
#include "storage/progress_store.h"     /* progress_store_db() handle */
#include "util/log_macros.h"
#include "validation/main_state.h"
#include "blockchain_controller_treestate.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

/* ── Shared controller context ──────────────────────────── */

static struct blockchain_context g_blockchain_ctx = {0};

struct blockchain_context *blockchain_ctx(void)
{
    return &g_blockchain_ctx;
}

void rpc_blockchain_set_ballot_catalog_pin(const struct miner_signal_catalog_pin *pin)
{
    g_blockchain_ctx.ballot_catalog_pin = pin;
}

const struct miner_signal_catalog_pin *rpc_blockchain_ballot_catalog_pin(void)
{
    return g_blockchain_ctx.ballot_catalog_pin;
}

void rpc_blockchain_set_state(struct main_state *ms, struct tx_mempool *mp,
                               const char *datadir)
{
    g_blockchain_ctx.main_state = ms;
    g_blockchain_ctx.mempool = mp;
    if (datadir && datadir[0]) {
        (void)snprintf(g_blockchain_ctx.datadir_storage,
                       sizeof(g_blockchain_ctx.datadir_storage), "%s",
                       datadir);
        g_blockchain_ctx.datadir = g_blockchain_ctx.datadir_storage;
    } else {
        g_blockchain_ctx.datadir_storage[0] = '\0';
        g_blockchain_ctx.datadir = NULL;
    }
}

void rpc_blockchain_set_coins_db(struct coins_view_db *cvdb,
                                  struct coins_view_cache *coins_tip)
{
    g_blockchain_ctx.coins_db = cvdb;
    g_blockchain_ctx.coins_tip = coins_tip;
}

void rpc_blockchain_set_node_db(struct node_db *ndb)
{
    g_blockchain_ctx.node_db = ndb;
}

/* ── Global MMR ────────────────────────────────────────── */

static struct mmr g_mmr;
static bool g_mmr_initialized = false;
static pthread_mutex_t g_mmr_lock = PTHREAD_MUTEX_INITIALIZER;

void rpc_blockchain_mmr_append(const uint8_t block_hash[32])
{
    pthread_mutex_lock(&g_mmr_lock);
    if (!g_mmr_initialized) {
        mmr_init(&g_mmr);
        g_mmr_initialized = true;
    }
    mmr_append(&g_mmr, block_hash);
    pthread_mutex_unlock(&g_mmr_lock);
}

bool rpc_blockchain_mmr_snapshot(uint8_t root[32], uint64_t *num_leaves,
                                 uint32_t *num_peaks)
{
    pthread_mutex_lock(&g_mmr_lock);
    bool initialized = g_mmr_initialized;
    if (initialized) {
        if (root)
            mmr_root(&g_mmr, root);
        if (num_leaves)
            *num_leaves = g_mmr.num_leaves;
        if (num_peaks)
            *num_peaks = g_mmr.num_peaks;
    }
    pthread_mutex_unlock(&g_mmr_lock);
    return initialized;
}

void rpc_blockchain_mmr_init_from_state(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return;

    uint8_t buf[MMR_SERIALIZED_MAX];
    size_t len = 0;
    struct mmr loaded;
    bool have_loaded = false;
    if (node_db_state_get(ndb, "mmr_state", buf, sizeof(buf), &len) &&
        len >= 12 && mmr_deserialize(&loaded, buf, len)) {
        have_loaded = true;
    }
    pthread_mutex_lock(&g_mmr_lock);
    if (have_loaded) {
        g_mmr = loaded;
        g_mmr_initialized = true;
    }
    if (!g_mmr_initialized) {
        mmr_init(&g_mmr);
        g_mmr_initialized = true;
    }
    pthread_mutex_unlock(&g_mmr_lock);
}

static void mmr_hash_leaves4(const uint8_t in[4][32], uint8_t out[4][32])
{
    uint8_t pre[4][33];
    const uint8_t *msgs[4];
    size_t lens[4];
    for (size_t i = 0; i < 4; i++) {
        pre[i][0] = MMR_TAG_LEAF;
        memcpy(pre[i] + 1, in[i], 32);
        msgs[i] = pre[i];
        lens[i] = 33;
    }
    sha3_256_x4(msgs, lens, out);
}

static void mmr_hash_internal4(const uint8_t in[8][32], uint8_t out[4][32])
{
    uint8_t pre[4][65];
    const uint8_t *msgs[4];
    size_t lens[4];
    for (size_t i = 0; i < 4; i++) {
        pre[i][0] = MMR_TAG_INTERNAL;
        memcpy(pre[i] + 1, in[i * 2u], 32);
        memcpy(pre[i] + 33, in[i * 2u + 1u], 32);
        msgs[i] = pre[i];
        lens[i] = 65;
    }
    sha3_256_x4(msgs, lens, out);
}

void rpc_blockchain_mmr_append_batch16(struct mmr *m,
                                       const uint8_t block_hashes[16][32])
{
    if (!m || !block_hashes)
        return;
    if ((m->num_leaves & 15u) != 0 || m->num_peaks >= MMR_MAX_PEAKS) {
        for (size_t i = 0; i < 16; i++)
            mmr_append(m, block_hashes[i]);
        return;
    }

    uint8_t l0[16][32];
    for (size_t q = 0; q < 4; q++)
        mmr_hash_leaves4(&block_hashes[q * 4u], &l0[q * 4u]);

    uint8_t l1[8][32];
    mmr_hash_internal4(&l0[0], &l1[0]);
    mmr_hash_internal4(&l0[8], &l1[4]);

    uint8_t l2[4][32];
    mmr_hash_internal4(&l1[0], &l2[0]);

    uint8_t l3_a[32], l3_b[32], h[32];
    mmr_hash_internal(l2[0], l2[1], l3_a);
    mmr_hash_internal(l2[2], l2[3], l3_b);
    mmr_hash_internal(l3_a, l3_b, h);

    /* Identical carry-merge rule to mmr_append(): with num_leaves 16-aligned,
     * the 16-leaf subtree has height 4 and merges with existing peaks of
     * height 4, 5, ... whenever the corresponding bit in (num_leaves+16)>>4
     * rolls over to 0. */
    uint64_t n = (m->num_leaves + 16u) >> 4;
    while ((n & 1u) == 0 && m->num_peaks > 0) {
        uint8_t parent[32];
        mmr_hash_internal(m->peaks[m->num_peaks - 1], h, parent);
        memcpy(h, parent, 32);
        m->num_peaks--;
        n >>= 1;
    }
    memcpy(m->peaks[m->num_peaks], h, 32);
    m->num_peaks++;
    m->num_leaves += 16u;
}

void rpc_blockchain_mmr_catchup(struct main_state *ms)
{
    if (!ms) return;
    pthread_mutex_lock(&g_mmr_lock);
    if (!g_mmr_initialized) {
        pthread_mutex_unlock(&g_mmr_lock);
        return;
    }
    int chain_height = active_chain_height(&ms->chain_active);
    int mmr_height = (int)g_mmr.num_leaves - 1;

    if (mmr_height >= chain_height) {
        pthread_mutex_unlock(&g_mmr_lock);
        return;
    }

    int start = mmr_height + 1;
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    uint8_t batch[16][32];
    size_t n_batch = 0;
    for (int h = start; h <= chain_height; h++) {
        const struct block_index *bi = active_chain_at(&ms->chain_active, h);
        if (!bi || !bi->phashBlock)
            continue;
        if (n_batch == 0 && (g_mmr.num_leaves & 15u) != 0) {
            mmr_append(&g_mmr, bi->phashBlock->data);
            continue;
        }
        memcpy(batch[n_batch++], bi->phashBlock->data, 32);
        if (n_batch == 16) {
            rpc_blockchain_mmr_append_batch16(&g_mmr, batch);
            n_batch = 0;
        }
    }
    for (size_t i = 0; i < n_batch; i++)
        mmr_append(&g_mmr, batch[i]);
    uint64_t leaves = g_mmr.num_leaves;
    pthread_mutex_unlock(&g_mmr_lock);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;
    printf("MMR catchup: %d → %d (%d blocks, %llds, %llu leaves)\n",
           start, chain_height, chain_height - start + 1, (long long)elapsed,
           (unsigned long long)leaves);
}

/* Persist one MMR under `key`. Returns false only when the state write
 * fails; a closed db or an uninitialised MMR is a silent no-op (true). */
static bool mmr_state_save(struct node_db *ndb, struct mmr *m,
                           bool *initialized, pthread_mutex_t *lock,
                           const char *key)
{
    if (!ndb || !ndb->open) return true;
    uint8_t buf[MMR_SERIALIZED_MAX];
    pthread_mutex_lock(lock);
    if (!*initialized) {
        pthread_mutex_unlock(lock);
        return true;
    }
    size_t len = mmr_serialize(m, buf, sizeof(buf));
    pthread_mutex_unlock(lock);
    if (len == 0) return true;
    return node_db_state_set(ndb, key, buf, len);
}

void rpc_blockchain_mmr_save(struct node_db *ndb)
{
    if (!mmr_state_save(ndb, &g_mmr, &g_mmr_initialized, &g_mmr_lock,
                        "mmr_state"))
        LOG_WARN("blockchain", "MMR state save failed");
}

/* ── Global MMB (Merkle Mountain Belt) ────────────────── */

static struct mmb g_mmb;
static bool g_mmb_initialized = false;
static pthread_mutex_t g_mmb_lock = PTHREAD_MUTEX_INITIALIZER;

void rpc_blockchain_mmb_append(const struct mmb_leaf *leaf)
{
    pthread_mutex_lock(&g_mmb_lock);
    if (!g_mmb_initialized) {
        mmb_init(&g_mmb);
        g_mmb_initialized = true;
    }
    mmb_append(&g_mmb, leaf);
    pthread_mutex_unlock(&g_mmb_lock);
}

bool rpc_blockchain_mmb_snapshot(uint8_t root[32], uint64_t *num_leaves,
                                 uint32_t *num_mountains)
{
    pthread_mutex_lock(&g_mmb_lock);
    bool initialized = g_mmb_initialized;
    if (initialized) {
        if (root)
            mmb_root(&g_mmb, root);
        if (num_leaves)
            *num_leaves = g_mmb.num_leaves;
        if (num_mountains)
            *num_mountains = g_mmb.num_mountains;
    }
    pthread_mutex_unlock(&g_mmb_lock);
    return initialized;
}

void rpc_blockchain_mmb_init_from_state(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return;

    uint8_t buf[MMB_SERIALIZED_MAX];
    size_t len = 0;
    struct mmb loaded;
    bool have_loaded = false;
    if (node_db_state_get(ndb, "mmb_state", buf, sizeof(buf), &len) &&
        len >= 13 && mmb_deserialize(&loaded, buf, len)) {
        have_loaded = true;
    }
    pthread_mutex_lock(&g_mmb_lock);
    if (have_loaded) {
        g_mmb = loaded;
        g_mmb_initialized = true;
    }
    if (!g_mmb_initialized) {
        mmb_init(&g_mmb);
        g_mmb_initialized = true;
    }
    printf("MMB: loaded %llu leaves, %u peaks\n",
           (unsigned long long)g_mmb.num_leaves, g_mmb.num_mountains);
    pthread_mutex_unlock(&g_mmb_lock);
}

static void mmb_catchup_flush_batch(struct mmb *m,
                                    const struct mmb_leaf batch[4],
                                    size_t n_batch)
{
    if (n_batch == 4) {
        uint8_t hashes[4][32];
        mmb_hash_leaves_x4(batch, hashes);
        for (size_t i = 0; i < 4; i++)
            mmb_append_hash(m, hashes[i]);
        return;
    }
    for (size_t i = 0; i < n_batch; i++)
        mmb_append(m, &batch[i]);
}

void rpc_blockchain_mmb_catchup(struct main_state *ms)
{
    if (!ms) return;
    pthread_mutex_lock(&g_mmb_lock);
    if (!g_mmb_initialized) {
        pthread_mutex_unlock(&g_mmb_lock);
        return;
    }
    int chain_height = active_chain_height(&ms->chain_active);
    int mmb_height = (int)g_mmb.num_leaves - 1;

    if (mmb_height >= chain_height) {
        pthread_mutex_unlock(&g_mmb_lock);
        return;
    }

    int start = mmb_height + 1;
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    struct coins_kv_boundary_roots roots = {0};
    sqlite3 *pdb = progress_store_db();
    bool roots_loaded = pdb && coins_kv_boundary_roots_load_all(pdb, &roots);

    struct mmb_leaf batch[4];
    size_t n_batch = 0;
    for (int h = start; h <= chain_height; h++) {
        const struct block_index *bi = active_chain_at(&ms->chain_active, h);
        if (!bi || !bi->phashBlock)
            continue;
        /* At a 100-block boundary, read the utxo_root the live connect path
         * recorded so the catch-up leaf hash is byte-identical to it. A
         * missing entry falls back to the zero sentinel — that height's leaf
         * is then the pre-keystone hash until a forward pass stamps it. */
        uint8_t utxo_root[32] = {0};
        if (roots_loaded && bi->nHeight > 0 &&
            bi->nHeight % MMR_COMMITMENT_INTERVAL == 0) {
            if (!coins_kv_boundary_roots_find(&roots, bi->nHeight, utxo_root))
                memset(utxo_root, 0, 32);
        }
        mmb_leaf_from_block(&batch[n_batch],
            bi->phashBlock->data,
            bi->nHeight, bi->nTime, bi->nBits,
            bi->hashFinalSaplingRoot.data,
            (const uint8_t *)bi->nChainWork.pn,
            utxo_root);
        n_batch++;
        if (n_batch == 4) {
            mmb_catchup_flush_batch(&g_mmb, batch, n_batch);
            n_batch = 0;
        }
    }
    if (n_batch > 0)
        mmb_catchup_flush_batch(&g_mmb, batch, n_batch);
    coins_kv_boundary_roots_free(&roots);
    uint32_t mountains = g_mmb.num_mountains;
    pthread_mutex_unlock(&g_mmb_lock);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;
    printf("MMB catchup: %d → %d (%d blocks, %llds, %u peaks)\n",
           start, chain_height, chain_height - start + 1,
           (long long)elapsed, mountains);
}

void rpc_blockchain_mmb_catchup_from_hashes(struct main_state *ms,
                                            const uint8_t (*hashes)[32],
                                            uint64_t num_hashes)
{
    if (!ms) return;
    pthread_mutex_lock(&g_mmb_lock);
    if (!g_mmb_initialized) {
        pthread_mutex_unlock(&g_mmb_lock);
        return;
    }
    int chain_height = active_chain_height(&ms->chain_active);
    int mmb_height = (int)g_mmb.num_leaves - 1;
    if (mmb_height >= chain_height) {
        pthread_mutex_unlock(&g_mmb_lock);
        return;
    }
    if (!hashes || chain_height < 0 ||
        num_hashes < (uint64_t)chain_height + 1u) {
        pthread_mutex_unlock(&g_mmb_lock);
        rpc_blockchain_mmb_catchup(ms);
        return;
    }
    int start = mmb_height + 1;
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    for (int h = start; h <= chain_height; h++) {
        const struct block_index *bi = active_chain_at(&ms->chain_active, h);
        if (!bi || !bi->phashBlock)
            continue;
        mmb_append_hash(&g_mmb, hashes[h]);
    }
    uint32_t mountains = g_mmb.num_mountains;
    pthread_mutex_unlock(&g_mmb_lock);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;
    printf("MMB catchup (verified leaf store): %d -> %d (%d blocks, %llds, %u peaks)\n",
           start, chain_height, chain_height - start + 1,
           (long long)elapsed, mountains);
}

#ifdef ZCL_TESTING
void rpc_blockchain_mmb_reset_for_test(void)
{
    pthread_mutex_lock(&g_mmb_lock);
    mmb_init(&g_mmb);
    g_mmb_initialized = true;
    pthread_mutex_unlock(&g_mmb_lock);
}
#endif

void rpc_blockchain_mmb_save(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return;
    uint8_t buf[MMB_SERIALIZED_MAX];
    pthread_mutex_lock(&g_mmb_lock);
    if (!g_mmb_initialized) {
        pthread_mutex_unlock(&g_mmb_lock);
        return;
    }
    size_t len = mmb_serialize(&g_mmb, buf, sizeof(buf));
    pthread_mutex_unlock(&g_mmb_lock);
    if (len == 0) return;
    if (!node_db_state_set(ndb, "mmb_state", buf, len))
        LOG_WARN("blockchain", "MMB state save failed");
}

/* ── Auxiliary commitment MMR (advisory UTXO evidence) ───────── */

static struct mmr g_commitment_mmr;
static bool g_commitment_mmr_initialized = false;
static pthread_mutex_t g_commitment_mmr_lock = PTHREAD_MUTEX_INITIALIZER;

bool rpc_blockchain_commitment_mmr_snapshot(uint8_t root[32],
                                            uint64_t *num_leaves,
                                            uint32_t *num_peaks)
{
    pthread_mutex_lock(&g_commitment_mmr_lock);
    if (!g_commitment_mmr_initialized) {
        mmr_init(&g_commitment_mmr);
        g_commitment_mmr_initialized = true;
    }
    if (root)
        mmr_root(&g_commitment_mmr, root);
    if (num_leaves)
        *num_leaves = g_commitment_mmr.num_leaves;
    if (num_peaks)
        *num_peaks = g_commitment_mmr.num_peaks;
    pthread_mutex_unlock(&g_commitment_mmr_lock);
    return true;
}

void rpc_blockchain_commitment_mmr_init_from_state(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return;

    uint8_t buf[MMR_SERIALIZED_MAX];
    size_t len = 0;
    struct mmr loaded;
    bool have_loaded = false;
    if (node_db_state_get(ndb, "commitment_mmr_state", buf, sizeof(buf),
                          &len)) {
        if (len >= 12 && mmr_deserialize(&loaded, buf, len)) {
            have_loaded = true;
        }
    }
    pthread_mutex_lock(&g_commitment_mmr_lock);
    if (have_loaded) {
        g_commitment_mmr = loaded;
        g_commitment_mmr_initialized = true;
        printf("Commitment MMR loaded: %llu leaves\n",
               (unsigned long long)g_commitment_mmr.num_leaves);
    }
    if (!g_commitment_mmr_initialized) {
        mmr_init(&g_commitment_mmr);
        g_commitment_mmr_initialized = true;
    }
    pthread_mutex_unlock(&g_commitment_mmr_lock);
}

void rpc_blockchain_commitment_mmr_save(struct node_db *ndb)
{
    if (!mmr_state_save(ndb, &g_commitment_mmr, &g_commitment_mmr_initialized,
                        &g_commitment_mmr_lock, "commitment_mmr_state"))
        LOG_WARN("blockchain", "commitment MMR state save failed");
}

void rpc_blockchain_maybe_commit(int32_t height,
                                  const uint8_t block_hash[32],
                                  const uint8_t xor_accumulator[32],
                                  uint64_t utxo_count)
{
    if (height <= 0 || height % MMR_COMMITMENT_INTERVAL != 0)
        return;

    /* Skip commitment during deferred proof validation IBD — the MMR will be built
     * from scratch once we pass deferred proof validation height. */
    extern _Atomic int g_deferred_proof_validation_below_height;
    if (g_deferred_proof_validation_below_height >= 0 && height <= g_deferred_proof_validation_below_height)
        return;

    /* Use the incremental XOR accumulator (O(1)) instead of the O(N)
     * SHA3 full-table scan that was killing sync performance. */
    struct mmr_commitment c = { .height = height };
    memcpy(c.block_hash, block_hash, 32);
    memcpy(c.utxo_root, xor_accumulator, 32);
    memset(c.data_root, 0, 32);

    pthread_mutex_lock(&g_commitment_mmr_lock);
    if (!g_commitment_mmr_initialized) {
        mmr_init(&g_commitment_mmr);
        g_commitment_mmr_initialized = true;
    }
    mmr_append_commitment(&g_commitment_mmr, &c);

    if (height % 10000 == 0) {
        uint8_t root[32];
        mmr_root(&g_commitment_mmr, root);
        printf("MMR commitment: h=%d utxos=%llu root=",
               height, (unsigned long long)utxo_count);
        for (int i = 0; i < 8; i++) printf("%02x", root[i]);
        printf("... (%u leaves)\n",
               (unsigned)g_commitment_mmr.num_leaves);
    }
    pthread_mutex_unlock(&g_commitment_mmr_lock);
}

/* ── SHA3 UTXO commitment RPC ──────────────────────────── */

/* ── RPC command registration ─────────────────────────── */

void register_blockchain_rpc_commands(struct rpc_table *t)
{
    struct rpc_command cmds[] = {
        { "blockchain", "getballotcatalog", rpc_getballotcatalog, true },
        { "blockchain", "getballotstatus",  rpc_getballotstatus,  true },
        { "blockchain", "getblockcount",     rpc_getblockcount,     true },
        { "blockchain", "getbestblockhash",  rpc_getbestblockhash,  true },
        { "blockchain", "getchaintip",       rpc_getchaintip,       true },
        { "blockchain", "getdifficulty",     rpc_getdifficulty,     true },
        { "blockchain", "getblockhash",      rpc_getblockhash,      true },
        { "blockchain", "getblockheader",    rpc_getblockheader,    true },
        { "blockchain", "getblock",          rpc_getblock,          true },
        { "blockchain", "getcompactblocks",  rpc_getcompactblocks,  true },
        { "blockchain", "getblockchaininfo", rpc_getblockchaininfo, true },
        { "blockchain", "getmempoolinfo",    rpc_getmempoolinfo,    true },
        { "blockchain", "getrawmempool",     rpc_getrawmempool,     true },
        { "blockchain", "getnodepace",       rpc_getnodepace,       true },
        { "blockchain", "getmempoolfeestats", rpc_getmempoolfeestats, true },
        { "blockchain", "gettxoutsetinfo",      rpc_gettxoutsetinfo,      true },
        { "blockchain", "getsupplyinfo",        rpc_getsupplyinfo,        true },
        { "blockchain", "getstatefingerprint",  rpc_getstatefingerprint,  true },
        { "blockchain", "dumputxoset",          rpc_dumputxoset,          true },
        { "blockchain", "auditsupplyblocks",    rpc_auditsupplyblocks,    true },
        /* HODL wave commands in hodl_controller.c */
        { "blockchain", "reindexchainstate",    rpc_reindexchainstate,     false },
        { "blockchain", "importchainstate",     rpc_importchainstate,       false },
        { "blockchain", "invalidateblock",      rpc_invalidateblock,       false },
        { "blockchain", "reconsiderblock",      rpc_reconsiderblock,       false },
        { "blockchain", "getutxocommitment",   rpc_getutxocommitment,     true },
        { "blockchain", "getutxoaudit",        rpc_getutxoaudit,          true },
        { "blockchain", "getmmrroot",          rpc_getmmrroot,            true },
        { "blockchain", "getcommitmentmmr",   rpc_getcommitmentmmr,     true },
        { "blockchain", "auditchain",          rpc_auditchain,            true },
        { "blockchain", "verifycheckpoint",    rpc_verifycheckpoint,      true },
        { "blockchain", "getdataintegrity",    rpc_getdataintegrity,      true },
        { "blockchain", "rebuildsaplingtree", rpc_rebuildsaplingtree,    false },
        { "blockchain", "z_gettreestate",     rpc_z_gettreestate,        true },
        /* Long-poll waitfor* (additive, read-only; ok_safe_mode=true) */
        { "blockchain", "waitforheight",       rpc_waitforheight,         true },
        { "blockchain", "waitforhalt",         rpc_waitforhalt,           true },
        { "blockchain", "waitforblocker",      rpc_waitforblocker,        true },
    };

    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        rpc_table_must_append(t, &cmds[i]);
}
