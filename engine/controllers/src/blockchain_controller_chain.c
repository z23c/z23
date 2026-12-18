/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* Chain-state RPCs: getblockchaininfo, getmempoolinfo, gettxoutsetinfo,
 * UTXO commitments + audit, MMR/MMB roots, data integrity, checkpoint
 * verification, sapling-tree rebuild and chain audit. See
 * blockchain_controller_internal.h for shared declarations. */

#include "platform/time_compat.h"
#include "controllers/blockchain_controller.h"
#include "blockchain_controller_internal.h"
#include "controllers/network_controller.h"
#include "controllers/node_binary_identity_json.h"
#include "controllers/strong_params.h"
#include "controllers/sync_controller.h"
#include "views/format_helpers.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/checkpoints.h"
#include "chain/pow.h"
#include "consensus/upgrades.h"
#include "consensus/params.h"
#include "chain/mmr.h"
#include "chain/mmb.h"
#include "coins/coins.h"
#include "coins/utxo_commitment.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "encoding/utilstrencodings.h"
#include "event/event.h"
#include "jobs/node_pace.h"
#include "jobs/reducer_frontier.h"
#include "jobs/utxo_apply_ironwood.h"
#include "json/json.h"
#include "net/connman.h"
#include "primitives/block.h"
#include "sapling/incremental_merkle_tree.h"
#include "services/supply_accounting.h"
#include "services/utxo_audit_service.h"
#include "storage/anchor_kv.h"
#include "storage/body_history.h"
#include "storage/block_index_db.h"
#include "storage/coins_kv.h"
#include "storage/progress_store.h"
#include "storage/shielded_pool_kv.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/chainstate.h"
#include "validation/main_logic.h"
#include "validation/main_state.h"
#include "validation/txmempool.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* Push the IBD-shaped fields for an unresolved provable tip; returns the
 * best header height reported. */
static int gbci_push_unresolved_tip(struct json_value *result,
                                    const struct block_index *bh, int32_t hstar)
{
    int hdr_h = bh ? bh->nHeight : 0;
    json_push_kv_int(result, "blocks", hstar > 0 ? hstar : 0);
    json_push_kv_int(result, "headers", hdr_h);
    json_push_kv_int(result, "best_header_height", hdr_h);
    json_push_kv_bool(result, "initialblockdownload", true);
    return hdr_h;
}

/* Push bestblockhash, tiptime, mediantime, difficulty and chainwork for the tip. */
static void gbci_push_tip_identity(struct json_value *result,
                                   struct block_index *tip)
{
    if (tip && tip->phashBlock) {
        char hex[65];
        uint256_get_hex(tip->phashBlock, hex);
        json_push_kv_str(result, "bestblockhash", hex);
    }

    /* Median-time-past at tip — zclassicd parity for BIP113 / mempool
     * timestamp checks. */
    if (tip) {
        json_push_kv_int(result, "tiptime", tip->nTime);
        json_push_kv_int(result, "mediantime",
                         block_index_get_median_time_past(tip));
    }

    json_push_kv_real(result, "difficulty", difficulty_from_index(tip));

    /* Cumulative PoW at tip, big-endian hex (zclassicd format). */
    if (tip) {
        char work_hex[65];
        arith_uint256_get_hex(&tip->nChainWork, work_hex);
        json_push_kv_str(result, "chainwork", work_hex);
    }
}

static double gbci_verification_progress(const struct chain_params *cp,
                                         struct block_index *tip)
{
    double progress = 1.0;
    if (tip) {
        progress = checkpoints_guess_verification_progress(
            &cp->checkpointData, tip, true);
        if (progress <= 0.0 || progress > 1.0) {
            /* Fallback: ratio against best peer height. Catches the
             * fresh-IBD window where the checkpoint projection isn't
             * meaningful yet. */
            struct connman *cm = rpc_net_get_connman();
            int max_peer_h = cm ? connman_max_peer_height(cm) : 0;
            int our_h = tip->nHeight;
            progress = (max_peer_h > 0 && our_h < max_peer_h)
                ? (double)our_h / (double)max_peer_h
                : 1.0;
        }
    }
    return progress;
}

static void gbci_push_value_pools(struct json_value *result,
                                  const struct block_index *tip)
{
    if (tip) {
        struct json_value pools = {0};
        json_set_array(&pools);
        const struct {
            const char *id;
            bool        monitored;
            int64_t     zat;
        } pool_defs[] = {
            { "sprout",  tip->has_chain_sprout_value,
              tip->has_chain_sprout_value  ? tip->nChainSproutValue  : 0 },
            { "sapling", tip->has_chain_sapling_value,
              tip->has_chain_sapling_value ? tip->nChainSaplingValue : 0 },
        };
        for (size_t i = 0; i < sizeof(pool_defs)/sizeof(pool_defs[0]); i++) {
            struct json_value pool = {0};
            json_set_object(&pool);
            json_push_kv_str(&pool, "id", pool_defs[i].id);
            json_push_kv_bool(&pool, "monitored", pool_defs[i].monitored);
            if (pool_defs[i].monitored) {
                json_push_kv_fixed8(&pool, "chainValue", pool_defs[i].zat);
                json_push_kv_int(&pool, "chainValueZat", pool_defs[i].zat);
            }
            json_push_back(&pools, &pool);
            json_free(&pool);
        }
        json_push_kv(result, "valuePools", &pools);
        json_free(&pools);
    }
}

static void gbci_push_upgrades(struct json_value *result,
                               const struct chain_params *cp, int tip_height)
{
    struct json_value upgrades = {0};
    json_set_object(&upgrades);
    for (int idx = UPGRADE_OVERWINTER; idx < MAX_NETWORK_UPGRADES; idx++) {
        int activation = cp->consensus.vUpgrades[idx].nActivationHeight;
        if (activation == NETWORK_UPGRADE_NO_ACTIVATION)
            continue;
        const struct nu_info *info = &NetworkUpgradeInfo[idx];
        char key[48];
        snprintf(key, sizeof(key), "%08x", info->nBranchId);
        if (json_get(&upgrades, key) != NULL) {
            /* Branch id already present — append the upgrade name to keep
             * the JSON map key unique. */
            snprintf(key, sizeof(key), "%08x-%s", info->nBranchId,
                     info->strName ? info->strName : "?");
        }
        const char *status =
            tip_height >= activation ? "active" :
            (activation == NETWORK_UPGRADE_NO_ACTIVATION ? "disabled" :
             "pending");
        struct json_value upg = {0};
        json_set_object(&upg);
        json_push_kv_str(&upg, "name", info->strName ? info->strName : "?");
        json_push_kv_int(&upg, "activationheight", activation);
        json_push_kv_str(&upg, "status", status);
        json_push_kv_str(&upg, "info", info->strInfo ? info->strInfo : "");
        json_push_kv(&upgrades, key, &upg);
        json_free(&upg);
    }
    json_push_kv(result, "upgrades", &upgrades);
    json_free(&upgrades);
}

/* initialblockdownload needs cs_main until the node latches at-tip, and
 * cs_main can be held across a stalled node.db call. Try-enter with a short
 * bound; if busy, OMIT the field and name it in "unavailable" (an array
 * present only when something is unavailable) instead of guessing a value. */
static void gbci_push_ibd(struct json_value *result, struct main_state *ms)
{
    for (int i = 0; i < 5; i++) {
        if (zcl_mutex_trylock(&ms->cs_main)) {
            bool ibd = is_initial_block_download(ms);
            zcl_mutex_unlock(&ms->cs_main);
            json_push_kv_bool(result, "initialblockdownload", ibd);
            return;
        }
        platform_sleep_ms(10);
    }
    struct json_value unavail = {0};
    struct json_value name = {0};
    json_set_array(&unavail);
    json_set_str(&name, "initialblockdownload");
    json_push_back(&unavail, &name);
    json_free(&name);
    json_push_kv(result, "unavailable", &unavail);
    json_free(&unavail);
}

static void gbci_push_ironwood_application(struct json_value *result,
                                           const struct chain_params *params)
{
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    if (!profile) return;
    enum utxo_ironwood_profile_route route = utxo_ironwood_profile_route(
        profile, chain_research_profile_get(profile->id), params);
    json_push_kv_str(result, "ironwood_block_application",
                     route == UTXO_IRONWOOD_PROFILE_REHEARSAL ? "rehearsal" : "held");
}
bool rpc_getblockchaininfo(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result, "getblockchaininfo\nReturns blockchain state info.");
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getblockchaininfo: main_state not initialized");
    }

    const struct chain_params *cp = chain_params_get();

    json_set_object(result);
    json_push_kv_str(result, "chain", cp->strNetworkID);
    gbci_push_ironwood_application(result, cp);

    /* Report the PROVABLE tip (H*), not the sync-window/lookahead active tip:
     * an external getblockchaininfo must never name a height we cannot prove or
     * that rewinds under a reorg. Mirror getblockcount (which already serves
     * reducer_frontier_provable_tip_cached) — and resolve the WHOLE reported
     * best block AT H* so every tip-derived field below (bestblockhash,
     * tiptime, mediantime, difficulty, chainwork, valuePools, upgrade status) stays
     * internally consistent with the reported "blocks" rather than a higher
     * active tip leaking through mid-fold / post-reorg.
     *
     * `tip` is resolved by-height via active_chain_at(H*): equals the active
     * tip at steady state, LOWER mid-fold / after a reorg. If the H* slot is
     * unresolved, fail closed: the active/lookahead tip is not an acceptable
     * substitute for public chain identity. */
    int32_t hstar = reducer_frontier_provable_tip_cached();
    struct block_index *tip = active_chain_at(&ctx->main_state->chain_active,
                                              (int)hstar);
    if (!tip) {
        /* No provable tip slot resolved yet (fresh / pre-resolve datadir, or
         * mid-fold before the H* block is in the active window). Return a VALID
         * IBD-shaped object instead of overwriting the result with a bare
         * "No provable tip" string — an external getblockchaininfo must always
         * be parseable JSON. blocks = the honest provable height (>=0), headers
         * = the best header height we know, initialblockdownload = true.
         * Omit bestblockhash until the provable tip identity is resolved. */
        int hdr_h = gbci_push_unresolved_tip(
            result, ctx->main_state->pindex_best_header, hstar);
        LOG_WARN("blockchain",
                 "getblockchaininfo: provable tip hstar=%d unresolved — "
                 "returning IBD object (blocks=%d headers=%d)",
                 hstar, hstar > 0 ? hstar : 0, hdr_h);
        return true;
    }
    json_push_kv_int(result, "blocks", tip ? tip->nHeight : 0);
    struct block_index *best_hdr = ctx->main_state->pindex_best_header;
    /* Emit headers=0 when best_header isn't known yet, rather than
     * falling back to tip — that masks the "headers haven't been
     * downloaded yet" condition. Matches zclassicd which emits 0. */
    int header_height = best_hdr ? best_hdr->nHeight : 0;
    json_push_kv_int(result, "headers", header_height);
    json_push_kv_int(result, "best_header_height", header_height);
    gbci_push_ibd(result, ctx->main_state);

    gbci_push_tip_identity(result, tip);

    /* verificationprogress: fraction of expected validation work done,
     * matching zclassicd semantics (chain_tx history vs checkpoint
     * baseline projection). Falls back to peer-height ratio only when
     * the checkpoint data is unavailable. */
    json_push_kv_real(result, "verificationprogress",
                      gbci_verification_progress(cp, tip));

    /* valuePools — sprout + sapling pool balances. Match zclassicd
     * format: each pool is an object with id / monitored / chainValue
     * (ZCL) / chainValueZat.
     *
     * Source: tip->nChainSaplingValue + tip->nChainSproutValue. These
     * are the cumulative ZIP-209 turnstile values maintained by
     * connect_block.c lines 172-209 — boost::optional semantics, only
     * valid when has_chain_*_value is true (i.e., every ancestor's
     * per-block value was known at connect time).
     *
     * Read the pool values from the chain_index field (populated by
     * connect_block whenever the value is known), never from
     * SUM(blocks.sapling_value): the lean catchup path (sync_block_lean
     * in sync_controller_catchup.c) writes sapling_value=0 per block, so
     * a SUM under-reports the pool balance on any datadir whose history
     * came through catchup rather than the consensus connect_block path. */
    gbci_push_value_pools(result, tip);

    /* Upgrades — one entry per network-upgrade slot whose activation
     * height is set (skipping BASE_SPROUT, which is always-active and
     * doesn't appear in zclassicd's output, and UPGRADE_TESTDUMMY,
     * which has no real activation height on mainnet). Matches
     * zclassicd format: keyed by branch-id hex string, each value
     * carries name + activationheight + status + info.
     *
     * Two ZClassic upgrades (DIFFADJ/"Bubbly" and BUTTERCUP/"Buttercup")
     * intentionally share branch id 0x930b540d. Keying solely on the
     * branch id would emit "930b540d" twice, which a strict JSON parser
     * dedups (silently dropping one entry). Keep the bare branch-id key
     * for the first occurrence (zclassicd parity for the common case)
     * and disambiguate any colliding key with the upgrade name so every
     * map key is unique. The shared branch id is a consensus value and
     * is unchanged. */
    gbci_push_upgrades(result, cp, tip ? tip->nHeight : 0);

    return true;
}

static size_t mempool_count_expired(struct tx_mempool *pool,
                                    struct main_state *ms)
{
    if (!pool || !ms)
        return 0;
    int tip_height = active_chain_height(&ms->chain_active);
    if (tip_height <= 0)
        return 0;
    struct transaction *txs = NULL;
    size_t ntxs = 0;
    if (!tx_mempool_snapshot_txs(pool, &txs, &ntxs) || !txs)
        return 0;
    size_t expired = 0;
    for (size_t i = 0; i < ntxs; i++) {
        if (txs[i].expiry_height != 0 && !transaction_is_coinbase(&txs[i]) &&
            (uint32_t)tip_height >= txs[i].expiry_height)
            expired++;
        transaction_free(&txs[i]);
    }
    free(txs);
    return expired;
}

bool rpc_getmempoolinfo(const struct json_value *params, bool help,
                                struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    struct tx_mempool_stats stats = {0};
    (void)params;
    RPC_HELP(help, result, "getmempoolinfo\nReturns mempool state.");

    json_set_object(result);
    tx_mempool_stats_snapshot(ctx->mempool, &stats);
    size_t expired = mempool_count_expired(ctx->mempool, ctx->main_state);
    json_push_kv_int(result, "size", (int64_t)stats.size);
    json_push_kv_int(result, "bytes", (int64_t)stats.bytes);
    json_push_kv_int(result, "expired", (int64_t)expired);
    json_push_kv_int(result, "added_total", (int64_t)stats.added_total);
    json_push_kv_int(result, "removed_direct_total",
                     (int64_t)stats.removed_direct_total);
    json_push_kv_int(result, "removed_for_block_total",
                     (int64_t)stats.removed_for_block_total);
    json_push_kv_int(result, "removed_for_branch_total",
                     (int64_t)stats.removed_for_branch_total);
    json_push_kv_int(result, "cleared_total", (int64_t)stats.cleared_total);
    return true;
}

bool rpc_getnodepace(const struct json_value *params, bool help,
                     struct json_value *result)
{
    (void)params;
    RPC_HELP(help, result,
        "getnodepace\nReturns the node pace (normal, gentle or pause) and "
        "body_history: the below-tip body backfill policy and coverage.");

    json_set_object(result);
    json_push_kv_str(result, "pace", node_pace_name(node_pace_get()));
    struct json_value history;
    json_init(&history);
    if (body_history_status_json(&history))
        json_push_kv(result, "body_history", &history);
    json_free(&history);
    return true;
}

bool rpc_getrawmempool(const struct json_value *params, bool help,
                       struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getrawmempool\nReturns all transaction ids in the mempool.");

    json_set_array(result);
    if (!ctx->mempool)
        return true;

    size_t capacity = tx_mempool_size(ctx->mempool);
    if (capacity == 0)
        return true;
    if (capacity > SIZE_MAX / sizeof(struct uint256))
        LOG_FAIL("blockchain", "getrawmempool: entry count overflow");

    struct uint256 *hashes = zcl_malloc(
        capacity * sizeof(*hashes), "getrawmempool_hashes");
    if (!hashes)
        LOG_FAIL("blockchain", "getrawmempool: hash snapshot allocation failed");

    size_t count = 0;
    tx_mempool_query_hashes(ctx->mempool, hashes, capacity, &count);
    for (size_t i = 0; i < count; i++) {
        char hash_hex[65];
        struct json_value item = {0};
        uint256_get_hex(&hashes[i], hash_hex);
        json_set_str(&item, hash_hex);
        bool pushed = json_push_back(result, &item);
        json_free(&item);
        if (!pushed) {
            free(hashes);
            LOG_FAIL("blockchain", "getrawmempool: result append failed");
        }
    }
    free(hashes);
    return true;
}

/* getmempoolfeestats: fee-rate (zat/byte) + age histogram across mempool
 * entries. Power-user signal for transaction construction (what fee will
 * get my tx confirmed?) and for diagnosing congestion. Single snapshot
 * under the mempool mutex. */
bool rpc_getmempoolfeestats(const struct json_value *params, bool help,
                             struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getmempoolfeestats\n"
        "\nReturns fee-rate (zat/byte) and age histograms for the current\n"
        "mempool. Buckets are fixed.\n"
        "\nResult:\n"
        "  { size, bytes, fee_buckets:[{rate_zat_per_byte_ge,count,bytes,...}],\n"
        "    age_buckets:[{name,max_age_seconds,count,bytes}] }");

    json_set_object(result);
    if (!ctx->mempool) {
        json_push_kv_int(result, "size",  0);
        json_push_kv_int(result, "bytes", 0);
        return true;
    }

    /* Fee buckets: lower-bound zat/byte. Upper-open at the top. */
    static const int64_t fee_lower[] = { 0, 1, 2, 5, 10, 50, 100, 500 };
    enum { N_FEE = sizeof(fee_lower) / sizeof(fee_lower[0]) };
    int64_t fee_count[N_FEE] = {0};
    int64_t fee_bytes[N_FEE] = {0};

    /* Age buckets: upper-bound seconds. Last bucket is open. */
    static const struct { const char *name; int64_t max_age; }
        age_buckets[] = {
            { "lt_1m",     60 },
            { "lt_5m",    300 },
            { "lt_30m",  1800 },
            { "lt_2h",   7200 },
            { "ge_2h",     -1 },
        };
    enum { N_AGE = sizeof(age_buckets) / sizeof(age_buckets[0]) };
    int64_t age_count[N_AGE] = {0};
    int64_t age_bytes[N_AGE] = {0};

    int64_t now = (int64_t)platform_time_wall_time_t();
    int64_t total_count = 0, total_bytes = 0;

    zcl_mutex_lock(&ctx->mempool->cs);
    for (size_t i = 0; i < ctx->mempool->num_entries; i++) {
        const struct mempool_entry *e = &ctx->mempool->entries[i];
        size_t sz = e->tx_size ? e->tx_size : 1;
        int64_t rate = e->fee / (int64_t)sz;  // zat/byte, integer floor
        int fb = 0;
        for (int j = N_FEE - 1; j >= 0; j--) {
            if (rate >= fee_lower[j]) { fb = j; break; }
        }
        fee_count[fb]++;
        fee_bytes[fb] += (int64_t)sz;

        int64_t age = now - e->time;
        int ab = N_AGE - 1;
        for (int j = 0; j < N_AGE - 1; j++) {
            if (age < age_buckets[j].max_age) { ab = j; break; }
        }
        age_count[ab]++;
        age_bytes[ab] += (int64_t)sz;

        total_count++;
        total_bytes += (int64_t)sz;
    }
    zcl_mutex_unlock(&ctx->mempool->cs);

    json_push_kv_int(result, "size",  total_count);
    json_push_kv_int(result, "bytes", total_bytes);

    struct json_value fees = {0};
    json_set_array(&fees);
    for (int i = 0; i < N_FEE; i++) {
        struct json_value row = {0};
        json_set_object(&row);
        json_push_kv_int(&row, "rate_zat_per_byte_ge", fee_lower[i]);
        json_push_kv_int(&row, "count", fee_count[i]);
        json_push_kv_int(&row, "bytes", fee_bytes[i]);
        json_push_back(&fees, &row);
        json_free(&row);
    }
    json_push_kv(result, "fee_buckets", &fees);
    json_free(&fees);

    struct json_value ages = {0};
    json_set_array(&ages);
    for (int i = 0; i < N_AGE; i++) {
        struct json_value row = {0};
        json_set_object(&row);
        json_push_kv_str(&row, "name", age_buckets[i].name);
        json_push_kv_int(&row, "max_age_seconds", age_buckets[i].max_age);
        json_push_kv_int(&row, "count", age_count[i]);
        json_push_kv_int(&row, "bytes", age_bytes[i]);
        json_push_back(&ages, &row);
        json_free(&row);
    }
    json_push_kv(result, "age_buckets", &ages);
    json_free(&ages);

    return true;
}

/* gettxoutsetinfo: UTXO set statistics matching legacy node output. */
bool rpc_gettxoutsetinfo(const struct json_value *params, bool help,
                                 struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "gettxoutsetinfo\n"
        "\nReturns statistics about the UTXO set.\n");

    sqlite3 *cdb = progress_store_db();
    if (!cdb) {
        json_set_str(result, "coins store not available");
        LOG_FAIL("blockchain", "gettxoutsetinfo: coins store not available");
    }
    if (!ctx->main_state || !active_chain_tip(&ctx->main_state->chain_active)) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "gettxoutsetinfo: chain not loaded or no tip");
    }

    int tip_height = active_chain_height(&ctx->main_state->chain_active);
    struct block_index *tip = active_chain_tip(&ctx->main_state->chain_active);
    uint8_t coins_best_hash[32] = {0};
    bool coins_best_hash_found = false;
    int32_t coins_best_height = -1;
    if (reducer_frontier_derive_coins_best_now(&coins_best_height,
                                               coins_best_hash,
                                               &coins_best_hash_found) &&
        coins_best_height >= 0) {
        tip_height = coins_best_height;
        tip = active_chain_at(&ctx->main_state->chain_active,
                              (int)coins_best_height);
    }

    int64_t total_amount = 0;
    int64_t num_txs = 0;
    int64_t num_txouts = 0;

    /* UTXO set statistics from the authoritative atomic coins set. */
    if (!coins_kv_setinfo(cdb, &num_txs, &num_txouts, &total_amount)) {
        json_set_str(result, "coins setinfo failed");
        LOG_FAIL("blockchain", "gettxoutsetinfo: coins setinfo failed");
    }

    json_set_object(result);
    json_push_kv_int(result, "height", tip_height);
    if (coins_best_hash_found) {
        struct uint256 h;
        memcpy(h.data, coins_best_hash, 32);
        char hex[65];
        uint256_get_hex(&h, hex);
        json_push_kv_str(result, "bestblock", hex);
    } else if (tip && tip->phashBlock) {
        char hex[65];
        uint256_get_hex(tip->phashBlock, hex);
        json_push_kv_str(result, "bestblock", hex);
    }
    json_push_kv_int(result, "transactions", num_txs);
    json_push_kv_int(result, "txouts", num_txouts);

    char amt[32];
    snprintf(amt, sizeof(amt), "%lld.%08lld",
             (long long)(total_amount / ZATOSHI_PER_ZCL),
             (long long)(total_amount % ZATOSHI_PER_ZCL));
    json_push_kv_str(result, "total_amount", amt);

    return true;
}

static void supply_push_zat_and_zcl(struct json_value *obj, const char *zat_key,
                                    const char *zcl_key, int64_t zat)
{
    char fmt[32];
    supply_format_zcl(zat, fmt, sizeof(fmt));
    json_push_kv_int(obj, zat_key, zat);
    json_push_kv_str(obj, zcl_key, fmt);
}

static void supply_push_block_audit(struct json_value *result,
                                    const struct supply_report *rep)
{
    struct json_value ba = {0};
    json_set_object(&ba);
    json_push_kv_int(&ba, "blocks_audited", rep->block_audit.blocks_audited);
    json_push_kv_int(&ba, "blocks_missing", rep->block_audit.blocks_missing);
    supply_push_zat_and_zcl(&ba, "coinbase_minted_zat", "coinbase_minted_zcl",
                            rep->block_audit.coinbase_minted_zat);
    json_push_kv_int(&ba, "under_subsidy_blocks",
                     rep->block_audit.under_subsidy_blocks);
    supply_push_zat_and_zcl(&ba, "under_subsidy_zat", "under_subsidy_zcl",
                            rep->block_audit.under_subsidy_zat);
    supply_push_zat_and_zcl(&ba, "burned_unspendable_zat",
                            "burned_unspendable_zcl",
                            rep->block_audit.burned_unspendable_zat);
    json_push_kv_int(&ba, "op_return_outputs",
                     rep->block_audit.op_return_outputs);
    json_push_kv_int(&ba, "op_return_nonzero_outputs",
                     rep->block_audit.op_return_nonzero_outputs);
    json_push_kv_int(&ba, "audit_start_height",
                     rep->block_audit.audit_start_height);
    json_push_kv_int(&ba, "audit_end_height",
                     rep->block_audit.audit_end_height);
    if (rep->block_audit.max_shortfall_height >= 0) {
        json_push_kv_int(&ba, "max_shortfall_height",
                         rep->block_audit.max_shortfall_height);
        supply_push_zat_and_zcl(&ba, "max_shortfall_zat",
                                "max_shortfall_zcl",
                                rep->block_audit.max_shortfall_zat);
    }
    if (rep->block_audit.first_burn_height >= 0)
        json_push_kv_int(&ba, "first_burn_height",
                         rep->block_audit.first_burn_height);
    json_push_kv_bool(&ba, "exact_provenance_complete",
                      rep->exact_provenance_complete);
    json_push_kv_bool(&ba, "bodies_missing",
                      rep->block_audit.blocks_missing > 0);
    if (rep->block_audit.blocks_missing > 0)
        json_push_kv_str(&ba, "bodies_missing_note",
                         "local node lacks block bodies for one or more heights "
                         "in this range (e.g. snapshot-booted node); full "
                         "provenance requires local block bodies");
    if (rep->full_chain_audited) {
        supply_push_zat_and_zcl(&ba, "unclaimed_coinbase_zat",
                                "unclaimed_coinbase_zcl",
                                rep->unclaimed_coinbase_zat);
        json_push_kv_int(&ba, "residual_zat", rep->residual_zat);
        if (rep->residual_zat > 0)
            json_push_kv_str(&ba, "residual_note",
                             "unattributed supply gap (unclaimed transaction "
                             "fees or non-OP_RETURN unspendable outputs; "
                             "block-body scan cannot resolve input values)");
        else if (rep->residual_zat < 0)
            json_push_kv_str(&ba, "residual_note",
                             "measured subsidy shortfalls plus OP_RETURN burns "
                             "exceed total supply gap");
    }
    json_push_kv(result, "block_audit", &ba);
    json_free(&ba);
}

static void supply_read_pools(sqlite3 *cdb, int32_t tip_height,
                              const struct block_index *tip,
                              struct supply_snapshot_inputs *in)
{
    int64_t sp = 0, sa = 0;
    bool found = false;
    progress_store_tx_lock();
    bool ok = shielded_pool_kv_get(cdb, (int64_t)tip_height, &sp, &sa, &found);
    progress_store_tx_unlock();
    if (ok && found) {
        in->sprout_monitored = true;
        in->sprout_zat = sp;
        in->sapling_monitored = true;
        in->sapling_zat = sa;
    } else if (tip) {
        in->sprout_monitored = tip->has_chain_sprout_value;
        in->sprout_zat = tip->has_chain_sprout_value ? tip->nChainSproutValue : 0;
        in->sapling_monitored = tip->has_chain_sapling_value;
        in->sapling_zat = tip->has_chain_sapling_value ? tip->nChainSaplingValue : 0;
    }
}

static void supply_format_sapling_root(const struct block_index *tip,
                                       char hex_out[65])
{
    hex_out[0] = '\0';
    if (tip && !uint256_is_null(&tip->hashFinalSaplingRoot))
        uint256_get_hex(&tip->hashFinalSaplingRoot, hex_out);
}

static void supply_format_sprout_root(sqlite3 *cdb, int32_t tip_height,
                                      char hex_out[65])
{
    hex_out[0] = '\0';
    if (!cdb || tip_height < 0)
        return;
    struct incremental_merkle_tree tree;
    struct uint256 root;
    memset(&root, 0, sizeof(root));
    progress_store_tx_lock();
    enum anchor_kv_lookup_result lr = anchor_kv_tree_at_or_below(
        cdb, ANCHOR_POOL_SPROUT, (int64_t)tip_height, &tree, &root, NULL);
    progress_store_tx_unlock();
    if (lr == ANCHOR_KV_FOUND && !uint256_is_null(&root))
        uint256_get_hex(&root, hex_out);
}

static void supply_report_to_json(struct json_value *result,
                                  const struct supply_report *rep,
                                  const char *bestblock_hex,
                                  const char *sprout_root_hex,
                                  const char *sapling_root_hex)
{
    json_set_object(result);
    json_push_kv_int(result, "height", rep->height);
    if (bestblock_hex && bestblock_hex[0])
        json_push_kv_str(result, "bestblock", bestblock_hex);
    if (sprout_root_hex && sprout_root_hex[0])
        json_push_kv_str(result, "sprout_root", sprout_root_hex);
    if (sapling_root_hex && sapling_root_hex[0])
        json_push_kv_str(result, "sapling_root", sapling_root_hex);
    json_push_kv_int(result, "transactions", rep->transactions);
    json_push_kv_int(result, "utxo_count", rep->utxo_count);
    supply_push_zat_and_zcl(result, "scheduled_subsidy_zat",
                            "scheduled_subsidy_zcl", rep->scheduled_subsidy_zat);
    supply_push_zat_and_zcl(result, "transparent_zat", "transparent_zcl",
                            rep->transparent_zat);
    supply_push_zat_and_zcl(result, "sprout_zat", "sprout_zcl", rep->sprout_zat);
    json_push_kv_bool(result, "sprout_monitored", rep->sprout_monitored);
    supply_push_zat_and_zcl(result, "sapling_zat", "sapling_zcl", rep->sapling_zat);
    json_push_kv_bool(result, "sapling_monitored", rep->sapling_monitored);
    supply_push_zat_and_zcl(result, "circulating_zat", "circulating_zcl",
                            rep->circulating_zat);
    supply_push_zat_and_zcl(result, "unclaimed_and_burned_zat",
                            "unclaimed_and_burned_zcl",
                            rep->unclaimed_and_burned_zat);
    supply_push_zat_and_zcl(result, "overclaimed_zat", "overclaimed_zcl",
                            rep->overclaimed_zat);
    json_push_kv_bool(result, "pools_monitored", rep->pools_monitored);
    json_push_kv_bool(result, "conservation_ok", rep->conservation_ok);
    json_push_kv_str(result, "conservation_mode",
                     supply_conservation_mode(rep));
    char fp[512];
    snprintf(fp, sizeof(fp),
             "h=%d hash=%s sprout=%s sapling=%s utxos=%" PRId64
             " transparent_zat=%" PRId64 " sprout_zat=%" PRId64
             " sapling_zat=%" PRId64 " circulating_zat=%" PRId64,
             (int)rep->height,
             (bestblock_hex && bestblock_hex[0]) ? bestblock_hex : "-",
             (sprout_root_hex && sprout_root_hex[0]) ? sprout_root_hex : "-",
             (sapling_root_hex && sapling_root_hex[0]) ? sapling_root_hex : "-",
             rep->utxo_count, rep->transparent_zat, rep->sprout_zat,
             rep->sapling_zat, rep->circulating_zat);
    json_push_kv_str(result, "state_fingerprint", fp);
    json_push_kv_str(result, "equation",
                     "scheduled_subsidy_zat - unclaimed_and_burned_zat == "
                     "transparent_zat + sprout_zat + sapling_zat");
    if (rep->has_block_audit)
        supply_push_block_audit(result, rep);
}

void blockchain_resolve_coins_tip(struct main_state *ms, int32_t *height_out,
                                  struct block_index **tip_out,
                                  char bestblock_hex[65])
{
    int32_t tip_height = active_chain_height(&ms->chain_active);
    struct block_index *tip = active_chain_tip(&ms->chain_active);
    uint8_t best_hash[32] = {0};
    bool found = false;
    int32_t coins_h = -1;
    if (reducer_frontier_derive_coins_best_now(&coins_h, best_hash, &found) &&
        coins_h >= 0) {
        tip_height = coins_h;
        tip = active_chain_at(&ms->chain_active, (int)coins_h);
    }
    bestblock_hex[0] = '\0';
    if (found) {
        struct uint256 h;
        memcpy(h.data, best_hash, 32);
        uint256_get_hex(&h, bestblock_hex);
    } else if (tip && tip->phashBlock) {
        uint256_get_hex(tip->phashBlock, bestblock_hex);
    }
    *height_out = tip_height;
    *tip_out = tip;
}

/* getsupplyinfo's optional positional args: ( audit_blocks, start_height,
 * end_height ). Heights are meaningless without audit_blocks=true and
 * default to the full 0..tip window. */
struct supply_audit_args {
    bool audit_blocks;
    int32_t start_height;
    int32_t end_height;
};

/* The message of a failed service call, or dflt when it is empty. */
static const char *supply_result_text(const struct zcl_result *r,
                                       const char *dflt)
{
    return r->message[0] ? r->message : dflt;
}

/* One optional positional height param: absent or JSON null keeps the
 * default; present must be a JSON_INT. Returns 0 for absent (default), 1
 * with *out filled for a value, -1 with why named for a mistyped param. */
static int supply_height_param(const struct json_value *params, size_t idx,
                               const char *name, int64_t *out,
                               char *why, size_t why_cap)
{
    if (json_size(params) <= idx)
        return 0;
    const struct json_value *v = json_at(params, idx);
    if (!v || v->type == JSON_NULL)
        return 0;
    if (v->type != JSON_INT) {
        snprintf(why, why_cap, "Parameter %s must be an integer", name);
        return -1; // raw-return-ok:caller-reports-why
    }
    *out = json_get_int(v);
    return 1;
}

/* 0 <= start_height <= end_height <= tip, the range the audit accepts. */
static bool supply_heights_in_range(int64_t start, int64_t end, int64_t tip)
{
    return start >= 0 && start <= end && end <= tip;
}

/* Parse getsupplyinfo's positional params into *out (defaults: no audit,
 * full 0..tip range). audit_blocks is an optional bool; the heights are
 * optional JSON ints requiring audit_blocks=true. Writes a refusal reason
 * into why and returns false on any invalid input. */
static bool supply_parse_audit_args(const struct json_value *params,
                                    int32_t tip_height,
                                    struct supply_audit_args *out,
                                    char *why, size_t why_cap)
{
    out->audit_blocks = false;
    out->start_height = 0;
    out->end_height = tip_height;
    if (why && why_cap)
        why[0] = '\0';
    if (!params || params->type != JSON_ARR)
        return true; // raw-return-ok:no-params-default-window
    if (params->num_children > 3) {
        snprintf(why, why_cap, "Expected at most 3 parameter(s), got %zu",
                 params->num_children);
        return false;
    }
    const struct json_value *ab = json_at(params, 0);
    if (ab && ab->type != JSON_NULL) {
        if (ab->type != JSON_BOOL) {
            snprintf(why, why_cap, "Parameter audit_blocks must be a boolean");
            return false;
        }
        out->audit_blocks = json_get_bool(ab);
    }
    int64_t start = 0, end = tip_height;
    int hs = supply_height_param(params, 1, "start_height", &start, why,
                                 why_cap);
    int he = supply_height_param(params, 2, "end_height", &end, why, why_cap);
    if (hs < 0 || he < 0)
        return false; // raw-return-ok:why-names-the-param
    if ((hs > 0 || he > 0) && !out->audit_blocks) {
        snprintf(why, why_cap,
                 "start_height and end_height require audit_blocks=true");
        return false;
    }
    if (!supply_heights_in_range(start, end, (int64_t)tip_height)) {
        snprintf(why, why_cap,
                 "Expected 0 <= start_height <= end_height <= %d",
                 (int)tip_height);
        return false;
    }
    out->start_height = (int32_t)start;
    out->end_height = (int32_t)end;
    return true;
}

static int supply_resolve_hist_height(struct main_state *ms, int64_t h,
                                      int32_t tip_height,
                                      int32_t *out_height,
                                      struct block_index **out_bi,
                                      char *why, size_t why_cap)
{
    if (h < 0 || h > (int64_t)tip_height) {
        snprintf(why, why_cap, "Height %" PRId64 " out of range 0..%d",
                 h, (int)tip_height);
        return -1; // raw-return-ok:caller-reports-why
    }
    struct block_index *bi = active_chain_at(&ms->chain_active, (int)h);
    if (!bi) {
        snprintf(why, why_cap, "Block at height %" PRId64 " not in active chain", h);
        return -1; // raw-return-ok:caller-reports-why
    }
    *out_height = (int32_t)h;
    *out_bi = bi;
    return 1;
}

static int supply_resolve_hist_hash(struct main_state *ms, const char *s,
                                    int32_t tip_height,
                                    int32_t *out_height,
                                    struct block_index **out_bi,
                                    char *why, size_t why_cap)
{
    if (!s || !zcl_is_hex_string(s, 64)) {
        snprintf(why, why_cap,
                 "Parameter must be audit_blocks (bool), height (int), or 64-char hex blockhash");
        return -1; // raw-return-ok:caller-reports-why
    }
    struct uint256 bh;
    uint256_set_hex(&bh, s);
    struct block_index *bi = block_map_find(&ms->map_block_index, &bh);
    if (!bi || bi->nHeight < 0 || bi->nHeight > tip_height ||
        active_chain_at(&ms->chain_active, bi->nHeight) != bi) {
        snprintf(why, why_cap, "Block hash not found on active chain <= tip (%d)",
                 (int)tip_height);
        return -1; // raw-return-ok:caller-reports-why
    }
    *out_height = bi->nHeight;
    *out_bi = bi;
    return 1;
}

/* Resolve an optional historical target when param 0 is an integer height or
 * 64-char hex blockhash (never ambiguous with audit_blocks, which is a bool).
 * Returns: 0 = not a historical query (proceed with tip/audit path),
 *          1 = resolved to *out_height / *out_bi (may equal tip_height),
 *         -1 = invalid historical argument (why populated). */
static int supply_resolve_historical_target(struct main_state *ms,
                                            const struct json_value *params,
                                            int32_t tip_height,
                                            int32_t *out_height,
                                            struct block_index **out_bi,
                                            char *why, size_t why_cap)
{
    if (!params || params->type != JSON_ARR || params->num_children == 0)
        return 0;
    const struct json_value *p0 = json_at(params, 0);
    if (!p0 || p0->type == JSON_NULL || p0->type == JSON_BOOL)
        return 0;
    if (params->num_children > 1) {
        snprintf(why, why_cap,
                 "Historical getsupplyinfo takes a single height or blockhash parameter");
        return -1; // raw-return-ok:caller-reports-why
    }
    if (p0->type == JSON_INT)
        return supply_resolve_hist_height(ms, json_get_int(p0), tip_height,
                                          out_height, out_bi, why, why_cap);
    if (p0->type == JSON_STR)
        return supply_resolve_hist_hash(ms, json_get_str(p0), tip_height,
                                        out_height, out_bi, why, why_cap);
    snprintf(why, why_cap,
             "Parameter must be audit_blocks (bool), height (int), or 64-char hex blockhash");
    return -1; // raw-return-ok:caller-reports-why
}

static bool supply_emit_historical_json(sqlite3 *cdb,
                                        const struct consensus_params *cparams,
                                        int32_t target_h,
                                        const struct block_index *target_bi,
                                        int32_t coins_tip_height,
                                        struct json_value *result)
{
    int64_t scheduled = 0;
    struct zcl_result sr = supply_scheduled_subsidy_total(target_h, cparams, &scheduled);
    if (!sr.ok) {
        json_set_str(result, supply_result_text(&sr, "scheduled subsidy failed"));
        LOG_FAIL("blockchain", "getsupplyinfo: %s",
                 supply_result_text(&sr, "scheduled subsidy failed"));
    }

    struct supply_snapshot_inputs pools;
    memset(&pools, 0, sizeof(pools));
    supply_read_pools(cdb, target_h, target_bi, &pools);

    char blk_hex[65] = {0}, sprout_hex[65] = {0}, sapling_hex[65] = {0};
    if (target_bi && target_bi->phashBlock)
        uint256_get_hex(target_bi->phashBlock, blk_hex);
    supply_format_sprout_root(cdb, target_h, sprout_hex);
    supply_format_sapling_root(target_bi, sapling_hex);

    char sched_zcl[32], sp_zcl[32], sa_zcl[32];
    supply_format_zcl(scheduled, sched_zcl, sizeof(sched_zcl));
    supply_format_zcl(pools.sprout_zat, sp_zcl, sizeof(sp_zcl));
    supply_format_zcl(pools.sapling_zat, sa_zcl, sizeof(sa_zcl));

    json_set_object(result);
    json_push_kv_int(result, "height", target_h);
    if (blk_hex[0])
        json_push_kv_str(result, "bestblock", blk_hex);
    json_push_kv_bool(result, "historical_query", true);
    json_push_kv_int(result, "coins_tip_height", coins_tip_height);
    json_push_kv_int(result, "scheduled_subsidy_zat", scheduled);
    json_push_kv_str(result, "scheduled_subsidy_zcl", sched_zcl);
    json_push_kv_int(result, "sprout_zat", pools.sprout_zat);
    json_push_kv_str(result, "sprout_zcl", sp_zcl);
    json_push_kv_bool(result, "sprout_monitored", pools.sprout_monitored);
    if (sprout_hex[0])
        json_push_kv_str(result, "sprout_root", sprout_hex);
    json_push_kv_int(result, "sapling_zat", pools.sapling_zat);
    json_push_kv_str(result, "sapling_zcl", sa_zcl);
    json_push_kv_bool(result, "sapling_monitored", pools.sapling_monitored);
    if (sapling_hex[0])
        json_push_kv_str(result, "sapling_root", sapling_hex);
    json_push_kv_bool(result, "transparent_at_height_available", false);
    json_push_kv_str(result, "note",
                     "Live coins_kv holds the UTXO set at coins_tip_height; "
                     "query at height==coins_tip_height for transparent UTXOs "
                     "or use auditsupplyblocks for per-block coinbase/burn "
                     "provenance.");
    return true;
}

static bool supply_parse_or_default_audit(int hist,
                                          const struct json_value *params,
                                          int32_t tip_height,
                                          struct supply_audit_args *sa,
                                          char *why, size_t why_cap)
{
    if (hist > 0) {
        sa->audit_blocks = false;
        sa->start_height = 0;
        sa->end_height = tip_height;
        return true;
    }
    return supply_parse_audit_args(params, tip_height, sa, why, why_cap);
}

/* getsupplyinfo: exact-to-the-zatoshi full-node monetary supply accounting. */
bool rpc_getsupplyinfo(const struct json_value *params, bool help,
                       struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result,
        "getsupplyinfo ( audit_blocks|height|blockhash, start_height, end_height )\n"
        "\nReturns an exact-to-the-zatoshi monetary supply balance sheet at "
        "the atomic coins tip: scheduled subsidy, transparent UTXO total, "
        "Sprout/Sapling pool totals, circulating supply, unclaimed/burned gap, "
        "and conservation status. Pass a single integer height or 64-char hex "
        "blockhash to inspect exact scheduled subsidy, shielded pool totals, "
        "and Sprout/Sapling anchor roots at that historical height (or full "
        "live balance sheet when height equals coins_tip_height). Pass "
        "audit_blocks=true to scan local block bodies for provably unspendable "
        "outputs and exact unclaimed/burned attribution; start_height/end_height "
        "(optional integers, requiring audit_blocks=true, 0 <= start_height <= "
        "end_height <= tip) bound the scan to a targeted height window.\n");

    sqlite3 *cdb = progress_store_db();
    if (!cdb) {
        json_set_str(result, "coins store not available");
        LOG_FAIL("blockchain", "getsupplyinfo: coins store not available");
    }
    const struct chain_params *cp = chain_params_get();
    if (!cp || !ctx->main_state || !active_chain_tip(&ctx->main_state->chain_active)) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "getsupplyinfo: chain not loaded or no tip");
    }

    int32_t tip_height = 0;
    struct block_index *tip = NULL;
    char hex[65] = {0};
    blockchain_resolve_coins_tip(ctx->main_state, &tip_height, &tip, hex);

    int32_t target_h = tip_height;
    struct block_index *target_bi = tip;
    char why[128];
    int hist = supply_resolve_historical_target(
        ctx->main_state, params, tip_height, &target_h, &target_bi,
        why, sizeof(why));
    if (hist < 0) {
        json_set_str(result, why);
        LOG_FAIL("blockchain", "getsupplyinfo: %s", why);
    }
    if (hist > 0 && target_h < tip_height) {
        return supply_emit_historical_json(cdb, &cp->consensus, target_h,
                                           target_bi, tip_height, result);
    }

    struct supply_audit_args sa;
    if (!supply_parse_or_default_audit(hist, params, tip_height, &sa,
                                       why, sizeof(why))) {
        json_set_str(result, why);
        LOG_FAIL("blockchain", "getsupplyinfo: %s", why);
    }

    int64_t num_txs = 0, num_txouts = 0, total_amount = 0;
    if (!coins_kv_setinfo(cdb, &num_txs, &num_txouts, &total_amount)) {
        json_set_str(result, "coins setinfo failed");
        LOG_FAIL("blockchain", "getsupplyinfo: coins setinfo failed");
    }

    struct supply_snapshot_inputs in;
    memset(&in, 0, sizeof(in));
    in.height = tip_height;
    in.transactions = num_txs;
    in.utxo_count = num_txouts;
    in.transparent_zat = total_amount;
    in.params = &cp->consensus;
    supply_read_pools(cdb, tip_height, tip, &in);

    struct supply_block_audit audit;
    if (sa.audit_blocks) {
        if (!ctx->datadir || !ctx->datadir[0]) {
            json_set_str(result, "datadir not available for block supply audit");
            LOG_FAIL("blockchain", "getsupplyinfo: datadir not available");
        }
        struct zcl_result ar = supply_audit_disk_blocks_range(
            ctx->main_state, ctx->datadir, &cp->consensus,
            sa.start_height, sa.end_height, &audit);
        if (!ar.ok) {
            json_set_str(result,
                         supply_result_text(&ar, "block supply audit failed"));
            LOG_FAIL("blockchain", "getsupplyinfo: %s",
                     supply_result_text(&ar, "block supply audit failed"));
        }
        in.block_audit = &audit;
    }

    struct supply_report rep;
    struct zcl_result rr = supply_compute_report(&in, &rep);
    if (!rr.ok) {
        json_set_str(result, supply_result_text(
                     &rr, "supply accounting computation failed"));
        LOG_FAIL("blockchain", "getsupplyinfo: %s",
                 supply_result_text(&rr, "supply accounting computation failed"));
    }

    char sprout_hex[65];
    char sapling_hex[65];
    supply_format_sprout_root(cdb, tip_height, sprout_hex);
    supply_format_sapling_root(tip, sapling_hex);
    supply_report_to_json(result, &rep, hex, sprout_hex, sapling_hex);
    return true;
}

bool rpc_getutxocommitment(const struct json_value *params, bool help,
                                    struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getutxocommitment\n"
        "\nComputes SHA3-256 hash over the entire UTXO set in canonical order.\n"
        "This is a deterministic commitment that two nodes can compare.\n");

    sqlite3 *cdb = progress_store_db();
    if (!cdb) {
        json_set_str(result, "coins store not available");
        LOG_FAIL("blockchain", "getutxocommitment: coins store not available");
    }
    if (!ctx->main_state) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "getutxocommitment: chain not loaded");
    }

    uint8_t sha3_hash[32];
    uint64_t count = 0;
    int64_t t0 = (int64_t)platform_time_wall_time_t();
    if (coins_kv_commitment(cdb, sha3_hash) != 0) {
        json_set_str(result, "commitment failed");
        LOG_FAIL("blockchain", "getutxocommitment: coins commitment failed");
    }
    count = (uint64_t)coins_kv_count(cdb);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;

    int tip = active_chain_height(&ctx->main_state->chain_active);
    int32_t coins_best_height = -1;
    if (reducer_frontier_derive_coins_best_now(&coins_best_height, NULL,
                                               NULL) &&
        coins_best_height >= 0)
        tip = coins_best_height;

    /* Save checkpoint (harmless node.db metadata; not load-bearing for reads). */
    if (ctx->node_db && ctx->node_db->open)
        utxo_commitment_sha3_save(ctx->node_db->db, sha3_hash, tip, count);

    char hex[65];
    HexStr(sha3_hash, 32, false, hex, sizeof(hex));

    json_set_object(result);
    json_push_kv_str(result, "sha3_hash", hex);
    json_push_kv_int(result, "height", tip);
    json_push_kv_int(result, "utxo_count", (int64_t)count);
    json_push_kv_int(result, "elapsed_seconds", elapsed);
    /* Name the build that computed this commitment (source_id_sha256 is the
     * authoritative identity) so a parity result is tied to the exact
     * running binary; reporting only, the commitment is unchanged. */
    node_binary_identity_push_json(result, "build", true);
    return true;
}

static void utxo_audit_result_to_json(const struct utxo_audit_result *audit,
                                      struct json_value *result)
{
    json_set_object(result);
    json_push_kv_str(result, "status", utxo_audit_status_name(audit->status));
    json_push_kv_bool(result, "drift_detected", audit->drift_detected);
    json_push_kv_str(result, "local_sha3", audit->local_sha3);
    json_push_kv_int(result, "local_height", audit->local_height);
    json_push_kv_int(result, "local_utxo_count",
                     (int64_t)audit->local_utxo_count);
    if (audit->remote_sha3[0])
        json_push_kv_str(result, "remote_sha3", audit->remote_sha3);
    if (audit->remote_height > 0)
        json_push_kv_int(result, "remote_height", audit->remote_height);
    if (audit->source[0])
        json_push_kv_str(result, "source", audit->source);
    if (audit->error[0])
        json_push_kv_str(result, "error", audit->error);
    node_binary_identity_push_json(result, "build", true);
}

bool rpc_getutxoaudit(const struct json_value *params, bool help,
                             struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result,
        "getutxoaudit [remote_sha3] [remote_height] [source]\n"
        "\nComputes the local SHA3 UTXO commitment and optionally compares it\n"
        "to a peer-supplied commitment. A mismatch is advisory: it emits an\n"
        "event and sets node_state['utxo_drift_detected']; it never wipes.\n");

    if (!ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Database not available");
        LOG_FAIL("blockchain", "getutxoaudit: database not available");
    }

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 0, 3);
    const char *remote_sha3 = rpc_permit_str(&p, 0, "remote_sha3", NULL);
    int64_t remote_height = rpc_permit_int(&p, 1, "remote_height", 0);
    const char *source = rpc_permit_str(&p, 2, "source", "peer-commitment");
    /* The audit height is int32 downstream: a 64-bit value above INT32_MAX
     * would wrap modulo 2^32 at the narrowing cast and persist a bogus
     * utxo_audit_last_height plus drift events naming the wrapped height. */
    if (p.valid && remote_height > INT32_MAX)
        rpc_params_set_error(&p, "Parameter remote_height is out of range");
    if (rpc_params_invalid(&p)) {
        rpc_params_error(&p, result);
        LOG_FAIL("blockchain", "getutxoaudit: invalid params");
    }

    int height = 0;
    if (ctx->main_state)
        height = active_chain_height(&ctx->main_state->chain_active);
    if (remote_height <= 0)
        remote_height = height;

    struct utxo_audit_result audit;
    struct zcl_result audit_res = remote_sha3 && remote_sha3[0]
        ? utxo_audit_compare_remote(ctx->node_db, remote_sha3,
                                    (int32_t)remote_height, source, &audit)
        : utxo_audit_local(ctx->node_db, height, &audit);
    if (!audit_res.ok) {
        json_set_str(result, "UTXO audit failed");
        LOG_FAIL("blockchain", "getutxoaudit: audit failed: %s",
                 audit_res.message);
    }
    utxo_audit_result_to_json(&audit, result);
    return audit.status != UTXO_AUDIT_ERROR;
}

/* ── SHA3 checkpoint verification RPC ──────────────────── */

bool rpc_verifycheckpoint(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "verifycheckpoint\n"
        "\nVerifies the UTXO set against the hardcoded SHA3 checkpoint.\n"
        "Returns pass/fail with details. Flushes coins cache first.\n");

    const struct sha3_utxo_checkpoint *cp = get_sha3_utxo_checkpoint();
    if (!cp) {
        json_set_str(result, "No checkpoint available");
        LOG_FAIL("blockchain", "verifycheckpoint: no SHA3 checkpoint available");
    }
    if (!ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Database not available");
        LOG_FAIL("blockchain", "verifycheckpoint: database not available");
    }
    if (!ctx->main_state) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "verifycheckpoint: chain not loaded");
    }

    int tip = active_chain_height(&ctx->main_state->chain_active);
    if (tip < cp->height) {
        json_set_object(result);
        json_push_kv_str(result, "status", "pending");
        json_push_kv_int(result, "checkpoint_height", cp->height);
        json_push_kv_int(result, "current_height", tip);
        return true;
    }

    sqlite3 *cdb = progress_store_db();
    if (!cdb) {
        json_set_str(result, "coins store not available");
        LOG_FAIL("blockchain", "verifycheckpoint: coins store not available");
    }

    uint8_t sha3_hash[32];
    uint64_t count = 0;
    if (coins_kv_commitment(cdb, sha3_hash) != 0) {
        json_set_str(result, "commitment failed");
        LOG_FAIL("blockchain", "verifycheckpoint: coins commitment failed");
    }
    count = (uint64_t)coins_kv_count(cdb);

    bool match = (memcmp(sha3_hash, cp->sha3_hash, 32) == 0);

    char local_hex[65], expected_hex[65];
    HexStr(sha3_hash, 32, false, local_hex, sizeof(local_hex));
    HexStr(cp->sha3_hash, 32, false, expected_hex, sizeof(expected_hex));

    json_set_object(result);
    json_push_kv_str(result, "status", match ? "PASSED" : "FAILED");
    json_push_kv_int(result, "checkpoint_height", cp->height);
    json_push_kv_str(result, "expected_sha3", expected_hex);
    json_push_kv_str(result, "computed_sha3", local_hex);
    json_push_kv_int(result, "expected_utxos", (int64_t)cp->utxo_count);
    json_push_kv_int(result, "computed_utxos", (int64_t)count);

    if (match)
        printf("SHA3 checkpoint verification: PASSED at height %d\n",
               cp->height);
    else
        printf("SHA3 checkpoint verification: FAILED at height %d!\n"
               "  expected: %s\n  computed: %s\n",
               cp->height, expected_hex, local_hex);

    return true;
}

/* ── Full data integrity hash RPC ──────────────────────── */

bool rpc_getdataintegrity(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getdataintegrity\n"
        "\nComputes SHA3-256 hashes over ALL consensus data tables:\n"
        "blocks, transactions, tx_inputs, tx_outputs, utxos,\n"
        "sapling_nullifiers, sapling_outputs, sapling_spends,\n"
        "sprout_nullifiers, joinsplits, zslp_tokens, zslp_transfers.\n"
        "Returns per-table hashes and a master hash combining all.\n");

    if (!ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Database not available");
        LOG_FAIL("blockchain", "getdataintegrity: database not available");
    }

    int64_t t0 = (int64_t)platform_time_wall_time_t();
    struct data_integrity_detail d;
    data_integrity_compute(ctx->node_db->db, &d);
    int64_t elapsed = (int64_t)platform_time_wall_time_t() - t0;

    json_set_object(result);
    json_push_kv_str(result, "source", "persisted_consensus_tables");

    /* Helper: convert 32-byte hash to hex and push as kv */
    const struct { const char *name; const uint8_t *hash; } tables[] = {
        { "blocks",              d.blocks },
        { "transactions",        d.transactions },
        { "tx_inputs",           d.tx_inputs },
        { "tx_outputs",          d.tx_outputs },
        { "utxos",               d.utxos },
        { "sapling_nullifiers",  d.sapling_nullifiers },
        { "sapling_outputs",     d.sapling_outputs },
        { "sapling_spends",      d.sapling_spends },
        { "sprout_nullifiers",   d.sprout_nullifiers },
        { "joinsplits",          d.joinsplits },
        { "zslp_tokens",         d.zslp_tokens },
        { "zslp_transfers",      d.zslp_transfers },
        { "master",              d.master },
    };

    for (size_t i = 0; i < sizeof(tables) / sizeof(tables[0]); i++) {
        char hex[65];
        HexStr(tables[i].hash, 32, false, hex, sizeof(hex));
        json_push_kv_str(result, tables[i].name, hex);
    }

    int tip = ctx->main_state ? active_chain_height(&ctx->main_state->chain_active) : 0;
    json_push_kv_int(result, "height", tip);
    json_push_kv_int(result, "elapsed_seconds", elapsed);
    return true;
}
