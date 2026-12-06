/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* Block accessor RPCs: getblockcount, getbestblockhash, getdifficulty,
 * getblockhash, getblockheader, getblock. Also defines the shared
 * block_header_to_json helper for verbose block and header results.
 * (Block difficulty now comes from difficulty_from_index() in chain/pow.h.)
 * See blockchain_controller_internal.h. */

#include "platform/time_compat.h"
#include "controllers/blockchain_controller.h"
#include "controllers/transaction_controller.h"
#include "blockchain_controller_internal.h"
#include "blockchain_genesis_mainnet.h"
#include "controllers/strong_params.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "core/arith_uint256.h"
#include "core/core_io.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "domain/consensus/check_block.h"
#include "encoding/utilstrencodings.h"
#include "jobs/reducer_frontier.h"
#include "jobs/tip_finalize_stage.h"
#include "storage/progress_store.h"
#include "json/json.h"
#include "models/block.h"
#include "primitives/block.h"
#include "services/ironwood_auth_data_root.h"
#include "services/research_block_egress.h"
#include "storage/disk_block_io.h"
#include "storage/node_db_runtime.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <limits.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static struct block_index *rpc_provable_tip(struct blockchain_context *ctx,
                                            int32_t *out_hstar)
{
    int32_t hstar = reducer_frontier_provable_tip_cached();
    if (out_hstar)
        *out_hstar = hstar;
    if (!ctx || !ctx->main_state)
        return NULL;
    return active_chain_at(&ctx->main_state->chain_active, (int)hstar);
}

static bool rpc_block_within_provable_range(const struct block_index *bi,
                                            int32_t *out_hstar)
{
    int32_t hstar = reducer_frontier_provable_tip_cached();
    if (out_hstar)
        *out_hstar = hstar;
    return bi && bi->nHeight >= 0 && bi->nHeight <= hstar;
}

static bool rpc_provable_hash_by_height(struct blockchain_context *ctx,
                                        int height, char out_hex[65])
{
    if (!ctx || !ctx->main_state || !out_hex)
        return false;

    struct block_index *bi = active_chain_at(&ctx->main_state->chain_active,
                                             height);
    if (bi && bi->phashBlock) {
        uint256_get_hex(bi->phashBlock, out_hex);
        return true;
    }

    if (ctx->node_db && ctx->node_db->open) {
        /* node.db fallback, bounded: the connection mutex can be held for
         * many seconds by a stuck disk read. Try-enter it (and keep it across
         * the query so the query cannot block after the check); if it stays
         * busy, report the hash as unresolved rather than queueing an RPC
         * worker behind it. Never substitutes a different hash. */
        sqlite3_mutex *mu = sqlite3_db_mutex(ctx->node_db->db);
        bool held = false;
        for (int i = 0; mu && i < 5 && !held; i++) {
            held = sqlite3_mutex_try(mu) == SQLITE_OK;
            if (!held)
                platform_sleep_ms(10);
        }
        if (!held)
            return false;
        struct db_block b;
        memset(&b, 0, sizeof(b));
        bool found = db_block_find_by_height(ctx->node_db, height, &b);
        sqlite3_mutex_leave(mu);
        if (found) {
            struct uint256 hash;
            memcpy(hash.data, b.hash, sizeof(hash.data));
            uint256_get_hex(&hash, out_hex);
            return true;
        }
    }

    return false;
}

bool rpc_getblockcount(const struct json_value *params, bool help,
                               struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result, "getblockcount\nReturns the number of blocks.");
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getblockcount: main_state not initialized");
    }
    /* Report the PROVABLE tip (H*), not the sync-window/lookahead tip: an
     * external getblockcount must never name a height we cannot prove or that
     * rewinds under a reorg. Cached lock-free atomic refreshed once per
     * finalized advance / reorg rewind — see reducer_frontier_provable_tip_cached.
     * Equals the real tip at steady state; LOWER mid-fold / post-reorg. */
    json_set_int(result, reducer_frontier_provable_tip_cached());
    return true;
}

bool rpc_getbestblockhash(const struct json_value *params, bool help,
                                  struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result, "getbestblockhash\nReturns the hash of the best block.");
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getbestblockhash: main_state not initialized");
    }
    /* Match getblockcount/getblockchaininfo: the public "best block" is H*,
     * not the active sync-window tip that can run ahead mid-fold. */
    int32_t hstar = reducer_frontier_provable_tip_cached();
    char hex[65];
    if (hstar < 0 || !rpc_provable_hash_by_height(ctx, hstar, hex)) {
        json_set_str(result, "No provable tip");
        LOG_FAIL("blockchain",
                 "getbestblockhash: provable tip hstar=%d unresolved",
                 hstar);
    }
    json_set_str(result, hex);
    return true;
}

/* Bundle the tip identity + timing + work into one call. Power-user
 * convenience: avoids round-tripping getbestblockhash + getblockheader
 * just to check "where am I and how stale am I". */
int64_t rpc_blockchain_provable_tip_height(void)
{
    struct blockchain_context *ctx = blockchain_ctx();
    struct block_index *tip = rpc_provable_tip(ctx, NULL);
    return (tip && tip->phashBlock) ? tip->nHeight : -1;
}

bool rpc_blockchain_provable_hash_at(int64_t height, char hex[65])
{
    int32_t hstar = reducer_frontier_provable_tip_cached();
    if (height < 0 || height > hstar)
        return false;
    return rpc_provable_hash_by_height(blockchain_ctx(), (int)height, hex);
}

bool rpc_blockchain_provable_tip(int64_t *height, char hex[65])
{
    int32_t hstar = reducer_frontier_provable_tip_cached();
    if (hstar < 0 || !height || !rpc_blockchain_provable_hash_at(hstar, hex))
        return false;
    *height = hstar;
    return true;
}

bool rpc_getchaintip(const struct json_value *params, bool help,
                     struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getchaintip\n"
        "\nReturns the provable chain tip in one shot.\n"
        "Result: { hash, height, time, age_seconds, work, bits, difficulty }");
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getchaintip: main_state not initialized");
    }
    int32_t hstar = -1;
    struct block_index *tip = rpc_provable_tip(ctx, &hstar);
    if (!tip || !tip->phashBlock) {
        json_set_str(result, "No provable tip");
        LOG_FAIL("blockchain", "getchaintip: provable tip hstar=%d unresolved",
                 hstar);
    }
    char hex[65];
    uint256_get_hex(tip->phashBlock, hex);
    char work_hex[65];
    arith_uint256_get_hex(&tip->nChainWork, work_hex);

    int64_t now = (int64_t)platform_time_wall_time_t();
    int64_t tip_time = (int64_t)tip->nTime;

    json_set_object(result);
    json_push_kv_str(result, "hash", hex);
    json_push_kv_int(result, "height", tip->nHeight);
    json_push_kv_int(result, "time", tip_time);
    json_push_kv_int(result, "age_seconds", now - tip_time);
    json_push_kv_str(result, "work", work_hex);
    json_push_kv_int(result, "bits", (int64_t)tip->nBits);
    json_push_kv_real(result, "difficulty", difficulty_from_index(tip));
    return true;
}

bool rpc_getdifficulty(const struct json_value *params, bool help,
                               struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result, "getdifficulty\nReturns proof-of-work difficulty.");
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getdifficulty: main_state not initialized");
    }
    int32_t hstar = -1;
    struct block_index *tip = rpc_provable_tip(ctx, &hstar);
    if (!tip) {
        json_set_str(result, "No provable tip");
        LOG_FAIL("blockchain", "getdifficulty: provable tip hstar=%d unresolved",
                 hstar);
    }
    json_set_real(result, difficulty_from_index(tip));
    return true;
}

bool rpc_getblockhash(const struct json_value *params, bool help,
                              struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result, "getblockhash height\nReturns hash of block at height.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 1);
    /* Range-check the full 64-bit value: narrowing first would wrap 2^32
     * to height 0 and answer with the genesis hash. */
    int64_t height = rpc_require_int(&p, 0, "height");
    if (rpc_params_invalid(&p)) {
        rpc_params_error(&p, result);
        LOG_FAIL("blockchain", "getblockhash: invalid params");
    }
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getblockhash: main_state not initialized");
    }
    int32_t hstar = reducer_frontier_provable_tip_cached();
    if (height < 0 || height > hstar) {
        json_set_str(result, "Block height out of range");
        LOG_FAIL("blockchain",
                 "getblockhash: height %lld outside provable range hstar=%d",
                 (long long)height, hstar);
    }
    char hex[65];
    if (!rpc_provable_hash_by_height(ctx, (int)height, hex)) {
        json_set_str(result, "Block height out of range");
        LOG_FAIL("blockchain",
                 "getblockhash: height %d unresolved in active chain/node db",
                 (int)height);
    }
    json_set_str(result, hex);
    return true;
}

/* Resolve one finalized height/hash pair under the reducer writer's lock.
 * A sparse view or an unavailable witness cannot establish membership. */
static struct block_index *rpc_finalized_tip(struct blockchain_context *ctx)
{
    if (!ctx->main_state || !progress_store_tx_trylock())
        return NULL;
    int height = reducer_frontier_provable_tip_cached();
    struct uint256 hash;
    bool found = reducer_frontier_provable_tip_is_published() &&
        tip_finalize_stage_block_hash_at(progress_store_db(), height, hash.data);
    progress_store_tx_unlock();
    if (!found) return NULL;
    struct block_index *tip = block_map_find(&ctx->main_state->map_block_index, &hash);
    return tip && tip->nHeight == height ? tip : NULL;
}

static void rpc_block_membership_to_json(const struct block_index *bi, struct json_value *result,
                                         bool include_next)
{
    char hex[65];
    struct block_index *tip = rpc_finalized_tip(blockchain_ctx());
    const struct block_index *member = tip ? block_index_get_ancestor(tip, bi->nHeight) : NULL;
    int64_t confirmations = 0;
    if (member && member->nHeight == bi->nHeight && member->phashBlock) {
        confirmations = uint256_eq(member->phashBlock, bi->phashBlock)
            ? 1 + (int64_t)tip->nHeight - bi->nHeight : -1;
    }
    if (include_next && confirmations > 1) {
        const struct block_index *next = block_index_get_ancestor(tip, bi->nHeight + 1);
        if (next && next->pprev == member && next->phashBlock) {
            uint256_get_hex(next->phashBlock, hex);
            json_push_kv_str(result, "nextblockhash", hex);
        }
    }
    json_push_kv_int(result, "confirmations", confirmations);
}

/* Header-only requests may have just a slim index entry. */
static void rpc_index_display_header(const struct block_index *bi,
                                     struct block_header *header)
{
    block_header_init(header);
    header->nVersion = bi->nVersion;
    header->nTime = bi->nTime;
    header->nBits = bi->nBits;
    header->hashMerkleRoot = block_index_merkle_root(bi);
    header->hashFinalSaplingRoot = bi->hashFinalSaplingRoot;
    header->nNonce = block_index_nonce(bi);
    if (bi->pprev && bi->pprev->phashBlock)
        header->hashPrevBlock = *bi->pprev->phashBlock;
    if (uint256_is_null(&header->hashMerkleRoot)) {
        struct block_header durable;
        if (node_db_runtime_load_header_by_hash_height(
                bi->nHeight, bi->phashBlock->data, &durable)) {
            header->hashMerkleRoot = durable.hashMerkleRoot;
            header->nNonce = durable.nNonce;
        }
    }
}

static void block_header_to_json(const struct block_index *bi,
                                 const struct block_header *header,
                                 struct json_value *result, bool include_next)
{
    json_set_object(result);
    char hex[65];
    uint256_get_hex(bi->phashBlock, hex);
    json_push_kv_str(result, "hash", hex);
    rpc_block_membership_to_json(bi, result, include_next);
    json_push_kv_int(result, "height", bi->nHeight);
    json_push_kv_int(result, "version", header->nVersion);
    uint256_get_hex(&header->hashMerkleRoot, hex);
    json_push_kv_str(result, "merkleroot", hex);
    uint256_get_hex(&header->hashFinalSaplingRoot, hex);
    json_push_kv_str(result, "finalsaplingroot", hex);
    json_push_kv_int(result, "time", (int64_t)header->nTime);
    uint256_get_hex(&header->nNonce, hex);
    json_push_kv_str(result, "nonce", hex);
    char bits_hex[9];
    snprintf(bits_hex, sizeof(bits_hex), "%08x", header->nBits);
    json_push_kv_str(result, "bits", bits_hex);
    json_push_kv_real(result, "difficulty", difficulty_from_bits(header->nBits));
    if (!uint256_is_null(&header->hashPrevBlock)) {
        uint256_get_hex(&header->hashPrevBlock, hex);
        json_push_kv_str(result, "previousblockhash", hex);
    }
}

static bool rpc_header_matches(const struct block_header *header,
                               const struct uint256 *expected)
{
    if (header->nSolutionSize > MAX_SOLUTION_SIZE) return false;
    struct uint256 actual;
    block_header_get_hash(header, &actual);
    return uint256_eq(&actual, expected);
}

static bool rpc_raw_header(struct blockchain_context *ctx,
                           const struct block_index *bi,
                           struct json_value *result)
{
    struct block_header header;
    block_header_init(&header);
    bool found = bi->phashBlock && node_db_runtime_load_header_by_hash_height(
        bi->nHeight, bi->phashBlock->data, &header) &&
        rpc_header_matches(&header, bi->phashBlock);
    if (!found && bi->phashBlock && ctx->datadir) {
        struct block block;
        block_init(&block);
        if (read_block_from_disk_index(&block, bi, ctx->datadir) &&
            rpc_header_matches(&block.header, bi->phashBlock)) {
            header = block.header;
            found = true;
        }
        block_free(&block);
    }
    if (!found) {
        json_set_str(result, "Block header unavailable");
        LOG_FAIL("blockchain", "getblockheader: verified header unavailable at height %d", bi->nHeight);
    }
    unsigned char bytes[BLOCK_HEADER_SIZE + 3 + MAX_SOLUTION_SIZE];
    struct byte_stream wire = { .data = bytes, .capacity = sizeof(bytes) };
    if (!block_header_serialize(&header, &wire)) {
        json_set_str(result, "Block header serialization failed");
        LOG_FAIL("blockchain", "getblockheader: serialization failed at height %d", bi->nHeight);
    }
    char hex[2 * sizeof(bytes) + 1];
    HexStr(bytes, wire.size, false, hex, sizeof(hex));
    json_set_str(result, hex);
    if (result->type != JSON_STR)
        LOG_FAIL("blockchain", "getblockheader: raw response allocation failed at height %d", bi->nHeight);
    return true;
}

/* Look up a block by hash argument, which is exactly 64 hex digits. On a
 * miss *missing names the reason for the caller's reply. */
static struct block_index *rpc_block_index_by_hash(
    struct blockchain_context *ctx, const char *hash_str,
    const char **missing)
{
    struct uint256 hash;
    if (!parse_hash_str(hash_str, &hash)) {
        *missing = "Invalid block hash format";
        return NULL;
    }
    return block_map_find(&ctx->main_state->map_block_index, &hash);
}

bool rpc_getblockheader(const struct json_value *params, bool help,
                                struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result,
             "getblockheader \"hash\" ( verbose )\nReturns block header.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 2);
    const char *hash_str = rpc_require_str(&p, 0, "hash");
    bool verbose = true;
    if (p.valid && json_size(params) > 1) {
        const struct json_value *v = json_at(params, 1);
        if (v->type != JSON_BOOL)
            rpc_params_set_error(&p, "Parameter verbose must be boolean");
        else
            verbose = json_get_bool(v);
    }
    if (rpc_params_invalid(&p)) {
        rpc_params_error(&p, result);
        LOG_FAIL("blockchain", "getblockheader: invalid params");
    }
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getblockheader: main_state not initialized");
    }
    const char *missing = "Block not found";
    struct block_index *bi =
        rpc_block_index_by_hash(ctx, hash_str, &missing);
    if (!bi || !bi->phashBlock) {
        json_set_str(result, missing);
        LOG_FAIL("blockchain", "getblockheader: block %s not found (%s)",
                 hash_str, missing);
    }
    int32_t hstar = -1;
    if (!rpc_block_within_provable_range(bi, &hstar)) {
        json_set_str(result, "Block not found");
        LOG_FAIL("blockchain",
                 "getblockheader: block %s height %d above provable hstar=%d",
                 hash_str, bi->nHeight, hstar);
    }

    if (!verbose)
        return rpc_raw_header(ctx, bi, result);
    struct block_header header;
    rpc_index_display_header(bi, &header);
    block_header_to_json(bi, &header, result, false);
    return true;
}

/* `getblock` historically accepted numeric verbosity, while JSON-RPC clients
 * conventionally send a boolean. Keep the numeric parser's existing integer,
 * real, string, and null compatibility, adding only the canonical bool form.
 * Other RPC integers must not silently start accepting booleans. */
static int rpc_permit_getblock_verbose(struct rpc_params *p, size_t idx,
                                       int default_value)
{
    if (p->valid && json_size(p->raw) > idx) {
        const struct json_value *value = json_at(p->raw, idx);
        if (value->type == JSON_BOOL)
            return json_get_bool(value) ? 1 : 0;
    }
    int64_t wide = rpc_permit_int(p, idx, "verbose", default_value);
    /* Refuse a verbosity too wide for int instead of narrowing it: the
     * cast would wrap modulo 2^32 and silently select a different mode
     * (2^32 wraps to raw, 2^32+2 wraps to tx-detail verbosity). */
    if (p->valid && (wide < INT_MIN || wide > INT_MAX)) {
        rpc_params_set_error(p, "Parameter verbose is out of integer range");
        return default_value;
    }
    return (int)wide;
}

static bool rpc_getblock_body_hash_matches(const struct block_index *bi,
                                           const struct uint256 *body_hash)
{
    return bi->phashBlock && uint256_cmp(body_hash, bi->phashBlock) == 0;
}

static bool rpc_getblock_genesis_decode(struct block *block, const uint8_t *wire,
                                        size_t len)
{
    if (!wire || !len) return false;
    struct byte_stream in;
    stream_init_from_data(&in, wire, len);
    return block_deserialize(block, &in) && stream_remaining(&in) == 0 &&
           block->num_vtx == 1 && uint256_is_null(&block->header.hashPrevBlock) &&
           domain_consensus_check_block_merkle_root(block, NULL, 0, NULL).ok;
}

/* Only a missing selected genesis may use immutable network-specific bytes.
 * A readable but mismatched disk body still follows the usual refusal path. */
static bool rpc_getblock_genesis_fallback(struct block *block,
                                          const struct block_index *bi)
{
    const struct chain_params *cp = chain_params_get();
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    if (!cp || !bi || bi->nHeight != 0 || bi->pprev || !bi->phashBlock ||
        !uint256_eq(bi->phashBlock, &cp->consensus.hashGenesisBlock))
        return false;
    const uint8_t *wire = NULL;
    size_t len = 0;
    if (profile && profile->chain == cp) {
        wire = profile->genesis_wire;
        len = profile->genesis_wire_len;
    } else if (!profile && strcmp(cp->strNetworkID, "main") == 0) {
        wire = k_mainnet_genesis_wire;
        len = sizeof(k_mainnet_genesis_wire);
    }
    return rpc_getblock_genesis_decode(block, wire, len);
}

static bool rpc_getblock_push_transactions(const struct block *block,
                                           bool details, struct json_value *result)
{
    struct json_value txids;
    json_init(&txids);
    json_set_array(&txids);
    bool ok = true;
    for (size_t i = 0; ok && i < block->num_vtx; i++) {
        const struct transaction *tx = &block->vtx[i];
        struct json_value item;
        json_init(&item);
        if (details) {
            ok = rpc_render_block_tx(tx, &item);
        } else {
            char txid[65];
            uint256_get_hex(&tx->hash, txid);
            json_set_str(&item, txid);
            ok = item.type == JSON_STR;
        }
        ok = ok && json_push_back(&txids, &item);
        json_free(&item);
    }
    ok = ok && json_push_kv(result, "tx", &txids);
    json_free(&txids);
    return ok;
}

static bool rpc_getblock_height(const char *s, int *height)
{
    if (!*s) return false;
    int n = 0;
    for (; *s; s++) {
        if (*s < 0x30 || *s > 0x39 || n > (INT_MAX - (*s - 0x30)) / 10)
            return false;
        n = n * 10 + (*s - 0x30);
    }
    *height = n;
    return true;
}

static bool rpc_getblock_private_profile(void)
{
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    return profile && chain_params_get() == profile->chain;
}

static bool rpc_getblock_push_auth_root(const struct block *block,
                                        struct json_value *result)
{
    if (!rpc_getblock_private_profile()) return true;
    uint8_t root[32];
    char raw_hex[65];
    if (!ironwood_auth_data_root(block, root).ok) return false;
    HexStr(root, sizeof(root), false, raw_hex, sizeof(raw_hex));
    return json_push_kv_str(result, "computed_auth_data_root_raw", raw_hex);
}

static bool rpc_getblock_raw(const struct byte_stream *serialized,
                             struct json_value *result, const char *hash_str)
{
    if (serialized->size > (SIZE_MAX - 1) / 2) {
        json_set_str(result, "Block serialization too large");
        LOG_FAIL("blockchain", "getblock: hex size overflow for block %s", hash_str);
    }
    size_t hex_cap = serialized->size * 2 + 1;
    char *hex = zcl_malloc(hex_cap, "getblock raw hex");
    if (!hex) {
        json_set_str(result, "Out of memory");
        LOG_FAIL("blockchain", "getblock: raw hex allocation failed for %zu bytes",
                 serialized->size);
    }
    HexStr(serialized->data, serialized->size, false, hex, hex_cap);
    json_set_str(result, hex);
    free(hex);
    return true;
}

/* Serialize the identity-checked disk body for both RPC verbosity modes. */
static bool rpc_getblock_serialize(const struct block *block, struct byte_stream *out)
{
    if (!rpc_getblock_private_profile()) {
        stream_init(out, 4096);
        return block_serialize(block, out);
    }
    return research_block_egress(chain_params_get(), block, out);
}

static bool rpc_getblock_verbose_body(const struct block_index *bi, const struct block *block,
                                      size_t size, const char *hash_str, bool details,
                                      struct json_value *result)
{
    if (bi->pprev && bi->pprev->phashBlock &&
        !uint256_eq(bi->pprev->phashBlock, &block->header.hashPrevBlock)) {
        json_set_str(result, "Block index parent conflicts with verified header");
        LOG_FAIL("blockchain", "getblock: indexed parent disagrees with verified header for %s", hash_str);
    }
    block_header_to_json(bi, &block->header, result, true);
    if (!rpc_getblock_push_auth_root(block, result)) {
        json_set_str(result, "Block authorization data root unavailable");
        LOG_FAIL("blockchain", "getblock: authorization data root unavailable for %s", hash_str);
    }

    json_push_kv_int(result, "size", (int64_t)size);
    json_push_kv_int(result, "tx_count", (int64_t)block->num_vtx);
    if (!rpc_getblock_push_transactions(block, details, result)) {
        json_set_str(result, "Block transaction rendering failed");
        LOG_FAIL("blockchain", "getblock: could not render transactions for %s", hash_str);
    }
    return true;
}

bool rpc_getblock(const struct json_value *params, bool help,
                          struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result,
             "getblock \"hash_or_height\" ( verbose )\nReturns block data. Private verbose replies include computed_auth_data_root_raw in digest byte order.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 2);
    const char *hash_str = rpc_require_str(&p, 0, "hash");
    int verbose = rpc_permit_getblock_verbose(&p, 1, 1);
    if (rpc_params_invalid(&p)) {
        rpc_params_error(&p, result);
        LOG_FAIL("blockchain", "getblock: invalid params");
    }
    if (!ctx->main_state) {
        json_set_str(result, "Not initialized");
        LOG_FAIL("blockchain", "getblock: main_state not initialized");
    }
    struct block_index *bi;
    const char *missing = "Block not found";
    if (strlen(hash_str) < 64) {
        int height;
        if (!rpc_getblock_height(hash_str, &height)) {
            json_set_str(result, "Invalid block height parameter");
            LOG_FAIL("blockchain", "getblock: invalid block height %s", hash_str);
        }
        bi = active_chain_at(&ctx->main_state->chain_active, height);
        if (!bi) {
            json_set_str(result, "Block height out of range");
            LOG_FAIL("blockchain", "getblock: height %d out of range", height);
        }
    } else {
        bi = rpc_block_index_by_hash(ctx, hash_str, &missing);
    }
    if (!bi) {
        json_set_str(result, missing);
        LOG_FAIL("blockchain", "getblock: block %s not found (%s)", hash_str,
                 missing);
    }
    int32_t hstar = -1;
    if (!rpc_block_within_provable_range(bi, &hstar)) {
        json_set_str(result, "Block not found");
        LOG_FAIL("blockchain",
                 "getblock: block %s height %d above provable hstar=%d",
                 hash_str, bi->nHeight, hstar);
    }

    if (!ctx->datadir) {
        json_set_str(result, "Block body unavailable");
        LOG_FAIL("blockchain", "getblock: datadir is not initialized");
    }

    struct block block;
    block_init(&block);
    if (!read_block_from_disk_index(&block, bi, ctx->datadir)) {
        block_free(&block);
        block_init(&block);
        if (!rpc_getblock_genesis_fallback(&block, bi)) {
            block_free(&block);
            json_set_str(result, "Block body unavailable");
            LOG_FAIL("blockchain", "getblock: body unavailable for block %s "
                     "at height %d", hash_str, bi->nHeight);
        }
    }

    struct uint256 body_hash;
    block_header_get_hash(&block.header, &body_hash);
    if (!rpc_getblock_body_hash_matches(bi, &body_hash)) {
        block_free(&block);
        json_set_str(result, "Block body failed identity verification");
        LOG_FAIL("blockchain", "getblock: body hash mismatch for block %s "
                 "at height %d", hash_str, bi->nHeight);
    }

    struct byte_stream serialized = {0};
    if (!rpc_getblock_serialize(&block, &serialized)) {
        stream_free(&serialized);
        block_free(&block);
        json_set_str(result, "Block serialization failed");
        LOG_FAIL("blockchain", "getblock: serialization failed for block %s",
                 hash_str);
    }

    if (verbose == 0) {
        bool ok = rpc_getblock_raw(&serialized, result, hash_str);
        stream_free(&serialized);
        block_free(&block);
        return ok;
    }

    bool ok = rpc_getblock_verbose_body(bi, &block, serialized.size, hash_str, verbose == 2, result);
    stream_free(&serialized);
    block_free(&block);
    return ok;
}
