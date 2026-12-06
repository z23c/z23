/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "blockchain_controller_compact_blocks.h"
#include "blockchain_controller_internal.h"
#include "base/hex.h"
#include "controllers/strong_params.h"
#include "jobs/reducer_frontier.h"
#include "rpc/protocol.h"
#include "storage/disk_block_io.h"
#include "util/log_macros.h"

#include <stdint.h>
#include <stdio.h>

static bool compact_rpc_error(struct json_value *result, int code,
                              const char *message)
{
    json_free(result);
    json_rpc_error_full(result, code, message, "getcompactblocks");
    LOG_FAIL("blockchain", "getcompactblocks: %s", message);
}

static bool compact_push_hash(struct json_value *object, const char *key,
                              const struct uint256 *hash)
{
    char hex[65];
    uint256_get_hex(hash, hex);
    return json_push_kv_str(object, key, hex);
}

static bool compact_push_bytes(struct json_value *object, const char *key,
                               const uint8_t *bytes, size_t size)
{
    char hex[2 * ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES + 1];
    if (size > ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES)
        return false;
    zcl_hex_encode(bytes, size, hex);
    return json_push_kv_str(object, key, hex);
}

static bool compact_append_spend(struct json_value *list,
                                 const struct spend_description *spend)
{
    struct json_value row = {0};
    json_set_object(&row);
    bool ok = compact_push_bytes(&row, "nf", spend->nullifier.data, 32);
    ok = ok && json_push_back(list, &row);
    json_free(&row);
    return ok;
}

static bool compact_append_output(struct json_value *list,
                                  const struct output_description *output)
{
    struct json_value row = {0};
    json_set_object(&row);
    bool ok = compact_push_bytes(&row, "cmu", output->cm.data, 32) &&
        compact_push_bytes(&row, "epk", output->ephemeral_key.data, 32) &&
        compact_push_bytes(&row, "ciphertext", output->enc_ciphertext,
                           ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES);
    ok = ok && json_push_back(list, &row);
    json_free(&row);
    return ok;
}

static bool compact_push_spends(struct json_value *object,
                                const struct transaction *tx)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < tx->num_shielded_spend; i++)
        ok = compact_append_spend(&list, &tx->v_shielded_spend[i]);
    ok = ok && json_push_kv(object, "spends", &list);
    json_free(&list);
    return ok;
}

static bool compact_push_outputs(struct json_value *object,
                                 const struct transaction *tx)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < tx->num_shielded_output; i++)
        ok = compact_append_output(&list, &tx->v_shielded_output[i]);
    ok = ok && json_push_kv(object, "outputs", &list);
    json_free(&list);
    return ok;
}

static bool compact_append_transaction(struct json_value *list,
                                       const struct transaction *tx,
                                       size_t index)
{
    struct json_value row = {0};
    json_set_object(&row);
    bool ok = json_push_kv_int(&row, "index", (int64_t)index) &&
        compact_push_hash(&row, "txid", &tx->hash) &&
        compact_push_spends(&row, tx) && compact_push_outputs(&row, tx);
    ok = ok && json_push_back(list, &row);
    json_free(&row);
    return ok;
}

static bool compact_push_transactions(struct json_value *object,
                                      const struct block *block)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < block->num_vtx; i++) {
        const struct transaction *tx = &block->vtx[i];
        if (tx->num_shielded_spend == 0 && tx->num_shielded_output == 0)
            continue;
        ok = compact_append_transaction(&list, tx, i);
    }
    ok = ok && json_push_kv(object, "vtx", &list);
    json_free(&list);
    return ok;
}

static bool compact_block_identity_matches(const struct block_index *index,
                                           const struct block *block)
{
    if (!index || !block || !index->phashBlock)
        return false;
    struct uint256 body_hash;
    block_header_get_hash(&block->header, &body_hash);
    if (!uint256_eq(&body_hash, index->phashBlock))
        return false; // raw-return-ok:caller reports block identity mismatch
    if (index->nHeight > 0 &&
        (!index->pprev || !index->pprev->phashBlock))
        return false;
    return index->nHeight == 0 ||
        uint256_eq(&block->header.hashPrevBlock, index->pprev->phashBlock);
}

static bool compact_block_to_json(const struct block_index *index,
                                  const struct block *block,
                                  struct json_value *out)
{
    json_set_object(out);
    bool ok = json_push_kv_int(out, "height", index->nHeight) &&
        compact_push_hash(out, "hash", index->phashBlock) &&
        compact_push_hash(out, "prev_hash", &block->header.hashPrevBlock) &&
        json_push_kv_int(out, "time", block->header.nTime) &&
        compact_push_hash(out, "sapling_root",
                          &block->header.hashFinalSaplingRoot) &&
        compact_push_transactions(out, block);
    return ok;
}

static bool compact_size_admits(const struct json_value *block,
                                const struct json_value *result,
                                size_t current, size_t *next)
{
    size_t block_size = json_write(block, NULL, 0);
    size_t comma = json_size(result) == 0 ? 0 : 1;
    if (current > ZCL_COMPACT_BLOCKS_MAX_RESPONSE_BYTES ||
        comma > ZCL_COMPACT_BLOCKS_MAX_RESPONSE_BYTES - current)
        return false;
    size_t remaining = ZCL_COMPACT_BLOCKS_MAX_RESPONSE_BYTES - current - comma;
    if (block_size > remaining)
        return false;
    *next = current + comma + block_size;
    return true;
}

static bool compact_append_height(struct blockchain_context *ctx, int height,
                                  struct json_value *result, size_t *used)
{
    char message[128];
    struct block_index *index = active_chain_at(&ctx->main_state->chain_active,
                                                height);
    if (!index || !index->phashBlock) {
        snprintf(message, sizeof(message),
                 "Active-chain block index unavailable at height %d", height);
        return compact_rpc_error(result, RPC_INTERNAL_ERROR, message);
    }
    struct block block;
    block_init(&block);
    if (!ctx->datadir || !read_block_from_disk_index(&block, index, ctx->datadir)) {
        block_free(&block);
        snprintf(message, sizeof(message),
                 "Block body unavailable at height %d", height);
        return compact_rpc_error(result, RPC_INTERNAL_ERROR, message);
    }
    bool identity_ok = compact_block_identity_matches(index, &block);
    if (!identity_ok) {
        block_free(&block);
        snprintf(message, sizeof(message),
                 "Block body failed identity verification at height %d", height);
        return compact_rpc_error(result, RPC_VERIFY_ERROR, message);
    }
    struct json_value compact = {0};
    bool built = compact_block_to_json(index, &block, &compact);
    block_free(&block);
    if (!built) {
        json_free(&compact);
        return compact_rpc_error(result, RPC_OUT_OF_MEMORY,
                                 "Compact block response allocation failed");
    }
    size_t next = 0;
    bool fits = compact_size_admits(&compact, result, *used, &next);
    if (!fits) {
        json_free(&compact);
        return compact_rpc_error(result, RPC_INVALID_PARAMS,
            "Compact block response exceeds 4194304-byte limit; request fewer blocks");
    }
    bool appended = json_push_back(result, &compact);
    json_free(&compact);
    if (!appended)
        return compact_rpc_error(result, RPC_OUT_OF_MEMORY,
                                 "Compact block response allocation failed");
    *used = next;
    return true;
}

static bool compact_range_valid(int64_t start, int64_t end,
                                struct json_value *result)
{
    if (start < 0 || end < 0)
        return compact_rpc_error(result, RPC_INVALID_PARAMS,
                                 "Block heights must be non-negative");
    if (end < start)
        return compact_rpc_error(result, RPC_INVALID_PARAMS,
                                 "End height must not be below start height");
    if (end - start >= ZCL_COMPACT_BLOCKS_MAX_PER_CALL)
        return compact_rpc_error(result, RPC_INVALID_PARAMS,
                                 "Compact block range exceeds 100 blocks");
    return true;
}

bool rpc_getcompactblocks(const struct json_value *params, bool help,
                          struct json_value *result)
{
    RPC_HELP(help, result,
        "getcompactblocks start_height end_height\n"
        "Return at most 100 verified active-chain blocks with only Sapling "
        "transactions and 52-byte compact ciphertext prefixes.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 2, 2);
    int64_t start = rpc_require_int(&p, 0, "start_height");
    int64_t end = rpc_require_int(&p, 1, "end_height");
    if (rpc_params_invalid(&p))
        return compact_rpc_error(result, RPC_INVALID_PARAMS, p.error);
    if (!compact_range_valid(start, end, result))
        return false; // raw-return-ok:compact_range_valid logs the typed refusal

    struct blockchain_context *ctx = blockchain_ctx();
    if (!ctx || !ctx->main_state)
        return compact_rpc_error(result, RPC_INTERNAL_ERROR,
                                 "Blockchain state is not initialized");
    int32_t tip = reducer_frontier_provable_tip_cached();
    if (start > tip || end > tip)
        return compact_rpc_error(result, RPC_INVALID_PARAMS,
                                 "Block height above provable tip");
    if (!ctx->datadir)
        return compact_rpc_error(result, RPC_INTERNAL_ERROR,
                                 "Block body storage is not initialized");

    json_set_array(result);
    size_t used = 2;
    for (int64_t height = start; height <= end; height++) {
        if (!compact_append_height(ctx, (int)height, result, &used))
            return false; // raw-return-ok:compact_append_height logs the typed refusal
    }
    size_t actual = json_write(result, NULL, 0);
    if (actual != used || actual > ZCL_COMPACT_BLOCKS_MAX_RESPONSE_BYTES)
        return compact_rpc_error(result, RPC_INTERNAL_ERROR,
                                 "Compact block response size check failed");
    return true;
}
