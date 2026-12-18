/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

/* z_gettreestate: the Sapling commitment tree frontier a light wallet needs
 * to start witnessing notes from its birthday height.
 *
 * Read-only. No wallet access and no chain, store or disk mutation: the
 * frontier is read from the reducer's verified anchor rows (keyed by root,
 * over an independent read-only consensus.db connection) or, failing that,
 * from node.db's persisted node_state copy, and is served only when its
 * recomputed root equals the block header's hashFinalSaplingRoot. The live
 * main_state tree is not read: no lock guards it against the rebuild
 * thread, so a copy of it could be torn. */

#include "blockchain_controller_treestate.h"
#include "blockchain_controller_internal.h"
#include "base/hex.h"
#include "chain/chain.h"
#include "chain/chainparams.h"
#include "consensus/params.h"
#include "controllers/strong_params.h"
#include "core/core_io.h"
#include "core/serialize.h"
#include "core/uint256.h"
#include "jobs/reducer_frontier.h"
#include "models/database.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "rpc/protocol.h"
#include "sapling/incremental_merkle_tree.h"
#include "storage/anchor_kv.h"
#include "storage/node_db_runtime.h"
#include "storage/progress_store.h"
#include "util/log_macros.h"

#include <sqlite3.h>
#include <stdint.h>
#include <string.h>

#define TS_METHOD "z_gettreestate"
/* node_state values are copied truncated to the buffer; a full buffer is
 * treated as a truncated (unusable) copy. */
#define TS_COPY_BUF_BYTES 2048
#define TS_DB_TRY_ATTEMPTS 5
#define TS_DB_TRY_SLEEP_MS 10

enum ts_arg { TS_ARG_BAD, TS_ARG_HEIGHT, TS_ARG_HASH };
enum ts_load { TS_LOAD_OK, TS_LOAD_MISSING, TS_LOAD_STORE_ERROR };

static bool ts_refuse(struct json_value *result, int code, const char *message)
{
    json_free(result);
    json_rpc_error_full(result, code, message, TS_METHOD);
    LOG_FAIL("blockchain", "z_gettreestate: %s (code %d)", message, code);
}

/* -- Parameter --------------------------------------------- */

static bool ts_all_digits(const char *s)
{
    if (!*s)
        return false;
    for (const char *c = s; *c; c++)
        if (*c < '0' || *c > '9')
            return false;
    return true;
}

/* zclassicd form: exactly 64 characters is a block hash; anything shorter
 * must be decimal digits only (no sign, space or exponent). */
static enum ts_arg ts_parse_text(const char *s, int64_t *height,
                                 struct uint256 *hash)
{
    size_t n = strlen(s);
    if (n == 64)
        return parse_hash_str(s, hash) ? TS_ARG_HASH : TS_ARG_BAD;
    if (n > 64 || !ts_all_digits(s))
        return TS_ARG_BAD;
    return zcl_parse_i64(s, height) ? TS_ARG_HEIGHT : TS_ARG_BAD;
}

static enum ts_arg ts_parse_arg(const struct json_value *params,
                                int64_t *height, struct uint256 *hash)
{
    if (!params || params->type != JSON_ARR || json_size(params) != 1)
        return TS_ARG_BAD;
    const struct json_value *v = json_at(params, 0);
    if (v && v->type == JSON_INT) {
        *height = json_get_int(v);
        return TS_ARG_HEIGHT;
    }
    const char *s = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    return s ? ts_parse_text(s, height, hash) : TS_ARG_BAD;
}

/* -- Active-chain block ----------------------------------- */

static struct block_index *ts_active_at(struct main_state *ms, int64_t height)
{
    if (height < 0 || height > (int64_t)reducer_frontier_provable_tip_cached())
        return NULL;
    struct block_index *bi = active_chain_at(&ms->chain_active, (int)height);
    return bi && bi->phashBlock && bi->nHeight == height ? bi : NULL;
}

/* A known hash names a block here only when the active chain holds that
 * same hash at its height, at or below the provable tip. */
static struct block_index *ts_active_by_hash(struct main_state *ms,
                                             const struct uint256 *hash)
{
    struct block_index *bi = block_map_find(&ms->map_block_index, hash);
    if (!bi || bi->nHeight < 0)
        return NULL;
    struct block_index *member = ts_active_at(ms, bi->nHeight);
    return member && uint256_eq(member->phashBlock, hash) ? member : NULL;
}

static bool ts_resolve(struct main_state *ms, const struct json_value *params,
                       struct block_index **out, struct json_value *result)
{
    int64_t height = -1;
    struct uint256 hash;
    memset(&hash, 0, sizeof(hash));
    enum ts_arg kind = ts_parse_arg(params, &height, &hash);
    if (kind == TS_ARG_BAD)
        return ts_refuse(result, RPC_INVALID_PARAMS,
            "hash_or_height must be a non-negative block height or a "
            "64-hex block hash");
    if (kind == TS_ARG_HASH) {
        *out = ts_active_by_hash(ms, &hash);
        return *out ? true : ts_refuse(result, RPC_INVALID_ADDRESS_OR_KEY,
                                       "Block not found");
    }
    if (height < 0)
        return ts_refuse(result, RPC_INVALID_PARAMS,
                         "Block height must be non-negative");
    *out = ts_active_at(ms, height);
    return *out ? true : ts_refuse(result, RPC_INVALID_PARAMS,
                                   "Block height out of range");
}

/* -- Header root ------------------------------------------ */

static bool ts_pre_sapling(const struct block_index *bi)
{
    return !consensus_network_upgrade_active(&chain_params_get()->consensus,
                                             bi->nHeight, UPGRADE_SAPLING);
}

/* The header's committed root. A slim index entry may carry a zero root;
 * only then is the durable header read, and only a header that hashes to
 * this block's hash is believed. */
static bool ts_header_root(const struct block_index *bi, struct uint256 *root)
{
    *root = bi->hashFinalSaplingRoot;
    if (!uint256_is_null(root))
        return true;
    struct block_header durable;
    struct uint256 got;
    if (!node_db_runtime_load_header_by_hash_height(
            bi->nHeight, bi->phashBlock->data, &durable) ||
        durable.nSolutionSize > MAX_SOLUTION_SIZE)
        return false;
    block_header_get_hash(&durable, &got);
    if (!uint256_eq(&got, bi->phashBlock))
        return false; // raw-return-ok:caller logs and fills ts_refuse error
    *root = durable.hashFinalSaplingRoot;
    return !uint256_is_null(root);
}

static bool ts_tree_matches(const struct incremental_merkle_tree *tree,
                            const struct uint256 *root)
{
    struct uint256 got;
    incremental_tree_root(tree, &got);
    return uint256_eq(&got, root);
}

/* -- Frontier sources ------------------------------------- */

/* Reducer anchor rows, keyed by root; anchor_kv_get rejects a row whose blob
 * does not hash back to its key. A read-only connection keeps this off the
 * reducer's transaction lock. */
static enum ts_load ts_load_anchor(const struct uint256 *root,
                                   struct incremental_merkle_tree *tree)
{
    sqlite3 *rdb = progress_store_open_reader();
    if (!rdb)
        return TS_LOAD_MISSING;
    enum anchor_kv_lookup_result r =
        anchor_kv_get(rdb, ANCHOR_POOL_SAPLING, root, tree, NULL);
    sqlite3_close(rdb);
    if (r == ANCHOR_KV_FOUND)
        return TS_LOAD_OK;
    return r == ANCHOR_KV_ERROR ? TS_LOAD_STORE_ERROR : TS_LOAD_MISSING;
}

/* Bounded: a node.db mutex held by a stuck reader reports the copy absent
 * rather than parking this RPC worker behind it. */
static bool ts_read_copy_bytes(struct node_db *ndb, uint8_t *buf, size_t *len)
{
    sqlite3_mutex *mu = sqlite3_db_mutex(ndb->db);
    bool held = false;
    for (int i = 0; mu && i < TS_DB_TRY_ATTEMPTS && !held; i++) {
        held = sqlite3_mutex_try(mu) == SQLITE_OK;
        if (!held)
            platform_sleep_ms(TS_DB_TRY_SLEEP_MS);
    }
    if (!held)
        return false;
    bool ok = node_db_state_get(ndb, "sapling_tree", buf, TS_COPY_BUF_BYTES,
                                len);
    sqlite3_mutex_leave(mu);
    return ok && *len > 0 && *len < TS_COPY_BUF_BYTES;
}

/* node.db's persisted frontier copy: usable only when it decodes exactly
 * and its own root is the requested header root. */
static bool ts_load_copy(const struct uint256 *root,
                         struct incremental_merkle_tree *tree)
{
    struct node_db *ndb = blockchain_ctx()->node_db;
    uint8_t buf[TS_COPY_BUF_BYTES];
    size_t len = 0;
    if (!ndb || !ndb->open || !ndb->db || !ts_read_copy_bytes(ndb, buf, &len))
        return false;
    struct byte_stream s;
    stream_init_from_data(&s, buf, len);
    sapling_tree_init(tree);
    bool decoded = incremental_tree_deserialize(tree, &s) && !s.error &&
                   stream_remaining(&s) == 0;
    return decoded && ts_tree_matches(tree, root);
}

static bool ts_load_post_sapling(const struct block_index *bi,
                                 struct incremental_merkle_tree *tree,
                                 struct uint256 *root,
                                 struct json_value *result)
{
    if (!ts_header_root(bi, root))
        return ts_refuse(result, RPC_DATABASE_ERROR,
            "Block header Sapling root is unavailable; the frontier "
            "cannot be verified");
    enum ts_load r = ts_load_anchor(root, tree);
    if (r == TS_LOAD_STORE_ERROR)
        return ts_refuse(result, RPC_DATABASE_ERROR,
            "Sapling anchor store read failed or its frontier row is "
            "corrupt");
    if (r != TS_LOAD_OK && !ts_load_copy(root, tree))
        return ts_refuse(result, RPC_DATABASE_ERROR,
            "Sapling tree state for this block is not held by this node");
    if (!ts_tree_matches(tree, root))
        return ts_refuse(result, RPC_DATABASE_ERROR,
            "Sapling frontier root does not match the block header");
    return true;
}

/* Before Sapling activation the tree is empty by protocol. A header that
 * nevertheless commits a non-empty root is refused, not papered over. */
static bool ts_load_frontier(const struct block_index *bi,
                             struct incremental_merkle_tree *tree,
                             struct uint256 *root, struct json_value *result)
{
    if (!ts_pre_sapling(bi))
        return ts_load_post_sapling(bi, tree, root, result);
    sapling_tree_init(tree);
    incremental_tree_root(tree, root);
    if (!uint256_is_null(&bi->hashFinalSaplingRoot) &&
        !uint256_eq(&bi->hashFinalSaplingRoot, root))
        return ts_refuse(result, RPC_DATABASE_ERROR,
            "Pre-Sapling block header commits a non-empty Sapling root");
    return true;
}

/* -- Reply ------------------------------------------------ */

/* The canonical re-encoding of the verified tree, never the stored bytes. */
static bool ts_state_hex(const struct incremental_merkle_tree *tree,
                         char hex[2 * ZCL_TREESTATE_MAX_STATE_BYTES + 1])
{
    struct byte_stream s;
    stream_init(&s, ZCL_TREESTATE_MAX_STATE_BYTES);
    bool ok = incremental_tree_serialize(tree, &s) && !s.error &&
              s.size > 0 && s.size <= ZCL_TREESTATE_MAX_STATE_BYTES;
    if (ok)
        zcl_hex_encode(s.data, s.size, hex);
    stream_free(&s);
    return ok;
}

static bool ts_push_sapling(struct json_value *result, const char *root_hex,
                            const char *state_hex)
{
    struct json_value commitments = {0}, sapling = {0};
    json_set_object(&commitments);
    json_set_object(&sapling);
    bool ok = json_push_kv_str(&commitments, "finalRoot", root_hex) &&
              json_push_kv_str(&commitments, "finalState", state_hex) &&
              json_push_kv(&sapling, "commitments", &commitments) &&
              json_push_kv(result, "sapling", &sapling);
    json_free(&commitments);
    json_free(&sapling);
    return ok;
}

static bool ts_reply(const struct block_index *bi,
                     const struct incremental_merkle_tree *tree,
                     const struct uint256 *root, struct json_value *result)
{
    char state_hex[2 * ZCL_TREESTATE_MAX_STATE_BYTES + 1];
    char hash_hex[65], root_hex[65];
    if (!ts_state_hex(tree, state_hex))
        return ts_refuse(result, RPC_INTERNAL_ERROR,
                         "Sapling frontier could not be encoded");
    uint256_get_hex(bi->phashBlock, hash_hex);
    uint256_get_hex(root, root_hex);
    json_free(result);
    json_set_object(result);
    bool ok = json_push_kv_str(result, "network",
                               chain_params_get()->strNetworkID) &&
              json_push_kv_int(result, "height", bi->nHeight) &&
              json_push_kv_str(result, "hash", hash_hex) &&
              json_push_kv_int(result, "time", (int64_t)bi->nTime) &&
              ts_push_sapling(result, root_hex, state_hex);
    return ok ? true : ts_refuse(result, RPC_OUT_OF_MEMORY,
                                 "z_gettreestate reply could not be built");
}

bool rpc_z_gettreestate(const struct json_value *params, bool help,
                        struct json_value *result)
{
    RPC_HELP(help, result,
             "z_gettreestate \"hash_or_height\"\n"
             "Returns the Sapling note commitment tree frontier of an "
             "active-chain block (height or 64-hex hash) at or below the "
             "provable tip: {network, height, hash, time, sapling: "
             "{commitments: {finalRoot, finalState}}}. The frontier is "
             "served only when its root equals the header's "
             "hashFinalSaplingRoot.");
    struct main_state *ms = blockchain_ctx()->main_state;
    if (!ms)
        return ts_refuse(result, RPC_IN_WARMUP, "Not initialized");
    struct block_index *bi = NULL;
    struct incremental_merkle_tree tree;
    struct uint256 root;
    if (!ts_resolve(ms, params, &bi, result) ||
        !ts_load_frontier(bi, &tree, &root, result))
        return false; // raw-return-ok:ts_refuse logged and filled the error
    return ts_reply(bi, &tree, &root, result);
}
