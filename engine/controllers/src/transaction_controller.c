/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "controllers/wallet_private_broadcast.h"
#include "controllers/transaction_v6_rpc.h"
#include "controllers/transaction_controller_internal.h"
#include "models/tx_index.h"
#include "services/txindex_projection_service.h"
#include "services/research_rules_tip.h"
#include <inttypes.h>
#include <math.h>

struct rawtx_context g_rawtx_ctx = {0};

void rpc_rawtx_set_state(struct main_state *ms, struct tx_mempool *mp,
                          struct coins_view_cache *coins_tip,
                          const char *datadir)
{
    struct rawtx_context *ctx = rawtx_ctx();
    ctx->main_state = ms;
    ctx->mempool = mp;
    ctx->coins_tip = coins_tip;
    if (datadir && datadir[0]) {
        (void)snprintf(ctx->datadir_storage, sizeof(ctx->datadir_storage),
                       "%s", datadir);
        ctx->datadir = ctx->datadir_storage;
    } else {
        ctx->datadir_storage[0] = '\0';
        ctx->datadir = NULL;
    }
}

void rpc_rawtx_set_keystore(struct basic_keystore *ks)
{
    rawtx_ctx()->keystore = ks;
}

void rpc_rawtx_set_connman(struct connman *cm)
{
    rawtx_ctx()->connman = cm;
}

static bool rawtx_node_db_position_valid(const struct db_tx_index *row)
{
    return row->block_height >= 0 && row->tx_index >= 0;
}

static bool rawtx_node_db_locator_on_chain(struct block_index *bi,
                                           struct db_tx_index *row)
{
    return bi && bi->phashBlock &&
           memcmp(row->block_hash, bi->phashBlock->data,
                  sizeof(row->block_hash)) == 0;
}

static bool rawtx_block_vtx_matches(struct block *blk, int tx_index,
                                    const struct uint256 *hash)
{
    return (size_t)tx_index < blk->num_vtx &&
           uint256_cmp(&blk->vtx[tx_index].hash, hash) == 0;
}

/* The canonical node database already records every transaction's active-
 * chain height and index while a block is finalized.  Treat that row only as
 * a locator: the block hash, body position, and transaction hash are all
 * checked against the active chain before bytes are returned.  This makes a
 * confirmed shielded-only transaction findable even when the optional legacy
 * txindex is disabled and no transparent coin exists to locate it. */
static bool rawtx_find_in_node_db(struct rawtx_context *ctx,
                                  const struct uint256 *hash,
                                  struct transaction *tx,
                                  struct uint256 *hash_block)
{
    struct node_db *ndb = rawtx_node_db();
    struct db_tx_index row;
    if (!ctx || !hash || !tx || !hash_block || !ctx->main_state ||
        !ctx->datadir || !ndb || !ndb->open ||
        !db_tx_find(ndb, hash->data, &row))
        return false;

    if (!rawtx_node_db_position_valid(&row)) {
        LOG_WARN("rawtx", "node-db locator rejected negative position "
                 "(height=%d tx_index=%d)", row.block_height, row.tx_index);
        return false;
    }

    struct block_index *bi = active_chain_at(
        &ctx->main_state->chain_active, row.block_height);
    if (!rawtx_node_db_locator_on_chain(bi, &row)) {
        LOG_WARN("rawtx", "node-db locator is not on the active chain "
                 "(height=%d tx_index=%d)", row.block_height, row.tx_index);
        return false;
    }

    struct block blk;
    block_init(&blk);
    bool found = false;
    if (read_block_from_disk_index(&blk, bi, ctx->datadir) &&
        rawtx_block_vtx_matches(&blk, row.tx_index, hash)) {
        struct uint256 body_hash;
        block_header_get_hash(&blk.header, &body_hash);
        if (uint256_cmp(&body_hash, bi->phashBlock) == 0) {
            transaction_free(tx);
            transaction_init(tx);
            transaction_copy(tx, &blk.vtx[row.tx_index]);
            *hash_block = body_hash;
            found = true;
        } else {
            LOG_WARN("rawtx", "node-db locator body hash mismatch "
                     "(height=%d tx_index=%d)", row.block_height,
                     row.tx_index);
        }
    }
    block_free(&blk);
    return found;
}

static bool rpc_getrawtransaction_find_in_mempool(struct rawtx_context *ctx,
                                                  struct uint256 *hash,
                                                  struct transaction *tx)
{
    return ctx->mempool && tx_mempool_lookup(ctx->mempool, hash, tx);
}

static bool rpc_getrawtransaction_find_in_node_and_wallets(
    struct rawtx_context *ctx, struct uint256 *hash, struct transaction *tx,
    struct uint256 *hash_block, bool found)
{
    /* 1a. The canonical finalized-block projection is the normal confirmed
     * lookup path.  The independent indexes below remain useful fallbacks,
     * but a snapshot-seeded node need not rebuild from genesis before it can
     * answer for a transaction already present in its verified chain. */
    if (!found)
        found = rawtx_find_in_node_db(ctx, hash, tx, hash_block);

    /* Wallet-owned transactions are projected synchronously from the exact
     * finalized body before the global transaction index is guaranteed to
     * catch up. */
    if (!found)
        found = rawtx_find_in_wallet_db(ctx, hash, tx, hash_block);

    if (!found)
        found = rawtx_find_by_wallet_note(ctx, hash, tx, hash_block);

    if (!found)
        found = rawtx_find_in_wallet(ctx, hash, tx, hash_block);

    return found;
}

static bool rpc_getrawtransaction_find_in_projection(
    struct rawtx_context *ctx, struct uint256 *hash, struct transaction *tx,
    struct uint256 *hash_block, bool found)
{
    /* 1b. Check the txindex projection when present (first-class, integrity-
     * tagged). A hit locates (height, tx_n) directly; a behind/absent/busy
     * result never asserts "not found" here — it falls through to the paths
     * below, so a lagging projection is never silently wrong. */
    if (!found && ctx->main_state && ctx->datadir) {
        int64_t pi_height = -1, pi_tx_n = -1, pi_cursor = -1;
        uint8_t pi_block_hash[32];
        enum txindex_read_status pst = txindex_projection_read_locate(
            hash->data, &pi_height, pi_block_hash, &pi_tx_n, &pi_cursor);
        if (pst == TXINDEX_READ_FOUND && pi_height >= 0 && pi_tx_n >= 0) {
            struct block_index *bi = active_chain_at(
                &ctx->main_state->chain_active, (int)pi_height);
            if (bi) {
                struct block blk;
                block_init(&blk);
                if (read_block_from_disk_index(&blk, bi, ctx->datadir) &&
                    (size_t)pi_tx_n < blk.num_vtx &&
                    uint256_cmp(&blk.vtx[pi_tx_n].hash, hash) == 0) {
                    transaction_free(tx);
                    transaction_init(tx);
                    transaction_copy(tx, &blk.vtx[pi_tx_n]);
                    block_header_get_hash(&blk.header, hash_block);
                    found = true;
                }
                block_free(&blk);
            }
        }
    }
    return found;
}

static bool rpc_getrawtransaction_index_ready(
    const struct block_tree_db *btdb, struct rawtx_context *ctx)
{
    return btdb && ctx->main_state && ctx->main_state->fTxIndex;
}

static void rpc_getrawtransaction_index_block_hash(struct rawtx_context *ctx,
                                                   struct disk_tx_pos *pos,
                                                   struct uint256 *hash_block)
{
    /* pread-based reads: no shared FILE* cache, no lock, and no
     * silently-unchecked fseek — each read names its absolute
     * position. */
    unsigned char hdr_buf[256];
    ssize_t hdr_read = disk_block_pread(ctx->datadir, &pos->block_pos,
                                        "blk", hdr_buf, sizeof(hdr_buf));
    if (hdr_read > 0) {
        struct byte_stream hs;
        stream_init_from_data(&hs, hdr_buf, (size_t)hdr_read);
        struct block_header bh;
        block_header_deserialize(&bh, &hs);
        block_header_get_hash(&bh, hash_block);
    }
}

static bool rpc_getrawtransaction_read_indexed_tx(struct rawtx_context *ctx,
                                                  struct disk_block_pos *tx_pos,
                                                  struct transaction *tx)
{
    bool found = false;
    const size_t tx_cap = 2 * 1024 * 1024;
    unsigned char *tx_buf = zcl_malloc(tx_cap, "rawtx disk read");
    if (tx_buf) {
        ssize_t tx_read = disk_block_pread(ctx->datadir, tx_pos, "blk",
                                           tx_buf, tx_cap);
        if (tx_read > 0) {
            struct byte_stream ts;
            stream_init_from_data(&ts, tx_buf, (size_t)tx_read);
            transaction_free(tx);
            transaction_init(tx);
            if (transaction_deserialize(tx, &ts))
                found = true;
        }
        free(tx_buf);
    }
    return found;
}

static bool rpc_getrawtransaction_coins_ready(struct rawtx_context *ctx)
{
    return ctx->coins_tip && ctx->main_state && ctx->datadir;
}

static bool rpc_getrawtransaction_find_in_coin_block(struct rawtx_context *ctx,
                                                     struct uint256 *hash,
                                                     struct transaction *tx,
                                                     struct uint256 *hash_block)
{
    bool found = false;
    struct coins entry;
    coins_init(&entry);
    if (coins_view_cache_get_coins(ctx->coins_tip, hash, &entry)) {
        if (entry.height > 0) {
            struct block_index *bi = active_chain_at(
                &ctx->main_state->chain_active, entry.height);
            if (bi) {
                struct block blk;
                block_init(&blk);
                if (read_block_from_disk_index(&blk, bi, ctx->datadir)) {
                    for (size_t i = 0; i < blk.num_vtx; i++) {
                        if (uint256_cmp(&blk.vtx[i].hash, hash) == 0) {
                            transaction_free(tx);
                            transaction_init(tx);
                            transaction_copy(tx, &blk.vtx[i]);
                            block_header_get_hash(&blk.header,
                                                  hash_block);
                            found = true;
                            break;
                        }
                    }
                }
                block_free(&blk);
            }
        }
        coins_free(&entry);
    }
    return found;
}

static bool rpc_tx_output_amounts(const struct transaction *tx, struct json_value *entry)
{
    const struct json_value *outputs = json_get(entry, "vout");
    if (!outputs || outputs->type != JSON_ARR || json_size(outputs) != tx->num_vout) return false;
    for (size_t i = 0; i < tx->num_vout; i++) {
        struct json_value *row = &outputs->children[i];
        struct json_value *value = json_get_mut(row, "value");
        if (!value) return false;
        json_set_fixed8(value, tx->vout[i].value);
        if (!json_push_kv_int(row, "valueZat", tx->vout[i].value)) return false;
    }
    return true;
}

static bool rpc_tx_complete_wire(const struct transaction *tx, size_t length)
{
    if (!length || length % 2) return false;
    struct byte_stream wire;
    stream_init(&wire, length / 2);
    bool ok = !wire.error && transaction_serialize_wire(tx, &wire) &&
              !wire.error && wire.size == length / 2;
    stream_free(&wire);
    return ok;
}

static bool rpc_tx_wire_fields(const struct transaction *tx, struct json_value *entry)
{
    const char *wire = json_get_str(json_get(entry, "hex"));
    size_t length = strlen(wire);
    if (!rpc_tx_complete_wire(tx, length) || !json_push_kv_int(entry, "size", (int64_t)(length / 2)) ||
        !json_push_kv_bool(entry, "overwintered", tx->overwintered)) {
        LOG_FAIL("tx", "could not verify or render transaction wire metadata");
    }
    if (tx->overwintered) {
        char group[9];
        snprintf(group, sizeof(group), "%08" PRIx32, tx->version_group_id);
        if (!json_push_kv_str(entry, "versiongroupid", group)) return false;
    }
    return rpc_tx_output_amounts(tx, entry);
}

/* Public v4 Sapling amounts are signed zatoshis; omit absent bundles. */
static bool rpc_tx_sapling_fields(const struct transaction *tx, struct json_value *result)
{
    if (!tx->overwintered || tx->version != SAPLING_TX_VERSION ||
        tx->version_group_id != SAPLING_VERSION_GROUP_ID) return true;
    if (!json_push_kv_fixed8(result, "valueBalance", tx->value_balance)) {
        LOG_FAIL("tx", "could not render the Sapling valueBalance field");
    }
    if ((tx->num_shielded_spend || tx->num_shielded_output) &&
        !(json_push_kv_int(result, "sapling_spends", (int64_t)tx->num_shielded_spend) &&
          json_push_kv_int(result, "sapling_outputs", (int64_t)tx->num_shielded_output) &&
          json_push_kv_int(result, "sapling_value_balance_zat", tx->value_balance)))
        return false;
    return rpc_push_sapling_descriptions(result, tx);
}

static bool rpc_tx_to_json(const struct transaction *tx, const struct uint256 *block,
                           struct json_value *result)
{
    tx_to_json(tx, block, result);
    if (!rpc_tx_wire_fields(tx, result)) return false;
    if (!rpc_push_joinsplit_descriptions(result, tx)) {
        LOG_FAIL("tx", "could not render public JoinSplit descriptions");
    }
    if (tx->overwintered && (tx->version == OVERWINTER_TX_VERSION ||
                            tx->version == SAPLING_TX_VERSION) &&
        !json_push_kv_int(result, "expiryheight", (int64_t)tx->expiry_height))
        return false;
    return rpc_tx_sapling_fields(tx, result);
}

bool rpc_render_block_tx(const struct transaction *tx, struct json_value *result)
{
    if (tx->version == IRONWOOD_TX_VERSION || tx->v6_wire.data || tx->v6_wire.size)
        return transaction_v6_rpc_lookup(tx, &tx->hash, NULL, 0, true, result);
    struct uint256 null_hash;
    uint256_set_null(&null_hash);
    return rpc_tx_to_json(tx, &null_hash, result);
}

static bool render_located_tx(struct rawtx_context *ctx, const struct transaction *tx,
                              const struct uint256 *hash, const struct uint256 *hash_block,
                              int verbose, struct json_value *result)
{
    if (tx->version == IRONWOOD_TX_VERSION || tx->v6_wire.data || tx->v6_wire.size) {
        return transaction_v6_rpc_lookup(tx, hash, hash_block,
            verbose ? rawtx_confirmations(ctx, hash_block) : 0, verbose != 0, result);
    }
    if (verbose == 0) {
        char *hex = zcl_malloc(2 * 1024 * 1024, "tx_hex_buf");
        if (!hex) {
            json_set_str(result, "Out of memory");
            LOG_FAIL("tx", "getrawtransaction: malloc failed for hex buffer");
            return false;
        }
        size_t hex_len = encode_hex_tx(tx, hex, 2 * 1024 * 1024);
        if (!hex_len || hex_len >= 2 * 1024 * 1024) {
            free(hex);
            json_set_str(result, "Transaction hex unavailable or over the response limit");
            return false;
        }
        json_set_str(result, hex);
        free(hex);
    } else {
        if (!rpc_tx_to_json(tx, hash_block, result)) {
            json_set_str(result, "TX rendering failed");
            return false;
        }
        json_push_kv_int(result, "confirmations",
                         rawtx_confirmations(ctx, hash_block));
    }

    return true;
}

static bool rpc_getrawtransaction(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    struct rawtx_context *ctx = rawtx_ctx();
    RPC_HELP(help, result,
        "getrawtransaction \"txid\" ( verbose )\n"
        "Return the raw transaction data.\n"
        "Arguments:\n"
        "1. \"txid\"    (string, required) The transaction id\n"
        "2. verbose   (numeric, optional, default=0) "
        "If 0, return hex; if 1, return JSON object");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 2);
    const char *txid_str = rpc_require_str(&p, 0, "txid");
    int verbose = (int)rpc_permit_int(&p, 1, "verbose", 0);
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); return false; }

    struct uint256 hash;
    if (!parse_hash_str(txid_str, &hash)) {
        json_set_str(result, "Invalid txid format");
        return false;
    }

    struct transaction tx;
    transaction_init(&tx);
    struct uint256 hash_block;
    uint256_set_null(&hash_block);
    bool found = false;

    /* 1. Check mempool */
    found = rpc_getrawtransaction_find_in_mempool(ctx, &hash, &tx);

    found = rpc_getrawtransaction_find_in_node_and_wallets(
        ctx, &hash, &tx, &hash_block, found);

    found = rpc_getrawtransaction_find_in_projection(
        ctx, &hash, &tx, &hash_block, found);

    /* 2. Check txindex for O(1) disk lookup */
    extern struct block_tree_db *g_active_block_tree;
    if (!found &&
        rpc_getrawtransaction_index_ready(g_active_block_tree, ctx)) {
        struct disk_tx_pos pos;
        if (block_tree_db_read_tx_index(g_active_block_tree, &hash, &pos)) {
            rpc_getrawtransaction_index_block_hash(ctx, &pos, &hash_block);
            struct disk_block_pos tx_pos = pos.block_pos;
            if (pos.nTxOffset <= UINT32_MAX - tx_pos.nPos) {
                tx_pos.nPos += pos.nTxOffset;
                found = rpc_getrawtransaction_read_indexed_tx(
                    ctx, &tx_pos, &tx);
            } else {
                LOG_WARN("rawtx", "txindex offset overflow (nPos=%u nTxOffset=%u)",
                         pos.block_pos.nPos, pos.nTxOffset);
            }
        }
    }

    /* Index projections are derived and can briefly lag the authoritative
     * reducer. Keep newly confirmed transactions queryable during that gap. */
    if (!found)
        found = rawtx_find_in_recent_chain(ctx, &hash, &tx, &hash_block);

    /* 3. Fallback: use coins DB to find block, then scan block */
    if (!found && rpc_getrawtransaction_coins_ready(ctx)) {
        if (!rpc_require_chainstate_lookup_ready(ctx->main_state, result,
                "getrawtransaction", "Chainstate lookup")) {
            transaction_free(&tx);
            return false;
        }
        found = rpc_getrawtransaction_find_in_coin_block(ctx, &hash, &tx,
                                                         &hash_block);
    }

    if (!found) {
        transaction_free(&tx);
        json_set_str(result, "Transaction not found");
        return false;
    }

    bool ok = render_located_tx(ctx, &tx, &hash, &hash_block, verbose, result);
    transaction_free(&tx);
    return ok;
}

static bool rpc_decoderawtransaction(const struct json_value *params, bool help,
                                      struct json_value *result)
{
    const struct chain_research_descriptor *profile = chain_research_profile_current();
    bool private_research = profile &&
        chain_params_get() == profile->chain;
    if (help && private_research) {
        json_set_str(result,
            "decoderawtransaction \"hexstring\"\n"
            "Return a JSON object representing the serialized transaction.\n"
            "Ironwood research v6 decoding inspects wire data without validating proofs.\n"
            "ironwood_value_balance_zat is signed zatoshis (positive exits, negative deposits); absent without an Ironwood bundle.\n"
            "Arguments:\n"
            "1. \"hexstring\" (string, required) The transaction hex string");
        return true;
    }
    RPC_HELP(help, result,
        "decoderawtransaction \"hexstring\"\n"
        "Return a JSON object representing the serialized transaction.\n"
        "Arguments:\n"
        "1. \"hexstring\" (string, required) The transaction hex string");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 1);
    const char *hex_str = rpc_require_str(&p, 0, "hexstring");
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); return false; }
    if (private_research && strncmp(hex_str, "06000080", 8) == 0) {
        enum v6_rpc_status status = transaction_v6_rpc_decode(hex_str, result);
        if (status == V6_RPC_OK) return true;
        json_set_str(result, status == V6_RPC_RESOURCE ?
            "TX inspection exceeds local resource limits" : "TX decode failed");
        return false;
    }
    struct transaction tx;
    transaction_init(&tx);
    if (!decode_hex_tx(&tx, hex_str)) {
        transaction_free(&tx);
        json_set_str(result, "TX decode failed");
        return false;
    }
    struct uint256 null_hash;
    uint256_set_null(&null_hash);
    bool ok = rpc_tx_to_json(&tx, &null_hash, result);
    transaction_free(&tx);
    if (!ok) json_set_str(result, "TX rendering failed");
    return ok;
}

static const char *rpc_sendrawtransaction_reject_msg(
    enum mempool_accept_result r)
{
    const char *msg;
    switch (r) {
    case MEMPOOL_ACCEPT_INVALID:
        msg = "TX rejected: failed verification "
              "(bad signature, proof, or structure)"; break;
    case MEMPOOL_ACCEPT_DUPLICATE:
        msg = "TX already in mempool"; break;
    case MEMPOOL_ACCEPT_CONFLICT:
        msg = "TX rejected: conflicts with mempool (double-spend)";
        break;
    case MEMPOOL_ACCEPT_BELOW_FEE:
        msg = "TX rejected: insufficient fee"; break;
    case MEMPOOL_ACCEPT_MISSING_INPUTS:
        msg = "TX rejected: inputs missing or already spent"; break;
    case MEMPOOL_ACCEPT_NONFINAL:
        msg = "TX rejected: non-final lock time"; break;
    case MEMPOOL_ACCEPT_EXPIRING_SOON:
        msg = "TX rejected: expiry height is too close"; break;
    case MEMPOOL_ACCEPT_TOO_LONG_CHAIN:
        msg = "TX rejected: too many unconfirmed ancestors"; break;
    case MEMPOOL_ACCEPT_UNVERIFIABLE:
        /* Say what actually happened. Reporting this as "bad
         * signature, proof, or structure" would send an operator
         * hunting a defect in a transaction that is probably fine. */
        msg = "TX not accepted: shielded proof verification is "
              "unavailable right now (verifying keys still loading). "
              "The transaction was not judged invalid — retry shortly";
        break;
    default:
        msg = "TX rejected: failed to add to mempool"; break;
    }
    return msg;
}

static bool rawtx_accept_or_duplicate(struct rawtx_context *ctx,
                                      struct transaction *tx,
                                      const struct uint256 *hash,
                                      struct json_value *result)
{
    if (!ctx->mempool)
        return true;
    enum mempool_accept_result r = accept_to_mempool(
        ctx->mempool, ctx->coins_tip, ctx->main_state,
        chain_params_get(), tx);
    if (r == MEMPOOL_ACCEPT_OK)
        return true;
    if (r == MEMPOOL_ACCEPT_DUPLICATE && tx_mempool_exists(ctx->mempool, hash))
        return true;
    json_set_str(result, rpc_sendrawtransaction_reject_msg(r));
    return false;
}

static bool rpc_sendrawtransaction(const struct json_value *params, bool help,
                                    struct json_value *result)
{
    struct rawtx_context *ctx = rawtx_ctx();
    RPC_HELP(help, result,
        "sendrawtransaction \"hexstring\" ( allowhighfees )\n"
        "Submits raw transaction to local node and network.\n"
        "Arguments:\n"
        "1. \"hexstring\" (string, required) The hex string of the raw tx\n"
        "2. allowhighfees (boolean, optional, default=false)");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 2);
    const char *hex_str = rpc_require_str(&p, 0, "hexstring");
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); return false; }
    if (wallet_private_broadcast_refuse_json("sendrawtransaction", result))
        return false;
    if (ctx->connman && (!ctx->mempool || !ctx->coins_tip)) {
        json_set_str(result, "Mempool or chainstate not ready for relay");
        return false;
    }

    struct transaction tx;
    transaction_init(&tx);
    if (!decode_hex_tx(&tx, hex_str)) {
        transaction_free(&tx);
        json_set_str(result, "TX decode failed");
        return false;
    }

    /* RPC policy samples the current tip. Relayed transactions are admitted
     * by sealed code; the rule is enforced where validity is decided. */
    struct research_tip_rules rules = research_rules_tip();
    const char *refusal = research_tip_deposit_refusal(rules, &tx);
    if (refusal) {
        transaction_free(&tx);
        json_set_str(result, refusal);
        return false;
    }

    transaction_compute_hash(&tx);
    struct uint256 hash = tx.hash;

    if (ctx->mempool && ctx->coins_tip && tx_mempool_exists(ctx->mempool, &hash)) {
        /* Already in mempool — re-relay to peers */
        if (ctx->connman)
            connman_relay_transaction(ctx->connman, &hash);
        char hex[65];
        uint256_get_hex(&hash, hex);
        json_set_str(result, hex);
        transaction_free(&tx);
        return true;
    }

    /* Full mempool-acceptance gate (structural + shielded-proof +
     * per-input scriptSig verification + inputs-exist + fee policy)
     * via the ONE shared helper that the P2P `tx` path also uses. This
     * is what stops sendrawtransaction from relaying a tx with a bad
     * signature, a forged shielded proof, or missing inputs. */
    if (!rawtx_accept_or_duplicate(ctx, &tx, &hash, result)) {
        transaction_free(&tx);
        return false;
    }

    /* Relay to peers (only after the gate above accepted it). */
    if (ctx->connman)
        connman_relay_transaction(ctx->connman, &hash);

    char hex[65];
    uint256_get_hex(&hash, hex);
    json_set_str(result, hex);
    transaction_free(&tx);
    return true;
}

static const char *rpc_createrawtransaction_check_params(
    const struct json_value *params, const struct json_value **inputs,
    const struct json_value **outputs)
{
    if (json_size(params) < 2)
        return "Missing required parameters: inputs and outputs";
    if (json_size(params) > 3)
        return "Too many parameters (maximum 3)";

    *inputs = json_at(params, 0);
    *outputs = json_at(params, 1);

    if (!*inputs || (*inputs)->type != JSON_ARR ||
        !*outputs || (*outputs)->type != JSON_OBJ)
        return "Invalid parameters";
    return NULL;
}

static void rpc_createrawtransaction_set_tx_version(struct rawtx_context *ctx,
                                                    struct transaction *tx)
{
    int tip_height = ctx->main_state ?
        active_chain_height(&ctx->main_state->chain_active) : 0;
    const struct consensus_params *cp = &chain_params_get()->consensus;
    int epoch = consensus_current_epoch(tip_height + 1, cp);

    if (epoch >= (int)UPGRADE_SAPLING) {
        tx->overwintered = true;
        tx->version = SAPLING_TX_VERSION;
        tx->version_group_id = SAPLING_VERSION_GROUP_ID;
        tx->expiry_height = (uint32_t)(tip_height + 500);
    } else if (epoch >= (int)UPGRADE_OVERWINTER) {
        tx->overwintered = true;
        tx->version = OVERWINTER_TX_VERSION;
        tx->version_group_id = OVERWINTER_VERSION_GROUP_ID;
        tx->expiry_height = (uint32_t)(tip_height + 500);
    } else {
        tx->version = 1;
    }
}

static bool rpc_createrawtransaction_find_input_refs(
    const struct json_value *inp, const struct json_value **txid_v,
    const struct json_value **vout_v)
{
    if (!inp || inp->type != JSON_OBJ)
        return false;
    *txid_v = json_get(inp, "txid");
    *vout_v = json_get(inp, "vout");
    return *txid_v && *vout_v;
}

/* A JSON integer in [0, UINT32_MAX]; anything else would silently wrap to
 * a different prevout index or sequence. */
static bool rpc_createrawtransaction_u32(const struct json_value *v,
                                         uint32_t *out)
{
    if (!v || v->type != JSON_INT) return false;
    int64_t n = json_get_int(v);
    if (n < 0 || n > (int64_t)UINT32_MAX) return false;
    *out = (uint32_t)n;
    return true;
}

static bool rpc_createrawtransaction_set_input_sequence(
    const struct json_value *inp, struct tx_in *vin)
{
    const struct json_value *seq_v = json_get(inp, "sequence");
    return !seq_v || rpc_createrawtransaction_u32(seq_v, &vin->sequence);
}

static bool rpc_createrawtransaction_parse_amount(
    const struct json_value *amt_v, int64_t *amount)
{
    if (amt_v->type == JSON_REAL) {
        double d = json_get_real(amt_v);
        if (!isfinite(d) || d < 0 || d > 21000000.0)
            return false; // raw-return-ok: caller reports Amount out of range
        *amount = llround(d * (double)ZATOSHI_PER_ZCL);
    } else if (amt_v->type == JSON_INT) {
        int64_t v = json_get_int(amt_v);
        if (v < 0 || v > 21000000)
            return false;
        *amount = v * ZATOSHI_PER_ZCL;
    } else {
        return false;
    }
    return MoneyRange(*amount);
}

static bool rpc_createrawtransaction_set_output_script(const char *addr,
                                                       struct tx_out *vout)
{
    const struct chain_params *cp2 = chain_params_get();
    size_t pk_len, sc_len;
    const unsigned char *pk_pfx = chain_params_base58_prefix(
        cp2, B58_PUBKEY_ADDRESS, &pk_len);
    const unsigned char *sc_pfx = chain_params_base58_prefix(
        cp2, B58_SCRIPT_ADDRESS, &sc_len);
    struct tx_destination dest;
    if (!decode_destination(addr, pk_pfx, pk_len, sc_pfx, sc_len, &dest))
        return false; // raw-return-ok: caller reports Invalid destination address
    script_for_destination(&vout->script_pub_key, &dest);
    return vout->script_pub_key.size != 0;
}

static const char *rpc_createrawtransaction_parse_op_return(
    const struct json_value *op_return_v, uint8_t *script, size_t *script_len)
{
    const char *op_return_hex = json_get_str(op_return_v);
    const size_t hex_len = op_return_hex ? strlen(op_return_hex) : 0;
    const size_t len =
        op_return_hex && IsHex(op_return_hex) && (hex_len & 1U) == 0 &&
                hex_len <= MAX_OP_RETURN_RELAY * 2
            ? ParseHex(op_return_hex, script, MAX_OP_RETURN_RELAY)
            : 0;
    if (len == 0 || script[0] != OP_RETURN)
        return "Invalid op_return_hex (need one exact OP_RETURN script "
               "within the 223-byte relay cap)";
    *script_len = len;
    return NULL;
}

/* The caller owns tx on every path, including partially built requests. */
static bool rawtx_create_inputs(struct transaction *tx,
                                const struct json_value *inputs,
                                struct json_value *result)
{
    for (size_t i = 0; i < json_size(inputs); i++) {
        const struct json_value *inp = json_at(inputs, i);
        const struct json_value *txid_v = NULL;
        const struct json_value *vout_v = NULL;
        if (!rpc_createrawtransaction_find_input_refs(inp, &txid_v, &vout_v)) {
            json_set_str(result, "Invalid input entry (need txid and vout)");
            return false;
        }

        struct tx_in vin;
        tx_in_init(&vin);
        if (!parse_hash_str(json_get_str(txid_v), &vin.prevout.hash)) {
            json_set_str(result, "Invalid txid format in inputs");
            LOG_ERROR("tx", "createrawtransaction: invalid txid at input %zu", i);
            return false;
        }
        if (!rpc_createrawtransaction_u32(vout_v, &vin.prevout.n)) {
            json_set_str(result, "Invalid vout in inputs");
            return false;
        }
        if (!rpc_createrawtransaction_set_input_sequence(inp, &vin)) {
            json_set_str(result, "Invalid sequence in inputs");
            return false;
        }

        size_t new_count = tx->num_vin + 1;
        struct tx_in *new_vin = zcl_realloc(tx->vin, new_count * sizeof(struct tx_in), "tx_vin");
        if (!new_vin) {
            json_set_str(result, "Out of memory");
            LOG_ERROR("tx", "createrawtransaction: realloc vin failed at input %zu", i);
            return false;
        }
        tx->vin = new_vin;
        tx->vin[tx->num_vin] = vin;
        tx->num_vin = new_count;
    }
    return true;
}

static bool rawtx_create_outputs(struct transaction *tx,
                                 const struct json_value *outputs,
                                 struct json_value *result)
{
    for (size_t i = 0; i < json_size(outputs); i++) {
        if (!outputs->keys || !outputs->keys[i]) continue;
        const char *addr = outputs->keys[i];
        const struct json_value *amt_v = &outputs->children[i];

        struct tx_out vout;
        tx_out_set_null(&vout);

        int64_t amount = 0;
        if (!rpc_createrawtransaction_parse_amount(amt_v, &amount)) {
            json_set_str(result, "Amount out of range");
            return false;
        }
        vout.value = amount;

        if (!rpc_createrawtransaction_set_output_script(addr, &vout)) {
            json_set_str(result, "Invalid destination address");
            return false;
        }

        size_t new_count = tx->num_vout + 1;
        struct tx_out *new_vout = zcl_realloc(tx->vout,
                                          new_count * sizeof(struct tx_out), "tx_vout");
        if (!new_vout) {
            json_set_str(result, "Out of memory");
            LOG_ERROR("tx", "createrawtransaction: realloc vout failed at output %zu", i);
            return false;
        }
        tx->vout = new_vout;
        tx->vout[tx->num_vout] = vout;
        tx->num_vout = new_count;
    }
    return true;
}

static bool rawtx_create_op_return(struct transaction *tx,
                                   const struct json_value *op_return_v,
                                   struct json_value *result)
{
    if (op_return_v) {
        uint8_t script[MAX_OP_RETURN_RELAY];
        size_t script_len = 0;
        const char *op_return_err = rpc_createrawtransaction_parse_op_return(
            op_return_v, script, &script_len);
        if (op_return_err) {
            json_set_str(result, op_return_err);
            return false;
        }
        struct tx_out vout;
        tx_out_set_null(&vout);
        vout.value = 0;
        script_set(&vout.script_pub_key, script, script_len);
        const size_t new_count = tx->num_vout + 1;
        struct tx_out *new_vout = zcl_realloc(
            tx->vout, new_count * sizeof(struct tx_out), "tx_op_return_vout");
        if (!new_vout) {
            json_set_str(result, "Out of memory");
            LOG_ERROR("tx", "createrawtransaction: realloc OP_RETURN vout failed");
            return false;
        }
        tx->vout = new_vout;
        tx->vout[tx->num_vout] = vout;
        tx->num_vout = new_count;
    }
    return true;
}

static bool rawtx_create_hex(const struct transaction *tx,
                             struct json_value *result)
{
    const size_t cap = 2 * 1024 * 1024;
    char *hex = zcl_malloc(cap, "tx_hex_buf");
    if (!hex) {
        json_set_str(result, "Out of memory");
        LOG_ERROR("tx", "createrawtransaction: malloc failed for hex buffer");
        return false;
    }
    size_t hex_len = encode_hex_tx(tx, hex, cap);
    if (!hex_len || hex_len >= cap) {
        free(hex);
        json_set_str(result, "Transaction hex unavailable or over the response limit");
        return false;
    }
    hex[hex_len] = '\0';
    json_set_str(result, hex);
    free(hex);
    return true;
}

static bool rpc_createrawtransaction(const struct json_value *params, bool help,
                                      struct json_value *result)
{
    RPC_HELP(help, result,
        "createrawtransaction [{\"txid\":\"id\",\"vout\":n},...] "
        "{\"address\":amount,...} ( \"op_return_hex\" )\n"
        "Create a transaction spending the given inputs.\n"
        "Arguments:\n"
        "1. \"inputs\"  (array, required) JSON array of inputs\n"
        "2. \"outputs\" (object, required) JSON object of outputs\n"
        "3. \"op_return_hex\" (string, optional) exact standard-relay "
        "OP_RETURN script");
    const struct json_value *inputs = NULL, *outputs = NULL;
    const char *param_err = rpc_createrawtransaction_check_params(params, &inputs, &outputs);
    if (param_err) {
        json_set_str(result, param_err);
        return false;
    }
    struct transaction tx;
    transaction_init(&tx);
    rpc_createrawtransaction_set_tx_version(rawtx_ctx(), &tx);
    bool ok = rawtx_create_inputs(&tx, inputs, result) &&
              rawtx_create_outputs(&tx, outputs, result) &&
              rawtx_create_op_return(&tx, json_at(params, 2), result) &&
              rawtx_create_hex(&tx, result);
    transaction_free(&tx);
    return ok;
}


void register_rawtransaction_rpc_commands(struct rpc_table *t)
{
    struct rpc_command cmds[] = {
        { "rawtransactions", "getrawtransaction",
          rpc_getrawtransaction, true },
        { "rawtransactions", "decoderawtransaction",
          rpc_decoderawtransaction, true },
        { "rawtransactions", "sendrawtransaction",
          rpc_sendrawtransaction, false },
        { "rawtransactions", "createrawtransaction",
          rpc_createrawtransaction, false },
        { "rawtransactions", "signrawtransaction",
          rpc_signrawtransaction, false },
    };

    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        rpc_table_must_append(t, &cmds[i]);
}
