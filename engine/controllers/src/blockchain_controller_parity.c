/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Cross-node parity RPCs (getstatefingerprint, dumputxoset) exposing
 * a one-line cryptographic state fingerprint with sorted UTXO SHA3-256 hash
 * and a bounded, deterministically sorted UTXO dump with keyset pagination. */
#include "controllers/blockchain_controller.h"
#include "blockchain_controller_internal.h"
#include "controllers/strong_params.h"

#include "chain/chain.h"
#include "chain/chainparams.h"
#include "core/uint256.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "models/activerecord.h"
#include "sapling/incremental_merkle_tree.h"
#include "services/supply_accounting.h"
#include "storage/anchor_kv.h"
#include "storage/coins_kv.h"
#include "storage/coins_kv_dump.h"
#include "storage/progress_store.h"
#include "storage/shielded_pool_kv.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Caller holds progress_store_tx_lock(). */
static void parity_format_sprout_root_locked(struct sqlite3 *cdb,
                                             int32_t tip_height,
                                             char hex_out[65])
{
    hex_out[0] = '\0';
    if (!cdb || tip_height < 0)
        return;
    struct incremental_merkle_tree tree;
    struct uint256 root;
    memset(&root, 0, sizeof(root));
    enum anchor_kv_lookup_result lr = anchor_kv_tree_at_or_below(
        cdb, ANCHOR_POOL_SPROUT, (int64_t)tip_height, &tree, &root, NULL);
    if (lr == ANCHOR_KV_FOUND && !uint256_is_null(&root))
        uint256_get_hex(&root, hex_out);
}

/* Caller holds progress_store_tx_lock(). */
static void parity_read_pools_locked(struct sqlite3 *cdb, int32_t tip_height,
                                     const struct block_index *tip,
                                     bool *sprout_ok, int64_t *sprout_zat,
                                     bool *sapling_ok, int64_t *sapling_zat)
{
    *sprout_ok = false;
    *sprout_zat = 0;
    *sapling_ok = false;
    *sapling_zat = 0;
    int64_t sp = 0, sa = 0;
    bool found = false;
    bool ok = shielded_pool_kv_get(cdb, (int64_t)tip_height, &sp, &sa, &found);
    if (ok && found) {
        *sprout_ok = true;
        *sprout_zat = sp;
        *sapling_ok = true;
        *sapling_zat = sa;
    } else if (tip) {
        *sprout_ok = tip->has_chain_sprout_value;
        *sprout_zat = tip->has_chain_sprout_value ? tip->nChainSproutValue : 0;
        *sapling_ok = tip->has_chain_sapling_value;
        *sapling_zat = tip->has_chain_sapling_value ? tip->nChainSaplingValue : 0;
    }
}

struct parity_fp_snapshot {
    int32_t tip_height;
    char best_hex[65];
    char sprout_hex[65];
    char sapling_hex[65];
    int64_t num_txs;
    int64_t num_txouts;
    int64_t transparent_zat;
    uint8_t sha3_hash[32];
    bool sp_ok;
    int64_t sp_zat;
    bool sa_ok;
    int64_t sa_zat;
};

static void parity_emit_fingerprint_json(const struct parity_fp_snapshot *s,
                                         struct json_value *result)
{
    char utxo_hex[65], t_zcl[32], sp_zcl[32], sa_zcl[32];
    HexStr(s->sha3_hash, 32, false, utxo_hex, sizeof(utxo_hex));
    supply_format_zcl(s->transparent_zat, t_zcl, sizeof(t_zcl));
    supply_format_zcl(s->sp_zat, sp_zcl, sizeof(sp_zcl));
    supply_format_zcl(s->sa_zat, sa_zcl, sizeof(sa_zcl));

    char line[512];
    snprintf(line, sizeof(line),
             "h=%d hash=%s sprout=%s sapling=%s utxos=%" PRId64
             " transparent_zat=%" PRId64 " utxo_sha3=%s",
             (int)s->tip_height, s->best_hex[0] ? s->best_hex : "-",
             s->sprout_hex[0] ? s->sprout_hex : "-",
             s->sapling_hex[0] ? s->sapling_hex : "-",
             s->num_txouts, s->transparent_zat, utxo_hex);

    json_set_object(result);
    json_push_kv_int(result, "height", s->tip_height);
    if (s->best_hex[0])
        json_push_kv_str(result, "bestblock", s->best_hex);
    if (s->sprout_hex[0])
        json_push_kv_str(result, "sprout_root", s->sprout_hex);
    if (s->sapling_hex[0])
        json_push_kv_str(result, "sapling_root", s->sapling_hex);
    json_push_kv_int(result, "transactions", s->num_txs);
    json_push_kv_int(result, "utxo_count", s->num_txouts);
    json_push_kv_int(result, "transparent_zat", s->transparent_zat);
    json_push_kv_str(result, "transparent_zcl", t_zcl);
    json_push_kv_int(result, "sprout_zat", s->sp_zat);
    json_push_kv_str(result, "sprout_zcl", sp_zcl);
    json_push_kv_bool(result, "sprout_monitored", s->sp_ok);
    json_push_kv_int(result, "sapling_zat", s->sa_zat);
    json_push_kv_str(result, "sapling_zcl", sa_zcl);
    json_push_kv_bool(result, "sapling_monitored", s->sa_ok);
    json_push_kv_str(result, "utxo_set_hash", utxo_hex);
    json_push_kv_str(result, "line", line);
}

static void parity_resolve_tip_on_view(struct main_state *ms,
                                       const struct coins_kv_wal_view *v,
                                       int32_t *height_out,
                                       struct block_index **tip_out,
                                       char best_hex[65])
{
    if (!v->owned) {
        blockchain_resolve_coins_tip(ms, height_out, tip_out, best_hex);
        return;
    }
    int32_t coins_h = -1;
    bool found = false;
    best_hex[0] = '\0';
    if (coins_kv_get_applied_height(v->db, &coins_h, &found) && found &&
        coins_h >= 0) {
        struct block_index *tip = active_chain_at(&ms->chain_active, (int)coins_h);
        *height_out = coins_h;
        *tip_out = tip;
        if (tip && tip->phashBlock)
            uint256_get_hex(tip->phashBlock, best_hex);
        return;
    }
    struct block_index *fallback = active_chain_tip(&ms->chain_active);
    *height_out = active_chain_height(&ms->chain_active);
    *tip_out = fallback;
    if (fallback && fallback->phashBlock)
        uint256_get_hex(fallback->phashBlock, best_hex);
}

bool rpc_getstatefingerprint(const struct json_value *params, bool help,
                             struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getstatefingerprint\n"
        "\nReturns a one-line cryptographic state fingerprint at the atomic "
        "coins tip: height, block hash, Sprout and Sapling roots, UTXO count, "
        "transparent total, shielded pool totals, and the canonical SHA3-256 "
        "hash over the sorted UTXO set.\n"
        "\nCanonical utxo_set_hash layout (ordered by txid_internal ASC, vout ASC):\n"
        "  SHA3-256 over concatenation of per-UTXO records:\n"
        "  txid_internal(32) || vout_le(4) || value_le(8) || script_len_le(4) ||\n"
        "  script(var) || height_le(4) || is_coinbase(1)\n");

    if (!ctx->main_state || !active_chain_tip(&ctx->main_state->chain_active)) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "getstatefingerprint: chain not loaded");
    }

    struct coins_kv_wal_view view;
    if (!coins_kv_wal_view_open(&view)) {
        json_set_str(result, "coins store not available");
        LOG_FAIL("blockchain", "getstatefingerprint: coins store not available");
    }

    struct parity_fp_snapshot snap;
    memset(&snap, 0, sizeof(snap));
    struct block_index *tip = NULL;

    /* Pinned WAL read snapshot when available (no write-lock contention during
     * the full UTXO SHA3 scan); falls back to progress_store_tx_lock() under
     * the in-RAM overlay or in-memory test DB. */
    parity_resolve_tip_on_view(ctx->main_state, &view, &snap.tip_height,
                               &tip, snap.best_hex);
    bool setinfo_ok = coins_kv_setinfo(view.db, &snap.num_txs,
                                       &snap.num_txouts, &snap.transparent_zat);
    bool commit_ok = setinfo_ok &&
                     (coins_kv_commitment(view.db, snap.sha3_hash) == 0);
    if (commit_ok) {
        parity_format_sprout_root_locked(view.db, snap.tip_height,
                                         snap.sprout_hex);
        if (tip && !uint256_is_null(&tip->hashFinalSaplingRoot))
            uint256_get_hex(&tip->hashFinalSaplingRoot, snap.sapling_hex);
        parity_read_pools_locked(view.db, snap.tip_height, tip,
                                 &snap.sp_ok, &snap.sp_zat,
                                 &snap.sa_ok, &snap.sa_zat);
    }
    coins_kv_wal_view_close(&view);

    if (!setinfo_ok) {
        json_set_str(result, "coins setinfo failed");
        LOG_FAIL("blockchain", "getstatefingerprint: coins setinfo failed");
    }
    if (!commit_ok) {
        json_set_str(result, "utxo commitment failed");
        LOG_FAIL("blockchain", "getstatefingerprint: utxo commitment failed");
    }

    parity_emit_fingerprint_json(&snap, result);
    return true;
}

static int parity_opt_i32(const struct json_value *params, size_t idx,
                          const char *name, int32_t *out,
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
    int64_t val = json_get_int(v);
    if (val < 0 || val > INT32_MAX) {
        snprintf(why, why_cap, "Parameter %s out of range", name);
        return -1; // raw-return-ok:caller-reports-why
    }
    *out = (int32_t)val;
    return 1;
}

static bool parity_parse_cursor(const struct json_value *params,
                                struct coins_kv_dump_filter *f,
                                char *why, size_t why_cap)
{
    const struct json_value *atx = json_size(params) > 4 ? json_at(params, 4) : NULL;
    const struct json_value *av = json_size(params) > 5 ? json_at(params, 5) : NULL;
    bool have_tx = atx && atx->type != JSON_NULL;
    bool have_vout = av && av->type != JSON_NULL;
    if (!have_tx && !have_vout)
        return true;
    if (!have_tx || !have_vout) {
        snprintf(why, why_cap, "after_txid and after_vout must be supplied together");
        return false;
    }
    if (atx->type != JSON_STR || !zcl_is_hex_string(json_get_str(atx), 64)) {
        snprintf(why, why_cap, "after_txid must be a 64-char hex txid");
        return false;
    }
    if (av->type != JSON_INT || json_get_int(av) < 0 ||
        json_get_int(av) > (int64_t)UINT32_MAX) {
        snprintf(why, why_cap, "after_vout must be a uint32 integer");
        return false;
    }
    struct uint256 parsed;
    uint256_set_hex(&parsed, json_get_str(atx));
    memcpy(f->after_txid, parsed.data, 32);
    f->after_vout = (uint32_t)json_get_int(av);
    f->has_after = true;
    return true;
}

static bool parity_parse_dump_args(const struct json_value *params,
                                   struct coins_kv_dump_filter *f,
                                   char *why, size_t why_cap)
{
    memset(f, 0, sizeof(*f));
    why[0] = '\0';
    if (!params || params->type != JSON_ARR)
        return true;
    if (params->num_children > 6) {
        snprintf(why, why_cap, "Expected at most 6 parameters, got %zu",
                 params->num_children);
        return false;
    }
    int rmin = parity_opt_i32(params, 0, "min_height", &f->min_height, why, why_cap);
    int rmax = parity_opt_i32(params, 1, "max_height", &f->max_height, why, why_cap);
    if (rmin < 0 || rmax < 0)
        return false;
    f->has_min_height = rmin > 0;
    f->has_max_height = rmax > 0;
    const struct json_value *pfx = json_size(params) > 2 ? json_at(params, 2) : NULL;
    if (pfx && pfx->type != JSON_NULL) {
        if (pfx->type != JSON_STR) {
            snprintf(why, why_cap, "Parameter txid_prefix must be a string");
            return false;
        }
        f->txid_prefix = json_get_str(pfx);
    }
    int32_t lim = 0;
    int rlim = parity_opt_i32(params, 3, "limit", &lim, why, why_cap);
    if (rlim < 0)
        return false;
    if (rlim > 0)
        f->limit = (uint32_t)lim;
    return parity_parse_cursor(params, f, why, why_cap);
}

static void parity_push_script_hex(struct json_value *row,
                                   const uint8_t *script, size_t len)
{
    if (!script || len == 0) {
        json_push_kv_str(row, "script_pubkey", "");
        return;
    }
    if (len <= 127u) {
        char stack_hex[256];
        HexStr(script, len, false, stack_hex, sizeof(stack_hex));
        json_push_kv_str(row, "script_pubkey", stack_hex);
        return;
    }
    size_t cap = len * 2u + 1u;
    char *heap_hex = zcl_malloc(cap, "parity_script_hex");
    if (!heap_hex) {
        json_push_kv_str(row, "script_pubkey", "");
        return;
    }
    HexStr(script, len, false, heap_hex, cap);
    json_push_kv_str(row, "script_pubkey", heap_hex);
    free(heap_hex);
}

bool rpc_dumputxoset(const struct json_value *params, bool help,
                     struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result,
        "dumputxoset ( min_height, max_height, txid_prefix, limit, after_txid, after_vout )\n"
        "\nReturns live UTXOs from coins_kv in deterministic PRIMARY KEY "
        "(txid, vout) order, filtered by optional height range and display-hex "
        "txid_prefix, with bounded keyset pagination (default limit=1000, "
        "max=10000; pass after_txid and after_vout together to resume).\n");

    if (!ctx->main_state || !active_chain_tip(&ctx->main_state->chain_active)) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "dumputxoset: chain not loaded");
    }

    struct coins_kv_dump_filter filter;
    char why[128];
    if (!parity_parse_dump_args(params, &filter, why, sizeof(why))) {
        json_set_str(result, why);
        LOG_FAIL("blockchain", "dumputxoset: %s", why);
    }

    struct coins_kv_wal_view view;
    if (!coins_kv_wal_view_open(&view)) {
        json_set_str(result, "coins store not available");
        LOG_FAIL("blockchain", "dumputxoset: coins store not available");
    }

    int32_t tip_height = 0;
    struct block_index *tip = NULL;
    char best_hex[65] = {0};
    struct coins_kv_dump_page page;
    parity_resolve_tip_on_view(ctx->main_state, &view, &tip_height, &tip,
                               best_hex);
    struct zcl_result dr = coins_kv_dump_utxos(view.db, &filter, &page);
    coins_kv_wal_view_close(&view);
    if (!dr.ok) {
        json_set_str(result, dr.message[0] ? dr.message : "utxo dump failed");
        LOG_FAIL("blockchain", "dumputxoset: %s",
                 dr.message[0] ? dr.message : "utxo dump failed");
    }

    json_set_object(result);
    json_push_kv_int(result, "height", tip_height);
    if (best_hex[0])
        json_push_kv_str(result, "bestblock", best_hex);
    json_push_kv_int(result, "count", (int64_t)page.count);
    json_push_kv_bool(result, "truncated", page.truncated);
    json_push_kv_str(result, "order", "txid_internal_asc,vout_asc");
    if (page.truncated && page.count > 0) {
        struct uint256 last_u;
        memcpy(last_u.data, page.last_txid, 32);
        char last_hex[65];
        uint256_get_hex(&last_u, last_hex);
        json_push_kv_str(result, "next_after_txid", last_hex);
        json_push_kv_int(result, "next_after_vout", (int64_t)page.last_vout);
    }

    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    for (size_t i = 0; i < page.count; i++) {
        const struct coins_kv_dump_entry *e = &page.entries[i];
        struct uint256 u;
        memcpy(u.data, e->txid, 32);
        char tx_hex[65], outpoint[80];
        uint256_get_hex(&u, tx_hex);
        snprintf(outpoint, sizeof(outpoint), "%s:%u", tx_hex, (unsigned)e->vout);
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        json_push_kv_str(&row, "outpoint", outpoint);
        json_push_kv_str(&row, "txid", tx_hex);
        json_push_kv_int(&row, "vout", (int64_t)e->vout);
        json_push_kv_int(&row, "value_zat", e->value);
        json_push_kv_int(&row, "height", e->height);
        json_push_kv_bool(&row, "coinbase", e->is_coinbase);
        parity_push_script_hex(&row, e->script, e->script_len);
        json_push_back(&arr, &row);
        json_free(&row);
    }
    json_push_kv(result, "utxos", &arr);
    json_free(&arr);
    coins_kv_dump_page_free(&page);
    return true;
}

struct parity_audit_emit_ctx {
    struct json_value *arr;
    uint64_t emitted;
};

static bool parity_audit_emit_row(const struct supply_block_row *r, void *vctx)
{
    struct parity_audit_emit_ctx *ec = vctx;
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    json_push_kv_int(&row, "height", r->height);
    json_push_kv_bool(&row, "body_present", r->body_present);
    json_push_kv_int(&row, "subsidy_zat", r->subsidy_zat);
    json_push_kv_int(&row, "coinbase_minted_zat", r->coinbase_minted_zat);
    json_push_kv_int(&row, "fees_claimed_zat", r->fees_claimed_zat);
    json_push_kv_int(&row, "unclaimed_subsidy_zat", r->unclaimed_subsidy_zat);
    json_push_kv_int(&row, "burned_unspendable_zat", r->burned_unspendable_zat);
    json_push_kv_int(&row, "burned_outputs", (int64_t)r->burned_outputs);
    json_push_back(ec->arr, &row);
    json_free(&row);
    ec->emitted++;
    return true;
}

static bool parity_parse_audit_args(const struct json_value *params,
                                    int32_t tip_height,
                                    int32_t *start_out, int32_t *end_out,
                                    bool *only_anomalies_out,
                                    char *why, size_t why_cap)
{
    *only_anomalies_out = false;
    int32_t sh = 0, eh = 0;
    int hs = parity_opt_i32(params, 0, "start_height", &sh, why, why_cap);
    if (hs <= 0) {
        if (hs == 0)
            snprintf(why, why_cap, "start_height is required (non-negative integer)");
        return false;
    }
    int he = parity_opt_i32(params, 1, "end_height", &eh, why, why_cap);
    if (he < 0)
        return false;
    if (he == 0)
        eh = sh;
    if (eh < sh || eh > tip_height) {
        snprintf(why, why_cap,
                 "height range must satisfy 0 <= start_height <= end_height <= tip (%d)",
                 (int)tip_height);
        return false;
    }
    if (json_size(params) > 2) {
        const struct json_value *oa = json_at(params, 2);
        if (oa && oa->type != JSON_NULL) {
            if (oa->type != JSON_BOOL) {
                snprintf(why, why_cap, "only_anomalies must be a boolean");
                return false;
            }
            *only_anomalies_out = json_get_bool(oa);
        }
    }
    *start_out = sh;
    *end_out = eh;
    return true;
}

bool rpc_auditsupplyblocks(const struct json_value *params, bool help,
                           struct json_value *result)
{
    struct blockchain_context *ctx = blockchain_ctx();
    RPC_HELP(help, result,
        "auditsupplyblocks start_height ( end_height only_anomalies )\n"
        "\nPer-block monetary supply audit across start_height..end_height "
        "(up to 10000 blocks per call). Returns subsidy_zat, coinbase_minted_zat, "
        "fees_claimed_zat, unclaimed_subsidy_zat, burned_unspendable_zat, and "
        "body_present per block, plus a clear bodies_missing_note when a "
        "snapshot/pruned node lacks historical block bodies.\n");

    if (!ctx->main_state || !active_chain_tip(&ctx->main_state->chain_active)) {
        json_set_str(result, "Chain not loaded");
        LOG_FAIL("blockchain", "auditsupplyblocks: chain not loaded");
    }
    const struct chain_params *cp = chain_params_get();
    if (!cp || !ctx->datadir || !ctx->datadir[0]) {
        json_set_str(result, "chain params or datadir unavailable");
        LOG_FAIL("blockchain", "auditsupplyblocks: chain params or datadir unavailable");
    }

    int32_t tip_height = active_chain_height(&ctx->main_state->chain_active);
    int32_t sh = 0, eh = 0;
    bool only_anomalies = false;
    char why[128] = {0};
    if (!parity_parse_audit_args(params, tip_height, &sh, &eh,
                                 &only_anomalies, why, sizeof(why))) {
        json_set_str(result, why);
        LOG_FAIL("blockchain", "auditsupplyblocks: %s", why);
    }

    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    struct parity_audit_emit_ctx ec = { .arr = &arr, .emitted = 0 };
    struct supply_block_audit agg;
    struct zcl_result ar = supply_audit_disk_blocks_each(
        ctx->main_state, ctx->datadir, &cp->consensus,
        sh, eh, only_anomalies, parity_audit_emit_row, &ec, &agg);
    if (!ar.ok) {
        json_free(&arr);
        json_set_str(result, ar.message[0] ? ar.message : "block audit failed");
        LOG_FAIL("blockchain", "auditsupplyblocks: %s",
                 ar.message[0] ? ar.message : "block audit failed");
    }

    json_set_object(result);
    json_push_kv_int(result, "start_height", sh);
    json_push_kv_int(result, "end_height", eh);
    json_push_kv_bool(result, "only_anomalies", only_anomalies);
    json_push_kv_int(result, "blocks_audited", (int64_t)agg.blocks_audited);
    json_push_kv_int(result, "blocks_missing", (int64_t)agg.blocks_missing);
    json_push_kv_bool(result, "bodies_missing", agg.blocks_missing > 0);
    if (agg.blocks_missing > 0) {
        json_push_kv_str(result, "bodies_missing_note",
                         "Snapshot or pruned nodes do not store historical "
                         "block bodies on disk; only locally stored blocks "
                         "were audited.");
    }
    json_push_kv_int(result, "coinbase_minted_zat", agg.coinbase_minted_zat);
    json_push_kv_int(result, "under_subsidy_zat", agg.under_subsidy_zat);
    json_push_kv_int(result, "burned_unspendable_zat", agg.burned_unspendable_zat);
    json_push_kv_int(result, "count", (int64_t)ec.emitted);
    json_push_kv(result, "blocks", &arr);
    json_free(&arr);
    return true;
}
