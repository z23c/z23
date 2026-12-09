/* purpose: Native Ironwood shielded RPC helpers (z_getnewaddress/receive/list/balance/summary). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

#include "controllers/wallet_shielded_internal.h"
#include "controllers/wallet_activity.h"
#include "controllers/sync_controller.h"
#include "services/ironwood_address.h"
#include "services/wallet_ironwood_service.h"
#include "models/ironwood_note.h"
#include "chain/chainparams.h"
#include "jobs/reducer_frontier.h"
#include "util/log_macros.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static int current_wallet_tip(struct wallet_rpc_context *ctx)
{
    int tip = ctx && ctx->wallet ? ctx->wallet->best_block_height : 0;
    if (tip == 0 && ctx && ctx->main_state)
        tip = active_chain_height(&ctx->main_state->chain_active);
    if (tip == 0 && ctx && ctx->node_db && ctx->node_db->open) {
        int db_tip = db_wallet_chain_tip_height(ctx->node_db);
        if (db_tip > 0) tip = db_tip;
    }
    return tip;
}

bool wallet_ironwood_pool_requested(const struct json_value *params,
                                    bool *use_ironwood_out,
                                    struct json_value *result)
{
    *use_ironwood_out = wallet_ironwood_chain_active();
    if (!params || params->type != JSON_ARR || params->num_children == 0)
        return true;
    const struct json_value *arg0 = &params->children[0];
    if (arg0->type == JSON_NULL) return true;
    if (arg0->type != JSON_STR) {
        json_set_str(result, "Invalid address type parameter; expected \"ironwood\" or \"sapling\"");
        LOG_FAIL("wallet_shielded", "address pool param is not a string");
    }
    if (strcmp(arg0->val.s, "sapling") == 0) {
        *use_ironwood_out = false;
        return true;
    }
    if (strcmp(arg0->val.s, "ironwood") == 0) {
        if (!wallet_ironwood_chain_active()) {
            json_set_str(result, "Ironwood addresses are not active on this network");
            LOG_FAIL("wallet_shielded", "ironwood address requested on non-ironwood chain");
        }
        *use_ironwood_out = true;
        return true;
    }
    json_set_str(result, "Unknown shielded pool type; expected \"ironwood\" or \"sapling\"");
    LOG_FAIL("wallet_shielded", "unknown shielded pool type");
}

bool wallet_ironwood_rpc_getnewaddress(struct wallet_rpc_context *ctx,
                                       struct json_value *result)
{
    if (!ctx || !ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Error: wallet database unavailable; Ironwood address not created");
        LOG_FAIL("wallet_shielded", "z_getnewaddress(ironwood): node_db unavailable");
    }
    char addr[IRONWOOD_ADDRESS_MAX_STR];
    struct zcl_result r = wallet_ironwood_new_address(ctx->node_db, ctx->wallet, addr, sizeof addr);
    if (!r.ok) {
        json_set_str(result, r.message[0] ? r.message : "Failed to generate Ironwood address");
        LOG_FAIL("wallet_shielded", "z_getnewaddress(ironwood): %s", r.message);
    }
    if (ctx->wallet_db) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok)
            LOG_WARN("wallet_shielded", "z_getnewaddress(ironwood): wallet flush warning: %s", fr.message);
        wallet_backup_service_on_key_change();
    }
    json_set_str(result, addr);
    return true;
}

bool wallet_ironwood_rpc_getreceiveaddress(struct wallet_rpc_context *ctx,
                                           struct json_value *result)
{
    if (!ctx || !ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Error: wallet database unavailable; Ironwood address not issued");
        LOG_FAIL("wallet_shielded", "z_getreceiveaddress(ironwood): node_db unavailable");
    }
    struct db_ironwood_key *before = NULL;
    int had_keys = db_ironwood_key_list_all(ctx->node_db, &before);
    if (before && had_keys > 0) memory_cleanse(before, (size_t)had_keys * sizeof *before);
    free(before);
    char addr[IRONWOOD_ADDRESS_MAX_STR];
    struct zcl_result r = wallet_ironwood_receive_address(ctx->node_db, ctx->wallet, addr, sizeof addr);
    if (!r.ok) {
        json_set_str(result, r.message[0] ? r.message : "Failed to derive Ironwood receive address");
        LOG_FAIL("wallet_shielded", "z_getreceiveaddress(ironwood): %s", r.message);
    }
    if (had_keys <= 0 && ctx->wallet_db) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok)
            LOG_WARN("wallet_shielded", "z_getreceiveaddress(ironwood): wallet flush warning: %s", fr.message);
        wallet_backup_service_on_key_change();
    }
    json_set_str(result, addr);
    return true;
}

void wallet_ironwood_rpc_append_addresses(struct wallet_rpc_context *ctx,
                                          struct json_value *result)
{
    if (!ctx || !ctx->node_db || !ctx->node_db->open || !wallet_ironwood_chain_active())
        return;
    char (*addrs)[DB_IRONWOOD_ADDR_MAX] = NULL;
    size_t count = 0;
    if (!wallet_ironwood_list_addresses(ctx->node_db, &addrs, &count).ok) {
        free(addrs);
        return;
    }
    for (size_t i = 0; i < count; i++) {
        struct json_value s = {0};
        json_init(&s);
        json_set_str(&s, addrs[i]);
        json_push_back(result, &s);
        json_free(&s);
    }
    free(addrs);
}

bool wallet_ironwood_rpc_try_balance(struct wallet_rpc_context *ctx,
                                     const char *addr_str, int minconf,
                                     bool *handled_out,
                                     struct json_value *result)
{
    *handled_out = false;
    const struct chain_params *cp = chain_params_get();
    if (!cp || cp->ironwoodAddressHRP[0] == '\0') return true;
    struct ironwood_payment_address pa;
    if (!ironwood_address_decode(addr_str, cp->ironwoodAddressHRP, &pa).ok)
        return true;
    *handled_out = true;
    if (!ctx || !ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Wallet balance unavailable");
        LOG_FAIL("wallet_shielded", "z_getbalance(ironwood): node_db unavailable");
    }
    int64_t bal = 0;
    struct zcl_result r = wallet_ironwood_address_balance(
        ctx->node_db, addr_str, current_wallet_tip(ctx), minconf,
        node_db_ironwood_nullifier_is_spent, &bal);
    if (!r.ok) {
        json_set_str(result, "Wallet balance unavailable");
        LOG_FAIL("wallet_shielded", "z_getbalance(ironwood): %s", r.message);
    }
    char buf[32];
    format_amount(bal, buf, sizeof buf);
    json_set_str(result, buf);
    return true;
}

static void push_ironwood_unspent_entry(struct json_value *result,
                                        const struct db_ironwood_note *n,
                                        int64_t confirms)
{
    struct json_value entry = {0};
    json_init(&entry);
    json_set_object(&entry);
    char txid_hex[65];
    wallet_txid_hex_le(n->txid, txid_hex);
    json_push_kv_str(&entry, "txid", txid_hex);
    json_push_kv_int(&entry, "outindex", n->action_index);
    json_push_kv_str(&entry, "pool", "ironwood");
    json_push_kv_str(&entry, "address", n->address);
    char amount_buf[32];
    format_amount(n->value, amount_buf, sizeof amount_buf);
    json_push_kv_str(&entry, "amount", amount_buf);
    json_push_kv_int(&entry, "confirmations", confirms);
    json_push_kv_int(&entry, "block_height", (int64_t)n->block_height);
    wallet_memo_to_json(&entry, n->memo, n->memo_len);
    json_push_back(result, &entry);
    json_free(&entry);
}

void wallet_ironwood_rpc_append_unspent(struct wallet_rpc_context *ctx,
                                        int minconf, int verified_height,
                                        struct json_value *result)
{
    if (!ctx || !ctx->node_db || !ctx->node_db->open || !wallet_ironwood_chain_active()) return;
    struct db_ironwood_note *notes = NULL;
    int count = db_ironwood_note_list_unspent_alloc(ctx->node_db, &notes);
    if (count <= 0 || !notes) { free(notes); return; }
    int tip = verified_height;
    for (int i = 0; i < count; i++) {
        bool spent = false;
        if (node_db_ironwood_nullifier_is_spent(notes[i].nullifier, &spent) && spent)
            continue;
        int64_t confirms = (notes[i].block_height >= 0 && tip >= notes[i].block_height)
            ? ((int64_t)tip - notes[i].block_height + 1) : 0;
        if (confirms < minconf) continue;
        push_ironwood_unspent_entry(result, &notes[i], confirms);
    }
    free(notes);
}

bool wallet_ironwood_rpc_add_total_balance(struct wallet_rpc_context *ctx,
                                           int minconf, int64_t *z_balance)
{
    if (!ctx || !ctx->node_db || !ctx->node_db->open || !wallet_ironwood_chain_active())
        return true;
    struct wallet_ironwood_balance iw = {0};
    struct zcl_result r = wallet_ironwood_balances(
        ctx->node_db, current_wallet_tip(ctx), minconf,
        node_db_ironwood_nullifier_is_spent, &iw);
    if (!r.ok)
        LOG_FAIL("wallet_shielded", "z_gettotalbalance(ironwood): %s", r.message);
    if (iw.spendable_zat > INT64_MAX - *z_balance)
        LOG_FAIL("wallet_shielded", "z_gettotalbalance(ironwood): overflow");
    *z_balance += iw.spendable_zat;
    return true;
}

static void push_ironwood_received_entry(struct json_value *result,
                                         const struct db_ironwood_note *n,
                                         int confirms, bool spent_on_chain)
{
    struct json_value entry = {0};
    json_init(&entry);
    json_set_object(&entry);
    char txid[65];
    wallet_txid_hex_le(n->txid, txid);
    json_push_kv_str(&entry, "txid", txid);
    json_push_kv_int(&entry, "outindex", n->action_index);
    json_push_kv_str(&entry, "pool", "ironwood");
    char amt[32];
    format_amount(n->value, amt, sizeof amt);
    json_push_kv_real(&entry, "amount", strtod(amt, NULL));
    json_push_kv_int(&entry, "confirmations", confirms);
    json_push_kv_bool(&entry, "change", false);
    json_push_kv_bool(&entry, "spent", n->spent || spent_on_chain);
    wallet_memo_to_json(&entry, n->memo, n->memo_len);
    json_push_back(result, &entry);
    json_free(&entry);
}

bool wallet_ironwood_rpc_try_received(struct wallet_rpc_context *ctx,
                                      const char *addr_str, int minconf,
                                      int tip, bool *handled_out,
                                      struct json_value *result)
{
    *handled_out = false;
    const struct chain_params *cp = chain_params_get();
    if (!cp || cp->ironwoodAddressHRP[0] == '\0') return true;
    struct ironwood_payment_address pa;
    if (!ironwood_address_decode(addr_str, cp->ironwoodAddressHRP, &pa).ok)
        return true;
    *handled_out = true;
    if (!ctx || !ctx->node_db || !ctx->node_db->open) {
        json_set_str(result, "Wallet funds unavailable");
        LOG_FAIL("wallet_shielded", "z_listreceivedbyaddress(ironwood): node_db unavailable");
    }
    if (tip < 0) tip = current_wallet_tip(ctx);
    struct db_ironwood_note *notes = NULL;
    int count = db_ironwood_note_list_by_address_alloc(ctx->node_db, addr_str, &notes);
    if (count < 0) {
        json_set_str(result, "Wallet funds unavailable");
        LOG_FAIL("wallet_shielded", "z_listreceivedbyaddress(ironwood): db query failed");
    }
    json_set_array(result);
    for (int i = 0; i < count; i++) {
        int confirms = (notes[i].block_height >= 0 && tip >= notes[i].block_height)
            ? (tip - notes[i].block_height + 1) : 0;
        if (confirms < minconf) continue;
        bool spent_chain = false;
        if (!notes[i].spent)
            (void)node_db_ironwood_nullifier_is_spent(notes[i].nullifier, &spent_chain);
        push_ironwood_received_entry(result, &notes[i], confirms, spent_chain);
    }
    free(notes);
    return true;
}

bool wallet_ironwood_summary_fold(struct wallet_rpc_context *ctx,
                                  int tip_height, struct wallet_summary *sum,
                                  bool *observed_out)
{
    *observed_out = false;
    if (!ctx || !ctx->node_db || !ctx->node_db->open || !sum || !wallet_ironwood_chain_active())
        return true;
    struct wallet_ironwood_balance iw = {0};
    struct zcl_result r = wallet_ironwood_balances(
        ctx->node_db, tip_height, 1, node_db_ironwood_nullifier_is_spent, &iw);
    if (!r.ok)
        LOG_FAIL("wallet_activity", "walletsummary(ironwood): %s", r.message);
    if (iw.spendable_zat > INT64_MAX - sum->spendable ||
        iw.spendable_zat > INT64_MAX - sum->spendable_total ||
        iw.pending_zat > INT64_MAX - sum->pending)
        LOG_FAIL("wallet_activity", "walletsummary(ironwood): balance overflow");
    sum->spendable += iw.spendable_zat;
    sum->spendable_total += iw.spendable_zat;
    sum->pending += iw.pending_zat;
    sum->pending_count += iw.pending_count;
    sum->reconciling_notes += iw.reconciling_count;
    *observed_out = true;
    return true;
}
