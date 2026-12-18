/* purpose: Native Ironwood ziron1 z_sendmany handler (t->z, z->z, z->t, Sapling->z). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "controllers/wallet_shielded_internal.h"
#include "controllers/wallet_activity.h"
#include "controllers/wallet_spend_gate.h"
#include "chain/chainparams.h"
#include "models/ironwood_note.h"
#include "primitives/transaction_v6_wire.h"
#include "sapling/jubjub.h"
#include "sapling/sapling.h"
#include "sapling/sapling_prover.h"
#include "services/ironwood_address.h"
#include "services/ironwood_keys.h"
#include "services/ironwood_note_frontier.h"
#include "services/ironwood_nullifier.h"
#include "services/ironwood_resident_params.h"
#include "services/ironwood_tx_builder.h"
#include "services/wallet_ironwood_service.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "util/log_macros.h"
#include <stdlib.h>
#include <string.h>

enum { IW_SEND_MAX_RECIP = 64u, IW_SEND_MAX_INPUTS = 256u };

static bool iw_decode_active_addr(const char *addr, struct ironwood_payment_address *pa)
{
    if (!addr || !wallet_ironwood_chain_active()) return false;
    const struct chain_params *cp = chain_params_get();
    struct ironwood_payment_address tmp;
    if (!ironwood_address_decode(addr, cp->ironwoodAddressHRP, &tmp).ok) return false;
    if (pa) *pa = tmp;
    return true;
}

static uint32_t iw_active_branch_id(void)
{
    const struct chain_research_descriptor *d = chain_research_profile_current();
    if (d && d->release && d->release->signing_branch_id)
        return d->release->signing_branch_id;
    return UINT32_C(0x37a5165b);
}

static int iw_current_tip(struct wallet_rpc_context *ctx)
{
    int tip = ctx && ctx->main_state ? active_chain_height(&ctx->main_state->chain_active) : 0;
    if (tip == 0 && ctx && ctx->wallet) tip = ctx->wallet->best_block_height;
    if (tip == 0 && ctx && ctx->node_db && ctx->node_db->open) {
        int db_tip = db_wallet_chain_tip_height(ctx->node_db);
        if (db_tip > 0) tip = db_tip;
    }
    return tip;
}

static struct zcl_result iw_tip_anchor(int tip, uint8_t anchor_out[32])
{
    struct ironwood_note_frontier tip_f = {0};
    if (!node_db_ironwood_frontier_before(tip + 1, &tip_f))
        return ZCL_ERR(-1, "Ironwood frontier unavailable");
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    if (!params || psize == 0u)
        return ZCL_ERR(-1, "Ironwood merkle parameters unavailable");
    return ironwood_note_frontier_extend(&tip_f, NULL, 0, params, psize, anchor_out);
}

bool wallet_ironwood_should_handle_send(struct wallet_rpc_context *ctx,
                                        const char *from_addr,
                                        const struct json_value *recipients)
{
    if (!wallet_ironwood_chain_active() || !from_addr || !recipients) return false;
    if (iw_decode_active_addr(from_addr, NULL)) return true;
    size_t n = json_size(recipients);
    for (size_t i = 0u; i < n; ++i) {
        const struct json_value *r = json_at(recipients, i);
        const char *addr = r ? json_get_str(json_get(r, "address")) : NULL;
        if (iw_decode_active_addr(addr, NULL)) return true;
    }
    if (strcmp(from_addr, "account") == 0 && wallet_ctx_db_ready(ctx)) {
        struct db_ironwood_note *notes = NULL;
        int n_iw = db_ironwood_note_list_unspent_alloc(ctx->node_db, &notes);
        if (notes && n_iw > 0) memory_cleanse(notes, (size_t)n_iw * sizeof *notes);
        free(notes);
        if (n_iw > 0) return true;
    }
    return false;
}

static bool iw_parse_hex_memo(const char *s, uint8_t memo[512], struct json_value *result)
{
    size_t slen = strlen(s);
    if ((slen & 1u) != 0u || slen > 1024u) {
        json_set_str(result, "Invalid memo_hex");
        return false; // raw-return-ok: error already written to RPC result
    }
    memset(memo, 0, 512u);
    if (ParseHex(s, memo, 512u) != slen / 2u) {
        json_set_str(result, "Invalid memo_hex encoding");
        return false; // raw-return-ok: error already written to RPC result
    }
    return true;
}

/* Match z_sendmany_parse_memo: memo_hex is binary hex, memo is always UTF-8. */
static bool iw_parse_memo(const struct json_value *r, uint8_t memo[512],
                          struct json_value *result)
{
    memset(memo, 0, 512u);
    memo[0] = 0xf6u;
    const struct json_value *mh = json_get(r, "memo_hex");
    if (mh && mh->type == JSON_STR && mh->val.s && mh->val.s[0])
        return iw_parse_hex_memo(mh->val.s, memo, result);
    const struct json_value *ms = json_get(r, "memo");
    if (!ms || ms->type != JSON_STR || !ms->val.s || !ms->val.s[0]) return true;
    size_t slen = strlen(ms->val.s);
    if (slen > 512u) {
        json_set_str(result, "Memo exceeds 512 bytes");
        return false;
    }
    memset(memo, 0, 512u);
    memcpy(memo, ms->val.s, slen);
    return true;
}

struct iw_send_targets {
    struct tx_destination t_dests[IW_SEND_MAX_RECIP];
    struct script t_scripts[IW_SEND_MAX_RECIP];
    struct ironwood_tx_t_output t_outs[IW_SEND_MAX_RECIP];
    size_t n_t;
    struct ironwood_tx_output iw_outs[IW_SEND_MAX_RECIP];
    size_t n_iw;
    int64_t total_out;
};

static bool iw_add_one_target(const struct json_value *r, const uint8_t ovk[32],
                              struct iw_send_targets *t, struct json_value *result)
{
    const char *addr = r ? json_get_str(json_get(r, "address")) : NULL;
    const struct json_value *av = r ? json_get(r, "amount") : NULL;
    int64_t amt = av ? parse_amount(av) : -1;
    if (!addr || amt <= 0 || !MoneyRange(amt)) {
        json_set_str(result, "Invalid recipient address or amount");
        return false;
    }
    if (t->total_out > MAX_MONEY - amt) {
        json_set_str(result, "Total recipient amount exceeds money range");
        return false;
    }
    t->total_out += amt;
    struct ironwood_payment_address pa;
    if (iw_decode_active_addr(addr, &pa)) {
        struct ironwood_tx_output *o = &t->iw_outs[t->n_iw++];
        memcpy(o->diversifier, pa.d, 11u);
        memcpy(o->pk_d, pa.pk_d, 32u);
        o->value = (uint64_t)amt;
        if (!iw_parse_memo(r, o->memo, result)) return false;
        memcpy(o->ovk, ovk, 32u);
        o->has_ovk = true;
        return true;
    }
    if (wallet_decode_address(addr, &t->t_dests[t->n_t])) {
        script_for_destination(&t->t_scripts[t->n_t], &t->t_dests[t->n_t]);
        t->t_outs[t->n_t] = (struct ironwood_tx_t_output){
            .value = amt,
            .script_pub_key = t->t_scripts[t->n_t].data,
            .script_len = t->t_scripts[t->n_t].size,
        };
        t->n_t++;
        return true;
    }
    json_set_str(result, "Invalid recipient address for Ironwood transaction");
    return false;
}

static bool iw_collect_targets(const struct json_value *recipients, const uint8_t ovk[32],
                               struct iw_send_targets *t, struct json_value *result)
{
    memset(t, 0, sizeof *t);
    size_t n = json_size(recipients);
    if (n == 0u || n > IW_SEND_MAX_RECIP - 1u) {
        json_set_str(result, "Invalid recipient count");
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        if (!iw_add_one_target(json_at(recipients, i), ovk, t, result))
            return false; // raw-return-ok: iw_add_one_target already populated RPC result error
    }
    return true;
}

static bool iw_append_change_output(struct wallet_rpc_context *ctx, int64_t change,
                                    struct iw_send_targets *t, struct json_value *result)
{
    if (change <= 0) return true;
    struct ironwood_tx_output *co = &t->iw_outs[t->n_iw];
    memset(co, 0, sizeof *co);
    co->memo[0] = 0xf6u;
    struct zcl_result r = wallet_ironwood_internal_change(
        ctx->node_db, ctx->wallet, co->diversifier, co->pk_d, co->ovk);
    if (!r.ok) {
        json_set_str(result, r.message[0] ? r.message : "Failed to derive Ironwood change address");
        return false;
    }
    co->value = (uint64_t)change;
    co->has_ovk = true;
    t->n_iw++;
    return true;
}

static bool iw_fill_one_t_input(struct wallet_rpc_context *ctx,
                                const struct db_wallet_utxo *u,
                                struct ironwood_tx_t_input *out,
                                struct json_value *result)
{
    if (!u->script || u->script_len != 25u) {
        json_set_str(result, "Unsupported transparent input script");
        return false;
    }
    struct script spk;
    script_init(&spk);
    memcpy(spk.data, u->script, u->script_len);
    spk.size = u->script_len;
    struct tx_destination dest;
    struct privkey sk;
    bool got = script_extract_destination(&spk, &dest) && dest.type == DEST_KEY_ID &&
               keystore_get_key(&ctx->wallet->keystore, &dest.id.key, &sk);
    if (!got) {
        json_set_str(result, "Missing private key for transparent input");
        return false;
    }
    memcpy(out->prev_hash, u->txid, 32u);
    out->prev_n = u->vout;
    out->sequence = 0xffffffffu;
    out->value = u->value;
    memcpy(out->script_pub_key, u->script, 25u);
    out->script_len = 25u;
    memcpy(out->privkey, sk.vch, 32u);
    out->compressed = sk.fCompressed;
    memory_cleanse(&sk, sizeof sk);
    return true;
}

static bool iw_sum_utxos(const struct db_wallet_utxo *sel, int n_sel, int64_t *total_out)
{
    int64_t total = 0;
    for (int i = 0; i < n_sel; ++i) {
        if (sel[i].value <= 0 || !MoneyRange(sel[i].value) || total > MAX_MONEY - sel[i].value)
            return false; // raw-return-ok: caller reports insufficient/invalid funds
        total += sel[i].value;
    }
    *total_out = total;
    return true;
}

static bool iw_select_t_inputs(struct wallet_rpc_context *ctx,
                               const struct tx_destination *from_dest,
                               int64_t target, int tip, int32_t spend_floor,
                               struct ironwood_tx_t_input *t_ins, size_t *n_in_out,
                               int64_t *total_out, struct json_value *result)
{
    uint8_t addr_hash[20];
    if (from_dest->type == DEST_KEY_ID) memcpy(addr_hash, from_dest->id.key.id.data, 20u);
    else if (from_dest->type == DEST_SCRIPT_ID) memcpy(addr_hash, from_dest->id.script.hash.data, 20u);
    else { json_set_str(result, "Unsupported transparent from address"); return false; }

    struct db_wallet_utxo *sel = zcl_calloc(IW_SEND_MAX_INPUTS, sizeof *sel, "iw_t_sel");
    if (!sel) { json_set_str(result, "Out of memory"); return false; }
    int n_sel = db_wallet_utxo_select_coins_for_address_above(
        ctx->node_db, target, tip, addr_hash, spend_floor, sel, (int)IW_SEND_MAX_INPUTS);
    int64_t total = 0;
    if (n_sel <= 0 || !iw_sum_utxos(sel, n_sel, &total) || total < target) {
        for (int i = 0; i < n_sel; ++i) db_wallet_utxo_free(&sel[i]);
        free(sel);
        json_set_str(result, "Insufficient transparent funds");
        return false;
    }
    bool ok = true;
    zcl_mutex_lock(&ctx->wallet->cs);
    for (int i = 0; i < n_sel && ok; ++i)
        ok = iw_fill_one_t_input(ctx, &sel[i], &t_ins[i], result);
    zcl_mutex_unlock(&ctx->wallet->cs);
    for (int i = 0; i < n_sel; ++i) db_wallet_utxo_free(&sel[i]);
    free(sel);
    if (!ok) return false;
    *n_in_out = (size_t)n_sel;
    *total_out = total;
    return true;
}

static bool iw_spend_from_transparent(struct wallet_rpc_context *ctx,
                                      const struct tx_destination *from_dest,
                                      struct iw_send_targets *t, int64_t fee,
                                      int tip, int32_t spend_floor,
                                      struct wallet_tx *wtx, struct json_value *result)
{
    if (fee < 0 || !MoneyRange(fee) || t->total_out > MAX_MONEY - fee) {
        json_set_str(result, "Send total plus fee exceeds money range");
        return false;
    }
    struct ironwood_tx_t_input *t_ins = zcl_calloc(IW_SEND_MAX_INPUTS, sizeof *t_ins, "iw_tins");
    if (!t_ins) { json_set_str(result, "Out of memory"); return false; }
    size_t n_in = 0u;
    int64_t selected = 0, target = t->total_out + fee;
    bool ok = iw_select_t_inputs(ctx, from_dest, target, tip, spend_floor,
                                 t_ins, &n_in, &selected, result);
    struct script change_script;
    if (ok && selected > target) {
        script_for_destination(&change_script, from_dest);
        t->t_outs[t->n_t++] = (struct ironwood_tx_t_output){
            .value = selected - target,
            .script_pub_key = change_script.data,
            .script_len = change_script.size,
        };
    }
    if (ok) {
        struct ironwood_tx_build_request req = {
            .branch_id = iw_active_branch_id(),
            .lock_time = 0u,
            .expiry_height = (uint32_t)(tip + 20),
            .t_inputs = t_ins, .n_t_inputs = n_in,
            .t_outputs = t->t_outs, .n_t_outputs = t->n_t,
            .iw_outputs = t->iw_outs, .n_iw_outputs = t->n_iw,
            .enable_spends = true, .enable_outputs = true,
        };
        struct zcl_result r = iw_tip_anchor(tip, req.anchor);
        if (r.ok) r = ironwood_tx_build(&req, &wtx->tx);
        if (!r.ok) {
            json_set_str(result, r.message[0] ? r.message : "Failed to build Ironwood transaction");
            ok = false;
        }
    }
    memory_cleanse(t_ins, IW_SEND_MAX_INPUTS * sizeof *t_ins);
    free(t_ins);
    return ok;
}

static bool iw_note_meta_ok(const struct db_ironwood_note *n, const char *from_filter,
                            int tip, int min_conf, int32_t spend_floor)
{
    if (n->spent || n->value <= 0 || !MoneyRange(n->value) || n->block_height <= 0)
        return false;
    if (from_filter && strcmp(n->address, from_filter) != 0) return false;
    if (min_conf > 0 && (tip - n->block_height + 1) < min_conf) return false;
    if (spend_floor != WALLET_SPEND_NO_FLOOR && n->block_height <= spend_floor) return false;
    return true;
}

static bool iw_note_is_spendable(const struct db_ironwood_note *n, const char *from_filter,
                                 int tip, int min_conf, int32_t spend_floor,
                                 const uint8_t anchor[32], struct ironwood_note_witness *w_out,
                                 bool *stale_out)
{
    if (!iw_note_meta_ok(n, from_filter, tip, min_conf, spend_floor)) return false;
    bool spent = false;
    if (node_db_ironwood_nullifier_is_spent(n->nullifier, &spent) && spent) return false;
    uint8_t root[32];
    bool ok = n->witness_len > 0u &&
              ironwood_witness_deserialize(n->witness_data, n->witness_len, w_out).ok &&
              ironwood_witness_root(w_out, root).ok && memcmp(root, anchor, 32u) == 0;
    if (!ok && stale_out) *stale_out = true;
    return ok;
}

static bool iw_select_iw_spends(struct wallet_rpc_context *ctx, const char *from_filter,
                                const struct db_ironwood_note *notes, int n_all, int tip,
                                int min_conf, int32_t spend_floor, const uint8_t anchor[32],
                                int64_t target, struct ironwood_tx_spend *spends, size_t *n_sp_out,
                                int64_t *sel_out, bool *saw_stale_out, struct json_value *result)
{
    size_t n_sp = 0u;
    int64_t selected = 0;
    bool saw_stale = false;
    for (int i = 0; i < n_all && selected < target && n_sp < IW_SEND_MAX_INPUTS; ++i) {
        struct ironwood_note_witness w;
        if (!iw_note_is_spendable(&notes[i], from_filter, tip, min_conf, spend_floor,
                                  anchor, &w, &saw_stale))
            continue;
        if (selected > MAX_MONEY - notes[i].value) {
            json_set_str(result, "Selected Ironwood notes exceed money range");
            return false;
        }
        struct zcl_result ur = wallet_ironwood_unseal_key(
            ctx->node_db, notes[i].ivk, spends[n_sp].sk, &spends[n_sp].internal);
        if (!ur.ok) {
            json_set_str(result, ur.message[0] ? ur.message : "Failed to unlock Ironwood spending key");
            return false;
        }
        memcpy(spends[n_sp].diversifier, notes[i].diversifier, 11u);
        memcpy(spends[n_sp].pk_d, notes[i].pk_d, 32u);
        spends[n_sp].value = (uint64_t)notes[i].value;
        memcpy(spends[n_sp].rho, notes[i].rho, 32u);
        memcpy(spends[n_sp].rseed, notes[i].rseed, 32u);
        memcpy(spends[n_sp].path, w.auth_path, sizeof spends[n_sp].path);
        spends[n_sp].pos = (uint32_t)w.position;
        selected += notes[i].value;
        n_sp++;
    }
    if (saw_stale_out) *saw_stale_out = saw_stale;
    if (n_sp == 0u || selected < target) {
        json_set_str(result, saw_stale ? "Ironwood note witness out of sync with chain tip (rescan needed)"
                                       : "Insufficient spendable Ironwood funds");
        return false;
    }
    *n_sp_out = n_sp;
    *sel_out = selected;
    return true;
}

static bool iw_select_with_rescan(struct wallet_rpc_context *ctx, const char *from_filter, int tip,
                                  int min_conf, int32_t spend_floor, const uint8_t anchor[32],
                                  int64_t target, struct ironwood_tx_spend *spends, size_t *n_sp_out,
                                  int64_t *sel_out, struct json_value *result)
{
    for (int pass = 0; pass < 2; ++pass) {
        struct db_ironwood_note *notes = NULL;
        int n_all = db_ironwood_note_list_unspent_alloc(ctx->node_db, &notes);
        if (n_all <= 0 || !notes) { free(notes); json_set_str(result, "No unspent Ironwood notes available"); return false; }
        bool saw_stale = false;
        bool ok = iw_select_iw_spends(ctx, from_filter, notes, n_all, tip, min_conf, spend_floor,
                                      anchor, target, spends, n_sp_out, sel_out, &saw_stale, result);
        memory_cleanse(notes, (size_t)n_all * sizeof *notes);
        free(notes);
        if (ok || pass > 0 || !saw_stale) return ok;
        LOG_WARN("wallet_shielded", "ironwood send: stale witness at tip %d; rescanning", tip);
        if (!wallet_ironwood_rescan_from_context(ctx, tip)) return false;
    }
    return false;
}

static bool iw_spend_from_ironwood(struct wallet_rpc_context *ctx, const char *from_addr,
                                   struct iw_send_targets *t, int64_t fee,
                                   int tip, int min_conf, int32_t spend_floor,
                                   struct wallet_tx *wtx, struct json_value *result)
{
    if (fee < 0 || !MoneyRange(fee) || t->total_out > MAX_MONEY - fee) { json_set_str(result, "Send total plus fee exceeds money range"); return false; }
    uint8_t anchor[32];
    if (!iw_tip_anchor(tip, anchor).ok) { json_set_str(result, "Ironwood note commitment anchor unavailable"); return false; }
    struct ironwood_tx_spend *spends = zcl_calloc(IW_SEND_MAX_INPUTS, sizeof *spends, "iw_spends");
    if (!spends) { json_set_str(result, "Out of memory"); return false; }

    const char *from_filter = strcmp(from_addr, "account") == 0 ? NULL : from_addr;
    size_t n_sp = 0u;
    int64_t selected = 0, target = t->total_out + fee;
    bool ok = iw_select_with_rescan(ctx, from_filter, tip, min_conf, spend_floor,
                                    anchor, target, spends, &n_sp, &selected, result);
    if (ok) ok = iw_append_change_output(ctx, selected - target, t, result);
    if (ok) {
        struct ironwood_tx_build_request req = {
            .branch_id = iw_active_branch_id(),
            .lock_time = 0u,
            .expiry_height = (uint32_t)(tip + 20),
            .t_outputs = t->t_outs, .n_t_outputs = t->n_t,
            .iw_spends = spends, .n_iw_spends = n_sp,
            .iw_outputs = t->iw_outs, .n_iw_outputs = t->n_iw,
            .enable_spends = true, .enable_outputs = true,
        };
        memcpy(req.anchor, anchor, 32u);
        struct zcl_result r = ironwood_tx_build(&req, &wtx->tx);
        if (!r.ok) {
            json_set_str(result, r.message[0] ? r.message : "Failed to build Ironwood transaction");
            ok = false;
        }
    }
    memory_cleanse(spends, IW_SEND_MAX_INPUTS * sizeof *spends);
    free(spends);
    return ok;
}

struct iw_sap_sign_ctx {
    void *proving_ctx;
    const struct sapling_key_entry *key;
    uint8_t (*ars)[32];
    size_t n_spends;
    int64_t value_balance;
};

static struct zcl_result iw_sapling_sign_cb(void *user, const uint8_t sighash[32],
                                            uint8_t (*spend_sigs_out)[64],
                                            uint8_t binding_sig_out[64])
{
    struct iw_sap_sign_ctx *sc = user;
    for (size_t i = 0u; i < sc->n_spends; ++i) {
        uint8_t rsk[32];
        struct fs ask_fs, ar_fs, rsk_fs;
        fs_from_bytes(&ask_fs, sc->key->xsk.expsk.ask);
        fs_from_bytes(&ar_fs, sc->ars[i]);
        fs_add(&rsk_fs, &ask_fs, &ar_fs);
        fs_to_bytes(rsk, &rsk_fs);
        memory_cleanse(&ask_fs, sizeof ask_fs);
        memory_cleanse(&ar_fs, sizeof ar_fs);
        memory_cleanse(&rsk_fs, sizeof rsk_fs);
        bool ok = redjubjub_sign(rsk, sighash, 32u, spend_sigs_out[i], 5);
        memory_cleanse(rsk, sizeof rsk);
        if (!ok) return ZCL_ERR(-1, "Sapling spend-auth signature failed");
    }
    if (!zclassic_sapling_binding_sig(sc->proving_ctx, sc->value_balance, sighash, binding_sig_out))
        return ZCL_ERR(-1, "Sapling binding signature failed");
    return ZCL_OK;
}

static bool iw_build_one_sapling_spend(struct wallet_rpc_context *ctx, void *pctx,
                                       const struct sapling_key_entry *key,
                                       const struct db_sapling_note *note, int tip,
                                       struct spend_description *sd, uint8_t ar[32],
                                       struct json_value *result)
{
    struct incremental_witness w;
    int wheight = 0;
    if (wallet_note_witness_status(ctx->node_db, note->txid, note->output_index,
                                   tip, &w, &wheight) != 0) {
        json_set_str(result, "Sapling note witness missing or stale (run rescanwitnesses)");
        return false;
    }
    struct uint256 root;
    incremental_witness_root(&w, &root);
    uint8_t mpath[1 + 32 * 33];
    size_t mpath_len = 0u;
    if (!incremental_witness_merkle_path(&w, mpath, &mpath_len)) {
        json_set_str(result, "Sapling witness path extraction failed");
        return false;
    }
    uint64_t pos = incremental_tree_size(&w.tree) - 1u;
    if (!sapling_build_spend_with_ctx(pctx, key->xsk.expsk.ask, key->xsk.expsk.nsk,
                                      note->diversifier, note->pk_d, note->rcm,
                                      (uint64_t)note->value, pos, root.data,
                                      mpath, mpath_len, sd->cv.data, sd->nullifier.data,
                                      sd->rk.data, sd->zkproof, ar)) {
        json_set_str(result, "Sapling spend proof generation failed");
        return false;
    }
    memcpy(sd->anchor.data, root.data, 32u);
    return true;
}

static bool iw_sap_note_usable(const struct db_sapling_note *n, int tip,
                               int min_conf, int32_t spend_floor)
{
    if (n->value <= 0 || !MoneyRange(n->value) || n->block_height <= 0) return false;
    if (min_conf > 0 && (tip - n->block_height + 1) < min_conf) return false;
    if (spend_floor != WALLET_SPEND_NO_FLOOR && n->block_height <= spend_floor) return false;
    bool nf_spent = false;
    return !(node_db_sapling_nullifier_is_spent(n->nullifier, &nf_spent) && nf_spent);
}

static bool iw_select_sap_notes(struct wallet_rpc_context *ctx,
                                const struct sapling_key_entry *from_z_key,
                                int tip, int min_conf, int32_t spend_floor,
                                int64_t target, struct db_sapling_note *notes,
                                size_t *n_sp_out, int64_t *sel_out,
                                struct json_value *result)
{
    int n_avail = db_sapling_note_list_unspent_for_ivk(
        ctx->node_db, from_z_key->ivk, notes, (int)IW_SEND_MAX_INPUTS);
    if (n_avail <= 0) {
        json_set_str(result, "No spendable Sapling notes available for migration");
        return false;
    }
    int64_t selected = 0;
    size_t n_sp = 0u;
    for (int i = 0; i < n_avail && selected < target; ++i) {
        if (!iw_sap_note_usable(&notes[i], tip, min_conf, spend_floor)) continue;
        if (selected > MAX_MONEY - notes[i].value) {
            json_set_str(result, "Selected Sapling notes exceed money range");
            return false;
        }
        if (n_sp != (size_t)i) notes[n_sp] = notes[i];
        selected += notes[n_sp].value;
        n_sp++;
    }
    if (n_sp == 0u || selected < target) {
        json_set_str(result, "Insufficient Sapling funds for migration");
        return false;
    }
    *n_sp_out = n_sp;
    *sel_out = selected;
    return true;
}

static bool iw_sap_anchors_match(const struct spend_description *sds, size_t n_sp,
                                 struct json_value *result)
{
    for (size_t i = 1u; i < n_sp; ++i) {
        if (memcmp(sds[i].anchor.data, sds[0].anchor.data, 32u) != 0) {
            json_set_str(result, "Sapling note witness roots inconsistent (run rescanwitnesses)");
            return false;
        }
    }
    return true;
}

static bool iw_build_sap_migration_tx(struct wallet_rpc_context *ctx, void *pctx,
                                      const struct sapling_key_entry *from_z_key,
                                      const struct db_sapling_note *notes, size_t n_sp,
                                      int64_t selected, struct iw_send_targets *t, int tip,
                                      struct spend_description *sds, uint8_t (*ars)[32],
                                      struct wallet_tx *wtx, struct json_value *result)
{
    for (size_t i = 0u; i < n_sp; ++i) {
        if (!iw_build_one_sapling_spend(ctx, pctx, from_z_key, &notes[i], tip, &sds[i], ars[i], result))
            return false; // raw-return-ok: error already written to RPC result
    }
    if (!iw_sap_anchors_match(sds, n_sp, result)) return false; // raw-return-ok: error in result
    struct iw_sap_sign_ctx sctx = {
        .proving_ctx = pctx, .key = from_z_key, .ars = ars,
        .n_spends = n_sp, .value_balance = selected,
    };
    struct ironwood_tx_build_request req = {
        .branch_id = iw_active_branch_id(),
        .lock_time = 0u,
        .expiry_height = (uint32_t)(tip + 20),
        .t_outputs = t->t_outs, .n_t_outputs = t->n_t,
        .sapling_spends = sds, .n_sapling_spends = n_sp,
        .sapling_value_balance = selected,
        .sapling_sign_fn = iw_sapling_sign_cb, .sapling_sign_user = &sctx,
        .iw_outputs = t->iw_outs, .n_iw_outputs = t->n_iw,
        .enable_spends = true, .enable_outputs = true,
    };
    struct zcl_result r = iw_tip_anchor(tip, req.anchor);
    if (r.ok) r = ironwood_tx_build(&req, &wtx->tx);
    if (!r.ok) {
        json_set_str(result, r.message[0] ? r.message : "Sapling-to-Ironwood migration failed");
        return false;
    }
    return true;
}

static bool iw_spend_from_sapling(struct wallet_rpc_context *ctx,
                                  const struct sapling_key_entry *from_z_key,
                                  struct iw_send_targets *t, int64_t fee,
                                  int tip, int min_conf, int32_t spend_floor,
                                  struct wallet_tx *wtx, struct json_value *result)
{
    if (fee < 0 || !MoneyRange(fee) || t->total_out > MAX_MONEY - fee) {
        json_set_str(result, "Send total plus fee exceeds money range");
        return false;
    }
    struct db_sapling_note *notes = zcl_calloc(IW_SEND_MAX_INPUTS, sizeof *notes, "iw_sap_notes");
    if (!notes) { json_set_str(result, "Out of memory"); return false; }
    size_t n_sp = 0u;
    int64_t selected = 0, target = t->total_out + fee;
    if (!iw_select_sap_notes(ctx, from_z_key, tip, min_conf, spend_floor, target,
                             notes, &n_sp, &selected, result) ||
        !iw_append_change_output(ctx, selected - target, t, result)) {
        memory_cleanse(notes, IW_SEND_MAX_INPUTS * sizeof *notes);
        free(notes);
        return false;
    }
    void *pctx = zclassic_sapling_proving_ctx_init();
    struct spend_description *sds = zcl_calloc(n_sp, sizeof *sds, "iw_sap_sds");
    uint8_t (*ars)[32] = zcl_calloc(n_sp, 32u, "iw_sap_ars");
    bool ok = (pctx != NULL && sds != NULL && ars != NULL);
    if (!ok) json_set_str(result, "Failed to initialize Sapling proving context");
    else ok = iw_build_sap_migration_tx(ctx, pctx, from_z_key, notes, n_sp, selected, t, tip, sds, ars, wtx, result);
    if (pctx) zclassic_sapling_proving_ctx_free(pctx);
    if (ars) memory_cleanse(ars, n_sp * 32u);
    free(ars);
    free(sds);
    memory_cleanse(notes, IW_SEND_MAX_INPUTS * sizeof *notes);
    free(notes);
    return ok;
}

static bool iw_dispatch_spend(struct wallet_rpc_context *ctx, const char *from_addr,
                              struct iw_send_targets *t, int64_t fee, int tip,
                              int min_conf, int32_t spend_floor,
                              struct wallet_tx *wtx, struct json_value *result)
{
    if (strcmp(from_addr, "account") == 0 || iw_decode_active_addr(from_addr, NULL))
        return iw_spend_from_ironwood(ctx, from_addr, t, fee, tip, min_conf, spend_floor, wtx, result);
    if (wallet_addr_is_sapling(from_addr)) {
        uint8_t d[11], pk_d[32];
        struct sapling_key_entry zkey_copy;
        bool found = false;
        if (sapling_decode_payment_address(from_addr, d, pk_d)) {
            zcl_mutex_lock(&ctx->wallet->cs);
            const struct sapling_key_entry *zkey =
                sapling_keystore_find_by_owned_address(&ctx->wallet->sapling_keys, d, pk_d);
            if (zkey) { zkey_copy = *zkey; found = true; }
            zcl_mutex_unlock(&ctx->wallet->cs);
        }
        if (!found) { json_set_str(result, "Sapling from address not found in wallet"); return false; }
        bool ok = iw_spend_from_sapling(ctx, &zkey_copy, t, fee, tip, min_conf, spend_floor, wtx, result);
        memory_cleanse(&zkey_copy, sizeof zkey_copy);
        return ok;
    }
    struct tx_destination from_dest;
    if (!wallet_decode_address(from_addr, &from_dest)) {
        json_set_str(result, "Invalid from address");
        return false;
    }
    return iw_spend_from_transparent(ctx, &from_dest, t, fee, tip, spend_floor, wtx, result);
}

static size_t iw_extract_spent_nfs(const struct transaction *tx,
                                   uint8_t nfs_out[IW_SEND_MAX_INPUTS][32])
{
    struct v6_wire_view v6v;
    if (!tx->v6_wire.data || tx->v6_wire.size == 0u ||
        v6_core_parse(tx->v6_wire.data, tx->v6_wire.size, &v6v) != V6_WIRE_OK)
        return 0u;
    size_t cap = v6v.ironwood.count < IW_SEND_MAX_INPUTS
        ? (size_t)v6v.ironwood.count : IW_SEND_MAX_INPUTS;
    size_t count = 0u;
    for (size_t i = 0u; i < cap; ++i) {
        struct v6_action_view av;
        if (v6_core_bundle_action(&v6v.ironwood, i, &av) && av.nullifier.size == 32u)
            memcpy(nfs_out[count++], av.nullifier.data, 32u);
    }
    return count;
}

static bool iw_admit_and_mark_spent(struct wallet_rpc_context *ctx,
                                    struct wallet_tx *wtx,
                                    struct json_value *result)
{
    transaction_compute_hash(&wtx->tx);
    wtx->time_received = GetTime();
    wtx->from_me = true;
    wtx->used = true;
    if (ctx->wallet_db) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok) {
            transaction_free(&wtx->tx);
            json_set_str(result, "Cannot persist wallet before broadcast — send aborted");
            LOG_ERROR_IN("z_sendmany_run", "wallet",
                         "ironwood z_sendmany: pre-broadcast flush failed (code=%d): %s",
                         fr.code, fr.message);
            return false;
        }
    }
    uint8_t spent_nfs[IW_SEND_MAX_INPUTS][32];
    size_t n_spent_nfs = iw_extract_spent_nfs(&wtx->tx, spent_nfs);
    uint8_t txid[32];
    memcpy(txid, wtx->tx.hash.data, 32u);
    bool ok = z_sendmany_admit_relay(ctx, wtx, result);
    if (ok) wallet_ironwood_mark_spent_from_context(ctx, spent_nfs, n_spent_nfs, txid);
    return ok;
}

bool wallet_ironwood_z_sendmany(struct wallet_rpc_context *ctx,
                                const struct chain_params *cp,
                                const char *from_addr,
                                const struct json_value *recipients,
                                const struct json_value *params,
                                struct wallet_tx *prepared,
                                struct json_value *result,
                                int32_t spend_floor)
{
    (void)cp;
    if (!wallet_ctx_db_ready(ctx)) {
        json_set_str(result, "Wallet database unavailable");
        LOG_FAIL("wallet_shielded", "ironwood z_sendmany: node_db unavailable");
    }
    int min_conf = 1;
    if (!z_sendmany_minconf(params, &min_conf) || min_conf < 0) {
        json_set_str(result, "Invalid minconf");
        LOG_FAIL("wallet_shielded", "ironwood z_sendmany: invalid minconf");
    }
    struct db_ironwood_key acct = {0};
    struct zcl_result ar = wallet_ironwood_ensure_account(ctx->node_db, ctx->wallet, &acct);
    if (!ar.ok) {
        json_set_str(result, ar.message[0] ? ar.message : "Failed to prepare Ironwood account");
        LOG_FAIL("wallet_shielded", "ironwood z_sendmany: ensure_account failed");
    }
    struct iw_send_targets targets;
    bool targets_ok = iw_collect_targets(recipients, acct.ovk, &targets, result);
    memory_cleanse(&acct, sizeof acct);
    if (!targets_ok) {
        memory_cleanse(&targets, sizeof targets);
        LOG_FAIL("wallet_shielded", "ironwood z_sendmany: invalid recipients");
    }

    int tip = iw_current_tip(ctx);
    int64_t fee = ctx->wallet->default_fee < 100 ? 100 : ctx->wallet->default_fee;
    struct wallet_tx wtx;
    memset(&wtx, 0, sizeof wtx);
    transaction_init(&wtx.tx);
    bool built = iw_dispatch_spend(ctx, from_addr, &targets, fee, tip, min_conf, spend_floor, &wtx, result);
    memory_cleanse(&targets, sizeof targets);
    if (!built) {
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet_shielded", "ironwood z_sendmany: tx build failed");
    }
    if (prepared) {
        transaction_compute_hash(&wtx.tx);
        wtx.time_received = GetTime();
        wtx.from_me = true;
        wtx.used = true;
        *prepared = wtx;
        return true;
    }
    return iw_admit_and_mark_spent(ctx, &wtx, result);
}

