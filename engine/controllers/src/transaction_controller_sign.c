/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * signrawtransaction RPC and per-input transparent signing helpers. */

#include "controllers/transaction_controller_internal.h"
#include "wallet/wallet.h"
#include <math.h>

struct rawtx_sign_overlay {
    struct privkey *keys;
    size_t num_keys;
    struct script *scripts;
    size_t num_scripts;
};

static void rawtx_sign_overlay_free(struct rawtx_sign_overlay *overlay)
{
    if (!overlay) return;
    if (overlay->keys) {
        memory_cleanse(overlay->keys,
                       overlay->num_keys * sizeof(*overlay->keys));
        free(overlay->keys);
    }
    free(overlay->scripts);
    memset(overlay, 0, sizeof(*overlay));
}

static bool rawtx_sign_get_key(const struct basic_keystore *wallet_ks,
                               const struct rawtx_sign_overlay *overlay,
                               const struct key_id *wanted,
                               struct privkey *key_out)
{
    if (overlay) {
        for (size_t i = 0; i < overlay->num_keys; i++) {
            struct pubkey pk;
            if (privkey_get_pubkey(&overlay->keys[i], &pk)) {
                struct key_id have = pubkey_get_id(&pk);
                if (memcmp(have.id.data, wanted->id.data,
                           sizeof(have.id.data)) == 0) {
                    *key_out = overlay->keys[i];
                    return true;
                }
            }
        }
    }
    return wallet_ks && keystore_get_key(wallet_ks, wanted, key_out);
}

static bool rawtx_sign_get_script(const struct basic_keystore *wallet_ks,
                                  const struct rawtx_sign_overlay *overlay,
                                  const struct uint160 *wanted,
                                  struct script *script_out)
{
    if (overlay) {
        for (size_t i = 0; i < overlay->num_scripts; i++) {
            struct script_id sid;
            script_id_from_script(&sid, &overlay->scripts[i]);
            if (memcmp(sid.hash.data, wanted->data,
                       sizeof(sid.hash.data)) == 0) {
                *script_out = overlay->scripts[i];
                return true;
            }
        }
    }
    return wallet_ks && keystore_get_cscript(wallet_ks, wanted, script_out);
}

struct rawtx_sign_prevout {
    struct uint256 txid;
    uint32_t vout;
    struct script script_pub_key;
    int64_t amount;
    bool valid;
};

static bool rawtx_sign_push(struct script *ss, const unsigned char *data,
                            size_t size)
{
    if (ss->size > MAX_SCRIPT_SIZE || size > MAX_SCRIPT_SIZE) return false;
    size_t prefix = size < OP_PUSHDATA1 ? 1 : (size <= 0xff ? 2 : 3);
    size_t need = prefix + size;
    if (need > MAX_SCRIPT_SIZE - ss->size) return false;
    return script_push_data(ss, data, size);
}

static bool rawtx_sign_key_signature(
    const struct basic_keystore *wallet_ks,
    const struct rawtx_sign_overlay *overlay, const struct key_id *kid,
    const struct uint256 *sighash, struct pubkey *pub,
    unsigned char sig[SIGNATURE_SIZE + 1], size_t *siglen)
{
    struct privkey key = {0};
    bool ok = rawtx_sign_get_key(wallet_ks, overlay, kid, &key);
    if (ok) ok = privkey_get_pubkey(&key, pub);
    if (ok) ok = privkey_sign(&key, sighash, sig, siglen);
    memory_cleanse(&key, sizeof(key));
    if (!ok || !*siglen || *siglen > SIGNATURE_SIZE) return false;
    sig[(*siglen)++] = SIGHASH_ALL;
    return true;
}

static int sign_one_input_add_multisig_sigs(
    struct script *ss, unsigned char solutions[20][65],
    const size_t *solution_sizes, int n_keys, int n_required,
    const struct uint256 *sighash, const struct basic_keystore *wallet_ks,
    const struct rawtx_sign_overlay *overlay)
{
    int sigs_added = 0;
    for (int k = 0; k < n_keys && sigs_added < n_required; k++) {
        struct pubkey pk;
        pubkey_set(&pk, solutions[k + 1], solution_sizes[k + 1]);
        struct key_id kid = pubkey_get_id(&pk);
        unsigned char sig[SIGNATURE_SIZE + 1];
        size_t siglen = 0;
        if (!rawtx_sign_key_signature(wallet_ks, overlay, &kid, sighash,
                                       &pk, sig, &siglen)) continue;
        if (!rawtx_sign_push(ss, sig, siglen)) {
            LOG_ERROR("tx", "sign_one_input: multisig signature exceeds script capacity");
            return -1;
        }
        sigs_added++;
    }
    return sigs_added;
}

static bool rawtx_sign_single_key(struct script *ss, enum txnouttype type,
    const unsigned char *solution, size_t solution_size,
    const struct uint256 *sighash, const struct basic_keystore *wallet_ks,
    const struct rawtx_sign_overlay *overlay)
{
    struct key_id kid;
    struct pubkey pk;
    if (type == TX_PUBKEYHASH) {
        memcpy(kid.id.data, solution, sizeof(kid.id.data));
    } else {
        pubkey_set(&pk, solution, solution_size);
        kid = pubkey_get_id(&pk);
    }
    unsigned char sig[SIGNATURE_SIZE + 1];
    size_t siglen = 0;
    if (!rawtx_sign_key_signature(wallet_ks, overlay, &kid, sighash,
                                   &pk, sig, &siglen))
        return false; // raw-return-ok: sign_one_input logs signing failure
    if (!rawtx_sign_push(ss, sig, siglen)) return false;
    return type != TX_PUBKEYHASH || rawtx_sign_push(ss, pk.vch, pk.size);
}

static bool rawtx_sign_script(struct script *ss, enum txnouttype type,
    unsigned char solutions[20][65], const size_t *solution_sizes,
    size_t num_solutions, const struct uint256 *sighash,
    const struct basic_keystore *wallet_ks,
    const struct rawtx_sign_overlay *overlay)
{
    if (type == TX_PUBKEYHASH || type == TX_PUBKEY)
        return rawtx_sign_single_key(ss, type, solutions[0], solution_sizes[0],
                                     sighash, wallet_ks, overlay);
    if (type != TX_MULTISIG || num_solutions < 3) return false;
    int n_required = solutions[0][0];
    int n_keys = (int)num_solutions - 2;
    if (n_required <= 0 || n_required > n_keys) return false;
    if (!script_push_op(ss, OP_0)) return false;
    return sign_one_input_add_multisig_sigs(ss, solutions, solution_sizes,
        n_keys, n_required, sighash, wallet_ks, overlay) == n_required;
}

static bool sign_one_input(struct transaction *tx, unsigned int idx,
                           const struct script *script_pub_key,
                           int64_t amount, uint32_t branch_id,
                           struct basic_keystore *wallet_ks,
                           const struct rawtx_sign_overlay *overlay)
{
    enum txnouttype type;
    unsigned char solutions[20][65];
    size_t solution_sizes[20];
    size_t num_solutions = 0;

    const struct script *signing_script = script_pub_key;
    struct script redeem;
    bool is_p2sh = false;

    if (!script_solver(script_pub_key, &type, solutions, solution_sizes,
                       &num_solutions))
        LOG_FAIL("tx", "sign_one_input: script_solver failed for input %u", idx);

    if (type == TX_SCRIPTHASH) {
        struct uint160 script_hash;
        memcpy(script_hash.data, solutions[0], 20);
        if (!rawtx_sign_get_script(wallet_ks, overlay, &script_hash, &redeem))
            LOG_FAIL("tx", "sign_one_input: P2SH redeem script not found for input %u", idx);
        is_p2sh = true;
        signing_script = &redeem;
        if (!script_solver(&redeem, &type, solutions, solution_sizes,
                           &num_solutions))
            LOG_FAIL("tx", "sign_one_input: script_solver failed on redeem script for input %u", idx);
    }

    struct sighash_type ht;
    ht.raw = SIGHASH_ALL;
    struct precomputed_tx_data txdata;
    precompute_tx_data(tx, &txdata);

    struct uint256 sighash;
    if (!signature_hash(signing_script, tx, idx, ht, amount,
                        branch_id, &txdata, &sighash))
        LOG_FAIL("tx", "sign_one_input: signature_hash failed for input %u", idx);

    /* Keep the input's existing authorization until the whole replacement,
     * including any P2SH redeem-script push, has succeeded. */
    struct script signed_script = {0};
    if (!rawtx_sign_script(&signed_script, type, solutions, solution_sizes,
                           num_solutions, &sighash, wallet_ks, overlay)) {
        LOG_ERROR("tx", "sign_one_input: signing failed for input %u", idx);
        return false;
    }
    if (is_p2sh && !rawtx_sign_push(&signed_script, redeem.data, redeem.size)) {
        LOG_ERROR("tx", "sign_one_input: redeem script exceeds input %u capacity", idx);
        return false;
    }
    tx->vin[idx].script_sig = signed_script;
    return true;
}

static void rawtx_sign_decode_overlay_keys(struct rawtx_sign_overlay *overlay,
                                           const struct json_value *privkeys,
                                           size_t key_cap)
{
    const struct chain_params *cp = chain_params_get();
    size_t sec_pfx_len;
    const unsigned char *sec_pfx = chain_params_base58_prefix(
        cp, B58_SECRET_KEY, &sec_pfx_len);
    for (size_t i = 0; i < key_cap; i++) {
        const struct json_value *kv = json_at(privkeys, i);
        if (!kv || kv->type != JSON_STR) continue;
        struct privkey pk = {0};
        if (decode_secret(json_get_str(kv), sec_pfx, sec_pfx_len, &pk))
            overlay->keys[overlay->num_keys++] = pk;
        memory_cleanse(pk.vch, 32);
    }
}

static bool rawtx_sign_parse_script(const struct json_value *value,
                                   struct script *script)
{
    if (!value || value->type != JSON_STR) return false;
    const char *hex = json_get_str(value);
    size_t len = strlen(hex);
    if (len > 2 * MAX_SCRIPT_SIZE) return false;
    if (len && !IsHex(hex)) return false;
    script->size = len / 2;
    return ParseHex(hex, script->data, script->size) == script->size;
}

static bool rawtx_sign_prevout_amount(const struct json_value *value,
                                     int64_t *amount)
{
    *amount = 0;
    if (!value) return true;
    if (value->type == JSON_REAL && value->has_fixed8) {
        *amount = value->fixed8;
        return *amount >= 0 && *amount <= MAX_MONEY;
    }
    if (value->type != JSON_REAL && value->type != JSON_INT) return false;
    double coins = json_get_real(value);
    if (!isfinite(coins) || coins < 0 || coins > (double)MAX_MONEY / ZATOSHI_PER_ZCL)
        return false; // raw-return-ok: RPC caller reports invalid prevtxs entry
    double scaled = round(coins * ZATOSHI_PER_ZCL);
    if (scaled > (double)MAX_MONEY) return false;
    *amount = (int64_t)scaled;
    return true;
}

static bool rawtx_sign_parse_prevout_entry(const struct json_value *po,
                                           struct rawtx_sign_prevout *slot)
{
    const struct json_value *tid = json_get(po, "txid");
    const struct json_value *vn = json_get(po, "vout");
    const struct json_value *spk = json_get(po, "scriptPubKey");
    if (!parse_hash_str(json_get_str(tid), &slot->txid)) return false;
    if (!vn || vn->type != JSON_INT || vn->val.i < 0 || vn->val.i > UINT32_MAX)
        return false;
    slot->vout = (uint32_t)vn->val.i;
    if (!rawtx_sign_parse_script(spk, &slot->script_pub_key)) return false;
    if (!rawtx_sign_prevout_amount(json_get(po, "amount"), &slot->amount))
        return false; // raw-return-ok: RPC caller reports invalid prevtxs entry
    slot->valid = true;
    return true;
}

static bool rawtx_sign_alloc_script_overlay(struct rawtx_sign_overlay *overlay,
                                            const struct json_value *prev_arr)
{
    size_t script_cap = json_size(prev_arr);
    if (script_cap > 256) script_cap = 256;
    overlay->scripts = zcl_calloc(
        script_cap ? script_cap : 1,
        sizeof(*overlay->scripts), "rawtx_sign_scripts");
    return overlay->scripts != NULL;
}

static bool rawtx_sign_add_redeem_script(struct rawtx_sign_overlay *overlay,
                                         const struct json_value *rs)
{
    struct script redeem = {0};
    if (!rawtx_sign_parse_script(rs, &redeem)) return false;
    overlay->scripts[overlay->num_scripts++] = redeem;
    return true;
}

static const struct script *rawtx_sign_find_known_prevout(
    const struct rawtx_sign_prevout *prevouts, size_t num_prevouts,
    const struct tx_in *vin, int64_t *amount_out)
{
    for (size_t j = 0; j < num_prevouts; j++) {
        if (prevouts[j].valid &&
            uint256_cmp(&vin->prevout.hash, &prevouts[j].txid) == 0 &&
            vin->prevout.n == prevouts[j].vout) {
            *amount_out = prevouts[j].amount;
            return &prevouts[j].script_pub_key;
        }
    }
    return NULL;
}

static void rawtx_sign_load_coins_prevout(
    struct coins_view_cache *coins_tip, struct rawtx_sign_prevout *prevouts,
    size_t *num_prevouts, const struct tx_in *vin,
    const struct script **prev_script, int64_t *prev_amount)
{
    struct coins entry;
    coins_init(&entry);
    if (coins_view_cache_get_coins(coins_tip, &vin->prevout.hash, &entry)) {
        if (vin->prevout.n < entry.num_vout &&
            !tx_out_is_null(&entry.vout[vin->prevout.n])) {
            if (*num_prevouts < 256) {
                prevouts[*num_prevouts].txid = vin->prevout.hash;
                prevouts[*num_prevouts].vout = vin->prevout.n;
                prevouts[*num_prevouts].script_pub_key =
                    entry.vout[vin->prevout.n].script_pub_key;
                prevouts[*num_prevouts].amount =
                    entry.vout[vin->prevout.n].value;
                prevouts[*num_prevouts].valid = true;
                *prev_script = &prevouts[*num_prevouts].script_pub_key;
                *prev_amount = prevouts[*num_prevouts].amount;
                (*num_prevouts)++;
            }
        }
        coins_free(&entry);
    }
}

static bool rawtx_sign_load_key_overlay(struct rawtx_sign_overlay *overlay,
                                        const struct json_value *params)
{
    if (json_size(params) >= 3) {
        const struct json_value *privkeys = json_at(params, 2);
        if (privkeys && privkeys->type == JSON_ARR) {
            size_t key_cap = json_size(privkeys);
            if (key_cap > 256) key_cap = 256;
            overlay->keys = zcl_calloc(key_cap ? key_cap : 1,
                                       sizeof(*overlay->keys),
                                       "rawtx_sign_keys");
            if (!overlay->keys) return false;
            rawtx_sign_decode_overlay_keys(overlay, privkeys, key_cap);
        }
    }
    return true;
}

static bool rawtx_sign_collect_prevouts(const struct json_value *params,
                                        struct rawtx_sign_overlay *overlay,
                                        struct rawtx_sign_prevout *prevouts,
                                        size_t *num_prevouts)
{
    const struct json_value *prev_arr = json_at(params, 1);
    if (!prev_arr || prev_arr->type == JSON_NULL) return true;
    if (prev_arr->type != JSON_ARR || json_size(prev_arr) > 256) return false;
    if (!rawtx_sign_alloc_script_overlay(overlay, prev_arr)) return false;
    for (size_t i = 0; i < json_size(prev_arr); i++) {
        const struct json_value *po = json_at(prev_arr, i);
        if (!po || po->type != JSON_OBJ) return false;
        if (!rawtx_sign_parse_prevout_entry(po, &prevouts[*num_prevouts]))
            return false; // raw-return-ok: RPC caller reports invalid prevtxs entry
        const struct json_value *rs = json_get(po, "redeemScript");
        if (rs && !rawtx_sign_add_redeem_script(overlay, rs)) return false;
        (*num_prevouts)++;
    }
    return true;
}

static uint32_t rawtx_sign_current_branch_id(const struct rawtx_context *ctx)
{
    int tip_height = ctx->main_state ?
        active_chain_height(&ctx->main_state->chain_active) : 0;
    return consensus_current_epoch_branch_id(
        tip_height + 1, &chain_params_get()->consensus);
}

static bool rawtx_sign_push_hex_result(struct transaction *tx,
                                       struct json_value *result)
{
    char *hex = zcl_malloc(2 * 1024 * 1024, "tx_hex_buf");
    if (!hex) {
        json_set_str(result, "Out of memory encoding signed transaction");
        return false;
    }
    size_t hex_len = encode_hex_tx(tx, hex, 2 * 1024 * 1024);
    if (!hex_len || hex_len >= 2 * 1024 * 1024) {
        free(hex);
        json_set_str(result, "Signed transaction hex exceeds encoding capacity");
        return false;
    }
    hex[hex_len] = '\0';
    bool ok = json_push_kv_str(result, "hex", hex);
    free(hex);
    if (!ok) json_set_str(result, "Out of memory encoding signed transaction");
    return ok;
}

static struct basic_keystore *rawtx_sign_wallet_keys(struct rawtx_context *ctx)
{
    struct wallet *wallet = wallet_rpc_wallet();
    if (wallet && ctx->keystore == &wallet->keystore &&
        wallet_readiness_get(wallet).state == WALLET_READINESS_READY)
        return ctx->keystore;
    return NULL;
}

static void rawtx_sign_note_error(struct json_value *errors, unsigned int i,
                                  const char *message)
{
    struct json_value err = {0};
    json_set_object(&err);
    json_push_kv_int(&err, "vout", (int64_t)i);
    json_push_kv_str(&err, "error", message);
    json_push_back(errors, &err);
    json_free(&err);
}

static bool rawtx_sign_inputs(struct transaction *tx, struct rawtx_context *ctx,
    struct rawtx_sign_overlay *overlay, struct rawtx_sign_prevout *prevouts,
    size_t num_prevouts, struct json_value *errors, struct json_value *result,
    bool *all_complete)
{
    uint32_t branch_id = rawtx_sign_current_branch_id(ctx);
    struct basic_keystore *wallet_keys = rawtx_sign_wallet_keys(ctx);
    for (unsigned int i = 0; i < tx->num_vin; i++) {
        int64_t prev_amount = 0;
        const struct script *prev_script = rawtx_sign_find_known_prevout(
            prevouts, num_prevouts, &tx->vin[i], &prev_amount);
        /* The coins database is authoritative; the SQLite UTXO projection
         * must never decide which script or amount is signed. */
        if (!prev_script && ctx->coins_tip) {
            if (!rpc_require_chainstate_lookup_ready(ctx->main_state, result,
                    "signrawtransaction", "Chainstate lookup"))
                return false; // raw-return-ok: guard writes the explanatory RPC error
            rawtx_sign_load_coins_prevout(ctx->coins_tip, prevouts,
                &num_prevouts, &tx->vin[i], &prev_script, &prev_amount);
        }
        const char *error = NULL;
        if (!prev_script)
            error = "Input not found or already spent";
        else if (!sign_one_input(tx, i, prev_script, prev_amount,
                                  branch_id, wallet_keys, overlay))
            error = "Unable to sign input";
        if (error) {
            rawtx_sign_note_error(errors, i, error);
            *all_complete = false;
        }
    }
    return true;
}

bool rpc_signrawtransaction(const struct json_value *params, bool help,
                                    struct json_value *result)
{
    struct rawtx_context *ctx = rawtx_ctx();
    RPC_HELP(help, result,
        "signrawtransaction \"hexstring\" "
        "( [{\"txid\":\"id\",\"vout\":n,\"scriptPubKey\":\"hex\","
        "\"amount\":n},...] [\"privatekey\",...] sighashtype )\n"
        "Sign inputs for raw transaction.\n"
        "Arguments:\n"
        "1. \"hexstring\"   (string, required) The transaction hex\n"
        "2. \"prevtxs\"     (array, optional) Previous outputs being spent\n"
        "3. \"privkeys\"    (array, optional) Private keys for signing\n"
        "4. \"sighashtype\" (string, optional, default=ALL)");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 4);
    const char *hex_str = rpc_require_str(&p, 0, "hexstring");
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); return false; }

    struct transaction tx;
    transaction_init(&tx);
    if (!decode_hex_tx(&tx, hex_str)) {
        transaction_free(&tx);
        json_set_str(result, "TX decode failed");
        return false;
    }

    /* Supplemental keys/scripts are request-local. Never insert caller-
     * supplied material into the live wallet keystore: signrawtransaction is
     * a composition operation, not an import-key/import-script mutation. */
    struct rawtx_sign_overlay overlay = {0};

    if (!rawtx_sign_load_key_overlay(&overlay, params)) {
        rawtx_sign_overlay_free(&overlay);
        transaction_free(&tx);
        json_set_str(result, "Out of memory");
        LOG_ERROR("tx", "signrawtransaction: key overlay allocation failed");
        return false;
    }

    /* Collect prevout scriptPubKeys and amounts from param 2 */
    struct rawtx_sign_prevout prevouts[256];
    size_t num_prevouts = 0;

    if (!rawtx_sign_collect_prevouts(params, &overlay, prevouts,
                                     &num_prevouts)) {
        rawtx_sign_overlay_free(&overlay);
        transaction_free(&tx);
        json_set_str(result, "Invalid prevtxs entry or script overlay allocation failed");
        LOG_ERROR("tx", "signrawtransaction: previous output collection failed");
        return false;
    }

    bool all_complete = true;
    struct json_value errors = {0};
    json_set_array(&errors);

    bool ok = rawtx_sign_inputs(&tx, ctx, &overlay, prevouts, num_prevouts,
                                &errors, result, &all_complete);
    if (ok) {
        transaction_compute_hash(&tx);
        json_set_object(result);
        ok = rawtx_sign_push_hex_result(&tx, result);
    }
    if (ok) {
        json_push_kv_bool(result, "complete", all_complete);
        if (!all_complete) json_push_kv(result, "errors", &errors);
    }

    json_free(&errors);
    rawtx_sign_overlay_free(&overlay);
    transaction_free(&tx);
    return ok;
}
