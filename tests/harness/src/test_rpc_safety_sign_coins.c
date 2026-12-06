/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * signrawtransaction takes the script and amount of an input that the caller
 * did not describe from the coins database, which is the authority; the
 * SQLite utxos table is a projection of it. Local fixture only: an isolated
 * node.db in a temp file, an in-memory coins cache with no backing store, and
 * a throwaway key. Nothing is spent and no wallet is read. Called from
 * test_rpc_safety. */

#include "test/test_core.h"

#include "base/hex.h"
#include "chain/chainparams.h"
#include "consensus/upgrades.h"
#include "controllers/transaction_controller.h"
#include "controllers/wallet_helpers.h"
#include "core/core_io.h"
#include "json/json.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "models/database.h"
#include "models/utxo.h"
#include "net/connman.h"
#include "rpc/server.h"
#include "script/standard.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"
#include "validation/sighash.h"
#include "wallet/keystore.h"
#include "wallet/wallet.h"

#include <stdio.h>
#include <math.h>
#include <string.h>
#include <unistd.h>

#define SCS_COIN_AMOUNT 5000
#define SCS_ROW_AMOUNT 7000

struct scs_spec {
    bool pending;
    bool has_coin;
    bool has_row;
    bool row_foreign_script;
    int64_t row_amount;
    bool unresolved_tip;
};

struct scs_fx {
    struct wallet *wallet;
    struct rpc_table tbl;
    struct privkey key;
    struct pubkey pub;
    struct key_id kid;
    struct key_id foreign;
    struct node_db ndb;
    char dbpath[256];
    struct coins_view nv;
    struct coins_view_cache cache;
    struct main_state ms;
    struct uint256 txid;
    struct script coin_script;
    char tx_hex[2048];
    char out_hex[4096];
    bool executed;
    bool complete;
    bool ok;
};

static bool scs_add_coin(struct scs_fx *fx)
{
    struct coins_cache_entry *e =
        coins_view_cache_modify_new(&fx->cache, &fx->txid);
    if (!e)
        return false;
    coins_alloc(&e->coins, 1);
    e->coins.vout[0].value = SCS_COIN_AMOUNT;
    e->coins.vout[0].script_pub_key = fx->coin_script;
    e->coins.height = 1;
    e->coins.version = 1;
    e->coins.is_coinbase = false;
    return true;
}

static bool scs_add_row(struct scs_fx *fx, const struct scs_spec *sp)
{
    struct script s;
    script_for_p2pkh(&s, sp->row_foreign_script ? &fx->foreign : &fx->kid);
    struct db_utxo u;
    memset(&u, 0, sizeof(u));
    memcpy(u.txid, fx->txid.data, sizeof(u.txid));
    u.vout = 0;
    u.value = sp->row_amount;
    u.script = s.data;
    u.script_len = s.size;
    u.script_type = SCRIPT_P2PKH;
    u.has_address = true;
    u.height = 1;
    return db_utxo_save(&fx->ndb, &u);
}

static bool scs_build_tx(struct scs_fx *fx)
{
    struct transaction tx;
    transaction_init(&tx);
    tx.overwintered = true;
    tx.version = SAPLING_TX_VERSION;
    tx.version_group_id = SAPLING_VERSION_GROUP_ID;
    tx.vin = calloc(1, sizeof(*tx.vin));
    tx.vout = calloc(1, sizeof(*tx.vout));
    bool ok = tx.vin && tx.vout;
    if (ok) {
        tx.num_vin = 1;
        tx.vin[0].prevout.hash = fx->txid;
        tx.vin[0].prevout.n = 0;
        tx.vin[0].sequence = UINT32_MAX;
        tx.num_vout = 1;
        tx.vout[0].value = 1000;
        struct key_id recipient = {0};
        script_for_p2pkh(&tx.vout[0].script_pub_key, &recipient);
    }
    size_t n = ok ? encode_hex_tx(&tx, fx->tx_hex, sizeof(fx->tx_hex)) : 0;
    transaction_free(&tx);
    return n > 0 && n < sizeof(fx->tx_hex);
}

static bool scs_open_stores(struct scs_fx *fx)
{
    int fd = test_mkstemp(fx->dbpath, sizeof(fx->dbpath), "scs");
    if (fd < 0)
        return false;
    close(fd);
    if (!node_db_open(&fx->ndb, fx->dbpath))
        return false;
    memset(&fx->nv, 0, sizeof(fx->nv));
    coins_view_cache_init(&fx->cache, &fx->nv);
    return true;
}

static bool scs_open_keys(struct scs_fx *fx, const struct scs_spec *sp)
{
    fx->wallet = zcl_calloc(1, sizeof(*fx->wallet), "scs_wallet");
    if (!fx->wallet) return false;
    wallet_init(fx->wallet);
    if (!wallet_readiness_initialize(fx->wallet, sp->pending ? WALLET_READINESS_PENDING : WALLET_READINESS_READY, false, 0)) return false;
    privkey_make_new(&fx->key, true);
    if (!privkey_get_pubkey(&fx->key, &fx->pub) ||
        !keystore_add_key(&fx->wallet->keystore, &fx->key))
        return false;
    fx->kid = pubkey_get_id(&fx->pub);
    memset(&fx->foreign, 0x77, sizeof(fx->foreign));
    script_for_p2pkh(&fx->coin_script, &fx->kid);
    memset(fx->txid.data, 0x5c, sizeof(fx->txid.data));
    return true;
}

static void scs_wire(struct scs_fx *fx, const struct scs_spec *sp)
{
    struct main_state *ms = NULL;
    if (sp->unresolved_tip) {
        main_state_init(&fx->ms);
        fx->ms.chain_active.height = 5;
        fx->ms.chain_active.capacity = 6;
        fx->ms.chain_active.chain =
            calloc(6, sizeof(*fx->ms.chain_active.chain));
        ms = &fx->ms;
    }
    wallet_rpc_context_set_base(fx->wallet, ms, NULL, NULL, NULL, NULL);
    wallet_rpc_context_set_node_db(&fx->ndb);
    rpc_rawtx_set_state(ms, NULL, &fx->cache, NULL);
    rpc_rawtx_set_keystore(&fx->wallet->keystore);
    rpc_table_init(&fx->tbl);
    register_rawtransaction_rpc_commands(&fx->tbl);
}

static bool scs_open(struct scs_fx *fx, const struct scs_spec *sp)
{
    memset(fx, 0, sizeof(*fx));
    fx->ok = scs_open_keys(fx, sp) && scs_open_stores(fx) && scs_build_tx(fx);
    if (!fx->ok)
        return false;
    scs_wire(fx, sp);
    if (sp->has_coin)
        fx->ok = scs_add_coin(fx);
    if (fx->ok && sp->has_row)
        fx->ok = scs_add_row(fx, sp);
    return fx->ok;
}

static void scs_close(struct scs_fx *fx, const struct scs_spec *sp)
{
    wallet_rpc_context_set_node_db(NULL);
    wallet_rpc_context_set_base(NULL, NULL, NULL, NULL, NULL, NULL);
    rpc_rawtx_set_state(NULL, NULL, NULL, NULL);
    rpc_rawtx_set_keystore(NULL);
    if (sp->unresolved_tip) {
        free(fx->ms.chain_active.chain);
        fx->ms.chain_active.chain = NULL;
        fx->ms.chain_active.height = -1;
        fx->ms.chain_active.capacity = 0;
        main_state_free(&fx->ms);
    }
    if (fx->wallet) { wallet_free(fx->wallet); free(fx->wallet); fx->wallet = NULL; }
    coins_view_cache_free(&fx->cache);
    if (fx->ndb.open)
        node_db_close(&fx->ndb);
    unlink(fx->dbpath);
    memory_cleanse(fx->key.vch, sizeof(fx->key.vch));
}

/* Run signrawtransaction over the fixture tx with no caller-supplied
 * prevouts, so the input is resolved by the node. */
static void scs_sign_with_keys(struct scs_fx *fx, bool caller_key)
{
    struct json_value params, value, result;
    json_init(&params);
    json_set_array(&params);
    json_init(&value);
    json_set_str(&value, fx->tx_hex);
    json_push_back(&params, &value);
    json_free(&value);
    if (caller_key) {
        struct json_value prevs = {0}, prev = {0};
        char txid[65], script_hex[2 * MAX_SCRIPT_SIZE + 1];
        uint256_get_hex(&fx->txid, txid);
        zcl_hex_encode(fx->coin_script.data, fx->coin_script.size, script_hex);
        json_set_array(&prevs); json_set_object(&prev);
        json_push_kv_str(&prev, "txid", txid); json_push_kv_int(&prev, "vout", 0);
        json_push_kv_str(&prev, "scriptPubKey", script_hex);
        json_push_kv_real(&prev, "amount", (double)SCS_COIN_AMOUNT / 100000000.0);
        json_push_back(&prevs, &prev); json_free(&prev);
        json_push_back(&params, &prevs); json_free(&prevs);
        char wif[128] = {0}; size_t prefix_len = 0;
        const unsigned char *prefix = chain_params_base58_prefix(chain_params_get(), B58_SECRET_KEY, &prefix_len);
        struct json_value keys = {0}; json_set_array(&keys);
        if (encode_secret(&fx->key, prefix, prefix_len, wif, sizeof(wif))) {
            json_init(&value); json_set_str(&value, wif); json_push_back(&keys, &value); json_free(&value);
        }
        memory_cleanse(wif, sizeof(wif)); json_push_back(&params, &keys); json_free(&keys);
    }
    json_init(&result);
    fx->executed = rpc_table_execute(&fx->tbl, "signrawtransaction", &params,
                                     &result);
    fx->complete = false;
    fx->out_hex[0] = '\0';
    if (fx->executed) {
        fx->complete = json_get_bool(json_get(&result, "complete"));
        const char *h = json_get_str(json_get(&result, "hex"));
        if (h)
            snprintf(fx->out_hex, sizeof(fx->out_hex), "%s", h);
    }
    json_free(&params);
    json_free(&result);
}

/* True iff vin[0] of the returned tx carries a signature by the fixture key
 * over the signature hash for (script, amount). */
static void scs_sign(struct scs_fx *fx) { scs_sign_with_keys(fx, false); }

static bool scs_signed_over(const struct scs_fx *fx, const struct script *sc,
                            int64_t amount)
{
    struct transaction tx;
    transaction_init(&tx);
    bool ok = fx->out_hex[0] && decode_hex_tx(&tx, fx->out_hex) &&
              tx.num_vin == 1 && tx.vin[0].script_sig.size > 2;
    if (ok) {
        const struct script *ss = &tx.vin[0].script_sig;
        size_t siglen = ss->data[0];
        struct sighash_type ht = { .raw = SIGHASH_ALL };
        struct uint256 h;
        uint32_t branch = consensus_current_epoch_branch_id(
            1, &chain_params_get()->consensus);
        ok = siglen > 1 && siglen < ss->size &&
             signature_hash(sc, &tx, 0, ht, amount, branch, NULL, &h) &&
             pubkey_verify(&fx->pub, &h, ss->data + 1, siglen - 1);
    }
    transaction_free(&tx);
    return ok;
}

static bool scs_left_unsigned(const struct scs_fx *fx)
{
    struct transaction tx;
    transaction_init(&tx);
    bool ok = fx->out_hex[0] && decode_hex_tx(&tx, fx->out_hex) &&
              tx.num_vin == 1 && tx.vin[0].script_sig.size == 0;
    transaction_free(&tx);
    return ok;
}

static void scs_report(const char *name, bool ok, int *failures)
{
    printf("rpc_safety: raw-sign %s... %s\n", name, ok ? "OK" : "FAIL");
    if (!ok)
        (*failures)++;
}

static int scs_case_agree(void)
{
    int failures = 0;
    struct scs_spec sp = { .has_coin = true, .has_row = true,
                           .row_amount = SCS_COIN_AMOUNT };
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_fx");
    bool ok = fx && scs_open(fx, &sp);
    if (ok) {
        scs_sign(fx);
        ok = fx->executed && fx->complete &&
             scs_signed_over(fx, &fx->coin_script, SCS_COIN_AMOUNT);
    }
    if (fx) {
        scs_close(fx, &sp);
        free(fx);
    }
    scs_report("agreeing index row and coin sign", ok, &failures);
    return failures;
}

static int scs_case_amount(void)
{
    int failures = 0;
    struct scs_spec sp = { .has_coin = true, .has_row = true,
                           .row_amount = SCS_ROW_AMOUNT };
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_fx");
    bool ok = fx && scs_open(fx, &sp);
    if (ok) {
        scs_sign(fx);
        ok = fx->executed && fx->complete &&
             scs_signed_over(fx, &fx->coin_script, SCS_COIN_AMOUNT) &&
             !scs_signed_over(fx, &fx->coin_script, SCS_ROW_AMOUNT);
    }
    if (fx) {
        scs_close(fx, &sp);
        free(fx);
    }
    scs_report("amount comes from the coin, not the index row", ok,
               &failures);
    return failures;
}

static int scs_case_script(void)
{
    int failures = 0;
    struct scs_spec sp = { .has_coin = true, .has_row = true,
                           .row_foreign_script = true,
                           .row_amount = SCS_COIN_AMOUNT };
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_fx");
    bool ok = fx && scs_open(fx, &sp);
    if (ok) {
        scs_sign(fx);
        ok = fx->executed && fx->complete &&
             scs_signed_over(fx, &fx->coin_script, SCS_COIN_AMOUNT);
    }
    if (fx) {
        scs_close(fx, &sp);
        free(fx);
    }
    scs_report("script comes from the coin, not the index row", ok,
               &failures);
    return failures;
}

static int scs_case_spent(void)
{
    int failures = 0;
    struct scs_spec sp = { .has_coin = false, .has_row = true,
                           .row_amount = SCS_COIN_AMOUNT };
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_fx");
    bool ok = fx && scs_open(fx, &sp);
    if (ok) {
        scs_sign(fx);
        ok = fx->executed && !fx->complete && scs_left_unsigned(fx);
    }
    if (fx) {
        scs_close(fx, &sp);
        free(fx);
    }
    scs_report("index row for a coin the coins database lacks is refused", ok,
               &failures);
    return failures;
}

static int scs_case_not_ready(void)
{
    int failures = 0;
    struct scs_spec sp = { .has_coin = true, .has_row = true,
                           .row_amount = SCS_COIN_AMOUNT,
                           .unresolved_tip = true };
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_fx");
    bool ok = fx && scs_open(fx, &sp);
    if (ok) {
        scs_sign(fx);
        ok = !fx->executed && !fx->out_hex[0];
    }
    if (fx) {
        scs_close(fx, &sp);
        free(fx);
    }
    scs_report("refuses, not index fallback, when chainstate is not ready",
               ok, &failures);
    return failures;
}

static int scs_case_pending_signing(void)
{
    int failures = 0;
    struct scs_spec sp = { .pending = true, .has_coin = true, .has_row = true,
                           .row_amount = SCS_COIN_AMOUNT };
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_fx");
    bool ok = fx && scs_open(fx, &sp);
    if (ok) {
        scs_sign(fx);
        ok = fx->executed && !fx->complete && scs_left_unsigned(fx);
        scs_sign_with_keys(fx, true);
        ok = ok && fx->executed && fx->complete &&
             scs_signed_over(fx, &fx->coin_script, SCS_COIN_AMOUNT);
    }
    if (fx) { scs_close(fx, &sp); free(fx); }
    scs_report("pending disables wallet keys but permits caller keys", ok, &failures);
    return failures;
}

static bool scs_create_params(struct json_value *params, const char *txid,
                               const char *address, const struct json_value *amount)
{
    struct json_value inputs = {0}, input = {0}, outputs = {0};
    json_set_array(params);
    json_set_array(&inputs);
    json_set_object(&input);
    json_set_object(&outputs);
    bool ok = json_push_kv_str(&input, "txid",
        "0000000000000000000000000000000000000000000000000000000000000001") &&
        json_push_kv_int(&input, "vout", 0) && json_push_back(&inputs, &input);
    /* A later invalid input exercises cleanup after the first allocation. */
    struct json_value *id = json_get_mut(&input, "txid");
    if (id) json_set_str(id, txid);
    else ok = false;
    ok = json_push_back(&inputs, &input) && ok;
    ok = json_push_kv(&outputs, address, amount) && ok;
    ok = json_push_back(params, &inputs) && ok;
    ok = json_push_back(params, &outputs) && ok;
    json_free(&inputs); json_free(&input); json_free(&outputs);
    return ok;
}

static bool scs_created_value(const struct json_value *result, int64_t expected)
{
    struct transaction tx;
    transaction_init(&tx);
    const char *hex = json_get_str(result);
    bool ok = hex && decode_hex_tx(&tx, hex) && tx.num_vout == 1;
    if (ok)
        ok = tx.vout[0].value == expected && tx.vout[0].script_pub_key.size != 0;
    transaction_free(&tx);
    return ok;
}

static bool scs_create_case(struct rpc_table *table, const char *txid,
                             const char *address, const struct json_value *amount,
                             const char *error, int64_t expected)
{
    struct json_value params = {0}, result = {0};
    bool built = scs_create_params(&params, txid, address, amount);
    bool accepted = built && rpc_table_execute(table, "createrawtransaction", &params, &result);
    bool ok;
    if (error) {
        const char *message = json_get_str(&result);
        ok = built && !accepted && message && strcmp(message, error) == 0;
    } else {
        ok = accepted && scs_created_value(&result, expected);
    }
    json_free(&params); json_free(&result);
    return ok;
}

static bool scs_destination(char *address, size_t capacity)
{
    struct tx_destination dest = {.type = DEST_KEY_ID};
    memset(&dest.id.key, 0x31, sizeof(dest.id.key));
    size_t pk_len = 0, script_len = 0;
    const struct chain_params *cp = chain_params_get();
    const unsigned char *pk = chain_params_base58_prefix(cp, B58_PUBKEY_ADDRESS, &pk_len);
    const unsigned char *script = chain_params_base58_prefix(cp, B58_SCRIPT_ADDRESS, &script_len);
    return encode_destination(&dest, pk, pk_len, script, script_len, address, capacity);
}

static int scs_create_security(struct rpc_table *table)
{
    static const char txid[] =
        "0000000000000000000000000000000000000000000000000000000000000002";
    static const char *bad_amounts[] = {"\"0.1\"", "true", "null", "[]", "{}"};
    char address[128];
    if (!scs_destination(address, sizeof(address))) return 1;
    struct json_value amount = {0};
    json_set_real(&amount, 0.1);
    int failures = !scs_create_case(table, txid, address, &amount, NULL, 10000000);
    failures += !scs_create_case(table, txid, "invalid-address", &amount,
                                 "Invalid destination address", 0);
    failures += !scs_create_case(table, "bad-txid", address, &amount,
                                 "Invalid txid format in inputs", 0);
    for (size_t i = 0; i < sizeof(bad_amounts) / sizeof(bad_amounts[0]); i++) {
        bool parsed = json_read(&amount, bad_amounts[i], strlen(bad_amounts[i]));
        failures += !(parsed && scs_create_case(table, txid, address, &amount,
                                                "Amount out of range", 0));
        json_free(&amount);
    }
    return failures;
}

static int scs_create_money_bounds(struct rpc_table *table)
{
    static const char txid[] =
        "0000000000000000000000000000000000000000000000000000000000000002";
    static const double values[] = {
        (double)NAN, (double)INFINITY, -(double)INFINITY, -0.1, 21000000.1
    };
    char address[128];
    if (!scs_destination(address, sizeof(address))) return 1;
    struct json_value amount = {0};
    int failures = 0;
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        json_set_real(&amount, values[i]);
        failures += !scs_create_case(table, txid, address, &amount, "Amount out of range", 0);
    }
    json_set_real(&amount, 0.29);
    failures += !scs_create_case(table, txid, address, &amount, NULL, 29000000);
    json_set_real(&amount, 0.00000001);
    failures += !scs_create_case(table, txid, address, &amount, NULL, 1);
    json_set_int(&amount, 21000000);
    failures += !scs_create_case(table, txid, address, &amount, NULL, INT64_C(2100000000000000));
    json_free(&amount);
    return failures;
}

static bool scs_prev_params(const struct scs_fx *fx, struct json_value *params,
                             const char *txid, const char *script, const char *redeem)
{
    struct json_value value = {0}, prevs = {0}, prev = {0};
    json_set_array(params); json_set_str(&value, fx->tx_hex);
    json_set_array(&prevs); json_set_object(&prev);
    bool ok = json_push_back(params, &value) &&
        json_push_kv_str(&prev, "txid", txid) &&
        json_push_kv_int(&prev, "vout", 0) &&
        json_push_kv_str(&prev, "scriptPubKey", script) &&
        json_push_kv_real(&prev, "amount", 0.00005);
    if (redeem) ok = json_push_kv_str(&prev, "redeemScript", redeem) && ok;
    ok = json_push_back(&prevs, &prev) && ok;
    ok = json_push_back(params, &prevs) && ok;
    json_free(&value); json_free(&prevs); json_free(&prev);
    return ok;
}

static bool scs_prev_rejected(struct scs_fx *fx, const char *txid,
                               const char *script, const char *redeem)
{
    struct json_value params = {0}, result = {0};
    bool built = scs_prev_params(fx, &params, txid, script, redeem);
    bool called = built && rpc_table_execute(&fx->tbl, "signrawtransaction", &params, &result);
    const char *error = json_get_str(&result);
    bool ok = built && !called && error && error[0];
    json_free(&params); json_free(&result);
    return ok;
}

static bool scs_prev_script_type(struct scs_fx *fx, bool missing)
{
    char txid[65];
    uint256_get_hex(&fx->txid, txid);
    struct json_value params = {0}, result = {0};
    bool built = scs_prev_params(fx, &params, txid, "51", NULL);
    if (built) {
        struct json_value *prev = &params.children[1].children[0];
        if (missing) {
            json_set_object(prev);
            built = json_push_kv_str(prev, "txid", txid) && json_push_kv_int(prev, "vout", 0);
        } else {
            struct json_value *script = json_get_mut(prev, "scriptPubKey");
            built = script != NULL;
            if (script) json_set_int(script, 1);
        }
    }
    bool called = built && rpc_table_execute(&fx->tbl, "signrawtransaction", &params, &result);
    bool ok = built && !called && result.type == JSON_STR && json_get_str(&result)[0];
    json_free(&params); json_free(&result);
    return ok;
}

static int scs_bad_prevouts(struct scs_fx *fx)
{
    char txid[65], script[2 * MAX_SCRIPT_SIZE + 3];
    uint256_get_hex(&fx->txid, txid);
    memset(script, '0', sizeof(script) - 1);
    script[sizeof(script) - 1] = '\0';
    int failures = !scs_prev_rejected(fx, "invalid", "51", NULL);
    failures += !scs_prev_rejected(fx, txid, script, NULL);
    failures += !scs_prev_rejected(fx, txid, "51", script);
    failures += !scs_prev_rejected(fx, txid, "0", NULL);
    failures += !scs_prev_rejected(fx, txid, "gg", NULL);
    failures += !scs_prev_script_type(fx, false);
    failures += !scs_prev_script_type(fx, true);
    return failures;
}

/* A failed replacement must retain byte-for-byte the caller's existing
 * scriptSig, including for unsupported scripts, missing keys and redeem. */
static bool scs_sign_preserved(struct scs_fx *fx, const char *script)
{
    char txid[65];
    uint256_get_hex(&fx->txid, txid);
    struct json_value params = {0}, result = {0};
    bool built = scs_prev_params(fx, &params, txid, script, NULL);
    bool ok = built && rpc_table_execute(&fx->tbl, "signrawtransaction", &params, &result) &&
        !json_get_bool(json_get(&result, "complete")) &&
        json_size(json_get(&result, "errors")) == 1;
    struct transaction tx;
    transaction_init(&tx);
    const char *hex = json_get_str(json_get(&result, "hex"));
    ok = ok && hex && decode_hex_tx(&tx, hex) && tx.num_vin == 1;
    if (ok)
        ok = tx.vin[0].script_sig.size == 1 && tx.vin[0].script_sig.data[0] == OP_1;
    transaction_free(&tx); json_free(&params); json_free(&result);
    return ok;
}

static int scs_sign_failures(struct scs_fx *fx)
{
    struct transaction tx;
    transaction_init(&tx);
    bool ok = decode_hex_tx(&tx, fx->tx_hex) && tx.num_vin == 1;
    if (ok) {
        tx.vin[0].script_sig.size = 1;
        tx.vin[0].script_sig.data[0] = OP_1;
        size_t len = encode_hex_tx(&tx, fx->tx_hex, sizeof(fx->tx_hex));
        ok = len > 0 && len < sizeof(fx->tx_hex);
    }
    transaction_free(&tx);
    if (!ok) return 1;
    char script[2 * MAX_SCRIPT_SIZE + 1];
    zcl_hex_encode(fx->coin_script.data, fx->coin_script.size, script);
    rpc_rawtx_set_keystore(NULL);
    int failures = !scs_sign_preserved(fx, script);
    failures += !scs_sign_preserved(fx, "51");
    failures += !scs_sign_preserved(fx, "");
    failures += !scs_sign_preserved(fx, "a914000000000000000000000000000000000000000087");
    return failures;
}

static int scs_send_without_backend(struct scs_fx *fx)
{
    struct tx_mempool pool;
    tx_mempool_init(&pool, 1000);
    struct json_value params = {0}, value = {0}, result = {0};
    json_set_array(&params); json_set_str(&value, fx->tx_hex);
    bool built = json_push_back(&params, &value);
    struct connman cm = {0};
    rpc_rawtx_set_connman(&cm);
    rpc_rawtx_set_state(NULL, NULL, &fx->cache, NULL);
    bool no_pool = built && !rpc_table_execute(&fx->tbl, "sendrawtransaction", &params, &result);
    bool pool_error = !strcmp(json_get_str(&result), "Mempool or chainstate not ready for relay");
    rpc_rawtx_set_state(NULL, &pool, NULL, NULL);
    bool no_coins = built && !rpc_table_execute(&fx->tbl, "sendrawtransaction", &params, &result);
    bool coins_error = !strcmp(json_get_str(&result), "Mempool or chainstate not ready for relay");
    rpc_rawtx_set_connman(NULL);
    bool offline_no_coins = built && !rpc_table_execute(&fx->tbl, "sendrawtransaction", &params, &result);
    rpc_rawtx_set_state(NULL, NULL, NULL, NULL);
    bool offline = built && rpc_table_execute(&fx->tbl, "sendrawtransaction", &params, &result);
    bool ok = no_pool && pool_error && no_coins && coins_error && offline_no_coins && offline &&
              tx_mempool_size(&pool) == 0;
    json_free(&params); json_free(&value); json_free(&result);
    tx_mempool_free(&pool);
    rpc_rawtx_set_state(NULL, NULL, NULL, NULL);
    return ok ? 0 : 1;
}

/* encode_hex_tx reports the full size even when the destination truncates.
 * A >1 MiB decoded transaction must fail the 2 MiB hex response cap. */
static int scs_sign_hex_limit(struct scs_fx *fx)
{
    struct transaction tx;
    transaction_init(&tx);
    char *hex = zcl_malloc(3 * 1024 * 1024, "scs_large_hex");
    bool ok = hex && transaction_alloc(&tx, 106, 0);
    if (ok) {
        for (size_t i = 0; i < tx.num_vin; i++) {
            tx.vin[i].script_sig.size = MAX_SCRIPT_SIZE;
            memset(tx.vin[i].script_sig.data, OP_1, MAX_SCRIPT_SIZE);
            tx.vin[i].prevout.n = (uint32_t)i;
        }
        size_t len = encode_hex_tx(&tx, hex, 3 * 1024 * 1024);
        ok = len >= 2 * 1024 * 1024 && len < 3 * 1024 * 1024;
    }
    transaction_free(&tx);
    struct json_value params = {0}, value = {0}, result = {0};
    if (ok) {
        json_set_array(&params); json_set_str(&value, hex);
        ok = json_push_back(&params, &value) &&
             !rpc_table_execute(&fx->tbl, "signrawtransaction", &params, &result);
        const char *error = json_get_str(&result);
        ok = ok && error && strstr(error, "encoding capacity");
    }
    json_free(&params); json_free(&value); json_free(&result);
    free(hex);
    return ok ? 0 : 1;
}

/* createrawtransaction must refuse a vout or sequence that would wrap to a
 * different prevout index, and an input entry it cannot read, rather than
 * building a transaction that spends something else. */
static bool scs_create_input_rejected(struct rpc_table *table,
                                      const char *input_json, const char *error)
{
    char text[512];
    snprintf(text, sizeof(text), "[[%s],{}]", input_json);
    struct json_value params = {0}, result = {0};
    bool parsed = json_read(&params, text, strlen(text));
    bool accepted = parsed && rpc_table_execute(table, "createrawtransaction", &params, &result);
    const char *message = json_get_str(&result);
    bool ok = parsed && !accepted && message && strcmp(message, error) == 0;
    json_free(&params); json_free(&result);
    return ok;
}

static int scs_create_input_bounds(struct rpc_table *table)
{
    static const char id[] = "\"txid\":\"0000000000000000000000000000000000000000000000000000000000000002\"";
    static const char *vouts[] = {
        "-1", "4294967296", "1.5", "\"0\"", "true", "null"
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(vouts) / sizeof(vouts[0]); i++) {
        char in[256];
        snprintf(in, sizeof(in), "{%s,\"vout\":%s}", id, vouts[i]);
        failures += !scs_create_input_rejected(table, in, "Invalid vout in inputs");
    }
    char in[256];
    snprintf(in, sizeof(in), "{%s,\"vout\":0,\"sequence\":-1}", id);
    failures += !scs_create_input_rejected(table, in, "Invalid sequence in inputs");
    snprintf(in, sizeof(in), "{%s,\"vout\":0,\"sequence\":4294967296}", id);
    failures += !scs_create_input_rejected(table, in, "Invalid sequence in inputs");
    snprintf(in, sizeof(in), "{%s}", id);
    failures += !scs_create_input_rejected(table, in,
                                           "Invalid input entry (need txid and vout)");
    failures += !scs_create_input_rejected(table, "5",
                                           "Invalid input entry (need txid and vout)");
    return failures;
}

static int scs_security_regressions(void)
{
    struct scs_spec sp = {0};
    struct scs_fx *fx = zcl_calloc(1, sizeof(*fx), "scs_security");
    bool opened = fx && scs_open(fx, &sp);
    int failures = !opened;
    if (opened) {
        failures += scs_create_security(&fx->tbl);
        failures += scs_create_money_bounds(&fx->tbl);
        failures += scs_create_input_bounds(&fx->tbl);
        failures += scs_bad_prevouts(fx);
        failures += scs_sign_failures(fx);
        failures += scs_send_without_backend(fx);
        failures += scs_sign_hex_limit(fx);
    }
    if (fx) { scs_close(fx, &sp); free(fx); }
    printf("rpc_safety: S317 transaction security regressions: %d failures\n", failures);
    return failures;
}

int scs_run_tests(void);
int scs_run_tests(void)
{
    int failures = 0;
    failures += scs_case_pending_signing();
    failures += scs_case_agree();
    failures += scs_case_amount();
    failures += scs_case_script();
    failures += scs_case_spent();
    failures += scs_case_not_ready();
    failures += scs_security_regressions();
    return failures;
}
