/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "controllers/wallet_controller_internal.h"
#include "jobs/reducer_frontier.h"
#include "controllers/wallet_shielded_controller.h"
#include "controllers/wallet_diagnostic_controller.h"
#include "controllers/wallet_private_broadcast.h"
#include "controllers/wallet_rescan_controller.h"
#include "controllers/sovereignty_controller.h"
#include "controllers/agent_session_controller.h"
#include "controllers/vault_intent_controller.h"
#include "controllers/wallet_activity.h"
#include "controllers/wallet_row_coins.h"
#include "controllers/yardsale_wallet_controller.h"
#include "services/wallet_create_service.h"
#include "services/wallet_ironwood_service.h"
#include "wallet/wallet_lock.h"
#include "rpc/httpserver.h"
void rpc_wallet_set_state(struct wallet *w, struct main_state *ms,
                          const char *datadir, struct wallet_sqlite *wdb,
                          struct tx_mempool *mempool,
                          struct connman *connman)
{
    wallet_rpc_context_set_base(w, ms, datadir, wdb, mempool, connman);
}

void rpc_wallet_set_node_db(struct node_db *ndb)
{
    wallet_rpc_context_set_node_db(ndb);
}

void rpc_wallet_set_coins_tip(struct coins_view_cache *tip)
{
    wallet_rpc_context_set_coins_tip(tip);
}

static bool rpc_getnewaddress(const struct json_value *params, bool help,
                               struct json_value *result)
{
    (void)params;
    RPC_HELP(help, result,
        "getnewaddress\n"
        "Returns a new ZClassic address for receiving payments.");

    ENSURE_WALLET(result);

    char addr[128];
    char err[256];
    if (!wc_new_durable_address(addr, sizeof(addr), err, sizeof(err))) {
        char msg[300];
        (void)snprintf(msg, sizeof(msg), "Error: %s",
                       err[0] ? err : "address not created");
        json_set_str(result, msg);
        LOG_FAIL("wallet", "getnewaddress: %s", err[0] ? err : "failed");
    }

    json_set_str(result, addr);
    return true;
}

static bool rpc_getbalance(const struct json_value *params, bool help,
                            struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getbalance\n"
        "Returns the total available balance.");

    ENSURE_WALLET(result);
    if (wallet_readiness_get(ctx->wallet).state != WALLET_READINESS_READY) {
        json_set_str(result, "Wallet balance unavailable during cutover");
        return false;
    }

    /* The in-memory wallet is updated directly from each finalized block;
     * wallet_utxos is an asynchronous durable projection and can briefly lag
     * that exact state. Read the same locked source the coin selector uses so
     * confirmation, history, and balance become visible together. */
    int64_t balance = wallet_transparent_spendable_balance(ctx);
    if (balance < 0) return wallet_balance_unavailable(result);
    char buf[32];
    format_amount(balance, buf, sizeof(buf));
    json_set_str(result, buf);
    return true;
}

static bool rpc_getunconfirmedbalance(const struct json_value *params,
                                       bool help, struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getunconfirmedbalance\n"
        "Returns the unconfirmed balance.");

    ENSURE_WALLET(result);
    if (wallet_readiness_get(ctx->wallet).state != WALLET_READINESS_READY) {
        json_set_str(result, "Wallet balance unavailable during cutover");
        return false;
    }

    int64_t balance = wallet_get_unconfirmed_balance(ctx->wallet);
    char buf[32];
    format_amount(balance, buf, sizeof(buf));
    json_set_str(result, buf);
    return true;
}

static bool rpc_getwalletinfo(const struct json_value *params, bool help,
                               struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    (void)params;
    RPC_HELP(help, result,
        "getwalletinfo\n"
        "Returns wallet state info.\n"
        "wallet_db_mode is \"separate\" when a physical wallet.db is bound, "
        "otherwise \"shared\".");

    ENSURE_WALLET(result);
    enum wallet_readiness_state readiness = wallet_readiness_get(ctx->wallet).state;

    json_set_object(result);
    char bal[32], ubal[32], ibal[32], fee[32];
    /* Use the finalized in-memory wallet, not its asynchronous wallet_utxos
     * projection, so the summary cannot report a stale balance immediately
     * after saying a transaction is confirmed. */
    int64_t balance = readiness == WALLET_READINESS_READY
        ? wallet_transparent_spendable_balance(ctx) : -1;
    if (balance >= 0) {
        format_amount(balance, bal, sizeof(bal));
        format_amount(wallet_get_unconfirmed_balance(ctx->wallet), ubal, sizeof(ubal));
        format_amount(wallet_get_immature_balance(ctx->wallet), ibal, sizeof(ibal));
        json_push_kv_str(result, "balance", bal);
        json_push_kv_str(result, "unconfirmed_balance", ubal);
        json_push_kv_str(result, "immature_balance", ibal);
    } else {
        struct json_value absent = {0};
        json_set_null(&absent);
        json_push_kv(result, "balance", &absent);
        json_push_kv(result, "unconfirmed_balance", &absent);
        json_push_kv(result, "immature_balance", &absent);
        json_free(&absent);
    }
    json_push_kv_bool(result, "balance_available", balance >= 0);
    json_push_kv_str(result, "wallet_readiness", readiness == WALLET_READINESS_READY ? "ready" :
                     readiness == WALLET_READINESS_PENDING ? "pending" : "unknown");
    /* Live binding, not the boot flag: NULL wallet_db means statements
     * still run on node.db (shared). A bound handle is separate. */
    const char *db_mode = "shared";
    if (ctx->node_db && ctx->node_db->wallet_db != NULL)
        db_mode = "separate";
    json_push_kv_str(result, "wallet_db_mode", db_mode);
    format_amount(ctx->wallet->default_fee, fee, sizeof(fee));
    json_push_kv_int(result, "txcount", (int64_t)wallet_history_count());
    json_push_kv_int(result, "keypoolsize", (int64_t)ctx->wallet->key_pool_size);
    json_push_kv_str(result, "paytxfee", fee);

    /* Persistence health block. Aggregates the canary status + a live
     * count query so operators and tooling can see at a glance whether
     * the wallet storage is healthy.
     *
     *   healthy = open && canary_ok && count known && !mismatch && no corrupt rows
     *
     * A false value here means the persistence-abort paths would fire
     * on the next restart — surface it before the user sends funds to
     * an address that won't survive reboot. */
    sqlite3 *wallet_sqlite_handle = (ctx->wallet_db && ctx->wallet_db->open)
                                      ? ctx->wallet_db->db
                                      : NULL;
    struct wallet_persistence_health h = wallet_persistence_get_health(
        wallet_sqlite_handle, (int)ctx->wallet->keystore.num_keys);

    struct json_value persistence = {0};
    json_init(&persistence);
    json_set_object(&persistence);
    json_push_kv_bool(&persistence, "healthy",
                       h.open && h.canary_ok && h.row_count >= 0 &&
                       !h.mismatch && h.corrupt_rows == 0);
    json_push_kv_bool(&persistence, "locked",            h.locked);
    json_push_kv_bool(&persistence, "open",              h.open);
    json_push_kv_bool(&persistence, "canary_ok",         h.canary_ok);
    json_push_kv_int (&persistence, "canary_last_ok_ts", h.canary_last_ok_ts);
    json_push_kv_int (&persistence, "row_count",         h.row_count);
    json_push_kv_int (&persistence, "keystore_count",    h.keystore_count);
    json_push_kv_bool(&persistence, "mismatch",          h.mismatch);
    json_push_kv_int (&persistence, "corrupt_rows",      h.corrupt_rows);
    /* Shielded rows with no readable spending key and no stored viewing key:
     * they cannot scan until the wallet is unlocked. */
    json_push_kv_int (&persistence, "sapling_unscannable",
                      (int64_t)ctx->wallet->sapling_keys.num_unscannable);
    /* Rows whose spending key stayed unreadable although the passphrase was
     * accepted: only the funds at those addresses are unavailable. */
    json_push_kv_int (&persistence, "sapling_damaged",
                      (int64_t)ctx->wallet->sapling_keys.num_damaged);
    json_push_kv_str (&persistence, "last_error",        h.last_error);
    json_push_kv(result, "persistence", &persistence);
    json_free(&persistence);

    /* Encryption-at-rest lock posture (wallet_lock). Surfaces whether the
     * wallet wraps keys at rest and whether it is currently unlocked, so an
     * operator sees at a glance that a spend will be refused until unlock. */
    struct json_value lock = {0};
    json_init(&lock);
    json_set_object(&lock);
    wallet_lock_status_json(&lock);
    json_push_kv(result, "lock", &lock);
    json_free(&lock);

    wallet_readiness_append_sapling(result);
    wallet_readiness_append_scan(result);
    return true;
}

/* ── Encryption-at-rest lock/unlock surface ──────────────────────────── *
 *
 * A locked wallet cannot spend even when sync-trust permits WALLET_SPEND.
 * The passphrase is NEVER logged or echoed. */

static bool rpc_walletlockstatus(const struct json_value *params, bool help,
                                 struct json_value *result)
{
    (void)params;
    RPC_HELP(help, result, "walletlockstatus\n"
        "Report wallet encryption-at-rest lock state (no secrets).");
    json_set_object(result);
    wallet_lock_status_json(result);
    return true;
}

static bool rpc_walletlock(const struct json_value *params, bool help,
                           struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    (void)params;
    RPC_HELP(help, result, "walletlock\n"
        "Lock the wallet: scrub the loaded passphrase and wipe decrypted "
        "spending keys from RAM. Spending is refused until walletunlock.");
    ENSURE_WALLET(result);
    wallet_lock_lock(ctx->wallet);
    json_set_object(result);
    wallet_lock_status_json(result);
    return true;
}

static bool rpc_walletunlock(const struct json_value *params, bool help,
                             struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    RPC_HELP(help, result, "walletunlock \"passphrase\"\n"
        "Unlock the wallet: cache the passphrase and reload decrypted keys.");
    ENSURE_WALLET(result);

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 2);
    const char *pass = rpc_require_str(&p, 0, "passphrase");
    int64_t timeout = rpc_permit_int(&p, 1, "timeout_seconds", 300);
    if (rpc_params_invalid(&p)) {
        rpc_params_error(&p, result);
        /* Never echo the passphrase — the error body names only the arg. */
        LOG_FAIL("wallet", "walletunlock: invalid params");
    }
    /* Refuse an out-of-range timeout before wallet_lock_unlock decrypts any
     * key. The timer's fail-closed relock below still covers its own failures. */
    if (!wallet_lock_timeout_valid(timeout)) {
        /* The refusal re-locks, as wallet_lock_arm_timeout's own range refusal does. */
        wallet_lock_lock(ctx->wallet);
        json_set_str(result, "Error: wallet unlock timeout invalid");
        LOG_FAIL("wallet", "walletunlock: timeout_seconds outside 1..3600");
    }

    struct zcl_result r = wallet_lock_unlock(ctx->wallet, ctx->wallet_db, pass);
    if (!r.ok) {
        json_set_str(result, "Error: wallet unlock failed "
                             "(wrong passphrase or no encrypted keys)");
        LOG_FAIL("wallet", "walletunlock: code=%d", r.code);
    }
    struct zcl_result armed =
        wallet_lock_arm_timeout(ctx->wallet, (uint32_t)timeout);
    if (!armed.ok) {
        json_set_str(result, "Error: wallet unlock timeout invalid");
        LOG_FAIL("wallet", "walletunlock: timer code=%d", armed.code);
    }
    json_set_object(result);
    wallet_lock_status_json(result);
    json_push_kv_int(result, "auto_lock_seconds", timeout);
    return true;
}

static bool rpc_walletencrypt(const struct json_value *params, bool help,
                              struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    RPC_HELP(help, result, "walletencrypt \"passphrase\"\n"
        "Wrap every plaintext wallet secret under the passphrase, then lock.");
    ENSURE_WALLET(result);
    if (!ctx->wallet_db || !ctx->wallet_db->open) {
        json_set_str(result, "Error: wallet persistence unavailable");
        LOG_FAIL("wallet", "walletencrypt: wallet db unavailable");
    }
    if (wallet_lock_encrypted_at_rest()) {
        json_set_str(result, "Error: wallet is already encrypted at rest");
        LOG_FAIL("wallet", "walletencrypt: already encrypted");
    }
    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 1, 1);
    const char *pass = rpc_require_str(&p, 0, "passphrase");
    if (rpc_params_invalid(&p)) {
        rpc_params_error(&p, result);
        LOG_FAIL("wallet", "walletencrypt: invalid passphrase argument");
    }
    if (strlen(pass) < WALLET_CREATE_MIN_PASSPHRASE) {
        json_set_str(result, "Error: passphrase must be at least 12 bytes");
        LOG_FAIL("wallet", "walletencrypt: passphrase below minimum length");
    }
    struct zcl_result unlocked =
        wallet_lock_unlock(ctx->wallet, ctx->wallet_db, pass);
    if (!unlocked.ok) {
        json_set_str(result, "Error: wallet encryption setup failed");
        LOG_FAIL("wallet", "walletencrypt: unlock code=%d", unlocked.code);
    }
    struct zcl_result migrated =
        wallet_sqlite_encrypt_rows_r(ctx->wallet_db, ctx->wallet);
    if (!migrated.ok) {
        wallet_lock_lock(ctx->wallet);
        json_set_str(result, "Error: wallet key encryption transaction failed");
        LOG_FAIL("wallet", "walletencrypt: key migration code=%d",
                 migrated.code);
    }
    wallet_lock_note_encrypted_at_rest();
    wallet_lock_lock(ctx->wallet);
    struct zcl_result scrubbed = wallet_sqlite_scrub_committed_r(ctx->wallet_db);
    json_set_object(result);
    wallet_lock_status_json(result);
    json_push_kv_bool(result, "encrypted", true);
    json_push_kv_bool(result, "scrub_complete", scrubbed.ok);
    if (!scrubbed.ok) {
        char warning[ZCL_RESULT_MSG_MAX + 128];
        snprintf(warning, sizeof(warning),
                 "The wallet IS encrypted. KEEP YOUR PASSPHRASE. "
                 "Post-commit storage scrub failed: %s", scrubbed.message);
        LOG_WARN("wallet", "walletencrypt: %s", warning);
        json_push_kv_str(result, "warning", warning);
    }
    return true;
}

static bool listunspent_push_script_destination(struct json_value *entry,
                                                const struct script *sc)
{
    struct tx_destination dest;
    if (script_extract_destination(sc, &dest)) {
        char addr[128];
        if (wallet_encode_destination(&dest, addr, sizeof(addr)))
            return json_push_kv_str(entry, "address", addr);
    }
    return true;
}

/* A wallet row that carries a height keeps it. A row at height 0 is normal
 * for a mempool output or the wallet's own change: it has no coin yet, so it
 * stays at height 0 (zero confirmations, never mature, excluded by minconf 1)
 * with no fix-up. When the coin exists and agrees with the row's amount and
 * script, the height and coinbase flag come from the coin. The utxos
 * projection is never consulted. False means a coin exists but its amount or
 * script disagrees with the row: the row is left out. */
static bool listunspent_db_utxo_height(const struct wallet_rpc_context *ctx,
                                       struct db_wallet_utxo *u, int *height)
{
    *height = u->height > 0 ? u->height : 0;
    if (u->height > 0 || !ctx->coins_tip)
        return true;
    struct wallet_row_coin coin;
    switch (wallet_row_check_coin(ctx->coins_tip, u->txid, u->vout, u->value,
                                  u->script, u->script_len, &coin)) {
    case WALLET_ROW_AGREES:
        *height = coin.height;
        u->is_coinbase = coin.is_coinbase;
        return true;
    case WALLET_ROW_NO_COIN:
        return true;
    default:
        return false;
    }
}

static bool listunspent_db_utxo_eligible(struct db_wallet_utxo *u, int confs,
                                         int min_conf, int max_conf)
{
    if (confs < min_conf || confs > max_conf)
        return false;
    if (u->is_coinbase && confs <= WALLET_COINBASE_MATURITY)
        return false;
    return true;
}

enum { LISTUNSPENT_SCRATCH_BYTES = 128 * 1024 * 1024 };

struct listunspent_state {
    struct wallet_rpc_context *ctx;
    struct json_value *result;
    size_t bytes;
    int tip, min_conf, max_conf, disagreeing;
    bool too_large;
};

static bool listunspent_emit(struct listunspent_state *s,
                             const struct uint256 *hash, uint32_t index,
                             const struct script *script, int64_t value,
                             int confirmations, bool spendable, bool solvable)
{
    struct json_value entry = {0};
    json_set_object(&entry);
    char txid[65], amount[32];
    uint256_get_hex(hash, txid);
    format_amount(value, amount, sizeof(amount));
    bool ok = json_push_kv_str(&entry, "txid", txid) &&
              json_push_kv_int(&entry, "vout", (int64_t)index) &&
              (!script || listunspent_push_script_destination(&entry, script)) &&
              json_push_kv_real(&entry, "amount", strtod(amount, NULL)) &&
              json_push_kv_int(&entry, "confirmations", confirmations) &&
              json_push_kv_bool(&entry, "spendable", spendable) &&
              json_push_kv_bool(&entry, "solvable", solvable);
    if (ok) {
        size_t bytes = json_write(&entry, NULL, 0);
        if (bytes >= RPC_HTTP_MAX_RESP_BYTES - s->bytes) {
            s->too_large = true;
            ok = false;
        } else {
            s->bytes += bytes + 1;
            ok = json_push_back(s->result, &entry);
        }
    }
    json_free(&entry);
    return ok;
}

static bool listunspent_db_visit(struct db_wallet_utxo *u, void *context)
{
    struct listunspent_state *s = context;
    int height = 0;
    if (!listunspent_db_utxo_height(s->ctx, u, &height)) {
        s->disagreeing++;
        return true;
    }
    int confs = height > 0 ? s->tip - height + 1 : 0;
    if (!listunspent_db_utxo_eligible(u, confs, s->min_conf, s->max_conf))
        return true;
    struct uint256 hash;
    memcpy(hash.data, u->txid, sizeof(hash.data));
    struct script script, *script_ptr = NULL;
    if (u->script && u->script_len > 0 && u->script_len <= MAX_SCRIPT_SIZE) {
        script_init(&script);
        memcpy(script.data, u->script, u->script_len);
        script.size = u->script_len;
        script_ptr = &script;
    }
    return listunspent_emit(s, &hash, u->vout, script_ptr, u->value,
                            confs, true, true);
}

static bool listunspent_wallet_visit(const struct coin_entry *coin, void *context)
{
    struct listunspent_state *s = context;
    if (coin->depth < s->min_conf || coin->depth > s->max_conf) return true;
    const struct tx_out *out = &coin->wtx->tx.vout[coin->i];
    return listunspent_emit(s, &coin->wtx->tx.hash, coin->i,
                            &out->script_pub_key, out->value, coin->depth,
                            coin->spendable, coin->solvable);
}

static bool rpc_listunspent(const struct json_value *params, bool help,
                              struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    RPC_HELP(help, result, "listunspent ( minconf maxconf )\n"
        "Returns array of unspent transaction outputs.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 0, 2);
    int min_conf = (int)rpc_permit_int(&p, 0, "minconf", 1);
    int max_conf = (int)rpc_permit_int(&p, 1, "maxconf", 9999999);
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); LOG_FAIL("wallet", "listunspent: invalid params"); }

    ENSURE_WALLET(result);
    if (wallet_readiness_get(ctx->wallet).state != WALLET_READINESS_READY) {
        json_set_str(result, "Wallet funds unavailable during cutover");
        return false;
    }
    if (ctx->coins_tip && !rpc_require_chainstate_lookup_ready(
            ctx->main_state, result, "listunspent", "Chainstate lookup"))
        return false;


    int tip = active_chain_height(&ctx->main_state->chain_active);

    json_set_array(result);

    struct listunspent_state state = {
        .ctx = ctx, .result = result, .bytes = 2, .tip = tip,
        .min_conf = min_conf, .max_conf = max_conf,
    };
    enum db_wallet_utxo_iter_result iter = DB_WALLET_UTXO_ITER_OK;
    bool ok;
    if (wallet_ctx_db_ready(ctx)) {
        iter = db_wallet_utxo_each_unspent(ctx->node_db, LISTUNSPENT_SCRATCH_BYTES,
                                            listunspent_db_visit, &state);
        ok = iter == DB_WALLET_UTXO_ITER_OK;
    } else {
        ok = wallet_available_coins_each(ctx->wallet, min_conf > 0,
                                          listunspent_wallet_visit, &state);
    }
    if (state.disagreeing > 0)
        LOG_WARN("wallet", "listunspent: %d height-0 rows disagree with coin",
                 state.disagreeing);
    if (!ok) {
        json_set_str(result, state.too_large ? "Listunspent response exceeds RPC limit"
            : iter == DB_WALLET_UTXO_ITER_RESOURCE ? "Listunspent snapshot exceeds available resources"
            : "Listunspent could not read or serialize outputs");
        return false;
    }
    return true;
}

static bool rpc_sendtoaddress(const struct json_value *params, bool help,
                                struct json_value *result)
{
    struct wallet_rpc_context send_view;
    struct wallet_rpc_context *ctx = wallet_send_view(wallet_ctx(), &send_view);
    RPC_HELP(help, result, "sendtoaddress \"address\" amount\n"
        "Send an amount to a given address.");

    /* Sovereign guard (same doctrine as rpc_z_sendmany): refuse the spend
     * while the tip is release_assisted (borrowed shielded history, not
     * self-folded). This RPC backs core.wallet.transaction.send and
     * vault.send — leaving it ungated would bypass the z_sendmany gate.
     * Fires before wallet/param checks, identically to z_sendmany. */
    {
        char sov_reason[96] = {0};
        if (!sovereignty_guard_allow("wallet_spend", sov_reason,
                                     sizeof(sov_reason))) {
            json_set_str(result, "Error: spend refused — tip is "
                                 "release_assisted (borrowed shielded "
                                 "history, not self-folded)");
            LOG_FAIL("wallet", "sendtoaddress: refused — %s", sov_reason);
        }
    }

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 2, 2);
    const char *addr_str = rpc_require_str(&p, 0, "address");
    int64_t amount = rpc_require_amount(&p, 1, "amount");
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); LOG_FAIL("wallet", "sendtoaddress: invalid params"); }

    ENSURE_WALLET(result);

    /* At-rest lock gate: a locked wallet cannot spend even when sync-trust
     * would permit WALLET_SPEND (the passphrase is not loaded, so its keys
     * are not decryptable/resident). Wallet-local only — no consensus effect. */
    {
        struct zcl_result lk = wallet_lock_spend_guard();
        if (!lk.ok) {
            json_set_str(result, "Error: wallet is locked — run "
                                 "walletunlock before spending");
            LOG_FAIL("wallet", "sendtoaddress: refused — wallet locked (code=%d)",
                     lk.code);
        }
    }

    if (amount <= 0) {
        json_set_str(result, "Invalid amount");
        LOG_FAIL("wallet", "sendtoaddress: invalid amount");
    }

    struct tx_destination dest;
    if (!wallet_decode_address(addr_str, &dest)) {
        json_set_str(result, "Invalid address");
        LOG_FAIL("wallet", "sendtoaddress: invalid address");
    }

    struct wallet_tx wtx;
    int64_t fee = 0;
    const char *error = NULL;
    if (!wallet_create_transaction(ctx->wallet, &dest, amount,
                                    &wtx, &fee, &error)) {
        json_set_str(result, error ? error : "Transaction creation failed");
        LOG_FAIL("wallet", "sendtoaddress: create tx failed: %s", error ? error : "unknown");
    }

    /* Persist the wallet keystore (which now holds the freshly-minted change
     * key) to disk BEFORE broadcasting. The change key is RAM-only until this
     * flush; a flush failure (disk full / I/O error) AFTER broadcast would put
     * a tx on the wire that pays change to a key absent from disk — permanently
     * unspendable on restart. Treat a pre-broadcast flush failure as a hard
     * error and abort the send (write-ahead the key, like zclassicd). */
    if (ctx->wallet_db) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok) {
            transaction_free(&wtx.tx);
            json_set_str(result, "Cannot persist change key before broadcast — send aborted");
            LOG_FAIL("wallet", "sendtoaddress: pre-broadcast key flush failed "
                               "(code=%d): %s", fr.code, fr.message);
        }
    }

    struct zcl_result commit = wallet_commit_from_context(ctx, &wtx);
    if (!commit.ok) {
        json_set_str(result, commit.message);
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet", "sendtoaddress: commit transaction failed "
                           "(code=%d): %s", commit.code, commit.message);
    }

    struct zcl_result persisted =
        wallet_persist_commit_before_relay(ctx, &wtx);
    if (!persisted.ok) {
        json_set_str(result, persisted.message);
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet", "sendtoaddress: pre-relay durability failed "
                           "(code=%d): %s", persisted.code,
                           persisted.message);
    }

    if (wallet_ctx_db_ready(ctx))
        node_db_sync_wallet_tx(ctx->node_db, &wtx.tx, ctx->wallet, 0);

    if (!wallet_send_relay(ctx, &wtx)) {
        json_set_str(result, wallet_send_relay_failure_text());
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet", "sendtoaddress: private broadcast not queued");
    }

    char txid[65];
    uint256_get_hex(&wtx.tx.hash, txid);
    json_set_str(result, txid);
    transaction_free(&wtx.tx);
    return true;
}

/* ── Direct C API for wallet view controller ──────────────── */

bool wallet_direct_sendtoaddress(const char *address, int64_t amount_sat,
                                  char *txid_out, size_t txid_out_size,
                                  char *error_out, size_t error_out_size)
{
    struct wallet_rpc_context send_view;
    struct wallet_rpc_context *ctx = wallet_send_view(wallet_ctx(), &send_view);
    (void)txid_out_size; /* always 65 bytes for hex txid */
    /* Sovereign guard, same as both RPC send paths. Fires first. This covers
     * the web-UI form's TRANSPARENT branch only — its shielded branch reaches
     * z_sendmany over wv_rpc_call without passing through here, so
     * serve_send_confirm (wallet_view_send.c) carries the guard for the form
     * as a whole, ahead of the transparent/shielded split. */
    {
        char sov_reason[96] = {0};
        if (!sovereignty_guard_allow("wallet_spend", sov_reason,
                                     sizeof(sov_reason))) {
            snprintf(error_out, error_out_size,
                     "Spend refused — tip is release_assisted (borrowed "
                     "shielded history, not self-folded)");
            LOG_FAIL("wallet", "direct_sendtoaddress: refused — %s",
                     sov_reason);
        }
    }
    if (!ctx->wallet) {
        snprintf(error_out, error_out_size, "Wallet not loaded");
        LOG_FAIL("wallet", "direct_sendtoaddress: wallet not loaded");
    }
    /* At-rest lock gate, same as both RPC send paths: the explorer/web-UI
     * send form must honor walletlock identically. */
    {
        struct zcl_result lk = wallet_lock_spend_guard();
        if (!lk.ok) {
            snprintf(error_out, error_out_size,
                     "Wallet is locked — run walletunlock before spending");
            LOG_FAIL("wallet",
                     "direct_sendtoaddress: refused — wallet locked (code=%d)",
                     lk.code);
        }
    }
    if (amount_sat <= 0) {
        snprintf(error_out, error_out_size, "Invalid amount");
        LOG_FAIL("wallet", "direct_sendtoaddress: invalid amount");
    }

    struct tx_destination dest;
    if (!wallet_decode_address(address, &dest)) {
        snprintf(error_out, error_out_size, "Invalid address");
        LOG_FAIL("wallet", "direct_sendtoaddress: invalid address");
    }

    struct wallet_tx wtx;
    int64_t fee = 0;
    const char *err = NULL;
    if (!wallet_create_transaction(ctx->wallet, &dest, amount_sat, &wtx, &fee, &err)) {
        snprintf(error_out, error_out_size, "%s", err ? err : "Transaction creation failed");
        LOG_FAIL("wallet", "direct_sendtoaddress: create tx failed: %s", err ? err : "unknown");
    }

    /* Persist the change key BEFORE broadcast (see rpc_sendtoaddress): abort
     * the send if the keystore flush fails, so we never broadcast a tx whose
     * RAM-only change key isn't durable. */
    if (ctx->wallet_db) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok) {
            transaction_free(&wtx.tx);
            snprintf(error_out, error_out_size,
                     "Cannot persist change key before broadcast — send aborted");
            LOG_FAIL("wallet", "direct_sendtoaddress: pre-broadcast key flush "
                               "failed (code=%d): %s", fr.code, fr.message);
        }
    }

    struct zcl_result commit = wallet_commit_from_context(ctx, &wtx);
    if (!commit.ok) {
        snprintf(error_out, error_out_size, "%s", commit.message);
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet", "direct_sendtoaddress: commit transaction failed "
                           "(code=%d): %s", commit.code, commit.message);
    }

    struct zcl_result persisted =
        wallet_persist_commit_before_relay(ctx, &wtx);
    if (!persisted.ok) {
        snprintf(error_out, error_out_size, "%s", persisted.message);
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet", "direct_sendtoaddress: pre-relay durability failed "
                           "(code=%d): %s", persisted.code,
                           persisted.message);
    }

    if (wallet_ctx_db_ready(ctx))
        node_db_sync_wallet_tx(ctx->node_db, &wtx.tx, ctx->wallet, 0);
    if (!wallet_send_relay(ctx, &wtx)) {
        snprintf(error_out, error_out_size, "%s",
                 wallet_send_relay_failure_text());
        transaction_free(&wtx.tx);
        LOG_FAIL("wallet", "direct_sendtoaddress: private broadcast not queued");
    }

    uint256_get_hex(&wtx.tx.hash, txid_out);
    transaction_free(&wtx.tx);
    return true;
}

static void rescan_ironwood_ownership(struct wallet_rpc_context *ctx,
                                      int start_height, int stop_height,
                                      struct wallet_rescan_report *rep)
{
    if (!ctx || !ctx->node_db || !ctx->node_db->open || !wallet_ironwood_chain_active())
        return;
    if (rep->blocks_scanned != rep->blocks_in_range || rep->ironwood_observation_failed)
        return;
    size_t iw_found = 0;
    struct zcl_result iwr = wallet_ironwood_scan_chain_range(ctx->node_db, &ctx->main_state->chain_active,
            ctx->datadir, start_height, stop_height, &iw_found);
    if (iwr.ok) {
        rep->shielded_notes_found += (int64_t)iw_found;
        rep->ironwood_ownership_examined = true;
    } else {
        LOG_WARN("wallet", "rescanblockchain: ironwood scan failed: %s", iwr.message);
    }
}

static bool rpc_rescanblockchain(const struct json_value *params, bool help,
                                   struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    RPC_HELP(help, result, "rescanblockchain ( start_height stop_height )\n"
        "\nRescan the local blockchain for wallet transactions.\n"
        "\nArguments:\n"
        "1. start_height  (numeric, optional, default=0) Block height to start\n"
        "2. stop_height   (numeric, optional, default=tip) Block height to stop\n"
        "\nResult:\n"
        "{\n"
        "  \"start_height\": n,\n"
        "  \"stop_height\": n,\n"
        "  \"blocks_scanned\": n,        (bodies actually read off disk)\n"
        "  \"blocks_missing_data\": n,   (indexed but no block body here)\n"
        "  \"blocks_read_failed\": n,\n"
        "  \"blocks_no_index\": n,\n"
        "  \"outputs_found\": n,\n"
        "  \"shielded_notes_found\": n,\n"
        "  \"ironwood_txs_observed\": n, (transactions with Ironwood actions in read blocks)\n"
        "  \"ironwood_observation_complete\": bool, (false means the range total is unknown)\n"
        "  \"ironwood_ownership_examined\": false, (Ironwood ownership is not scanned)\n"
        "  \"shielded_txs_unscanned\": n,\n"
        "  \"sapling_key_count\": n,\n"
        "  \"shielded_scan_skipped\": bool,\n"
        "  \"coverage_ok\": bool,\n"
        "  \"blocker\": \"NAME\"          (only when coverage_ok is false)\n"
        "}\n"
        "\nA zero outputs_found with coverage_ok=false does NOT mean the\n"
        "wallet is empty — this node could not read those blocks. Ironwood\n"
        "ownership is not examined even when block coverage is complete.\n");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 0, 2);
    int start_height = (int)rpc_permit_int(&p, 0, "start_height", 0);
    int stop_height = (int)rpc_permit_int(&p, 1, "stop_height", -1);
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); LOG_FAIL("wallet", "rescanblockchain: invalid params"); }

    ENSURE_WALLET(result);

    if (!ctx->main_state) {
        json_set_str(result, "Chain state not initialized");
        LOG_FAIL("wallet", "rescanblockchain: chain state not initialized");
    }
    if (ctx->coins_tip && !rpc_require_chainstate_lookup_ready(
            ctx->main_state, result, "rescanblockchain",
            "Chainstate lookup"))
        return false;

    int tip = active_chain_height(&ctx->main_state->chain_active);
    if (stop_height < 0 || stop_height > tip)
        stop_height = tip;
    if (start_height < 0)
        start_height = 0;

    if (start_height > tip) {
        json_set_str(result, "start_height exceeds chain tip");
        LOG_FAIL("wallet", "rescanblockchain: start_height %d exceeds tip %d", start_height, tip);
    }

    const bool was_marked = ctx->wallet->scan_retry.pending;
    struct wallet_rescan_report rep;
    wallet_rescan_report_store(ctx->wallet, &ctx->main_state->chain_active,
                         start_height, stop_height, ctx->datadir, ctx->node_db, &rep);
    /* A rescan that cleared the unread marker must reach disk: the marker is
     * what keeps the wallet reading incomplete across a restart. */
    bool store_failed = strcmp(rep.blocker, WALLET_RESCAN_BLOCKER_SAPLING_STORE) == 0;
    if (ctx->wallet_db &&
        (store_failed || (was_marked && !ctx->wallet->scan_retry.pending))) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok)
            LOG_WARN("wallet", "rescanblockchain: scan marker changed but the "
                     "flush failed (code=%d): %s", fr.code, fr.message);
    }
    rescan_ironwood_ownership(ctx, start_height, stop_height, &rep);
    wallet_rescan_report_to_json(result, &rep);
    return true;
}

static bool rpc_keypoolrefill(const struct json_value *params, bool help,
                                struct json_value *result)
{
    struct wallet_rpc_context *ctx = wallet_ctx();
    RPC_HELP(help, result, "keypoolrefill ( newsize )\nFills the keypool.");

    struct rpc_params p;
    rpc_params_init(&p, params);
    rpc_params_expect(&p, 0, 1);
    unsigned int new_size = (unsigned int)rpc_permit_int(&p, 0, "newsize", DEFAULT_KEYPOOL_SIZE);
    if (rpc_params_invalid(&p)) { rpc_params_error(&p, result); LOG_FAIL("wallet", "keypoolrefill: invalid params"); }

    ENSURE_WALLET(result);
    if (!ctx->wallet_db || !ctx->wallet_db->open) {
        json_set_str(result,
            "Error: wallet durability backend unavailable; keypool unchanged");
        LOG_FAIL("wallet", "keypoolrefill: refusing RAM-only keypool");
    }

    if (!wallet_top_up_key_pool(ctx->wallet, new_size)) {
        wallet_key_pool_discard_unpersisted(ctx->wallet);
        json_set_str(result, "Error refilling keypool");
        LOG_FAIL("wallet", "keypoolrefill: failed to refill keypool (size=%u)", new_size);
    }
    int64_t pool_generation =
        wallet_key_pool_generation_ceiling(ctx->wallet);

    /* Flush the fresh keypool entries. If persistence fails the on-disk rows
     * do not exist, so the unstored entries and their keys are discarded:
     * kept, a later flush could mark them durable with no secret behind them,
     * and a restart would hand out an address twice. Log and error; canary
     * flags the daemon as unhealthy. */
    if (ctx->wallet_db) {
        struct zcl_result fr = wallet_flush_from_context(ctx);
        if (!fr.ok) {
            wallet_key_pool_discard_unpersisted(ctx->wallet);
            json_set_str(result,
                "Error: keypool refill was not stored and was discarded. "
                "Check getwalletinfo.persistence and node.log.");
            LOG_FAIL("wallet", "keypoolrefill: wallet_sqlite_flush_r failed "
                                "(new_size=%u, code=%d): %s",
                                new_size, fr.code, fr.message);
        }
        wallet_key_pool_mark_persisted_through(
            ctx->wallet, pool_generation);
        wallet_backup_service_on_keypool_topup();
    } else {
        wallet_key_pool_mark_persisted_through(
            ctx->wallet, pool_generation);
    }

    json_set_null(result);
    return true;
}

static int wallet_send_chain_tip(void *unused)
{
    (void)unused;
    return (int)reducer_frontier_external_tip_height();
}

#if defined(_WIN32) && defined(__clang__)
/* Prevent Windows whole-program inlining: the child registrars otherwise
 * produce a roughly 1.6 MiB frame and trip the native PE stack probe. */
__attribute__((optnone))
#elif defined(_WIN32) && defined(__GNUC__)
__attribute__((optimize("no-inline", "no-inline-functions", "no-inline-small-functions")))
#endif
void register_wallet_rpc_commands(struct rpc_table *t)
{
    /* Sends build for the chain tip, not the wallet scan cursor: hand the
     * wallet module the reducer's authoritative tip (it never reads it). */
    wallet_set_chain_tip_source(wallet_send_chain_tip, NULL);
    struct rpc_command cmds[] = {
        { "wallet", "getnewaddress",        rpc_getnewaddress,        false },
        { "wallet", "getbalance",           rpc_getbalance,           false },
        { "wallet", "getunconfirmedbalance", rpc_getunconfirmedbalance, false },
        { "wallet", "getwalletinfo",        rpc_getwalletinfo,        false },
        { "wallet", "listunspent",          rpc_listunspent,          false },
        { "wallet", "sendtoaddress",        rpc_sendtoaddress,        false },
        { "wallet", "dumpprivkey",          rpc_dumpprivkey,          false },
        { "wallet", "importprivkey",        rpc_importprivkey,        false },
        { "wallet", "importaddress",       rpc_importaddress,        false },
        { "wallet", "setlabel",             rpc_setlabel,             false },
        { "wallet", "getaddressesbylabel",  rpc_getaddressesbylabel,  false },
        { "wallet", "listlabels",           rpc_listlabels,           false },
        { "wallet", "keypoolrefill",        rpc_keypoolrefill,        false },
        { "wallet", "listtransactions",     rpc_listtransactions,     false },
        { "wallet", "gettransaction",       rpc_gettransaction,       false },
        { "wallet", "rescanblockchain",     rpc_rescanblockchain,     false },
        { "wallet", "sendmany",             rpc_sendmany,             false },
        { "wallet", "createmultisig",       rpc_createmultisig,       false },
        { "wallet", "addmultisigaddress",   rpc_addmultisigaddress,   false },
        { "wallet", "walletlock",           rpc_walletlock,           false },
        { "wallet", "walletunlock",         rpc_walletunlock,         false },
        { "wallet", "walletencrypt",        rpc_walletencrypt,        false },
        { "wallet", "walletlockstatus",     rpc_walletlockstatus,     false },
        { "wallet", "z_getphraseinfo",      rpc_z_getphraseinfo,      true },
        { "wallet", "z_getrecoveryphrase", rpc_z_getrecoveryphrase,  true },
        { "wallet", "z_restorefromphrase", rpc_z_restorefromphrase,  false },
    };

    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        rpc_table_must_append(t, &cmds[i]);

    /* Register shielded and diagnostic sub-controllers */
    register_wallet_shielded_rpc_commands(t);
    register_wallet_diagnostic_rpc_commands(t);
    register_wallet_rescan_rpc_commands(t);
    register_wallet_activity_rpc_commands(t);
    register_wallet_private_broadcast_rpc_commands(t);
    register_vault_intent_rpc_commands(t);
    /* The yardsale wallet glue (yardsale.seller.arm|disarm|status,
     * yardsale.buy) rides the wallet family for the same reason: the
     * wallet, the seller profile, and the pending-buy table all live in
     * this process (engine/services/src/yardsale_wallet_service*.c). */
    register_yardsale_wallet_rpc_commands(t);
    /* Agent spend grants ride the wallet family because that is what they
     * bound. The node is the SINGLE writer of agent_sessions and this method
     * is how the CLI's policy gates reach it — they run in a process with no
     * node.db. Needs no state wiring: the service resolves node.db through
     * app_runtime. See controllers/agent_session_controller.h. */
    register_agent_session_rpc_commands(t);
}
