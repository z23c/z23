/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Beta15 recovery phrase RPC arguments, replies and rescan dispatch. */

#include "controllers/wallet_controller_internal.h"
#include "domain/wallet/mnemonic.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_phrase.h"
#include <limits.h>

static bool wpr_rpc_error(struct json_value *result, const char *message)
{
    json_set_str(result, message);
    return false;
}

static bool wpr_zero_args(const struct json_value *params)
{
    return !params || json_size(params) == 0;
}

bool rpc_z_getphraseinfo(const struct json_value *params, bool help, struct json_value *result)
{
    RPC_HELP(help, result, "z_getphraseinfo\n"
        "Reports recovery phrase availability, fingerprint and uncovered addresses.");
    if (!wpr_zero_args(params))
        return wpr_rpc_error(result, "z_getphraseinfo takes no arguments");
    ENSURE_WALLET(result);
    return wallet_phrase_info(wallet_ctx()->wallet, result) ||
           wpr_rpc_error(result, "Cannot report recovery phrase coverage");
}

static bool wpr_encode_phrase(struct wallet *w, char *phrase, char *fingerprint)
{
    uint8_t seed[WALLET_PHRASE_SEED_SIZE];
    size_t written = 0;
    bool ok = !wallet_lock_is_locked() &&
        sapling_keystore_copy_seed(&w->sapling_keys, seed) &&
        domain_wallet_mnemonic_from_entropy(seed, sizeof(seed), phrase,
            DOMAIN_WALLET_BIP39_PHRASE_MAX, &written).ok &&
        wallet_phrase_fingerprint(seed, fingerprint);
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

bool rpc_z_getrecoveryphrase(const struct json_value *params, bool help,
                             struct json_value *result)
{
    RPC_HELP(help, result, "z_getrecoveryphrase\n"
        "Reveals the wallet's 24 words and seed fingerprint. Keep the words private.");
    if (!wpr_zero_args(params))
        return wpr_rpc_error(result, "z_getrecoveryphrase takes no arguments");
    ENSURE_WALLET(result);
    struct wallet *w = wallet_ctx()->wallet;
    if (wallet_lock_is_locked() || sapling_keystore_is_locked(&w->sapling_keys))
        return wpr_rpc_error(result, "Wallet is locked");

    char phrase[DOMAIN_WALLET_BIP39_PHRASE_MAX];
    char fingerprint[WALLET_PHRASE_FINGERPRINT_SIZE];
    bool ok = wpr_encode_phrase(w, phrase, fingerprint);
    struct json_value words = {0};
    if (ok)
        json_set_str(&words, phrase);
    memory_cleanse(phrase, sizeof(phrase));
    json_set_object(result);
    ok = ok && words.type == JSON_STR &&
        json_push_kv_str(result, "fingerprint", fingerprint) &&
        json_push_kv(result, "phrase", &words);
    json_cleanse_strings(&words);
    json_free(&words);
    return ok || wpr_rpc_error(result, "Cannot read a 32-byte recovery seed");
}

static bool wpr_decode_phrase(const char *phrase, uint8_t seed[WALLET_PHRASE_SEED_SIZE])
{
    char normalized[DOMAIN_WALLET_BIP39_PHRASE_MAX];
    size_t words_len = 0, seed_len = 0;
    bool ok = domain_wallet_mnemonic_normalize(phrase, normalized,
                                               sizeof(normalized), &words_len).ok;
    if (ok) {
        for (size_t i = 0; i < words_len; i++)
            if (normalized[i] >= 'A' && normalized[i] <= 'Z')
                normalized[i] += 'a' - 'A';
        ok = domain_wallet_mnemonic_to_entropy(normalized, seed,
            WALLET_PHRASE_SEED_SIZE, &seed_len).ok && seed_len == WALLET_PHRASE_SEED_SIZE;
    }
    memory_cleanse(normalized, sizeof(normalized));
    return ok;
}

struct wpr_restore_request {
    struct wallet_rpc_context *ctx;
    const uint8_t *seed;
    int start_height;
    struct wallet_phrase_addresses *addresses;
    struct zcl_result result;
};

static bool wpr_restore_on_write_lane(struct node_db *db, void *opaque)
{
    struct wpr_restore_request *request = opaque;
    if (db && db->sync_in_batch && !node_db_sync_flush(db)) {
        request->result = ZCL_ERR(-1, "Cannot finish pending wallet database writes");
        return false;
    }
    request->result = wallet_phrase_restore(request->ctx->wallet_db,
        request->ctx->wallet, request->seed, request->start_height, request->addresses);
    return request->result.ok;
}

static struct zcl_result wpr_restore(struct wallet_rpc_context *ctx,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int height,
    struct wallet_phrase_addresses *addresses)
{
    struct wpr_restore_request request = {
        .ctx = ctx, .seed = seed, .start_height = height, .addresses = addresses,
        .result = ZCL_ERR(-1, "Wallet recovery write did not run"),
    };
    struct db_service *service = app_runtime_db_service();
    if (service && db_service_is_started(service) && ctx->node_db &&
        db_service_node_db(service) == ctx->node_db)
        (void)db_service_run_write(service, wpr_restore_on_write_lane, &request);
    else
        (void)wpr_restore_on_write_lane(ctx->node_db, &request);
    return request.result;
}

static bool wpr_rescan(struct wallet_rpc_context *ctx, int height)
{
    struct active_chain *chain = ctx->main_state ? &ctx->main_state->chain_active : NULL;
    if (!chain || !ctx->datadir || active_chain_height(chain) < 0)
        return true;
    struct wallet_rescan_report report;
    (void)wallet_rescan_report(ctx->wallet, chain, height, -1, ctx->datadir, &report);
    return wallet_flush_from_context(ctx).ok && report.coverage_ok;
}

static bool wpr_push_str(struct json_value *array, const char *str)
{
    struct json_value address = {0};
    json_set_str(&address, str);
    bool ok = address.type == JSON_STR && json_push_back(array, &address);
    json_free(&address);
    return ok;
}

static bool wpr_push_field(struct json_value *result, const char *field,
                           struct json_value *array, bool ok)
{
    ok = ok && json_push_kv(result, field, array);
    json_free(array);
    return ok;
}

static bool wpr_restore_reply(struct json_value *result, const char *fingerprint,
                              const struct wallet_phrase_addresses *addresses)
{
    json_set_object(result);
    bool ok = json_push_kv_str(result, "fingerprint", fingerprint);
    struct json_value transparent = {0};
    json_set_array(&transparent);
    for (size_t i = 0; ok && i < 2 * WALLET_PHRASE_GAP; i++)
        ok = wpr_push_str(&transparent, addresses->transparent[i]);
    ok = wpr_push_field(result, "transparent", &transparent, ok);
    struct json_value sapling = {0};
    json_set_array(&sapling);
    for (size_t i = 0; ok && i < WALLET_PHRASE_SAPLING_BATCH; i++)
        ok = wpr_push_str(&sapling, addresses->sapling[i]);
    ok = wpr_push_field(result, "sapling", &sapling, ok);
    return ok || wpr_rpc_error(result, "Wallet seed restored but reply allocation failed");
}

static bool wpr_restore_args(const struct json_value *params, const char **phrase, int *height)
{
    const struct json_value *start = json_at(params, 1);
    *phrase = json_get_str(json_at(params, 0));
    *height = 0;
    if (!*phrase || json_size(params) > 2)
        return false;
    if (!start)
        return true;
    int64_t value = json_get_int(start);
    if (start->type != JSON_INT || value < 0 || value > INT_MAX)
        return false;
    *height = (int)value;
    return true;
}

static bool wpr_height_valid(struct wallet_rpc_context *ctx, int height)
{
    if (!ctx->main_state)
        return true;
    zcl_mutex_lock(&ctx->main_state->cs_main);
    int tip = active_chain_height(&ctx->main_state->chain_active);
    zcl_mutex_unlock(&ctx->main_state->cs_main);
    return tip < 0 || height <= tip;
}

bool rpc_z_restorefromphrase(const struct json_value *params, bool help,
                             struct json_value *result)
{
    RPC_HELP(help, result, "z_restorefromphrase \"phrase\" ( startheight )\n"
        "Installs a 24-word seed, keeps existing keys and rescans from startheight (default 0).");
    const char *phrase;
    int height;
    if (!wpr_restore_args(params, &phrase, &height))
        return wpr_rpc_error(result, "Expected a phrase string and optional nonnegative startheight");
    ENSURE_WALLET(result);
    struct wallet_rpc_context *ctx = wallet_ctx();
    if (wallet_lock_is_locked() || sapling_keystore_is_locked(&ctx->wallet->sapling_keys))
        return wpr_rpc_error(result, "Wallet is locked");
    if (ctx->main_state && (!ctx->wallet_db || !ctx->wallet_db->open))
        return wpr_rpc_error(result, "Wallet persistence is unavailable");
    if (!wpr_height_valid(ctx, height))
        return wpr_rpc_error(result, "startheight exceeds the chain tip");

    uint8_t seed[WALLET_PHRASE_SEED_SIZE];
    char fingerprint[WALLET_PHRASE_FINGERPRINT_SIZE];
    struct wallet_phrase_addresses addresses;
    struct zcl_result installed = ZCL_ERR(-1, "Invalid 24-word recovery phrase");
    if (wpr_decode_phrase(phrase, seed) && wallet_phrase_fingerprint(seed, fingerprint))
        installed = wpr_restore(ctx, seed, height, &addresses);
    memory_cleanse(seed, sizeof(seed));
    if (!installed.ok)
        return wpr_rpc_error(result, installed.message);
    if (ctx->wallet_db)
        wallet_backup_service_on_key_change();
    if (!wpr_rescan(ctx, height))
        return wpr_rpc_error(result, "Wallet seed restored but rescan is incomplete");
    return wpr_restore_reply(result, fingerprint, &addresses);
}
