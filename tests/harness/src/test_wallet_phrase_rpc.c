/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "chain/chainparams.h"
#include "controllers/wallet_controller.h"
#include "controllers/wallet_helpers.h"
#include "domain/wallet/mnemonic.h"
#include "keys/key.h"
#include "models/database.h"
#include "rpc/server.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"
#include "validation/main_state.h"
#include "wallet/wallet.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_phrase.h"
#include "wallet/wallet_sqlite.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Public BIP39 zero-entropy fixture and independent BLAKE2b reference. */
#define WPR_SIX "abandon abandon abandon abandon abandon abandon"
#define WPR_FIVE "abandon abandon abandon abandon abandon"
static const char wpr_words[] =
    WPR_SIX " " WPR_SIX " " WPR_SIX " " WPR_FIVE " art";
static const char wpr_fingerprint[] =
    "65c65b1da418b49be6db518d23b5c5b149e29b8d92520d7f5baf615a5fa6281e";

struct wpr_test {
    struct wallet *wallet;
    struct node_db db;
    struct wallet_sqlite store;
    struct rpc_table *rpc;
    struct json_value result;
    char legacy[80];
    char old_sapling[128];
    struct key_id legacy_id;
    int failures;
};

static void wpr_check(struct wpr_test *test, const char *description, bool pass)
{
    printf("  %s ... %s\n", description, pass ? "PASS" : "FAIL");
    test->failures += !pass;
}

static bool wpr_vector(void)
{
    uint8_t seed[32] = {0}, decoded[32] = {0};
    char phrase[DOMAIN_WALLET_BIP39_PHRASE_MAX], fingerprint[65];
    size_t written = 0, decoded_size = 0;
    bool ok = domain_wallet_mnemonic_from_entropy(seed, sizeof(seed), phrase,
                  sizeof(phrase), &written).ok &&
        written == strlen(wpr_words) && strcmp(phrase, wpr_words) == 0 &&
        domain_wallet_mnemonic_to_entropy(phrase, decoded, sizeof(decoded), &decoded_size).ok &&
        decoded_size == sizeof(seed) && memcmp(decoded, seed, sizeof(seed)) == 0 &&
        wallet_phrase_fingerprint(seed, fingerprint) && strcmp(fingerprint, wpr_fingerprint) == 0;
    memory_cleanse(seed, sizeof(seed));
    memory_cleanse(decoded, sizeof(decoded));
    memory_cleanse(phrase, sizeof(phrase));
    return ok;
}

static bool wpr_open(struct wpr_test *test)
{
    test->wallet = zcl_calloc(1, sizeof(*test->wallet), "phrase wallet test");
    if (!test->wallet)
        return false;
    wallet_init(test->wallet);
    test->rpc = zcl_calloc(1, sizeof(*test->rpc), "phrase RPC table test");
    if (!test->rpc || !node_db_open(&test->db, ":memory:") ||
        !wallet_sqlite_open_r(&test->store, test->db.db).ok)
        return false;
    rpc_table_init(test->rpc);
    register_wallet_rpc_commands(test->rpc);
    wallet_rpc_context_set_base(test->wallet, NULL, NULL, &test->store, NULL, NULL);
    return true;
}

static bool wpr_safety_flags(const struct wpr_test *test)
{
    const struct rpc_command *info = rpc_table_find(test->rpc, "z_getphraseinfo");
    const struct rpc_command *export = rpc_table_find(test->rpc, "z_getrecoveryphrase");
    const struct rpc_command *restore = rpc_table_find(test->rpc, "z_restorefromphrase");
    return info && info->ok_safe_mode && export && export->ok_safe_mode &&
           restore && !restore->ok_safe_mode;
}

static void wpr_close(struct wpr_test *test)
{
    json_cleanse_strings(&test->result);
    json_free(&test->result);
    wallet_rpc_context_set_base(NULL, NULL, NULL, NULL, NULL, NULL);
    wallet_lock_reset_for_test();
    if (test->store.open)
        wallet_sqlite_close(&test->store);
    if (test->db.open)
        node_db_close(&test->db);
    if (test->wallet)
        wallet_free(test->wallet);
    free(test->wallet);
    free(test->rpc);
}

/* Call the registered actor, which lets this fixture run without enabling
 * the process-global RPC warmup classes. */
static bool wpr_call(struct wpr_test *test, const char *method,
                      const char *words, const struct json_value *height)
{
    struct json_value args = {0}, phrase = {0};
    json_set_array(&args);
    json_cleanse_strings(&test->result);
    json_set_null(&test->result);
    if (words)
        json_set_str(&phrase, words);
    const struct rpc_command *command = rpc_table_find(test->rpc, method);
    bool ok = command &&
        (!words || (phrase.type == JSON_STR && json_push_back(&args, &phrase))) &&
        (!height || json_push_back(&args, height)) &&
        command->actor(&args, false, &test->result);
    json_cleanse_strings(&phrase);
    json_cleanse_strings(&args);
    json_free(&phrase);
    json_free(&args);
    return ok;
}

static bool wpr_result_string(const struct wpr_test *test, const char *field,
                                const char *expected)
{
    const char *value = json_get_str(json_get(&test->result, field));
    return value && strcmp(value, expected) == 0;
}

static bool wpr_add_prior_keys(struct wpr_test *test)
{
    struct wallet *wallet = test->wallet;
    struct pubkey key;
    uint8_t legacy_seed[32] = {1}, diversifier[11], pk_d[32];
    const char *hrp = chain_params_get()->bech32HRPs[BECH32_SAPLING_PAYMENT_ADDRESS];
    bool ok = wallet_generate_new_key(wallet, &key) &&
        wallet_pubkey_to_addr(&key, test->legacy, sizeof(test->legacy)) &&
        sapling_keystore_set_seed(&wallet->sapling_keys, legacy_seed) &&
        sapling_keystore_new_address(&wallet->sapling_keys, diversifier, pk_d) &&
        sapling_encode_payment_address(diversifier, pk_d, hrp, test->old_sapling,
                                       sizeof(test->old_sapling)) &&
        wallet_sqlite_flush_r(&test->store, wallet).ok;
    if (ok)
        test->legacy_id = pubkey_get_id(&key);
    memory_cleanse(legacy_seed, sizeof(legacy_seed));
    return ok;
}

static bool wpr_array_has(const struct json_value *array, const char *expected)
{
    for (size_t i = 0; i < json_size(array); i++) {
        const char *value = json_get_str(json_at(array, i));
        if (value && strcmp(value, expected) == 0)
            return true;
    }
    return false;
}

static bool wpr_invalid_words(struct wpr_test *test, const char *words)
{
    bool accepted = wpr_call(test, "z_restorefromphrase", words, NULL);
    const char *error = json_get_str(&test->result);
    return !accepted && error && strcmp(error, "Invalid 24-word recovery phrase") == 0;
}

static void wpr_invalid_inputs(struct wpr_test *test)
{
    wpr_check(test, "rejects twelve words without echo",
        wpr_invalid_words(test, WPR_SIX " abandon abandon abandon abandon abandon about"));
    wpr_check(test, "rejects an unknown word without echo",
        wpr_invalid_words(test, WPR_SIX " " WPR_SIX " " WPR_SIX " " WPR_FIVE " xxyyzz"));
    wpr_check(test, "rejects bad checksum without echo",
        wpr_invalid_words(test, WPR_SIX " " WPR_SIX " " WPR_SIX " " WPR_SIX));
    struct json_value height = {0};
    json_set_int(&height, -1);
    wpr_check(test, "rejects negative height",
        !wpr_call(test, "z_restorefromphrase", wpr_words, &height));
    json_set_real(&height, 1.5);
    wpr_check(test, "rejects fractional height",
        !wpr_call(test, "z_restorefromphrase", wpr_words, &height));
    json_free(&height);
}

static bool wpr_is_seed(struct wallet *wallet, uint8_t first)
{
    uint8_t expected[32] = {first}, actual[32];
    bool ok = sapling_keystore_copy_seed(&wallet->sapling_keys, actual) &&
        memcmp(expected, actual, sizeof(actual)) == 0;
    memory_cleanse(expected, sizeof(expected));
    memory_cleanse(actual, sizeof(actual));
    return ok;
}

static void wpr_failure_rolls_back(struct wpr_test *test)
{
    const char *trigger = "CREATE TRIGGER reject_phrase_key BEFORE INSERT ON wallet_sapling_keys "
        "BEGIN SELECT RAISE(ABORT,'injected phrase save failure'); END;";
    bool installed = sqlite3_exec(test->db.db, trigger, NULL, NULL, NULL) == SQLITE_OK;
    bool refused = installed && !wpr_call(test, "z_restorefromphrase", wpr_words, NULL);
    uint8_t stored[32], expected[32] = {1};
    wpr_check(test, "failed key save rolls back live and stored seed and keys",
        refused && wpr_is_seed(test->wallet, 1) && test->wallet->keystore.num_keys == 1 &&
        test->wallet->sapling_keys.num_keys == 1 &&
        wallet_sqlite_read_sapling_seed(&test->store, stored) &&
        memcmp(stored, expected, sizeof(stored)) == 0);
    memory_cleanse(stored, sizeof(stored));
    memory_cleanse(expected, sizeof(expected));
    wpr_check(test, "injected failure removed",
        sqlite3_exec(test->db.db, "DROP TRIGGER reject_phrase_key", NULL, NULL, NULL) == SQLITE_OK);
}

static void wpr_restore_and_info(struct wpr_test *test)
{
    struct json_value height = {0};
    json_set_int(&height, 7);
    bool ok = wpr_call(test, "z_restorefromphrase", wpr_words, &height);
    wpr_check(test, "restore returns fingerprint and both address families",
        ok && wpr_result_string(test, "fingerprint", wpr_fingerprint) &&
        json_size(json_get(&test->result, "transparent")) == 40 &&
        json_size(json_get(&test->result, "sapling")) == 5);
    wpr_check(test, "restore installs seed and preserves prior keys",
        wpr_is_seed(test->wallet, 0) && wallet_has_hd(test->wallet) &&
        keystore_have_key(&test->wallet->keystore, &test->legacy_id) &&
        test->wallet->sapling_keys.num_keys == 6);
    wpr_check(test, "offline restore marks the requested rescan height",
        test->wallet->scan_retry.pending && test->wallet->scan_retry.from == 7);
    json_free(&height);
}

static void wpr_check_coverage_and_export(struct wpr_test *test)
{
    bool ok = wpr_call(test, "z_getphraseinfo", NULL, NULL);
    const struct json_value *missing = json_get(&test->result, "not_covered");
    wpr_check(test, "phrase info excludes HD keys and includes legacy keys",
        ok && json_get_bool(json_get(&test->result, "available")) &&
        wpr_result_string(test, "fingerprint", wpr_fingerprint) &&
        !json_get(&test->result, "phrase") && json_size(missing) == 2 &&
        wpr_array_has(missing, test->legacy) && wpr_array_has(missing, test->old_sapling));
    ok = wpr_call(test, "z_getrecoveryphrase", NULL, NULL);
    wpr_check(test, "export returns exact 24 words and fingerprint",
        ok && wpr_result_string(test, "phrase", wpr_words) &&
        wpr_result_string(test, "fingerprint", wpr_fingerprint));
    ok = wpr_call(test, "z_restorefromphrase",
        " ABANDON\t" WPR_SIX " " WPR_SIX " " WPR_SIX " abandon abandon abandon abandon art\n", NULL);
    wpr_check(test, "repeating the phrase accepts case and whitespace without duplicating keys",
        ok && test->wallet->keystore.num_keys == 41 && test->wallet->sapling_keys.num_keys == 6);
}

static void wpr_reload(struct wpr_test *test)
{
    struct wallet *reloaded = zcl_calloc(1, sizeof(*reloaded), "reloaded phrase test wallet");
    if (!reloaded) {
        wpr_check(test, "reloaded wallet allocation", false);
        return;
    }
    wallet_init(reloaded);
    uint8_t seed[32];
    wpr_check(test, "reload retains both key sets, current seed and HD counters",
        wallet_sqlite_read_keys_r(&test->store, reloaded).ok &&
        wallet_sqlite_read_sapling_keys(&test->store, reloaded) &&
        wpr_is_seed(reloaded, 0) && sapling_keystore_copy_seed(&reloaded->sapling_keys, seed) &&
        wallet_hd_adopt_seed(reloaded, seed) &&
        keystore_have_key(&reloaded->keystore, &test->legacy_id) &&
        reloaded->keystore.num_keys == 41 && reloaded->sapling_keys.num_keys == 6 &&
        reloaded->hd_external_counter == 20 && reloaded->hd_internal_counter == 20 &&
        reloaded->sapling_keys.next_child_index == 5);
    memory_cleanse(seed, sizeof(seed));
    wallet_free(reloaded);
    free(reloaded);
}

static void wpr_locked(struct wpr_test *test)
{
    wallet_lock_note_encrypted_at_rest();
    wallet_lock_lock(test->wallet);
    bool ok = wpr_call(test, "z_getphraseinfo", NULL, NULL);
    wpr_check(test, "locked phrase info contains no seed fingerprint or words",
        ok && !json_get_bool(json_get(&test->result, "available")) &&
        wpr_result_string(test, "fingerprint", "") && !json_get(&test->result, "phrase"));
    ok = wpr_call(test, "z_getrecoveryphrase", NULL, NULL);
    wpr_check(test, "locked wallet refuses phrase export",
        !ok && !json_get(&test->result, "phrase"));
    ok = wpr_call(test, "z_restorefromphrase", wpr_words, NULL);
    wpr_check(test, "locked wallet refuses restore", !ok);
}

static void wpr_scan_open_chain(struct wpr_test *test)
{
    struct main_state *main = zcl_calloc(1, sizeof(*main), "phrase rescan test chain");
    if (!main) {
        wpr_check(test, "rescan fixture allocation", false);
        return;
    }
    main_state_init(main);
    struct block_index genesis;
    block_index_init(&genesis);
    genesis.phashBlock = &genesis.hashBlock;
    bool linked = active_chain_move_window_tip(&main->chain_active, &genesis);
    wallet_rpc_context_set_base(test->wallet, main, ".", &test->store, NULL, NULL);
    bool refused = linked && !wpr_call(test, "z_restorefromphrase", wpr_words, NULL);
    const char *message = json_get_str(&test->result);
    wpr_check(test, "rescan runs on an open chain and reports missing block coverage",
        refused && message && strcmp(message, "Wallet seed restored but rescan is incomplete") == 0 &&
        test->wallet->scan_retry.pending && test->wallet->scan_retry.from == 0 &&
        test->wallet->best_block == &genesis);
    test->wallet->best_block = NULL;
    wallet_rpc_context_set_base(test->wallet, NULL, NULL, &test->store, NULL, NULL);
    main_state_free(main);
    free(main);
}

int test_wallet_phrase_rpc(void)
{
    struct wpr_test test = {0};
    wallet_lock_reset_for_test();
    wpr_check(&test, "32-byte BIP39 and Beta15 fingerprint vector", wpr_vector());
    wpr_check(&test, "wallet and RPC fixture opens", wpr_open(&test));
    if (!test.failures) {
        wpr_check(&test, "registered RPC safe-mode flags match Beta15", wpr_safety_flags(&test));
        bool ok = wpr_call(&test, "z_getphraseinfo", NULL, NULL);
        wpr_check(&test, "unseeded wallet reports unavailable",
            ok && !json_get_bool(json_get(&test.result, "available")) &&
            wpr_result_string(&test, "fingerprint", ""));
        wpr_invalid_inputs(&test);
        wpr_check(&test, "prior transparent and Sapling keys are stored", wpr_add_prior_keys(&test));
        wpr_failure_rolls_back(&test);
        wpr_restore_and_info(&test);
        wpr_check_coverage_and_export(&test);
        wpr_reload(&test);
        wpr_scan_open_chain(&test);
        wpr_locked(&test);
    }
    wpr_close(&test);
    return test.failures;
}
