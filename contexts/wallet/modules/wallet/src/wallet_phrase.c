/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fingerprint a wallet seed and recover its transparent and Sapling keys. */

#include "wallet_phrase_internal.h"

#include "chain/chainparams.h"
#include "crypto/blake2b.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "support/cleanse.h"
#include "wallet/bip44.h"
#include "wallet/wallet_lock.h"
#include <string.h>

bool wallet_phrase_fingerprint(const uint8_t seed[WALLET_PHRASE_SEED_SIZE],
                               char out[WALLET_PHRASE_FINGERPRINT_SIZE])
{
    static const uint8_t personal[] = "Zcash_HD_Seed_FP";
    const uint8_t compact_size = WALLET_PHRASE_SEED_SIZE;
    struct blake2b_ctx hash;
    struct uint256 digest;
    bool ok = blake2b_init_salt_personal(&hash, sizeof(digest.data),
                  NULL, 0, NULL, personal) == 0
        && blake2b_update(&hash, &compact_size, sizeof(compact_size)) == 0
        && blake2b_update(&hash, seed, WALLET_PHRASE_SEED_SIZE) == 0
        && blake2b_final(&hash, digest.data, sizeof(digest.data)) == 0;
    if (ok)
        uint256_get_hex(&digest, out);
    memory_cleanse(&hash, sizeof(hash));
    memory_cleanse(&digest, sizeof(digest));
    return ok;
}

static bool wpr_push_address(struct json_value *array, const char *address)
{
    struct json_value entry = {0};
    json_set_str(&entry, address);
    bool ok = entry.type == JSON_STR && json_push_back(array, &entry);
    json_free(&entry);
    return ok;
}

static void wpr_cover_transparent(const struct wallet *w,
    const struct ext_key *master, uint32_t change, bool covered[MAX_KEYSTORE_KEYS])
{
    uint32_t count = change == BIP44_EXTERNAL ?
        w->hd_external_counter : w->hd_internal_counter;
    if (count < WALLET_PHRASE_GAP)
        count = WALLET_PHRASE_GAP;
    for (uint32_t index = 0; index < count; index++) {
        struct privkey secret;
        struct pubkey pub;
        bool ok = bip44_derive_keypair_for_coin(master, &secret, &pub,
                            w->hd_coin_type, w->hd_account, change, index);
        memory_cleanse(&secret, sizeof(secret));
        if (!ok)
            continue;
        struct key_id id = pubkey_get_id(&pub);
        for (size_t i = 0; i < w->keystore.num_keys; i++)
            if (memcmp(w->keystore.keys[i].keyid.id.data, id.id.data, sizeof(id.id.data)) == 0)
                covered[i] = true;
    }
}

static bool wpr_transparent_missing(const struct wallet *w, const uint8_t *seed,
                                    struct json_value *missing)
{
    bool covered[MAX_KEYSTORE_KEYS] = {0};
    struct ext_key master;
    if (seed && hd_master_from_seed(&master, seed, WALLET_PHRASE_SEED_SIZE)) {
        wpr_cover_transparent(w, &master, BIP44_EXTERNAL, covered);
        wpr_cover_transparent(w, &master, BIP44_INTERNAL, covered);
    }
    memory_cleanse(&master, sizeof(master));

    for (size_t i = 0; i < w->keystore.num_keys; i++) {
        const struct key_entry *entry = &w->keystore.keys[i];
        if (!entry->used || covered[i] || (!entry->key.fValid && !entry->sealed))
            continue;
        char address[80];
        if (!wallet_pubkey_to_addr(&entry->pub, address, sizeof(address)) ||
            !wpr_push_address(missing, address))
            return false;
    }
    return true;
}

static bool wpr_sapling_missing(const struct sapling_keystore *sks,
    const struct zip32_xsk *coin, struct json_value *missing)
{
    const char *hrp = chain_params_get()->bech32HRPs[BECH32_SAPLING_PAYMENT_ADDRESS];
    for (size_t i = 0; i < sks->num_keys; i++) {
        const struct sapling_key_entry *entry = &sks->keys[i];
        if (!entry->used || (coin && sapling_account_matches(coin, entry)))
            continue;
        char address[128];
        if (!sapling_encode_payment_address(entry->diversifier, entry->pk_d,
                                            hrp, address, sizeof(address)) ||
            !wpr_push_address(missing, address))
            return false;
    }
    return true;
}

bool wallet_phrase_info(struct wallet *w, struct json_value *result)
{
    struct json_value missing = {0};
    json_set_array(&missing);
    uint8_t seed[WALLET_PHRASE_SEED_SIZE];
    char fingerprint[WALLET_PHRASE_FINGERPRINT_SIZE] = "";
    struct zip32_xsk coin;
    zcl_mutex_lock(&w->cs);
    zcl_mutex_lock(&w->keystore.cs);
    zcl_mutex_lock(&w->sapling_keys.cs);
    bool available = !wallet_lock_is_locked() &&
                      sapling_keystore_copy_seed(&w->sapling_keys, seed);
    if (available)
        sapling_derive_coin_key(&w->sapling_keys.master_xsk,
                               w->sapling_keys.coin_type, &coin);
    bool ok = (!available || wallet_phrase_fingerprint(seed, fingerprint)) &&
        wpr_transparent_missing(w, available ? seed : NULL, &missing) &&
        wpr_sapling_missing(&w->sapling_keys, available ? &coin : NULL, &missing);
    memory_cleanse(seed, sizeof(seed));
    memory_cleanse(&coin, sizeof(coin));
    zcl_mutex_unlock(&w->sapling_keys.cs);
    zcl_mutex_unlock(&w->keystore.cs);
    zcl_mutex_unlock(&w->cs);

    json_set_object(result);
    ok = ok && json_push_kv_bool(result, "available", available) &&
        json_push_kv_str(result, "fingerprint", fingerprint) &&
        json_push_kv(result, "not_covered", &missing);
    json_free(&missing);
    return ok;
}

void wallet_phrase_snapshot_locked(struct wallet *w, struct wallet_phrase_undo *undo)
{
    undo->master = w->master_key;
    undo->had_master = w->has_master_key;
    undo->account = w->hd_account;
    undo->external = w->hd_external_counter;
    undo->internal = w->hd_internal_counter;
    undo->coin = w->hd_coin_type;
    undo->had_seed = sapling_keystore_copy_seed(&w->sapling_keys, undo->seed);
    undo->sapling_coin = w->sapling_keys.coin_type;
    undo->sapling_next = w->sapling_keys.next_child_index;
    undo->transparent_count = w->keystore.num_keys;
    undo->sapling_count = w->sapling_keys.num_keys;
    undo->scan_retry = w->scan_retry;
}

void wallet_phrase_undo_locked(struct wallet *w, const struct wallet_phrase_undo *undo)
{
    struct sapling_keystore *sks = &w->sapling_keys;
    memory_cleanse(w->keystore.keys + undo->transparent_count,
        (w->keystore.num_keys - undo->transparent_count) * sizeof(w->keystore.keys[0]));
    memory_cleanse(sks->keys + undo->sapling_count,
        (sks->num_keys - undo->sapling_count) * sizeof(sks->keys[0]));
    w->keystore.num_keys = undo->transparent_count;
    sks->num_keys = undo->sapling_count;
    w->master_key = undo->master;
    w->has_master_key = undo->had_master;
    w->hd_account = undo->account;
    w->hd_coin_type = undo->coin;
    w->hd_external_counter = undo->external;
    w->hd_internal_counter = undo->internal;
    if (undo->had_seed)
        (void)sapling_keystore_restore_seed(sks, undo->seed);
    else {
        memory_cleanse(sks->seed, sizeof(sks->seed));
        memory_cleanse(&sks->master_xsk, sizeof(sks->master_xsk));
        sks->has_seed = false;
    }
    sks->coin_type = undo->sapling_coin;
    sks->next_child_index = undo->sapling_next;
    w->scan_retry = undo->scan_retry;
}

static bool wpr_add_transparent(struct wallet *w, uint32_t change, uint32_t index,
                                 char *address, size_t size)
{
    struct privkey secret;
    struct pubkey pub;
    bool ok = bip44_derive_keypair_for_coin(&w->master_key, &secret, &pub,
                                  w->hd_coin_type, 0, change, index);
    if (ok) {
        struct key_id id = pubkey_get_id(&pub);
        ok = wallet_pubkey_to_addr(&pub, address, size) &&
             (keystore_have_key(&w->keystore, &id) ||
              keystore_add_key(&w->keystore, &secret));
    }
    memory_cleanse(&secret, sizeof(secret));
    return ok;
}

static bool wpr_add_transparent_gap(struct wallet *w, struct wallet_phrase_addresses *addresses)
{
    for (uint32_t change = 0; change < 2; change++)
        for (uint32_t index = 0; index < WALLET_PHRASE_GAP; index++) {
            char *address = addresses->transparent[change * WALLET_PHRASE_GAP + index];
            if (!wpr_add_transparent(w, change, index, address,
                                     sizeof(addresses->transparent[0])))
                return false;
        }
    return true;
}

static bool wpr_keep_sapling(struct sapling_keystore *sks, const struct sapling_key_entry *key)
{
    for (size_t i = 0; i < sks->num_keys; i++)
        if (sks->keys[i].used && memcmp(sks->keys[i].ivk, key->ivk, 32) == 0)
            return true;
    if (sks->num_keys == MAX_SAPLING_KEYS)
        return false;
    sks->keys[sks->num_keys++] = *key;
    return true;
}

static bool wpr_add_sapling_batch(struct sapling_keystore *sks,
                                   struct wallet_phrase_addresses *addresses)
{
    struct zip32_xsk coin;
    sapling_derive_coin_key(&sks->master_xsk, sks->coin_type, &coin);
    const char *hrp = chain_params_get()->bech32HRPs[BECH32_SAPLING_PAYMENT_ADDRESS];
    bool ok = true;
    for (uint32_t i = 0; ok && i < WALLET_PHRASE_SAPLING_BATCH; i++) {
        struct sapling_key_entry key;
        ok = sapling_derive_account_entry(&coin, i, &key) &&
             sapling_encode_payment_address(key.diversifier, key.pk_d, hrp,
                        addresses->sapling[i], sizeof(addresses->sapling[i])) &&
             wpr_keep_sapling(sks, &key);
        memory_cleanse(&key, sizeof(key));
    }
    memory_cleanse(&coin, sizeof(coin));
    return ok;
}

static void wpr_mark_rescan(struct wallet *w, int start_height)
{
    if (!w->scan_retry.pending) {
        w->scan_retry.since = (int64_t)platform_time_wall_time_t();
        memcpy(w->scan_retry.blocker, WALLET_RESCAN_BLOCKER_INCOMPLETE,
               sizeof(WALLET_RESCAN_BLOCKER_INCOMPLETE));
        w->scan_retry.from = start_height;
    } else if (start_height < w->scan_retry.from) {
        w->scan_retry.from = start_height;
    }
    w->scan_retry.pending = true;
}

struct zcl_result wallet_phrase_install_locked(struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses)
{
    struct sapling_keystore *sks = &w->sapling_keys;
    uint32_t coin = chain_params_get()->bip44CoinType;
    if (!wallet_init_hd(w, seed, WALLET_PHRASE_SEED_SIZE))
        return ZCL_ERR(-1, "Cannot install transparent HD seed");
    if (!sapling_keystore_set_seed(sks, seed))
        return ZCL_ERR(-1, "Cannot install Sapling HD seed");
    w->hd_coin_type = coin;
    sks->coin_type = coin;
    if (!wpr_add_transparent_gap(w, addresses) || !wpr_add_sapling_batch(sks, addresses))
        return ZCL_ERR(-1, "Cannot install recovery lookahead keys");
    if (!wallet_hd_adopt_seed(w, seed))
        return ZCL_ERR(-1, "Cannot recover HD derivation counters");
    wpr_mark_rescan(w, start_height);
    return ZCL_OK;
}
