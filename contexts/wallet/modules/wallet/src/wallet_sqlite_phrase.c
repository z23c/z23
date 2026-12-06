/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: persist recovery phrase restores and shared Sapling wallet material. */

#include "wallet_sqlite_internal.h"
#include "wallet_phrase_internal.h"

#include "support/cleanse.h"
#include "util/sync.h"
#include "wallet/wallet_lock.h"

/* Write the Sapling seed and every unsealed Sapling key on a full flush. */
struct wsql_flush_halt wsql_flush_write_sapling_material(
    struct wallet_sqlite *ws, struct wallet *w, bool full_state,
    const struct wallet_phrase_undo *phrase)
{
    struct wsql_flush_halt h = wsql_flush_halt_none();
    struct sapling_keystore *sks = &w->sapling_keys;
    if (full_state && sks->has_seed) {
        bool saved = phrase ? wallet_sqlite_replace_sapling_seed(ws, sks->seed,
            phrase->had_seed ? phrase->seed : NULL) :
            wallet_sqlite_write_sapling_seed(ws, sks->seed);
        if (!saved) {
            h.n_zseed_fail++;
            if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
                "flush: write_sapling_seed failed");
            h.halt = true;
            return h;
        }
    }
    for (size_t i = 0; full_state && i < sks->num_keys; i++) {
        if (!sks->keys[i].used || sks->keys[i].secret_wiped) continue;
        if (!wallet_sqlite_write_sapling_key(ws, sks->keys[i].child_index,
                                              &sks->keys[i])) {
            h.n_zkey_fail++;
            if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
                "flush: write_sapling_key child=%u failed",
                sks->keys[i].child_index);
            h.halt = true;
            return h;
        }
    }
    return h;
}

static struct zcl_result wpr_save_installed(struct wallet_sqlite *ws, struct wallet *w,
                                             const struct wallet_phrase_undo *undo)
{
    struct wsql_flush_halt h = wsql_flush_write_transparent_keys(ws, w, true, true);
    if (h.halt) return h.first_fail;
    h = wsql_flush_write_sapling_material(ws, w, true, undo);
    if (h.halt) return h.first_fail;
    h = wsql_flush_write_keypool_and_tx(ws, w, true);
    if (h.halt) return h.first_fail;
    h = wsql_flush_write_scripts_and_scan(ws, w, true);
    if (h.halt) return h.first_fail;
    return ZCL_OK;
}

static struct zcl_result wpr_begin_restore(struct wallet_sqlite *ws, struct wallet *w)
{
    struct zcl_result result = wsql_flush_precheck(ws, w);
    if (!result.ok) return result;
    bool full_state = true;
    if (!wsql_flush_keys_ready(ws, &full_state) || !full_state)
        return ZCL_ERR(WSQL_WRITE_FAIL, "Wallet secrets unavailable for recovery");
    wallet_sqlite_reset_all_statements(ws);
    return wsql_flush_begin_immediate(ws);
}

static struct zcl_result wpr_apply_locked(struct wallet_sqlite *ws, struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses)
{
    if (wallet_lock_is_locked() || w->sapling_keys.locked)
        return ZCL_ERR(WSQL_WRITE_FAIL, "Wallet is locked");
    struct wallet_phrase_undo undo = {0};
    wallet_phrase_snapshot_locked(w, &undo);
    struct zcl_result result = wallet_phrase_install_locked(w, seed, start_height, addresses);
    if (result.ok && ws)
        result = wpr_save_installed(ws, w, &undo);
    if (result.ok && wallet_lock_is_locked())
        result = ZCL_ERR(WSQL_WRITE_FAIL, "Wallet locked during phrase restore");
    if (result.ok && ws)
        result = wsql_flush_commit_txn(ws);
    if (!result.ok)
        wallet_phrase_undo_locked(w, &undo);
    memory_cleanse(&undo, sizeof(undo));
    return result;
}

struct zcl_result wallet_phrase_restore(struct wallet_sqlite *ws, struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses)
{
    struct zcl_result result = ws ? wpr_begin_restore(ws, w) : ZCL_OK;
    if (!result.ok) return result;

    zcl_mutex_lock(&w->cs);
    zcl_mutex_lock(&w->keystore.cs);
    zcl_mutex_lock(&w->sapling_keys.cs);
    result = wpr_apply_locked(ws, w, seed, start_height, addresses);
    if (!result.ok && ws && !sqlite3_get_autocommit(ws->db)) {
        struct wsql_flush_halt halt = wsql_flush_halt_none();
        halt.first_fail = result;
        return wsql_flush_rollback_txn(ws, w, true, halt, true);
    }
    wsql_flush_unlock_wallet(w, true);
    return result;
}
