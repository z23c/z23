/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private declarations for installing and rolling back a phrase restore. */

#ifndef ZCL_WALLET_PHRASE_INTERNAL_H
#define ZCL_WALLET_PHRASE_INTERNAL_H

#include "wallet/wallet.h"
#include "wallet/wallet_phrase.h"

/* Only the appended key slots and these fields change during a restore.
 * The caller holds all three wallet mutexes through persistence or rollback. */
struct wallet_phrase_undo {
    struct ext_key master;
    uint8_t seed[WALLET_PHRASE_SEED_SIZE];
    size_t transparent_count, sapling_count;
    uint32_t account, external, internal, sapling_next, coin, sapling_coin;
    bool had_master, had_seed;
    struct wallet_scan_retry scan_retry;
};

void wallet_phrase_snapshot_locked(struct wallet *w, struct wallet_phrase_undo *undo);
void wallet_phrase_undo_locked(struct wallet *w, const struct wallet_phrase_undo *undo);
struct zcl_result wallet_phrase_install_locked(struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses);

#endif
