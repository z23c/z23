/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: read and restore native Beta15 recovery phrase seeds. */

#ifndef ZCL_WALLET_PHRASE_H
#define ZCL_WALLET_PHRASE_H

#include "util/result.h"
#include <stdint.h>

#define WALLET_PHRASE_SEED_SIZE 32
#define WALLET_PHRASE_FINGERPRINT_SIZE 65
#define WALLET_PHRASE_GAP 20
#define WALLET_PHRASE_SAPLING_BATCH 5

struct wallet;
struct wallet_sqlite;
struct json_value;

struct wallet_phrase_addresses {
    char transparent[2 * WALLET_PHRASE_GAP][80];
    char sapling[WALLET_PHRASE_SAPLING_BATCH][128];
};

bool wallet_phrase_fingerprint(const uint8_t seed[WALLET_PHRASE_SEED_SIZE],
                               char out[WALLET_PHRASE_FINGERPRINT_SIZE]);
bool wallet_phrase_info(struct wallet *w, struct json_value *result);
struct zcl_result wallet_phrase_restore(struct wallet_sqlite *ws, struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses);

#endif
