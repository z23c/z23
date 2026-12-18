/* purpose: ActiveRecord models for wallet_ironwood_keys and wallet_ironwood_notes. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_MODELS_IRONWOOD_NOTE_H
#define ZCL_MODELS_IRONWOOD_NOTE_H
#include "models/database.h"
#include "models/activerecord.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DB_IRONWOOD_SK_MAX 256u
#define DB_IRONWOOD_MEMO_LEN 512u
#define DB_IRONWOOD_ADDR_MAX 96u
#define DB_IRONWOOD_WITNESS_MAX 2176u

struct db_ironwood_key {
    uint8_t ivk[32];
    uint8_t sk[DB_IRONWOOD_SK_MAX];
    size_t sk_len;
    uint8_t ak[32];
    uint8_t nk[32];
    uint8_t rivk[32];
    uint8_t dk[32];
    uint8_t ovk[32];
    int64_t child_index;
    int64_t next_diversifier;
    char address[DB_IRONWOOD_ADDR_MAX];
};

struct db_ironwood_note {
    uint8_t txid[32];
    int action_index;
    int64_t value;
    uint8_t rho[32];
    uint8_t rseed[32];
    uint8_t memo[DB_IRONWOOD_MEMO_LEN];
    size_t memo_len;
    uint8_t ivk[32];
    uint8_t diversifier[11];
    uint8_t pk_d[32];
    uint8_t cmx[32];
    uint8_t nullifier[32];
    int block_height;
    bool spent;
    uint8_t spent_txid[32];
    char address[DB_IRONWOOD_ADDR_MAX];
    uint8_t witness_data[DB_IRONWOOD_WITNESS_MAX];
    size_t witness_len;
    int witness_height;
};

struct ar_callbacks *db_ironwood_key_callbacks(void);
struct ar_callbacks *db_ironwood_note_callbacks(void);

bool db_ironwood_key_validate(const struct db_ironwood_key *k, struct ar_errors *errors);
bool db_ironwood_note_validate(const struct db_ironwood_note *n, struct ar_errors *errors);

bool db_ironwood_key_save(struct node_db *ndb, const struct db_ironwood_key *k);
int db_ironwood_key_list_all(struct node_db *ndb, struct db_ironwood_key **out);
bool db_ironwood_key_reserve_diversifier(struct node_db *ndb, const uint8_t ivk[32],
                                         uint64_t *index_out);

bool db_ironwood_note_save(struct node_db *ndb, const struct db_ironwood_note *n);
bool db_ironwood_note_mark_spent(struct node_db *ndb, const uint8_t nullifier[32],
                                 const uint8_t spent_txid[32]);
int db_ironwood_note_list_unspent_alloc(struct node_db *ndb, struct db_ironwood_note **out);
int db_ironwood_note_list_by_address_alloc(struct node_db *ndb, const char *address,
                                           struct db_ironwood_note **out);
bool db_ironwood_note_update_witness(struct node_db *ndb, const uint8_t txid[32],
                                     int action_index, const uint8_t *witness_data,
                                     size_t witness_len, int witness_height);
#endif
