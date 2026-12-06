/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Durable local authority for sovereign machine pairing. */

#ifndef ZCL_MODELS_MESH_PAIRING_H
#define ZCL_MODELS_MESH_PAIRING_H

#include "models/activerecord.h"
#include "models/database.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_PAIRING_ID_HEX 64
#define MESH_PAIRING_CAP_STATUS_READ UINT64_C(1)
/* Confined interactive terminal (fbsh PTY worker) on the paired machine. */
#define MESH_PAIRING_CAP_TERMINAL_EXEC UINT64_C(2)
/* MESH_PAIRING_CAP_HOST_EXEC (UINT64_C(4)) is RESERVED for a future
 * capability-gated host-exec grant; it is deliberately not implemented and
 * stays outside the known set, so no accept path can record it. */
#define MESH_PAIRING_CAP_GUEST_CHAN (UINT64_C(8))
#define MESH_PAIRING_CAP_KNOWN \
    (MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TERMINAL_EXEC | MESH_PAIRING_CAP_GUEST_CHAN)

enum mesh_pairing_auth_mode {
    MESH_PAIR_AUTH_ZID_CHAIN = 0,
    MESH_PAIR_AUTH_OWNER_KEY = 1,
};

struct db_mesh_pairing {
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    uint8_t network_genesis[32];
    uint8_t peer_master_pubkey[32];
    uint8_t peer_noise_pubkey[32];
    uint64_t capability_mask;
    uint64_t delegation_sequence;
    int64_t paired_at;
    int64_t expires_at;
    int64_t revoked_at;
    uint64_t revocation_generation;
    enum mesh_pairing_auth_mode auth_mode;
};

struct db_mesh_pair_invite {
    uint8_t invite_hash[32];
    uint8_t owner_pubkey[32];
    uint64_t capability_mask;
    int64_t created_at;
    int64_t expires_at;
};

bool db_mesh_pair_invite_insert(struct node_db *ndb,
                                const struct db_mesh_pair_invite *invite);
/* Fill peer_master_pubkey and capability_mask from the invite and save the
 * pairing in the same transaction that consumes it. */
bool db_mesh_pair_invite_accept(struct node_db *ndb,
                                const uint8_t invite_hash[32],
                                struct db_mesh_pairing *row);

struct db_mesh_pairing_counts {
    int64_t total;
    int64_t active;
    int64_t expired;
    int64_t revoked;
};

struct ar_callbacks *db_mesh_pairing_callbacks(void);

/* Stable local key for one network/master/static-key tuple. No mutable policy
 * or time field participates in this identity. */
bool mesh_pairing_id_derive(
    const uint8_t network_genesis[32], const uint8_t peer_master_pubkey[32],
    const uint8_t peer_noise_pubkey[32],
    char out[MESH_PAIRING_ID_HEX + 1]);

bool db_mesh_pairing_validate(const struct db_mesh_pairing *row,
                              struct ar_errors *errors);

/* Insert-only: a prior record cannot be widened or resurrected through save;
 * only db_mesh_pairing_extend moves expires_at, and only later. */
bool db_mesh_pairing_insert(struct node_db *ndb,
                            const struct db_mesh_pairing *row);
bool db_mesh_pairing_find(struct node_db *ndb, const char *pairing_id,
                          struct db_mesh_pairing *out);
/* Moves only expires_at, and only later, on an unrevoked row. False when the
 * row is missing, revoked, or expires_at does not exceed the stored value. */
bool db_mesh_pairing_extend(struct node_db *ndb, const char *pairing_id,
                            int64_t expires_at);
int db_mesh_pairing_list(struct node_db *ndb, struct db_mesh_pairing *out,
                         size_t max);
/* Same order as db_mesh_pairing_list, starting skip rows in. skip 0 is that
 * list. A skip past the table returns 0. */
int db_mesh_pairing_list_after(struct node_db *ndb, struct db_mesh_pairing *out,
                               size_t max, size_t skip);
/* Same page order, with explicit failure reporting: count (including zero)
 * on success, -1 on invalid arguments or prepare/bind/step/finalize failure.
 * max is in 1..INT_MAX and skip must fit int64_t. Invalid arguments leave
 * out unchanged; read failure may leave partial output, which must not be
 * consumed. The legacy list functions retain their row-count behavior. */
int db_mesh_pairing_list_after_checked(
    struct node_db *ndb, struct db_mesh_pairing *out, size_t max, size_t skip);
bool db_mesh_pairing_count_states(struct node_db *ndb, int64_t now,
                                  struct db_mesh_pairing_counts *out);

/* Idempotent sticky revocation. The first transition increments the durable
 * generation; later calls preserve the original timestamp and generation. */
bool db_mesh_pairing_revoke(struct node_db *ndb, const char *pairing_id,
                            int64_t revoked_at);

bool mesh_pairing_allows(const struct db_mesh_pairing *row,
                         uint64_t required_capability, int64_t now);

#endif /* ZCL_MODELS_MESH_PAIRING_H */
