/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Durable local authority for sovereign machine pairing. */

#ifndef ZCL_MODELS_MESH_PAIRING_H
#define ZCL_MODELS_MESH_PAIRING_H

#include "models/activerecord.h"
#include "models/database.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

/* Zero while any pairing write or pending pairing commit is in flight. */
uint64_t mesh_pairing_mutation_epoch(void);
void mesh_pairing_bump_mutation_epoch(void);
void mesh_pairing_mutation_begin(void);
void mesh_pairing_mutation_end(void);

#define MESH_PAIRING_ID_HEX 64
#define MESH_PAIRING_ENDPOINT_SIZE 71
#define MESH_PAIRING_CAP_STATUS_READ UINT64_C(1)
/* Confined interactive terminal (fbsh PTY worker) on the paired machine. */
#define MESH_PAIRING_CAP_TERMINAL_EXEC UINT64_C(2)
/* MESH_PAIRING_CAP_HOST_EXEC (UINT64_C(4)) is RESERVED for a future
 * capability-gated host-exec grant; it is deliberately not implemented and
 * stays outside the known set, so no accept path can record it. */
#define MESH_PAIRING_CAP_GUEST_CHAN (UINT64_C(8))
/* Slice 2A (z23 tunnel): owner opt-in for TCP port forwarding over the
 * paired Noise stream. */
#define MESH_PAIRING_CAP_TUNNEL UINT64_C(16)
/* Slice 2C (z23 drop): owner opt-in for verified private-object receipt
 * into the paired machine's private inbox. Its own bit, so a tunnel grant
 * never admits a drop and a drop grant never admits forwarding. */
#define MESH_PAIRING_CAP_PRIVATE_OBJECT (UINT64_C(32))
/* PCN Wave 3 (c23cc): owner opt-in for confined distributed C23 TU compilation
 * over the paired Noise stream. Separate from TERMINAL_EXEC (interactive shell)
 * and TUNNEL (port forwarding), so a compile grant never admits shell exec. */
#define MESH_PAIRING_CAP_COMPILE (UINT64_C(64))
/* Owner-key rows store STATUS_READ plus any subset of the owner opt-ins
 * (TUNNEL=16, PRIVATE_OBJECT=32, COMPILE=64), so valid owner masks are
 * 1, 17, 33, 49, 65, 81, 97 and 113; node.db CHECK constraints agree. */
#define MESH_PAIRING_CAP_OWNER_KNOWN \
    (MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL | \
     MESH_PAIRING_CAP_PRIVATE_OBJECT | MESH_PAIRING_CAP_COMPILE)
#define MESH_PAIRING_CAP_KNOWN \
    (MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TERMINAL_EXEC | \
     MESH_PAIRING_CAP_GUEST_CHAN | MESH_PAIRING_CAP_TUNNEL | \
     MESH_PAIRING_CAP_PRIVATE_OBJECT | MESH_PAIRING_CAP_COMPILE)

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
    char peer_endpoint[MESH_PAIRING_ENDPOINT_SIZE];
};

struct db_mesh_pair_invite {
    uint8_t invite_hash[32];
    uint8_t owner_pubkey[32];
    uint64_t capability_mask;
    int64_t created_at;
    int64_t expires_at;
};

/* Private projection. Ordinary pairing reads and callbacks never copy it.
 * The issuer's pairing ID is shared, since the two local row IDs differ. */
struct mesh_pairing_relay_credential {
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    uint64_t generation;
    uint8_t secret[32];
};

/* 1 when a unique committed relay credential is live, 0 when absent/revoked/
 * expired, or -1 when an open transaction prevents a committed read. */
int db_mesh_pairing_relay_load_committed(struct node_db *ndb,
    const uint8_t peer[32], int64_t now, struct db_mesh_pairing *row,
    struct mesh_pairing_relay_credential *credential);
bool db_mesh_pairing_relay_load(struct node_db *ndb, const uint8_t peer[32],
    int64_t now, struct db_mesh_pairing *row,
    struct mesh_pairing_relay_credential *credential);
bool db_mesh_pairing_relay_install(struct node_db *ndb,
    struct db_mesh_pairing *row, const struct mesh_pairing_relay_credential *credential);

bool db_mesh_pair_invite_insert(struct node_db *ndb,
                                const struct db_mesh_pair_invite *invite);
/* Fill peer_master_pubkey and capability_mask from the invite and save the
 * pairing in the same transaction that consumes it. */
bool db_mesh_pair_invite_accept(struct node_db *ndb,
                                const uint8_t invite_hash[32],
                                struct db_mesh_pairing *row, bool renew,
                                struct mesh_pairing_relay_credential *credential);

struct db_mesh_pairing_counts {
    int64_t total;
    int64_t active;
    int64_t expired;
    int64_t revoked;
};

struct ar_callbacks *db_mesh_pairing_callbacks(void);
/* Decode a SELECT whose first columns are the pairing record in schema order. */
bool db_mesh_pairing_read_row(struct db_mesh_pairing *out, sqlite3_stmt *st);

/* Stable local key for one network/master/static-key tuple. No mutable policy
 * or time field participates in this identity. */
bool mesh_pairing_id_derive(
    const uint8_t network_genesis[32], const uint8_t peer_master_pubkey[32],
    const uint8_t peer_noise_pubkey[32],
    char out[MESH_PAIRING_ID_HEX + 1]);

struct net_service;
bool mesh_pairing_endpoint_parse(const char *text, struct net_service *endpoint,
                                 char canonical[MESH_PAIRING_ENDPOINT_SIZE]);
bool mesh_pairing_owner_mask_valid(uint64_t mask);

bool db_mesh_pairing_validate(const struct db_mesh_pairing *row,
                              struct ar_errors *errors);

/* Insert-only: a prior record cannot be widened or resurrected through save;
 * renewal can extend the window or refresh an authenticated endpoint. */
bool db_mesh_pairing_insert(struct node_db *ndb,
                            const struct db_mesh_pairing *row);
bool db_mesh_pairing_find(struct node_db *ndb, const char *pairing_id,
                          struct db_mesh_pairing *out);
/* Require a unique live authority for protocols that name a pairing row. */
/* Cache revision advances on committed pairing writes. */
struct net_pairing_state *db_mesh_pairing_bandwidth_state(void);
/* One process-wide observer. Called synchronously after a pairing commits,
 * with model-owned SQLite and bandwidth locks released. NULL unregisters it. */
void mesh_pairing_register_change_hook(
    void (*hook)(struct node_db *, const struct db_mesh_pairing *));
/* Positive expiry for a unique committed live pairing, 0 for no authority,
 * or -1 when an open transaction prevents a committed read. */
int64_t db_mesh_pairing_committed_noise_expiry(struct node_db *ndb,
                                               const uint8_t key[32], int64_t now);
bool db_mesh_pairing_find_live_noise(struct node_db *ndb, const uint8_t key[32],
                                     int64_t now, struct db_mesh_pairing *out);
/* Establish the committed reader before exposing a writable node_db. */
void db_mesh_pairing_bind_reader(struct node_db *ndb);

/* Fresh lookup through the bound committed reader. Caller holds the primary
 * connection mutex, which serializes access to the dedicated reader. */
bool db_mesh_pairing_find_live_noise_committed(struct node_db *ndb,
    const uint8_t key[32], int64_t now, struct db_mesh_pairing *out);
bool db_mesh_pairing_noise_allows(struct node_db *ndb, const uint8_t key[32],
                                  int64_t now, uint64_t capability);
/* Return the next live endpoint in pairing-id order. */
bool db_mesh_pairing_next_endpoint(struct node_db *ndb, const char *after,
                                    int64_t now, struct db_mesh_pairing *out);
/* Moves only expires_at, and only later, on an unrevoked row. False when the
 * row is missing, revoked, or expires_at does not exceed the stored value. */
bool db_mesh_pairing_extend(struct node_db *ndb, const char *pairing_id,
                            int64_t expires_at);
/* Compare-and-save a live row after reauthentication. An empty endpoint
 * preserves the stored route. Expiry can only move later. */
bool db_mesh_pairing_renew(struct node_db *ndb, const struct db_mesh_pairing *before,
                           int64_t expires_at, const char *endpoint,
                           struct db_mesh_pairing *out);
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
/* Same checked read and ordering. Only live pairings with all requested
 * capabilities consume a slot in the bounded result. */
int db_mesh_pairing_list_live_checked(struct node_db *ndb, struct db_mesh_pairing *out,
                                      size_t max, uint64_t capability, int64_t now);
bool db_mesh_pairing_count_states(struct node_db *ndb, int64_t now,
                                  struct db_mesh_pairing_counts *out);

/* Idempotent sticky revocation. The first transition increments the durable
 * generation; later calls preserve the original timestamp and generation. */
bool db_mesh_pairing_revoke(struct node_db *ndb, const char *pairing_id,
                            int64_t revoked_at);
bool db_mesh_pairing_delete(struct node_db *ndb, const char *pairing_id);

bool mesh_pairing_allows(const struct db_mesh_pairing *row,
                         uint64_t required_capability, int64_t now);

#endif /* ZCL_MODELS_MESH_PAIRING_H */
