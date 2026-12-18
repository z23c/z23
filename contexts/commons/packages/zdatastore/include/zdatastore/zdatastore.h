/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zdatastore: Distributed CAS-versioned game persistence.
 *
 * Three bounded, caller-owned, zero-heap services for game servers:
 *   1. CAS-versioned player/world KV store with monotonic version
 *      stamps, a schema-version field, and anti-duplication session
 *      lock leases with monotonic TTL expiry.
 *   2. An ordered leaderboard with deterministic ranking and stable
 *      tie-breaking by player ID.
 *   3. An ephemeral TTL memory ring for cross-server matchmaking and
 *      auction entries, indexed by FNV-1a-64 key digest.
 *
 * Serialize access to each object. Status functions return ZDS_OK (0) on
 * success and a nonzero zds_status on failure, and mutates nothing
 * unless every precondition holds.
 */
#ifndef ZDATASTORE_H
#define ZDATASTORE_H

#include <stdint.h>

/* Fixed capacities: all state lives in caller-provided objects. */
#define ZDS_KEY_MAX 32u        /* key bytes including the NUL */
#define ZDS_VALUE_MAX 96u      /* KV value bytes */
#define ZDS_STORE_MAX 24u      /* KV entries per store */
#define ZDS_LEASE_MAX 16u      /* session lock leases per store */
#define ZDS_OWNER_MAX 16u      /* owner id bytes including the NUL */
#define ZDS_PLAYER_MAX 16u     /* player id bytes including the NUL */
#define ZDS_BOARD_MAX 16u      /* leaderboard rows */
#define ZDS_MEM_MAX 16u        /* memory-ring slots */
#define ZDS_MEM_VALUE_MAX 64u  /* memory-ring value bytes */

/* Strict zero-on-failure status codes. */
typedef enum {
    ZDS_OK = 0,
    ZDS_ERR_ARGS = 1,   /* NULL pointer, empty key/owner, zero length/ttl */
    ZDS_ERR_BOUNDS = 2, /* value longer than caller buffer or store cap */
    ZDS_ERR_MISSING = 3, /* key not found (or lease already lapsed) */
    ZDS_ERR_CAS = 4,     /* expected version does not match current */
    ZDS_ERR_FULL = 5,   /* no free slot in store, lease table, or board */
    ZDS_ERR_LOCKED = 6, /* live session lease held by another owner */
    ZDS_ERR_TICK = 7    /* non-monotonic tick regression */
} zds_status;

/* Session lock lease: one live holder per key, monotonic TTL. */
typedef struct {
    char key[ZDS_KEY_MAX];
    char owner[ZDS_OWNER_MAX];
    uint64_t expires_tick; /* exclusive; lapsed when now >= this */
    uint8_t used;
} zds_lease;

/* CAS-versioned KV entry. */
typedef struct {
    char key[ZDS_KEY_MAX];
    uint8_t value[ZDS_VALUE_MAX];
    uint32_t len;
    uint64_t version;       /* creates start above all retired versions */
    uint32_t schema;        /* store schema stamped at write time */
    uint8_t used;
} zds_entry;

/* Bounded player/world KV store with session locks. */
typedef struct {
    zds_entry entries[ZDS_STORE_MAX];
    zds_lease leases[ZDS_LEASE_MAX];
    uint32_t schema_version; /* nonzero schema stamped onto every write */
    uint64_t now_tick;       /* monotonic logical clock for lease TTL */
    uint64_t retired_version; /* highest deleted stamp, initially zero */
} zds_store;

/* One ranked leaderboard row. */
typedef struct {
    char player[ZDS_PLAYER_MAX];
    long long score;
} zds_board_row;

/* Bounded ordered leaderboard. */
typedef struct {
    zds_board_row rows[ZDS_BOARD_MAX];
    uint32_t count;
} zds_board;

/* Ephemeral memory-ring slot with TTL expiry. */
typedef struct {
    char key[ZDS_KEY_MAX];
    uint8_t value[ZDS_MEM_VALUE_MAX];
    uint32_t len;
    uint64_t expires_tick; /* exclusive; lapsed when now >= this */
    uint8_t used;
} zds_mem_slot;

/* Bounded TTL ring for ephemeral cross-server entries. */
typedef struct {
    zds_mem_slot slots[ZDS_MEM_MAX];
    uint64_t now_tick; /* monotonic logical clock for TTL expiry */
} zds_mem;

/* --- CAS-versioned player/world KV store with session locks --- */

int zds_store_init(zds_store *store, uint32_t schema_version);
uint32_t zds_store_schema(const zds_store *store);
int zds_advance_tick(zds_store *store, uint64_t now_tick);
int zds_get(const zds_store *store, const char *key, uint8_t *out,
            uint32_t cap, uint32_t *out_len, uint64_t *out_version,
            uint32_t *out_schema);
int zds_put_cas(zds_store *store, const char *key, const void *value,
                uint32_t len, uint64_t expected_version, const char *owner);
int zds_delete_cas(zds_store *store, const char *key,
                   uint64_t expected_version, const char *owner);
int zds_acquire_lease(zds_store *store, const char *key, const char *owner,
                      uint64_t ttl_ticks);
int zds_release_lease(zds_store *store, const char *key, const char *owner);

/* --- Ordered leaderboard --- */

int zds_board_init(zds_board *board);
int zds_board_upsert(zds_board *board, const char *player, long long score);
int zds_board_top_k(const zds_board *board, int descending,
                    zds_board_row *out, uint32_t k, uint32_t *out_n);

/* --- Ephemeral TTL memory ring --- */

int zds_mem_init(zds_mem *ring);
int zds_mem_set(zds_mem *ring, const char *key, const void *value,
                uint32_t len, uint64_t now_tick, uint64_t ttl_ticks);
int zds_mem_get(const zds_mem *ring, const char *key, uint8_t *out,
                uint32_t cap, uint32_t *out_len, uint64_t now_tick);
int zds_mem_expire(zds_mem *ring, uint64_t now_tick, uint32_t *out_expired);

/* FNV-1a-64 digest over len bytes (NULL data digests as empty). */
uint64_t zds_fnv1a64(const void *data, uint32_t len);

#endif
