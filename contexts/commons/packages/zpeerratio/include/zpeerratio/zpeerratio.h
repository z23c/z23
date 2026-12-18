/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Reciprocal bandwidth ratio ledger, tit-for-tat unchoker, token-bucket
 * egress limit and storage quota. No heap; all storage is caller-owned.
 *
 * Direction is always the peer's: "upload" is what the peer uploaded to us
 * (verified bytes only), "download" is what the peer downloaded from us.
 * ratio_milli = uploaded * 1000 / downloaded.
 *
 * Errors: a false return zeroes every output. A failed init zeroes the
 * object; any other rejected call leaves it unchanged. Not thread-safe. */
#ifndef ZPEERRATIO_H
#define ZPEERRATIO_H

#include <stdbool.h>
#include <stdint.h>

#define ZPR_MAX_PEERS 256u
#define ZPR_MAX_OBJECTS 64u
#define ZPR_ID_BYTES 32u

enum zpr_slot {
    ZPR_SLOT_CHOKED = 0,
    ZPR_SLOT_RECIPROCAL = 1,
    ZPR_SLOT_OPTIMISTIC = 2
};

struct zpr_config {
    uint64_t global_bps_cap;  /* egress bytes per round, all peers; > 0 */
    uint64_t peer_bps_cap;    /* egress bytes per round, one peer; > 0 */
    uint64_t grace_bytes;     /* free bootstrap download; > 0 */
    uint32_t min_ratio_milli; /* below this after grace: choked */
    uint32_t unchoke_slots;   /* reciprocal slots, 1..ZPR_MAX_PEERS */
};

struct zpr_peer {
    uint8_t id[ZPR_ID_BYTES];
    uint64_t uploaded;
    uint64_t downloaded;
    uint64_t recent_uploaded; /* since the last scheduling round */
    uint64_t budget;          /* bytes still admissible this round */
    uint64_t cooldown_until;  /* first round the peer is eligible again */
    uint64_t added_seq;
    uint32_t faults;
    enum zpr_slot slot;
    bool cooldown_overflow; /* no representable round ends this cooldown */
};

/* Caller-owned and large: about 24 KiB on a 64-bit target with all
 * ZPR_MAX_PEERS entries. Give it static or other long-lived storage, not a
 * stack frame. */
struct zpr_ledger {
    struct zpr_config cfg;
    uint64_t round;
    uint64_t tokens; /* global bucket, refilled (never accumulated) */
    uint64_t next_seq;
    uint32_t peer_count;
    uint32_t next_optimistic;
    struct zpr_peer peers[ZPR_MAX_PEERS];
};

struct zpr_round {
    uint32_t reciprocal;
    uint32_t optimistic; /* 0 or 1 */
};

struct zpr_object {
    uint8_t root[ZPR_ID_BYTES];
    uint64_t bytes;
    uint64_t last_touch_tick;
    uint32_t rarity_score; /* higher is rarer, kept longer on a tick tie */
    bool pinned;
};

struct zpr_store {
    uint64_t quota_bytes;
    uint64_t used_bytes;
    uint64_t pinned_bytes;
    uint32_t count;
    struct zpr_object objects[ZPR_MAX_OBJECTS];
};

/* Roots dropped by a call; the caller deletes their data. */
struct zpr_evicted {
    uint32_t count;
    uint8_t roots[ZPR_MAX_OBJECTS][ZPR_ID_BYTES];
};

bool zpr_init(struct zpr_ledger *l, const struct zpr_config *cfg);
/* Registers a peer (idempotent). A full table reclaims the oldest choked
 * peer with no history; if there is none the call fails. */
bool zpr_add_peer(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES]);
/* Both record calls register unknown peers and reject zero or overflow. */
bool zpr_record_upload(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                       uint64_t bytes);
/* Only for bytes sent outside zpr_admit_request (e.g. restored history);
 * admitted bytes are already charged. */
bool zpr_record_download(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                         uint64_t bytes);
/* Corrupt, oversized or flooded chunk: chokes now, halves the reported ratio
 * and doubles the cooldown (2, 4, 8 ... rounds, at most 65536). */
bool zpr_record_fault(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES]);
/* Capped at UINT32_MAX; uploaded with nothing downloaded is UINT32_MAX. */
bool zpr_peer_ratio_milli(const struct zpr_ledger *l,
                          const uint8_t id[ZPR_ID_BYTES], uint32_t *out);
bool zpr_peer_slot(const struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                   enum zpr_slot *out);
/* Starts a round: assigns slots and splits the global cap into per-peer
 * budgets whose sum never exceeds it. Optimistic grants stop at grace. */
bool zpr_schedule_round(struct zpr_ledger *l, struct zpr_round *out);
/* Grants at most `bytes` and charges them as downloaded. False (grant 0) for
 * unknown, choked or exhausted peers. */
bool zpr_admit_request(struct zpr_ledger *l, const uint8_t id[ZPR_ID_BYTES],
                       uint64_t bytes, uint64_t *granted);

bool zpr_store_init(struct zpr_store *s, uint64_t quota_bytes);
/* Stores an unpinned object, evicting as needed. A known root with the same
 * size is only touched; with another size it is rejected. */
bool zpr_store_admit(struct zpr_store *s, const uint8_t root[ZPR_ID_BYTES],
                     uint64_t bytes, uint32_t rarity_score, uint64_t tick,
                     struct zpr_evicted *evicted);
bool zpr_store_pin(struct zpr_store *s, const uint8_t root[ZPR_ID_BYTES],
                   bool pinned);
/* Evicts unpinned objects (oldest, then least rare) until `need_bytes` are
 * free. Evicts nothing and fails if pinned bytes leave too little room. */
bool zpr_store_evict_lru(struct zpr_store *s, uint64_t need_bytes,
                         struct zpr_evicted *evicted);

#endif
