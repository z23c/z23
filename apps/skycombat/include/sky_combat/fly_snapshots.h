/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_SNAPSHOTS_H
#define SKY_COMBAT_FLY_SNAPSHOTS_H

#include "znetplay/znetplay.h"

enum {
    FLY_SNAPSHOT_MAX_ENTITIES = 128,
    /* The codec applies spawns before despawns, so a merge may hold both views. */
    FLY_SNAPSHOT_MERGE_ENTITIES = 2 * FLY_SNAPSHOT_MAX_ENTITIES,
    FLY_SNAPSHOT_MAX_FRAGMENTS = FLY_SNAPSHOT_MERGE_ENTITIES,
    FLY_SNAPSHOT_ENVELOPE_BYTES = 12,
    FLY_SNAPSHOT_PACKET_BYTES = ZNETPLAY_DEFAULT_MTU,
};

struct fly_snapshot_pose {
    uint32_t entity_id; /* Stable across ticks. Zero is reserved. */
    float position[3]; /* meters */
    float velocity[3]; /* meters per second */
    float yaw, pitch, roll; /* radians */
    uint32_t flags;
    uint16_t hp;
    uint8_t team;
};

/* Confirmed visual projection. Authoritative restore uses fly_checkpoint. */
struct fly_snapshot {
    struct znetplay_entity_state entities[FLY_SNAPSHOT_MAX_ENTITIES];
    size_t count;
    uint32_t tick;
};

struct fly_snapshot_ack {
    uint32_t epoch;
    uint32_t transfer_id;
};

struct fly_snapshot_tx {
    struct fly_snapshot baseline, target;
    size_t next_index;
    uint32_t epoch, transfer_id;
    uint16_t ordinal;
    bool has_baseline, full, sending, awaiting_ack;
};

struct fly_snapshot_rx {
    struct fly_snapshot visible;
    struct znetplay_entity_state scratch[2][FLY_SNAPSHOT_MERGE_ENTITIES];
    size_t scratch_count;
    uint32_t epoch, transfer_id, published_id, target_tick, next_index;
    uint16_t ordinal;
    bool full, collecting, needs_baseline;
};

enum fly_snapshot_receive {
    FLY_SNAPSHOT_IGNORED,
    FLY_SNAPSHOT_PENDING,
    FLY_SNAPSHOT_PUBLISHED,
    FLY_SNAPSHOT_NEED_BASELINE,
};

/* Convert in arbitrary input order. Reject duplicate IDs, nonfinite poses and
 * millimeter values outside int32 range. Leave out intact on failure. */
enum znetplay_status fly_snapshot_build(struct fly_snapshot *out, uint32_t tick,
    const struct fly_snapshot_pose *poses, size_t count);

/* Zero-initialize each endpoint with the admitted nonzero epoch. One writer
 * owns each endpoint. Start a new epoch before IDs wrap. Beginning a delta
 * requires an ACKed baseline and no outstanding transfer. Beginning a full
 * snapshot supersedes any outstanding transfer, including after a loss. */
enum znetplay_status fly_snapshot_begin(struct fly_snapshot_tx *tx,
    const struct fly_snapshot *target, bool full);

/* The owner supplies the current usable application payload on every call,
 * after GameLink and any directlink framing/PMTU costs. The encoder also
 * subtracts the Flyover envelope. A rejected send leaves the cursor intact
 * so the same ordinal can be encoded again against a smaller budget.
 * The callback consumes/copies bytes synchronously and does not reenter tx.
 * ZNETPLAY_ERR_NOT_FOUND means idle or callback refused; sending tells them
 * apart. Once a queued fragment is lost, recover with a new full transfer. */
enum znetplay_status fly_snapshot_send(struct fly_snapshot_tx *tx,
    size_t usable_payload, bool (*send)(void *, const uint8_t *, size_t), void *user);

/* Pass control messages only through the admitted paired-session owner. */
bool fly_snapshot_acknowledge(struct fly_snapshot_tx *tx, struct fly_snapshot_ack ack);

/* A gap or bad fragment requests a fresh full baseline and leaves the last
 * published view intact. Also call fly_snapshot_require_baseline on the
 * owner's receive timeout (including final-fragment or whole-transfer loss).
 * While recovering, only a newer full transfer can publish. */
enum fly_snapshot_receive fly_snapshot_receive(struct fly_snapshot_rx *rx,
    const uint8_t *packet, size_t len);
enum fly_snapshot_receive fly_snapshot_require_baseline(struct fly_snapshot_rx *rx);

/* NULL before first publication. Read only, valid until the next publication.
 * Optional ACK identifies the visible transfer, including when re-ACKing. */
const struct fly_snapshot *fly_snapshot_visible(const struct fly_snapshot_rx *rx,
    struct fly_snapshot_ack *ack);

#endif
