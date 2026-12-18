/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCELLHANDOFF_H
#define ZCELLHANDOFF_H

#include <zcell/zcell.h>
#include <zcontract/zcontract.h>
#include <znetworld/znetworld.h>
#include <zreplicate/zreplicate.h>
#include <zsession/zsession.h>

enum { ZCH_MAX_MEMBERS = 256, ZCH_MAX_INTERACTIONS = 32, ZCH_MAX_ENVELOPE = 20068 };
enum zch_role { ZCH_VEHICLE, ZCH_DRIVER, ZCH_PASSENGER, ZCH_CARGO };
enum zch_phase { ZCH_IDLE, ZCH_OFFERED, ZCH_ACKED };

typedef struct {
    znw_entity authority;
    zrep_state motion;
    uint64_t player_id; /* Drivers and passengers only. */
    enum zch_role role;
    uint32_t seat;      /* Zero for the driver and unused by other non-passengers. */
} zch_member;

typedef struct {
    zcontract_handle lock;
    uint64_t actor_id, subject_id, elapsed_ticks, duration_ticks;
} zch_interaction;

typedef struct {
    uint64_t id, peer;
    zcell_coord cell;
    size_t capacity, occupied, reserved; /* Entity slots, including other islands. */
} zch_region;

typedef struct {
    zcell_config grid;
    zrep_config replication;
    double border_margin_m;
} zch_config;

typedef struct {
    uint8_t bytes[ZCH_MAX_ENVELOPE];
    size_t size;
} zch_envelope;

/* One live authority record per island. Serialize access with the region tick
 * dispatcher, including access to region counters and session slots. Use
 * caller-owned storage for the island and envelopes outside the call stack. */
typedef struct {
    zch_member members[ZCH_MAX_MEMBERS];
    zch_interaction interactions[ZCH_MAX_INTERACTIONS];
    size_t member_count, interaction_count;
    zch_config config;
    const struct zsession_lobby *sessions;
    zch_region *source, *target;
    enum zch_phase phase;
    uint64_t sequence, offer_tick, ack_deadline, commit_tick;
    uint64_t offered_epochs[ZCH_MAX_MEMBERS];
    /* Internal staging storage. Its contents can change on a failed call. */
    struct {
        znw_entity authorities[ZCH_MAX_MEMBERS];
        zrep_state motion[ZCH_MAX_MEMBERS];
        zch_envelope envelope;
    } scratch;
} zch_island;

/* Members start with the vehicle, then its driver. Following members are
 * passengers or cargo attached to that vehicle. Init accounts for their slots. */
enum zcontract_err zch_init(zch_island *island, zch_region *source,
                            const zch_config *config, const struct zsession_lobby *sessions,
                            const zch_member *members, size_t member_count,
                            const zch_interaction *interactions, size_t interaction_count);
/* Check the border and member margins. Begin also validates transaction state. */
bool zch_can_offer(const zch_island *island, const zch_region *target);
bool zch_is_authority(const zch_island *island, uint64_t entity_id,
                      uint64_t region, uint64_t peer, uint64_t epoch);

/* Begin snapshots and freezes the island. ACK is due before ack_deadline;
 * commit_tick is the only activation tick. Rejection leaves the offer abortable.
 * Both envelope arguments must refer to storage disjoint from the island. */
enum zcontract_err zch_begin_offer(zch_island *island, zch_region *target,
                                   uint64_t now, uint64_t ack_deadline,
                                   uint64_t commit_tick, zch_envelope *envelope);
enum zcontract_err zch_receive_offer(zch_island *island, zch_region *target,
                                     uint64_t now, const zch_envelope *envelope);
enum zcontract_err zch_commit_handoff(zch_island *island, uint64_t now);
enum zcontract_err zch_abort_handoff(zch_island *island);
bool zch_expire(zch_island *island, uint64_t now);

#endif
