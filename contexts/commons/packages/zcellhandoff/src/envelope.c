/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zch_internal.h"

#include <string.h>

enum { CHECK_BYTES = 4, SEQUENCE_OFFSET = 4, HEADER_BYTES = 76,
       MEMBER_BYTES = 40, LOCK_BYTES = 40, MAX_SNAPSHOT_MEMBER_BYTES = 33,
       SNAPSHOT_OVERHEAD = 20, VERSION = 0x0148435a };

static_assert(ZCH_MAX_ENVELOPE >= HEADER_BYTES + CHECK_BYTES + SNAPSHOT_OVERHEAD +
              (MEMBER_BYTES + MAX_SNAPSHOT_MEMBER_BYTES) * ZCH_MAX_MEMBERS +
              LOCK_BYTES * ZCH_MAX_INTERACTIONS);

static uint8_t *put(uint8_t *out, uint64_t value, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i, value >>= 8)
        out[i] = (uint8_t)value;
    return out + bytes;
}

static uint64_t get(const uint8_t *in, unsigned bytes)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < bytes; ++i)
        value |= (uint64_t)in[i] << (8 * i);
    return value;
}

static uint8_t *put_member(uint8_t *out, const zch_member *member)
{
    out = put(out, member->authority.entity_id, 8);
    out = put(out, member->authority.auth_epoch, 8);
    out = put(out, member->authority.value, 8);
    out = put(out, member->player_id, 8);
    out = put(out, member->role, 4);
    return put(out, member->seat, 4);
}

static uint8_t *put_lock(uint8_t *out, const zch_interaction *lock)
{
    out = put(out, lock->lock, 8);
    out = put(out, lock->actor_id, 8);
    out = put(out, lock->subject_id, 8);
    out = put(out, lock->elapsed_ticks, 8);
    return put(out, lock->duration_ticks, 8);
}

bool zch_pack_offer(zch_island *island, const zch_region *target,
                    uint64_t sequence, uint64_t now, uint64_t deadline,
                    uint64_t commit)
{
    zch_envelope *envelope = &island->scratch.envelope;
    memset(envelope, 0, sizeof *envelope);
    uint8_t *out = put(envelope->bytes, VERSION, 4);
    out = put(out, sequence, 8);
    out = put(out, island->source->id, 8);
    out = put(out, island->source->peer, 8);
    out = put(out, target->id, 8);
    out = put(out, target->peer, 8);
    out = put(out, now, 8);
    out = put(out, deadline, 8);
    out = put(out, commit, 8);
    out = put(out, island->member_count, 4);
    out = put(out, island->interaction_count, 4);
    zrep_state *states = island->scratch.motion;
    for (size_t i = 0; i < island->member_count; ++i) {
        out = put_member(out, island->members + i);
        states[i] = island->members[i].motion;
    }
    for (size_t i = 0; i < island->interaction_count; ++i)
        out = put_lock(out, island->interactions + i);

    zrep_context context = { .count = island->member_count, .config = island->config.replication };
    size_t prefix = (size_t)(out - envelope->bytes);
    size_t packed = zrep_delta_encode(context, states, (uint32_t)commit, out,
                                      sizeof envelope->bytes - prefix - CHECK_BYTES);
    if (!packed)
        return false;
    size_t payload = prefix + packed;
    put(envelope->bytes + payload, zrep_digest(envelope->bytes, payload), CHECK_BYTES);
    envelope->size = payload + CHECK_BYTES;
    return true;
}

static bool valid_checksum(const zch_envelope *envelope)
{
    if (envelope->size < SEQUENCE_OFFSET + 8 + CHECK_BYTES ||
        envelope->size > sizeof envelope->bytes || get(envelope->bytes, 4) != VERSION)
        return false;
    size_t payload = envelope->size - CHECK_BYTES;
    return get(envelope->bytes + payload, CHECK_BYTES) == zrep_digest(envelope->bytes, payload);
}

enum zcontract_err zch_check_offer(zch_island *island, const zch_envelope *envelope)
{
    if (!valid_checksum(envelope))
        return ZCONTRACT_CORRUPT;
    if (get(envelope->bytes + SEQUENCE_OFFSET, 8) != island->sequence)
        return ZCONTRACT_STALE_HANDLE;
    if (!zch_pack_offer(island, island->target, island->sequence, island->offer_tick,
                        island->ack_deadline, island->commit_tick))
        return ZCONTRACT_CORRUPT;
    const zch_envelope *expected = &island->scratch.envelope;
    if (expected->size != envelope->size || memcmp(expected->bytes, envelope->bytes, expected->size))
        return ZCONTRACT_CORRUPT;

    uint32_t decoded_tick;
    size_t prefix = HEADER_BYTES + island->member_count * MEMBER_BYTES +
                    island->interaction_count * LOCK_BYTES;
    size_t size = envelope->size - prefix - CHECK_BYTES;
    zrep_context context = { .count = island->member_count, .config = island->config.replication };
    if (!zrep_delta_decode(context, envelope->bytes + prefix, size,
                          island->scratch.motion, &decoded_tick) ||
        decoded_tick != (uint32_t)island->commit_tick)
        return ZCONTRACT_CORRUPT;
    return ZCONTRACT_OK;
}
