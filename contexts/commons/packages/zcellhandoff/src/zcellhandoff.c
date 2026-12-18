/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zch_internal.h"

static void publish(zch_island *island, const znw_entity *staged)
{
    for (size_t i = 0; i < island->member_count; ++i)
        island->members[i].authority = staged[i];
}

static bool stage_offers(const zch_island *island, const zch_region *target,
                         uint32_t penetration, znw_entity *staged)
{
    for (size_t i = 0; i < island->member_count; ++i) {
        staged[i] = island->members[i].authority;
        if (staged[i].region_id != island->source->id ||
            znw_offer(staged + i, island->source->peer, staged[i].auth_epoch,
                      target->peer, target->id, penetration) != ZNW_OK)
            return false;
    }
    return true;
}

enum zcontract_err zch_begin_offer(zch_island *island, zch_region *target,
                                   uint64_t now, uint64_t ack_deadline,
                                   uint64_t commit_tick, zch_envelope *envelope)
{
    if (!island || !target || !envelope || now >= ack_deadline || ack_deadline > commit_tick)
        return ZCONTRACT_INVALID_ARG;
    if (!island->source || island->phase != ZCH_IDLE)
        return ZCONTRACT_DENIED;
    if (island->sequence == UINT64_MAX)
        return ZCONTRACT_OVERFLOW;
    uint32_t penetration;
    if (!zch_border_crossed(island, target, &penetration) || !zch_sessions_present(island))
        return ZCONTRACT_DENIED;

    znw_entity *staged = island->scratch.authorities;
    if (!stage_offers(island, target, penetration, staged))
        return ZCONTRACT_DENIED;
    if (!zch_pack_offer(island, target, island->sequence + 1, now, ack_deadline, commit_tick))
        return ZCONTRACT_OUT_OF_RANGE;

    publish(island, staged);
    island->phase = ZCH_OFFERED;
    island->target = target;
    ++island->sequence;
    island->offer_tick = now;
    island->ack_deadline = ack_deadline;
    island->commit_tick = commit_tick;
    for (size_t i = 0; i < island->member_count; ++i)
        island->offered_epochs[i] = staged[i].auth_epoch;
    *envelope = island->scratch.envelope;
    return ZCONTRACT_OK;
}

static bool stage_acks(const zch_island *island, znw_entity *staged)
{
    for (size_t i = 0; i < island->member_count; ++i) {
        staged[i] = island->members[i].authority;
        if (znw_ack(staged + i, island->target->peer, island->target->id, island->offered_epochs[i]))
            return false;
    }
    return true;
}

enum zcontract_err zch_receive_offer(zch_island *island, zch_region *target,
                                     uint64_t now, const zch_envelope *envelope)
{
    if (!island || !target || !envelope)
        return ZCONTRACT_INVALID_ARG;
    if (island->phase != ZCH_OFFERED || island->target != target ||
        now < island->offer_tick || now >= island->ack_deadline)
        return ZCONTRACT_DENIED;
    enum zcontract_err status = zch_check_offer(island, envelope);
    if (status != ZCONTRACT_OK)
        return status;
    if (!zch_slots_available(target, island->member_count))
        return ZCONTRACT_CAPACITY;
    if (!zch_sessions_present(island))
        return ZCONTRACT_DENIED;

    znw_entity *staged = island->scratch.authorities;
    if (!stage_acks(island, staged))
        return ZCONTRACT_STALE_HANDLE;
    target->reserved += island->member_count;
    publish(island, staged);
    island->phase = ZCH_ACKED;
    return ZCONTRACT_OK;
}

static bool stage_commits(const zch_island *island, znw_entity *staged)
{
    for (size_t i = 0; i < island->member_count; ++i) {
        staged[i] = island->members[i].authority;
        if (staged[i].region_id != island->source->id ||
            staged[i].next_region != island->target->id ||
            staged[i].next_peer != island->target->peer ||
            znw_commit(staged + i, island->source->peer, island->offered_epochs[i]))
            return false;
    }
    return true;
}

static void finish(zch_island *island)
{
    island->target = NULL;
    island->phase = ZCH_IDLE;
    island->offer_tick = island->ack_deadline = island->commit_tick = 0;
}

enum zcontract_err zch_commit_handoff(zch_island *island, uint64_t now)
{
    if (!island)
        return ZCONTRACT_INVALID_ARG;
    if (island->phase != ZCH_ACKED || now != island->commit_tick || !zch_sessions_present(island))
        return ZCONTRACT_DENIED;
    zch_region *target = island->target;
    size_t count = island->member_count;
    if (target->reserved < count || island->source->occupied < count ||
        !zch_slots_available(target, 0))
        return ZCONTRACT_CAPACITY;

    znw_entity *staged = island->scratch.authorities;
    if (!stage_commits(island, staged))
        return ZCONTRACT_STALE_HANDLE;
    publish(island, staged);
    island->source->occupied -= count;
    target->occupied += count;
    target->reserved -= count;
    island->source = target;
    finish(island);
    return ZCONTRACT_OK;
}

enum zcontract_err zch_abort_handoff(zch_island *island)
{
    if (!island)
        return ZCONTRACT_INVALID_ARG;
    if (island->phase == ZCH_IDLE)
        return ZCONTRACT_DENIED;
    if (island->phase == ZCH_ACKED) {
        if (island->target->reserved < island->member_count)
            return ZCONTRACT_CAPACITY;
        island->target->reserved -= island->member_count;
    }
    for (size_t i = 0; i < island->member_count; ++i) {
        znw_entity *entity = &island->members[i].authority;
        entity->handoff_state = ZNW_OWNED;
        entity->next_peer = entity->next_region = 0;
    }
    finish(island);
    return ZCONTRACT_OK;
}

bool zch_expire(zch_island *island, uint64_t now)
{
    if (!island)
        return false;
    bool timeout = island->phase == ZCH_OFFERED && now >= island->ack_deadline;
    bool missed_commit = island->phase == ZCH_ACKED && now > island->commit_tick;
    return (timeout || missed_commit) && zch_abort_handoff(island) == ZCONTRACT_OK;
}
