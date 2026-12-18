/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zch_internal.h"

#include <math.h>
#include <string.h>

static bool valid_range(zrep_range range)
{
    return isfinite(range.limit) && range.limit > 0 && range.bits >= 1 && range.bits <= 30;
}

static bool valid_config(const zch_config *config)
{
    return config && zcell_config_check(&config->grid) == ZCELL_OK &&
           valid_range(config->replication.position) && valid_range(config->replication.velocity) &&
           isfinite(config->border_margin_m) && config->border_margin_m >= 0 &&
           config->border_margin_m < config->grid.cell_size;
}

bool zch_slots_available(const zch_region *region, size_t count)
{
    if (region->occupied > region->capacity)
        return false;
    size_t unoccupied = region->capacity - region->occupied;
    return region->reserved <= unoccupied && count <= unoccupied - region->reserved;
}

static const zch_member *find(const zch_member *members, size_t count, uint64_t id)
{
    for (size_t i = 0; i < count; ++i)
        if (members[i].authority.entity_id == id)
            return members + i;
    return NULL;
}

static bool player_present(const struct zsession_lobby *sessions, uint64_t id)
{
    for (size_t i = 0; i < sessions->capacity; ++i)
        if (sessions->slots[i].player_id == id)
            return true;
    return false;
}

static bool valid_roster(const struct zsession_lobby *sessions,
                         const zch_member *members, size_t count)
{
    if (!sessions || sessions->capacity > ZSESSION_MAX_PLAYERS || sessions->state == ZSESSION_CLOSED)
        return false;
    for (size_t i = 0; i < count; ++i) {
        uint64_t id = members[i].player_id;
        if (id && !player_present(sessions, id))
            return false;
    }
    return true;
}

static bool valid_role(const zch_member *member, size_t index)
{
    switch (member->role) {
    case ZCH_VEHICLE: return index == 0 && !member->player_id && !member->seat;
    case ZCH_DRIVER: return index == 1 && member->player_id && !member->seat;
    case ZCH_PASSENGER: return index > 1 && member->player_id && member->seat;
    case ZCH_CARGO: return index > 1 && !member->player_id && !member->seat;
    }
    return false;
}

static bool owned(const znw_entity *authority, const zch_region *source)
{
    return authority->entity_id && authority->auth_epoch && authority->margin &&
           authority->owner_peer_id == source->peer && authority->region_id == source->id &&
           authority->handoff_state == ZNW_OWNED && !authority->next_peer && !authority->next_region;
}

static bool overlaps(const zch_member *a, const zch_member *b)
{
    return a->authority.entity_id == b->authority.entity_id ||
           (a->player_id && a->player_id == b->player_id) ||
           (a->seat && a->seat == b->seat);
}

static bool valid_members(const zch_region *source, const zch_member *members, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!owned(&members[i].authority, source) || !valid_role(members + i, i))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (overlaps(members + i, members + j))
                return false;
    }
    return true;
}

static bool valid_interaction(const zch_interaction *lock, const zch_member *members, size_t count)
{
    return zcontract_handle_is_valid(lock->lock) &&
           lock->duration_ticks && lock->elapsed_ticks <= lock->duration_ticks &&
           find(members, count, lock->actor_id) && find(members, count, lock->subject_id);
}

static bool valid_interactions(const zch_interaction *locks, size_t count,
                               const zch_member *members, size_t member_count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!valid_interaction(locks + i, members, member_count))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (locks[i].lock == locks[j].lock)
                return false;
    }
    return true;
}

bool zch_sessions_present(const zch_island *island)
{
    return valid_roster(island->sessions, island->members, island->member_count);
}

static bool valid_counts(size_t members, size_t interactions)
{
    return members >= 2 && members <= ZCH_MAX_MEMBERS &&
           interactions <= ZCH_MAX_INTERACTIONS;
}

enum zcontract_err zch_init(zch_island *island, zch_region *source,
                            const zch_config *config, const struct zsession_lobby *sessions,
                            const zch_member *members, size_t member_count,
                            const zch_interaction *interactions, size_t interaction_count)
{
    if (!island || !source || !source->id || !source->peer || !valid_config(config))
        return ZCONTRACT_INVALID_ARG;
    if (!members || !valid_counts(member_count, interaction_count) ||
        (interaction_count && !interactions))
        return ZCONTRACT_INVALID_ARG;
    if (!valid_members(source, members, member_count) ||
        !valid_interactions(interactions, interaction_count, members, member_count) ||
        !valid_roster(sessions, members, member_count))
        return ZCONTRACT_INVALID_ARG;
    if (!zch_slots_available(source, member_count))
        return ZCONTRACT_CAPACITY;

    memset(island, 0, sizeof *island);
    island->member_count = member_count;
    island->interaction_count = interaction_count;
    island->source = source;
    island->target = NULL;
    island->sessions = sessions;
    island->config = *config;
    memcpy(island->members, members, member_count * sizeof *members);
    if (interaction_count)
        memcpy(island->interactions, interactions, interaction_count * sizeof *interactions);
    source->occupied += member_count;
    return ZCONTRACT_OK;
}

bool zch_is_authority(const zch_island *island, uint64_t entity_id,
                      uint64_t region, uint64_t peer, uint64_t epoch)
{
    if (!island || !island->source || island->source->id != region || island->source->peer != peer)
        return false;
    const zch_member *member = find(island->members, island->member_count, entity_id);
    return member && member->authority.auth_epoch == epoch &&
           member->authority.region_id == region && member->authority.owner_peer_id == peer;
}
