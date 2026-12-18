/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess_internal.h"

static size_t find_lease(const struct znetsess_authority *authority,
                         uint64_t entity_id, uint64_t region_id)
{
    for (size_t i = 0; i < authority->count; ++i) {
        const struct znetsess_lease_token *token = &authority->leases[i].token;
        if (token->entity_id == entity_id && token->region_id == region_id)
            return i;
    }
    return authority->count;
}

static bool lease_shape_ok(const struct znetsess_lease *lease)
{
    const struct znetsess_lease_token *token = &lease->token;
    if (!token->entity_id || !token->region_id || !lease->state.id)
        return false;
    if (lease->state.id != token->entity_id ||
        lease->state.region_id != token->region_id)
        return false;
    if (lease->occupied && (!token->owner_id || !token->generation ||
                            !lease->expires_tick))
        return false;
    return zns_entity_ok(&lease->state);
}

bool zns_authority_ok(const struct znetsess_authority *authority)
{
    if (!authority || !authority->leases || !authority->capacity ||
        authority->capacity > ZNETSESS_MAX_ENTITIES ||
        authority->count > authority->capacity)
        return false;
    for (size_t i = 0; i < authority->count; ++i) {
        if (!lease_shape_ok(&authority->leases[i]))
            return false;
        if (find_lease(authority, authority->leases[i].token.entity_id,
                       authority->leases[i].token.region_id) != i)
            return false;
    }
    return true;
}

bool znetsess_authority_init(struct znetsess_authority *authority,
                             struct znetsess_lease *leases, size_t capacity)
{
    size_t bytes;
    if (!authority || capacity > ZNETSESS_MAX_ENTITIES ||
        !zns_storage_size(leases, capacity, sizeof *leases, &bytes) ||
        zns_overlap(authority, sizeof *authority, leases, bytes))
        return false;
    *authority = (struct znetsess_authority){
        .leases = leases, .capacity = capacity
    };
    return true;
}

static bool expiration(uint64_t now, uint64_t duration, uint64_t *expires)
{
    if (!duration || now > UINT64_MAX - duration)
        return false;
    *expires = now + duration;
    return true;
}

static bool token_ids_ok(const struct znetsess_lease_token *token)
{
    return token && token->entity_id && token->region_id && token->owner_id &&
           token->generation;
}

static size_t find_token(struct znetsess_authority *authority,
                         const struct znetsess_lease_token *token,
                         uint64_t now)
{
    size_t slot;
    if (!token_ids_ok(token) || now < authority->now_tick)
        return authority->count;
    slot = find_lease(authority, token->entity_id, token->region_id);
    if (slot == authority->count)
        return slot;
    const struct znetsess_lease *lease = &authority->leases[slot];
    if (!lease->occupied || lease->token.owner_id != token->owner_id ||
        lease->token.generation != token->generation ||
        now >= lease->expires_tick)
        return authority->count;
    return slot;
}

bool znetsess_lease_acquire(struct znetsess_authority *authority,
                            uint64_t entity_id, uint64_t region_id,
                            uint64_t owner_id, uint64_t now_tick,
                            uint64_t duration_ticks,
                            struct znetsess_lease_token *token)
{
    size_t slot;
    uint64_t generation = 1, expires;
    struct znetsess_lease next = {0};
    if (!zns_authority_ok(authority) || !entity_id || !region_id || !owner_id ||
        !token || now_tick < authority->now_tick ||
        !expiration(now_tick, duration_ticks, &expires))
        return false;
    slot = find_lease(authority, entity_id, region_id);
    if (slot == authority->count && authority->count == authority->capacity)
        return false;
    if (slot < authority->count) {
        const struct znetsess_lease *old = &authority->leases[slot];
        if ((old->occupied && now_tick < old->expires_tick) ||
            old->token.generation == UINT64_MAX)
            return false;
        generation = old->token.generation + 1;
    }
    next.token = (struct znetsess_lease_token){
        entity_id, region_id, owner_id, generation
    };
    next.expires_tick = expires;
    next.state = (struct znetsess_entity){.id = entity_id, .region_id = region_id};
    next.occupied = true;
    authority->leases[slot] = next;
    if (slot == authority->count)
        ++authority->count;
    authority->now_tick = now_tick;
    *token = next.token;
    return true;
}

bool znetsess_lease_handoff(struct znetsess_authority *authority,
                            const struct znetsess_lease_token *current,
                            uint64_t new_owner_id, uint64_t now_tick,
                            uint64_t duration_ticks,
                            struct znetsess_lease_token *token)
{
    struct znetsess_lease next;
    struct znetsess_lease_token requested;
    size_t slot;
    uint64_t expires;
    if (!zns_authority_ok(authority) || !current || !new_owner_id || !token)
        return false;
    requested = *current;
    slot = find_token(authority, &requested, now_tick);
    if (slot == authority->count ||
        authority->leases[slot].token.generation == UINT64_MAX ||
        !expiration(now_tick, duration_ticks, &expires))
        return false;
    next = authority->leases[slot];
    ++next.token.generation;
    next.token.owner_id = new_owner_id;
    next.expires_tick = expires;
    authority->leases[slot] = next;
    authority->now_tick = now_tick;
    *token = next.token;
    return true;
}

bool znetsess_lease_write(struct znetsess_authority *authority,
                          const struct znetsess_lease_token *token,
                          uint64_t now_tick,
                          const struct znetsess_entity *state)
{
    struct znetsess_lease_token requested;
    struct znetsess_entity next;
    size_t slot;
    if (!zns_authority_ok(authority) || !token || !zns_entity_ok(state))
        return false;
    requested = *token;
    next = *state;
    slot = find_token(authority, &requested, now_tick);
    if (slot == authority->count || next.id != requested.entity_id ||
        next.region_id != requested.region_id)
        return false;
    authority->leases[slot].state = next;
    authority->now_tick = now_tick;
    return true;
}

bool znetsess_lease_revoke(struct znetsess_authority *authority,
                           const struct znetsess_lease_token *token,
                           uint64_t now_tick)
{
    struct znetsess_lease_token requested;
    size_t slot;
    if (!zns_authority_ok(authority) || !token)
        return false;
    requested = *token;
    slot = find_token(authority, &requested, now_tick);
    if (slot == authority->count ||
        authority->leases[slot].token.generation == UINT64_MAX)
        return false;
    ++authority->leases[slot].token.generation;
    authority->leases[slot].token.owner_id = 0;
    authority->leases[slot].occupied = false;
    authority->leases[slot].expires_tick = 0;
    authority->now_tick = now_tick;
    return true;
}

bool znetsess_lease_read(const struct znetsess_authority *authority,
                         uint64_t entity_id, uint64_t region_id,
                         struct znetsess_lease *lease)
{
    size_t slot;
    if (!zns_authority_ok(authority) || !lease)
        return false;
    slot = find_lease(authority, entity_id, region_id);
    if (slot == authority->count)
        return false;
    *lease = authority->leases[slot];
    return true;
}
