/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Fixed-storage accounting for mesh buffer grants and stage transfers. */
#include "services/mesh_buffer_budget.h"

#include <string.h>

#include "base/log_macros.h"

#define INVALID(...) ZCL_ERR(MESH_BUFFER_BUDGET_INVALID, __VA_ARGS__)
#define CAPACITY(...) ZCL_ERR(MESH_BUFFER_BUDGET_CAPACITY, __VA_ARGS__)

static bool budget_ready(const struct mesh_buffer_budget *budget)
{
    return budget && budget->self == budget;
}

struct zcl_result mesh_buffer_budget_init(
    struct mesh_buffer_budget *budget,
    const struct mesh_buffer_budget_config *config)
{
    if (!budget || budget->self || budget->generation == UINT64_MAX)
        return INVALID("buffer budget requires inactive storage");

    const struct mesh_buffer_budget_config defaults = {
        .bulk_limit_bytes = MESH_BUFFER_BUDGET_BULK_DEFAULT,
        .interactive_limit_bytes = MESH_BUFFER_BUDGET_INTERACTIVE_RESERVE,
    };
    if (!config)
        config = &defaults;

    zcl_mutex_init(&budget->lock);
    budget->stats = (struct mesh_buffer_budget_stats){
        .bulk_limit_bytes = config->bulk_limit_bytes,
        .interactive_limit_bytes = config->interactive_limit_bytes,
    };
    budget->generation++;
    budget->draining = false;
    budget->self = budget;
    return ZCL_OK;
}

void mesh_buffer_budget_destroy(struct mesh_buffer_budget *budget)
{
    if (!budget_ready(budget))
        return;

    if (budget->stats.active_leases)
        LOG_ERROR("mesh_buffer_budget",
                  "destroyed with %zu active leases (%zu bulk bytes, %zu interactive bytes)",
                  budget->stats.active_leases, budget->stats.bulk_reserved_bytes,
                  budget->stats.interactive_reserved_bytes);

    zcl_mutex_destroy(&budget->lock);
    budget->self = NULL;
    budget->stats = (struct mesh_buffer_budget_stats){0};
    memset(budget->bulk_peers, 0, sizeof(budget->bulk_peers));
    memset(budget->interactive_peers, 0, sizeof(budget->interactive_peers));
}

size_t mesh_buffer_budget_begin_drain(struct mesh_buffer_budget *budget)
{
    zcl_mutex_lock(&budget->lock);
    budget->draining = true;
    size_t active_leases = budget->stats.active_leases;
    zcl_mutex_unlock(&budget->lock);
    return active_leases;
}

static bool lease_empty(const struct mesh_buffer_lease *lease)
{
    return !lease->active && !lease->reserved_bytes && !lease->self && !lease->owner;
}

static bool class_valid(enum mesh_buffer_class class_id)
{
    return class_id == MESH_BUFFER_CLASS_BULK || class_id == MESH_BUFFER_CLASS_INTERACTIVE;
}

static bool tier_valid(enum mesh_buffer_class class_id, enum mesh_buffer_tier tier)
{
    return tier == MESH_BUFFER_TIER_UNPAIRED || tier == MESH_BUFFER_TIER_PAIRED ||
           (tier == MESH_BUFFER_TIER_SWARM && class_id == MESH_BUFFER_CLASS_BULK);
}

static size_t stream_limit(enum mesh_buffer_tier tier)
{
    if (tier == MESH_BUFFER_TIER_SWARM)
        return MESH_BUFFER_BUDGET_SWARM_PEER_MAX;
    return tier == MESH_BUFFER_TIER_PAIRED ? MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX
                                          : MESH_BUFFER_BUDGET_UNPAIRED_STREAM_MAX;
}

static struct mesh_buffer_budget_peer *class_peers(struct mesh_buffer_budget *budget,
                                                    enum mesh_buffer_class class_id)
{
    return class_id == MESH_BUFFER_CLASS_BULK ? budget->bulk_peers : budget->interactive_peers;
}

static bool lease_owned(struct mesh_buffer_budget *budget,
                        const struct mesh_buffer_lease *lease)
{
    if (!lease->active || lease->self != lease || lease->owner != budget ||
        lease->generation != budget->generation || !class_valid(lease->class_id) ||
        !tier_valid(lease->class_id, lease->tier) ||
        lease->peer_slot >= MESH_BUFFER_BUDGET_PEERS_MAX ||
        !lease->reserved_bytes || lease->reserved_bytes > stream_limit(lease->tier))
        return false;

    const struct mesh_buffer_budget_peer *peer = &class_peers(budget, lease->class_id)[lease->peer_slot];
    return peer->id == lease->peer_id && peer->reserved_bytes >= lease->reserved_bytes &&
           (lease->tier == MESH_BUFFER_TIER_PAIRED ||
            peer->unpaired_bytes >= lease->reserved_bytes);
}

/* Find an existing peer before considering an unused slot. Zero is a valid ID. */
static size_t find_peer(const struct mesh_buffer_budget_peer *peers, uint64_t id)
{
    size_t unused = MESH_BUFFER_BUDGET_PEERS_MAX;
    for (size_t i = 0; i < MESH_BUFFER_BUDGET_PEERS_MAX; i++) {
        const struct mesh_buffer_budget_peer *peer = &peers[i];
        if (peer->reserved_bytes) {
            if (peer->id == id)
                return i;
        } else if (unused == MESH_BUFFER_BUDGET_PEERS_MAX) {
            unused = i;
        }
    }
    return unused;
}

static size_t *class_reserved(struct mesh_buffer_budget_stats *stats,
                              enum mesh_buffer_class class_id)
{
    return class_id == MESH_BUFFER_CLASS_BULK ? &stats->bulk_reserved_bytes
                                             : &stats->interactive_reserved_bytes;
}

static size_t smaller(size_t a, size_t b)
{
    return a < b ? a : b;
}

static void increment_counter(uint64_t *counter)
{
    if (*counter < UINT64_MAX)
        (*counter)++;
}

static bool growth_matches(struct mesh_buffer_budget *budget,
                           const struct mesh_buffer_lease *lease, uint64_t peer_id,
                           enum mesh_buffer_class class_id, enum mesh_buffer_tier tier)
{
    return lease_owned(budget, lease) && lease->peer_id == peer_id &&
           lease->class_id == class_id &&
           (tier == lease->tier || (lease->tier == MESH_BUFFER_TIER_UNPAIRED &&
                                   tier == MESH_BUFFER_TIER_PAIRED));
}

static size_t available_grant(
    const struct mesh_buffer_budget_stats *stats, const struct mesh_buffer_budget_peer *peer,
    const struct mesh_buffer_lease *lease, enum mesh_buffer_class class_id,
    enum mesh_buffer_tier tier, size_t desired_bytes)
{
    const bool bulk = class_id == MESH_BUFFER_CLASS_BULK;
    const size_t class_available = bulk ? stats->bulk_limit_bytes - stats->bulk_reserved_bytes
        : stats->interactive_limit_bytes - stats->interactive_reserved_bytes;
    const size_t peer_limit = bulk ? MESH_BUFFER_BUDGET_PAIRED_PEER_MAX
                                   : MESH_BUFFER_BUDGET_PAIRED_INTERACTIVE_PEER_MAX;
    const size_t unpaired_limit = !bulk ? MESH_BUFFER_BUDGET_UNPAIRED_INTERACTIVE_PEER_MAX
        : tier == MESH_BUFFER_TIER_SWARM ? MESH_BUFFER_BUDGET_SWARM_PEER_MAX
                                        : MESH_BUFFER_BUDGET_UNPAIRED_PEER_MAX;
    size_t grant = smaller(desired_bytes, class_available);
    grant = smaller(grant, stream_limit(tier) - lease->reserved_bytes);
    grant = smaller(grant, peer_limit - peer->reserved_bytes);
    if (tier != MESH_BUFFER_TIER_PAIRED) {
        const size_t unpaired_used = smaller(unpaired_limit, peer->unpaired_bytes);
        grant = smaller(grant, unpaired_limit - unpaired_used);
    }
    return grant;
}

static void record_grant(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease, size_t slot,
    uint64_t peer_id, enum mesh_buffer_class class_id, enum mesh_buffer_tier tier,
    size_t grant, size_t desired_bytes)
{
    struct mesh_buffer_budget_stats *stats = &budget->stats;
    struct mesh_buffer_budget_peer *peer = &class_peers(budget, class_id)[slot];
    if (tier != MESH_BUFFER_TIER_PAIRED)
        peer->unpaired_bytes += grant;
    else if (lease->active && lease->tier == MESH_BUFFER_TIER_UNPAIRED)
        peer->unpaired_bytes -= lease->reserved_bytes;

    peer->id = peer_id;
    peer->reserved_bytes += grant;
    stats->active_leases += !lease->active;
    *lease = (struct mesh_buffer_lease){
        .peer_id = peer_id,
        .class_id = class_id,
        .tier = tier,
        .reserved_bytes = lease->reserved_bytes + grant,
        .active = true,
        .owner = budget,
        .self = lease,
        .generation = budget->generation,
        .peer_slot = slot,
    };
    size_t *reserved = class_reserved(stats, class_id);
    *reserved += grant;
    size_t *high_water = class_id == MESH_BUFFER_CLASS_BULK ? &stats->bulk_high_water_bytes
                                                         : &stats->interactive_high_water_bytes;
    if (*reserved > *high_water)
        *high_water = *reserved;
    increment_counter(grant == desired_bytes ? &stats->grants_full : &stats->grants_partial);
}

static struct zcl_result reserve_locked(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease,
    uint64_t peer_id, enum mesh_buffer_class class_id,
    enum mesh_buffer_tier tier, size_t min_bytes, size_t desired_bytes,
    size_t *granted_out)
{
    if (budget->draining)
        return CAPACITY("buffer budget is draining");

    if (!lease || !granted_out || !class_valid(class_id) || !tier_valid(class_id, tier) ||
        !min_bytes || desired_bytes < min_bytes)
        return INVALID("invalid buffer reservation request");

    const bool new_lease = lease_empty(lease);
    if (!new_lease && !growth_matches(budget, lease, peer_id, class_id, tier))
        return INVALID("buffer reservation does not match the active lease");

    struct mesh_buffer_budget_stats *stats = &budget->stats;
    const struct mesh_buffer_budget_peer *peers = class_peers(budget, class_id);
    const size_t slot = new_lease ? find_peer(peers, peer_id) : lease->peer_slot;
    if (slot == MESH_BUFFER_BUDGET_PEERS_MAX ||
        (new_lease && stats->active_leases == SIZE_MAX))
        return CAPACITY("buffer reservation has no available accounting slot");

    const size_t grant = available_grant(stats, &peers[slot], lease, class_id,
                                         tier, desired_bytes);
    if (grant < min_bytes)
        return CAPACITY("buffer reservation headroom is below the requested minimum");

    record_grant(budget, lease, slot, peer_id, class_id, tier, grant, desired_bytes);
    *granted_out = grant;
    return ZCL_OK;
}

struct zcl_result mesh_buffer_budget_reserve(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease,
    uint64_t peer_id, enum mesh_buffer_class class_id,
    enum mesh_buffer_tier tier, size_t min_bytes, size_t desired_bytes,
    size_t *granted_out)
{
    if (granted_out)
        *granted_out = 0;
    if (!budget_ready(budget))
        return INVALID("buffer budget is inactive");

    zcl_mutex_lock(&budget->lock);
    struct zcl_result result = reserve_locked(budget, lease, peer_id, class_id,
                                             tier, min_bytes, desired_bytes, granted_out);
    if (!result.ok)
        increment_counter(&budget->stats.refusals);
    zcl_mutex_unlock(&budget->lock);
    return result;
}

static void settle_release(struct mesh_buffer_budget *budget,
                           struct mesh_buffer_lease *lease, size_t bytes)
{
    struct mesh_buffer_budget_peer *peer = &class_peers(budget, lease->class_id)[lease->peer_slot];
    peer->reserved_bytes -= bytes;
    if (lease->tier != MESH_BUFFER_TIER_PAIRED)
        peer->unpaired_bytes -= bytes;
    if (!peer->reserved_bytes)
        *peer = (struct mesh_buffer_budget_peer){0};

    *class_reserved(&budget->stats, lease->class_id) -= bytes;
    lease->reserved_bytes -= bytes;
    if (!lease->reserved_bytes) {
        *lease = (struct mesh_buffer_lease){0};
        budget->stats.active_leases--;
    }
}

static struct zcl_result release(struct mesh_buffer_budget *budget,
                                 struct mesh_buffer_lease *lease, size_t bytes,
                                 bool all)
{
    if (!budget_ready(budget) || !lease || (!all && !bytes))
        return INVALID("invalid buffer release request");

    zcl_mutex_lock(&budget->lock);
    struct zcl_result result = ZCL_OK;
    if (lease_owned(budget, lease) && bytes <= lease->reserved_bytes)
        settle_release(budget, lease, all ? lease->reserved_bytes : bytes);
    else if (!(all && lease_empty(lease)))
        result = INVALID("buffer release exceeds or does not match the active lease");
    zcl_mutex_unlock(&budget->lock);
    return result;
}

struct zcl_result mesh_buffer_budget_release(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease, size_t bytes)
{
    return release(budget, lease, bytes, false);
}

struct zcl_result mesh_buffer_budget_release_all(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease)
{
    return release(budget, lease, 0, true);
}

static void move_reservation(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *from,
    struct mesh_buffer_lease *to, size_t bytes, bool new_lease, bool source_drained)
{
    if (new_lease) {
        *to = *from;
        to->self = to;
        to->reserved_bytes = 0;
    }
    to->reserved_bytes += bytes;
    from->reserved_bytes -= bytes;
    if (source_drained)
        *from = (struct mesh_buffer_lease){0};
    if (new_lease && !source_drained)
        budget->stats.active_leases++;
    else if (!new_lease && source_drained)
        budget->stats.active_leases--;
}

static struct zcl_result transfer_locked(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *from,
    struct mesh_buffer_lease *to, size_t bytes)
{
    if (!lease_owned(budget, from) || bytes > from->reserved_bytes)
        return INVALID("buffer transfer exceeds or does not match the source lease");

    const bool new_lease = lease_empty(to);
    if (!new_lease &&
        (!lease_owned(budget, to) || from->peer_slot != to->peer_slot ||
         from->class_id != to->class_id || from->tier != to->tier))
        return INVALID("buffer transfer requires matching peer, class and tier");

    const bool source_drained = bytes == from->reserved_bytes;
    if (bytes > stream_limit(from->tier) - to->reserved_bytes ||
        (new_lease && !source_drained && budget->stats.active_leases == SIZE_MAX))
        return CAPACITY("buffer transfer exceeds destination capacity");

    move_reservation(budget, from, to, bytes, new_lease, source_drained);
    return ZCL_OK;
}

struct zcl_result mesh_buffer_budget_transfer(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *from,
    struct mesh_buffer_lease *to, size_t bytes)
{
    if (!budget_ready(budget) || !from || !to || from == to || !bytes)
        return INVALID("invalid buffer transfer request");

    zcl_mutex_lock(&budget->lock);
    struct zcl_result result = transfer_locked(budget, from, to, bytes);
    zcl_mutex_unlock(&budget->lock);
    return result;
}

struct zcl_result mesh_buffer_budget_stats(
    struct mesh_buffer_budget *budget, struct mesh_buffer_budget_stats *out)
{
    if (!budget_ready(budget) || !out)
        return INVALID("invalid buffer budget snapshot request");

    zcl_mutex_lock(&budget->lock);
    *out = budget->stats;
    zcl_mutex_unlock(&budget->lock);
    return ZCL_OK;
}
