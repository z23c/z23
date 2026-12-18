/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

int zworldjoin_authority_init(struct zworldjoin_client *client, uint64_t peer,
                              uint64_t region, uint32_t margin)
{
    if (!client || client->phase != ZWORLDJOIN_SYNCHRONIZED)
        return ZNW_ERR_STATE;
    int result = znw_own(&client->authority, client->local_entity_id, peer,
                         region, margin);
    client->authority_ready = result == ZNW_OK;
    return result;
}

int zworldjoin_handoff_offer(struct zworldjoin_client *client, uint64_t target,
                             uint64_t region, uint32_t penetration)
{
    if (!client || !client->authority_ready || client->phase != ZWORLDJOIN_SYNCHRONIZED)
        return ZNW_ERR_STATE;
    return znw_offer(&client->authority, client->authority.owner_peer_id,
                     client->authority.auth_epoch, target, region, penetration);
}

int zworldjoin_handoff_ack(struct zworldjoin_client *client, uint64_t target,
                           uint64_t region, uint64_t epoch)
{
    if (!client || !client->authority_ready || client->phase != ZWORLDJOIN_SYNCHRONIZED)
        return ZNW_ERR_STATE;
    return znw_ack(&client->authority, target, region, epoch);
}

static size_t publisher_slot(const struct zworldjoin_publisher *publisher,
                             uint32_t entity_id)
{
    uint32_t slot = 0;
    while (slot < publisher->count && publisher->ids[slot] != entity_id) ++slot;
    return slot;
}

int zworldjoin_handoff_commit(struct zworldjoin_client *client,
                              struct zworldjoin_publisher *publisher)
{
    if (!client || !publisher || !client->authority_ready ||
        client->phase != ZWORLDJOIN_SYNCHRONIZED)
        return ZNW_ERR_STATE;
    size_t slot = publisher_slot(publisher, client->local_entity_id);
    if (client->local_slot >= client->entity_count || slot == publisher->count ||
        client->ids[client->local_slot] != client->local_entity_id)
        return ZNW_ERR_INVALID;
    uint64_t epoch = client->authority.auth_epoch;
    int result = znw_commit(&client->authority, client->authority.owner_peer_id, epoch);
    if (result == ZNW_OK) {
        client->regions[client->local_slot] = client->authority.region_id;
        publisher->regions[slot] = client->authority.region_id;
        ++client->handoffs;
    }
    return result;
}

static void apply_link_budget(struct zworldjoin_publisher *publisher)
{
    zaoi_observer observer = publisher->observer;
    observer.bytes_per_sec = publisher->link.bps / 8.0;
    observer.burst_bytes = publisher->link.tick_bytes;
    if (zaoi_scheduler_set_observer(&publisher->scheduler, &observer))
        publisher->observer = observer;
}

int zworldjoin_link_connect(struct zworldjoin_publisher *publisher,
                            uint64_t peer, uint32_t min_bps, uint32_t max_bps)
{
    if (!publisher) return ZNW_ERR_INVALID;
    int result = znw_connect(&publisher->link, peer, min_bps, max_bps);
    if (result != ZNW_OK) return result;
    publisher->link_ready = true;
    apply_link_budget(publisher);
    return ZNW_OK;
}

int zworldjoin_link_sample(struct zworldjoin_publisher *publisher,
                           uint64_t peer, double rtt_ms, double loss)
{
    if (!publisher || !publisher->link_ready) return ZNW_ERR_STATE;
    int result = znw_sample(&publisher->link, peer, rtt_ms, loss);
    if (result == ZNW_OK) apply_link_budget(publisher);
    return result;
}
