/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

static bool publisher_args(const struct zworldjoin_publisher *publisher,
                           const zrep_state *states, size_t count, uint32_t tick,
                           double dt, uint8_t *out, size_t capacity,
                           size_t *written)
{
    return publisher && states && out && written &&
           count == publisher->count && count <= ZWORLDJOIN_MAX_ENTITIES &&
           tick > publisher->baseline_tick && isfinite(dt) && dt >= 0 &&
           capacity && capacity <= ZWORLDJOIN_MAX_PACKET;
}

static bool mark_dirty(struct zworldjoin_publisher *publisher,
                       const zrep_state *states)
{
    for (size_t i = 0; i < publisher->count; ++i) {
        const zrep_vec *p = &states[i].position;
        const zrep_vec *v = &states[i].velocity;
        zaoi_entity entity = {
            .id = publisher->ids[i],
            .pos = {p->v[0], p->v[1], p->v[2]},
            .velocity = {v->v[0], v->v[1], v->v[2]},
            .dirty_mask = 15,
            .payload_bytes = 64
        };
        if (!zaoi_upsert(&publisher->scheduler, &entity)) return false;
    }
    return true;
}

static bool select_updates(struct zworldjoin_publisher *publisher,
                           const zrep_state *states, const zaoi_packet *packet)
{
    memcpy(publisher->selected, publisher->last_sent,
           publisher->count * sizeof *publisher->selected);
    for (size_t i = 0; i < packet->count; ++i) {
        size_t slot = 0;
        while (slot < publisher->count && publisher->ids[slot] != packet->ids[i])
            ++slot;
        if (slot == publisher->count) return false;
        publisher->selected[slot] = states[slot];
    }
    return true;
}

static void mark_sent(struct zworldjoin_publisher *publisher,
                      const zrep_state *states, const zaoi_packet *packet)
{
    for (size_t i = 0; i < packet->count; ++i) {
        size_t slot = 0;
        while (slot < publisher->count && publisher->ids[slot] != packet->ids[i])
            ++slot;
        if (slot < publisher->count)
            publisher->last_sent[slot] = states[slot];
    }
}

bool zworldjoin_publish_delta(struct zworldjoin_publisher *publisher,
                              const zrep_state *states, size_t count,
                              uint32_t tick, double dt, uint8_t *out,
                              size_t capacity, size_t *written)
{
    if (written) *written = 0;
    if (!publisher_args(publisher, states, count, tick, dt, out, capacity, written) ||
        !mark_dirty(publisher, states))
        return false;
    zaoi_packet scheduled;
    if (!zaoi_schedule_packet(&publisher->scheduler, dt, capacity, &scheduled) ||
        !select_updates(publisher, states, &scheduled))
        return false;
    zrep_context context = {publisher->baseline, publisher->count,
                            publisher->baseline_tick, publisher->replication};
    size_t size = zrep_delta_encode(context, publisher->selected, tick, out, capacity);
    if (!size) return false;
    mark_sent(publisher, states, &scheduled);
    *written = size;
    ++publisher->published_deltas;
    return true;
}

bool zwj_decode_delta(struct zworldjoin_client *client, const uint8_t *packet,
                      size_t size, zrep_state *out, uint32_t *tick)
{
    zrep_context context = {client->baseline, client->entity_count,
                            client->baseline_tick, client->config.replication};
    return zrep_delta_decode(context, packet, size, out, tick);
}

bool zwj_packet_valid(const uint8_t *packet, size_t size)
{
    if (!packet || size < 20 || size > ZWORLDJOIN_MAX_PACKET) return false;
    uint32_t checksum = zwj_read32(packet + size - 4);
    return zrep_digest(packet, size - 4) == checksum;
}

static bool buffer_delta(struct zworldjoin_client *client,
                         const uint8_t *packet, size_t size, uint32_t tick)
{
    if (client->pending_count == ZWORLDJOIN_DELTA_DEPTH) return false;
    size_t at = 0;
    while (at < client->pending_count && client->pending[at].tick < tick) ++at;
    if (at < client->pending_count && client->pending[at].tick == tick) return false;
    size_t tail = client->pending_count - at;
    memmove(client->pending + at + 1, client->pending + at,
            tail * sizeof *client->pending);
    client->pending[at].tick = tick;
    client->pending[at].size = size;
    memcpy(client->pending[at].data, packet, size);
    ++client->pending_count;
    ++client->buffered_deltas;
    return true;
}

static bool apply_delta(struct zworldjoin_client *client, const uint8_t *packet,
                        size_t size, uint32_t expected_tick)
{
    uint32_t tick;
    if (expected_tick <= client->tick ||
        !zwj_decode_delta(client, packet, size, client->scratch, &tick) ||
        tick != expected_tick)
        return false;
    memcpy(client->world, client->scratch,
           client->entity_count * sizeof *client->world);
    client->tick = tick;
    if (client->prediction_active && client->local_slot < client->entity_count)
        zwj_authoritative_pose(client, tick, client->world[client->local_slot]);
    ++client->applied_deltas;
    return true;
}

bool zworldjoin_accept_delta(struct zworldjoin_client *client,
                             const uint8_t *packet, size_t size)
{
    if (!client || !zwj_packet_valid(packet, size) ||
        zwj_read16(packet + 12) > ZWORLDJOIN_MAX_ENTITIES ||
        zwj_read16(packet + 14) > ZWORLDJOIN_MAX_ENTITIES)
        return false;
    uint32_t tick = zwj_packet_tick(packet, size);
    if (!tick) return false;
    if (client->phase == ZWORLDJOIN_JOINING) {
        if (!client->entity_count ||
            zwj_read32(packet + 4) != client->baseline_tick)
            return false;
        return buffer_delta(client, packet, size, tick);
    }
    if (client->phase != ZWORLDJOIN_SYNCHRONIZED) return false;
    return apply_delta(client, packet, size, tick);
}
