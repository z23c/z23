/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldjoin_internal.h"

static_assert(ZWORLDJOIN_MAX_ENTITIES <= UINT16_MAX);
static_assert(ZWORLDJOIN_MAX_ENTITIES <= ZAOI_MAX_ENTITIES);

bool zworldjoin_publisher_init(struct zworldjoin_publisher *publisher,
                               zrep_config replication,
                               const zaoi_observer *observer)
{
    if (!publisher || !observer || !zwj_replication_valid(replication))
        return false;
    memset(publisher, 0, sizeof *publisher);
    publisher->replication = replication;
    publisher->observer = *observer;
    return zaoi_scheduler_init(&publisher->scheduler, observer);
}

static bool ids_valid(const uint32_t *ids, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!ids[i]) return false;
        for (size_t j = 0; j < i; ++j)
            if (ids[i] == ids[j]) return false;
    }
    return true;
}

bool zworldjoin_baseline_begin(struct zworldjoin_publisher *publisher,
                               const zrep_state *states, const uint32_t *ids,
                               const uint64_t *regions, size_t count,
                               uint32_t tick)
{
    if (!publisher || !states || !ids || !regions || !count ||
        count > ZWORLDJOIN_MAX_ENTITIES || !ids_valid(ids, count))
        return false;
    memcpy(publisher->baseline, states, count * sizeof *states);
    memcpy(publisher->last_sent, states, count * sizeof *states);
    memcpy(publisher->ids, ids, count * sizeof *ids);
    memcpy(publisher->regions, regions, count * sizeof *regions);
    publisher->count = (uint32_t)count;
    publisher->baseline_tick = tick;
    publisher->next = 0;
    publisher->streaming = true;
    publisher->published_chunks = 0;
    publisher->published_deltas = 0;
    return zaoi_scheduler_init(&publisher->scheduler, &publisher->observer);
}

static void baseline_header(struct zworldjoin_publisher *publisher, uint8_t *out)
{
    memset(out, 0, ZWORLDJOIN_BASELINE_HEADER);
    uint32_t slot = publisher->next;
    zwj_write32(out, ZWJ_MAGIC);
    out[4] = ZWJ_BASELINE_KIND;
    zwj_write16(out + 6, (uint16_t)slot);
    zwj_write16(out + 8, (uint16_t)publisher->count);
    zwj_write32(out + 12, publisher->baseline_tick);
    zwj_write32(out + 16, publisher->ids[slot]);
    zwj_write64(out + 20, publisher->regions[slot]);
}

bool zworldjoin_baseline_next(struct zworldjoin_publisher *publisher,
                              uint8_t *out, size_t capacity, size_t *written)
{
    if (written) *written = 0;
    if (!publisher || !publisher->streaming || publisher->next >= publisher->count ||
        !out || !written || capacity <= ZWORLDJOIN_BASELINE_HEADER + 4 ||
        capacity > ZWORLDJOIN_MAX_PACKET)
        return false;
    uint32_t slot = publisher->next;
    baseline_header(publisher, out);
    zrep_context context = {NULL, 1, 0, publisher->replication};
    size_t payload = zrep_delta_encode(context, publisher->baseline + slot,
                                      publisher->baseline_tick,
                                      out + ZWORLDJOIN_BASELINE_HEADER,
                                      capacity - ZWORLDJOIN_BASELINE_HEADER - 4);
    if (!payload) return false;
    size_t size = ZWORLDJOIN_BASELINE_HEADER + payload;
    zwj_write32(out + size, zrep_digest(out, size));
    *written = size + 4;
    ++publisher->next;
    ++publisher->published_chunks;
    if (publisher->next == publisher->count) publisher->streaming = false;
    return true;
}

static bool parse_baseline(const uint8_t *packet, size_t size, uint32_t *tick,
                           uint32_t *slot, uint32_t *count)
{
    if (size < ZWORLDJOIN_BASELINE_HEADER + 24 ||
        zwj_read32(packet) != ZWJ_MAGIC || packet[4] != ZWJ_BASELINE_KIND)
        return false;
    *slot = zwj_read16(packet + 6);
    *count = zwj_read16(packet + 8);
    *tick = zwj_read32(packet + 12);
    return *count && *count <= ZWORLDJOIN_MAX_ENTITIES && *slot < *count &&
           zwj_read16(packet + 10) == 0 && zwj_read32(packet + 16) != 0;
}

static bool start_baseline(struct zworldjoin_client *client, uint32_t count,
                           uint32_t tick)
{
    if (!client->entity_count) {
        client->entity_count = count;
        client->baseline_tick = tick;
        memset(client->present, 0, sizeof client->present);
        return true;
    }
    return client->entity_count == count && client->baseline_tick == tick;
}

static void initialize_prediction(struct zworldjoin_client *client)
{
    client->local_slot = zwj_find_slot(client, client->local_entity_id);
    client->prediction_active = client->local_slot < client->entity_count;
    if (!client->prediction_active) return;
    zrep_state state = client->world[client->local_slot];
    zrep_init(&client->prediction, client->tick, state);
    client->render_from = state;
    client->render_target = state;
    client->render_state = state;
}

static bool finish_baseline(struct zworldjoin_client *client)
{
    if (!ids_valid(client->ids, client->entity_count)) return false;
    memcpy(client->scratch, client->baseline,
           client->entity_count * sizeof *client->scratch);
    uint32_t latest = client->baseline_tick;
    for (size_t i = 0; i < client->pending_count; ++i) {
        struct zworldjoin_pending_delta *delta = client->pending + i;
        uint32_t tick;
        if (delta->tick <= client->baseline_tick) continue;
        if (!zwj_decode_delta(client, delta->data, delta->size,
                              client->scratch, &tick))
            continue;
        latest = tick;
    }
    memcpy(client->world, client->scratch,
           client->entity_count * sizeof *client->world);
    client->tick = latest;
    client->pending_count = 0;
    client->phase = ZWORLDJOIN_SYNCHRONIZED;
    initialize_prediction(client);
    return true;
}

bool zworldjoin_accept_baseline(struct zworldjoin_client *client,
                                const uint8_t *packet, size_t size)
{
    if (!client || client->phase != ZWORLDJOIN_JOINING ||
        !zwj_packet_valid(packet, size))
        return false;
    uint32_t tick, slot, count;
    if (!parse_baseline(packet, size, &tick, &slot, &count)) return false;
    zrep_context context = {NULL, 1, 0, client->config.replication};
    zrep_state decoded;
    uint32_t decoded_tick;
    size_t payload = size - ZWORLDJOIN_BASELINE_HEADER - 4;
    if (!zrep_delta_decode(context, packet + ZWORLDJOIN_BASELINE_HEADER, payload,
                           &decoded, &decoded_tick) || decoded_tick != tick ||
        !start_baseline(client, count, tick) || client->present[slot])
        return false;
    client->baseline[slot] = decoded;
    client->ids[slot] = zwj_read32(packet + 16);
    client->regions[slot] = zwj_read64(packet + 20);
    client->present[slot] = true;
    ++client->received_count;
    ++client->baseline_chunks;
    if (client->received_count == client->entity_count) {
        if (!finish_baseline(client)) {
            client->phase = ZWORLDJOIN_ERROR;
            return false;
        }
    }
    return true;
}
