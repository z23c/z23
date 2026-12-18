/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDJOIN_SCENARIO_H
#define ZWORLDJOIN_SCENARIO_H

#include "zworldjoin/zworldjoin.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#define ZWJ_SCENARIO_CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "zworldjoin scenario failed at line %d\n", __LINE__); \
        return false; \
    } \
} while (0)

enum {
    ZWJ_SCENARIO_ENTITIES = 16,
    ZWJ_SCENARIO_MISSED = 30,
    ZWJ_SCENARIO_DELTA_BYTES = 1500
};

struct zwj_scenario_report {
    uint64_t digest;
    uint32_t join_tick;
    uint32_t synchronized_tick;
    uint32_t recovered_tick;
    size_t baseline_chunks;
    size_t max_chunk;
    size_t buffered_deltas;
    size_t reconnect_slot;
    int replayed_inputs;
    bool throttled;
    bool snapped;
    bool handed_off;
    bool expired_rejected;
};

struct zwj_scenario_memory {
    struct zworldjoin_client client;
    struct zworldjoin_publisher publisher;
    struct zsession_lobby lobby;
    zrep_state server[ZWJ_SCENARIO_ENTITIES];
    uint32_t ids[ZWJ_SCENARIO_ENTITIES];
    uint64_t regions[ZWJ_SCENARIO_ENTITIES];
    uint8_t missed[ZWJ_SCENARIO_MISSED][ZWJ_SCENARIO_DELTA_BYTES];
    size_t missed_sizes[ZWJ_SCENARIO_MISSED];
    uint32_t server_tick;
    size_t host_slot;
    size_t max_chunk;
};

static struct zwj_scenario_memory zwj_scenario;

static void zwj_scenario_prediction_step(zrep_state *state, zrep_vec input)
{
    for (unsigned i = 0; i < 3; ++i) {
        state->velocity.v[i] += input.v[i] / 60;
        state->position.v[i] += state->velocity.v[i] / 60;
    }
}

static void zwj_scenario_advance(struct zwj_scenario_memory *memory,
                                 zrep_vec input, bool predicted)
{
    for (size_t i = 0; i < ZWJ_SCENARIO_ENTITIES; ++i) {
        zrep_state *state = memory->server + i;
        if (predicted && i == ZWJ_SCENARIO_ENTITIES - 1) {
            zwj_scenario_prediction_step(state, input);
        } else {
            for (unsigned axis = 0; axis < 3; ++axis)
                state->position.v[axis] += state->velocity.v[axis] / 60;
        }
    }
    ++memory->server_tick;
}

static bool zwj_scenario_converged(const struct zwj_scenario_memory *memory)
{
    const struct zworldjoin_client *client = &memory->client;
    double position_quantum = 2 * client->config.replication.position.limit /
                              ((1u << client->config.replication.position.bits) - 1);
    double velocity_quantum = 2 * client->config.replication.velocity.limit /
                              ((1u << client->config.replication.velocity.bits) - 1);
    if (client->tick != memory->server_tick) return false;
    for (size_t i = 0; i < ZWJ_SCENARIO_ENTITIES; ++i) {
        for (unsigned axis = 0; axis < 3; ++axis) {
            double p = fabs(client->world[i].position.v[axis] -
                            memory->server[i].position.v[axis]);
            double v = fabs(client->world[i].velocity.v[axis] -
                            memory->server[i].velocity.v[axis]);
            if (p > position_quantum / 2 + 1e-9 ||
                v > velocity_quantum / 2 + 1e-9)
                return false;
        }
    }
    uint64_t authoritative = zworldjoin_world_digest(
        memory->server, memory->ids, memory->publisher.regions,
        ZWJ_SCENARIO_ENTITIES, memory->server_tick, client->config.replication);
    uint64_t replicated = zworldjoin_world_digest(
        client->world, client->ids, client->regions, ZWJ_SCENARIO_ENTITIES,
        client->tick, client->config.replication);
    return authoritative && authoritative == replicated;
}

static bool zwj_scenario_initialize(struct zwj_scenario_memory *memory)
{
    memset(memory, 0, sizeof *memory);
    struct zworldjoin_config config = {
        .replication = {{512, 20}, {128, 16}},
        .epsilon = 0.00001,
        .snap_distance = 8,
        .step = zwj_scenario_prediction_step
    };
    zaoi_observer observer = {
        .view_radius = 10000,
        .bytes_per_sec = 1000000,
        .burst_bytes = 1000000
    };
    ZWJ_SCENARIO_CHECK(zworldjoin_client_init(&memory->client, &config));
    ZWJ_SCENARIO_CHECK(zworldjoin_publisher_init(&memory->publisher,
                                                 config.replication, &observer));
    ZWJ_SCENARIO_CHECK(zsession_init(&memory->lobby, 4, 5000));
    ZWJ_SCENARIO_CHECK(zsession_join(&memory->lobby, 100, &memory->host_slot));
    for (size_t i = 0; i < ZWJ_SCENARIO_ENTITIES; ++i) {
        memory->ids[i] = (uint32_t)i + 1;
        memory->regions[i] = i % 2 + 1;
        memory->server[i].rotation.v[3] = 1;
        memory->server[i].position.v[0] = 3.0 * i;
        memory->server[i].position.v[1] = i % 3;
        memory->server[i].velocity.v[0] = 0.25 + 0.0625 * (i % 4);
        memory->server[i].velocity.v[1] = 0.125 * (i % 3);
        memory->server[i].velocity.v[2] = 0.0625;
    }
    memory->regions[ZWJ_SCENARIO_ENTITIES - 1] = 1;
    for (unsigned tick = 0; tick < 120; ++tick)
        zwj_scenario_advance(memory, (zrep_vec){0}, false);
    return memory->server_tick == 120;
}

static bool zwj_scenario_send_delta(struct zwj_scenario_memory *memory,
                                    uint8_t *out, size_t *size)
{
    return zworldjoin_publish_delta(&memory->publisher, memory->server,
                                    ZWJ_SCENARIO_ENTITIES, memory->server_tick,
                                    1.0 / 60, out, ZWJ_SCENARIO_DELTA_BYTES, size);
}

static bool zwj_scenario_budget(struct zwj_scenario_memory *memory,
                                double bytes_per_sec, double burst_bytes)
{
    zaoi_observer observer = memory->publisher.observer;
    observer.bytes_per_sec = bytes_per_sec;
    observer.burst_bytes = burst_bytes;
    memory->publisher.observer = observer;
    return zaoi_scheduler_init(&memory->publisher.scheduler, &observer);
}

static bool zwj_scenario_throttle(struct zwj_scenario_memory *memory)
{
    struct zworldjoin_client *client = &memory->client;
    zrep_state before[ZWJ_SCENARIO_ENTITIES];
    zrep_state held[ZWJ_SCENARIO_ENTITIES];
    memcpy(before, client->world, sizeof before);
    uint64_t snaps = client->snaps;
    uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
    size_t size;
    ZWJ_SCENARIO_CHECK(zwj_scenario_budget(memory, 72 * 60, 72));
    zwj_scenario_advance(memory, (zrep_vec){0}, false);
    ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, delta, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    memcpy(held, client->world, sizeof held);
    size_t changes = 0;
    for (size_t i = 0; i < ZWJ_SCENARIO_ENTITIES; ++i)
        if (memcmp(before + i, held + i, sizeof *before)) ++changes;
    ZWJ_SCENARIO_CHECK(changes == 1);
    zwj_scenario_advance(memory, (zrep_vec){0}, false);
    ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, delta, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    size_t target = ZWJ_SCENARIO_ENTITIES;
    changes = 0;
    for (size_t i = 0; i < ZWJ_SCENARIO_ENTITIES; ++i) {
        if (!memcmp(held + i, client->world + i, sizeof *held)) continue;
        target = i;
        ++changes;
    }
    ZWJ_SCENARIO_CHECK(changes == 1 && target < ZWJ_SCENARIO_ENTITIES);
    ZWJ_SCENARIO_CHECK(memcmp(before + target, held + target, sizeof *before) == 0);
    ZWJ_SCENARIO_CHECK(memcmp(held + target, client->baseline + target,
                              sizeof *held) != 0);
    ZWJ_SCENARIO_CHECK(client->snaps == snaps);
    uint64_t authoritative = zworldjoin_world_digest(
        memory->server + target, memory->ids + target,
        memory->publisher.regions + target, 1, memory->server_tick,
        client->config.replication);
    uint64_t replicated = zworldjoin_world_digest(
        client->world + target, client->ids + target, client->regions + target,
        1, client->tick, client->config.replication);
    ZWJ_SCENARIO_CHECK(authoritative && authoritative == replicated);
    return zwj_scenario_budget(memory, 1000000, 1000000);
}

static bool zwj_scenario_stream_baseline(struct zwj_scenario_memory *memory)
{
    struct zworldjoin_client *client = &memory->client;
    struct zworldjoin_publisher *publisher = &memory->publisher;
    size_t slot;
    ZWJ_SCENARIO_CHECK(zworldjoin_join(client, &memory->lobby, 200,
                                       ZWJ_SCENARIO_ENTITIES));
    slot = client->session_slot;
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_begin(
        publisher, memory->server, memory->ids, memory->regions,
        ZWJ_SCENARIO_ENTITIES, memory->server_tick));
    while (publisher->next < publisher->count) {
        size_t frame_bytes = 0;
        for (unsigned chunk = 0; chunk < 2 && publisher->next < publisher->count;
             ++chunk) {
            uint8_t packet[96];
            size_t size;
            ZWJ_SCENARIO_CHECK(zworldjoin_baseline_next(publisher, packet,
                                                        sizeof packet, &size));
            ZWJ_SCENARIO_CHECK(size <= sizeof packet && frame_bytes + size <= 192);
            frame_bytes += size;
            if (size > memory->max_chunk) memory->max_chunk = size;
            ZWJ_SCENARIO_CHECK(zworldjoin_accept_baseline(client, packet, size));
        }
        uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
        size_t size;
        zwj_scenario_advance(memory, (zrep_vec){0}, false);
        ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, delta, &size));
        ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    }
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_SYNCHRONIZED);
    ZWJ_SCENARIO_CHECK(client->session_slot == slot && client->buffered_deltas > 0);
    ZWJ_SCENARIO_CHECK(client->baseline_chunks == ZWJ_SCENARIO_ENTITIES);
    return zwj_scenario_converged(memory);
}

static bool zwj_scenario_predict_three(struct zwj_scenario_memory *memory,
                                       const zrep_vec inputs[3])
{
    size_t local = memory->client.local_slot;
    zrep_state expected = memory->client.world[local];
    for (size_t i = 0; i < 3; ++i) {
        const zrep_state *predicted = zworldjoin_predict(&memory->client, inputs[i]);
        zwj_scenario_prediction_step(&expected, inputs[i]);
        ZWJ_SCENARIO_CHECK(predicted && memcmp(predicted, &expected, sizeof expected) == 0);
    }
    return true;
}

static bool zwj_scenario_reconcile(struct zwj_scenario_memory *memory)
{
    const zrep_vec inputs[3] = {
        {{0.6, 0, 0}}, {{-0.3, 0.12, 0}}, {{0.24, -0.12, 0}}
    };
    struct zworldjoin_client *client = &memory->client;
    size_t local = client->local_slot;
    ZWJ_SCENARIO_CHECK(zwj_scenario_predict_three(memory, inputs));
    uint32_t ack = client->tick + 1;
    zwj_scenario_advance(memory, inputs[0], true);
    memory->server[local].position.v[0] += 0.125;
    memory->server[local].velocity.v[1] += 0.75;
    client->prediction.frames[ack % ZREP_HISTORY].state.position.v[0] += 2;
    client->prediction.frames[ack % ZREP_HISTORY].state.velocity.v[0] += 0.5;
    uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
    size_t size;
    ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, delta, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    ZWJ_SCENARIO_CHECK(client->last_replay == 2 && client->correcting);
    zrep_state expected = client->world[local];
    zwj_scenario_prediction_step(&expected, inputs[1]);
    zwj_scenario_prediction_step(&expected, inputs[2]);
    ZWJ_SCENARIO_CHECK(memcmp(&client->render_target, &expected, sizeof expected) == 0);
    for (unsigned i = 0; i < ZWORLDJOIN_SMOOTH_TICKS; ++i)
        zworldjoin_smooth(client);
    ZWJ_SCENARIO_CHECK(!client->correcting);
    ZWJ_SCENARIO_CHECK(memcmp(zworldjoin_render_state(client), &expected,
                              sizeof expected) == 0);
    return true;
}

static bool zwj_scenario_snap(struct zwj_scenario_memory *memory,
                              const zrep_vec input0, const zrep_vec input1)
{
    struct zworldjoin_client *client = &memory->client;
    uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
    size_t size;
    zwj_scenario_advance(memory, input0, true);
    ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, delta, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    zwj_scenario_advance(memory, input1, true);
    ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, delta, &size));
    uint32_t tick = memory->server_tick;
    client->prediction.frames[tick % ZREP_HISTORY].state.position.v[0] += 20;
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    ZWJ_SCENARIO_CHECK(client->last_replay == 0 && client->snaps == 1);
    ZWJ_SCENARIO_CHECK(!client->correcting);
    return zwj_scenario_converged(memory);
}

static bool zwj_scenario_handoff(struct zwj_scenario_memory *memory)
{
    struct zworldjoin_client *client = &memory->client;
    zrep_state before[ZWJ_SCENARIO_ENTITIES];
    memcpy(before, client->world, sizeof before);
    uint32_t tick = client->tick;
    uint32_t baseline_tick = client->baseline_tick;
    ZWJ_SCENARIO_CHECK(zworldjoin_authority_init(client, 1, 1, 5) == ZNW_OK);
    ZWJ_SCENARIO_CHECK(zworldjoin_handoff_offer(client, 2, 2, 4) == ZNW_ERR_STATE);
    ZWJ_SCENARIO_CHECK(client->authority.handoff_state == ZNW_OWNED);
    ZWJ_SCENARIO_CHECK(zworldjoin_handoff_offer(client, 2, 2, 5) == ZNW_OK);
    ZWJ_SCENARIO_CHECK(client->authority.handoff_state == ZNW_PENDING_OUT);
    ZWJ_SCENARIO_CHECK(zworldjoin_handoff_ack(client, 2, 3, 1) == ZNW_ERR_STATE);
    ZWJ_SCENARIO_CHECK(zworldjoin_handoff_ack(client, 2, 2, 2) == ZNW_ERR_STATE);
    ZWJ_SCENARIO_CHECK(zworldjoin_handoff_ack(client, 2, 2, 1) == ZNW_OK);
    ZWJ_SCENARIO_CHECK(client->authority.handoff_state == ZNW_ACKED);
    ZWJ_SCENARIO_CHECK(zworldjoin_handoff_commit(client, &memory->publisher) == ZNW_OK);
    ZWJ_SCENARIO_CHECK(client->authority.owner_peer_id == 2 &&
                       client->authority.region_id == 2 &&
                       client->authority.auth_epoch == 2);
    ZWJ_SCENARIO_CHECK(client->regions[client->local_slot] == 2 &&
                       memory->publisher.regions[client->local_slot] == 2 &&
                       client->handoffs == 1);
    ZWJ_SCENARIO_CHECK(client->tick == tick && client->baseline_tick == baseline_tick);
    return memcmp(before, client->world, sizeof before) == 0;
}

static size_t zwj_scenario_player_count(const struct zsession_lobby *lobby,
                                        uint64_t player_id)
{
    size_t count = 0;
    for (size_t i = 0; i < lobby->capacity; ++i)
        if (lobby->slots[i].player_id == player_id) ++count;
    return count;
}

static bool zwj_scenario_reconnect(struct zwj_scenario_memory *memory)
{
    struct zworldjoin_client *client = &memory->client;
    const uint64_t token = UINT64_C(0x51a7c0de12345678);
    size_t slot = client->session_slot;
    size_t count = client->entity_count;
    uint32_t tick = client->tick;
    uint64_t chunks = client->baseline_chunks;
    ZWJ_SCENARIO_CHECK(zworldjoin_disconnect(client, token, 2000));
    for (size_t i = 0; i < ZWJ_SCENARIO_MISSED; ++i) {
        zwj_scenario_advance(memory, (zrep_vec){0}, false);
        ZWJ_SCENARIO_CHECK(zwj_scenario_send_delta(memory, memory->missed[i],
                                                   memory->missed_sizes + i));
    }
    ZWJ_SCENARIO_CHECK(!zworldjoin_reconnect(client, token ^ 1, 2500));
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_DISCONNECTED && client->tick == tick);
    zworldjoin_session_tick(client, 2500);
    ZWJ_SCENARIO_CHECK(zworldjoin_reconnect(client, token, 2500));
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_SYNCHRONIZED &&
                       client->session_slot == slot && client->entity_count == count);
    ZWJ_SCENARIO_CHECK(zwj_scenario_player_count(&memory->lobby, 200) == 1);
    for (size_t i = 0; i < ZWJ_SCENARIO_MISSED; ++i)
        ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, memory->missed[i],
                                                   memory->missed_sizes[i]));
    ZWJ_SCENARIO_CHECK(client->baseline_chunks == chunks);
    ZWJ_SCENARIO_CHECK(zwj_scenario_player_count(&memory->lobby, 200) == 1);
    return zwj_scenario_converged(memory);
}

static bool zwj_scenario_expire(struct zwj_scenario_memory *memory)
{
    struct zworldjoin_client *client = &memory->client;
    const uint64_t token = UINT64_C(0x99887766);
    size_t slot = client->session_slot;
    ZWJ_SCENARIO_CHECK(zworldjoin_disconnect(client, token, 3000));
    ZWJ_SCENARIO_CHECK(!zworldjoin_reconnect(client, token, 8000));
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_DISCONNECTED &&
                       memory->lobby.slots[slot].player_id == client->player_id);
    zworldjoin_session_tick(client, 8000);
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_IDLE);
    ZWJ_SCENARIO_CHECK(!zworldjoin_reconnect(client, token, 8000));
    ZWJ_SCENARIO_CHECK(memory->lobby.slots[slot].player_id == 0);
    return zwj_scenario_player_count(&memory->lobby, 200) == 0;
}

static bool zwj_scenario_run(struct zwj_scenario_report *report)
{
    struct zwj_scenario_memory *memory = &zwj_scenario;
    if (!report) return false;
    memset(report, 0, sizeof *report);
    ZWJ_SCENARIO_CHECK(zwj_scenario_initialize(memory));
    report->join_tick = memory->server_tick;
    ZWJ_SCENARIO_CHECK(zwj_scenario_stream_baseline(memory));
    report->synchronized_tick = memory->client.tick;
    report->baseline_chunks = memory->client.baseline_chunks;
    report->max_chunk = memory->max_chunk;
    report->buffered_deltas = memory->client.buffered_deltas;
    ZWJ_SCENARIO_CHECK(zwj_scenario_throttle(memory));
    report->throttled = true;
    ZWJ_SCENARIO_CHECK(zwj_scenario_reconcile(memory));
    report->replayed_inputs = memory->client.last_replay;
    ZWJ_SCENARIO_CHECK(zwj_scenario_snap(memory,
        (zrep_vec){{-0.3, 0.12, 0}}, (zrep_vec){{0.24, -0.12, 0}}));
    report->snapped = memory->client.snaps == 1;
    ZWJ_SCENARIO_CHECK(zwj_scenario_handoff(memory));
    report->handed_off = true;
    ZWJ_SCENARIO_CHECK(zwj_scenario_reconnect(memory));
    report->recovered_tick = memory->client.tick;
    report->reconnect_slot = memory->client.session_slot;
    ZWJ_SCENARIO_CHECK(zwj_scenario_expire(memory));
    report->expired_rejected = true;
    report->digest = zworldjoin_client_digest(&memory->client);
    return report->digest != 0;
}

#endif
