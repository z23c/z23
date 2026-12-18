/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"
#include "../src/zworldjoin_internal.h"

#include <inttypes.h>

#define ZWORLDJOIN_GOLDEN_DIGEST UINT64_C(0xb08e2f6607c07358)

struct zwj_negative_memory {
    struct zworldjoin_client client;
    struct zworldjoin_publisher publisher;
    struct zsession_lobby lobby;
    zrep_state states[ZWORLDJOIN_MAX_ENTITIES + 1];
    uint32_t ids[ZWORLDJOIN_MAX_ENTITIES + 1];
    uint64_t regions[ZWORLDJOIN_MAX_ENTITIES + 1];
};

static struct zwj_negative_memory zwj_negative;
static struct zworldjoin_client zwj_before;

static struct zworldjoin_config negative_config(void)
{
    return (struct zworldjoin_config){
        .replication = {{128, 20}, {32, 16}},
        .epsilon = 0.00001,
        .snap_distance = 4,
        .step = zwj_scenario_prediction_step
    };
}

static bool guards(void)
{
    struct zworldjoin_config config = negative_config();
    static struct zworldjoin_client client;
    zaoi_observer observer = {
        .view_radius = 100,
        .bytes_per_sec = 1000,
        .burst_bytes = 1000
    };
    static struct zworldjoin_publisher publisher;
    ZWJ_SCENARIO_CHECK(!zworldjoin_client_init(NULL, &config));
    ZWJ_SCENARIO_CHECK(!zworldjoin_client_init(&client, NULL));
    ZWJ_SCENARIO_CHECK(zworldjoin_client_init(&client, &config));
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_delta(&client, NULL, 0));
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_baseline(&client, NULL, 0));
    ZWJ_SCENARIO_CHECK(zworldjoin_render_state(&client) == NULL);
    ZWJ_SCENARIO_CHECK(!zworldjoin_disconnect(&client, 1, 1));
    ZWJ_SCENARIO_CHECK(zworldjoin_publisher_init(&publisher, config.replication,
                                                 &observer));
    ZWJ_SCENARIO_CHECK(zworldjoin_link_connect(&publisher, 1, 600, 60000) == ZNW_OK);
    ZWJ_SCENARIO_CHECK(zworldjoin_link_sample(&publisher, 1, 20, 0) == ZNW_OK);
    ZWJ_SCENARIO_CHECK(publisher.link_ready && publisher.link.sampled);
    return true;
}

static bool baseline_setup(void)
{
    memset(&zwj_negative, 0, sizeof zwj_negative);
    struct zworldjoin_config config = negative_config();
    zaoi_observer observer = {
        .view_radius = 100,
        .bytes_per_sec = 1000,
        .burst_bytes = 1000
    };
    for (size_t i = 0; i < 2; ++i) {
        zwj_negative.ids[i] = (uint32_t)i + 1;
        zwj_negative.regions[i] = i + 1;
        zwj_negative.states[i].position.v[0] = (double)i + 1;
        zwj_negative.states[i].velocity.v[1] = 0.25;
        zwj_negative.states[i].rotation.v[3] = 1;
    }
    ZWJ_SCENARIO_CHECK(zworldjoin_client_init(&zwj_negative.client, &config));
    ZWJ_SCENARIO_CHECK(zworldjoin_publisher_init(&zwj_negative.publisher,
                                                 config.replication, &observer));
    ZWJ_SCENARIO_CHECK(zsession_init(&zwj_negative.lobby, 2, 10));
    ZWJ_SCENARIO_CHECK(zworldjoin_join(&zwj_negative.client, &zwj_negative.lobby,
                                       200, 1));
    return zworldjoin_baseline_begin(&zwj_negative.publisher, zwj_negative.states,
                                     zwj_negative.ids, zwj_negative.regions, 2, 10);
}

static bool client_unchanged(const struct zworldjoin_client *before)
{
    return memcmp(before, &zwj_negative.client, sizeof *before) == 0;
}

static void seal_packet(uint8_t *packet, size_t size)
{
    zwj_write32(packet + size - 4, zrep_digest(packet, size - 4));
}

static bool baseline_rejections(void)
{
    ZWJ_SCENARIO_CHECK(baseline_setup());
    static uint8_t oversized[ZWORLDJOIN_MAX_PACKET + 1];
    size_t size = 1;
    ZWJ_SCENARIO_CHECK(!zworldjoin_baseline_next(&zwj_negative.publisher, oversized,
                                                sizeof oversized, &size));
    uint8_t packet[96];
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_next(&zwj_negative.publisher, packet,
                                                sizeof packet, &size));
    memcpy(&zwj_before, &zwj_negative.client, sizeof zwj_before);
    packet[12] ^= 1;
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_baseline(&zwj_negative.client, packet, size));
    ZWJ_SCENARIO_CHECK(client_unchanged(&zwj_before));
    packet[12] ^= 1;
    packet[ZWORLDJOIN_BASELINE_HEADER] ^= 1;
    seal_packet(packet, size);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_baseline(&zwj_negative.client, packet, size));
    ZWJ_SCENARIO_CHECK(client_unchanged(&zwj_before));
    packet[ZWORLDJOIN_BASELINE_HEADER] ^= 1;
    seal_packet(packet, size);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_baseline(&zwj_negative.client, packet,
                                                   ZWORLDJOIN_MAX_PACKET + 1));
    ZWJ_SCENARIO_CHECK(client_unchanged(&zwj_before));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_baseline(&zwj_negative.client, packet, size));
    memcpy(&zwj_before, &zwj_negative.client, sizeof zwj_before);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_baseline(&zwj_negative.client, packet, size));
    return client_unchanged(&zwj_before);
}

static bool foreign_epoch_rejection(void)
{
    ZWJ_SCENARIO_CHECK(baseline_setup());
    uint8_t packet[96];
    size_t size;
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_next(&zwj_negative.publisher, packet,
                                                sizeof packet, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_baseline(&zwj_negative.client, packet, size));
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_begin(&zwj_negative.publisher,
        zwj_negative.states, zwj_negative.ids, zwj_negative.regions, 2, 9));
    zwj_negative.states[0].position.v[0] += 1;
    uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
    ZWJ_SCENARIO_CHECK(zworldjoin_publish_delta(&zwj_negative.publisher,
        zwj_negative.states, 2, 11, 1.0 / 60, delta, sizeof delta, &size));
    memcpy(&zwj_before, &zwj_negative.client, sizeof zwj_before);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_delta(&zwj_negative.client, delta, size));
    return client_unchanged(&zwj_before);
}

static bool session_guards(void)
{
    memset(&zwj_negative, 0, sizeof zwj_negative);
    struct zworldjoin_config config = negative_config();
    ZWJ_SCENARIO_CHECK(zworldjoin_client_init(&zwj_negative.client, &config));
    ZWJ_SCENARIO_CHECK(zsession_init(&zwj_negative.lobby, 2, 10));
    ZWJ_SCENARIO_CHECK(zworldjoin_join(&zwj_negative.client, &zwj_negative.lobby,
                                       200, 1));
    size_t other_slot;
    ZWJ_SCENARIO_CHECK(zsession_join(&zwj_negative.lobby, 201, &other_slot));
    ZWJ_SCENARIO_CHECK(zsession_disconnect(&zwj_negative.lobby, other_slot, 9, 1));
    zwj_negative.client.resume_valid = true;
    ZWJ_SCENARIO_CHECK(!zworldjoin_disconnect(&zwj_negative.client, 9, 2));
    ZWJ_SCENARIO_CHECK(zwj_negative.client.phase == ZWORLDJOIN_JOINING &&
                       zwj_negative.client.resume_valid);
    ZWJ_SCENARIO_CHECK(zworldjoin_disconnect(&zwj_negative.client, 10, 3));
    size_t old_slot = zwj_negative.client.session_slot;
    zsession_tick(&zwj_negative.lobby, 13);
    size_t reclaimed;
    ZWJ_SCENARIO_CHECK(zsession_join(&zwj_negative.lobby, 202, &reclaimed));
    ZWJ_SCENARIO_CHECK(reclaimed == old_slot &&
                       zwj_negative.client.phase == ZWORLDJOIN_DISCONNECTED);
    zworldjoin_session_tick(&zwj_negative.client, 13);
    return zwj_negative.client.phase == ZWORLDJOIN_IDLE;
}

static bool accept_next_baseline(void)
{
    uint8_t packet[96];
    size_t size;
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_next(&zwj_negative.publisher, packet,
                                                sizeof packet, &size));
    return zworldjoin_accept_baseline(&zwj_negative.client, packet, size);
}

static bool reconnect_during_baseline(void)
{
    ZWJ_SCENARIO_CHECK(baseline_setup());
    ZWJ_SCENARIO_CHECK(accept_next_baseline());
    struct zworldjoin_client *client = &zwj_negative.client;
    const size_t slot = client->session_slot;
    uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
    size_t size;
    ZWJ_SCENARIO_CHECK(zworldjoin_publish_delta(&zwj_negative.publisher,
        zwj_negative.states, 2, 11, 1.0 / 60, delta, sizeof delta, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    ZWJ_SCENARIO_CHECK(client->received_count == 1 && client->pending_count == 1);
    ZWJ_SCENARIO_CHECK(zworldjoin_disconnect(client, 7, 1));
    ZWJ_SCENARIO_CHECK(!client->resume_valid);
    ZWJ_SCENARIO_CHECK(zworldjoin_reconnect(client, 7, 2));
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_JOINING && client->session_slot == slot);
    ZWJ_SCENARIO_CHECK(client->entity_count == 0 && client->baseline_tick == 0);
    ZWJ_SCENARIO_CHECK(client->received_count == 0 && client->pending_count == 0);
    ZWJ_SCENARIO_CHECK(!client->present[0]);
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_begin(&zwj_negative.publisher,
        zwj_negative.states, zwj_negative.ids, zwj_negative.regions, 2, 20));
    ZWJ_SCENARIO_CHECK(accept_next_baseline());
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_JOINING);
    ZWJ_SCENARIO_CHECK(accept_next_baseline());
    return client->phase == ZWORLDJOIN_SYNCHRONIZED && client->tick == 20;
}

static bool skip_malformed_pending_delta(void)
{
    ZWJ_SCENARIO_CHECK(baseline_setup());
    ZWJ_SCENARIO_CHECK(accept_next_baseline());
    struct zworldjoin_client *client = &zwj_negative.client;
    uint8_t delta[ZWJ_SCENARIO_DELTA_BYTES];
    size_t size;
    zwj_negative.states[0].flags = 1;
    ZWJ_SCENARIO_CHECK(zworldjoin_publish_delta(&zwj_negative.publisher,
        zwj_negative.states, 2, 11, 1.0 / 60, delta, sizeof delta, &size));
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    zwj_negative.states[0].flags = 2;
    ZWJ_SCENARIO_CHECK(zworldjoin_publish_delta(&zwj_negative.publisher,
        zwj_negative.states, 2, 12, 1.0 / 60, delta, sizeof delta, &size));
    /* The delta header's entity count must match the two-slot baseline. */
    zwj_write16(delta + 12, 1);
    seal_packet(delta, size);
    ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(client, delta, size));
    ZWJ_SCENARIO_CHECK(client->pending_count == 2 && client->world[0].flags == 0);
    ZWJ_SCENARIO_CHECK(accept_next_baseline());
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_SYNCHRONIZED);
    return client->pending_count == 0 && client->tick == 11 &&
           client->world[0].flags == 1;
}

static bool scale_setup(void)
{
    const size_t count = ZWORLDJOIN_MAX_ENTITIES;
    struct zwj_negative_memory *memory = &zwj_negative;
    struct zworldjoin_config config = negative_config();
    config.replication = (zrep_config){{128, 30}, {32, 30}};
    const zaoi_observer observer = {
        .view_radius = 1000, .bytes_per_sec = 1000000, .burst_bytes = 1000000
    };
    ZWJ_SCENARIO_CHECK(zsession_init(&memory->lobby, count, 10));
    for (size_t i = 0; i < count - 1; ++i) {
        size_t slot;
        ZWJ_SCENARIO_CHECK(zsession_join(&memory->lobby, i + 1, &slot) && slot == i);
    }
    ZWJ_SCENARIO_CHECK(zworldjoin_client_init(&memory->client, &config));
    ZWJ_SCENARIO_CHECK(zworldjoin_join(&memory->client, &memory->lobby,
                                       count, (uint32_t)count));
    ZWJ_SCENARIO_CHECK(memory->client.session_slot == count - 1);
    ZWJ_SCENARIO_CHECK(zworldjoin_client_init(&zwj_before, &config));
    ZWJ_SCENARIO_CHECK(!zworldjoin_join(&zwj_before, &memory->lobby,
                                        count + 1, (uint32_t)count + 1));
    ZWJ_SCENARIO_CHECK(zwj_before.phase == ZWORLDJOIN_ERROR &&
                       memory->lobby.slots[count - 1].player_id == count);

    for (size_t i = 0; i <= count; ++i) {
        memory->ids[i] = (uint32_t)i + 1;
        memory->regions[i] = i + 1;
        memory->states[i] = (zrep_state){ .rotation = {{0, 0, 0, 1}} };
    }
    return zworldjoin_publisher_init(&memory->publisher, config.replication, &observer);
}

static bool scale_begin_baseline(void)
{
    const size_t count = ZWORLDJOIN_MAX_ENTITIES;
    struct zwj_negative_memory *memory = &zwj_negative;
    struct zworldjoin_publisher *publisher = &memory->publisher;
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_begin(publisher, memory->states,
                        memory->ids, memory->regions, count, 10));
    ZWJ_SCENARIO_CHECK(!zworldjoin_baseline_begin(publisher, memory->states,
                        memory->ids, memory->regions, count + 1, 11));
    ZWJ_SCENARIO_CHECK(publisher->streaming && publisher->next == 0 &&
                       publisher->count == count && publisher->baseline_tick == 10);
    uint8_t packet[96];
    size_t size;
    ZWJ_SCENARIO_CHECK(zworldjoin_baseline_next(publisher, packet, sizeof packet, &size));
    memcpy(&zwj_before, &memory->client, sizeof zwj_before);
    zwj_write16(packet + 8, (uint16_t)(count + 1));
    seal_packet(packet, size);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_baseline(&memory->client, packet, size));
    ZWJ_SCENARIO_CHECK(client_unchanged(&zwj_before));
    zwj_write16(packet + 8, (uint16_t)count);
    seal_packet(packet, size);
    return zworldjoin_accept_baseline(&memory->client, packet, size);
}

static bool scale_buffer_deltas(uint8_t packet[ZWORLDJOIN_MAX_PACKET], size_t *size)
{
    const size_t count = ZWORLDJOIN_MAX_ENTITIES;
    struct zwj_negative_memory *memory = &zwj_negative;
    for (size_t i = 0; i < count; ++i) {
        memory->states[i] = (zrep_state){
            .position = {{(double)i / 4 + 1, 2, 3}},
            .velocity = {{1, 2, 3}},
            .rotation = {{1, 0, 0, 0}},
            .flags = (uint32_t)i + 1
        };
    }
    ZWJ_SCENARIO_CHECK(!zworldjoin_publish_delta(&memory->publisher, memory->states,
                        count + 1, 11, 1, packet, ZWORLDJOIN_MAX_PACKET, size));
    ZWJ_SCENARIO_CHECK(*size == 0 && memory->publisher.published_deltas == 0);
    for (uint32_t tick = 11; tick <= 13; ++tick) {
        ZWJ_SCENARIO_CHECK(zworldjoin_publish_delta(&memory->publisher, memory->states,
                            count, tick, 1, packet, ZWORLDJOIN_MAX_PACKET, size));
        ZWJ_SCENARIO_CHECK(zworldjoin_accept_delta(&memory->client, packet, *size));
    }
    ZWJ_SCENARIO_CHECK(*size == ZWORLDJOIN_MAX_PACKET && memory->client.pending_count == 3);
    memcpy(&zwj_before, &memory->client, sizeof zwj_before);
    zwj_write32(packet + 8, 14);
    zwj_write16(packet + 12, ZWORLDJOIN_MAX_ENTITIES + 1);
    seal_packet(packet, *size);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_delta(&memory->client, packet, *size));
    return client_unchanged(&zwj_before);
}

static bool scale_finish_baseline(void)
{
    const size_t count = ZWORLDJOIN_MAX_ENTITIES;
    struct zwj_negative_memory *memory = &zwj_negative;
    struct zworldjoin_client *client = &memory->client;
    for (size_t i = 1; i < count; ++i)
        ZWJ_SCENARIO_CHECK(accept_next_baseline());
    uint8_t packet[96];
    size_t size = 1;
    ZWJ_SCENARIO_CHECK(!zworldjoin_baseline_next(&memory->publisher, packet,
                                                sizeof packet, &size) && size == 0);
    ZWJ_SCENARIO_CHECK(client->phase == ZWORLDJOIN_SYNCHRONIZED && client->tick == 13 &&
                       client->received_count == count && client->local_slot == count - 1 &&
                       client->prediction_active && client->pending_count == 0);
    uint64_t expected = zworldjoin_world_digest(memory->states, memory->ids, memory->regions,
                                                count, 13, client->config.replication);
    uint64_t actual = zworldjoin_world_digest(client->world, client->ids, client->regions,
                                              count, client->tick, client->config.replication);
    return expected && actual == expected;
}

static bool scale_world(void)
{
    static uint8_t packet[ZWORLDJOIN_MAX_PACKET];
    size_t size;
    ZWJ_SCENARIO_CHECK(scale_setup() && scale_begin_baseline());
    ZWJ_SCENARIO_CHECK(scale_buffer_deltas(packet, &size) && scale_finish_baseline());
    memcpy(&zwj_before, &zwj_negative.client, sizeof zwj_before);
    ZWJ_SCENARIO_CHECK(!zworldjoin_accept_delta(&zwj_negative.client, packet, size));
    return client_unchanged(&zwj_before);
}

static bool report_ok(const struct zwj_scenario_report *r)
{
    if (r->join_tick != 120 || r->synchronized_tick <= r->join_tick ||
        r->recovered_tick != r->synchronized_tick + 35)
        return false;
    if (r->baseline_chunks < 2 || r->max_chunk > 96 || !r->buffered_deltas)
        return false;
    return r->throttled && r->replayed_inputs == 2 && r->snapped &&
           r->handed_off && r->expired_rejected;
}

int main(void)
{
    struct zwj_scenario_report report;
    if (!guards() || !baseline_rejections() || !foreign_epoch_rejection() ||
        !session_guards() || !reconnect_during_baseline() ||
        !skip_malformed_pending_delta() || !scale_world() || !zwj_scenario_run(&report) ||
        !report_ok(&report))
        return 1;
    printf("%016" PRIx64 "\n", report.digest);
    return report.digest == ZWORLDJOIN_GOLDEN_DIGEST ? 0 : 1;
}
