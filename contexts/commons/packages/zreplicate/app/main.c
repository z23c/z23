/* SPDX-License-Identifier: Apache-2.0 */
#include "zreplicate/zreplicate.h"
#include <inttypes.h>
#include <stdio.h>
#include <math.h>
#include <string.h>

static int snapshot_demo(void)
{
    zrep_state old = {.rotation = {{0, 0, 0, 1}}}, next = old, received;
    next.position.v[0] = 3.5;
    zrep_context ctx = {&old, 1, 41, {{128, 20}, {32, 16}}};
    uint8_t packet[256] = {0};
    uint32_t tick;
    size_t n = zrep_delta_encode(ctx, &next, 42, packet, sizeof packet);
    if (!n || !zrep_delta_decode(ctx, packet, n, &received, &tick)) return 1;
    printf("tick=%" PRIu32 " x=%.3f bytes=%zu digest=%08" PRIx32 "\n",
           tick, received.position.v[0], n, zrep_digest(packet, n - 4));
    return tick != 42 || received.position.v[0] < 3.499 || received.position.v[0] > 3.501;
}

static struct zrep_codec self_codec(void)
{
    struct zrep_codec codec;
    memset(&codec, 0, sizeof codec);
    codec.position_min = -128.0f;
    codec.position_max = 128.0f;
    codec.scale_min = 0.0f;
    codec.scale_max = 4.0f;
    codec.velocity_min = -50.0f;
    codec.velocity_max = 50.0f;
    codec.position_bits = 16;
    codec.scale_bits = 12;
    codec.velocity_bits = 12;
    codec.quaternion_bits = 12;
    return codec;
}

static struct zrep_entity_state self_entity(void)
{
    struct zrep_entity_state state;
    memset(&state, 0, sizeof state);
    state.id = 7;
    state.transform.rotation.w = 1.0f;
    state.transform.scale.x = 1.0f;
    state.transform.scale.y = 1.0f;
    state.transform.scale.z = 1.0f;
    state.health = 100;
    return state;
}

static int self_delta(void)
{
    struct zrep_snapshot frames[2];
    struct zrep_entity_state storage[2];
    struct zrep_entity_state baseline = self_entity();
    struct zrep_entity_state current = baseline;
    struct zrep_entity_state decoded;
    struct zrep_ring ring;
    struct zrep_codec codec = self_codec();
    uint8_t packet[ZREP_MAX_DELTA_BYTES];
    size_t written = 0;
    uint32_t dirty = 0;
    current.transform.position.x = 4.0f;
    current.health = 80;
    if (!zrep_ring_init(&ring, frames, 2, storage, 1))
        return 1;
    if (!zrep_ring_push(&ring, 1, &baseline, 1))
        return 1;
    if (!zrep_ring_push(&ring, 2, &current, 1))
        return 1;
    if (!zrep_encode_delta(&ring, 2, 1, 7, &codec, packet, sizeof packet,
                           &written, &dirty))
        return 1;
    if (dirty != (ZREP_FIELD_POSITION | ZREP_FIELD_HEALTH))
        return 1;
    if (!zrep_decode_delta(packet, written, &codec, &baseline, NULL, NULL))
        return 1;
    decoded = baseline;
    if (decoded.health != 80 || fabsf(decoded.transform.position.x - 4.0f) > 0.01f)
        return 1;
    return 0;
}

static int self_interest(void)
{
    struct zrep_interest_item items[2];
    struct zrep_interest_result results[2];
    struct zrep_interest_config config;
    size_t count = 0;
    memset(items, 0, sizeof items);
    items[0].state = self_entity();
    items[0].state.id = 10;
    items[0].state.transform.position.x = 1.0f;
    items[0].priority = 2.0f;
    items[0].encoded_bytes = 20;
    items[1].state = self_entity();
    items[1].state.id = 20;
    items[1].state.transform.position.x = 50.0f;
    items[1].priority = 1.0f;
    items[1].encoded_bytes = 30;
    memset(&config, 0, sizeof config);
    config.radius = 20.0f;
    config.byte_budget = 20;
    if (!zrep_interest_filter(items, 2, &config, results, 2, &count, NULL))
        return 1;
    if (count != 1 || results[0].entity_id != 10)
        return 1;
    return 0;
}

static int selftest(void)
{
    if (self_delta() || self_interest()) {
        fprintf(stderr, "zreplicate selftest failed\n");
        return 1;
    }
    printf("zreplicate selftest ok\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 1) return snapshot_demo();
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zreplicate selftest\n");
    return 2;
}
