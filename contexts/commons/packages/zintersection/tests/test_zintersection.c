/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zcontract/zcontract.h"
#include "zintersection/zintersection.h"

static const struct zix_config signal_config = {
    .control = ZIX_SIGNALIZED, .approaches = 15,
    .green_s = 2, .yellow_s = 1, .all_red_s = 1,
    .walk_s = 1.5, .flashing_s = 1.5, .extension_s = 1,
};
static const struct zix_route north = {ZIX_N, ZIX_THROUGH};
static const struct zix_route east = {ZIX_E, ZIX_THROUGH};
static const struct zix_route crossing = {ZIX_N, ZIX_CROSSWALK};

static enum zix_indication indication(const struct zix_junction *j, struct zix_route route)
{
    enum zix_indication out;
    assert(zix_get_indication(j, route, &out) == ZIX_OK);
    return out;
}

static struct zix_route route_at(unsigned i)
{
    return (struct zix_route){i / 4u, i % 4u};
}

static bool active(uint8_t light)
{
    return light == ZIX_GREEN || light == ZIX_WALK || light == ZIX_FLASHING_DONT_WALK;
}

static bool conflicts(const struct zix_junction *j, struct zix_route a, struct zix_route b)
{
    bool out;
    assert(zix_conflicts(j, a, b, &out) == ZIX_OK);
    return out;
}

static unsigned sample(const struct zix_junction *j, struct zcontract_digest *digest)
{
    uint8_t lights[16];
    unsigned green = 0;
    for (unsigned i = 0; i < 16; ++i) {
        lights[i] = indication(j, route_at(i));
        if (lights[i] == ZIX_GREEN || lights[i] == ZIX_WALK) green |= 1u << i;
    }
    for (unsigned i = 0; i < 16; ++i) {
        if (!active(lights[i])) continue;
        for (unsigned k = i + 1; k < 16; ++k)
            if (active(lights[k])) assert(!conflicts(j, route_at(i), route_at(k)));
    }
    assert(zcontract_digest_update(digest, lights, sizeof lights) == ZCONTRACT_OK);
    return green;
}

static void assert_corridor(const struct zix_junction *j, enum zix_indication n,
                            enum zix_indication e)
{
    assert(indication(j, north) == n);
    assert(indication(j, east) == e);
}

static void preemption(struct zix_junction *j, struct zcontract_digest *digest)
{
    assert(zix_preempt(j, east) == ZIX_OK);
    static const enum zix_indication expected[][2] = {
        {ZIX_YELLOW, ZIX_RED}, {ZIX_YELLOW, ZIX_RED}, {ZIX_RED, ZIX_RED},
        {ZIX_RED, ZIX_RED}, {ZIX_RED, ZIX_GREEN},
    };
    for (size_t i = 0; i < sizeof expected / sizeof expected[0]; ++i) {
        assert(zix_step(j, 0.5, 0) == ZIX_OK);
        assert_corridor(j, expected[i][0], expected[i][1]);
        sample(j, digest);
    }
    assert(indication(j, (struct zix_route){ZIX_W, ZIX_THROUGH}) == ZIX_RED);
}

static void signal_cycles(struct zcontract_digest *digest)
{
    struct zix_junction j;
    assert(zix_init(&j, &signal_config) == ZIX_OK);
    assert(conflicts(&j, north, east));
    assert(conflicts(&j, north, crossing));
    assert(conflicts(&j, north, (struct zix_route){ZIX_S, ZIX_LEFT}));
    assert(!conflicts(&j, north, (struct zix_route){ZIX_S, ZIX_THROUGH}));

    static const unsigned masks[] = {0x0505, 0x0002, 0x0200, 0x5050, 0x0020, 0x2000, 0x8888};
    for (unsigned i = 0; i < 3u * 56u; ++i) {
        unsigned phase = (i % 56u) / 8u;
        unsigned tick = i % 8u;
        unsigned ticks_open = phase == 6 ? 3u : 4u;
        assert(sample(&j, digest) == (tick < ticks_open ? masks[phase] : 0u));
        assert(zix_step(&j, 0.5, 0) == ZIX_OK);
    }
    assert(sample(&j, digest) == masks[0]);
    preemption(&j, digest);
}

static void signal_extension_and_box(void)
{
    struct zix_junction j;
    unsigned demand = zix_movement_bit(ZIX_N, ZIX_THROUGH);
    assert(zix_init(&j, &signal_config) == ZIX_OK);
    assert(zix_step(&j, 2, demand) == ZIX_OK);
    assert_corridor(&j, ZIX_GREEN, ZIX_RED);
    assert(zix_arrive(&j, (struct zix_arrival){1, 0, north}) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_OK);
    assert(zix_step(&j, 1, demand) == ZIX_OK);
    assert_corridor(&j, ZIX_YELLOW, ZIX_RED);
    assert(zix_step(&j, 100, 0) == ZIX_OK);
    assert_corridor(&j, ZIX_RED, ZIX_RED);
    assert(zix_preempt(&j, east) == ZIX_OK);
    assert(zix_step(&j, 100, 0) == ZIX_OK);
    assert_corridor(&j, ZIX_RED, ZIX_RED);
    assert(zix_release(&j, 1) == ZIX_OK);
    assert(zix_step(&j, 0.5, 0) == ZIX_OK);
    assert_corridor(&j, ZIX_RED, ZIX_GREEN);
}

static void preemption_during_walk(void)
{
    struct zix_junction j;
    assert(zix_init(&j, &signal_config) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){1, 0, north}) == ZIX_OK);
    for (unsigned i = 0; i < 48; ++i) {
        if (indication(&j, north) != ZIX_GREEN)
            assert(zix_request_entry(&j, 1, true, false) == ZIX_DENIED);
        assert(zix_step(&j, 0.5, 0) == ZIX_OK);
    }
    assert(indication(&j, crossing) == ZIX_WALK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_DENIED);
    assert(zix_preempt(&j, east) == ZIX_OK);
    assert(zix_step(&j, 1, 0) == ZIX_OK);
    assert(indication(&j, crossing) == ZIX_WALK);
    assert(zix_step(&j, 0.5, 0) == ZIX_OK);
    assert(indication(&j, crossing) == ZIX_FLASHING_DONT_WALK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_DENIED);
    assert(zix_step(&j, 1, 0) == ZIX_OK);
    assert(indication(&j, crossing) == ZIX_FLASHING_DONT_WALK);
    assert(zix_step(&j, 0.5, 0) == ZIX_OK);
    assert(indication(&j, crossing) == ZIX_DONT_WALK);
    assert(indication(&j, east) == ZIX_RED);
    assert(zix_step(&j, 1, 0) == ZIX_OK);
    assert(indication(&j, east) == ZIX_GREEN);
}

static void stop_ties(struct zcontract_digest *digest)
{
    struct zix_junction j;
    struct zix_config cfg = signal_config;
    cfg.control = ZIX_ALL_WAY_STOP;
    assert(zix_init(&j, &cfg) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){1, 7, {ZIX_E, ZIX_THROUGH}}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){2, 7, {ZIX_W, ZIX_THROUGH}}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){3, 7, {ZIX_N, ZIX_THROUGH}}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){4, 7, {ZIX_S, ZIX_THROUGH}}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){5, 8, {ZIX_E, ZIX_THROUGH}}) == ZIX_OK);
    const uint8_t order[] = {1, 4, 2, 3, 5};
    for (size_t i = 0; i < sizeof order; ++i) {
        for (size_t k = i + 1; k < sizeof order; ++k)
            assert(zix_request_entry(&j, order[k], true, false) == ZIX_DENIED);
        unsigned char before[sizeof j];
        memcpy(before, &j, sizeof j);
        assert(zix_request_entry(&j, order[i], false, false) == ZIX_DENIED);
        assert(memcmp(before, &j, sizeof j) == 0);
        assert(zix_request_entry(&j, order[i], true, false) == ZIX_OK);
        if (i + 1 < sizeof order)
            assert(zix_request_entry(&j, order[i + 1], true, false) == ZIX_DENIED);
        assert(zix_release(&j, order[i]) == ZIX_OK);
        assert(zcontract_digest_update(digest, &order[i], 1) == ZCONTRACT_OK);
    }
}

static void same_approach_fifo(void)
{
    struct zix_junction j;
    struct zix_config cfg = signal_config;
    cfg.control = ZIX_ALL_WAY_STOP;
    assert(zix_init(&j, &cfg) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){99, 0, north}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){1, 0, north}) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_DENIED);
    assert(zix_request_entry(&j, 99, true, false) == ZIX_OK);
    assert(zix_release(&j, 99) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_OK);
}

static void other_controls(void)
{
    struct zix_junction j;
    struct zix_config cfg = signal_config;
    cfg.control = ZIX_TWO_WAY_STOP;
    cfg.priority_approaches = 5;
    assert(zix_init(&j, &cfg) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){1, 1, east}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){2, 2, north}) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_DENIED);
    assert(zix_request_crosswalk(&j, ZIX_N) == ZIX_OK);
    assert(indication(&j, crossing) == ZIX_WALK);
    assert(zix_request_entry(&j, 2, true, false) == ZIX_DENIED);
    assert(zix_release_crosswalk(&j, ZIX_N) == ZIX_OK);
    assert(zix_request_entry(&j, 2, true, false) == ZIX_OK);
    assert(zix_request_crosswalk(&j, ZIX_N) == ZIX_DENIED);
    assert(zix_release(&j, 2) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_OK);

    cfg.control = ZIX_ROUNDABOUT;
    cfg.priority_approaches = 0;
    cfg.approaches = 7;
    assert(zix_init(&j, &cfg) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){1, 0, east}) == ZIX_INVALID);
    assert(zix_arrive(&j, (struct zix_arrival){1, 0, north}) == ZIX_OK);
    assert(zix_arrive(&j, (struct zix_arrival){2, 1, {ZIX_E, ZIX_RIGHT}}) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, true) == ZIX_DENIED);
    assert(zix_request_entry(&j, 2, true, false) == ZIX_OK);
    assert(zix_release(&j, 2) == ZIX_OK);
    assert(zix_request_entry(&j, 1, true, false) == ZIX_OK);
}

static void three_leg_signals(void)
{
    for (unsigned missing = 0; missing < 4; ++missing) {
        struct zix_junction j;
        struct zix_config cfg = signal_config;
        cfg.approaches ^= zix_approach_bit(missing);
        assert(zix_init(&j, &cfg) == ZIX_OK);
        for (unsigned tick = 0; tick < 56; ++tick) {
            enum zix_indication out = ZIX_WALK;
            struct zix_route absent = {missing, ZIX_CROSSWALK};
            assert(zix_get_indication(&j, absent, &out) == ZIX_INVALID);
            assert(out == ZIX_WALK);
            assert(zix_step(&j, 0.5, 0) == ZIX_OK);
        }
    }
}

static void invalid_configs(struct zix_junction *j, const unsigned char *before)
{
    const struct { size_t field; double value; } cases[] = {
        {offsetof(struct zix_config, green_s), 0},
        {offsetof(struct zix_config, green_s), NAN},
        {offsetof(struct zix_config, yellow_s), 0},
        {offsetof(struct zix_config, all_red_s), 0},
        {offsetof(struct zix_config, all_red_s), INFINITY},
        {offsetof(struct zix_config, walk_s), -1},
        {offsetof(struct zix_config, flashing_s), NAN},
        {offsetof(struct zix_config, extension_s), INFINITY},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        struct zix_config cfg = signal_config;
        memcpy((unsigned char *)&cfg + cases[i].field, &cases[i].value, sizeof(double));
        assert(zix_init(j, &cfg) == ZIX_INVALID);
        assert(memcmp(before, j, sizeof *j) == 0);
    }
    struct zix_config cfg = signal_config;
    cfg.control = (enum zix_control)99;
    assert(zix_init(j, &cfg) == ZIX_INVALID);
    assert(memcmp(before, j, sizeof *j) == 0);
}

static void invalid_calls(void)
{
    struct zix_junction j;
    assert(zix_init(&j, &signal_config) == ZIX_OK);
    unsigned char before[sizeof j];
    memcpy(before, &j, sizeof j);
    invalid_configs(&j, before);
    const double bad_dt[] = {0, -1, NAN, INFINITY, -INFINITY};
    for (size_t i = 0; i < sizeof bad_dt / sizeof bad_dt[0]; ++i) {
        assert(zix_step(&j, bad_dt[i], 0) == ZIX_INVALID);
        assert(memcmp(before, &j, sizeof j) == 0);
    }
    assert(zix_init(NULL, &signal_config) == ZIX_INVALID);
    assert(zix_init(&j, NULL) == ZIX_INVALID);
    assert(zix_step(NULL, 0.5, 0) == ZIX_INVALID);
    assert(zix_step(&j, 0.5, zix_movement_bit(ZIX_N, ZIX_CROSSWALK)) == ZIX_INVALID);
    assert(zix_preempt(&j, (struct zix_route){(enum zix_approach)99, ZIX_THROUGH}) == ZIX_INVALID);
    assert(zix_arrive(&j, (struct zix_arrival){1, 0, {ZIX_N, (enum zix_movement)99}}) == ZIX_INVALID);
    assert(memcmp(before, &j, sizeof j) == 0);

    for (uint64_t i = 1; i <= ZIX_QUEUE_CAPACITY; ++i)
        assert(zix_arrive(&j, (struct zix_arrival){i, 0, north}) == ZIX_OK);
    memcpy(before, &j, sizeof j);
    assert(zix_arrive(&j, (struct zix_arrival){ZIX_QUEUE_CAPACITY + 1u, 0, north}) == ZIX_FULL);
    assert(memcmp(before, &j, sizeof j) == 0);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    signal_cycles(&digest);
    signal_extension_and_box();
    preemption_during_walk();
    stop_ties(&digest);
    same_approach_fifo();
    other_controls();
    three_leg_signals();
    invalid_calls();
    uint64_t result = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", result);
    assert(result == UINT64_C(0x3b6b05cc6779ccf0));
    return 0;
}
