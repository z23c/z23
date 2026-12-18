/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/shoreline.h"

#include <float.h>
#include <inttypes.h>
#include <string.h>

static double invalid_after_move(double x, double z, const void *ctx)
{
    (void)x;
    (void)ctx;
    return z == 0.0 ? 0.0 : NAN;
}

static bool rejected(struct zswim_state *s, const struct zswim_input *in,
                     const struct zchar_world *world, const struct zswim_water *w,
                     double dt)
{
    unsigned char before[sizeof *s];
    memcpy(before, s, sizeof before);
    REQUIRE(zswim_step(s, in, world, w, dt) != ZCONTRACT_OK);
    REQUIRE(memcmp(before, s, sizeof before) == 0);
    return true;
}

static bool invalid_controls(void)
{
    struct shoreline sc;
    REQUIRE(start(&sc, 1.5, 0.0));
    struct zswim_state *s = &sc.s;
    struct zswim_input in = {.land.move = {0.0, 1.0}};
    const double steps[] = {0.0, -tick, NAN, INFINITY, 0.251, DBL_MIN};
    REQUIRE(zswim_step(NULL, &in, &shore_world, &river, tick) == ZCONTRACT_INVALID_ARG);
    REQUIRE(rejected(s, NULL, &shore_world, &river, tick));
    REQUIRE(rejected(s, &in, NULL, &river, tick));
    REQUIRE(rejected(s, &in, &shore_world, NULL, tick));
    for (size_t i = 0; i < sizeof steps / sizeof *steps; ++i)
        REQUIRE(rejected(s, &in, &shore_world, &river, steps[i]));
    struct zswim_water w = river;
    w.height = invalid_after_move;
    REQUIRE(rejected(s, &in, &shore_world, &w, 0.05));
    in.yaw = INFINITY;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    in.yaw = 0.0;
    in.pitch = NAN;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    in.pitch = 0.0;
    in.land.move[0] = NAN;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    return true;
}

static bool invalid_properties(void)
{
    struct shoreline sc;
    REQUIRE(start(&sc, 0.0, 30.0));
    struct zswim_state *s = &sc.s;
    struct zswim_input in = {0};
    const struct zswim_water bad_water[] = {
        {.density = 0.0}, {.density = -1.0}, {.density = INFINITY},
        {.density = 1000.0, .water_y = NAN},
        {.density = 1000.0, .current = {0.0, INFINITY, 0.0}},
    };
    for (size_t i = 0; i < sizeof bad_water / sizeof *bad_water; ++i)
        REQUIRE(rejected(s, &in, &shore_world, &bad_water[i], tick));
    const struct zswim_state valid = *s;
    *s = valid; s->mass = 0.0;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    *s = valid; s->character.radius = -0.1;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    *s = valid; s->character.height = NAN;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    *s = valid; s->character.height = 0.0;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    *s = valid; s->character.position[1] = NAN;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    *s = valid; s->character.velocity[0] = INFINITY;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    *s = valid; s->character.position[1] = -2.0;
    s->character.coyote_remaining = NAN;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    s->character.coyote_remaining = 0.0;
    s->character.jump_buffer_remaining = INFINITY;
    REQUIRE(rejected(s, &in, &shore_world, &river, tick));
    return true;
}

static bool invalid_init(void)
{
    struct zswim_state s;
    REQUIRE(zswim_init(&s, 0.16, 1.8, 110.0) == ZCONTRACT_OK);
    unsigned char before[sizeof s];
    memcpy(before, &s, sizeof before);
    REQUIRE(zswim_init(&s, 0.5, 0.5, 110.0) == ZCONTRACT_INVALID_ARG);
    REQUIRE(memcmp(before, &s, sizeof before) == 0);
    return true;
}

static double wave_height(double x, double z, const void *ctx)
{
    const double *amplitude = ctx;
    return *amplitude * cos(x + z);
}

static bool exact_caps(void)
{
    struct zswim_state s;
    REQUIRE(zswim_init(&s, 0.25, 0.50, 60.0) == ZCONTRACT_OK);
    const struct zchar_world empty = {0};
    const struct zswim_input in = {0};
    double amplitude = 0.125;
    struct zswim_water w = {.density = 1000.0, .height = wave_height, .context = &amplitude};
    s.character.gravity = 0.0;
    REQUIRE(zswim_step(&s, &in, &empty, &w, tick) == ZCONTRACT_OK);
    REQUIRE(fabs(s.immersion - 0.15625) < 1e-12);
    amplitude = 0.375;
    REQUIRE(zswim_step(&s, &in, &empty, &w, tick) == ZCONTRACT_OK);
    REQUIRE(fabs(s.immersion - 0.84375) < 1e-12);
    REQUIRE(zswim_init(&s, 0.25, 1.50, 60.0) == ZCONTRACT_OK);
    s.character.gravity = 0.0;
    amplitude = 0.25;
    REQUIRE(zswim_step(&s, &in, &empty, &w, tick) == ZCONTRACT_OK);
    REQUIRE(fabs(s.immersion - 0.125) < 1e-12);
    amplitude = 0.75;
    REQUIRE(zswim_step(&s, &in, &empty, &w, tick) == ZCONTRACT_OK);
    REQUIRE(fabs(s.immersion - 0.5) < 1e-12);
    return true;
}

static bool dock_exit(void)
{
    struct zswim_state s;
    REQUIRE(zswim_init(&s, 0.16, 1.8, 110.0) == ZCONTRACT_OK);
    s.character.position[1] = -0.50;
    s.character.position[2] = 0.34;
    const struct zchar_aabb dock = {{-2.0, -4.0, -3.0}, {2.0, 0.10, 0.0}};
    const struct zchar_world world = {.aabbs = &dock, .aabb_count = 1};
    const struct zswim_input in = {.throttle = 1.0, .climb = true};
    for (int i = 0; i < 360 && !s.character.grounded; ++i)
        REQUIRE(zswim_step(&s, &in, &world, &river, tick) == ZCONTRACT_OK);
    REQUIRE(s.character.grounded && s.mode == ZSWIM_DRY);
    REQUIRE(s.character.position[1] >= dock.max[1] - 1e-8);
    return true;
}

int main(void)
{
    struct shoreline scene;
    if (!shore_entry(&scene))
        return 1;
    uint64_t digest = zcontract_digest_finish(&scene.digest);
    if (!dive_and_recover(&scene))
        return 1;
    digest ^= zcontract_digest_finish(&scene.digest);
    if (!splash_and_exit(&scene))
        return 1;
    digest ^= zcontract_digest_finish(&scene.digest);
    printf("%016" PRIx64 "\n", digest);
    if (!invalid_controls() || !invalid_properties() || !invalid_init() ||
        !exact_caps() || !dock_exit())
        return 1;
    const uint64_t golden = UINT64_C(0xf87ed58ac9ac4c25);
    return digest != golden;
}
