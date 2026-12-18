/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSWIM_SHORELINE_H
#define ZSWIM_SHORELINE_H

#include "zswim/zswim.h"

#include <math.h>
#include <stdio.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #expr); \
    return false; \
} } while (0)

static const struct zchar_plane shore_planes[] = {
    {{0.0, 1.0, 0.25}, 1.5},
    {{0.0, 1.0, 0.0}, -4.0},
};
static const struct zchar_world shore_world = {.planes = shore_planes, .plane_count = 2};
static const struct zswim_water river = {.density = 1000.0, .current = {0.6, 0.0, 0.0}};
static const double tick = 1.0 / 120.0;

struct shoreline {
    struct zswim_state s;
    struct zcontract_digest digest;
};

static bool start(struct shoreline *scene, double y, double z)
{
    REQUIRE(zswim_init(&scene->s, 0.16, 1.8, 110.0) == ZCONTRACT_OK);
    scene->s.character.position[1] = y;
    scene->s.character.position[2] = z;
    zcontract_digest_init(&scene->digest);
    return true;
}

static void sample(struct zcontract_digest *digest, double value)
{
    uint64_t bits = (uint64_t)llround(value * 100000.0);
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(bits >> (i * 8));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static bool in_unit(double value)
{
    return value >= 0.0 && value <= 1.0;
}

static bool observe(struct shoreline *scene)
{
    const struct zswim_state *s = &scene->s;
    const double data[] = {s->mode, s->immersion, s->oxygen, s->stroke_phase,
                           s->pitch, s->roll, s->splash_speed,
                           s->character.position[0], s->character.position[1],
                           s->character.position[2], s->character.velocity[0],
                           s->character.velocity[1], s->character.velocity[2]};
    REQUIRE(in_unit(s->immersion) && in_unit(s->oxygen));
    REQUIRE(s->stroke_phase >= 0.0 && s->stroke_phase < 1.0);
    for (size_t i = 0; i < sizeof data / sizeof *data; ++i) {
        REQUIRE(isfinite(data[i]) && fabs(data[i]) < 10000.0);
        sample(&scene->digest, data[i]);
    }
    return true;
}

static bool advance(struct shoreline *scene, struct zswim_input in,
                    const struct zswim_water *water)
{
    enum zcontract_err err = zswim_step(&scene->s, &in, &shore_world, water, tick);
    REQUIRE(err == ZCONTRACT_OK);
    return observe(scene);
}

static bool shore_entry(struct shoreline *scene)
{
    struct zswim_state *s = &scene->s;
    REQUIRE(start(scene, 1.5, 0.0));
    struct zswim_input walk = {.land.move = {0.0, 1.0}};
    double last = s->character.walk_speed + 1e-9;
    int wading = 0;
    for (int i = 0; i < 2000 && s->mode != ZSWIM_SURFACE_SWIM; ++i) {
        REQUIRE(advance(scene, walk, &river));
        if (s->mode == ZSWIM_WADING) {
            REQUIRE(s->character.grounded);
            double speed = hypot(s->character.velocity[0], s->character.velocity[2]);
            REQUIRE(speed <= last + 1e-8);
            last = speed;
            ++wading;
        }
    }
    REQUIRE(s->mode == ZSWIM_SURFACE_SWIM && wading > 120 && last < 1.1);
    REQUIRE(fabs(-s->character.position[1] - 0.68 * s->character.height) < 0.04);
    for (int i = 0; i < 40; ++i) {
        struct zswim_water wave = river;
        wave.water_y = i % 2 ? 0.05 : -0.05;
        REQUIRE(advance(scene, (struct zswim_input){0}, &wave));
        REQUIRE(s->mode == ZSWIM_SURFACE_SWIM);
    }
    return true;
}

static bool dive_and_recover(struct shoreline *scene)
{
    struct zswim_state *s = &scene->s;
    REQUIRE(start(scene, -1.4, 30.0));
    double low = 0.0, high = -4.0;
    for (int i = 0; i < 2880; ++i) {
        REQUIRE(advance(scene, (struct zswim_input){0}, &river));
        if (i > 2400) {
            low = fmin(low, s->character.position[1]);
            high = fmax(high, s->character.position[1]);
        }
    }
    REQUIRE(s->mode == ZSWIM_SURFACE_SWIM && high - low < 0.01 && s->oxygen == 1.0);
    REQUIRE(s->character.velocity[0] > 0.57 && s->character.velocity[0] < 0.61);
    REQUIRE(s->character.position[0] > 5.0);
    double before = s->character.position[1];
    double oxygen = s->oxygen;
    for (int i = 0; i < 720; ++i) {
        struct zswim_input dive = {.dive = true, .throttle = 1.0, .pitch = -0.8, .yaw = 0.5};
        REQUIRE(advance(scene, dive, &river));
        REQUIRE(s->oxygen <= oxygen && s->pitch == dive.pitch);
        oxygen = s->oxygen;
    }
    REQUIRE(s->mode == ZSWIM_SUBMERGED_DIVE && oxygen < 0.60 && oxygen > 0.50);
    REQUIRE(s->character.position[1] < before - 0.8);
    for (int i = 0; i < 1200; ++i)
        REQUIRE(advance(scene, (struct zswim_input){0}, &river));
    REQUIRE(s->mode == ZSWIM_SURFACE_SWIM && s->oxygen == 1.0);
    return true;
}

static bool splash_and_exit(struct shoreline *scene)
{
    struct zswim_state *s = &scene->s;
    REQUIRE(start(scene, 3.0, 25.0));
    double min_y = 3.0, splash = 0.0;
    int events = 0;
    for (int i = 0; i < 1200; ++i) {
        REQUIRE(advance(scene, (struct zswim_input){0}, &river));
        min_y = fmin(min_y, s->character.position[1]);
        splash = fmax(splash, s->splash_speed);
        events += s->splash_speed > 0.0;
    }
    REQUIRE(events == 1 && splash > 7.0 && splash < 8.3);
    REQUIRE(min_y > -4.0 && min_y < -1.4 && s->mode == ZSWIM_SURFACE_SWIM);
    const struct zswim_input toward_shore = {.throttle = 1.0, .land.move = {0.0, -1.0}};
    int exit_ticks = 0;
    for (int i = 0; i < 5000 && s->mode != ZSWIM_DRY; ++i) {
        REQUIRE(advance(scene, toward_shore, &river));
        if (s->mode == ZSWIM_WATER_EXIT) {
            REQUIRE(s->character.grounded);
            ++exit_ticks;
        }
    }
    REQUIRE(exit_ticks > 120 && s->mode == ZSWIM_DRY && s->character.grounded);
    return true;
}

#endif
