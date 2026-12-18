/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Firework shells burst into sparks over an exhaust jet for four seconds.
 */
#include "zparticle/zparticle.h"

#include <inttypes.h>
#include <stdio.h>

#define CAP 4096

static float field[9][CAP];
static uint8_t rgba[CAP][4];
static uint32_t seed[CAP], flags[CAP], order[CAP], scratch[CAP];
static zptc_event events[64];

int main(void)
{
    zptc_pool pool = {field[0], field[1], field[2], field[3], field[4],
                      field[5], field[6], field[7], field[8], rgba, seed,
                      flags, 0, CAP};
    const zptc_emitter_desc shell = {
        .shape = ZPTC_SHAPE_CONE_JET, .direction = {0, 1, 0},
        .half_angle = 0.2f, .speed_min = 12, .speed_max = 16,
        .lifetime_min = 0.9f, .lifetime_max = 1.3f, .size = 0.3f,
        .rgba = {255, 240, 200, 255}, .flags = ZPTC_FLAG_BURST_ON_DEATH};
    const zptc_emitter_desc exhaust = {
        .shape = ZPTC_SHAPE_CONE_JET, .origin = {3, 2, 0},
        .direction = {0, -1, 0}, .half_angle = 0.25f,
        .speed_min = 4, .speed_max = 7, .lifetime_min = 0.4f,
        .lifetime_max = 0.8f, .size = 0.15f, .rgba = {255, 120, 30, 200},
        .rate = 600};
    const zptc_sub_emitter burst = {
        .desc = {.shape = ZPTC_SHAPE_SPHERE_SHELL, .radius = 0.1f,
                 .speed_min = 3, .speed_max = 6, .lifetime_min = 0.8f,
                 .lifetime_max = 1.6f, .size = 0.08f,
                 .rgba = {80, 180, 255, 255}},
        .count = 120};
    const zptc_plane ground = {{0, 1, 0}, 0, 0.4f, 0.3f};
    zptc_emitter_state shells, jet, sparks;
    zptc_emitter_seed(&shells, 1);
    zptc_emitter_seed(&jet, 2);
    zptc_emitter_seed(&sparks, 3);
    const zptc_world world = {
        .forces = {.gravity = {0, -9.81f, 0}, .drag = 0.5f,
                   .curl_strength = 0.8f, .curl_frequency = 0.6f},
        .planes = &ground, .plane_count = 1,
        .on_death = &burst, .sub_state = &sparks,
        .events = events, .event_capacity = 64};
    size_t bursts = 0, hits = 0, peak = 0;
    for (int step = 0; step < 240; step++) {
        const float dt = 1.0f / 60.0f;
        zptc_step_stats stats;
        if (step % 30 == 0 &&
            zptc_burst(&pool, &shell, &shells, 2, NULL) != ZPTC_OK)
            return 1;
        if (zptc_emit(&pool, &exhaust, &jet, dt, NULL) != ZPTC_OK ||
            zptc_step(&pool, &world, dt, &stats) != ZPTC_OK)
            return 1;
        bursts += stats.sub_spawned / burst.count;
        hits += stats.hits;
        peak = pool.alive > peak ? pool.alive : peak;
    }
    const float camera[3] = {0, 8, 30};
    uint64_t digest;
    if (zptc_depth_sort(&pool, camera, order, scratch) != ZPTC_OK ||
        zptc_digest(&pool, &digest) != ZPTC_OK)
        return 1;
    printf("alive=%zu peak=%zu bursts=%zu ground_hits=%zu digest=%016" PRIx64
           "\n", pool.alive, peak, bursts, hits, digest);
    return 0;
}
