/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparticle/zparticle.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CAP 2048

static int failures;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                 \
        }                                                               \
    } while (0)

typedef struct {
    float f[9][CAP];
    uint8_t rgba[CAP][4];
    uint32_t seed[CAP], flags[CAP];
} storage;

static storage store_a, store_b;
static zptc_event events[CAP];
static uint32_t order[CAP], scratch[CAP];

static zptc_pool bind(storage *s)
{
    return (zptc_pool){s->f[0], s->f[1], s->f[2], s->f[3], s->f[4], s->f[5],
                       s->f[6], s->f[7], s->f[8], s->rgba, s->seed, s->flags,
                       0, CAP};
}

static zptc_emitter_desc point(float x, float y, float z, float life,
                               uint32_t flags)
{
    return (zptc_emitter_desc){.shape = ZPTC_SHAPE_POINT,
                               .origin = {x, y, z},
                               .direction = {0, 1, 0},
                               .lifetime_min = life, .lifetime_max = life,
                               .size = 0.1f, .rgba = {255, 128, 0, 255},
                               .flags = flags};
}

static zptc_sub_emitter sparks(size_t count)
{
    zptc_sub_emitter s = {.desc = point(0, 0, 0, 0.5f, 0), .count = count,
                          .min_speed = 1.0f};
    s.desc.shape = ZPTC_SHAPE_SPHERE_SHELL;
    s.desc.speed_min = 1.0f;
    s.desc.speed_max = 2.0f;
    return s;
}

static void check_live(const zptc_pool *p)
{
    CHECK(p->alive <= p->capacity);
    CHECK(zptc_pool_check(p) == ZPTC_OK);
}

/* Ten thousand bursts over 120 steps; every birth and death is accounted. */
static uint64_t churn(storage *s, uint64_t seed, size_t *total_died)
{
    zptc_pool p = bind(s);
    zptc_emitter_state state, sub_state;
    zptc_emitter_seed(&state, seed);
    zptc_emitter_seed(&sub_state, seed + 1);
    zptc_sub_emitter on_death = sparks(2), on_hit = sparks(1);
    zptc_attractor well = {{0, 2, 0}, 4.0f, 0.25f};
    zptc_vortex spin = {{0, 0, 0}, {0, 1, 0}, 2.0f, 0.5f};
    zptc_plane floor_plane = {{0, 1, 0}, 0.0f, 0.5f, 0.2f};
    zptc_sphere ball = {{1, 1, 0}, 0.5f, 0.8f, 0.1f};
    zptc_world w = {
        .forces = {.gravity = {0, -9.8f, 0}, .drag = 0.4f,
                   .attractors = &well, .attractor_count = 1,
                   .vortices = &spin, .vortex_count = 1,
                   .curl_strength = 1.5f, .curl_frequency = 0.8f,
                   .curl_seed = 7},
        .planes = &floor_plane, .plane_count = 1,
        .spheres = &ball, .sphere_count = 1,
        .on_death = &on_death, .on_hit = &on_hit,
        .sub_state = &sub_state, .events = events, .event_capacity = CAP};
    size_t bursts = 0, spawned_total = 0;
    for (int step = 0; step < 120; step++) {
        size_t before = p.alive, born = 0;
        while (bursts < (size_t)(step + 1) * 10000u / 120u) {
            zptc_emitter_desc d = point(0, 1.5f, 0, 0.05f,
                                        bursts % 3 == 0 ? 3u : 0u);
            d.shape = (zptc_shape)(bursts % 4);
            d.radius = 0.2f;
            d.extent[0] = d.extent[2] = 0.3f;
            d.half_angle = 0.6f;
            d.speed_max = 5.0f;
            d.lifetime_max = 0.9f;
            size_t made = 0;
            CHECK(zptc_burst(&p, &d, &state, 1 + bursts % 2, &made) == ZPTC_OK);
            born += made;
            bursts++;
        }
        zptc_step_stats stats;
        CHECK(zptc_step(&p, &w, 1.0f / 60.0f, &stats) == ZPTC_OK);
        CHECK(p.alive == before + born - stats.died + stats.sub_spawned);
        check_live(&p);
        *total_died += stats.died;
        spawned_total += born + stats.sub_spawned;
    }
    CHECK(bursts == 10000);
    CHECK(spawned_total == *total_died + p.alive);
    uint64_t digest = 0;
    CHECK(zptc_digest(&p, &digest) == ZPTC_OK);
    return digest;
}

static void test_churn_and_determinism(void)
{
    size_t died_a = 0, died_b = 0, died_c = 0;
    uint64_t a = churn(&store_a, 11, &died_a);
    uint64_t b = churn(&store_b, 11, &died_b);
    CHECK(a == b && died_a == died_b && died_a > 5000);
    CHECK(churn(&store_b, 12, &died_c) != a);
}

/* A death moves every field of the last particle into the vacated slot. */
static void test_swap_compact(void)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state;
    zptc_emitter_seed(&state, 3);
    for (int i = 0; i < 4; i++) {
        zptc_emitter_desc d = point((float)i, 0, 0, i == 1 ? 0.05f : 5.0f, 0);
        d.size = (float)(i + 1);
        d.rgba[0] = (uint8_t)i;
        CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_OK);
    }
    uint32_t last_seed = p.seed[3];
    zptc_world w = {0};
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_OK);
    CHECK(p.alive == 3);
    CHECK(p.pos_x[1] == 3.0f && p.size[1] == 4.0f && p.rgba[1][0] == 3 &&
          p.seed[1] == last_seed && p.lifetime[1] == 5.0f);
}

/* Divergence uses twice the curl's own step, so it is not an identity. */
static void test_curl_divergence(void)
{
    const double h = 2e-3;
    double worst = 0.0, strongest = 0.0;
    for (int i = 0; i < 500; i++) {
        double p[3] = {(i % 10) * 0.73 - 3.1, (i / 10 % 10) * 0.59 - 2.7,
                       (i / 100) * 1.37 - 3.3};
        double div = 0.0, v[3];
        for (int k = 0; k < 3; k++) {
            double hi[3], lo[3], q[3] = {p[0], p[1], p[2]};
            q[k] = p[k] + h;
            CHECK(zptc_curl(99, 1.0, q, hi) == ZPTC_OK);
            q[k] = p[k] - h;
            CHECK(zptc_curl(99, 1.0, q, lo) == ZPTC_OK);
            div += (hi[k] - lo[k]) / (2.0 * h);
        }
        CHECK(zptc_curl(99, 1.0, p, v) == ZPTC_OK);
        worst = fmax(worst, fabs(div));
        strongest = fmax(strongest, fabs(v[0]) + fabs(v[1]) + fabs(v[2]));
    }
    CHECK(worst < 1e-4);
    CHECK(strongest > 0.5);
}

/* Drop from 2 above the surface at g=10, e=0.5: rebound apex is 0.5. */
static void drop(const zptc_world *base, float surface)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state, sub_state;
    zptc_emitter_seed(&state, 5);
    zptc_emitter_seed(&sub_state, 6);
    zptc_emitter_desc d = point(0, surface + 2.0f, 0, 3.0f,
                                ZPTC_FLAG_BURST_ON_HIT);
    CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_OK);
    zptc_sub_emitter on_hit = sparks(17);
    on_hit.desc.flags = 0;
    zptc_world w = *base;
    w.forces.gravity[1] = -10.0f;
    w.on_hit = &on_hit;
    w.sub_state = &sub_state;
    w.events = events;
    w.event_capacity = CAP;
    size_t hits = 0, sub = 0;
    float apex = 0.0f;
    for (int step = 0; step < 100; step++) {
        zptc_step_stats stats;
        CHECK(zptc_step(&p, &w, 0.01f, &stats) == ZPTC_OK);
        sub += stats.sub_spawned;
        if (stats.hits && !hits) {
            float y = p.pos_y[0] - surface, vy = p.vel_y[0];
            CHECK(vy > 0.0f);
            /* Energy after the bounce equals e^2 of the energy before. */
            CHECK(fabsf(y + vy * vy / 20.0f - 0.5f) < 1e-4f);
            CHECK(sub == 17 && p.alive == 18 && p.age[17] == 0.0f);
            /* Keep the parent alone so later contacts are only its own. */
            p.alive = 1;
        }
        hits += stats.hits;
        if (hits)
            apex = fmaxf(apex, p.pos_y[0] - surface);
    }
    CHECK(hits >= 1 && sub == 17);
    CHECK(fabsf(apex - 0.5f) < 1e-3f);
}

static void test_bounce_and_sub_emitters(void)
{
    zptc_plane ground = {{0, 1, 0}, 0.0f, 0.5f, 0.0f};
    zptc_world w = {.planes = &ground, .plane_count = 1};
    drop(&w, 0.0f);
    zptc_sphere dome = {{0, -3, 0}, 3.0f, 0.5f, 0.0f};
    zptc_world s = {.spheres = &dome, .sphere_count = 1};
    drop(&s, 0.0f);

    /* Friction scales the tangential speed once: 4 * (1 - 0.25). */
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state, sub_state;
    zptc_emitter_seed(&state, 8);
    zptc_emitter_seed(&sub_state, 9);
    zptc_emitter_desc d = point(0, 0.01f, 0, 1.0f, 0);
    CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_OK);
    p.vel_x[0] = 4.0f;
    p.vel_y[0] = -2.0f;
    ground.friction = 0.25f;
    CHECK(zptc_step(&p, &w, 0.01f, NULL) == ZPTC_OK);
    CHECK(fabsf(p.vel_x[0] - 3.0f) < 1e-5f && fabsf(p.vel_y[0] - 1.0f) < 1e-5f);

    /* Death trigger spawns exactly its count at the place of death. */
    p = bind(&store_a);
    d = point(2, 3, 4, 0.05f, ZPTC_FLAG_BURST_ON_DEATH);
    CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_OK);
    zptc_sub_emitter shell = sparks(32);
    shell.desc.shape = ZPTC_SHAPE_POINT;
    zptc_world boom = {.on_death = &shell, .sub_state = &sub_state,
                       .events = events, .event_capacity = CAP};
    zptc_step_stats stats;
    CHECK(zptc_step(&p, &boom, 0.1f, &stats) == ZPTC_OK);
    CHECK(stats.died == 1 && stats.sub_spawned == 32 && p.alive == 32);
    CHECK(p.pos_x[31] == 2.0f && p.pos_y[31] == 3.0f && p.pos_z[31] == 4.0f);
}

static void test_rate_and_softening(void)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state;
    zptc_emitter_seed(&state, 4);
    zptc_emitter_desc d = point(0, 0, 0, 10.0f, 0);
    d.rate = 100.0f;
    size_t total = 0, made = 0;
    for (int i = 0; i < 8; i++) {
        CHECK(zptc_emit(&p, &d, &state, 0.125f, &made) == ZPTC_OK);
        CHECK(made == (i % 2 ? 13u : 12u));
        total += made;
    }
    CHECK(total == 100 && p.alive == 100);
    CHECK(zptc_burst(&p, &d, &state, CAP, &made) == ZPTC_OK);
    CHECK(made == CAP - 100 && p.alive == CAP);

    /* A particle on the attractor center feels no singular force. */
    zptc_attractor well = {{0, 0, 0}, -50.0f, 0.1f};
    zptc_world w = {.forces = {.attractors = &well, .attractor_count = 1}};
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_OK);
    CHECK(p.vel_x[0] == 0.0f && p.vel_y[0] == 0.0f);
    check_live(&p);
}

static void test_depth_sort(void)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state;
    zptc_emitter_seed(&state, 21);
    zptc_emitter_desc d = point(0, 0, 0, 1.0f, 0);
    d.shape = ZPTC_SHAPE_BOX_VOLUME;
    d.extent[0] = d.extent[1] = d.extent[2] = 10.0f;
    CHECK(zptc_burst(&p, &d, &state, 1001, NULL) == ZPTC_OK);
    const float camera[3] = {1.0f, 2.0f, 30.0f};
    CHECK(zptc_depth_sort(&p, camera, order, scratch) == ZPTC_OK);
    static uint8_t seen[CAP];
    double previous = INFINITY;
    for (size_t i = 0; i < p.alive; i++) {
        uint32_t n = order[i];
        CHECK(n < p.alive && !seen[n]);
        seen[n] = 1;
        double x = (double)p.pos_x[n] - 1.0, y = (double)p.pos_y[n] - 2.0;
        double z = (double)p.pos_z[n] - 30.0;
        double depth = x * x + y * y + z * z;
        CHECK(depth <= previous);
        previous = depth;
    }
    CHECK(zptc_depth_sort(&p, camera, order, order) == ZPTC_ERR_ALIAS);
}

static void test_fail_closed(void)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state;
    zptc_emitter_seed(&state, 2);
    zptc_emitter_desc d = point(0, 1, 0, 1.0f, 0);
    CHECK(zptc_burst(&p, &d, &state, 5, NULL) == ZPTC_OK);
    uint64_t before = 0, after = 0;
    CHECK(zptc_digest(&p, &before) == ZPTC_OK);
    zptc_world w = {0};
    CHECK(zptc_step(&p, &w, 0.0f, NULL) == ZPTC_ERR_ARGS);
    CHECK(zptc_step(&p, &w, NAN, NULL) == ZPTC_ERR_NONFINITE);
    CHECK(zptc_step(&p, &w, INFINITY, NULL) == ZPTC_ERR_NONFINITE);
    w.forces.gravity[1] = INFINITY;
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_ERR_NONFINITE);
    w = (zptc_world){0};
    zptc_attractor well = {{0, 0, 0}, 1.0f, 0.0f};
    w.forces.attractors = &well;
    w.forces.attractor_count = 1;
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_ERR_ARGS);
    w = (zptc_world){0};
    zptc_sub_emitter shell = sparks(1);
    zptc_emitter_state sub_state = {1, 0.0};
    w.on_death = &shell;
    w.sub_state = &sub_state;
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_ERR_ARGS);
    w.events = (zptc_event *)(void *)p.pos_x;
    w.event_capacity = 4;
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_ERR_ALIAS);
    w.events = events;
    shell.desc.speed_max = 1e30f; /* would overflow a new particle */
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_ERR_ARGS);
    d.speed_max = NAN;
    CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_ERR_NONFINITE);
    d = point(0, 1, 0, 0.0f, 0);
    CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_ERR_ARGS);
    CHECK(zptc_digest(&p, &after) == ZPTC_OK && after == before);
    zptc_pool aliased = p;
    aliased.pos_y = aliased.pos_x;
    CHECK(zptc_pool_check(&aliased) == ZPTC_ERR_ALIAS);
    p.vel_z[2] = NAN;
    w = (zptc_world){0};
    CHECK(zptc_step(&p, &w, 0.1f, NULL) == ZPTC_ERR_NONFINITE);
    CHECK(p.age[0] == 0.0f);
}
/* A spawned count inside the pool object is refused before any mutation. */
static void test_spawned_alias(void)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state;
    zptc_emitter_seed(&state, 2);
    zptc_emitter_desc d = point(0, 1, 0, 1.0f, 0);
    d.rate = 100.0f;
    CHECK(zptc_burst(&p, &d, &state, 5, NULL) == ZPTC_OK);
    const uint64_t rng = state.rng;
    const double owed = state.owed;
    CHECK(zptc_burst(&p, &d, &state, 1, &p.alive) == ZPTC_ERR_ALIAS);
    CHECK(zptc_burst(&p, &d, &state, 1, &p.capacity) == ZPTC_ERR_ALIAS);
    CHECK(zptc_emit(&p, &d, &state, 0.125f, &p.alive) == ZPTC_ERR_ALIAS);
    CHECK(zptc_emit(&p, &d, &state, 0.125f, &p.capacity) == ZPTC_ERR_ALIAS);
    CHECK(p.alive == 5 && p.capacity == CAP);
    CHECK(state.rng == rng && state.owed == owed);
}

/* Finite inputs that overflow must fail without writing the output. */
static void test_curl_overflow(void)
{
    const double point_max[3] = {DBL_MAX, 0.0, 0.0};
    const double frequencies[] = {2.0 /* scaling overflows */,
                                  1.0 /* wave phase overflows */};
    for (int i = 0; i < 2; i++) {
        double out[3] = {7.0, 8.0, 9.0};
        CHECK(zptc_curl(99, frequencies[i], point_max, out) ==
              ZPTC_ERR_NONFINITE);
        CHECK(out[0] == 7.0 && out[1] == 8.0 && out[2] == 9.0);
    }
}

/* Leaving the surface at vy=1 under g=10 returns at t=0.2 inside one step:
 * with e=0.5 the rebound at vy=0.5 peaks at 0.0125 exactly at t=0.25. */
static void departing_return(const zptc_world *base)
{
    zptc_pool p = bind(&store_a);
    zptc_emitter_state state;
    zptc_emitter_seed(&state, 5);
    zptc_emitter_desc d = point(0, 0, 0, 1.0f, 0);
    CHECK(zptc_burst(&p, &d, &state, 1, NULL) == ZPTC_OK);
    p.vel_y[0] = 1.0f;
    zptc_world w = *base;
    w.forces.gravity[1] = -10.0f;
    zptc_step_stats stats;
    CHECK(zptc_step(&p, &w, 0.25f, &stats) == ZPTC_OK);
    CHECK(stats.hits == 1);
    CHECK(fabsf(p.pos_y[0] - 0.0125f) < 1e-6f);
    CHECK(fabsf(p.vel_y[0]) < 1e-5f);
}

static void test_departing_return(void)
{
    const zptc_plane ground = {{0, 1, 0}, 0.0f, 0.5f, 0.0f};
    zptc_world w = {.planes = &ground, .plane_count = 1};
    departing_return(&w);
    const zptc_sphere dome = {{0, -3, 0}, 3.0f, 0.5f, 0.0f};
    zptc_world s = {.spheres = &dome, .sphere_count = 1};
    departing_return(&s);
}

int main(void)
{
    test_churn_and_determinism();
    test_swap_compact();
    test_curl_divergence();
    test_bounce_and_sub_emitters();
    test_rate_and_softening();
    test_depth_sort();
    test_fail_closed();
    test_spawned_alias();
    test_curl_overflow();
    test_departing_return();
    if (failures) {
        fprintf(stderr, "zparticle: %d failure(s)\n", failures);
        return 1;
    }
    puts("zparticle: all tests passed");
    return 0;
}
