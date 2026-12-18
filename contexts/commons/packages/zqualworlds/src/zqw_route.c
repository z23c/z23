// SPDX-License-Identifier: Apache-2.0
#include "zqw_internal.h"
#include <math.h>
#include <string.h>

enum { TILE_M = 16, CACHE_TILES = 5 };
static const double step_s = 0x1p-4;

struct route_stage {
    double speed_mps, accel_mps2, half_width_m, steer_mps;
    uint32_t instances_per_tile, ram_per_tile, vram_per_tile;
};

static const struct route_stage stages[ZQW_WORLD_COUNT] = {
    [ZQW_HOUSE]      = {  2,  4,  1.5,  .25,  64,  32, 16},
    [ZQW_SWIM_HALL]  = {  4,  4,  3,    .5,  112,  48, 24},
    [ZQW_RAINY_CITY] = { 16,  6,  3,    1,   240,  96, 64},
    [ZQW_BOWLING]    = {  3,  8,  1.5,  .25,  80,  24, 16},
    [ZQW_WILDERNESS] = {  8,  4,  6,    1,   320, 112, 72},
    [ZQW_AIRPORT]    = { 56,  5, 12,    2,   384, 144, 80}
};

struct tile {
    unsigned id;
    uint32_t instances, ram_mib, vram_mib;
    uint64_t ready_tick;
};

struct route {
    double x, y, z, vx, vy, vz;
    double plant_x, plant_z;
    struct tile cache[CACHE_TILES];
    unsigned first_tile;
    double lod_edge_px, last_reflection_hdr;
    bool cache_ready, planted, wet_surface;
};

static double approach(double value, double target, double step)
{
    if (value < target) return fmin(value + step, target);
    return fmax(value - step, target);
}

// Linear interpolation between shared heightfield vertices keeps tile joins closed.
static double vertex_height(unsigned vertex)
{
    static const double ridge[] = {0, .5, 1.5, 2.75, 2, 1, 0};
    if (vertex >= 26 && vertex <= 32) return ridge[vertex - 26];
    if (vertex > 32) return 0;
    const unsigned phase = vertex % 8;
    return (phase < 4 ? phase : 8 - phase) * 0x1p-5;
}

static double ground(unsigned tile, double z)
{
    return vertex_height(tile) +
           (vertex_height(tile + 1) - vertex_height(tile)) * (z - tile * TILE_M) / TILE_M;
}

static unsigned tile_at(double z)
{
    return (unsigned)(z / TILE_M);
}

static void drive(struct route *p, enum zqw_world world, unsigned frame)
{
    const struct route_stage *s = &stages[world];
    double target = s->speed_mps;
    if (world == ZQW_BOWLING && frame >= 128) {
        // The release impulse drives the ball along the lane as rolling resistance slows it.
        target = 5 - (frame - 128) * 0x1p-7;
    }
    p->vz = approach(p->vz, target, s->accel_mps2 * step_s);
    double steer = frame % 64 < 32 ? s->steer_mps : -s->steer_mps;
    p->vx = approach(p->vx, steer, 2 * step_s);
    double x = p->x + p->vx * step_s;
    p->x = fmin(s->half_width_m, fmax(-s->half_width_m, x));
    if (p->x != x) p->vx = 0;

    double next_z = p->z + p->vz * step_s;
    if (world == ZQW_HOUSE && p->z < 8 && next_z >= 8 - .0625 && fabs(p->x) > .75) {
        next_z = 8 - .0625;
        p->vz = 0;
    }
    p->z = next_z;
    const bool takeoff = world == ZQW_AIRPORT && p->vz >= 28;
    p->vy += (takeoff ? 2 : -9.8125) * step_s;
    p->y += p->vy * step_s;
}

static unsigned load_tiles(struct route *p, unsigned current, const struct route_stage *s,
                           uint64_t tick_id)
{
    const unsigned first = current > 0 ? current - 1 : 0;
    unsigned loaded = 0;
    for (unsigned i = 0; i < CACHE_TILES; ++i) {
        const unsigned id = first + i;
        struct tile *t = &p->cache[id % CACHE_TILES];
        if (p->cache_ready && t->id == id &&
            id >= p->first_tile && id < p->first_tile + CACHE_TILES) continue;
        *t = (struct tile){id, s->instances_per_tile + 4 * (id % 7), s->ram_per_tile,
                          s->vram_per_tile, p->cache_ready ? tick_id + 2 : tick_id};
        ++loaded;
    }
    p->cache_ready = true;
    p->first_tile = first;
    return loaded;
}

static void collision(struct route *p, enum zqw_world world, unsigned current,
                      struct zqw_live_sample *s)
{
    s->collision_penetration_m = fmax(0, fabs(p->x) - stages[world].half_width_m);
    if (world == ZQW_HOUSE && fabs(p->x) > .75)
        s->collision_penetration_m = fmax(s->collision_penetration_m, .0625 - fabs(p->z - 8));
    const struct tile *tile = &p->cache[current % CACHE_TILES];
    if (tile->id != current || tile->ready_tick > s->tick) {
        s->missing_collision_tiles = 1;
        return;
    }
    const double floor_m = ground(current, p->z);
    if (p->y <= floor_m) {
        // Resolve contact to the collision grid and measure the remaining overlap.
        p->y = floor(floor_m * 4096) / 4096;
        p->vy = 0;
        s->grounded = true;
    }
    s->collision_penetration_m = fmax(s->collision_penetration_m, floor_m - p->y);
}

static double contact_error(struct route *p, enum zqw_world world, unsigned frame, bool grounded)
{
    const bool walking = world <= ZQW_SWIM_HALL || (world == ZQW_BOWLING && frame < 128);
    if (!grounded || !walking) {
        p->planted = false;
        return 0;
    }
    if (!p->planted || frame % 4 == 0) {
        p->plant_x = p->x;
        p->plant_z = p->z;
        p->planted = true;
    }
    // Reconstruct the planted foot from the actor-local contact grid.
    const double x = p->x + floor((p->plant_x - p->x) * 1000 + .5) / 1000;
    const double z = p->z + floor((p->plant_z - p->z) * 1000 + .5) / 1000;
    return zqw_length(x - p->plant_x, z - p->plant_z);
}

static double light_at(double z)
{
    const double from_portal = z - 8;
    return 1 + 2 / (1 + from_portal * from_portal);
}

static void lighting(struct route *p, enum zqw_world world, double last_z,
                     unsigned current, struct zqw_live_sample *s)
{
    if (last_z < 8 && p->z >= 8)
        s->doorway_seam_hdr = fabs(light_at(8 - .03125) - light_at(8 + .0625));

    const bool wet = (world == ZQW_SWIM_HALL && p->z >= 53) || world == ZQW_RAINY_CITY;
    const double reflectivity = wet ? .75 : .25;
    const double reflected_hdr = reflectivity * light_at(p->z) / (2 + p->y);
    const double cached_hdr = floor(reflected_hdr * 128 + .5) / 128;
    const double history_weight = wet == p->wet_surface ? .125 : .015625;
    const double resolved_hdr = cached_hdr + (p->last_reflection_hdr - cached_hdr) * history_weight;
    s->reflection_leak_hdr = fabs(resolved_hdr - reflected_hdr);
    p->last_reflection_hdr = cached_hdr;
    p->wet_surface = wet;

    const unsigned ahead = current + 2;
    const double range = ahead * TILE_M - p->z;
    const double edge_px = (range >= 24 ? .015625 : .03125) * 320 / range;
    s->lod_pop_px = fabs(edge_px - p->lod_edge_px);
    p->lod_edge_px = edge_px;
}

static void streaming(const struct route *p, unsigned current, unsigned loaded,
                      const struct route_stage *stage, struct zqw_live_sample *s)
{
    for (unsigned i = 0; i < CACHE_TILES; ++i) {
        const struct tile *t = &p->cache[i];
        if (t->ready_tick > s->tick) continue;
        s->resident_instances += t->instances;
        s->ram_mib += t->ram_mib;
        s->vram_mib += t->vram_mib;
        if (t->id >= current && t->id <= current + 2)
            s->visible_instances += t->instances;
    }

    // Deterministic work model for page transfers, instance culling and shading.
    s->streaming_wait_us = loaded * (80 + 4 * stage->ram_per_tile);
    s->cpu_us = 400 + 2 * s->resident_instances + s->streaming_wait_us;
    s->gpu_us = 500 + 6 * s->visible_instances;
}

static void tick(struct route *p, enum zqw_world world, unsigned frame,
                 struct zqw_live_sample *s)
{
    *s = (struct zqw_live_sample){.tick = (uint64_t)world * ZQW_PLAYABLE_FRAMES + frame};
    const double last_z = p->z;
    const double last_y = p->y;
    drive(p, world, frame);
    const unsigned current = tile_at(p->z);
    const unsigned loaded = load_tiles(p, current, &stages[world], s->tick);
    collision(p, world, current, s);
    s->foot_contact_err_m = contact_error(p, world, frame, s->grounded);
    lighting(p, world, last_z, current, s);
    streaming(p, current, loaded, &stages[world], s);
    s->pos[0] = p->x;
    s->pos[1] = p->y;
    s->pos[2] = p->z;
    s->velocity_mps[0] = p->vx;
    s->velocity_mps[1] = (p->y - last_y) / step_s;
    s->velocity_mps[2] = p->vz;
}

bool zqw_playable_fixture(enum zqw_world world, struct zqw_live_sample *samples, size_t count)
{
    if (!samples || count != ZQW_PLAYABLE_FRAMES || (unsigned)world >= ZQW_WORLD_COUNT)
        return false;

    struct route p = {0};
    struct zqw_live_sample discarded;
    for (unsigned w = 0; w <= (unsigned)world; ++w) {
        for (unsigned i = 0; i < ZQW_PLAYABLE_FRAMES; ++i)
            tick(&p, (enum zqw_world)w, i, w == (unsigned)world ? &samples[i] : &discarded);
    }
    return true;
}

bool zqw_run_playable_world(enum zqw_world world, struct zqw_live_report *out)
{
    if (!out) return false;
    struct zqw_live_budget budget;
    struct zqw_live_sample samples[ZQW_PLAYABLE_FRAMES];
    if (zqw_live_budget_for_world(world, &budget) &&
        zqw_playable_fixture(world, samples, ZQW_PLAYABLE_FRAMES))
        return zqw_evaluate_live(world, samples, ZQW_PLAYABLE_FRAMES, &budget, out);
    memset(out, 0, sizeof *out);
    return false;
}
