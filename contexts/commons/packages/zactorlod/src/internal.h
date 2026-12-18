/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZACTORLOD_INTERNAL_H
#define ZACTORLOD_INTERNAL_H

#include "zactorlod/zactorlod.h"

#include <math.h>

#define LOD_RADIUS 0.32
#define LOD_SPEED 1.6
#define LOD_WORLD_LIMIT 1000000.0

typedef struct {
    zactorlod_vec center;
    size_t district;
    unsigned phase;
    zactorlod_activity activity;
} lod_schedule;

static inline zactorlod_vec lod_add(zactorlod_vec a, zactorlod_vec b)
{
    return (zactorlod_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline zactorlod_vec lod_sub(zactorlod_vec a, zactorlod_vec b)
{
    return (zactorlod_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline zactorlod_vec lod_scale(zactorlod_vec a, double t)
{
    return (zactorlod_vec){a.x * t, a.y * t, a.z * t};
}

static inline double lod_dot(zactorlod_vec a, zactorlod_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline double lod_dist2(zactorlod_vec a, zactorlod_vec b)
{
    zactorlod_vec d = lod_sub(a, b);
    return lod_dot(d, d);
}

static inline bool lod_in_view(zactorlod_vec delta, zactorlod_vec view)
{
    double dot = lod_dot(delta, view);
    return dot >= 0 && 4 * dot * dot >= lod_dot(delta, delta) * lod_dot(view, view);
}

static inline bool lod_near_hero(const zactorlod *city, const zactorlod_input *input,
                                 zactorlod_vec position)
{
    zactorlod_vec delta = lod_sub(position, input->player);
    double dist = lod_dot(delta, delta);
    double range = city->config.hero_enter * city->config.hero_enter;
    return dist <= range && (dist <= range * 0.25 || lod_in_view(delta, input->view));
}

bool lod_check_init(const zactorlod *city, const zactorlod_config *config,
                    const zactorlod_world *world, uint64_t *total);
bool lod_check_step(const zactorlod *city, const zactorlod_input *input,
                    zss_shed_plan *plan);
lod_schedule lod_get_schedule(const zactorlod *city, size_t home, unsigned archetype,
                              unsigned minute);
zactorlod_vec lod_lane(lod_schedule schedule, unsigned archetype, uint32_t rank, uint32_t count);
uint64_t lod_tally(zactorlod *city, unsigned minute);
void lod_materialize(zactorlod *city, const zactorlod_input *input);
void lod_dematerialize(zactorlod *city, zactorlod_actor *actor);
bool lod_spawn_clear(const zactorlod *city, const zactorlod_input *input,
                     zactorlod_vec position);
void lod_move(zactorlod *city, const zactorlod_input *input, unsigned stride);

#endif
