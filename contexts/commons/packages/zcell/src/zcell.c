/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * World setup and the per-tick streaming update. */
#include "zcell_internal.h"

#include <stdbool.h>

int zcell_coord_compare(zcell_coord a, zcell_coord b)
{
    if (a.z != b.z)
        return a.z < b.z ? -1 : 1;
    if (a.y != b.y)
        return a.y < b.y ? -1 : 1;
    if (a.x != b.x)
        return a.x < b.x ? -1 : 1;
    return 0;
}

int zcell_world_init(zcell_world *world, const zcell_config *config,
                     zcell_record *records, size_t capacity)
{
    if (!world || !records || capacity == 0)
        return ZCELL_ERR_ARG;
    int status = zcell_config_check(config);
    if (status != ZCELL_OK)
        return status;
    for (size_t i = 0; i < capacity; ++i)
        records[i] = (zcell_record){0};
    *world = (zcell_world){.config = *config, .records = records,
                           .capacity = capacity};
    return ZCELL_OK;
}

static void try_evict(zcell_world *world, zcell_record *r, double path_d,
                      zcell_update_stats *stats)
{
    if (path_d <= world->config.unload_radius)
        return;
    if (r->pin_count > 0 || r->dirty)
        return;
    zcell_apply(world, r, ZCELL_EVICTING);
    stats->evicting++;
}

static void step(zcell_world *world, zcell_record *r, const zcell_path *path,
                 zcell_update_stats *stats)
{
    const zcell_config *c = &world->config;
    double d = zcell_distance(c, r->coord, path->start);
    double path_d = zcell_path_distance(c, r->coord, path);
    bool near = d <= c->active_radius;
    switch (r->state) {
    case ZCELL_PREFETCHING:
        try_evict(world, r, path_d, stats);
        break;
    case ZCELL_RESIDENT:
    case ZCELL_DORMANT:
        if (near) {
            zcell_apply(world, r, ZCELL_ACTIVE);
            stats->activated++;
        } else {
            try_evict(world, r, path_d, stats);
        }
        break;
    case ZCELL_ACTIVE:
        if (d > c->active_radius + (c->unload_radius - c->load_radius)) {
            zcell_apply(world, r, ZCELL_DORMANT);
            stats->deactivated++;
        }
        break;
    default:
        break;
    }
}

int zcell_update(zcell_world *world, zcell_vec3 player, zcell_vec3 velocity,
                 zcell_update_stats *stats)
{
    if (!world || !stats)
        return ZCELL_ERR_ARG;
    zcell_path path;
    int status = zcell_path_make(&world->config, player, velocity, &path);
    if (status != ZCELL_OK)
        return status;
    *stats = (zcell_update_stats){0};
    for (size_t i = 0; i < world->capacity; ++i)
        step(world, &world->records[i], &path, stats);
    return ZCELL_OK;
}
