/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNB_INTERNAL_H
#define ZNB_INTERNAL_H

#include "znavbake/znavbake.h"
#include <math.h>
#include <string.h>

enum { ZNB_EAST = 1, ZNB_WEST, ZNB_NORTH, ZNB_SOUTH };
extern const int znb_dx[5], znb_dy[5], znb_reverse[5];

static inline size_t znb_slot(int tx, int ty)
{
    return (size_t)(ty * ZNVM_GRID + tx);
}

static inline bool znb_inside(const znb_cache *cache, int tx, int ty)
{
    return tx >= 0 && ty >= 0
        && tx < cache->config.tiles_x && ty < cache->config.tiles_y;
}

static inline bool znb_step(double a, double b, double climb)
{
    return isfinite(a) && isfinite(b) && fabs(a - b) <= climb;
}

static inline bool znb_live(const znb_cache *cache)
{
    return cache && cache->mesh && cache->graph && cache->obstacles;
}

bool znb_valid_box(znb_box box);
bool znb_cylinder_hits(znb_box box, int x, int y, int side, double radius);
bool znb_valid_geometry(const znb_geometry *geometry);
znb_status znb_prepare(const znb_cache *cache, const znb_geometry *geometry,
                       int tx, int ty, znb_workspace *work, znb_candidate *out);
znb_status znb_rectangles(znb_candidate *candidate, double climb);
znb_status znb_install(znb_cache *cache, const znb_candidate *candidate);
void znb_graph_init(znb_cache *cache);
void znb_graph_sync(znb_cache *cache, int tx, int ty);

#endif
