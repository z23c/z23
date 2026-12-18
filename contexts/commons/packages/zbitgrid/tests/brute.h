/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_TEST_BRUTE_H
#define ZBITGRID_TEST_BRUTE_H

#include "model.h"

#include <math.h>

/* Dense references. They know nothing about skipping. */

/* Start voxel and per-axis step of a ray the dense walk accepts: a finite
   origin inside the grid and a direction with at least one nonzero part. */
static inline bool zbt_brute_start(const struct zbt_model *m, const struct zbitgrid_ray *ray,
                                   int32_t pos[3], int32_t step[3])
{
    bool moving = false;
    for (unsigned a = 0; a < 3; ++a) {
        double o = ray->origin[a], d = ray->dir[a];
        if (!isfinite(o) || !isfinite(d) || !(o >= 0.0 && o < (double)m->dim[a]))
            return false;
        moving = moving || d != 0.0;
        step[a] = (int32_t)((d > 0.0) - (d < 0.0));
        pos[a] = (int32_t)floor(o);
    }
    return moving;
}

/* Lowest axis with a nonzero direction, replaced only by a strictly earlier crossing. */
static inline unsigned zbt_brute_axis(const int32_t step[3], const double crossing[3])
{
    unsigned a = 2;
    if (step[0] != 0)
        a = 0;
    else if (step[1] != 0)
        a = 1;
    for (unsigned i = 0; i < 3; ++i)
        if (crossing[i] < crossing[a])
            a = i;
    return a;
}

/* What the dense walk passes through. Voxels are counted one by one; a brick
   or root cell is counted when the walk enters it (a straight ray enters a
   box once). layout only classifies; occupancy always comes from the model. */
struct zbt_walk_stats {
    uint32_t voxels_empty_bricks, bricks, voxels_empty_cells, cells, bricks_open;
    uint32_t last_brick, last_cell;
};

static inline uint32_t zbt_box_index(const uint32_t cdim[3], const int32_t pos[3], unsigned shift)
{
    uint32_t x = (uint32_t)pos[0] >> shift, y = (uint32_t)pos[1] >> shift, z = (uint32_t)pos[2] >> shift;
    return x + cdim[0] * (y + cdim[1] * z);
}

static inline void zbt_walk_classify(const struct zbitgrid *layout, const int32_t pos[3],
                                     struct zbt_walk_stats *st)
{
    uint32_t brick = zbt_box_index(layout->cdim, pos, 2);
    uint32_t cell = zbt_box_index(layout->rdim, pos, 4);
    bool brick_empty = layout->map[brick] == ZBITGRID_EMPTY;
    bool cell_empty = layout->root[cell] == 0;
    st->voxels_empty_bricks += brick_empty;
    st->voxels_empty_cells += cell_empty;
    if (brick != st->last_brick) {
        st->last_brick = brick;
        st->bricks += brick_empty;
        st->bricks_open += brick_empty && !cell_empty;
    }
    if (cell != st->last_cell) {
        st->last_cell = cell;
        st->cells += cell_empty;
    }
}

static inline bool zbt_pos_inside(const struct zbt_model *m, const int32_t pos[3])
{
    return pos[0] >= 0 && pos[1] >= 0 && pos[2] >= 0 && pos[0] < (int32_t)m->dim[0] &&
           pos[1] < (int32_t)m->dim[1] && pos[2] < (int32_t)m->dim[2];
}

/* Voxel by voxel through the dense model: every voxel on the ray is tested.
   When stats is given it is reset and filled, and layout must be given. */
static inline bool zbt_brute_ray(const struct zbt_model *m, const struct zbitgrid_ray *ray,
                                 struct zbitgrid_hit *out, const struct zbitgrid *layout,
                                 struct zbt_walk_stats *stats)
{
    struct zbitgrid_hit hit = {{0, 0, 0}, 0.0, 0, 0};
    int32_t pos[3], step[3];
    double arrival = 0.0;
    bool found = false;
    if (stats) {
        memset(stats, 0, sizeof *stats);
        stats->last_brick = ZBITGRID_EMPTY;
        stats->last_cell = ZBITGRID_EMPTY;
    }
    if (!zbt_brute_start(m, ray, pos, step)) {
        *out = hit;
        return false;
    }
    while (zbt_pos_inside(m, pos)) {
        if (stats)
            zbt_walk_classify(layout, pos, stats);
        if (zbt_get(m, (uint32_t)pos[0], (uint32_t)pos[1], (uint32_t)pos[2])) {
            found = true;
            hit.t = arrival;
            for (unsigned a = 0; a < 3; ++a)
                hit.voxel[a] = (uint32_t)pos[a];
            break;
        }
        double crossing[3];
        for (unsigned a = 0; a < 3; ++a)
            crossing[a] = (step[a] == 0)
                              ? INFINITY
                              : ((double)(pos[a] + (step[a] > 0)) - ray->origin[a]) / ray->dir[a];
        unsigned a = zbt_brute_axis(step, crossing);
        arrival = crossing[a];
        pos[a] += step[a];
        ++hit.steps;
    }
    *out = hit;
    return found;
}

static const int8_t zbt_offsets[7][3] = {
    {0, 0, 0}, {1, 0, 0}, {-1, 0, 0}, {0, 1, 0}, {0, -1, 0}, {0, 0, 1}, {0, 0, -1},
};

/* Seven neighbours, clipped at the boundary: any one occupied dilates, all seven erode. */
static inline void zbt_brute_morph(const struct zbt_model *src, struct zbt_model *dst, bool dilate)
{
    for (uint32_t x = 0; x < src->dim[0]; ++x)
        for (uint32_t y = 0; y < src->dim[1]; ++y)
            for (uint32_t z = 0; z < src->dim[2]; ++z) {
                bool value = !dilate;
                for (unsigned k = 0; k < 7; ++k) {
                    int32_t n[3] = {(int32_t)x + zbt_offsets[k][0], (int32_t)y + zbt_offsets[k][1],
                                    (int32_t)z + zbt_offsets[k][2]};
                    if (!zbt_pos_inside(src, n))
                        continue;
                    bool on = zbt_get(src, (uint32_t)n[0], (uint32_t)n[1], (uint32_t)n[2]);
                    value = dilate ? (value || on) : (value && on);
                }
                zbt_put(dst, x, y, z, value);
            }
}

static inline bool zbt_same(const struct zbt_model *a, const struct zbt_model *b)
{
    for (uint32_t x = 0; x < a->dim[0]; ++x)
        for (uint32_t y = 0; y < a->dim[1]; ++y)
            for (uint32_t z = 0; z < a->dim[2]; ++z)
                if (zbt_get(a, x, y, z) != zbt_get(b, x, y, z))
                    return false;
    return true;
}

/* Voxel-wise inclusion: every occupied voxel of part is occupied in whole. */
static inline bool zbt_within(const struct zbt_model *part, const struct zbt_model *whole)
{
    for (uint32_t x = 0; x < part->dim[0]; ++x)
        for (uint32_t y = 0; y < part->dim[1]; ++y)
            for (uint32_t z = 0; z < part->dim[2]; ++z)
                if (zbt_get(part, x, y, z) && !zbt_get(whole, x, y, z))
                    return false;
    return true;
}

static inline void zbt_complement(const struct zbt_model *src, struct zbt_model *dst)
{
    for (uint32_t i = 0; i < zbt_volume(src); ++i)
        dst->voxel[i] = (uint8_t)(src->voxel[i] == 0);
}
#endif
