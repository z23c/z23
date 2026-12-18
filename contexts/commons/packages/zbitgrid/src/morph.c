/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* A face pair: the source plane of a brick lands on the destination plane of
   the brick to steps along axis. stride is the bit distance between voxels
   along the axis; a plane sits three strides from its partner. */
struct zbg_face {
    int8_t axis, to;
    uint8_t stride;
    uint64_t src_plane, dst_plane;
};

static const struct zbg_face zbg_faces[6] = {
    {0, 1, 1, ZBG_X3, ZBG_X0},  {0, -1, 1, ZBG_X0, ZBG_X3},
    {1, 1, 4, ZBG_Y3, ZBG_Y0},  {1, -1, 4, ZBG_Y0, ZBG_Y3},
    {2, 1, 16, ZBG_Z3, ZBG_Z0}, {2, -1, 16, ZBG_Z0, ZBG_Z3},
};

/* The plane of mask that crosses into the neighbouring brick, in place. */
static uint64_t zbg_carry(uint64_t mask, const struct zbg_face *f)
{
    uint64_t plane = mask & f->src_plane;
    return (f->to > 0) ? (plane >> (3u * f->stride)) : (plane << (3u * f->stride));
}

/* Neighbour values for the voxels that stay inside the brick; the plane that
   the neighbouring brick supplies is left clear. */
static uint64_t zbg_inner(uint64_t mask, const struct zbg_face *f)
{
    return (f->to > 0) ? ((mask << f->stride) & ~f->dst_plane)
                       : ((mask >> f->stride) & ~f->dst_plane);
}

/* Brick at brick + sign * to along the face axis; false once that leaves the grid. */
static bool zbg_neighbour(const struct zbitgrid *g, const uint32_t brick[3],
                          const struct zbg_face *f, int sign, uint32_t next[3])
{
    next[0] = brick[0];
    next[1] = brick[1];
    next[2] = brick[2];
    int32_t c = (int32_t)next[f->axis] + sign * f->to;
    next[f->axis] = (uint32_t)c;
    return c >= 0 && c < (int32_t)g->cdim[f->axis];
}

/* Keep the voxels whose six neighbours are all occupied. A neighbour brick
   beyond the grid counts as fully occupied, which clips the erosion. */
static uint64_t zbg_erode_brick(const struct zbitgrid *src, const uint32_t brick[3], uint64_t mask)
{
    uint64_t kept = mask;
    for (unsigned k = 0; k < 6; ++k) {
        const struct zbg_face *f = &zbg_faces[k];
        uint32_t next[3];
        uint64_t value = f->dst_plane;
        if (zbg_neighbour(src, brick, f, -1, next)) {
            uint32_t leaf = src->map[zbg_brick_coarse(src, next)];
            value = (leaf == ZBITGRID_EMPTY) ? 0 : zbg_carry(src->leaves[leaf], f);
        }
        kept &= zbg_inner(mask, f) | value;
    }
    return kept;
}

/* Grow one source brick into itself and into the neighbours inside the grid.
   Only a plane that holds a voxel reaches a neighbour. */
static enum zbitgrid_rc zbg_dilate_brick(struct zbitgrid *dst, const uint32_t brick[3], uint64_t mask)
{
    uint64_t grown = mask;
    uint32_t next[3];
    for (unsigned k = 0; k < 6; ++k)
        grown |= zbg_inner(mask, &zbg_faces[k]);
    enum zbitgrid_rc rc = zbitgridi_or_brick(dst, zbg_brick_coarse(dst, brick), grown);
    if (rc != ZBITGRID_OK)
        return rc;
    for (unsigned k = 0; k < 6; ++k) {
        uint64_t plane = zbg_carry(mask, &zbg_faces[k]);
        if (plane == 0 || !zbg_neighbour(dst, brick, &zbg_faces[k], 1, next))
            continue;
        rc = zbitgridi_or_brick(dst, zbg_brick_coarse(dst, next), plane);
        if (rc != ZBITGRID_OK)
            return rc;
    }
    return ZBITGRID_OK;
}

static bool zbg_same(const void *a, const void *b)
{
    return a != NULL && a == b;
}

/* Same extents, distinct grids, no array in common. */
static enum zbitgrid_rc zbg_pair(const struct zbitgrid *src, const struct zbitgrid *dst)
{
    if (!src || !dst)
        return ZBITGRID_EARG;
    if (src == dst || zbg_same(src->leaves, dst->leaves) || zbg_same(src->alloc, dst->alloc) ||
        zbg_same(src->map, dst->map) || zbg_same(src->root, dst->root))
        return ZBITGRID_EALIAS;
    if (src->dim[0] != dst->dim[0] || src->dim[1] != dst->dim[1] || src->dim[2] != dst->dim[2])
        return ZBITGRID_EARG;
    return ZBITGRID_OK;
}

enum zbitgrid_rc zbitgrid_dilate(const struct zbitgrid *src, struct zbitgrid *dst)
{
    enum zbitgrid_rc rc = zbg_pair(src, dst);
    struct zbitgridi_walk walk;
    uint32_t brick[3], leaf;
    if (rc != ZBITGRID_OK)
        return rc;
    zbitgrid_clear_all(dst);
    zbitgridi_walk_start(&walk, src);
    while ((leaf = zbitgridi_walk_next(&walk, brick)) != ZBITGRID_EMPTY) {
        rc = zbg_dilate_brick(dst, brick, src->leaves[leaf]);
        if (rc != ZBITGRID_OK) {
            zbitgrid_clear_all(dst);
            return rc;
        }
    }
    return ZBITGRID_OK;
}

enum zbitgrid_rc zbitgrid_erode(const struct zbitgrid *src, struct zbitgrid *dst)
{
    enum zbitgrid_rc rc = zbg_pair(src, dst);
    struct zbitgridi_walk walk;
    uint32_t brick[3], leaf;
    if (rc != ZBITGRID_OK)
        return rc;
    if (dst->leaf_cap < src->active_bricks)
        return ZBITGRID_EFULL;
    zbitgrid_clear_all(dst);
    zbitgridi_walk_start(&walk, src);
    while ((leaf = zbitgridi_walk_next(&walk, brick)) != ZBITGRID_EMPTY) {
        uint64_t kept = zbg_erode_brick(src, brick, src->leaves[leaf]);
        if (kept == 0)
            continue;
        rc = zbitgridi_or_brick(dst, zbg_brick_coarse(dst, brick), kept);
        if (rc != ZBITGRID_OK) {
            zbitgrid_clear_all(dst);
            return rc;
        }
    }
    return ZBITGRID_OK;
}
