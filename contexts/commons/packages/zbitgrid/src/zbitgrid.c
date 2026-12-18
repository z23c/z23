/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { ZBG_MAX_EXTENT = UINT32_C(1) << 30 };

uint32_t zbitgrid_alloc_cap(uint32_t leaf_cap)
{
    return (uint32_t)(((uint64_t)leaf_cap + 63u) / 64u);
}

static uint32_t zbg_root_cells(uint32_t extent)
{
    return (extent + ZBITGRID_ROOT_EDGE - 1u) / ZBITGRID_ROOT_EDGE;
}

/* All factors are positive. Bound each product before multiplying. */
static uint32_t zbg_count(uint32_t x, uint32_t y, uint32_t z, size_t element_size)
{
    if (x > UINT32_MAX / y)
        return 0;
    uint32_t xy = x * y;
    if (xy > UINT32_MAX / z)
        return 0;
    uint32_t count = xy * z;
    return count <= SIZE_MAX / element_size ? count : 0;
}

static bool zbg_capacities(uint32_t dx, uint32_t dy, uint32_t dz,
                           uint32_t *coarse, uint32_t *roots)
{
    if (dx == 0 || dy == 0 || dz == 0)
        return false;
    if (dx > ZBG_MAX_EXTENT || dy > ZBG_MAX_EXTENT || dz > ZBG_MAX_EXTENT)
        return false;
    if ((dx | dy | dz) & 3u)
        return false;
    *coarse = zbg_count(dx >> 2, dy >> 2, dz >> 2, sizeof(uint32_t));
    *roots = zbg_count(zbg_root_cells(dx), zbg_root_cells(dy), zbg_root_cells(dz),
                       sizeof(uint64_t));
    return *coarse != 0 && *roots != 0;
}

bool zbitgrid_extents_ok(uint32_t dx, uint32_t dy, uint32_t dz)
{
    uint32_t coarse, roots;
    return zbg_capacities(dx, dy, dz, &coarse, &roots);
}

uint32_t zbitgrid_map_cap(uint32_t dx, uint32_t dy, uint32_t dz)
{
    uint32_t coarse, roots;
    return zbg_capacities(dx, dy, dz, &coarse, &roots) ? coarse : 0;
}

uint32_t zbitgrid_root_cap(uint32_t dx, uint32_t dy, uint32_t dz)
{
    uint32_t coarse, roots;
    return zbg_capacities(dx, dy, dz, &coarse, &roots) ? roots : 0;
}

/* Every array the grid needs is present, and every capacity is large enough. */
static enum zbitgrid_rc zbg_store_check(const struct zbitgrid_store *st, uint32_t coarse,
                                        uint32_t root_words)
{
    bool present = st->map && st->root && (st->leaf_cap == 0 || (st->leaves && st->alloc));
    bool enough = st->map_cap >= coarse && st->root_cap >= root_words &&
                  st->alloc_cap >= zbitgrid_alloc_cap(st->leaf_cap);
    if (!present || st->leaf_cap == ZBITGRID_EMPTY)
        return ZBITGRID_EARG;
    return enough ? ZBITGRID_OK : ZBITGRID_ESTORAGE;
}

enum zbitgrid_rc zbitgrid_init(struct zbitgrid *g, const struct zbitgrid_store *store,
                               uint32_t dx, uint32_t dy, uint32_t dz, unsigned levels)
{
    uint32_t coarse, roots;
    if (!g || !store || !zbg_capacities(dx, dy, dz, &coarse, &roots))
        return ZBITGRID_EARG;
    if (levels != ZBITGRID_LEVELS_2 && levels != ZBITGRID_LEVELS_3)
        return ZBITGRID_EARG;
    enum zbitgrid_rc rc = zbg_store_check(store, coarse, roots);
    if (rc != ZBITGRID_OK)
        return rc;
    struct zbitgrid fresh = {0};
    fresh.leaves = store->leaves;
    fresh.alloc = store->alloc;
    fresh.map = store->map;
    fresh.root = store->root;
    fresh.dim[0] = dx;
    fresh.dim[1] = dy;
    fresh.dim[2] = dz;
    fresh.cdim[0] = dx >> 2;
    fresh.cdim[1] = dy >> 2;
    fresh.cdim[2] = dz >> 2;
    fresh.rdim[0] = zbg_root_cells(dx);
    fresh.rdim[1] = zbg_root_cells(dy);
    fresh.rdim[2] = zbg_root_cells(dz);
    fresh.root_words = roots;
    fresh.leaf_cap = store->leaf_cap;
    fresh.levels = levels;
    *g = fresh;
    zbitgrid_clear_all(g);
    return ZBITGRID_OK;
}

void zbitgrid_clear_all(struct zbitgrid *g)
{
    if (!g)
        return;
    uint32_t coarse = zbitgrid_map_cap(g->dim[0], g->dim[1], g->dim[2]);
    for (uint32_t i = 0; i < coarse; ++i)
        g->map[i] = ZBITGRID_EMPTY;
    memset(g->root, 0, (size_t)g->root_words * sizeof *g->root);
    zbitgridi_alloc_reset(g);
    g->active_bricks = 0;
    g->voxel_count = 0;
    g->hint = 0;
}

/* Occupancy of the coarse entry coarse gains bits; the leaf appears on demand
   and only for bits that are set, so a held leaf is never empty. */
enum zbitgrid_rc zbitgridi_or_brick(struct zbitgrid *g, uint32_t coarse, uint64_t bits)
{
    if (bits == 0)
        return ZBITGRID_OK;
    uint32_t leaf = g->map[coarse];
    if (leaf == ZBITGRID_EMPTY) {
        leaf = zbitgridi_leaf_take(g);
        if (leaf == ZBITGRID_EMPTY)
            return ZBITGRID_EFULL;
        g->leaves[leaf] = 0;
        g->map[coarse] = leaf;
        zbitgridi_root_set(g, coarse);
    }
    uint64_t fresh = bits & ~g->leaves[leaf];
    g->leaves[leaf] |= bits;
    g->voxel_count += stdc_count_ones_ull(fresh);
    return ZBITGRID_OK;
}

bool zbitgridi_test(const struct zbitgrid *g, const uint32_t voxel[3])
{
    uint32_t leaf = g->map[zbg_coarse(g, voxel[0], voxel[1], voxel[2])];
    return leaf != ZBITGRID_EMPTY && (g->leaves[leaf] & zbg_bit(voxel[0], voxel[1], voxel[2])) != 0;
}

static bool zbg_outside(const struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z)
{
    return !g || x >= g->dim[0] || y >= g->dim[1] || z >= g->dim[2];
}

enum zbitgrid_rc zbitgrid_set(struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z)
{
    if (zbg_outside(g, x, y, z))
        return ZBITGRID_EARG;
    return zbitgridi_or_brick(g, zbg_coarse(g, x, y, z), zbg_bit(x, y, z));
}

enum zbitgrid_rc zbitgrid_clear(struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z)
{
    if (zbg_outside(g, x, y, z))
        return ZBITGRID_EARG;
    uint32_t coarse = zbg_coarse(g, x, y, z);
    uint32_t leaf = g->map[coarse];
    uint64_t bit = zbg_bit(x, y, z);
    if (leaf == ZBITGRID_EMPTY || (g->leaves[leaf] & bit) == 0)
        return ZBITGRID_OK;
    uint64_t mask = g->leaves[leaf] & ~bit;
    g->leaves[leaf] = mask;
    --g->voxel_count;
    if (mask == 0) {
        g->map[coarse] = ZBITGRID_EMPTY;
        zbitgridi_leaf_give(g, leaf);
        zbitgridi_root_clear(g, coarse);
    }
    return ZBITGRID_OK;
}

bool zbitgrid_test(const struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z)
{
    if (zbg_outside(g, x, y, z))
        return false;
    const uint32_t voxel[3] = {x, y, z};
    return zbitgridi_test(g, voxel);
}

uint32_t zbitgrid_count(const struct zbitgrid *g)
{
    return g ? g->voxel_count : 0;
}

uint32_t zbitgrid_active_bricks(const struct zbitgrid *g)
{
    return g ? g->active_bricks : 0;
}

bool zbitgrid_is_empty(const struct zbitgrid *g)
{
    return zbitgrid_count(g) == 0;
}

uint32_t zbitgrid_recount(const struct zbitgrid *g)
{
    struct zbitgridi_walk walk;
    uint32_t brick[3], leaf, total = 0;
    if (!g)
        return 0;
    zbitgridi_walk_start(&walk, g);
    while ((leaf = zbitgridi_walk_next(&walk, brick)) != ZBITGRID_EMPTY)
        total += stdc_count_ones_ull(g->leaves[leaf]);
    return total;
}
