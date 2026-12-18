/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_TEST_MODEL_H
#define ZBITGRID_TEST_MODEL_H

#undef NDEBUG
#include <assert.h>

#include <string.h>

#include "zbitgrid/zbitgrid.h"

/* Dense reference model: one byte per voxel. */
struct zbt_model {
    uint32_t dim[3];
    uint8_t *voxel;
};

/* Caller storage large enough for every grid the tests build. */
enum { ZBT_LEAVES = 512, ZBT_ALLOC = 8, ZBT_ENTRIES = 512, ZBT_ROOT = 8 };

struct zbt_pool {
    uint64_t leaves[ZBT_LEAVES], alloc[ZBT_ALLOC], root[ZBT_ROOT];
    uint32_t map[ZBT_ENTRIES];
};

/* One digest over every result the tests observe. */
extern uint64_t zbt_digest;

static inline uint32_t zbt_volume(const struct zbt_model *m)
{
    return m->dim[0] * m->dim[1] * m->dim[2];
}

static inline void zbt_mix(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        zbt_digest ^= value & 255u;
        zbt_digest *= UINT64_C(1099511628211);
        value >>= 8;
    }
}

static inline uint32_t zbt_rand(uint32_t *state)
{
    *state = *state * UINT32_C(1664525) + UINT32_C(1013904223);
    return *state >> 8;
}

static inline bool zbt_inside(const struct zbt_model *m, uint32_t x, uint32_t y, uint32_t z)
{
    return x < m->dim[0] && y < m->dim[1] && z < m->dim[2];
}

static inline bool zbt_get(const struct zbt_model *m, uint32_t x, uint32_t y, uint32_t z)
{
    assert(zbt_inside(m, x, y, z));
    return m->voxel[(x * m->dim[1] + y) * m->dim[2] + z] != 0;
}

static inline void zbt_put(struct zbt_model *m, uint32_t x, uint32_t y, uint32_t z, bool on)
{
    assert(zbt_inside(m, x, y, z));
    m->voxel[(x * m->dim[1] + y) * m->dim[2] + z] = (uint8_t)on;
}

static inline void zbt_erase(struct zbt_model *m)
{
    memset(m->voxel, 0, (size_t)zbt_volume(m));
}

static inline uint32_t zbt_count(const struct zbt_model *m)
{
    uint32_t total = 0;
    for (uint32_t i = 0; i < zbt_volume(m); ++i)
        total += m->voxel[i] != 0;
    return total;
}

static inline struct zbitgrid_store zbt_store(struct zbt_pool *p, uint32_t leaf_cap)
{
    struct zbitgrid_store st = {0};
    st.leaves = p->leaves;
    st.leaf_cap = leaf_cap;
    st.alloc = p->alloc;
    st.alloc_cap = ZBT_ALLOC;
    st.map = p->map;
    st.map_cap = ZBT_ENTRIES;
    st.root = p->root;
    st.root_cap = ZBT_ROOT;
    return st;
}

static inline void zbt_open(struct zbitgrid *g, struct zbt_pool *p, uint32_t leaf_cap,
                            uint32_t dx, uint32_t dy, uint32_t dz, unsigned levels)
{
    struct zbitgrid_store st = zbt_store(p, leaf_cap);
    assert(zbitgrid_init(g, &st, dx, dy, dz, levels) == ZBITGRID_OK);
}

/* Copy every occupied voxel of the model into the grid. */
static inline void zbt_load(struct zbitgrid *g, const struct zbt_model *m)
{
    assert(g->dim[0] == m->dim[0] && g->dim[1] == m->dim[1] && g->dim[2] == m->dim[2]);
    for (uint32_t x = 0; x < m->dim[0]; ++x)
        for (uint32_t y = 0; y < m->dim[1]; ++y)
            for (uint32_t z = 0; z < m->dim[2]; ++z)
                if (zbt_get(m, x, y, z))
                    assert(zbitgrid_set(g, x, y, z) == ZBITGRID_OK);
}

/* Copy the grid back into the model. */
static inline void zbt_download(const struct zbitgrid *g, struct zbt_model *m)
{
    for (uint32_t x = 0; x < m->dim[0]; ++x)
        for (uint32_t y = 0; y < m->dim[1]; ++y)
            for (uint32_t z = 0; z < m->dim[2]; ++z)
                zbt_put(m, x, y, z, zbitgrid_test(g, x, y, z));
}

/* Sparse scene: about a quarter of the bricks hold about 30% of their voxels. */
static inline void zbt_scene(struct zbt_model *m, uint32_t *state)
{
    zbt_erase(m);
    for (uint32_t bx = 0; bx < m->dim[0] / 4; ++bx)
        for (uint32_t by = 0; by < m->dim[1] / 4; ++by)
            for (uint32_t bz = 0; bz < m->dim[2] / 4; ++bz) {
                if ((zbt_rand(state) % 100u) >= 25u)
                    continue;
                for (uint32_t x = 0; x < 4; ++x)
                    for (uint32_t y = 0; y < 4; ++y)
                        for (uint32_t z = 0; z < 4; ++z)
                            zbt_put(m, 4u * bx + x, 4u * by + y, 4u * bz + z,
                                    zbt_rand(state) % 100u < 30u);
            }
}

/* Structure: every held leaf is non-empty and reached by exactly one map entry. */
static inline bool zbt_structure_ok(const struct zbitgrid *g)
{
    uint32_t held = 0, mapped = 0;
    uint32_t coarse = zbitgrid_map_cap(g->dim[0], g->dim[1], g->dim[2]);
    for (uint32_t i = 0; i < g->leaf_cap; ++i) {
        if (!((g->alloc[i >> 6] >> (i & 63u)) & 1u))
            continue;
        if (g->leaves[i] == 0)
            return false;
        ++held;
    }
    for (uint32_t i = 0; i < coarse; ++i) {
        uint32_t leaf = g->map[i];
        if (leaf == ZBITGRID_EMPTY)
            continue;
        if (leaf >= g->leaf_cap || g->leaves[leaf] == 0)
            return false;
        ++mapped;
    }
    return held == mapped && held == zbitgrid_active_bricks(g);
}

/* Every voxel, the maintained count, the popcount, the leaf count and the
   leaf structure agree. */
static inline bool zbt_agree(const struct zbitgrid *g, const struct zbt_model *m)
{
    uint32_t occupied = 0;
    for (uint32_t x = 0; x < m->dim[0]; ++x)
        for (uint32_t y = 0; y < m->dim[1]; ++y)
            for (uint32_t z = 0; z < m->dim[2]; ++z) {
                bool on = zbt_get(m, x, y, z);
                if (zbitgrid_test(g, x, y, z) != on)
                    return false;
                occupied += on;
            }
    return occupied == zbitgrid_count(g) && occupied == zbitgrid_recount(g) &&
           zbitgrid_is_empty(g) == (occupied == 0) && zbt_structure_ok(g);
}

static inline void zbt_require_agree(const struct zbitgrid *g, const struct zbt_model *m)
{
    assert(zbt_agree(g, m));
    zbt_mix(zbitgrid_count(g));
    zbt_mix(zbitgrid_active_bricks(g));
    zbt_mix(zbitgrid_digest(g));
}
#endif
