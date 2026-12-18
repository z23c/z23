/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_INTERNAL_H
#define ZBITGRID_INTERNAL_H

#include "zbitgrid/zbitgrid.h"

#include <stdbit.h>
#include <string.h>

/* Planes of a leaf word. Bit x | y << 2 | z << 4 names voxel (x, y, z). */
#define ZBG_X0 UINT64_C(0x1111111111111111)
#define ZBG_X3 UINT64_C(0x8888888888888888)
#define ZBG_Y0 UINT64_C(0x000F000F000F000F)
#define ZBG_Y3 UINT64_C(0xF000F000F000F000)
#define ZBG_Z0 UINT64_C(0x000000000000FFFF)
#define ZBG_Z3 UINT64_C(0xFFFF000000000000)

/* Leaf pool: the in-use mask and the root summary. */
void zbitgridi_alloc_reset(struct zbitgrid *g);
uint32_t zbitgridi_leaf_take(struct zbitgrid *g);
void zbitgridi_leaf_give(struct zbitgrid *g, uint32_t leaf);
void zbitgridi_root_set(struct zbitgrid *g, uint32_t coarse);
void zbitgridi_root_clear(struct zbitgrid *g, uint32_t coarse);

/* Occupancy edits and reads shared by the edit, morphology and ray units.
   or_brick takes the leaf on first use and adds the newly set bits to the
   voxel count; a full pool leaves the grid untouched. */
enum zbitgrid_rc zbitgridi_or_brick(struct zbitgrid *g, uint32_t coarse, uint64_t bits);
bool zbitgridi_test(const struct zbitgrid *g, const uint32_t voxel[3]);

/* Walk over the bricks that hold a leaf, root word by root word. */
struct zbitgridi_walk {
    const struct zbitgrid *g;
    uint32_t word, cell[3];
    uint64_t bits;
};
void zbitgridi_walk_start(struct zbitgridi_walk *w, const struct zbitgrid *g);
/* Stores the brick in brick[] and returns its leaf, or ZBITGRID_EMPTY at the end. */
uint32_t zbitgridi_walk_next(struct zbitgridi_walk *w, uint32_t brick[3]);

static inline uint32_t zbg_coarse(const struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z)
{
    return (x >> 2) + g->cdim[0] * ((y >> 2) + g->cdim[1] * (z >> 2));
}

static inline uint32_t zbg_brick_coarse(const struct zbitgrid *g, const uint32_t brick[3])
{
    return brick[0] + g->cdim[0] * (brick[1] + g->cdim[1] * brick[2]);
}

static inline uint64_t zbg_bit(uint32_t x, uint32_t y, uint32_t z)
{
    return UINT64_C(1) << ((x & 3u) | ((y & 3u) << 2) | ((z & 3u) << 4));
}

static inline uint32_t zbg_min(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

static inline uint32_t zbg_max(uint32_t a, uint32_t b)
{
    return a > b ? a : b;
}
#endif
