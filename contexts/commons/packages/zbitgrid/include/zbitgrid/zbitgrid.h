/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_H
#define ZBITGRID_H

#include <stdint.h>

/* Edge of a leaf brick in voxels. A leaf is one 64-bit word whose bit
   x | y << 2 | z << 4 is set when voxel (x, y, z) of the brick is occupied. */
enum { ZBITGRID_BRICK = 4, ZBITGRID_ROOT_EDGE = 16 };

/* Traversal depth. Two levels walk the coarse brick map and the leaves. Three
   levels first skip whole root cells of 4x4x4 bricks through the summary words. */
enum { ZBITGRID_LEVELS_2 = 2, ZBITGRID_LEVELS_3 = 3 };

/* Coarse map entry of a region that holds no leaf. */
#define ZBITGRID_EMPTY UINT32_MAX

enum zbitgrid_rc {
    ZBITGRID_OK = 0,       /* done */
    ZBITGRID_EARG = 1,     /* null pointer, non-finite ray, bad extents or out-of-range voxel */
    ZBITGRID_ESTORAGE = 2, /* caller arrays are smaller than the extents or the pool require */
    ZBITGRID_EFULL = 3,    /* leaf pool exhausted; nothing was modified */
    ZBITGRID_EALIAS = 4    /* source and destination share an array */
};

/* Caller storage; capacities count elements. Leaves hold one mask each, the
   pool words one in-use bit per leaf, the coarse map one entry per
   4x4x4 region and the root words one summary bit per coarse entry. */
struct zbitgrid_store {
    uint64_t *leaves;
    uint64_t *alloc;
    uint32_t *map;
    uint64_t *root;
    uint32_t leaf_cap, alloc_cap, map_cap, root_cap;
};

struct zbitgrid {
    uint64_t *leaves;
    uint64_t *alloc;
    uint32_t *map;
    uint64_t *root;
    uint32_t dim[3];  /* voxel extents, nonzero multiples of 4 */
    uint32_t cdim[3]; /* coarse extents, dim / 4 */
    uint32_t rdim[3]; /* root cell extents, (dim + 15) / 16 */
    uint32_t leaf_cap, root_words, active_bricks, voxel_count, levels, hint;
};

/* Inclusive voxel bounds of every occupied voxel. */
struct zbitgrid_aabb {
    uint32_t min[3], max[3];
};

/* Voxel v spans [v, v + 1). The ray is origin + t * dir for t >= 0. */
struct zbitgrid_ray {
    double origin[3], dir[3];
};

struct zbitgrid_hit {
    uint32_t voxel[3];
    double t;       /* parameter at which the ray entered the hit voxel */
    uint32_t steps; /* voxel steps and skips performed before the hit */
    uint32_t skips; /* of which empty-cell skips */
};

/* Element counts for a pool of leaf_cap leaves and for grids of the given
   extents. The extent versions return 0 for extents they reject. */
uint32_t zbitgrid_alloc_cap(uint32_t leaf_cap);
uint32_t zbitgrid_map_cap(uint32_t dx, uint32_t dy, uint32_t dz);
uint32_t zbitgrid_root_cap(uint32_t dx, uint32_t dy, uint32_t dz);
/* Nonzero multiples of 4 of at most 2^30 whose coarse regions fit an index. */
bool zbitgrid_extents_ok(uint32_t dx, uint32_t dy, uint32_t dz);

/* Prepares an empty grid over the caller arrays. Every array the extents or
   the pool need must be present, and every capacity large enough; otherwise
   *g is left untouched. */
enum zbitgrid_rc zbitgrid_init(struct zbitgrid *g, const struct zbitgrid_store *store,
                               uint32_t dx, uint32_t dy, uint32_t dz, unsigned levels);
/* Reclaims every leaf. */
void zbitgrid_clear_all(struct zbitgrid *g);

/* Constant time. A set takes a leaf for the region on first use; a clear
   reclaims the leaf once its last voxel is gone. */
enum zbitgrid_rc zbitgrid_set(struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z);
enum zbitgrid_rc zbitgrid_clear(struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z);
/* False outside the grid. */
bool zbitgrid_test(const struct zbitgrid *g, uint32_t x, uint32_t y, uint32_t z);

uint32_t zbitgrid_count(const struct zbitgrid *g);
/* Same total, recounted by popcount over the leaves that hold a mask. */
uint32_t zbitgrid_recount(const struct zbitgrid *g);
uint32_t zbitgrid_active_bricks(const struct zbitgrid *g);
bool zbitgrid_is_empty(const struct zbitgrid *g);

/* False, with *out cleared, for a grid without occupied voxels. */
bool zbitgrid_aabb(const struct zbitgrid *g, struct zbitgrid_aabb *out);

/* Six-neighbour morphology with the voxel itself: dst holds every voxel with
   at least one (dilate) or all seven (erode) neighbours occupied. Neighbours
   beyond the grid are absent for dilation and count as occupied for erosion,
   so erode(a) equals the complement of dilate(complement(a)). The grids must
   share extents and nothing else. dst is replaced; when its pool runs out it
   is left empty. */
enum zbitgrid_rc zbitgrid_dilate(const struct zbitgrid *src, struct zbitgrid *dst);
enum zbitgrid_rc zbitgrid_erode(const struct zbitgrid *src, struct zbitgrid *dst);

/* Walks the ray voxel by voxel, skipping empty coarse bricks and, for three
   levels, empty root cells. The origin must lie inside the grid. Ties between
   axes step the lowest axis first, exactly as a dense walk does, so both
   report the same voxel and entry parameter. False, with *out cleared, for a
   miss, a ray starting outside, a non-finite ray or a zero direction. */
bool zbitgrid_raycast(const struct zbitgrid *g, struct zbitgrid_ray ray, struct zbitgrid_hit *out);

/* FNV-1a-64 over the extents as three little-endian words, then over each
   occupied region in root word order: its coarse index and its leaf mask as
   little-endian words. Independent of the order voxels were set in. */
uint64_t zbitgrid_digest(const struct zbitgrid *g);

#endif
