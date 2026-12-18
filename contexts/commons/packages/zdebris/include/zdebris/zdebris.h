/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDEBRIS_H
#define ZDEBRIS_H

#include <stdint.h>

/* Caller-owned scatter. No dynamic storage and no mutable library state.
 * Separation is measured in binary64 on the stored binary32 coordinates.
 * Up is +Y. Horizontal foliage distance uses X and Z. */

enum {
    ZDB_CAP_MAX = 1024,
    ZDB_CELLS_MAX = 65536,
    ZDB_TRIES_MAX = 32,
    ZDB_SITES_MAX = 8192
};

struct zdb_v2 {
    float x, y;
};

struct zdb_v3 {
    float x, y, z;
};

struct zdb_box2 {
    float x0, y0, x1, y1;
};

struct zdb_box3 {
    float x0, y0, z0, x1, y1, z1;
};

/* head[i] is the first point index or UINT32_MAX. next chains a bucket.
 * cells is a power of two. slot_cap is the length of next and is at least
 * the output capacity. The sampler sets origin and inv_cell. */
struct zdb_grid2 {
    uint32_t *head;
    uint32_t *next;
    uint32_t cells;
    uint32_t slot_cap;
    float origin_x, origin_y;
    float inv_cell;
};

struct zdb_grid3 {
    uint32_t *head;
    uint32_t *next;
    uint32_t cells;
    uint32_t slot_cap;
    float origin_x, origin_y, origin_z;
    float inv_cell;
};

struct zdb_pcg32 {
    uint64_t state;
    uint64_t inc;
};

struct zdb_poisson2 {
    uint64_t seed;
    struct zdb_box2 box;
    float radius;
    uint32_t tries;
};

struct zdb_poisson3 {
    uint64_t seed;
    struct zdb_box3 box;
    float radius;
    uint32_t tries;
};

struct zdb_fracture {
    uint64_t seed;
    struct zdb_v3 origin;
    struct zdb_v3 normal;
    float spread;
    float size_min;
    float size_max;
    float exponent;
    uint32_t tries;
};

struct zdb_rubble {
    struct zdb_v3 position;
    struct zdb_v3 axis;
    float radius;
    float yaw;
};

struct zdb_site {
    struct zdb_v3 position;
    struct zdb_v3 normal;
    float elevation;
    float moisture;
};

struct zdb_foliage_cfg {
    uint64_t seed;
    float min_up;
    float elev_min, elev_max;
    float moisture_min, moisture_max;
    float scale_min, scale_max;
    float radius;
};

struct zdb_foliage {
    struct zdb_v3 position;
    struct zdb_v3 up;
    float scale;
    float wind_phase;
    uint32_t variant;
};

/* SplitMix64 step. A null state returns 0 and leaves memory untouched. */
uint64_t zdb_splitmix64(uint64_t *state);

/* PCG32 (XSH-RR). seq selects the stream. A null rng is ignored. */
void zdb_pcg32_seed(struct zdb_pcg32 *rng, uint64_t seed, uint64_t seq);
uint32_t zdb_pcg32_next(struct zdb_pcg32 *rng);

/* Fill head with the empty sentinel. False when the grid is unusable. */
bool zdb_grid2_reset(struct zdb_grid2 *grid);
bool zdb_grid3_reset(struct zdb_grid3 *grid);

/* Annulus Poisson-disk. active has cap slots. On success *out_count is the
 * number of points written, at least one. Value errors zero *out_count.
 * A null out_count or an aliased buffer writes nothing and returns false. */
bool zdb_poisson_disk2(const struct zdb_poisson2 *cfg, struct zdb_v2 *points,
                       uint32_t cap, uint32_t *active, struct zdb_grid2 *grid,
                       uint32_t *out_count);
bool zdb_poisson_disk3(const struct zdb_poisson3 *cfg, struct zdb_v3 *points,
                       uint32_t cap, uint32_t *active, struct zdb_grid3 *grid,
                       uint32_t *out_count);

/* Fracture cluster on the plane of normal. Radii follow
 * min + (max-min) * u^exponent. Pieces do not overlap. */
bool zdb_scatter_rubble(const struct zdb_fracture *cfg, struct zdb_rubble *out,
                        uint32_t cap, struct zdb_grid3 *grid,
                        uint32_t *out_count);

/* Keep sites whose unit normal.y, elevation and moisture sit inside the
 * mask, then enforce horizontal separation. Scale and wind_phase are
 * derived from the seed. */
bool zdb_place_foliage(const struct zdb_foliage_cfg *cfg,
                       const struct zdb_site *sites, uint32_t site_count,
                       struct zdb_foliage *out, uint32_t cap,
                       struct zdb_grid2 *grid, uint32_t *out_count);

#endif
