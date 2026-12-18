// SPDX-License-Identifier: Apache-2.0
#ifndef ZSHADOWVSM_H
#define ZSHADOWVSM_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double x, y, z;
} zvsm_vec;
typedef struct {
    double matrix[4][4]; /* row-major world to clip, depth in [-1,1] */
    double texel;
    int32_t x, y; /* first absolute page */
} zvsm_cascade;

bool zvsm_clipmap(zvsm_vec camera, zvsm_vec light, double base_texel, uint32_t page_size,
                  uint32_t side, double half_depth, zvsm_cascade *out, size_t levels);

enum { ZVSM_RESIDENT = 1, ZVSM_DIRTY_STATIC = 2, ZVSM_DIRTY_DYNAMIC = 4, ZVSM_REQUESTED = 8 };
typedef struct {
    int32_t x, y;
    uint32_t physical, flags;
} zvsm_page;
typedef struct {
    int32_t x, y;
} zvsm_origin;
typedef struct {
    zvsm_page *pages;
    zvsm_origin *origins;
    uint32_t levels, side, capacity, used;
    zvsm_vec sun;
} zvsm_table;

/* Supply levels origins and at least levels * side * side page entries. */
bool zvsm_init(zvsm_table *table, zvsm_page *pages, size_t count, zvsm_origin *origins,
               uint32_t levels, uint32_t side, uint32_t capacity, zvsm_vec sun);
bool zvsm_scroll(zvsm_table *table, uint32_t level, int32_t dx, int32_t dy);
const zvsm_page *zvsm_lookup(const zvsm_table *table, uint32_t level, int32_t x, int32_t y);
const zvsm_page *zvsm_request(zvsm_table *table, uint32_t level, int32_t x, int32_t y);
/* Synchronous completion only. Discard canceled work before re-requesting. */
bool zvsm_rendered(zvsm_table *table, uint32_t level, int32_t x, int32_t y);
bool zvsm_invalidate(zvsm_table *table, uint32_t level, zvsm_origin first, zvsm_origin last,
                     uint32_t dirty);
/* Use table.sun for projection so sub-tolerance changes preserve cache identity. */
bool zvsm_sun(zvsm_table *table, zvsm_vec direction, double tolerance_radians);

typedef struct {
    const double *depth;
    size_t count;
    uint32_t width, height, x, y, search_radius;
    double receiver, light_size, texel, constant_bias, slope_scale;
    zvsm_vec normal; /* light space, z along increasing linear depth */
} zvsm_query;
typedef struct {
    double bias, blocker, penumbra, visibility;
    size_t blockers;
} zvsm_result;
/* Perspective (point or spot light) PCSS. Depths are distances from the light:
 * penumbra = light_size * (receiver - blocker) / blocker. */
bool zvsm_pcss(const zvsm_query *query, zvsm_result *out);
/* Directional (sun) PCSS: penumbra = angular_diameter * (receiver - blocker),
 * radians, small-angle. Invariant under a shift of all depths; query->light_size
 * is ignored. Depths and receiver must still be positive. */
bool zvsm_pcss_directional(const zvsm_query *query, double angular_diameter, zvsm_result *out);
bool zvsm_digest(const zvsm_result *result, uint8_t out[32]);

#endif
