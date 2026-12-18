/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVEGAGEN_H
#define ZVEGAGEN_H

#include <stdint.h>

/* Caller-owned open-world foliage scatter. No heap use.
 * Up is +Y. normal_y is the up component of a unit surface normal.
 * Slope is the angle between that normal and +Y.
 * All kinds reject samples below sea_level or with normal_y < 0.
 * Woody plants keep the larger trunk radius, so a wide canopy blocks
 * saplings. Grass keeps its own spacing and stays outside woody canopies.
 */

enum {
    ZVG_OK = 0,
    ZVG_ERR_NULL = 1,
    ZVG_ERR_RANGE = 2,
    ZVG_ERR_CAPACITY = 3,
    ZVG_ERR_ALIAS = 4,
    ZVG_ERR_NAN = 5,
    ZVG_ERR_OVERFLOW = 6,
    ZVG_KIND_TREE = 0,
    ZVG_KIND_SHRUB = 1,
    ZVG_KIND_GRASS = 2,
    ZVG_KIND_COUNT = 3,
    ZVG_SPECIES_MAX = 8,
    ZVG_SAMPLES_MAX = 65536
};

struct zvg_species {
    uint8_t kind;
    float alt_min;
    float alt_max;
    float slope_max_deg;
    float moisture_lo;
    float moisture_hi;
    float moisture_weight;
    uint32_t biome_mask;
    float clearance;
    float scale_min;
    float scale_max;
    float yaw_amp;
    float tilt_amp;
    float stiffness;
    float lod_fade;
    float density;
};

struct zvg_tile {
    uint32_t width;
    uint32_t depth;
    float origin_x;
    float origin_z;
    float spacing;
    float sea_level;
    const float *height;
    const float *normal_y;
    const float *moisture;
    const uint16_t *biome;
};

/* head has stride * rows slots. next has slot_cap slots.
 * Empty head slots are UINT32_MAX. slot_cap must be at least cap.
 * Coverage is derived from the minimum clearance:
 * stride >= ceil(width * spacing / clearance_min) + 2
 * rows   >= ceil(depth * spacing / clearance_min) + 2
 */
struct zvg_grid {
    uint32_t *head;
    uint32_t *next;
    uint32_t stride;
    uint32_t rows;
    uint32_t slot_cap;
};

struct zvg_request {
    uint64_t seed;
    const struct zvg_species *species;
    uint32_t species_count;
    struct zvg_tile tile;
    struct zvg_grid grid;
};

struct zvg_instance {
    float x, y, z;
    float yaw;
    float tilt;
    float scale;
    float stiffness;
    float gust_phase;
    float lod_fade;
    uint16_t species;
    uint8_t kind;
    uint8_t pad;
};

struct zvg_report {
    uint32_t count;
    uint32_t by_species[ZVG_SPECIES_MAX];
    uint32_t by_kind[ZVG_KIND_COUNT];
    uint64_t digest;
};

struct zvg_wind {
    float dir_x;
    float dir_z;
    float gust;
    float time;
};

struct zvg_bend {
    float x, y, z;
};

/* SplitMix64 step. A null state returns 0 and is left untouched. */
uint64_t zvg_splitmix64(uint64_t *state);

/* Place instances in clearance order (wide canopies first), up to cap.
 * Written buffers must be disjoint from each other and all inputs.
 * Failure leaves the report, instances and grid untouched.
 */
int zvg_scatter(const struct zvg_request *req, struct zvg_instance *out,
                uint32_t cap, struct zvg_report *report);

/* Tip offset in the wind direction. Gust 0 or a zero direction yields
 * a zero bend. Magnitude scales with gust, scale, and (1 - stiffness).
 * Failure leaves bend untouched.
 */
int zvg_wind_bend(const struct zvg_instance *inst, const struct zvg_wind *wind,
                  struct zvg_bend *bend);

#endif
