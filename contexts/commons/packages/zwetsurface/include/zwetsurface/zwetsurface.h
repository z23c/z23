/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWETSURFACE_H
#define ZWETSURFACE_H

#include "zcontract/zcontract.h"
#include "zmaterial/zmaterial.h"
#include "zrendercfg/zrendercfg.h"
#include "zriverflow/zriverflow.h"
#include "zweather/zweather.h"

#define ZWS_WATER_IOR 1.333
#define ZWS_WATER_F0 0.02

typedef struct {
    zrc_vec3 geometric_normal;  /* World space, +Y up. Any nonzero length. */
    double porosity, shelter;   /* [0,1]. Shelter 1 excludes all rain. */
    double cavity_mm;           /* Nonnegative storage capacity. */
    double puddle_max_slope_deg; /* [0,90]. Downward and vertical faces never pool. */
} zws_surface;

typedef struct {
    zwx_conditions weather;     /* Rain in mm/h, cloud cover in [0,1]. */
    double humidity;            /* Relative humidity [0,1]. */
    double temperature_c;
    double wind_m_s;            /* Nonnegative speed. */
} zws_air;

typedef struct {
    double wetness;             /* [0,1]. Zero-initialize for a dry start. */
    double puddle_depth_mm;     /* Nonnegative. */
} zws_state;

typedef struct {
    double x_m, z_m, time_s;    /* World plane and nonnegative animation time. */
    double rain_rate_mm_h;      /* Nonnegative. Apply accounts for shelter. */
    uint32_t seed;
} zws_ripple;

typedef struct {
    zmat_pbr material;
    zrc_vec3 normal;            /* World-space unit normal. */
} zws_sample;

/* All numeric inputs must be finite. Errors leave caller storage unchanged.
 * A zero step validates without writing. Positive steps clamp depth to the
 * current cavity and clear standing water from ineligible geometry. */
enum zcontract_err zws_step(zws_state *state, const zws_surface *surface,
                            const zws_air *air, double dt_s);

/* Animate the unit normal of a flat water plane. The caller supplies time and
 * seed explicitly. Zero rain gives +Y. */
enum zcontract_err zws_ripple_normal(const zws_ripple *ripple, zrc_vec3 *out);

/* Feed the dry material and world-space shading normal each time. Puddles reach
 * full optical coverage at 1 mm. Ripple spatial coordinates are in metres. */
enum zcontract_err zws_apply(const zws_state *state, const zws_surface *surface,
                             const zmat_pbr *dry, const zrc_vec3 *shading_normal,
                             const zws_ripple *ripple, zws_sample *out);

/* Offline bank cook. Buffers are disjoint and row-major. Sample the river
 * once per terrain/channel change. Nonzero bytes are channel centers. */
enum { ZWS_BANK_AXIS = 512, ZWS_BANK_RADIUS = 5 };
typedef struct {
    const uint8_t *channel;
    size_t count, width, height;
} zws_raster;

typedef struct {
    size_t x, y, width, height;
} zws_tile;

enum zcontract_err zws_channel_raster(const zrf_network *river, uint8_t *channel,
                                      size_t capacity);

/* Exact squared distances in cells, UINT32_MAX for a dry raster.
 * Each axis must be in [1, ZWS_BANK_AXIS]. */
enum zcontract_err zws_bank_squared(zws_raster raster, uint32_t *d2, size_t capacity);

/* Crop from a potentially larger raster. Each expanded axis (tile plus
 * five neighbors on each side, clipped to world bounds) must fit
 * ZWS_BANK_AXIS. Scratch holds one uint32_t per expanded cell. Output
 * is one byte per interior cell, squared distance saturated at 25. */
enum zcontract_err zws_bank_cook(zws_raster world, zws_tile tile,
                                uint32_t *scratch, size_t scratch_count,
                                uint8_t *mask, size_t mask_count);

#endif
