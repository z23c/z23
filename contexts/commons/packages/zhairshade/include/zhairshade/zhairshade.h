/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHAIRSHADE_H
#define ZHAIRSHADE_H

#include <zcontract/zcontract.h>
#include <zrendercfg/zrendercfg.h>

typedef enum {
    ZHS_JET_BLACK,
    ZHS_DARK_BROWN,
    ZHS_CHESTNUT,
    ZHS_AUBURN_RED,
    ZHS_GOLDEN_BLONDE,
    ZHS_SILVER_GRAY,
    ZHS_PRESET_COUNT
} zhs_preset;

#define ZHS_MAX_CUTICLE_TILT_RAD 0.17453292519943295
#define ZHS_MIN_IOR 1.3
#define ZHS_MAX_IOR 2.0

typedef struct {
    double melanin, redness, roughness; /* [0,1], including endpoints */
    double cuticle_tilt_rad;             /* [0, ZHS_MAX_CUTICLE_TILT_RAD] */
    double ior;                          /* [ZHS_MIN_IOR, ZHS_MAX_IOR] */
    zrc_vec3 dye_tint;                    /* linear RGB diameter transmittance in [0,1] */
} zhs_material;

typedef struct {
    zrc_vec3 r, tt, trt, total;
} zhs_scattering;

/* For all calls, output storage is caller-owned, disjoint from inputs,
 * and unchanged on error. Non-finite and zero direction inputs are invalid.
 * Finite parameters outside their documented ranges return OUT_OF_RANGE. */
enum zcontract_err zhs_material_preset(zhs_preset preset, zhs_material *out);

/* Linear RGB absorption coefficients in inverse fiber-radius units. */
enum zcontract_err zhs_melanin_to_sigma_a(double melanin, double redness,
                                         zrc_vec3 dye_tint, zrc_vec3 *out);

/* Tangent runs root to tip. Light and view both point away from the fiber.
 * Directions are normalized internally. The linear RGB BCSDF is a density
 * per unit solid angle, with the fiber projection convention built in.
 * Integrate against d(omega) directly, with no additional cosine. */
enum zcontract_err zhs_eval(const zhs_material *material, const zrc_vec3 *tangent,
                           const zrc_vec3 *light, const zrc_vec3 *view,
                           zhs_scattering *out);

/* Integrate the total BCSDF over the outgoing sphere for one incident direction.
 * Azimuth is integrated analytically and elevation numerically.
 * The returned RGB directional albedo is an unclamped quadrature estimate. */
enum zcontract_err zhs_furnace(const zhs_material *material, const zrc_vec3 *tangent,
                              const zrc_vec3 *light, zrc_vec3 *out);

#endif
