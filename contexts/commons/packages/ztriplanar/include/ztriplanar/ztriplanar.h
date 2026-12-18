/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRIPLANAR_H
#define ZTRIPLANAR_H

#include "zcontract/zcontract.h"
#include "zmaterial/zmaterial.h"

enum { ZTP_X, ZTP_Y, ZTP_Z, ZTP_AXES, ZTP_TAPS = 4 };

typedef struct { double u, v; } ztp_uv;
typedef struct { double axis[ZTP_AXES]; } ztp_weight_set;

typedef struct {
    ztp_uv uv;
    struct zcontract_vec3d du_dp, dv_dp;
} ztp_plane;

typedef struct { ztp_plane axis[ZTP_AXES]; } ztp_projection;

typedef struct { ztp_uv uv; double weight; } ztp_tap;

typedef struct {
    ztp_projection projection;
    ztp_tap taps[ZTP_AXES][ZTP_TAPS];
} ztp_stochastic;

typedef enum {
    ZTP_WHITEOUT, /* Slope blend using the projected UV derivatives. */
    ZTP_RNM,      /* Shortest-arc reorientation from each signed plane. */
    ZTP_UDN       /* Projected tangent offsets, omitting the sample Z. */
} ztp_normal_mode;

typedef struct {
    zmat_pbr pbr;
    struct zcontract_vec3d tangent_normal;
} ztp_layer;

typedef struct {
    ztp_layer axis[ZTP_AXES];
    bool use_bottom;
    ztp_layer bottom;
} ztp_layers;

typedef struct {
    zmat_pbr pbr;
    struct zcontract_vec3d normal;
} ztp_material;

/* All inputs are finite. Geometry normals need only be nonzero.
 * A null pointer or invalid input returns false and leaves output untouched. */
bool ztp_weights(const struct zcontract_vec3d *normal, double sharpness,
                 ztp_weight_set *out);
bool ztp_project_uv(const struct zcontract_vec3d *position,
                    const struct zcontract_vec3d *normal, double tiling_per_m,
                    ztp_projection *out);

/* Look up repeating textures at the four translated taps per plane and blend
 * with their weights. Use the plane derivatives for each texture lookup. */
bool ztp_eval_stochastic(const struct zcontract_vec3d *position,
                         const struct zcontract_vec3d *normal, double tiling_per_m,
                         uint64_t seed, ztp_stochastic *out);

/* Both normal blend functions require finite, positive tiling_per_m. It
 * scales Whiteout and UDN slopes. RNM is independent of tiling. If the
 * blended normal cancels to zero, the unit geometry normal is returned.
 * Samples indexed by ZTP_X/Y/Z are unit to 1e-6 in length with positive Z. */
bool ztp_blend_normals(const struct zcontract_vec3d *normal, double sharpness,
                       double tiling_per_m,
                       const struct zcontract_vec3d samples[ZTP_AXES],
                       ztp_normal_mode mode, struct zcontract_vec3d *out);

/* The optional bottom layer replaces Y only on negative-Y faces. Each
 * selected layer's normal_scale is applied to its corresponding sample. */
bool ztp_eval_material(const struct zcontract_vec3d *normal, double sharpness,
                       double tiling_per_m, const ztp_layers *layers, ztp_normal_mode mode,
                       ztp_material *out);

#endif
