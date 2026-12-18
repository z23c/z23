/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEYESHADE_H
#define ZEYESHADE_H

#include <zcontract/zcontract.h>
#include <zrendercfg/zrendercfg.h>

typedef enum {
    ZES_AMBER, ZES_HAZEL, ZES_GREEN, ZES_BLUE, ZES_DARK_BROWN, ZES_GRAY,
    ZES_PRESET_COUNT
} zes_preset;

typedef struct {
    zrc_vec3 iris_color, collarette_color, sclera_color; /* Linear Rec.709 [0,1]. */
    double cornea_ior;             /* [1.01, 2] relative to air. */
    double cornea_roughness;       /* [0.02, 1] perceptual roughness. */
    double cornea_radius_m;        /* [0.006, 0.020] spherical curvature radius. */
    double iris_depth_m;           /* [0.0005, 0.008] from the corneal apex. */
    double iris_radius_m;          /* [0.002, 0.010] */
    double pupil_min_m, pupil_max_m; /* 0 < min < max <= 0.85 * iris_radius_m. */
    double limbus_width;           /* [0.01, 0.25] in iris radii, centered at 1. */
} zes_material;
/* The outer limbus must fit on the spherical cap above the iris plane. */

typedef struct {
    /* Orthonormal outward axis and iris +U axis; +V = forward cross right.
     * All directions are unit vectors (tolerance 1e-6) in the same frame.
     * The normal belongs to the sclera mesh; the corneal cap supplies its own. */
    zrc_vec3 eye_forward, eye_right, normal, view_dir, light_dir;
    /* Surface coordinates relative to the apex in iris radii. Radius <= 3. */
    double x, y;
    double pupil_dilation;         /* [0, 1], from constricted to dilated. */
    zrc_vec3 light_rgb;            /* Finite nonnegative linear Rec.709 radiance. */
} zes_sample;

typedef struct {
    zrc_vec3 cornea_normal; /* Unit world-space normal of the cap or wet sclera. */
    /* Unclamped iris lookup. The center is (0.5,0.5), the edge is 0.5 away.
     * On a ray miss these are the projected surface coordinates. */
    double iris_u, iris_v;
    double pupil_radius_m, pupil_mask, sclera_weight; /* Blended pupil coverage. */
    double cornea_fresnel; /* Directional reflectance of the outer layer. */
    double iris_caustic;   /* Caustic irradiance factor before pigment shading. */
    double albedo_total;   /* Upper bound across channels for reflected fraction. */
    zrc_vec3 iris_diffuse, sclera_diffuse, specular, radiance;
} zes_result;

/* Output storage is caller-owned, disjoint from inputs and unchanged on error. */
enum zcontract_err zes_material_preset(zes_preset preset, zes_material *out);
enum zcontract_err zes_evaluate(const zes_material *material, const zes_sample *sample,
                               zes_result *out);

/* Advance *dilation toward the target for a uniform field in cd/m^2.
 * Luminance and elapsed seconds must be finite and nonnegative. */
enum zcontract_err zes_adapt_pupil(double ambient_luminance, double seconds,
                                  double *dilation);

#endif
