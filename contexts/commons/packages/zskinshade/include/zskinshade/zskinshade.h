/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKINSHADE_H
#define ZSKINSHADE_H

#include "zcontract/zcontract.h"
#include "zrendercfg/zrendercfg.h"

/* Colors are scene-linear Rec.709 RGB. Directions point outward and must
 * be unit length (squared length within 1e-6 of one). Distances are meters.
 * Pass disjoint inputs and outputs. All outputs stay unchanged on error. */
#define ZSS_MAX_CURVATURE 1000.0
#define ZSS_MIN_MFP_M 0.000001
#define ZSS_MAX_MFP_M 0.1

typedef struct {
    zrc_vec3 mfp_m; /* red > green > blue, within [ZSS_MIN_MFP_M, ZSS_MAX_MFP_M] */
} zss_profile;

typedef struct {
    double melanin, hemoglobin, oiliness; /* [0,1] */
    double oil_roughness, pore_roughness; /* perceptual roughness [0.01,1] */
    zss_profile profile;
} zss_skin;

typedef enum {
    ZSS_FAIR, ZSS_LIGHT, ZSS_MEDIUM, ZSS_OLIVE, ZSS_BROWN, ZSS_DEEP,
    ZSS_PRESET_COUNT
} zss_preset;

enum zcontract_err zss_skin_init(double melanin, double hemoglobin, double oiliness,
                                zss_skin *out);
enum zcontract_err zss_skin_preset(zss_preset preset, zss_skin *out);
enum zcontract_err zss_diffuse_albedo(const zss_skin *skin, zrc_vec3 *out);
enum zcontract_err zss_fresnel(double cosine, double *out);

/* Profile density in m^-2, normalized against 2*pi*r dr on [0,infinity).
 * The enclosed fraction is the integral from zero through radius_m. */
enum zcontract_err zss_profile_density(const zss_profile *profile, double radius_m,
                                      zrc_vec3 *out);
enum zcontract_err zss_profile_enclosed(const zss_profile *profile, double radius_m,
                                       zrc_vec3 *out);
enum zcontract_err zss_transmittance(const zss_profile *profile, double thickness_m,
                                    zrc_vec3 *out);

typedef struct {
    int width, height;
    double max_curvature; /* (0,ZSS_MAX_CURVATURE], inverse meters */
    double penumbra;      /* [0,1], width in cosine space, 0 for a hard shadow */
} zss_lut_desc;

/* Row-major RGB, x spans signed NdotL [-1,1], y spans [0,max_curvature].
 * A singleton x stores the angular mean; a singleton y samples zero curvature.
 * Capacity counts zrc_vec3 elements. Use the baking descriptor for lookup. */
enum zcontract_err zss_lut_bake(const zss_profile *profile, const zss_lut_desc *desc,
                               zrc_vec3 *texels, size_t capacity);
enum zcontract_err zss_lut_eval(const zss_lut_desc *desc, const zrc_vec3 *texels,
                               size_t capacity, double n_dot_l, double curvature,
                               zrc_vec3 *out);

typedef struct { double offset_m; zrc_vec3 weight; } zss_tap;

/* Both axes use these symmetric taps. Pass the maximum absolute offset in
 * meters. Each channel sums to one. Capacity counts zss_tap elements. */
enum zcontract_err zss_kernel(const zss_profile *profile, double radius_m, int count,
                             zss_tap *taps, size_t capacity);

typedef struct {
    zrc_vec3 normal, view, light;
    double curvature;   /* [0,ZSS_MAX_CURVATURE], inverse meters */
    double penumbra;    /* [0,1], width in cosine space */
    double thickness_m; /* finite and >= 0 */
} zss_geometry;

typedef struct {
    zrc_vec3 diffuse, transmitted;
    double specular; /* achromatic */
} zss_direct;

/* Unit-light contributions, including incidence and 1/pi for diffuse and
 * transmission. Sum the components, then multiply by linear light radiance.
 * The diffuse field includes curvature scattering. A backfacing view is dark. */
enum zcontract_err zss_eval_direct(const zss_skin *skin, const zss_geometry *geometry,
                                  zss_direct *out);

typedef struct {
    zrc_vec3 reflected, transmitted, total;
    double bound; /* analytic directional upper bound for the flat model */
} zss_energy;

/* Integrate the flat, hard-shadow model over both incident hemispheres at
 * fixed view cosine (0,1]. Resolution [1,512] is per specular quadrature axis. */
enum zcontract_err zss_audit_energy(const zss_skin *skin, double view_cosine,
                                    double thickness_m, int resolution, zss_energy *out);

#endif
