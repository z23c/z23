/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMATERIALLOD_H
#define ZMATERIALLOD_H

#include "zmaterial/zmaterial.h"
#include "zrendercfg/zrendercfg.h"

typedef enum {
    ZML_TIER0_FULL, ZML_TIER1_STANDARD, ZML_TIER2_FAST, ZML_TIER3_IMPOSTOR
} zml_tier;

enum {
    ZML_NORMAL_MAP = 1u << 0, ZML_CLEARCOAT = 1u << 1,
    ZML_SUBSURFACE = 1u << 2, ZML_ANISOTROPY = 1u << 3,
    ZML_DETAIL_MAP = 1u << 4, ZML_PARALLAX = 1u << 5, ZML_AO_MAP = 1u << 6
};

typedef struct {
    double distance_m[3]; /* Strictly increasing and positive. */
    double px_per_m[3];   /* Strictly decreasing and positive. */
    double hysteresis;   /* Fractional half-width in (0, 0.5). */
} zml_policy;

typedef struct {
    double distance_m, px_per_m; /* Finite and nonnegative. */
    zrc_tier quality;            /* Unbiased at TIER_MEDIUM_RASTER. */
} zml_view;

typedef struct {
    zml_tier stable, fine, coarse;
    double coarse_weight; /* Smoothstep weight for mixing linear radiance. */
} zml_selection;

extern const zml_policy zml_default_policy;

/* On the first call use ZML_TIER0_FULL for *state or seed from a prior draw.
 * Keep the adjacent radiance blend enabled inside the transition, independent
 * of *state. Outside it both blend endpoints equal the stable tier.
 * At px_per_m == 0 the footprint score is 2.5 before quality bias. */
bool zml_select_tier(const zml_policy *policy, const zml_view *view,
                     zml_tier *state, zml_selection *out);

typedef struct {
    zmat_surface surface;
    double detail_normal_var; /* Finite and nonnegative roughness variance. */
    double sheen, subsurface; /* Fractions in [0,1]. */
    double scatter_color[3];  /* Linear RGB in [0,1]. */
} zml_material;

typedef struct {
    zml_material material;
    zml_tier tier;
    unsigned features;
    int alu_ops, tex_samples;
    double impostor_fresnel;
} zml_variant;

/* Cache variants per material. Output storage must be distinct from input.
 * Simplified variants must stay within 5% hemispherical luminance drift from
 * tier 0, using absolute drift when tier 0 has zero luminance.
 * All calls leave their caller-owned state and outputs unchanged on failure. */
bool zml_simplify(const zml_material *material, zml_tier tier, zml_variant *out);

/* Directional hemispherical reflectance in linear RGB for a cosine in [0,1].
 * This split-sum approximation excludes emission, opacity and occlusion. */
bool zml_directional_reflectance(const zml_variant *variant, double cosine, double rgb[3]);

typedef struct {
    double before, after; /* Cosine-weighted hemispherical luminance. */
    double absolute, relative; /* Relative to before when positive, absolute otherwise. */
} zml_drift;

bool zml_energy_drift(const zml_variant *before, const zml_variant *after, zml_drift *out);

#endif
