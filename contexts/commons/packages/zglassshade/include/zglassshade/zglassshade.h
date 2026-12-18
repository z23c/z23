/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGLASSSHADE_H
#define ZGLASSSHADE_H

#include "zcontract/zcontract.h"
#include "zrendercfg/zrendercfg.h"

/* RGB is scene-linear, ordered red, green, blue. Directions and colors use
 * the render configuration vector convention. Outputs are caller-owned and
 * unchanged on error. Use output storage disjoint from inputs. */
enum { ZGLASSSHADE_RED, ZGLASSSHADE_GREEN, ZGLASSSHADE_BLUE, ZGLASSSHADE_RGB };

typedef enum { ZGLASSSHADE_THIN_WALLED, ZGLASSSHADE_THICK_VOLUME } zglassshade_mode;
typedef enum {
    ZGLASSSHADE_ARCHITECTURAL_CLEAR,
    ZGLASSSHADE_TINTED_AUTO_GLASS,
    ZGLASSSHADE_FROSTED_BATHROOM,
    ZGLASSSHADE_CROWN_CRYSTAL,
    ZGLASSSHADE_FLINT_DISPERSION,
    ZGLASSSHADE_WATER_CLEAR,
    ZGLASSSHADE_PRESET_COUNT
} zglassshade_preset_id;

typedef struct {
    zglassshade_mode mode;
    double ior;                    /* Central IOR in [1, 4], exterior is air. */
    double abbe;                   /* Zero disables dispersion, otherwise positive. */
    double roughness, transmission; /* Perceptual roughness and weight in [0, 1]. */
    zrc_vec3 tint, attenuation_color;
    double attenuation_distance_m; /* Zero disables volume absorption. */
} zglassshade_material;

typedef struct {
    double exact, schlick, cos_transmitted;
    bool tir;
} zglassshade_fresnel_result;

typedef struct {
    zrc_vec3 reflection, transmission;
} zglassshade_energy;

typedef struct {
    zrc_vec3 reflected;
    zrc_vec3 transmitted[ZGLASSSHADE_RGB]; /* Green is the central ray. */
    bool tir[ZGLASSSHADE_RGB];            /* TIR directions are zero. */
    zglassshade_energy energy;
    double alpha;                       /* GGX slope width, zero for smooth. */
} zglassshade_ray;

enum zcontract_err zglassshade_preset(zglassshade_preset_id id, zglassshade_material *out);
enum zcontract_err zglassshade_indices(double ior, double abbe, zrc_vec3 *out);
enum zcontract_err zglassshade_fresnel(double cos_incident, double eta_i, double eta_t,
                                       zglassshade_fresnel_result *out);
enum zcontract_err zglassshade_thin_slab(double interface_reflectance, double *reflection,
                                        double *transmission);
enum zcontract_err zglassshade_beer(zrc_vec3 color, double distance_m, double path_m,
                                    zrc_vec3 *out);

/* Normal points from glass to air. View and light point away from the
 * surface, following the material BSDF convention. Any finite nonzero
 * vector is normalized internally. For a thin sheet, both sides face air.
 * path_m is the actual segment length traveled inside a thick medium. */
enum zcontract_err zglassshade_trace(const zglassshade_material *material, zrc_vec3 normal,
                                     zrc_vec3 view, double path_m, zglassshade_ray *out);

/* Continuous single-scatter BSDF in inverse steradians, with no cosine or
 * radiance index scaling. For smooth materials and index-matched channels
 * the delta contribution is available through trace and audit. */
enum zcontract_err zglassshade_bsdf_eval(const zglassshade_material *material, zrc_vec3 normal,
                                         zrc_vec3 view, zrc_vec3 light, double path_m,
                                         zglassshade_energy *out);

/* Deterministic directional-hemispherical integration over both exit
 * hemispheres. Values are spectral power fractions, including any delta. */
enum zcontract_err zglassshade_audit(const zglassshade_material *material, zrc_vec3 normal,
                                     zrc_vec3 view, double path_m, zglassshade_energy *out);

#endif
