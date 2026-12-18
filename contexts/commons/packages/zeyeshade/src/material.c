/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "eye_internal.h"

static bool within(double x, double low, double high)
{
    return x >= low && x <= high;
}

static bool color(zrc_vec3 rgb, double high)
{
    return within(rgb.x, 0, high) && within(rgb.y, 0, high) && within(rgb.z, 0, high);
}

bool zes_material_valid(const zes_material *m)
{
    if (!color(m->iris_color, 1) || !color(m->collarette_color, 1) ||
        !color(m->sclera_color, 1))
        return false;
    if (!within(m->cornea_ior, 1.01, 2) || !within(m->cornea_roughness, 0.02, 1) ||
        !within(m->cornea_radius_m, 0.006, 0.020) ||
        !within(m->iris_depth_m, 0.0005, 0.008) ||
        !within(m->iris_radius_m, 0.002, 0.010) ||
        !within(m->limbus_width, 0.01, 0.25))
        return false;
    if (!(m->pupil_min_m > 0 && m->pupil_min_m < m->pupil_max_m &&
          m->pupil_max_m <= 0.85*m->iris_radius_m))
        return false;
    double edge_m = (1.0 + 0.5*m->limbus_width)*m->iris_radius_m;
    return edge_m < m->cornea_radius_m &&
           zes_sag(edge_m, m->cornea_radius_m) < m->iris_depth_m;
}

static bool unit(zrc_vec3 v)
{
    return fabs(hypot(hypot(v.x, v.y), v.z)-1.0) <= 1e-6;
}

bool zes_sample_valid(const zes_sample *s)
{
    return unit(s->eye_forward) && unit(s->eye_right) && unit(s->normal) &&
           unit(s->view_dir) && unit(s->light_dir) &&
           fabs(zes_dot(s->eye_forward, s->eye_right)) <= 1e-6 &&
           hypot(s->x, s->y) <= 3.0 && within(s->pupil_dilation, 0, 1) &&
           isfinite(s->light_rgb.x) && isfinite(s->light_rgb.y) &&
           isfinite(s->light_rgb.z) && color(s->light_rgb, INFINITY);
}

enum zcontract_err zes_material_preset(zes_preset preset, zes_material *out)
{
    static const zrc_vec3 pigments[ZES_PRESET_COUNT][2] = {
        [ZES_AMBER]      = {{0.35, 0.16, 0.043}, {0.52, 0.26, 0.072}},
        [ZES_HAZEL]      = {{0.19, 0.21, 0.071}, {0.37, 0.17, 0.041}},
        [ZES_GREEN]      = {{0.13, 0.24, 0.096}, {0.28, 0.21, 0.067}},
        [ZES_BLUE]       = {{0.10, 0.23, 0.38},  {0.19, 0.29, 0.34}},
        [ZES_DARK_BROWN] = {{0.074, 0.032, 0.014}, {0.13, 0.057, 0.022}},
        [ZES_GRAY]       = {{0.23, 0.27, 0.29},  {0.30, 0.33, 0.32}},
    };
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)preset >= ZES_PRESET_COUNT)
        return ZCONTRACT_OUT_OF_RANGE;
    *out = (zes_material){
        .iris_color = pigments[preset][0],
        .collarette_color = pigments[preset][1],
        .sclera_color = {0.87, 0.80, 0.75},
        .cornea_ior = 1.376,
        .cornea_roughness = 0.02,
        .cornea_radius_m = 0.0078,
        .iris_depth_m = 0.003,
        .iris_radius_m = 0.0058,
        .pupil_min_m = 0.001,
        .pupil_max_m = 0.004,
        .limbus_width = 0.11,
    };
    return ZCONTRACT_OK;
}

enum zcontract_err zes_adapt_pupil(double ambient_luminance, double seconds,
                                  double *dilation)
{
    if (!dilation)
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite(ambient_luminance) || ambient_luminance < 0 ||
        !isfinite(seconds) || seconds < 0 || !within(*dilation, 0, 1))
        return ZCONTRACT_OUT_OF_RANGE;
    double target = 1.0/(1.0 + 2.0*sqrt(ambient_luminance));
    double time_constant = target < *dilation ? 0.20 : 0.67;
    /* Clamp the exponential time argument before dividing large time steps. */
    double elapsed = fmin(seconds, 40.0*time_constant)/time_constant;
    *dilation = zes_clamp01(zes_mix(*dilation, target, -expm1(-elapsed)));
    return ZCONTRACT_OK;
}
