/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "glass_internal.h"
#include <math.h>

static double squared_ratio(double a, double b)
{
    double ratio = (a - b) / (a + b);
    return ratio * ratio;
}

zglassshade_fresnel_result glass_fresnel(double cos_i, double eta_i, double eta_t)
{
    if (eta_i == eta_t)
        return (zglassshade_fresnel_result){.cos_transmitted = cos_i};

    double eta = eta_i / eta_t;
    /* Factor 1 - eta² to preserve the critical-angle test for nearly
     * matched media, where sin²(theta_t) can round to exactly one. */
    double index_term = ((eta_t - eta_i) / eta_t) * (1 + eta);
    double cos_t_squared = cos_i == 1 ? 1 : fma(eta * eta, cos_i * cos_i, index_term);
    if (cos_t_squared < 0)
        return (zglassshade_fresnel_result){.exact = 1, .schlick = 1, .tir = true};

    double cos_t = sqrt(glass_clamp(cos_t_squared));
    double rs = squared_ratio(eta_i * cos_i, eta_t * cos_t);
    double rp = squared_ratio(eta_t * cos_i, eta_i * cos_t);
    double r0 = squared_ratio(eta_i, eta_t);
    double x = 1 - (eta_i > eta_t ? cos_t : cos_i);
    double x2 = x * x;
    return (zglassshade_fresnel_result){
        .exact = glass_clamp(0.5 * (rs + rp)),
        .schlick = r0 + (1 - r0) * x2 * x2 * x,
        .cos_transmitted = cos_t
    };
}

enum zcontract_err zglassshade_fresnel(double cos_incident, double eta_i, double eta_t,
                                       zglassshade_fresnel_result *out)
{
    if (!out || !isfinite(cos_incident) || !isfinite(eta_i) || !isfinite(eta_t))
        return ZCONTRACT_INVALID_ARG;
    if (cos_incident < 0 || cos_incident > 1 || eta_i < 1 || eta_i > 4 ||
        eta_t < 1 || eta_t > 4)
        return ZCONTRACT_OUT_OF_RANGE;
    *out = glass_fresnel(cos_incident, eta_i, eta_t);
    return ZCONTRACT_OK;
}

enum zcontract_err zglassshade_thin_slab(double interface_reflectance, double *reflection,
                                        double *transmission)
{
    if (!reflection || !transmission || reflection == transmission ||
        !isfinite(interface_reflectance))
        return ZCONTRACT_INVALID_ARG;
    if (interface_reflectance < 0 || interface_reflectance > 1)
        return ZCONTRACT_OUT_OF_RANGE;
    glass_weights(true, interface_reflectance, 1, reflection, transmission);
    return ZCONTRACT_OK;
}

void glass_weights(bool thin, double fresnel, double filter, double *r, double *t)
{
    if (thin) {
        double denominator = 1 + fresnel;
        *r = 2 * fresnel / denominator;
        *t = ((1 - fresnel) / denominator) * filter;
    } else {
        *r = fresnel;
        *t = (1 - fresnel) * filter;
    }
}

zrc_vec3 glass_refract(zrc_vec3 view, zrc_vec3 normal, double cos_i, double cos_t,
                       double eta)
{
    if (eta == 1)
        return glass_scale(view, -1);
    zrc_vec3 tangent = glass_add_scaled(view, normal, -cos_i);
    return glass_add_scaled(glass_scale(normal, -cos_t), tangent, -eta);
}
