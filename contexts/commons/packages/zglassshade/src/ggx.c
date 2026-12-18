/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "glass_internal.h"
#include <math.h>

double glass_smith_over_cos(double cosine, double alpha_squared)
{
    return 2 / (cosine + sqrt(fma(1 - alpha_squared, cosine * cosine, alpha_squared)));
}

double glass_smith(double cosine, double alpha_squared)
{
    return cosine > 0 ? cosine * glass_smith_over_cos(cosine, alpha_squared) : 0;
}

static double ggx(double cosine, double alpha_squared)
{
    double denominator = fma(-cosine, cosine, 1) + alpha_squared * cosine * cosine;
    return alpha_squared / (GLASS_PI * denominator * denominator);
}

static double distribution(const glass_surface *s, zrc_vec3 h, double mu_l)
{
    double mu_h = glass_clamp(glass_dot(s->n, h));
    double mu_v = glass_clamp(glass_dot(s->n, s->v));
    double alpha_squared = s->alpha * s->alpha;
    return ggx(mu_h, alpha_squared) * glass_smith_over_cos(mu_v, alpha_squared) *
           glass_smith_over_cos(mu_l, alpha_squared);
}

static double reflection_or_thin(const glass_surface *s, zrc_vec3 light, double mu_l,
                                 int c, bool reflected)
{
    if (!reflected)
        light = glass_add_scaled(light, s->n, 2 * mu_l);

    zrc_vec3 h = glass_add_scaled(s->v, light, 1);
    if (!glass_normalize(&h))
        return 0;
    double mu_i = glass_clamp(glass_dot(s->v, h));
    double eta_i, eta_t;
    glass_media(s, c, &eta_i, &eta_t);
    double fresnel = glass_fresnel(mu_i, eta_i, eta_t).exact;
    double r, t;
    glass_weights(s->thin, fresnel, glass_channel(s->filter, c), &r, &t);
    return 0.25 * distribution(s, h, mu_l) * (reflected ? r : t);
}

static double thick_transmission(const glass_surface *s, zrc_vec3 light, double mu_l, int c)
{
    double eta_i, eta_t;
    glass_media(s, c, &eta_i, &eta_t);
    if (eta_i == eta_t)
        return 0;
    /* The weighted half vector has the sign of eta_i - eta_t because
     * both directions point away from the interface. */
    zrc_vec3 sum = glass_add_scaled(s->v, light, 1);
    double difference = eta_i - eta_t;
    zrc_vec3 raw = glass_add_scaled(glass_scale(sum, eta_t), s->v, difference);
    /* Unit input vectors give |raw| >= |eta_i - eta_t|. Preserve that
     * bound when nearly matched indices amplify normalization error. */
    double denominator_squared = fmax(glass_dot(raw, raw), difference * difference);
    zrc_vec3 h = glass_scale(raw, copysign(1, difference));
    if (!glass_normalize(&h) || glass_dot(s->n, h) <= 0)
        return 0;

    double cos_i = glass_dot(s->v, h);
    double cos_t = -glass_dot(light, h);
    if (cos_i <= 0 || cos_t <= 0)
        return 0;
    double fresnel = glass_fresnel(glass_clamp(cos_i), eta_i, eta_t).exact;
    double jacobian_weight = eta_t * eta_t * cos_i * cos_t / denominator_squared;
    return distribution(s, h, mu_l) * jacobian_weight * (1 - fresnel) *
           glass_channel(s->filter, c);
}

enum zcontract_err zglassshade_bsdf_eval(const zglassshade_material *material, zrc_vec3 normal,
                                         zrc_vec3 view, zrc_vec3 light, double path_m,
                                         zglassshade_energy *out)
{
    if (!out || !glass_normalize(&light))
        return ZCONTRACT_INVALID_ARG;
    glass_surface s;
    enum zcontract_err status = glass_prepare(material, normal, view, path_m, &s);
    if (status != ZCONTRACT_OK)
        return status;

    zglassshade_energy value = {0};
    double signed_mu = glass_dot(s.n, light);
    bool reflected = signed_mu > 0;
    if (s.alpha > 0 && signed_mu != 0) {
        double mu_l = glass_clamp(fabs(signed_mu));
        double rgb[ZGLASSSHADE_RGB];
        for (int c = 0; c < ZGLASSSHADE_RGB; ++c) {
            if (glass_channel(s.indices, c) == 1)
                rgb[c] = 0;
            else if (reflected || s.thin)
                rgb[c] = reflection_or_thin(&s, light, mu_l, c, reflected);
            else
                rgb[c] = thick_transmission(&s, light, mu_l, c);
        }
        if (reflected)
            value.reflection = glass_rgb(rgb);
        else
            value.transmission = glass_rgb(rgb);
    }
    *out = value;
    return ZCONTRACT_OK;
}
