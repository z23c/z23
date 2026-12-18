/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "glass_internal.h"
#include <math.h>

/* Sample the projected disk of the stretched visible hemisphere, then
 * unstretch its normal. Each stratum integrates equal visible-normal mass.
 * Isotropy lets the view sit in the local XZ plane. */
static zrc_vec3 visible_normal(zrc_vec3 stretched, double alpha, double radius, double phi)
{
    double x = radius * cos(phi);
    double y = radius * sin(phi);
    double blend = 0.5 * (1 + stretched.z);
    y = (1 - blend) * sqrt(fmax(0, 1 - x * x)) + blend * y;
    double z = sqrt(fmax(0, 1 - x * x - y * y));
    zrc_vec3 h = {
        alpha * (z * stretched.x - y * stretched.z),
        alpha * x,
        fmax(0, z * stretched.z + y * stretched.x)
    };
    glass_normalize(&h);
    return h;
}

static void audit_facet(const glass_surface *s, zrc_vec3 h, zrc_vec3 v, double *r, double *t)
{
    double cos_i = glass_clamp(glass_dot(v, h));
    double alpha_squared = s->alpha * s->alpha;
    double reflected_cos = 2 * cos_i * h.z - v.z;
    double visibility_r = glass_smith(reflected_cos, alpha_squared);

    for (int c = 0; c < ZGLASSSHADE_RGB; ++c) {
        double eta_i, eta_t;
        glass_media(s, c, &eta_i, &eta_t);
        if (eta_i == eta_t)
            continue;

        zglassshade_fresnel_result f = glass_fresnel(cos_i, eta_i, eta_t);
        double facet_r, facet_t;
        glass_weights(s->thin, f.exact, glass_channel(s->filter, c), &facet_r, &facet_t);
        r[c] += facet_r * visibility_r;
        if (facet_t == 0)
            continue;

        double transmitted_cos = reflected_cos;
        if (!s->thin) {
            zrc_vec3 ray = glass_refract(v, h, cos_i, f.cos_transmitted, eta_i / eta_t);
            transmitted_cos = -ray.z;
        }
        t[c] += facet_t * glass_smith(transmitted_cos, alpha_squared);
    }
}

static zglassshade_energy integrate(const glass_surface *s)
{
    double mu = glass_clamp(glass_dot(s->n, s->v));
    zrc_vec3 view = {sqrt(fma(-mu, mu, 1)), 0, mu};
    zrc_vec3 stretched = {s->alpha * view.x, 0, mu};
    glass_normalize(&stretched);
    double r[ZGLASSSHADE_RGB] = {0}, t[ZGLASSSHADE_RGB] = {0};
    for (int i = 0; i < GLASS_AUDIT_RADIAL; ++i) {
        double radius = sqrt((i + 0.5) / GLASS_AUDIT_RADIAL);
        for (int j = 0; j < GLASS_AUDIT_AZIMUTH; ++j) {
            double phi = (2 * GLASS_PI / GLASS_AUDIT_AZIMUTH) * (j + 0.5);
            zrc_vec3 h = visible_normal(stretched, s->alpha, radius, phi);
            audit_facet(s, h, view, r, t);
        }
    }

    double samples = GLASS_AUDIT_RADIAL * GLASS_AUDIT_AZIMUTH;
    for (int c = 0; c < ZGLASSSHADE_RGB; ++c) {
        r[c] /= samples;
        t[c] = glass_channel(s->indices, c) == 1 ? glass_channel(s->filter, c) : t[c] / samples;
    }
    return (zglassshade_energy){glass_rgb(r), glass_rgb(t)};
}

enum zcontract_err zglassshade_audit(const zglassshade_material *material, zrc_vec3 normal,
                                     zrc_vec3 view, double path_m, zglassshade_energy *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    glass_surface s;
    enum zcontract_err status = glass_prepare(material, normal, view, path_m, &s);
    if (status != ZCONTRACT_OK)
        return status;

    if (s.alpha == 0) {
        zglassshade_ray ray;
        status = zglassshade_trace(material, normal, view, path_m, &ray);
        if (status != ZCONTRACT_OK)
            return status;
        *out = ray.energy;
    } else {
        *out = integrate(&s);
    }
    return ZCONTRACT_OK;
}
