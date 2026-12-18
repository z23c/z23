/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zss_internal.h"
#include "zmaterial/zmaterial.h"

/* The material convention is F0 = 0.16 * reflectance^2. */
static const float reflectance = 5.0f / 12.0f;

double zss_f(double cosine)
{
    double f0 = 0.16 * zss_square(reflectance);
    double x = 1 - cosine;
    return f0 + (1 - f0) * zss_square(zss_square(x)) * x;
}

enum zcontract_err zss_fresnel(double cosine, double *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_in(cosine, 0, 1))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = zss_f(cosine);
    return ZCONTRACT_OK;
}

double zss_f_bound(double cosine)
{
    /* The smallest V.H occurs with an opposing, horizon-level light.
     * The rationalized form stays accurate at grazing angles. */
    double min_vh = cosine / sqrt(2 * (1 + sqrt(fmax(0, 1 - cosine * cosine))));
    return zss_f(min_vh);
}

double zss_body_budget(double view_cosine, double light_cosine)
{
    double f0 = zss_f(1);
    double mean = f0 + (1 - f0) / 21;
    return 1 - fmax(mean, fmax(zss_f_bound(view_cosine), zss_f_bound(light_cosine)));
}

double zss_oil_weight(const zss_skin *skin)
{
    return 0.35 + 0.50 * skin->oiliness;
}

static double dot(zrc_vec3 a, zrc_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static bool unit(zrc_vec3 v)
{
    return zss_in(dot(v, v), 1 - 1e-6, 1 + 1e-6);
}

static zrc_vec3 normalized(zrc_vec3 v)
{
    double inv = 1 / sqrt(dot(v, v));
    return (zrc_vec3){v.x * inv, v.y * inv, v.z * inv};
}

static bool valid_geometry(const zss_geometry *g)
{
    return unit(g->normal) && unit(g->view) && unit(g->light) &&
           zss_in(g->curvature, 0, ZSS_MAX_CURVATURE) && zss_in(g->penumbra, 0, 1) &&
           zss_distance(g->thickness_m);
}

static bool specular(const zss_skin *skin, zrc_vec3 n, zrc_vec3 v, zrc_vec3 l,
                     double *out)
{
    const float normal[] = {(float)n.x, (float)n.y, (float)n.z};
    const float view[] = {(float)v.x, (float)v.y, (float)v.z};
    const float light[] = {(float)l.x, (float)l.y, (float)l.z};
    const float white[] = {1, 1, 1};
    zmat_pbr surface = {.roughness = (float)skin->oil_roughness,
                        .reflectance = reflectance};
    float oil[3], pores[3];
    if (!zmat_eval_pbr_direct(&surface, normal, light, view, white, 1, oil))
        return false;
    surface.roughness = (float)skin->pore_roughness;
    if (!zmat_eval_pbr_direct(&surface, normal, light, view, white, 1, pores))
        return false;
    double w = zss_oil_weight(skin);
    *out = w * oil[0] + (1 - w) * pores[0];
    return true;
}

static zss_direct body_response(const zss_skin *skin, const zss_geometry *g,
                                double nv, double nl)
{
    zrc_vec3 rho = zss_albedo(skin);
    /* In hard light, cosine * (1 - F_avg) is a lower bound on the
     * remaining interface budget at the incident patch. Apply the cosine
     * factor before spatial diffusion and penumbra softening. */
    zrc_vec3 sss = zss_scatter(&skin->profile, nl, g->curvature, g->penumbra, true);
    zrc_vec3 beer = zss_beer(&skin->profile, g->thickness_m);
    double scale = zss_body_budget(nv, 1) / ZSS_PI;
    double back = zss_body_budget(nv, fabs(nl)) * fmax(0, -nl) / ZSS_PI;
    return (zss_direct){
        .diffuse = {scale * rho.x * sss.x, scale * rho.y * sss.y, scale * rho.z * sss.z},
        .transmitted = {back * (1 - rho.x) * beer.x, back * (1 - rho.y) * beer.y,
                        back * (1 - rho.z) * beer.z}
    };
}

enum zcontract_err zss_eval_direct(const zss_skin *skin, const zss_geometry *geometry,
                                  zss_direct *out)
{
    if (!skin || !geometry || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_skin_valid(skin) || !valid_geometry(geometry))
        return ZCONTRACT_OUT_OF_RANGE;
    zrc_vec3 n = normalized(geometry->normal);
    zrc_vec3 v = normalized(geometry->view);
    zrc_vec3 l = normalized(geometry->light);
    double nv = fmin(1, dot(n, v)), nl = fmax(-1, fmin(1, dot(n, l)));
    zss_direct result = {0};
    if (nv > 0) {
        result = body_response(skin, geometry, nv, nl);
        if (nl > 0 && !specular(skin, n, v, l, &result.specular))
            return ZCONTRACT_OUT_OF_RANGE;
    }
    *out = result;
    return ZCONTRACT_OK;
}
