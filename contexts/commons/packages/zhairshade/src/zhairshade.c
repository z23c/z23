/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairshade_internal.h"
#include <math.h>

static double logistic(double offset, double scale)
{
    double e = exp(-fabs(offset) / scale);
    double d = 1.0 + e;
    return e / (scale * d * d);
}

static double longitudinal_mass(double center, double scale)
{
    /* Integral of the logistic over the physical elevation interval. */
    double half_pi = 0.5 * ZHS_PI;
    return 0.5 * (tanh((half_pi - center) / (2.0 * scale)) +
                  tanh((half_pi + center) / (2.0 * scale)));
}

static double longitudinal(zhs_profile p, zhs_direction incoming, zhs_direction outgoing)
{
    double mass_in = longitudinal_mass(p.shift - incoming.theta, p.scale);
    double mass_out = longitudinal_mass(p.shift - outgoing.theta, p.scale);
    /* Convert the normalized elevation densities to solid angle and take their
     * minimum. The floor bounds the reciprocal density at both poles. */
    double divisor = fmax(mass_in * outgoing.radial, mass_out * incoming.radial);
    return logistic(incoming.theta + outgoing.theta - p.shift, p.scale) /
           fmax(divisor, 0.025);
}

static double azimuthal(double phi, double center, double scale)
{
    double wrapped = remainder(phi - center, 2.0 * ZHS_PI);
    return logistic(wrapped, scale) / tanh(ZHS_PI / (2.0 * scale));
}

static double glint(const zhs_model *model, zhs_direction incoming,
                    zhs_direction outgoing)
{
    /* Effective transverse index and the stationary deflection of the TRT ray. */
    double radial_sq = 0.5 * (incoming.radial * incoming.radial +
                              outgoing.radial * outgoing.radial);
    double ior_sq = model->ior * model->ior;
    double inverse_eta_sq = radial_sq / (ior_sq - 1.0 + radial_sq);
    double h_sq = fmax(0.0, 4.0 * inverse_eta_sq - 1.0) /
                  (3.0 * fmax(0.25, inverse_eta_sq));
    double h = sqrt(h_sq);
    return 4.0 * asin(h * sqrt(inverse_eta_sq)) - 2.0 * asin(h);
}

static void azimuthal_weights(const zhs_model *model, zhs_direction incoming,
                              zhs_direction outgoing, double density[3])
{
    double phi = zhs_azimuth(incoming, outgoing);
    double scale = model->azimuth_scale;
    double center = glint(model, incoming, outgoing);
    double trt_center = azimuthal(phi, 0.0, 1.3 * scale);
    double trt_glints = 0.5 * (azimuthal(phi, center, scale) +
                               azimuthal(phi, -center, scale));
    density[0] = azimuthal(phi, 0.0, 2.0 * scale);
    density[1] = azimuthal(phi, ZHS_PI, scale);
    density[2] = 0.5 * (trt_center + trt_glints);
    /* At the fiber axis, azimuth is undefined. Fade to a uniform circle. */
    double directional = fmin(1.0, 20.0 * incoming.radial) *
                         fmin(1.0, 20.0 * outgoing.radial);
    for (unsigned p = 0; p < 3; ++p)
        density[p] = directional * density[p] + (1.0 - directional) / (2.0 * ZHS_PI);
}

zhs_path zhs_trace(double radial, double ior)
{
    /* Central chord of the cylinder. Snell and unpolarized dielectric Fresnel. */
    double sin_transmitted_sq = fmax(0.0, 1.0 - radial * radial) / (ior * ior);
    double cos_transmitted = sqrt(1.0 - sin_transmitted_sq);
    double rs = (radial - ior * cos_transmitted) / (radial + ior * cos_transmitted);
    double rp = (ior * radial - cos_transmitted) / (ior * radial + cos_transmitted);
    double fresnel = 0.5 * (rs * rs + rp * rp);
    double transmission = 1.0 - fresnel;
    return (zhs_path){fresnel, transmission * transmission, 2.0 / cos_transmitted};
}

static double tt_channel(zhs_path a, zhs_path b, double ta, double tb)
{
    return fmin(a.transmission * ta, b.transmission * tb);
}

static double trt_channel(zhs_path a, zhs_path b, double ta, double tb)
{
    return fmin(a.transmission * a.fresnel * ta * ta,
                b.transmission * b.fresnel * tb * tb);
}

zhs_scattering zhs_evaluate(const zhs_model *model, zhs_direction incoming,
                            zhs_direction outgoing, zhs_path first, bool integrate_azimuth)
{
    double density[3] = {1.0, 1.0, 1.0};
    if (!integrate_azimuth)
        azimuthal_weights(model, incoming, outgoing, density);
    for (unsigned p = 0; p < 3; ++p)
        density[p] *= longitudinal(model->longitudinal[p], incoming, outgoing);

    zhs_path second = zhs_trace(outgoing.radial, model->ior);
    double r = density[0] * fmin(first.fresnel, second.fresnel);
    zrc_vec3 sigma = model->sigma_a;
    double absorption[3] = {sigma.x, sigma.y, sigma.z};
    double tt[3], trt[3];
    for (unsigned c = 0; c < 3; ++c) {
        double ta = exp(-absorption[c] * first.distance);
        double tb = exp(-absorption[c] * second.distance);
        tt[c] = density[1] * tt_channel(first, second, ta, tb);
        trt[c] = density[2] * trt_channel(first, second, ta, tb);
    }
    return (zhs_scattering){
        .r = {r, r, r},
        .tt = {tt[0], tt[1], tt[2]},
        .trt = {trt[0], trt[1], trt[2]},
        .total = {r + tt[0] + trt[0], r + tt[1] + trt[1], r + tt[2] + trt[2]},
    };
}

enum zcontract_err zhs_eval(const zhs_material *material, const zrc_vec3 *tangent,
                           const zrc_vec3 *light, const zrc_vec3 *view,
                           zhs_scattering *out)
{
    zrc_vec3 axis, toward_light, toward_view;
    if (!out || !zhs_unit(tangent, &axis) || !zhs_unit(light, &toward_light) ||
        !zhs_unit(view, &toward_view))
        return ZCONTRACT_INVALID_ARG;

    zhs_model model;
    enum zcontract_err status = zhs_build_model(material, &model);
    if (status != ZCONTRACT_OK)
        return status;

    zhs_direction incoming = zhs_project(axis, toward_light);
    zhs_direction outgoing = zhs_project(axis, toward_view);
    *out = zhs_evaluate(&model, incoming, outgoing, zhs_trace(incoming.radial, model.ior), false);
    return ZCONTRACT_OK;
}
