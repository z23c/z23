/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zss_internal.h"

/* Sample the visible GGX normal distribution by projecting a disk onto
 * the stretched hemisphere, then unstretching the sampled normal. */
static zrc_vec3 visible_half(double vx, double vz, double alpha, double x, double y)
{
    double len = hypot(alpha * vx, vz);
    double sx = alpha * vx / len, sz = vz / len;
    double h = sqrt(fmax(0, 1 - x * x));
    double blend = 0.5 * (1 + sz);
    y = (1 - blend) * h + blend * y;
    double z = sqrt(fmax(0, 1 - x * x - y * y));
    zrc_vec3 n = {alpha * (z * sx - y * sz), alpha * x, fmax(0, z * sz + y * sx)};
    len = hypot(hypot(n.x, n.y), n.z);
    return (zrc_vec3){n.x / len, n.y / len, n.z / len};
}

static double smith_projected(double cosine, double alpha)
{
    return sqrt(cosine * cosine + alpha * alpha * (1 - cosine * cosine));
}

static double sample_reflection(double vx, double vz, double alpha, double x, double y)
{
    zrc_vec3 h = visible_half(vx, vz, alpha, x, y);
    double vh = fmin(1, vx * h.x + vz * h.z);
    double lz = 2 * vh * h.z - vz;
    if (lz <= 0)
        return 0;
    lz = fmin(1, lz);
    double pv = smith_projected(vz, alpha);
    double pl = smith_projected(lz, alpha);
    /* The visible-normal density cancels D and G1 in the BRDF Jacobian. */
    return zss_f(vh) * (lz * (vz + pv)) / (lz * pv + vz * pl);
}

static double integrate_specular(const zss_skin *skin, double v, int resolution)
{
    double vx = sqrt((1 - v) * (1 + v));
    double oil = zss_square(fmax(0.01f, (float)skin->oil_roughness));
    double pores = zss_square(fmax(0.01f, (float)skin->pore_roughness));
    double w = zss_oil_weight(skin), sum = 0;
    for (int j = 0; j < resolution; ++j) {
        double r = sqrt((j + 0.5) / resolution);
        for (int i = 0; i < resolution; ++i) {
            double phi = 2 * ZSS_PI * (i + 0.5) / resolution;
            double x = r * cos(phi), y = r * sin(phi);
            sum += w * sample_reflection(vx, v, oil, x, y) +
                   (1 - w) * sample_reflection(vx, v, pores, x, y);
        }
    }
    return sum / ((double)resolution * resolution);
}

enum zcontract_err zss_audit_energy(const zss_skin *skin, double view_cosine,
                                    double thickness_m, int resolution, zss_energy *out)
{
    if (!skin || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_skin_valid(skin) || !zss_in(view_cosine, 0, 1) || view_cosine == 0 ||
        !zss_distance(thickness_m) || resolution < 1 || resolution > 512)
        return ZCONTRACT_OUT_OF_RANGE;
    double spec = integrate_specular(skin, view_cosine, resolution);
    double body = 0;
    for (int i = 0; i < resolution; ++i)
        body += zss_body_budget(view_cosine, sqrt((i + 0.5) / resolution));
    body /= resolution;
    double diffuse = zss_body_budget(view_cosine, 1) * (2.0 / 3);
    zrc_vec3 rho = zss_albedo(skin), beer = zss_beer(&skin->profile, thickness_m);
    zss_energy result = {
        .reflected = {spec + diffuse * rho.x, spec + diffuse * rho.y, spec + diffuse * rho.z},
        .transmitted = {body * (1 - rho.x) * beer.x, body * (1 - rho.y) * beer.y,
                        body * (1 - rho.z) * beer.z},
        .bound = zss_f_bound(view_cosine) + zss_body_budget(view_cosine, 1)
    };
    result.total = (zrc_vec3){result.reflected.x + result.transmitted.x,
                             result.reflected.y + result.transmitted.y,
                             result.reflected.z + result.transmitted.z};
    *out = result;
    return ZCONTRACT_OK;
}
