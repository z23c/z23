/* SPDX-License-Identifier: Apache-2.0 */
/* purpose: Linear-light primary changes, photometry and surface constraints. */
#include "zrc_internal.h"

/* Rec.709 D65 to Rec.2020 D65 and AP1 D60 (chromatically adapted). */
static const zrc_mat3 wide = {{
    {0.6274038959347, 0.3292830383779, 0.0433130656874},
    {0.0690972893582, 0.9195403950755, 0.0113623155663},
    {0.0163914388752, 0.0880133078772, 0.8955952532476}
}};
static const zrc_mat3 ap1 = {{
    {0.613097402401, 0.339523146184, 0.047379451415},
    {0.070193722469, 0.916353879057, 0.013452398474},
    {0.020615592882, 0.109569772938, 0.869814634180}
}};

/* Invert the same fixed coefficients to avoid independently rounded pairs. */
static zrc_mat3 inverse(zrc_mat3 a)
{
    zrc_mat3 r;
    for (int i = 0; i < 3; ++i) {
        int u = (i + 1) % 3, v = (i + 2) % 3;
        for (int j = 0; j < 3; ++j) {
            int s = (j + 1) % 3, t = (j + 2) % 3;
            r.m[j][i] = a.m[u][s] * a.m[v][t] - a.m[u][t] * a.m[v][s];
        }
    }
    double det = 0;
    for (int i = 0; i < 3; ++i)
        det += a.m[0][i] * r.m[i][0];
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            r.m[i][j] /= det;
    return r;
}

static double decode(double x)
{
    double a = fabs(x);
    return a <= 0.04045 ? x / 12.92 : copysign(pow((a + 0.055) / 1.055, 2.4), x);
}

static double encode(double x)
{
    double a = fabs(x);
    return a <= 0.0031308 ? 12.92 * x : copysign(1.055 * pow(a, 1.0 / 2.4) - 0.055, x);
}

static zrc_vec3 transform(zrc_space space, bool to709, zrc_vec3 c)
{
    if (space == ZRC_REC709)
        return c;
    if (space == ZRC_SRGB) {
        double (*transfer)(double) = to709 ? decode : encode;
        return (zrc_vec3){transfer(c.x), transfer(c.y), transfer(c.z)};
    }
    zrc_mat3 a = space == ZRC_REC2020 ? wide : ap1;
    return zrc_mul(to709 ? inverse(a) : a, c);
}

bool zrc_convert(zrc_space from, zrc_space to, zrc_vec3 rgb, zrc_vec3 *out)
{
    if (!out || (unsigned)from > ZRC_ACESCG || (unsigned)to > ZRC_ACESCG || !zrc_finite(rgb))
        return false;
    if (from != to)
        rgb = transform(to, false, transform(from, true, rgb));
    if (!zrc_finite(rgb))
        return false;
    *out = rgb;
    return true;
}

bool zrc_point_cd(double lm, double *out)
{
    return lm >= 0 && zrc_scalar(lm / (4 * ZRC_PI), out);
}

bool zrc_spot_cd(double lm, double full_angle, double *out)
{
    if (!(full_angle > 0 && full_angle <= 2 * ZRC_PI))
        return false;
    /* Half-angle identity retains precision for narrow cones. */
    double s = sin(full_angle / 4);
    double omega = 4 * ZRC_PI * s * s;
    return lm >= 0 && omega > 0 && zrc_scalar(lm / omega, out);
}

bool zrc_area_nits(double lm, double area_m2, double *out)
{
    return isfinite(area_m2) && area_m2 > 0 && lm >= 0 &&
           zrc_scalar((lm / ZRC_PI) / area_m2, out);
}

bool zrc_sun_radiance(double lux, double exposure, double *out)
{
    return exposure > 0 && lux >= 0 && zrc_scalar((lux / ZRC_PI) * exposure, out);
}

static bool in_range(zrc_vec3 v, double low, double high)
{
    return v.x >= low && v.x <= high && v.y >= low && v.y <= high &&
           v.z >= low && v.z <= high;
}

bool zrc_material_valid(const zrc_material *m)
{
    if (!m || !in_range(m->albedo, 0.02, 0.98) || !zrc_finite(m->emissive) ||
        !in_range(m->emissive, 0, INFINITY))
        return false;
    zrc_vec3 n = m->normal;
    return fabs(hypot(hypot(n.x, n.y), n.z) - 1) <= 1e-6 &&
           m->roughness >= 0.04 && m->roughness <= 1 &&
           m->metallic >= 0 && m->metallic <= 1 && m->ao >= 0 && m->ao <= 1;
}
