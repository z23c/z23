/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zss_internal.h"

const double zss_sigma[ZSS_LOBES] = {0.35, 0.85, 1.80};
const double zss_mass[ZSS_LOBES] = {0.25, 0.50, 0.25};

bool zss_profile_valid(const zss_profile *profile)
{
    if (!profile)
        return false;
    zrc_vec3 mfp = profile->mfp_m;
    return zss_in(mfp.x, ZSS_MIN_MFP_M, ZSS_MAX_MFP_M) &&
           zss_in(mfp.y, ZSS_MIN_MFP_M, ZSS_MAX_MFP_M) &&
           zss_in(mfp.z, ZSS_MIN_MFP_M, ZSS_MAX_MFP_M) &&
           mfp.x > mfp.y && mfp.y > mfp.z;
}

static double profile_channel(double mfp, double radius, bool enclosed)
{
    double sum = 0;
    for (int i = 0; i < ZSS_LOBES; ++i) {
        double sigma = zss_sigma[i] * mfp;
        double x = fmin(radius, 40 * sigma) / sigma;
        double e = -0.5 * x * x;
        sum += zss_mass[i] * (enclosed ? -expm1(e) :
                             exp(e) / (2 * ZSS_PI * sigma * sigma));
    }
    return sum;
}

static enum zcontract_err profile_eval(const zss_profile *profile, double radius,
                                       bool enclosed, zrc_vec3 *out)
{
    if (!profile || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_profile_valid(profile) || !zss_distance(radius))
        return ZCONTRACT_OUT_OF_RANGE;
    zrc_vec3 mfp = profile->mfp_m;
    *out = (zrc_vec3){profile_channel(mfp.x, radius, enclosed),
                     profile_channel(mfp.y, radius, enclosed),
                     profile_channel(mfp.z, radius, enclosed)};
    return ZCONTRACT_OK;
}

enum zcontract_err zss_profile_density(const zss_profile *profile, double radius_m,
                                      zrc_vec3 *out)
{
    return profile_eval(profile, radius_m, false, out);
}

enum zcontract_err zss_profile_enclosed(const zss_profile *profile, double radius_m,
                                       zrc_vec3 *out)
{
    return profile_eval(profile, radius_m, true, out);
}

static double beer(double mfp, double thickness)
{
    return thickness > 750 * mfp ? 0 : exp(-thickness / mfp);
}

zrc_vec3 zss_beer(const zss_profile *profile, double thickness_m)
{
    zrc_vec3 mfp = profile->mfp_m;
    return (zrc_vec3){beer(mfp.x, thickness_m), beer(mfp.y, thickness_m),
                     beer(mfp.z, thickness_m)};
}

enum zcontract_err zss_transmittance(const zss_profile *profile, double thickness_m,
                                    zrc_vec3 *out)
{
    if (!profile || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_profile_valid(profile) || !zss_distance(thickness_m))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = zss_beer(profile, thickness_m);
    return ZCONTRACT_OK;
}

static double kernel_bin(double mfp, double lo, double hi)
{
    /* Reflect negative bins to use the stable complementary tail difference. */
    if (lo + hi < 0) {
        double end = hi;
        hi = -lo;
        lo = -end;
    }
    double weight = 0;
    for (int i = 0; i < ZSS_LOBES; ++i) {
        double scale = 1.41421356237309505 * zss_sigma[i] * mfp;
        double a = fmax(lo, -40 * scale) / scale;
        double b = fmin(hi, 40 * scale) / scale;
        double mass = 0;
        if (a < b)
            mass = a < 0 ? erf(b) - erf(a) : erfc(a) - erfc(b);
        weight += 0.5 * zss_mass[i] * mass;
    }
    return weight;
}

static zrc_vec3 kernel_bin_rgb(zrc_vec3 mfp, double lo, double hi)
{
    return (zrc_vec3){kernel_bin(mfp.x, lo, hi), kernel_bin(mfp.y, lo, hi),
                     kernel_bin(mfp.z, lo, hi)};
}

enum zcontract_err zss_kernel(const zss_profile *profile, double radius_m, int count,
                             zss_tap *taps, size_t capacity)
{
    if (!profile || !taps)
        return ZCONTRACT_INVALID_ARG;
    if (!zss_profile_valid(profile) || !isfinite(radius_m) || radius_m <= 0 || count <= 0)
        return ZCONTRACT_OUT_OF_RANGE;
    if ((size_t)count > capacity || (size_t)count > SIZE_MAX / sizeof(*taps))
        return ZCONTRACT_CAPACITY;

    /* Bin offsets stay within the caller's radius even at the finite limits.
     * Absorb unrepresented tail mass into the two endpoint samples. */
    double span = count > 1 ? count - 1.0 : 1.0;
    zrc_vec3 mfp = profile->mfp_m;
    for (int i = 0; i <= (count - 1) / 2; ++i) {
        double t = (2.0 * i - (count - 1.0)) / span;
        double lo = i == 0 ? -INFINITY : radius_m * (t - 1 / span);
        double hi = count == 1 ? INFINITY : radius_m * (t + 1 / span);
        zss_tap tap = {radius_m * t, kernel_bin_rgb(mfp, lo, hi)};
        taps[i] = tap;
        int opposite = count - 1 - i;
        if (opposite != i)
            taps[opposite] = (zss_tap){-tap.offset_m, tap.weight};
    }
    return ZCONTRACT_OK;
}
