/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zss_internal.h"

static double positive_mean(double center, double amplitude, bool squared)
{
    if (center >= amplitude)
        return squared ? center * center + 0.5 * amplitude * amplitude : center;
    if (center <= -amplitude)
        return 0;
    double chord = sqrt((amplitude - center) * (amplitude + center));
    double phi = atan2(chord, -center);
    if (phi < 0.01) {
        double p2 = phi * phi;
        if (squared)
            return zss_square(amplitude) * phi * p2 * p2 * (2.0 / 15 - 8 * p2 / 315) / ZSS_PI;
        return amplitude * phi * p2 * (1.0 / 3 - p2 / 30 + p2 * p2 / 840) / ZSS_PI;
    }
    if (squared)
        return fmax(0, ((center * center + 0.5 * amplitude * amplitude) * phi +
                        1.5 * center * chord) / ZSS_PI);
    return (center * phi + chord) / ZSS_PI;
}

static double ring_response(double center, double amplitude, double penumbra, bool squared)
{
    double sharp = positive_mean(center, amplitude, squared);
    if (penumbra == 0)
        return sharp;
    /* Preserve the spherical mean of the sharp response under the offsets. */
    double correction = squared ? 1.5 : 0.5;
    return (0.50 * sharp + 0.25 * positive_mean(center - penumbra, amplitude, squared) +
            0.25 * positive_mean(center + penumbra, amplitude, squared)) /
           (1 + correction * penumbra * penumbra);
}

static double integrate_ring(double half_chord, double cosine, double sine,
                             double penumbra, bool squared)
{
    double cos_theta = 1 - 2 * half_chord * half_chord;
    double sin_theta = 2 * half_chord * sqrt(fmax(0, 1 - half_chord * half_chord));
    return ring_response(cosine * cos_theta, sine * sin_theta, penumbra, squared);
}

static double scatter_channel(double mfp, double cosine, double sine,
                              double curvature, double penumbra, bool squared)
{
    enum { steps = 32 };
    double sum = 0, mass = 0;
    for (int i = 0; i < ZSS_LOBES; ++i) {
        /* On a sphere the chord-radius area element is exactly 2*pi*r dr.
         * Integrate in Gaussian CDF coordinates up to the antipode. */
        double scale = 0.5 * curvature * mfp * zss_sigma[i];
        double limit = scale > 0.1 ? 1 / scale : 10;
        double cdf = -expm1(-0.5 * limit * limit);
        double weight = zss_mass[i] * cdf / steps;
        mass += zss_mass[i] * cdf;
        for (int j = 0; j < steps; ++j) {
            double radius = sqrt(-2 * log1p(-cdf * (j + 0.5) / steps));
            sum += weight * integrate_ring(scale * radius, cosine, sine, penumbra, squared);
        }
    }
    return fmin(1, sum / mass);
}

zrc_vec3 zss_scatter(const zss_profile *profile, double cosine, double curvature,
                    double penumbra, bool interface_loss)
{
    if (curvature == 0) {
        double response = ring_response(cosine, 0, penumbra, interface_loss);
        return (zrc_vec3){response, response, response};
    }
    double sine = sqrt(fmax(0, (1 - cosine) * (1 + cosine)));
    zrc_vec3 mfp = profile->mfp_m;
    return (zrc_vec3){scatter_channel(mfp.x, cosine, sine, curvature, penumbra, interface_loss),
                     scatter_channel(mfp.y, cosine, sine, curvature, penumbra, interface_loss),
                     scatter_channel(mfp.z, cosine, sine, curvature, penumbra, interface_loss)};
}

static enum zcontract_err validate_lut(const zss_lut_desc *desc, size_t capacity)
{
    if (desc->width <= 0 || desc->height <= 0 ||
        !zss_in(desc->max_curvature, 0, ZSS_MAX_CURVATURE) || desc->max_curvature == 0 ||
        !zss_in(desc->penumbra, 0, 1))
        return ZCONTRACT_OUT_OF_RANGE;
    size_t width = (size_t)desc->width, height = (size_t)desc->height;
    if (height > SIZE_MAX / sizeof(zrc_vec3) / width || height > capacity / width)
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

static void normalize_row(zrc_vec3 *row, int width)
{
    /* The integral of the bilinear reconstruction is linear across rows. */
    zrc_vec3 sum = {0};
    for (int x = 0; x < width; ++x) {
        double w = (x == 0 || x == width - 1) ? 0.5 : 1;
        sum.x += w * row[x].x;
        sum.y += w * row[x].y;
        sum.z += w * row[x].z;
    }
    double target = 0.25 * (width - 1);
    zrc_vec3 scale = {target / fmax(target, sum.x), target / fmax(target, sum.y),
                      target / fmax(target, sum.z)};
    for (int x = 0; x < width; ++x) {
        row[x].x *= scale.x;
        row[x].y *= scale.y;
        row[x].z *= scale.z;
    }
}

enum zcontract_err zss_lut_bake(const zss_profile *profile, const zss_lut_desc *desc,
                               zrc_vec3 *texels, size_t capacity)
{
    if (!profile || !desc || !texels)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = validate_lut(desc, capacity);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zss_profile_valid(profile))
        return ZCONTRACT_OUT_OF_RANGE;
    for (int y = 0; y < desc->height; ++y) {
        zrc_vec3 *row = texels + (size_t)y * (size_t)desc->width;
        double curvature = desc->max_curvature * (y / fmax(1, desc->height - 1));
        if (desc->width == 1) {
            row[0] = (zrc_vec3){0.25, 0.25, 0.25};
        } else {
            for (int x = 0; x < desc->width; ++x) {
                double cosine = 2.0 * x / (desc->width - 1) - 1;
                row[x] = zss_scatter(profile, cosine, curvature, desc->penumbra, false);
            }
            normalize_row(row, desc->width);
        }
    }
    return ZCONTRACT_OK;
}

static bool texel_valid(zrc_vec3 t)
{
    return zss_in(t.x, 0, 1) && zss_in(t.y, 0, 1) && zss_in(t.z, 0, 1);
}

static zrc_vec3 mix_rgb(zrc_vec3 a, zrc_vec3 b, double t)
{
    return (zrc_vec3){a.x + t * (b.x - a.x), a.y + t * (b.y - a.y),
                     a.z + t * (b.z - a.z)};
}

enum zcontract_err zss_lut_eval(const zss_lut_desc *desc, const zrc_vec3 *texels,
                               size_t capacity, double n_dot_l, double curvature,
                               zrc_vec3 *out)
{
    if (!desc || !texels || !out)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = validate_lut(desc, capacity);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zss_in(n_dot_l, -1, 1) || !zss_in(curvature, 0, desc->max_curvature))
        return ZCONTRACT_OUT_OF_RANGE;
    double x = (0.5 * n_dot_l + 0.5) * (desc->width - 1);
    double y = (curvature / desc->max_curvature) * (desc->height - 1);
    int x0 = (int)x, y0 = (int)y;
    int x1 = x0 < desc->width - 1 ? x0 + 1 : x0;
    int y1 = y0 < desc->height - 1 ? y0 + 1 : y0;
    size_t row0 = (size_t)y0 * (size_t)desc->width;
    size_t row1 = (size_t)y1 * (size_t)desc->width;
    zrc_vec3 a = texels[row0 + (size_t)x0], b = texels[row0 + (size_t)x1];
    zrc_vec3 c = texels[row1 + (size_t)x0], d = texels[row1 + (size_t)x1];
    if (!texel_valid(a) || !texel_valid(b) || !texel_valid(c) || !texel_valid(d))
        return ZCONTRACT_CORRUPT;
    *out = mix_rgb(mix_rgb(a, b, x - x0), mix_rgb(c, d, x - x0), y - y0);
    return ZCONTRACT_OK;
}
