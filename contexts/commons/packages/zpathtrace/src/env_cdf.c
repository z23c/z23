/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double row_weight(uint32_t y, uint32_t height)
{
    return sin(acos(-1.0) * (y + 0.5) / height);
}

static bool fits(uint32_t width, uint32_t height, size_t doubles)
{
    return width && height && width <= SIZE_MAX / sizeof(float) / 3 / height &&
           width + 1ULL <= SIZE_MAX / sizeof(double) / height &&
           width + 1ULL <= doubles / height;
}

bool zpt_env_build_cdf(struct zpt_env *env, const float *rgb, uint32_t width,
                       uint32_t height, double *storage, size_t doubles)
{
    if (!env || !storage || !rgb || !fits(width, height, doubles))
        return false;
    double total = 0;
    double *columns = storage + height;
    for (uint32_t y = 0; y < height; ++y) {
        double sum = 0;
        double *row = columns + (size_t)y * width;
        for (uint32_t x = 0; x < width; ++x, rgb += 3) {
            if (!color_ok(rgb))
                return false;
            sum += luminance(rgb);
            row[x] = sum;
        }
        if (sum > 0)
            for (uint32_t x = 0; x < width; ++x)
                row[x] /= sum;
        total += sum * row_weight(y, height);
        storage[y] = total;
    }
    if (!total)
        return false;
    for (uint32_t y = 0; y < height; ++y)
        storage[y] /= total;
    *env = (struct zpt_env){width, height, storage, columns};
    return true;
}

/* Upper bound skips zero-mass bins. Reuse the residual as uniform jitter. */
static uint32_t invert(const double *cdf, uint32_t n, double *u, double *mass)
{
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (cdf[mid] <= *u)
            lo = mid + 1;
        else
            hi = mid;
    }
    double start = lo ? cdf[lo - 1] : 0;
    *mass = cdf[lo] - start;
    *u = (*u - start) / *mass;
    return lo;
}

bool zpt_env_sample(const struct zpt_env *env, double u, double v,
                    struct zpt_env_sample *out)
{
    if (!env || !out || !env->rows || !env->columns || !env->width || !env->height ||
        !(u >= 0 && u < 1 && v >= 0 && v < 1))
        return false;
    double px, py, pi = acos(-1.0);
    uint32_t y = invert(env->rows, env->height, &v, &py);
    const double *row = env->columns + (size_t)y * env->width;
    uint32_t x = invert(row, env->width, &u, &px);
    double span = 2 * sin(pi / (2.0 * env->height)) * row_weight(y, env->height);
    double mu = cos(pi * y / env->height) - v * span;
    double phi = 2 * pi * (x + u) / env->width;
    double r = sqrt(fmax(0, 1 - mu * mu));
    double pdf = px * py * env->width / (2 * pi * span);
    *out = (struct zpt_env_sample){x, y, {r*cos(phi), mu, r*sin(phi)}, pdf};
    return true;
}
