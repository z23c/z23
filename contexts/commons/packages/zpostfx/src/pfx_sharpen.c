// SPDX-License-Identifier: Apache-2.0
#include "zpfx_internal.h"

static float sharpen(const float *src, size_t width, size_t height,
                     size_t x, size_t y, double strength)
{
    size_t i = y * width + x;
    double c = src[i];
    double a = src[y ? i - width : i], b = src[x ? i - 1 : i];
    double d = src[x + 1 < width ? i + 1 : i];
    double e = src[y + 1 < height ? i + width : i];
    double lo = fmin(c, fmin(fmin(a, b), fmin(d, e)));
    double hi = fmax(c, fmax(fmax(a, b), fmax(d, e)));
    if (lo == hi || strength == 0)
        return src[i];
    /* Reduce gain near black, white and high-contrast edges. The cross
     * bounds are contained in the full 3x3 neighborhood bounds. */
    double gain = strength * sqrt(fmin(lo, 1 - hi) / hi);
    double detail = c - (a + b + d + e) * 0.25;
    return (float)fmin(hi, fmax(lo, c + gain * detail));
}

bool zpfx_sharpen_adaptive(const float *src, float *dst, size_t width,
                           size_t height, double strength)
{
    if (!src || !dst || !width || !height || !zpfx_unit(strength) ||
        width > PTRDIFF_MAX / sizeof(*src) / height)
        return false;
    size_t n = width * height;
    if (zpfx_overlap(src, n * sizeof(*src), dst, n * sizeof(*dst)))
        return false;
    for (size_t i = 0; i < n; ++i)
        if (!zpfx_unit(src[i]))
            return false;
    for (size_t y = 0; y < height; ++y)
        for (size_t x = 0; x < width; ++x)
            dst[y * width + x] = sharpen(src, width, height, x, y, strength);
    return true;
}
