// SPDX-License-Identifier: Apache-2.0
#include "zpfx_internal.h"
#include <string.h>

bool zpfx_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < na : x - y < nb;
}

bool zpfx_unit(double x)
{
    return isfinite(x) && x >= 0 && x <= 1;
}

static bool frame(const zpfx_rgb *src, size_t n, void *out, size_t stride)
{
    if (!src || !out || !n || n > PTRDIFF_MAX / sizeof(*src))
        return false;
    if (zpfx_overlap(src, n * sizeof(*src), out, stride ? n * stride : sizeof(uint64_t)))
        return false;
    for (size_t i = 0; i < n; ++i)
        if (!zpfx_unit(src[i].r) || !zpfx_unit(src[i].g) || !zpfx_unit(src[i].b))
            return false;
    return true;
}

static double srgb(double v)
{
    if (v <= 0.0031308)
        return 12.92 * v;
    return v == 1 ? 1 : 1.055 * pow(v, 1 / 2.4) - 0.055;
}

static zpfx_rgb hdr(zpfx_rgb v, double peak)
{
    /* D65 linear standard RGB to wide-gamut Rec. 2020, then absolute PQ. */
    double r = 0.627403896 * v.r + 0.329283038 * v.g + 0.043313066 * v.b;
    double g = 0.069097289 * v.r + 0.919540395 * v.g + 0.011362316 * v.b;
    double b = 0.016391439 * v.r + 0.088013308 * v.g + 0.895595253 * v.b;
    return (zpfx_rgb){zpfx_pq(peak * r), zpfx_pq(peak * g), zpfx_pq(peak * b)};
}

bool zpfx_output(const zpfx_rgb *src, zpfx_rgb *dst, size_t n,
                 zpfx_display display, double peak)
{
    if ((display != ZPFX_SRGB && display != ZPFX_HDR10) ||
        !isfinite(peak) || peak <= 0 || peak > 10000 || !frame(src, n, dst, sizeof(*dst)))
        return false;
    for (size_t i = 0; i < n; ++i) {
        zpfx_rgb v = src[i];
        dst[i] = display == ZPFX_HDR10 ? hdr(v, peak) :
                 (zpfx_rgb){srgb(v.r), srgb(v.g), srgb(v.b)};
    }
    return true;
}

/* Non-cryptographic test checksum over little-endian binary64 channels. */
static uint64_t fold(uint64_t state, double v)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    uint64_t bits;
    memcpy(&bits, &v, sizeof bits);
    for (unsigned i = 0; i < 8; ++i) {
        state = (state ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return state;
}

bool zpfx_digest(const zpfx_rgb *src, size_t n, uint64_t *out)
{
    if (!frame(src, n, out, 0))
        return false;
    uint64_t state = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i)
        state = fold(fold(fold(state, src[i].r), src[i].g), src[i].b);
    *out = state;
    return true;
}
