/* SPDX-License-Identifier: Apache-2.0 */
#include "zdenoise/zdenoise.h"
#include <float.h>
#include <math.h>
#include <string.h>

struct span {
    const void *ptr;
    size_t bytes;
};

static inline size_t pixels(uint32_t w, uint32_t h)
{
    if (!w || !h || w > PTRDIFF_MAX / (3 * sizeof(float)) / h)
        return 0;
    return (size_t)w * h;
}

static inline size_t count(const struct zdn_gbuffer *g)
{
    return g ? pixels(g->width, g->height) : 0;
}

static inline bool addressable(struct span s)
{
    return s.ptr && s.bytes && s.bytes <= UINTPTR_MAX - (uintptr_t)s.ptr;
}

/* Writable spans lead the list. Read-only planes may be shared across frames. */
static inline bool layout(const struct span *s, size_t n, size_t writes)
{
    for (size_t i = 0; i < n; ++i) {
        if (!addressable(s[i]))
            return false;
        uintptr_t a = (uintptr_t)s[i].ptr;
        for (size_t j = 0; j < i && j < writes; ++j) {
            uintptr_t b = (uintptr_t)s[j].ptr;
            if (a < b + s[j].bytes && b < a + s[i].bytes)
                return false;
        }
    }
    return true;
}

static inline bool clear_output(void *p, size_t bytes)
{
    if (addressable((struct span){p, bytes}))
        memset(p, 0, bytes);
    return false;
}

static inline bool finite_plane(const float *v, size_t n, bool nonnegative)
{
    for (size_t i = 0; i < n; ++i)
        if (!isfinite(v[i]) || (nonnegative && v[i] < 0))
            return false;
    return true;
}

static inline double dot(const float *a, const float *b)
{
    return (double)a[0] * b[0] + (double)a[1] * b[1] + (double)a[2] * b[2];
}

static inline double clamp(double v, double lo, double hi)
{
    return fmin(hi, fmax(lo, v));
}

static inline double cosine(const float *a, const float *b)
{
    return clamp(dot(a, b) / sqrt(dot(a, a) * dot(b, b)), -1, 1);
}

static inline bool geometry(const struct zdn_gbuffer *g, size_t n)
{
    if (!finite_plane(g->depth, n, true) || !finite_plane(g->normal, 3 * n, false) ||
        (g->motion_xy && !finite_plane(g->motion_xy, 2 * n, false)))
        return false;
    for (size_t i = 0; i < n; ++i) {
        const float *v = g->normal + 3 * i;
        if (dot(v, v) == 0)
            return false;
    }
    return true;
}

static inline double luma(const float *v)
{
    return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2];
}

static inline size_t index_at(int64_t x, int64_t y, uint32_t w, uint32_t h)
{
    return (size_t)clamp(y, 0, h - 1) * w + (size_t)clamp(x, 0, w - 1);
}

struct footprint {
    size_t sample[4];
    double weight[4];
};

static inline struct footprint bilinear(double x, double y, uint32_t w, uint32_t h)
{
    int64_t u = (int64_t)floor(x), v = (int64_t)floor(y);
    double a = x - u, b = y - v;
    return (struct footprint){{index_at(u, v, w, h), index_at(u + 1, v, w, h),
                               index_at(u, v + 1, w, h), index_at(u + 1, v + 1, w, h)},
                              {(1 - a) * (1 - b), a * (1 - b), (1 - a) * b, a * b}};
}
