/* SPDX-License-Identifier: Apache-2.0 */
#include "zrender/zrender.h"
#include <math.h>

static bool dimensions(uint32_t w, uint32_t h)
{
    return w && h && w <= INT32_MAX && h <= INT32_MAX && w <= SIZE_MAX / sizeof(float) / h;
}

size_t zrender_hiz_storage(uint32_t w, uint32_t h)
{
    if (!dimensions(w, h))
        return 0;
    size_t total = 0;
    while (w > 1 || h > 1) {
        w = (w + 1) / 2;
        h = (h + 1) / 2;
        size_t count = (size_t)w * h;
        if (count > SIZE_MAX / sizeof(float) - total)
            return 0;
        total += count;
    }
    return total;
}

static float farthest(float a, float b, bool reverse)
{
    return reverse ? (a < b ? a : b) : (a > b ? a : b);
}

static void reduce(zrender_hiz *h, unsigned level, float *dst)
{
    uint32_t w = h->width[level - 1], rows = h->height[level - 1];
    const float *src = h->data[level - 1];
    h->data[level] = dst;
    h->width[level] = (w + 1) / 2;
    h->height[level] = (rows + 1) / 2;
    for (uint32_t y = 0; y < rows; y += 2) {
        const float *a = src + (size_t)y * w;
        const float *b = y + 1 < rows ? a + w : a;
        for (uint32_t x = 0; x < w; x += 2) {
            uint32_t r = x + 1 < w ? x + 1 : x;
            float top = farthest(a[x], a[r], h->reverse);
            float bottom = farthest(b[x], b[r], h->reverse);
            *dst++ = farthest(top, bottom, h->reverse);
        }
    }
}

bool zrender_hiz_build(zrender_hiz *out, const float *depth, uint32_t w, uint32_t rows,
                       bool reverse, float *scratch, size_t capacity)
{
    if (!out || !depth || !dimensions(w, rows))
        return false;
    size_t need = zrender_hiz_storage(w, rows);
    if ((w > 1 || rows > 1) && (!need || !scratch || need > capacity))
        return false;
    for (size_t i = 0; i < (size_t)w * rows; ++i)
        if (!(depth[i] >= 0 && depth[i] <= 1))
            return false;
    out->reverse = reverse;
    out->data[0] = depth;
    out->width[0] = w;
    out->height[0] = rows;
    out->levels = 1;
    while (need) {
        unsigned level = out->levels++;
        reduce(out, level, scratch);
        size_t used = (size_t)out->width[level] * out->height[level];
        scratch += used;
        need -= used;
    }
    return true;
}

typedef struct {
    double lo[3], hi[3];
} footprint;

static bool project(footprint *box, const float *m, const float *lo, const float *hi)
{
    for (unsigned i = 0; i < 8; ++i) {
        double x = i & 1 ? hi[0] : lo[0];
        double y = i & 2 ? hi[1] : lo[1];
        double z = i & 4 ? hi[2] : lo[2];
        double w = x*m[3] + y*m[7] + z*m[11] + m[15];
        if (!(w > 0) || !isfinite(w))
            return false;
        for (unsigned a = 0; a < 3; ++a) {
            double v = (x*m[a] + y*m[a+4] + z*m[a+8] + m[a+12]) / w;
            if (!isfinite(v))
                return false;
            if (!i || v < box->lo[a])
                box->lo[a] = v;
            if (!i || v > box->hi[a])
                box->hi[a] = v;
        }
    }
    return box->lo[2] > -1 && box->lo[2] <= 1;
}

static bool interval(double lo, double hi, uint32_t size, uint32_t *first, uint32_t *last)
{
    if (hi < -1 || lo > 1)
        return false;
    double start = (fmax(-1, lo) + 1) * 0.5 * size;
    double end = (fmin(1, hi) + 1) * 0.5 * size;
    *first = start >= size ? size - 1 : (uint32_t)start;
    *last = end >= size ? size - 1 : (uint32_t)end;
    return true;
}

static bool visible_tiles(const zrender_hiz *h, double nearest, uint32_t x0, uint32_t x1,
                          uint32_t y0, uint32_t y1);

bool zrender_hiz_visible_aabb(const zrender_hiz *h, const float vp[16],
                              const float min[3], const float max[3])
{
    if (!h || !h->levels || !vp || !min || !max)
        return true;
    footprint b;
    uint32_t x0, x1, y0, y1;
    if (!project(&b, vp, min, max) ||
        !interval(b.lo[0], b.hi[0], h->width[0], &x0, &x1) ||
        !interval(b.lo[1], b.hi[1], h->height[0], &y0, &y1))
        return true;
    return visible_tiles(h, 0.5 * (1 + b.lo[2]), x0, x1, y0, y1);
}

static bool visible_tiles(const zrender_hiz *h, double nearest, uint32_t x0, uint32_t x1,
                          uint32_t y0, uint32_t y1)
{
    /* ceil(log2(span)) makes the inclusive interval touch at most two
     * texels per axis, even if it straddles a mip tile boundary. */
    uint32_t dx = x1 - x0, dy = y1 - y0;
    int level = 0;
    (void)frexp(dx > dy ? dx : dy, &level);
    if (h->reverse)
        nearest = 1 - nearest;
    for (uint32_t y = y0 >> level; y <= (y1 >> level); ++y)
        for (uint32_t x = x0 >> level; x <= (x1 >> level); ++x) {
            float d = h->data[level][(size_t)y * h->width[level] + x];
            if (h->reverse ? (float)nearest >= d : (float)nearest <= d)
                return true;
        }
    return false;
}
