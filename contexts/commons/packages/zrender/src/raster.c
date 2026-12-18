/* SPDX-License-Identifier: Apache-2.0 */
#include "render_math.h"

static int fb_bytes(const zrender_fb *fb, size_t *pixels, size_t *bytes)
{
    size_t w, h, pix;
    if (!fb || !fb->rgba || fb->width == 0u || fb->height == 0u)
        return 0;
    if (fb->width > 65535u || fb->height > 65535u)
        return 0;
    w = (size_t)fb->width;
    h = (size_t)fb->height;
    if (h != 0u && w > SIZE_MAX / h)
        return 0;
    pix = w * h;
    if (pix > SIZE_MAX / 4u)
        return 0;
    *pixels = pix;
    *bytes = pix * 4u;
    return 1;
}

static void put_px(zrender_fb *fb, uint32_t x, uint32_t y, uint8_t r, uint8_t g,
                   uint8_t b, uint8_t a)
{
    size_t i = ((size_t)y * (size_t)fb->width + (size_t)x) * 4u;
    fb->rgba[i] = r;
    fb->rgba[i + 1u] = g;
    fb->rgba[i + 2u] = b;
    fb->rgba[i + 3u] = a;
}

bool zrender_raster_clear(zrender_fb *fb, uint8_t r, uint8_t g, uint8_t b, uint8_t a)
{
    size_t n, bytes, i;
    if (!fb_bytes(fb, &n, &bytes))
        return false;
    for (i = 0; i < n; i++) {
        size_t o = i * 4u;
        fb->rgba[o] = r;
        fb->rgba[o + 1u] = g;
        fb->rgba[o + 2u] = b;
        fb->rgba[o + 3u] = a;
    }
    return true;
}

bool zrender_raster_rect(zrender_fb *fb, int32_t x, int32_t y, int32_t w, int32_t h,
                         uint8_t r, uint8_t g, uint8_t b, uint8_t a)
{
    int64_t x0, y0, x1, y1;
    int32_t px, py;
    size_t pixels, bytes;
    if (!fb_bytes(fb, &pixels, &bytes) || w < 0 || h < 0)
        return false;
    x0 = x < 0 ? 0 : (int64_t)x;
    y0 = y < 0 ? 0 : (int64_t)y;
    x1 = (int64_t)x + (int64_t)w;
    y1 = (int64_t)y + (int64_t)h;
    if (x1 > (int64_t)fb->width)
        x1 = (int64_t)fb->width;
    if (y1 > (int64_t)fb->height)
        y1 = (int64_t)fb->height;
    for (py = (int32_t)y0; py < (int32_t)y1; py++) {
        for (px = (int32_t)x0; px < (int32_t)x1; px++)
            put_px(fb, (uint32_t)px, (uint32_t)py, r, g, b, a);
    }
    return true;
}

enum { ZRENDER_XY_LIM = 1 << 28 };

static int xy_ok(int32_t v)
{
    return v >= -ZRENDER_XY_LIM && v <= ZRENDER_XY_LIM;
}

static int verts_ok(int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2)
{
    return xy_ok(x0) && xy_ok(y0) && xy_ok(x1) && xy_ok(y1) && xy_ok(x2) && xy_ok(y2);
}

/* Inputs stay inside [-2^28, 2^28], so each product fits in signed int64. */
static int64_t edge(int32_t ax, int32_t ay, int32_t bx, int32_t by, int32_t px, int32_t py)
{
    int64_t dx = (int64_t)bx - (int64_t)ax;
    int64_t dy = (int64_t)by - (int64_t)ay;
    int64_t ex = (int64_t)px - (int64_t)ax;
    int64_t ey = (int64_t)py - (int64_t)ay;
    return dx * ey - dy * ex;
}

static void tri_bounds(int32_t a, int32_t b, int32_t c, int32_t limit, int32_t *lo, int32_t *hi)
{
    int32_t m = a;
    int32_t n = a;
    if (b < m)
        m = b;
    if (c < m)
        m = c;
    if (b > n)
        n = b;
    if (c > n)
        n = c;
    if (m < 0)
        m = 0;
    if (n >= limit)
        n = limit - 1;
    *lo = m;
    *hi = n;
}

bool zrender_raster_triangle_2d(zrender_fb *fb, int32_t x0, int32_t y0, int32_t x1,
                                int32_t y1, int32_t x2, int32_t y2, uint8_t r, uint8_t g,
                                uint8_t b, uint8_t a)
{
    int32_t xa = x0, ya = y0, xb = x1, yb = y1, xc = x2, yc = y2;
    int32_t minx, maxx, miny, maxy, x, y;
    int64_t area;
    size_t pixels, bytes;
    if (!fb_bytes(fb, &pixels, &bytes) || !verts_ok(x0, y0, x1, y1, x2, y2))
        return false;
    area = edge(xa, ya, xb, yb, xc, yc);
    if (area < 0) {
        int32_t sx = xb, sy = yb;
        xb = xc;
        yb = yc;
        xc = sx;
        yc = sy;
        area = -area;
    }
    if (area == 0)
        return true;
    tri_bounds(xa, xb, xc, (int32_t)fb->width, &minx, &maxx);
    tri_bounds(ya, yb, yc, (int32_t)fb->height, &miny, &maxy);
    if (minx > maxx || miny > maxy)
        return true;
    for (y = miny; y <= maxy; y++) {
        for (x = minx; x <= maxx; x++) {
            if (edge(xa, ya, xb, yb, x, y) < 0)
                continue;
            if (edge(xb, yb, xc, yc, x, y) < 0)
                continue;
            if (edge(xc, yc, xa, ya, x, y) < 0)
                continue;
            put_px(fb, (uint32_t)x, (uint32_t)y, r, g, b, a);
        }
    }
    return true;
}

uint32_t zrender_fb_checksum(const zrender_fb *fb)
{
    uint32_t h = 2166136261u;
    size_t pixels, n, i;
    if (!fb_bytes(fb, &pixels, &n))
        return 0u;
    for (i = 0; i < n; i++) {
        h ^= fb->rgba[i];
        h *= 16777619u;
    }
    return h;
}
