/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdof_internal.h"

#include "zdof_table.h"

#include <string.h>

enum { ZDOF_SPAN = 129 };

/* Fractional turn of the golden angle, stored in Q32. */
enum { ZDOF_GOLDEN_TURN = 1640531527u };

static int zdof_radius_px(float coc)
{
    float mag = coc < 0.0f ? -coc : coc;
    if (!(mag >= 0.5f))
        return 0;
    if (!(mag < 64.5f))
        return 64;
    int radius = (int)(mag + 0.5f);
    if (radius < 1)
        return 1;
    return radius;
}

static int zdof_ring_samples(int ring)
{
    if (ring <= 0)
        return 1;
    int count = ring * 19;
    if (count < 24)
        return 24;
    return count;
}

static int zdof_mul_q15(int ring, int16_t coeff)
{
    int64_t v = (int64_t)ring * (int64_t)coeff;
    if (v >= 0)
        return (int)((v + 16384) >> 15);
    return -(int)(((-v) + 16384) >> 15);
}

static void zdof_ring_offset(int ring, int sample, uint32_t phase, uint32_t step,
                             int *dx, int *dy)
{
    if (ring <= 0) {
        *dx = 0;
        *dy = 0;
        return;
    }
    uint32_t idx = (phase + step * (uint32_t)sample) >> 22;
    *dx = zdof_mul_q15(ring, zdof_cos1024[idx & 1023u]);
    *dy = zdof_mul_q15(ring, zdof_cos1024[(idx + 768u) & 1023u]);
}

static const int16_t *zdof_poly_verts(uint32_t blades)
{
    switch (blades) {
    case 5:
        return zdof_poly5;
    case 6:
        return zdof_poly6;
    case 7:
        return zdof_poly7;
    case 8:
        return zdof_poly8;
    case 9:
        return zdof_poly9;
    default:
        return NULL;
    }
}

static int zdof_edge_out(const int16_t *vert, uint32_t cur, uint32_t next,
                         int radius, int64_t px, int64_t py)
{
    int64_t ax = (int64_t)radius * vert[2u * cur];
    int64_t ay = (int64_t)radius * vert[2u * cur + 1u];
    int64_t bx = (int64_t)radius * vert[2u * next];
    int64_t by = (int64_t)radius * vert[2u * next + 1u];
    int64_t cross = (bx - ax) * (py - ay) - (by - ay) * (px - ax);
    return cross < 0;
}

static int zdof_in_poly(int dx, int dy, int radius, uint32_t blades)
{
    if (blades == 0)
        return 1;
    const int16_t *vert = zdof_poly_verts(blades);
    if (!vert || radius <= 0)
        return 0;
    int64_t px = (int64_t)dx * 4096;
    int64_t py = (int64_t)dy * 4096;
    for (uint32_t k = 0; k < blades; k++) {
        uint32_t next = k + 1u;
        if (next == blades)
            next = 0;
        if (zdof_edge_out(vert, k, next, radius, px, py))
            return 0;
    }
    return 1;
}

static int zdof_in_disc(int dx, int dy, int radius)
{
    int64_t dist2 = (int64_t)dx * dx + (int64_t)dy * dy;
    int64_t lim = (int64_t)radius * radius;
    return dist2 <= lim;
}

static int zdof_in_image(int x, int y, uint32_t width, uint32_t height)
{
    return x >= 0 && y >= 0 && x < (int)width && y < (int)height;
}

/* A closer sample contributes only when its own disc reaches this pixel.
 * That keeps a sharp foreground out of an out-of-focus background, while a
 * near blur that does cover the pixel still overlays it. */
static int zdof_bleed(float depth_c, float depth_s, float coc_s, int dx, int dy)
{
    if (dx == 0 && dy == 0)
        return 1;
    if (!(depth_s < depth_c))
        return 1;
    int radius = zdof_radius_px(coc_s);
    int64_t dist2 = (int64_t)dx * dx + (int64_t)dy * dy;
    return dist2 <= (int64_t)radius * radius;
}

static void zdof_clear_seen(uint8_t *seen, int radius)
{
    int span = radius * 2 + 1;
    memset(seen, 0, (size_t)span * (size_t)span);
}

static int zdof_mark(uint8_t *seen, int radius, int dx, int dy)
{
    int span = radius * 2 + 1;
    int index = (dy + radius) * span + (dx + radius);
    if (seen[index])
        return 0;
    seen[index] = 1;
    return 1;
}

struct zdof_acc {
    double r, g, b;
    uint32_t n;
};

static void zdof_acc_add(struct zdof_acc *acc, const float *src, uint32_t index)
{
    acc->r += (double)src[index * 3u];
    acc->g += (double)src[index * 3u + 1u];
    acc->b += (double)src[index * 3u + 2u];
    acc->n++;
}

struct zdof_pix {
    const float *src;
    const float *depth;
    const float *coc;
    float *dst;
    uint32_t w, h, blades;
};

static void zdof_consider(struct zdof_acc *acc, const struct zdof_pix *pix,
                          uint8_t *seen, uint32_t center, int radius, int dx, int dy)
{
    int x = (int)(center % pix->w) + dx;
    int y = (int)(center / pix->w) + dy;
    if (!zdof_in_image(x, y, pix->w, pix->h))
        return;
    if (!zdof_in_disc(dx, dy, radius))
        return;
    if (!zdof_in_poly(dx, dy, radius, pix->blades))
        return;
    uint32_t sample = (uint32_t)y * pix->w + (uint32_t)x;
    if (!zdof_bleed(pix->depth[center], pix->depth[sample], pix->coc[sample], dx, dy))
        return;
    if (!zdof_mark(seen, radius, dx, dy))
        return;
    zdof_acc_add(acc, pix->src, sample);
}

static void zdof_gather_ring(struct zdof_acc *acc, const struct zdof_pix *pix,
                             uint8_t *seen, uint32_t center, int radius, int ring)
{
    int count = zdof_ring_samples(ring);
    uint32_t step = 0;
    if (ring > 0)
        step = (uint32_t)((UINT64_C(1) << 32) / (uint32_t)count);
    uint32_t phase = (uint32_t)ring * (uint32_t)ZDOF_GOLDEN_TURN;
    for (int s = 0; s < count; s++) {
        int dx = 0;
        int dy = 0;
        zdof_ring_offset(ring, s, phase, step, &dx, &dy);
        zdof_consider(acc, pix, seen, center, radius, dx, dy);
    }
}

static void zdof_copy3(float *dst, const float *src)
{
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];
}

static void zdof_gather_pixel(const struct zdof_pix *pix, uint8_t *seen, uint32_t index)
{
    int radius = zdof_radius_px(pix->coc[index]);
    float *dst = pix->dst + index * 3u;
    const float *src = pix->src + index * 3u;
    if (radius == 0) {
        zdof_copy3(dst, src);
        return;
    }
    zdof_clear_seen(seen, radius);
    struct zdof_acc acc = {0};
    for (int ring = 0; ring <= radius; ring++)
        zdof_gather_ring(&acc, pix, seen, index, radius, ring);
    if (acc.n == 0) {
        zdof_copy3(dst, src);
        return;
    }
    dst[0] = (float)(acc.r / (double)acc.n);
    dst[1] = (float)(acc.g / (double)acc.n);
    dst[2] = (float)(acc.b / (double)acc.n);
}

void zdof_gather_image(const float *src, const float *depth, const float *coc,
                       uint32_t width, uint32_t height, uint32_t blades, float *dst)
{
    struct zdof_pix pix = {src, depth, coc, dst, width, height, blades};
    uint8_t seen[ZDOF_SPAN * ZDOF_SPAN];
    uint32_t n = width * height;
    for (uint32_t i = 0; i < n; i++)
        zdof_gather_pixel(&pix, seen, i);
}
