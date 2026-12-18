/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zwth_internal.h"

#include <math.h>

enum { ZWTH_SCRATCH_MAX = 32 };

struct zwth_seg {
    float x0, y0, x1, y1, width;
};

static int zwth_gain_ok(const ZwthStainParams *p)
{
    if (!zwth_unit(p->gravity) || !zwth_unit(p->streak))
        return 0;
    if (!zwth_unit(p->moisture_gain) || !zwth_unit(p->crevice_gain))
        return 0;
    return 1;
}

static int zwth_scratch_ok(const ZwthStainParams *p)
{
    if (zwth_badf(p->scratch_length) || p->scratch_length < 0.0f ||
        p->scratch_length > 1.0f)
        return 0;
    if (zwth_badf(p->scratch_width) || p->scratch_width <= 0.0f ||
        p->scratch_width > 0.25f)
        return 0;
    if (zwth_badf(p->scratch_angle) || p->scratch_angle < -64.0f ||
        p->scratch_angle > 64.0f)
        return 0;
    if (p->scratch_count == 0u || p->scratch_count > (uint32_t)ZWTH_SCRATCH_MAX)
        return 0;
    return 1;
}

static int zwth_stain_args(const ZwthStainParams *p, uint32_t w, uint32_t h)
{
    if (p == 0)
        return ZWTH_ERR_ARG;
    if (!zwth_dim_ok(w, h))
        return ZWTH_ERR_DIM;
    if (!zwth_gain_ok(p) || !zwth_scratch_ok(p))
        return ZWTH_ERR_RANGE;
    return ZWTH_OK;
}

static int zwth_map01(const float *data, size_t n)
{
    size_t i;
    if (data == 0)
        return ZWTH_ERR_ARG;
    for (i = 0; i < n; i++) {
        if (!zwth_unit(data[i]))
            return ZWTH_ERR_RANGE;
    }
    return ZWTH_OK;
}

static float zwth_column_wet(const float *height, uint32_t w, uint32_t x,
                             uint32_t y)
{
    float acc = 0.0f;
    float ws = 0.0f;
    uint32_t k;
    for (k = 0; k < 8u; k++) {
        uint32_t yy;
        float wk;
        if (k > y)
            break;
        yy = y - k;
        wk = (8.0f - (float)k) * (1.0f / 8.0f);
        acc += height[(size_t)yy * (size_t)w + x] * wk;
        ws += wk;
    }
    if (ws <= 0.0f)
        return 0.0f;
    return acc / ws;
}

static float zwth_stain_pixel(const ZwthStainParams *p, const float *height,
                              uint32_t w, uint32_t h, uint32_t x, uint32_t y)
{
    float u = ((float)x + 0.5f) / (float)w;
    float v = ((float)y + 0.5f) / (float)h;
    uint32_t seed = zwth_seed32(p->seed);
    uint32_t bands = 4u + (uint32_t)(p->streak * 12.0f);
    uint32_t bx = (uint32_t)(u * (float)bands);
    int cx = 4 + (int)(p->streak * 8.0f);
    int cy = 1 + (int)((1.0f - p->streak) * 2.0f);
    float stripe, n0, n1, noise, wet, grav, s;
    if (bx >= bands)
        bx = bands - 1u;
    stripe = zwth_hash01(bx, 17u, seed);
    n0 = zwth_vnoise(u, v, cx, cy, seed ^ 0x11u);
    n1 = zwth_vnoise(u, v, cx * 2, cy, seed ^ 0x85u);
    noise = 0.62f * stripe + 0.25f * n0 + 0.13f * n1;
    wet = zwth_column_wet(height, w, x, y);
    grav = (1.0f - p->gravity) * 0.5f + p->gravity * (0.30f + 0.70f * v);
    s = noise * (0.30f + 0.70f * wet) * (0.55f + 0.45f * grav);
    return zwth_clampf(s, 0.0f, 1.0f);
}

int zwth_water_stains(const ZwthStainParams *params, const float *height_mask,
                      uint32_t width, uint32_t height, float *stain)
{
    size_t n = (size_t)width * (size_t)height;
    int rc = zwth_stain_args(params, width, height);
    uint32_t y;
    if (rc != ZWTH_OK)
        return rc;
    if (stain == 0)
        return ZWTH_ERR_ARG;
    rc = zwth_map01(height_mask, n);
    if (rc != ZWTH_OK)
        return rc;
    if (zwth_overlap(height_mask, n * sizeof(float), stain, n * sizeof(float)))
        return ZWTH_ERR_ALIAS;
    for (y = 0; y < height; y++) {
        uint32_t x;
        for (x = 0; x < width; x++) {
            stain[(size_t)y * (size_t)width + x] =
                zwth_stain_pixel(params, height_mask, width, height, x, y);
        }
    }
    return ZWTH_OK;
}

static float zwth_rust_pixel(const ZwthStainParams *p, float moisture, float ao,
                             float curvature)
{
    float crevice = (1.0f - ao) * curvature;
    float r = moisture * p->moisture_gain + crevice * p->crevice_gain;
    return zwth_clampf(r, 0.0f, 1.0f);
}

int zwth_rust(const ZwthStainParams *params, const float *moisture,
              const float *ao, const float *curvature, uint32_t width,
              uint32_t height, float *rust)
{
    size_t n = (size_t)width * (size_t)height;
    size_t bytes;
    int rc = zwth_stain_args(params, width, height);
    size_t i;
    if (rc != ZWTH_OK)
        return rc;
    if (rust == 0)
        return ZWTH_ERR_ARG;
    rc = zwth_map01(moisture, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_map01(ao, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_map01(curvature, n);
    if (rc != ZWTH_OK)
        return rc;
    bytes = n * sizeof(float);
    if (zwth_overlap(moisture, bytes, rust, bytes) ||
        zwth_overlap(ao, bytes, rust, bytes) ||
        zwth_overlap(curvature, bytes, rust, bytes))
        return ZWTH_ERR_ALIAS;
    for (i = 0; i < n; i++)
        rust[i] = zwth_rust_pixel(params, moisture[i], ao[i], curvature[i]);
    return ZWTH_OK;
}

static float zwth_segdist(float px, float py, const struct zwth_seg *s)
{
    float vx = s->x1 - s->x0;
    float vy = s->y1 - s->y0;
    float wx = px - s->x0;
    float wy = py - s->y0;
    float c2 = vx * vx + vy * vy;
    float t = 0.0f;
    float dx, dy;
    if (c2 > 1.0e-12f)
        t = zwth_clampf((wx * vx + wy * vy) / c2, 0.0f, 1.0f);
    dx = wx - t * vx;
    dy = wy - t * vy;
    return sqrtf(dx * dx + dy * dy);
}

static void zwth_build_segs(const ZwthStainParams *p, struct zwth_seg *segs)
{
    uint32_t seed = zwth_seed32(p->seed);
    uint32_t i;
    for (i = 0; i < p->scratch_count; i++) {
        uint32_t h = zwth_hash_u32(seed ^ zwth_hash_u32(i + 1u));
        float jit = (float)(h & 255u) * (1.0f / 255.0f) - 0.5f;
        float ang = p->scratch_angle + jit * 0.55f;
        float len = p->scratch_length *
                    (0.55f + 0.45f * (float)((h >> 8) & 255u) * (1.0f / 255.0f));
        float cx = (float)((h >> 16) & 255u) * (1.0f / 255.0f);
        float cy = (float)(h >> 24) * (1.0f / 255.0f);
        float c = cosf(ang);
        float sn = sinf(ang);
        segs[i].x0 = cx - c * len * 0.5f;
        segs[i].y0 = cy - sn * len * 0.5f;
        segs[i].x1 = cx + c * len * 0.5f;
        segs[i].y1 = cy + sn * len * 0.5f;
        segs[i].width = p->scratch_width;
    }
}

static float zwth_scratch_at(float u, float v, const struct zwth_seg *segs,
                             uint32_t n)
{
    float best = 0.0f;
    uint32_t i;
    for (i = 0; i < n; i++) {
        float m = 1.0f - zwth_segdist(u, v, &segs[i]) / segs[i].width;
        if (m > best)
            best = m;
    }
    return zwth_clampf(best, 0.0f, 1.0f);
}

int zwth_scratches(const ZwthStainParams *params, uint32_t width,
                   uint32_t height, float *mask)
{
    struct zwth_seg segs[ZWTH_SCRATCH_MAX];
    int rc = zwth_stain_args(params, width, height);
    uint32_t y;
    if (rc != ZWTH_OK)
        return rc;
    if (mask == 0)
        return ZWTH_ERR_ARG;
    zwth_build_segs(params, segs);
    for (y = 0; y < height; y++) {
        uint32_t x;
        for (x = 0; x < width; x++) {
            float u = ((float)x + 0.5f) / (float)width;
            float v = ((float)y + 0.5f) / (float)height;
            mask[(size_t)y * (size_t)width + x] =
                zwth_scratch_at(u, v, segs, params->scratch_count);
        }
    }
    return ZWTH_OK;
}
