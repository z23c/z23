/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zwth_internal.h"

#include <math.h>

static int zwth_origin_ok(float u, float v)
{
    if (zwth_badf(u) || zwth_badf(v))
        return 0;
    if (u < -2.0f || u > 2.0f)
        return 0;
    if (v < -2.0f || v > 2.0f)
        return 0;
    return 1;
}

static int zwth_crack_args(const ZwthCrackParams *p, uint32_t w, uint32_t h,
                           const float *mask)
{
    if (p == 0 || mask == 0)
        return ZWTH_ERR_ARG;
    if (!zwth_dim_ok(w, h))
        return ZWTH_ERR_DIM;
    if (p->cells < 2u || p->cells > 48u)
        return ZWTH_ERR_RANGE;
    if (!zwth_unit(p->crack_width) || p->crack_width <= 0.0f)
        return ZWTH_ERR_RANGE;
    if (!zwth_unit(p->jaggedness) || !zwth_unit(p->depth))
        return ZWTH_ERR_RANGE;
    if (!zwth_origin_ok(p->origin_u, p->origin_v))
        return ZWTH_ERR_RANGE;
    return ZWTH_OK;
}

static void zwth_consider(float *f1, float *f2, float d2)
{
    if (d2 < *f1) {
        *f2 = *f1;
        *f1 = d2;
        return;
    }
    if (d2 < *f2)
        *f2 = d2;
}

static float zwth_edge(float u, float v, int cells, uint32_t seed)
{
    float su = u * (float)cells;
    float sv = v * (float)cells;
    int cx = (int)su;
    int cy = (int)sv;
    float fx = su - (float)cx;
    float fy = sv - (float)cy;
    float f1 = 16.0f;
    float f2 = 16.0f;
    int j;
    for (j = -1; j <= 1; j++) {
        int i;
        for (i = -1; i <= 1; i++) {
            int gx = zwth_imod(cx + i, cells);
            int gy = zwth_imod(cy + j, cells);
            uint32_t h = zwth_hash_u32((uint32_t)gx ^
                                       zwth_hash_u32((uint32_t)gy ^ seed));
            float px = (float)(h & 255u) * (1.0f / 256.0f);
            float py = (float)((h >> 8) & 255u) * (1.0f / 256.0f);
            float dx = (float)i + px - fx;
            float dy = (float)j + py - fy;
            zwth_consider(&f1, &f2, dx * dx + dy * dy);
        }
    }
    return sqrtf(f2) - sqrtf(f1);
}

static float zwth_crack_at(float u, float v, const ZwthCrackParams *p)
{
    uint32_t seed = zwth_seed32(p->seed);
    float ju = zwth_vnoise(u, v, 4, 4, seed ^ 0x51u);
    float jv = zwth_vnoise(v, u, 4, 4, seed ^ 0xa3u);
    float amp = p->jaggedness * 0.16f;
    float wu = zwth_fract(u + amp * (ju * 2.0f - 1.0f));
    float wv = zwth_fract(v + amp * (jv * 2.0f - 1.0f));
    float edge = zwth_edge(wu, wv, (int)p->cells, seed);
    float width = 0.04f + p->crack_width * 0.22f;
    float band = 1.0f - zwth_fade(zwth_clampf(edge / width, 0.0f, 1.0f));
    float keep = 0.28f + 0.72f * p->depth;
    float shaped = zwth_fade(zwth_clampf(band / keep, 0.0f, 1.0f));
    return zwth_clampf(shaped, 0.0f, 1.0f);
}

int zwth_cracks(const ZwthCrackParams *params, uint32_t width, uint32_t height,
                float *mask)
{
    int rc = zwth_crack_args(params, width, height, mask);
    uint32_t y;
    if (rc != ZWTH_OK)
        return rc;
    for (y = 0; y < height; y++) {
        uint32_t x;
        for (x = 0; x < width; x++) {
            float u = zwth_fract(((float)x + 0.5f) / (float)width + params->origin_u);
            float v = zwth_fract(((float)y + 0.5f) / (float)height + params->origin_v);
            mask[(size_t)y * (size_t)width + x] = zwth_crack_at(u, v, params);
        }
    }
    return ZWTH_OK;
}
