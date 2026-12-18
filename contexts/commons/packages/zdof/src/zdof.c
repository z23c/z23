/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdof_internal.h"

#include <stdint.h>

static bool zdof_dims(uint32_t width, uint32_t height)
{
    return width >= 1u && width <= 256u && height >= 1u && height <= 256u;
}

bool zdof_overlap(const void *a, size_t a_n, const void *b, size_t b_n)
{
    if (!a || !b || a_n == 0 || b_n == 0)
        return false;
    uintptr_t aa = (uintptr_t)a;
    uintptr_t bb = (uintptr_t)b;
    if (a_n > UINTPTR_MAX - aa || b_n > UINTPTR_MAX - bb)
        return true;
    uintptr_t ae = aa + a_n;
    uintptr_t be = bb + b_n;
    return aa < be && bb < ae;
}

bool zdof_spans_ok(const struct zdof_span *spans, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        if (!spans[i].p || spans[i].n == 0)
            return false;
        for (uint32_t j = i + 1u; j < n; j++) {
            if (zdof_overlap(spans[i].p, spans[i].n, spans[j].p, spans[j].n))
                return false;
        }
    }
    return true;
}

static bool zdof_bytes(uint32_t count, size_t elem, size_t *out)
{
    if (elem == 0 || (size_t)count > SIZE_MAX / elem)
        return false;
    *out = (size_t)count * elem;
    return true;
}

static bool zdof_map_ready(const struct zdof_lens *lens, uint32_t width,
                           uint32_t height, const float *depth_m, float *coc_px,
                           struct zdof_stats *stats)
{
    if (!zdof_dims(width, height) || !zdof_lens_ok(lens))
        return false;
    if (!depth_m || !coc_px || !stats)
        return false;
    size_t pix_bytes = 0;
    if (!zdof_bytes(width * height, sizeof(float), &pix_bytes))
        return false;
    struct zdof_span spans[4] = {
        {lens, sizeof *lens},
        {depth_m, pix_bytes},
        {coc_px, pix_bytes},
        {stats, sizeof *stats},
    };
    if (!zdof_spans_ok(spans, 4))
        return false;
    return zdof_depth_finite(depth_m, width * height);
}

bool zdof_build_coc_map(const struct zdof_lens *lens, uint32_t width,
                        uint32_t height, const float *depth_m, float *coc_px,
                        struct zdof_stats *stats)
{
    if (!zdof_map_ready(lens, width, height, depth_m, coc_px, stats))
        return false;
    zdof_fill_coc(lens, width, height, depth_m, coc_px);
    zdof_summarize(coc_px, width * height, stats);
    return true;
}

static bool zdof_apply_ready(const struct zdof_lens *lens, uint32_t width,
                             uint32_t height, const float *src_rgb,
                             const float *depth_m, float *coc_scratch, float *dst_rgb)
{
    if (!zdof_dims(width, height) || !zdof_lens_ok(lens))
        return false;
    if (!src_rgb || !depth_m || !coc_scratch || !dst_rgb)
        return false;
    uint32_t pix = width * height;
    size_t pix_bytes = 0;
    size_t rgb_bytes = 0;
    if (!zdof_bytes(pix, sizeof(float), &pix_bytes))
        return false;
    if (!zdof_bytes(pix * 3u, sizeof(float), &rgb_bytes))
        return false;
    struct zdof_span spans[5] = {
        {lens, sizeof *lens},
        {src_rgb, rgb_bytes},
        {depth_m, pix_bytes},
        {coc_scratch, pix_bytes},
        {dst_rgb, rgb_bytes},
    };
    if (!zdof_spans_ok(spans, 5))
        return false;
    if (!zdof_depth_finite(depth_m, pix))
        return false;
    return zdof_rgb_finite(src_rgb, pix * 3u);
}

bool zdof_apply(const struct zdof_lens *lens, uint32_t width, uint32_t height,
                const float *src_rgb, const float *depth_m, float *coc_scratch,
                float *dst_rgb)
{
    if (!zdof_apply_ready(lens, width, height, src_rgb, depth_m, coc_scratch, dst_rgb))
        return false;
    zdof_fill_coc(lens, width, height, depth_m, coc_scratch);
    zdof_gather_image(src_rgb, depth_m, coc_scratch, width, height, lens->blades, dst_rgb);
    return true;
}
