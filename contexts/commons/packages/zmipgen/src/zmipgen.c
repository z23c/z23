/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

#include <math.h>
#include <stdint.h>

static int zmip_edge_ok(uint32_t v)
{
    if (v == 0) return 0;
    if (v > 65535u) return 0;
    return 1;
}

static int zmip_mul4(size_t n, size_t *out)
{
    if (n > SIZE_MAX / 4u) return 0;
    *out = n * 4u;
    return 1;
}

size_t zmip_image_bytes(uint32_t width, uint32_t height, int32_t format)
{
    size_t n, bpp;
    if (!zmip_edge_ok(width) || !zmip_edge_ok(height)) return 0;
    if (format == ZMIP_FORMAT_RGBA8) bpp = 4u;
    else if (format == ZMIP_FORMAT_RGBA32F) bpp = 16u;
    else return 0;
    n = (size_t)width * (size_t)height;
    if (n > SIZE_MAX / bpp) return 0;
    return n * bpp;
}

size_t zmip_scratch_bytes(uint32_t src_w, uint32_t src_h,
                          uint32_t dst_w, uint32_t dst_h)
{
    size_t rows, pix, sum;
    if (!zmip_edge_ok(src_w) || !zmip_edge_ok(src_h)) return 0;
    if (!zmip_edge_ok(dst_w) || !zmip_edge_ok(dst_h)) return 0;
    if (!zmip_mul4((size_t)dst_w * (size_t)src_h, &rows)) return 0;
    if (!zmip_mul4((size_t)dst_w * (size_t)dst_h, &pix)) return 0;
    if (rows > SIZE_MAX - pix) return 0;
    sum = rows + pix;
    if (sum > SIZE_MAX / sizeof(float)) return 0;
    return sum * sizeof(float);
}

static int zmip_view_ok(const struct zmip_view *v)
{
    if (!v) return 0;
    if (!v->texels) return 0;
    if (!zmip_edge_ok(v->width)) return 0;
    if (!zmip_edge_ok(v->height)) return 0;
    if (v->format == ZMIP_FORMAT_RGBA8) return 1;
    if (v->format == ZMIP_FORMAT_RGBA32F) return 1;
    return 0;
}

static int zmip_params_ok(const struct zmip_params *p)
{
    if (!p) return 0;
    if (p->filter != ZMIP_FILTER_BOX &&
        p->filter != ZMIP_FILTER_LANCZOS2 &&
        p->filter != ZMIP_FILTER_KAISER)
        return 0;
    if (p->transfer != ZMIP_TRANSFER_LINEAR &&
        p->transfer != ZMIP_TRANSFER_SRGB &&
        p->transfer != ZMIP_TRANSFER_NORMAL)
        return 0;
    return 1;
}

static int zmip_call_ok(const struct zmip_view *src, const struct zmip_view *dst,
                        const struct zmip_params *params,
                        void *scratch, size_t scratch_bytes)
{
    size_t need;
    if (!zmip_view_ok(src)) return 0;
    if (!zmip_view_ok(dst)) return 0;
    if (src->format != dst->format) return 0;
    if (!zmip_params_ok(params)) return 0;
    if (!scratch) return 0;
    if (((uintptr_t)scratch % sizeof(float)) != 0) return 0;
    need = zmip_scratch_bytes(src->width, src->height, dst->width, dst->height);
    if (need == 0) return 0;
    if (scratch_bytes < need) return 0;
    return 1;
}

static void zmip_apply_normal(float px[4])
{
    float len = sqrtf(px[0] * px[0] + px[1] * px[1] + px[2] * px[2]);
    px[3] = zmip_toksvig_roughness(px[3], len);
    (void)zmip_renormalize(&px[0], &px[1], &px[2]);
}

static void zmip_apply_scale(float *tile, size_t n, float scale)
{
    size_t i;
    for (i = 0; i < n; i++) {
        float a = tile[i * 4u + 3u] * scale;
        if (a < 0.f) a = 0.f;
        if (a > 1.f) a = 1.f;
        tile[i * 4u + 3u] = a;
    }
}

static float zmip_source_coverage(const struct zmip_view *src, float cutoff)
{
    size_t n = (size_t)src->width * (size_t)src->height;
    size_t i, hit = 0;
    for (i = 0; i < n; i++) {
        if (zmip_load_alpha(src, i) >= cutoff) hit++;
    }
    return (float)hit / (float)n;
}

static void zmip_commit(const struct zmip_view *src, struct zmip_view *dst,
                        const struct zmip_params *params, float *tile)
{
    size_t n = (size_t)dst->width * (size_t)dst->height;
    size_t i;
    if (params->transfer == ZMIP_TRANSFER_NORMAL) {
        for (i = 0; i < n; i++) zmip_apply_normal(tile + i * 4u);
    } else if (params->alpha_cutoff > 0.f) {
        float target = zmip_source_coverage(src, params->alpha_cutoff);
        float scale = zmip_alpha_scale_at(tile + 3, n, 4u,
                                          params->alpha_cutoff, target);
        zmip_apply_scale(tile, n, scale);
    }
    for (i = 0; i < n; i++)
        zmip_store4(dst, i, params->transfer, tile + i * 4u);
}

bool zmip_downsample(const struct zmip_view *src, struct zmip_view *dst,
                     const struct zmip_params *params,
                     void *scratch, size_t scratch_bytes)
{
    float *horiz;
    float *tile;
    size_t horiz_n;
    if (!zmip_call_ok(src, dst, params, scratch, scratch_bytes)) return false;
    horiz_n = (size_t)dst->width * (size_t)src->height * 4u;
    horiz = (float *)scratch;
    tile = horiz + horiz_n;
    if (params->filter == ZMIP_FILTER_BOX)
        zmip_box_reduce(src, params->transfer, horiz, tile,
                        dst->width, dst->height);
    else
        zmip_sinc_reduce(src, params->transfer, params->filter,
                         params->kaiser_beta, horiz, tile,
                         dst->width, dst->height);
    zmip_commit(src, dst, params, tile);
    return true;
}
