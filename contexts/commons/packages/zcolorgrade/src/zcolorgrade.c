/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcg_internal.h"
#include <zcontract/zcontract.h>

#include <math.h>
#include <stdint.h>
#include <string.h>

int zcg_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t aa, bb, ae, be;
    if (!a || !b || a_bytes == 0 || b_bytes == 0)
        return 0;
    aa = (uintptr_t)a;
    bb = (uintptr_t)b;
    if (a_bytes > SIZE_MAX - aa || b_bytes > SIZE_MAX - bb)
        return 1;
    ae = aa + a_bytes;
    be = bb + b_bytes;
    return aa < be && bb < ae;
}

static int zcg_dim_ok(uint32_t dim)
{
    return dim >= ZCG_DIM_MIN && dim <= ZCG_DIM_MAX;
}

static size_t zcg_sample_bytes(size_t pixel_count)
{
    return pixel_count * 3u * sizeof(float);
}

static int zcg_blend_ok(float blend)
{
    return isfinite(blend) && blend >= 0.0f && blend <= 1.0f;
}

static int zcg_src_finite(const float *src, size_t pixel_count)
{
    size_t n = pixel_count * 3u;
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(src[i]))
            return 0;
    }
    return 1;
}

static int zcg_lut_finite(const struct zcg_lut3d *lut)
{
    size_t n = (size_t)lut->dim;
    n = n * n * n * 3u;
    for (size_t i = 0; i < n; ++i) {
        if (!isfinite(lut->rgb[i]))
            return 0;
    }
    return 1;
}

static int zcg_apply_ok(const struct zcg_lut3d *lut, const float *src, float *dst,
                        size_t pixel_count, float blend)
{
    size_t src_bytes, lut_bytes;
    if (!lut || !lut->rgb || !src || !dst || pixel_count == 0)
        return 0;
    if (!zcg_dim_ok(lut->dim) || !zcg_blend_ok(blend))
        return 0;
    if (pixel_count > SIZE_MAX / (3u * sizeof(float)))
        return 0;
    src_bytes = zcg_sample_bytes(pixel_count);
    lut_bytes = zcg_sample_bytes((size_t)lut->dim * lut->dim * lut->dim);
    if (zcg_overlap(src, src_bytes, dst, src_bytes))
        return 0;
    if (zcg_overlap(src, src_bytes, lut->rgb, lut_bytes))
        return 0;
    if (zcg_overlap(dst, src_bytes, lut->rgb, lut_bytes))
        return 0;
    if (!zcg_src_finite(src, pixel_count) || !zcg_lut_finite(lut))
        return 0;
    return 1;
}

static void zcg_mix(float src, float graded, float blend, float *dst)
{
    if (blend == 0.0f)
        *dst = src;
    else if (blend == 1.0f)
        *dst = graded;
    else {
        double t = (double)blend;
        *dst = (float)((double)src * (1.0 - t) + (double)graded * t);
    }
}

static void zcg_apply_one(const struct zcg_lut3d *lut, const float *src, float *dst,
                          float blend)
{
    float graded[3] = {src[0], src[1], src[2]};
    if (zcg_eval_tetrahedral(lut, src[0], src[1], src[2], graded) != ZCG_OK)
        return;
    zcg_mix(src[0], graded[0], blend, &dst[0]);
    zcg_mix(src[1], graded[1], blend, &dst[1]);
    zcg_mix(src[2], graded[2], blend, &dst[2]);
}

enum zcg_err zcg_apply_image(const struct zcg_lut3d *lut, const float *src_rgb,
                             float *dst_rgb, size_t pixel_count, float blend)
{
    if (!zcg_apply_ok(lut, src_rgb, dst_rgb, pixel_count, blend))
        return ZCG_INVALID_ARG;
    for (size_t i = 0; i < pixel_count; ++i)
        zcg_apply_one(lut, src_rgb + i * 3u, dst_rgb + i * 3u, blend);
    return ZCG_OK;
}

static int zcg_quantize(float x, int32_t *q)
{
    double s;
    if (!isfinite(x))
        return 0;
    if (x == 0.0f) {
        *q = 0;
        return 1;
    }
    s = (double)x * 4096.0;
    if (s > 2147483646.0)
        s = 2147483646.0;
    if (s < -2147483647.0)
        s = -2147483647.0;
    if (s >= 0.0)
        *q = (int32_t)(s + 0.5);
    else
        *q = (int32_t)(s - 0.5);
    return 1;
}

static void zcg_hash_i32(struct zcontract_digest *digest, int32_t q)
{
    unsigned char bytes[4];
    uint32_t u = (uint32_t)q;
    bytes[0] = (unsigned char)u;
    bytes[1] = (unsigned char)(u >> 8);
    bytes[2] = (unsigned char)(u >> 16);
    bytes[3] = (unsigned char)(u >> 24);
    zcontract_digest_update(digest, bytes, 4);
}

enum zcg_err zcg_image_digest(const float *rgb, size_t pixel_count, uint64_t *out_digest)
{
    struct zcontract_digest digest;
    size_t n;
    if (!rgb || !out_digest || pixel_count == 0)
        return ZCG_INVALID_ARG;
    if (pixel_count > SIZE_MAX / (3u * sizeof(float)))
        return ZCG_INVALID_ARG;
    n = pixel_count * 3u;
    if (zcg_overlap(rgb, n * sizeof(float), out_digest, sizeof *out_digest))
        return ZCG_INVALID_ARG;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < n; ++i) {
        int32_t q = 0;
        if (!zcg_quantize(rgb[i], &q))
            return ZCG_INVALID_ARG;
        zcg_hash_i32(&digest, q);
    }
    *out_digest = zcontract_digest_finish(&digest);
    return ZCG_OK;
}
