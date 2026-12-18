/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zwth_internal.h"

#include <math.h>

int zwth_digest(const void *bytes, size_t len, uint8_t out[ZWTH_DIGEST_BYTES])
{
    struct zwth_dig d;
    if (out == 0)
        return ZWTH_ERR_ARG;
    if (len > 0u && bytes == 0)
        return ZWTH_ERR_ARG;
    zwth_dig_init(&d);
    if (len > 0u)
        zwth_dig_update(&d, bytes, len);
    zwth_dig_final(&d, out);
    return ZWTH_OK;
}

static int zwth_scalar01(const float *data, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (!zwth_unit(data[i]))
            return ZWTH_ERR_RANGE;
    }
    return ZWTH_OK;
}

static int zwth_rgb01(const float *p, size_t n)
{
    size_t i;
    for (i = 0; i < n * 3u; i++) {
        if (!zwth_unit(p[i]))
            return ZWTH_ERR_RANGE;
    }
    return ZWTH_OK;
}

static int zwth_comp_ok(float x)
{
    if (zwth_badf(x))
        return 0;
    if (x < -1.25f || x > 1.25f)
        return 0;
    return 1;
}

static int zwth_normals_ok(const float *n, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        float x = n[i * 3u];
        float y = n[i * 3u + 1u];
        float z = n[i * 3u + 2u];
        float len2;
        if (!zwth_comp_ok(x) || !zwth_comp_ok(y) || !zwth_comp_ok(z))
            return ZWTH_ERR_RANGE;
        len2 = x * x + y * y + z * z;
        if (len2 < 0.81f || len2 > 1.21f)
            return ZWTH_ERR_RANGE;
    }
    return ZWTH_OK;
}

static int zwth_mask_ranges(const ZwthPbrIn *in, size_t n)
{
    int rc = zwth_scalar01(in->roughness, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_scalar01(in->metallic, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_scalar01(in->cracks, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_scalar01(in->stains, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_scalar01(in->rust, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_scalar01(in->scratches, n);
    if (rc != ZWTH_OK)
        return rc;
    return zwth_normals_ok(in->normal, n);
}

static int zwth_in_ptrs(const ZwthPbrIn *in)
{
    if (in->albedo == 0 || in->roughness == 0 || in->metallic == 0)
        return 0;
    if (in->normal == 0 || in->cracks == 0 || in->stains == 0)
        return 0;
    if (in->rust == 0 || in->scratches == 0)
        return 0;
    return 1;
}

static int zwth_out_ptrs(const ZwthPbrOut *out, uint8_t *digest)
{
    if (out->albedo == 0 || out->roughness == 0)
        return 0;
    if (out->metallic == 0 || out->normal == 0 || digest == 0)
        return 0;
    return 1;
}

static int zwth_same_dim(const ZwthPbrIn *in, const ZwthPbrOut *out)
{
    if (!zwth_dim_ok(in->width, in->height))
        return ZWTH_ERR_DIM;
    if (in->width != out->width || in->height != out->height)
        return ZWTH_ERR_DIM;
    return ZWTH_OK;
}

static int zwth_compose_alias(const ZwthPbrIn *in, const ZwthPbrOut *out, size_t n)
{
    const void *ins[8];
    size_t inb[8];
    const void *outs[4];
    size_t outb[4];
    int i, j;
    size_t pix = n * sizeof(float);
    size_t rgb = pix * 3u;
    ins[0] = in->albedo;
    inb[0] = rgb;
    ins[1] = in->roughness;
    inb[1] = pix;
    ins[2] = in->metallic;
    inb[2] = pix;
    ins[3] = in->normal;
    inb[3] = rgb;
    ins[4] = in->cracks;
    inb[4] = pix;
    ins[5] = in->stains;
    inb[5] = pix;
    ins[6] = in->rust;
    inb[6] = pix;
    ins[7] = in->scratches;
    inb[7] = pix;
    outs[0] = out->albedo;
    outb[0] = rgb;
    outs[1] = out->roughness;
    outb[1] = pix;
    outs[2] = out->metallic;
    outb[2] = pix;
    outs[3] = out->normal;
    outb[3] = rgb;
    for (i = 0; i < 4; i++) {
        for (j = 0; j < 8; j++) {
            if (zwth_overlap(outs[i], outb[i], ins[j], inb[j]))
                return ZWTH_ERR_ALIAS;
        }
        for (j = i + 1; j < 4; j++) {
            if (zwth_overlap(outs[i], outb[i], outs[j], outb[j]))
                return ZWTH_ERR_ALIAS;
        }
    }
    return ZWTH_OK;
}

static void zwth_shade_albedo(float *rgb, float metallic, float stain, float rust)
{
    float scale = 1.0f - 0.42f * stain * (1.0f - metallic);
    float rustc[3];
    int c;
    rustc[0] = 0.43f;
    rustc[1] = 0.20f;
    rustc[2] = 0.08f;
    for (c = 0; c < 3; c++) {
        float a = rgb[c] * scale;
        a = a * (1.0f - rust) + rustc[c] * rust;
        rgb[c] = zwth_clampf(a, 0.0f, 1.0f);
    }
}

static float zwth_shade_rough(float rough, float stain, float rust, float scratch)
{
    float r = rough * (1.0f - 0.50f * stain);
    r = r * (1.0f - rust) + 0.90f * rust;
    r = r * (1.0f - 0.25f * scratch) + 0.78f * scratch;
    if (r < 0.04f)
        r = 0.04f;
    if (r > 1.0f)
        r = 1.0f;
    return r;
}

static float zwth_shade_metal(float metal, float rust)
{
    return zwth_clampf(metal * (1.0f - 0.88f * rust), 0.0f, 1.0f);
}

static float zwth_tap(const float *m, uint32_t w, uint32_t h, int x, int y)
{
    int xx = zwth_imod(x, (int)w);
    int yy = zwth_imod(y, (int)h);
    return m[(size_t)yy * (size_t)w + (size_t)xx];
}

static void zwth_shade_normal(float *n, float gx, float gy, float crack)
{
    float x = n[0] + gx * crack * 1.4f;
    float y = n[1] + gy * crack * 1.4f;
    float z = n[2];
    float len2 = x * x + y * y + z * z;
    float inv, l2, corr;
    if (len2 < 1.0e-12f) {
        n[0] = 0.0f;
        n[1] = 0.0f;
        n[2] = 1.0f;
        return;
    }
    inv = 1.0f / sqrtf(len2);
    x *= inv;
    y *= inv;
    z *= inv;
    l2 = x * x + y * y + z * z;
    corr = 0.5f * (3.0f - l2);
    n[0] = x * corr;
    n[1] = y * corr;
    n[2] = z * corr;
}

static void zwth_compose_pixel(const ZwthPbrIn *in, ZwthPbrOut *out, uint32_t x,
                               uint32_t y)
{
    size_t i = (size_t)y * (size_t)in->width + x;
    size_t c = i * 3u;
    float rgb[3];
    float gx, gy;
    rgb[0] = in->albedo[c];
    rgb[1] = in->albedo[c + 1u];
    rgb[2] = in->albedo[c + 2u];
    zwth_shade_albedo(rgb, in->metallic[i], in->stains[i], in->rust[i]);
    out->albedo[c] = rgb[0];
    out->albedo[c + 1u] = rgb[1];
    out->albedo[c + 2u] = rgb[2];
    out->roughness[i] = zwth_shade_rough(in->roughness[i], in->stains[i],
                                          in->rust[i], in->scratches[i]);
    out->metallic[i] = zwth_shade_metal(in->metallic[i], in->rust[i]);
    gx = zwth_tap(in->cracks, in->width, in->height, (int)x + 1, (int)y);
    gx -= zwth_tap(in->cracks, in->width, in->height, (int)x - 1, (int)y);
    gy = zwth_tap(in->cracks, in->width, in->height, (int)x, (int)y + 1);
    gy -= zwth_tap(in->cracks, in->width, in->height, (int)x, (int)y - 1);
    out->normal[c] = in->normal[c];
    out->normal[c + 1u] = in->normal[c + 1u];
    out->normal[c + 2u] = in->normal[c + 2u];
    zwth_shade_normal(&out->normal[c], gx, gy, in->cracks[i]);
}

static void zwth_digest_out(const ZwthPbrOut *out, size_t n, uint8_t *digest)
{
    struct zwth_dig dig;
    zwth_dig_init(&dig);
    zwth_dig_u32(&dig, out->width);
    zwth_dig_u32(&dig, out->height);
    zwth_dig_update(&dig, out->albedo, n * 3u * sizeof(float));
    zwth_dig_update(&dig, out->roughness, n * sizeof(float));
    zwth_dig_update(&dig, out->metallic, n * sizeof(float));
    zwth_dig_update(&dig, out->normal, n * 3u * sizeof(float));
    zwth_dig_final(&dig, digest);
}

int zwth_compose(const ZwthPbrIn *in, ZwthPbrOut *out,
                 uint8_t digest[ZWTH_DIGEST_BYTES])
{
    size_t n;
    int rc;
    uint32_t y;
    if (in == 0 || out == 0)
        return ZWTH_ERR_ARG;
    if (!zwth_in_ptrs(in) || !zwth_out_ptrs(out, digest))
        return ZWTH_ERR_ARG;
    rc = zwth_same_dim(in, out);
    if (rc != ZWTH_OK)
        return rc;
    n = (size_t)in->width * (size_t)in->height;
    rc = zwth_rgb01(in->albedo, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_mask_ranges(in, n);
    if (rc != ZWTH_OK)
        return rc;
    rc = zwth_compose_alias(in, out, n);
    if (rc != ZWTH_OK)
        return rc;
    for (y = 0; y < in->height; y++) {
        uint32_t x;
        for (x = 0; x < in->width; x++)
            zwth_compose_pixel(in, out, x, y);
    }
    zwth_digest_out(out, n, digest);
    return ZWTH_OK;
}
