/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

#include <math.h>

float zmip_srgb_to_linear(float encoded)
{
    if (!(encoded > 0.f)) return 0.f;
    if (encoded >= 1.f) return 1.f;
    if (encoded <= 0.04045f) return encoded / 12.92f;
    return powf((encoded + 0.055f) / 1.055f, 2.4f);
}

float zmip_linear_to_srgb(float linear)
{
    if (!(linear > 0.f)) return 0.f;
    if (linear >= 1.f) return 1.f;
    if (linear <= 0.0031308f) return 12.92f * linear;
    return 1.055f * powf(linear, 1.f / 2.4f) - 0.055f;
}

static const float *zmip_lut(void)
{
    static float lut[256];
    static int ready;
    int i;
    if (ready) return lut;
    for (i = 0; i < 256; i++)
        lut[i] = zmip_srgb_to_linear((float)i / 255.f);
    ready = 1;
    return lut;
}

float zmip_srgb8_to_linear(uint8_t encoded)
{
    return zmip_lut()[encoded];
}

void zmip_srgb8_lut(float out[256])
{
    const float *lut;
    int i;
    if (!out) return;
    lut = zmip_lut();
    for (i = 0; i < 256; i++) out[i] = lut[i];
}

uint8_t zmip_linear_to_srgb8(float linear)
{
    const float *lut;
    int lo = 0;
    int hi = 255;
    if (!(linear > 0.f)) return 0;
    if (linear >= 1.f) return 255;
    lut = zmip_lut();
    while (lo + 1 < hi) {
        int mid = (lo + hi) >> 1;
        if (lut[mid] <= linear) lo = mid;
        else hi = mid;
    }
    if (linear - lut[lo] <= lut[hi] - linear) return (uint8_t)lo;
    return (uint8_t)hi;
}

static float zmip_u8_unit(uint8_t b)
{
    return (float)b / 255.f;
}

static float zmip_u8_snorm(uint8_t b)
{
    return (float)b * (2.f / 255.f) - 1.f;
}

static uint8_t zmip_unit_u8(float x)
{
    double u = (double)x;
    int v;
    if (!(u > 0.0)) return 0;
    if (!(u < 1.0)) return 255;
    v = (int)(u * 255.0 + 0.5);
    if (v < 0) return 0;
    if (v > 255) return 255;
    return (uint8_t)v;
}

static uint8_t zmip_snorm_u8(float n)
{
    if (!isfinite(n)) return 128;
    return zmip_unit_u8(n * 0.5f + 0.5f);
}

static float zmip_clamp01(float x)
{
    if (!(x > 0.f)) return 0.f;
    if (!(x < 1.f)) return 1.f;
    return x;
}

static void zmip_load_u8(const uint8_t *p, int transfer, float out[4])
{
    if (transfer == ZMIP_TRANSFER_NORMAL) {
        out[0] = zmip_u8_snorm(p[0]);
        out[1] = zmip_u8_snorm(p[1]);
        out[2] = zmip_u8_snorm(p[2]);
        (void)zmip_renormalize(&out[0], &out[1], &out[2]);
        out[3] = zmip_u8_unit(p[3]);
        return;
    }
    if (transfer == ZMIP_TRANSFER_SRGB) {
        out[0] = zmip_srgb8_to_linear(p[0]);
        out[1] = zmip_srgb8_to_linear(p[1]);
        out[2] = zmip_srgb8_to_linear(p[2]);
        out[3] = zmip_u8_unit(p[3]);
        return;
    }
    out[0] = zmip_u8_unit(p[0]);
    out[1] = zmip_u8_unit(p[1]);
    out[2] = zmip_u8_unit(p[2]);
    out[3] = zmip_u8_unit(p[3]);
}

static void zmip_load_f32(const float *p, int transfer, float out[4])
{
    out[0] = p[0];
    out[1] = p[1];
    out[2] = p[2];
    out[3] = p[3];
    if (transfer == ZMIP_TRANSFER_NORMAL) {
        (void)zmip_renormalize(&out[0], &out[1], &out[2]);
        return;
    }
    if (transfer == ZMIP_TRANSFER_SRGB) {
        out[0] = zmip_srgb_to_linear(p[0]);
        out[1] = zmip_srgb_to_linear(p[1]);
        out[2] = zmip_srgb_to_linear(p[2]);
    }
}

void zmip_load4(const struct zmip_view *src, size_t index, int transfer,
                float out[4])
{
    if (src->format == ZMIP_FORMAT_RGBA8) {
        const uint8_t *p = (const uint8_t *)src->texels + index * 4u;
        zmip_load_u8(p, transfer, out);
        return;
    }
    zmip_load_f32((const float *)src->texels + index * 4u, transfer, out);
}

float zmip_load_alpha(const struct zmip_view *src, size_t index)
{
    if (src->format == ZMIP_FORMAT_RGBA8) {
        const uint8_t *p = (const uint8_t *)src->texels + index * 4u;
        return zmip_u8_unit(p[3]);
    }
    return ((const float *)src->texels)[index * 4u + 3u];
}

static void zmip_store_u8(uint8_t *p, int transfer, const float in[4])
{
    if (transfer == ZMIP_TRANSFER_NORMAL) {
        p[0] = zmip_snorm_u8(in[0]);
        p[1] = zmip_snorm_u8(in[1]);
        p[2] = zmip_snorm_u8(in[2]);
        p[3] = zmip_unit_u8(in[3]);
        return;
    }
    if (transfer == ZMIP_TRANSFER_SRGB) {
        p[0] = zmip_linear_to_srgb8(in[0]);
        p[1] = zmip_linear_to_srgb8(in[1]);
        p[2] = zmip_linear_to_srgb8(in[2]);
        p[3] = zmip_unit_u8(in[3]);
        return;
    }
    p[0] = zmip_unit_u8(in[0]);
    p[1] = zmip_unit_u8(in[1]);
    p[2] = zmip_unit_u8(in[2]);
    p[3] = zmip_unit_u8(in[3]);
}

static void zmip_store_f32(float *p, int transfer, const float in[4])
{
    if (transfer == ZMIP_TRANSFER_SRGB) {
        p[0] = zmip_linear_to_srgb(in[0]);
        p[1] = zmip_linear_to_srgb(in[1]);
        p[2] = zmip_linear_to_srgb(in[2]);
        p[3] = zmip_clamp01(in[3]);
        return;
    }
    if (transfer == ZMIP_TRANSFER_NORMAL) {
        p[0] = in[0];
        p[1] = in[1];
        p[2] = in[2];
        p[3] = zmip_clamp01(in[3]);
        return;
    }
    p[0] = in[0];
    p[1] = in[1];
    p[2] = in[2];
    p[3] = in[3];
}

void zmip_store4(struct zmip_view *dst, size_t index, int transfer,
                 const float in[4])
{
    if (dst->format == ZMIP_FORMAT_RGBA8) {
        uint8_t *p = (uint8_t *)dst->texels + index * 4u;
        zmip_store_u8(p, transfer, in);
        return;
    }
    zmip_store_f32((float *)dst->texels + index * 4u, transfer, in);
}
