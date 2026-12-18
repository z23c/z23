/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

#include <math.h>

static double eotf(double e)
{
    if (!(e > 0.0)) return 0.0;
    if (e >= 1.0) return 1.0;
    if (e <= 0.04045) return e / 12.92;
    return pow((e + 0.055) / 1.055, 2.4);
}

static double oetf(double lin)
{
    if (!(lin > 0.0)) return 0.0;
    if (lin >= 1.0) return 1.0;
    if (lin <= 0.0031308) return 12.92 * lin;
    return 1.055 * pow(lin, 1.0 / 2.4) - 0.055;
}

float zmips_srgb_to_linear(float encoded)
{
    return (float)eotf((double)encoded);
}

float zmips_linear_to_srgb(float linear)
{
    return (float)oetf((double)linear);
}

float zmips_srgb8_to_linear(uint8_t encoded)
{
    return (float)eotf((double)encoded / 255.0);
}

uint8_t zmips_linear_to_srgb8(float linear)
{
    double s;
    int v;
    if (!(linear > 0.f)) return 0;
    if (linear >= 1.f) return 255;
    s = oetf((double)linear);
    v = (int)(s * 255.0 + 0.5);
    if (v < 0) return 0;
    if (v > 255) return 255;
    return (uint8_t)v;
}

float zmips_u8_to_unit(uint8_t v)
{
    return (float)v / 255.f;
}

uint8_t zmips_unit_to_u8(float v)
{
    double u = (double)v;
    int n;
    if (!(u > 0.0)) return 0;
    if (!(u < 1.0)) return 255;
    n = (int)(u * 255.0 + 0.5);
    if (n < 0) return 0;
    if (n > 255) return 255;
    return (uint8_t)n;
}

float zmips_u8_to_snorm(uint8_t v)
{
    return (float)v * (2.f / 255.f) - 1.f;
}

uint8_t zmips_snorm_to_u8(float v)
{
    if (!isfinite((double)v)) return 128;
    return zmips_unit_to_u8(v * 0.5f + 0.5f);
}

static int stored_space(int space)
{
    if (space == ZMIPS_SPACE_CUTOUT) return ZMIPS_SPACE_SRGB;
    return space;
}

static void load_u8(const uint8_t *p, int space, float out[4])
{
    int kind = stored_space(space);
    if (kind == ZMIPS_SPACE_NORMAL) {
        out[0] = zmips_u8_to_snorm(p[0]);
        out[1] = zmips_u8_to_snorm(p[1]);
        out[2] = zmips_u8_to_snorm(p[2]);
        (void)zmips_renormalize(&out[0], &out[1], &out[2]);
        out[3] = zmips_u8_to_unit(p[3]);
        return;
    }
    if (kind == ZMIPS_SPACE_SRGB) {
        out[0] = zmips_srgb8_to_linear(p[0]);
        out[1] = zmips_srgb8_to_linear(p[1]);
        out[2] = zmips_srgb8_to_linear(p[2]);
        out[3] = zmips_u8_to_unit(p[3]);
        return;
    }
    out[0] = zmips_u8_to_unit(p[0]);
    out[1] = zmips_u8_to_unit(p[1]);
    out[2] = zmips_u8_to_unit(p[2]);
    out[3] = zmips_u8_to_unit(p[3]);
}

static void load_f32(const float *p, int space, float out[4])
{
    int kind = stored_space(space);
    out[0] = p[0];
    out[1] = p[1];
    out[2] = p[2];
    out[3] = p[3];
    if (kind == ZMIPS_SPACE_NORMAL) {
        (void)zmips_renormalize(&out[0], &out[1], &out[2]);
        return;
    }
    if (kind == ZMIPS_SPACE_SRGB) {
        out[0] = zmips_srgb_to_linear(p[0]);
        out[1] = zmips_srgb_to_linear(p[1]);
        out[2] = zmips_srgb_to_linear(p[2]);
    }
}

void zmips_load4(const struct zmips_image *src, size_t index, int space,
                 float out[4])
{
    if (src->format == ZMIPS_RGBA8) {
        const uint8_t *p = (const uint8_t *)src->texels + index * 4u;
        load_u8(p, space, out);
        return;
    }
    load_f32((const float *)src->texels + index * 4u, space, out);
}

float zmips_load_a(const struct zmips_image *src, size_t index)
{
    if (src->format == ZMIPS_RGBA8) {
        const uint8_t *p = (const uint8_t *)src->texels + index * 4u;
        return zmips_u8_to_unit(p[3]);
    }
    return ((const float *)src->texels)[index * 4u + 3u];
}

static void store_u8(uint8_t *p, int space, const float in[4])
{
    int kind = stored_space(space);
    if (kind == ZMIPS_SPACE_NORMAL) {
        p[0] = zmips_snorm_to_u8(in[0]);
        p[1] = zmips_snorm_to_u8(in[1]);
        p[2] = zmips_snorm_to_u8(in[2]);
        p[3] = zmips_unit_to_u8(in[3]);
        return;
    }
    if (kind == ZMIPS_SPACE_SRGB) {
        p[0] = zmips_linear_to_srgb8(in[0]);
        p[1] = zmips_linear_to_srgb8(in[1]);
        p[2] = zmips_linear_to_srgb8(in[2]);
        p[3] = zmips_unit_to_u8(in[3]);
        return;
    }
    p[0] = zmips_unit_to_u8(in[0]);
    p[1] = zmips_unit_to_u8(in[1]);
    p[2] = zmips_unit_to_u8(in[2]);
    p[3] = zmips_unit_to_u8(in[3]);
}

static float clamp01(float x)
{
    if (!(x > 0.f)) return 0.f;
    if (!(x < 1.f)) return 1.f;
    return x;
}

static void store_f32(float *p, int space, const float in[4])
{
    int kind = stored_space(space);
    if (kind == ZMIPS_SPACE_SRGB) {
        p[0] = zmips_linear_to_srgb(in[0]);
        p[1] = zmips_linear_to_srgb(in[1]);
        p[2] = zmips_linear_to_srgb(in[2]);
        p[3] = clamp01(in[3]);
        return;
    }
    p[0] = in[0];
    p[1] = in[1];
    p[2] = in[2];
    p[3] = clamp01(in[3]);
}

void zmips_store4(struct zmips_image *dst, size_t index, int space,
                  const float in[4])
{
    if (dst->format == ZMIPS_RGBA8) {
        uint8_t *p = (uint8_t *)dst->texels + index * 4u;
        store_u8(p, space, in);
        return;
    }
    store_f32((float *)dst->texels + index * 4u, space, in);
}
