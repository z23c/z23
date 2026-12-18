/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMIPGEN_H
#define ZMIPGEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZMIP_FILTER_BOX = 0,
    ZMIP_FILTER_LANCZOS2 = 1,
    ZMIP_FILTER_KAISER = 2
};

enum {
    ZMIP_TRANSFER_LINEAR = 0,
    ZMIP_TRANSFER_SRGB = 1,
    ZMIP_TRANSFER_NORMAL = 2
};

enum {
    ZMIP_FORMAT_RGBA8 = 0,
    ZMIP_FORMAT_RGBA32F = 1
};

/* Tightly packed rows. RGBA8 is 4 bytes per texel. RGBA32F is 4 floats.
   Scratch from zmip_scratch_bytes must be float-aligned and must not
   overlap either image. */
struct zmip_view {
    uint32_t width;
    uint32_t height;
    int32_t format;
    void *texels;
};

/* alpha_cutoff > 0 scales mip alpha so coverage at that cutoff tracks
   the source. kaiser_beta <= 0 selects 6 for the radius-2 Kaiser window. */
struct zmip_params {
    int32_t filter;
    int32_t transfer;
    float alpha_cutoff;
    float kaiser_beta;
};

size_t zmip_image_bytes(uint32_t width, uint32_t height, int32_t format);
size_t zmip_scratch_bytes(uint32_t src_w, uint32_t src_h,
                          uint32_t dst_w, uint32_t dst_h);

bool zmip_downsample(const struct zmip_view *src, struct zmip_view *dst,
                     const struct zmip_params *params,
                     void *scratch, size_t scratch_bytes);

float zmip_srgb_to_linear(float encoded);
float zmip_linear_to_srgb(float linear);
float zmip_srgb8_to_linear(uint8_t encoded);
uint8_t zmip_linear_to_srgb8(float linear);
void zmip_srgb8_lut(float out[256]);

float zmip_toksvig_variance(float mean_length);
float zmip_toksvig_roughness(float roughness, float mean_length);
bool zmip_renormalize(float *x, float *y, float *z);

float zmip_alpha_coverage(const float *alpha, size_t count, float cutoff);
float zmip_alpha_coverage_scale(const float *alpha, size_t count,
                                float cutoff, float target_coverage);

#endif
