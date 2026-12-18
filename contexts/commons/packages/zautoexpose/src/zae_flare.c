/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zae_internal.h"

#include <math.h>

static void add_channel(float *dst, uint32_t width, uint32_t height, int x, int y, int channel,
                        float energy)
{
    size_t offset;
    if (!(energy > 0.0f) || x < 0 || y < 0)
        return;
    if ((uint32_t)x >= width || (uint32_t)y >= height || channel < 0 || channel > 2)
        return;
    offset = ((size_t)y * width + (uint32_t)x) * 3u + (unsigned)channel;
    dst[offset] += energy;
}

static void splat(float *dst, uint32_t width, uint32_t height, float x, float y, int channel,
                  float energy)
{
    float x0f;
    float y0f;
    float fx;
    float fy;
    int x0;
    int y0;
    if (!(energy > 0.0f) || !isfinite((double)x) || !isfinite((double)y))
        return;
    x0f = floorf(x);
    y0f = floorf(y);
    fx = x - x0f;
    fy = y - y0f;
    x0 = (int)x0f;
    y0 = (int)y0f;
    add_channel(dst, width, height, x0, y0, channel, energy * (1.0f - fx) * (1.0f - fy));
    add_channel(dst, width, height, x0 + 1, y0, channel, energy * fx * (1.0f - fy));
    add_channel(dst, width, height, x0, y0 + 1, channel, energy * (1.0f - fx) * fy);
    add_channel(dst, width, height, x0 + 1, y0 + 1, channel, energy * fx * fy);
}

static void deposit_ghosts(float *dst, uint32_t width, uint32_t height, uint32_t x, uint32_t y,
                           const float energy[3], float exposure_scale, const struct zae_params *params)
{
    float center_x = ((float)width - 1.0f) * 0.5f;
    float center_y = ((float)height - 1.0f) * 0.5f;
    float dx = (float)x - center_x;
    float dy = (float)y - center_y;
    float share = params->flare_intensity * exposure_scale / (float)params->ghost_count;
    uint32_t ghost;
    static const float chroma[3] = {0.97f, 1.0f, 1.03f};
    for (ghost = 1; ghost <= params->ghost_count; ++ghost) {
        float along = (float)ghost / (float)params->ghost_count;
        int channel;
        for (channel = 0; channel < 3; ++channel) {
            float scale = along * params->ghost_dispersal * chroma[channel];
            float gx = center_x - dx * scale;
            float gy = center_y - dy * scale;
            splat(dst, width, height, gx, gy, channel, energy[channel] * share);
        }
    }
}

static void deposit_halo(float *dst, uint32_t width, uint32_t height, uint32_t x, uint32_t y,
                         const float energy[3], float exposure_scale, const struct zae_params *params)
{
    const int samples = 8;
    float share = 0.15f * params->flare_intensity * exposure_scale / (float)samples;
    int sample;
    for (sample = 0; sample < samples; ++sample) {
        float angle = (float)sample * 0.7853981633974483f;
        float hx = (float)x + cosf(angle) * 1.25f;
        float hy = (float)y + sinf(angle) * 1.25f;
        int channel;
        for (channel = 0; channel < 3; ++channel)
            splat(dst, width, height, hx, hy, channel, energy[channel] * share);
    }
}

static void shade_highlight(float *dst, const float *src, uint32_t width, uint32_t height,
                            uint32_t x, uint32_t y, float exposure_scale,
                            const struct zae_params *params)
{
    size_t offset = ((size_t)y * width + x) * 3u;
    float r = src[offset];
    float g = src[offset + 1u];
    float b = src[offset + 2u];
    double luma = zae_luma(r, g, b);
    float gain;
    float energy[3];
    if (!(luma > (double)params->flare_threshold))
        return;
    gain = (float)((luma - (double)params->flare_threshold) / luma);
    energy[0] = r * gain;
    energy[1] = g * gain;
    energy[2] = b * gain;
    deposit_ghosts(dst, width, height, x, y, energy, exposure_scale, params);
    deposit_halo(dst, width, height, x, y, energy, exposure_scale, params);
}

static void expose_copy(float *dst, const float *src, size_t samples, float scale)
{
    size_t i;
    for (i = 0; i < samples; ++i)
        dst[i] = src[i] * scale;
}

enum zcontract_err zae_apply_exposure_and_flare(const float *src_rgb, float *dst_rgb,
                                                uint32_t width, uint32_t height,
                                                float exposure_scale,
                                                const struct zae_params *params)
{
    size_t bytes = 0;
    size_t pixels;
    uint32_t y;
    enum zcontract_err err = zae_check_params(params);
    if (err != ZCONTRACT_OK)
        return err;
    err = zae_image_bytes(width, height, &bytes);
    if (err != ZCONTRACT_OK)
        return err;
    if (!src_rgb || !dst_rgb)
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite((double)exposure_scale) || exposure_scale < 0.0f)
        return ZCONTRACT_OUT_OF_RANGE;
    if (zae_ranges_overlap(src_rgb, bytes, dst_rgb, bytes))
        return ZCONTRACT_DENIED;
    pixels = (size_t)width * (size_t)height;
    err = zae_scan_rgb(src_rgb, pixels);
    if (err != ZCONTRACT_OK)
        return err;
    expose_copy(dst_rgb, src_rgb, pixels * 3u, exposure_scale);
    if (!(params->flare_intensity > 0.0f))
        return ZCONTRACT_OK;
    for (y = 0; y < height; ++y) {
        uint32_t x;
        for (x = 0; x < width; ++x)
            shade_highlight(dst_rgb, src_rgb, width, height, x, y, exposure_scale, params);
    }
    return ZCONTRACT_OK;
}
