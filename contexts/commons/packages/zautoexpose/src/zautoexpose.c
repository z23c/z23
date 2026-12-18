/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zae_internal.h"

#include <math.h>

enum zcontract_err zae_params_init(struct zae_params *out)
{
    struct zae_params params;
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    params.min_log2_lum = -10.0f;
    params.max_log2_lum = 12.0f;
    params.low_percentile = 0.10f;
    params.high_percentile = 0.95f;
    params.key_value = 0.18f;
    params.adapt_up_rate = 2.5f;
    params.adapt_down_rate = 0.6f;
    params.ev_min = -16.0f;
    params.ev_max = 16.0f;
    params.ev_compensation = 0.0f;
    params.flare_threshold = 1.0f;
    params.flare_intensity = 0.25f;
    params.ghost_count = 4u;
    params.ghost_dispersal = 1.0f;
    *out = params;
    return ZCONTRACT_OK;
}

static float approach(float current, float target, float rate, float dt)
{
    float blend = 1.0f - expf(-rate * dt);
    return current + (target - current) * blend;
}

enum zcontract_err zae_adapt_step(struct zae_state *state, float target_ev, float dt_seconds,
                                  bool camera_cut, const struct zae_params *params)
{
    float next;
    float scale;
    float rate;
    enum zcontract_err err = zae_check_params(params);
    if (err != ZCONTRACT_OK)
        return err;
    if (!state)
        return ZCONTRACT_INVALID_ARG;
    if (zae_ranges_overlap(state, sizeof *state, params, sizeof *params))
        return ZCONTRACT_DENIED;
    if (!isfinite((double)state->adapted_ev) || !isfinite((double)target_ev))
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite((double)dt_seconds) || dt_seconds < 0.0f)
        return ZCONTRACT_OUT_OF_RANGE;
    next = target_ev;
    if (!camera_cut) {
        rate = target_ev > state->adapted_ev ? params->adapt_up_rate : params->adapt_down_rate;
        next = approach(state->adapted_ev, target_ev, rate, dt_seconds);
    }
    if (!isfinite((double)next))
        return ZCONTRACT_OUT_OF_RANGE;
    scale = exp2f(-next + params->ev_compensation);
    if (!isfinite((double)scale) || scale < 0.0f)
        return ZCONTRACT_OUT_OF_RANGE;
    state->adapted_ev = next;
    state->target_ev = target_ev;
    state->exposure_scale = scale;
    return ZCONTRACT_OK;
}

enum zcontract_err zae_image_digest(const float *rgb, uint32_t width, uint32_t height,
                                    uint64_t *out_digest)
{
    struct zcontract_digest digest;
    size_t bytes = 0;
    size_t samples;
    size_t i;
    enum zcontract_err err;
    if (!out_digest)
        return ZCONTRACT_INVALID_ARG;
    err = zae_image_bytes(width, height, &bytes);
    if (err != ZCONTRACT_OK)
        return err;
    if (!rgb)
        return ZCONTRACT_INVALID_ARG;
    if (zae_ranges_overlap(rgb, bytes, out_digest, sizeof *out_digest))
        return ZCONTRACT_DENIED;
    err = zae_scan_rgb(rgb, (size_t)width * (size_t)height);
    if (err != ZCONTRACT_OK)
        return err;
    zcontract_digest_init(&digest);
    samples = (size_t)width * (size_t)height * 3u;
    for (i = 0; i < samples; ++i) {
        int32_t quantized = zae_quantize(rgb[i]);
        unsigned char le[4];
        uint32_t word = (uint32_t)quantized;
        le[0] = (unsigned char)word;
        le[1] = (unsigned char)(word >> 8);
        le[2] = (unsigned char)(word >> 16);
        le[3] = (unsigned char)(word >> 24);
        err = zcontract_digest_update(&digest, le, 4);
        if (err != ZCONTRACT_OK)
            return err;
    }
    *out_digest = zcontract_digest_finish(&digest);
    return ZCONTRACT_OK;
}
