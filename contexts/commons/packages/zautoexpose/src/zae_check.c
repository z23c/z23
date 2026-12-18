/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zae_internal.h"

#include <math.h>
#include <stdint.h>

static bool finite_f(float value)
{
    return isfinite((double)value);
}

static bool positive_f(float value)
{
    return finite_f(value) && value > 0.0f;
}

static bool nonneg_f(float value)
{
    return finite_f(value) && value >= 0.0f;
}

static enum zcontract_err check_meter(const struct zae_params *params)
{
    if (!params)
        return ZCONTRACT_INVALID_ARG;
    if (!finite_f(params->min_log2_lum) || !finite_f(params->max_log2_lum))
        return ZCONTRACT_INVALID_ARG;
    if (!(params->max_log2_lum > params->min_log2_lum))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!nonneg_f(params->low_percentile) || params->low_percentile > 0.95f)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!finite_f(params->high_percentile) ||
        !(params->high_percentile > params->low_percentile))
        return ZCONTRACT_OUT_OF_RANGE;
    if (params->high_percentile > 1.0f)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!positive_f(params->key_value) || params->key_value > 1.0f)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_adapt(const struct zae_params *params)
{
    if (!positive_f(params->adapt_up_rate) || !positive_f(params->adapt_down_rate))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!finite_f(params->ev_min) || !finite_f(params->ev_max) || params->ev_min > params->ev_max)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!finite_f(params->ev_compensation))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_flare(const struct zae_params *params)
{
    if (!nonneg_f(params->flare_threshold) || !nonneg_f(params->flare_intensity))
        return ZCONTRACT_OUT_OF_RANGE;
    if (params->ghost_count < 1u || params->ghost_count > 8u)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!positive_f(params->ghost_dispersal))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zae_check_params(const struct zae_params *params)
{
    enum zcontract_err err = check_meter(params);
    if (err != ZCONTRACT_OK)
        return err;
    err = check_adapt(params);
    if (err != ZCONTRACT_OK)
        return err;
    return check_flare(params);
}

enum zcontract_err zae_image_bytes(uint32_t width, uint32_t height, size_t *out_bytes)
{
    if (!out_bytes)
        return ZCONTRACT_INVALID_ARG;
    if (width == 0u || height == 0u)
        return ZCONTRACT_OUT_OF_RANGE;
    if (width != 0u && height > UINT32_MAX / width)
        return ZCONTRACT_OVERFLOW;
    uint32_t pixels = width * height;
    size_t sample_bytes = 3u * sizeof(float);
    if ((size_t)pixels > SIZE_MAX / sample_bytes)
        return ZCONTRACT_OVERFLOW;
    *out_bytes = (size_t)pixels * sample_bytes;
    return ZCONTRACT_OK;
}

bool zae_ranges_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t a_begin;
    uintptr_t b_begin;
    uintptr_t a_end;
    uintptr_t b_end;
    if (!a || !b || a_bytes == 0u || b_bytes == 0u)
        return false;
    a_begin = (uintptr_t)a;
    b_begin = (uintptr_t)b;
    if (a_bytes > UINTPTR_MAX - a_begin || b_bytes > UINTPTR_MAX - b_begin)
        return true;
    a_end = a_begin + a_bytes;
    b_end = b_begin + b_bytes;
    return a_begin < b_end && b_begin < a_end;
}

static enum zcontract_err channel_status(float value)
{
    if (!finite_f(value))
        return ZCONTRACT_INVALID_ARG;
    if (value < 0.0f)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zae_scan_rgb(const float *rgb, size_t pixels)
{
    size_t i;
    if (!rgb)
        return ZCONTRACT_INVALID_ARG;
    for (i = 0; i < pixels; ++i) {
        size_t offset = i * 3u;
        enum zcontract_err err = channel_status(rgb[offset]);
        if (err != ZCONTRACT_OK)
            return err;
        err = channel_status(rgb[offset + 1u]);
        if (err != ZCONTRACT_OK)
            return err;
        err = channel_status(rgb[offset + 2u]);
        if (err != ZCONTRACT_OK)
            return err;
    }
    return ZCONTRACT_OK;
}

double zae_luma(float r, float g, float b)
{
    return 0.2126 * (double)r + 0.7152 * (double)g + 0.0722 * (double)b;
}

int32_t zae_quantize(float value)
{
    double scaled = (double)value * 4096.0;
    double rounded;
    if (scaled == 0.0)
        return 0;
    if (scaled >= 2147483647.0)
        return INT32_MAX;
    if (scaled <= -2147483648.0)
        return INT32_MIN;
    rounded = scaled > 0.0 ? scaled + 0.5 : scaled - 0.5;
    if (rounded > 2147483647.0)
        return INT32_MAX;
    if (rounded < -2147483648.0)
        return INT32_MIN;
    return (int32_t)rounded;
}
