/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

static bool valid_pixel_count(size_t pixels)
{
    return pixels && pixels <= SIZE_MAX / sizeof(float) / 3;
}

static enum zcontract_err check_metrics_ranges(const float *rgb, const float *reference,
                                               const struct zup_stats *stats, double peak,
                                               size_t n)
{
    if (!(peak > 0) || !isfinite(peak) || stats->disoccluded > stats->pixels ||
        stats->history_clipped > stats->pixels)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zup_float_range(rgb, n, 0, ZUP_MAX_RGB) || !zup_float_range(reference, n, 0, ZUP_MAX_RGB))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_metrics_inputs(const float *rgb, size_t rgb_capacity,
                                               const float *reference, size_t reference_capacity,
                                               const struct zup_stats *stats, double peak,
                                               const struct zup_quality *out)
{
    if (!rgb || !reference || !stats || !out || !valid_pixel_count(stats->pixels))
        return ZCONTRACT_INVALID_ARG;
    const size_t n = 3 * stats->pixels;
    if (rgb_capacity < n || reference_capacity < n)
        return ZCONTRACT_CAPACITY;
    if (zup_overlap(out, sizeof(*out), rgb, n * sizeof(float)) ||
        zup_overlap(out, sizeof(*out), reference, n * sizeof(float)) ||
        zup_overlap(out, sizeof(*out), stats, sizeof(*stats)))
        return ZCONTRACT_INVALID_ARG;
    return check_metrics_ranges(rgb, reference, stats, peak, n);
}

enum zcontract_err zup_metrics(const float *rgb, size_t rgb_capacity,
                               const float *reference, size_t reference_capacity,
                               const struct zup_stats *stats, double peak,
                               struct zup_quality *out)
{
    const enum zcontract_err err =
        check_metrics_inputs(rgb, rgb_capacity, reference, reference_capacity, stats, peak, out);
    if (err != ZCONTRACT_OK)
        return err;
    const size_t n = 3 * stats->pixels;
    double squared = 0;
    for (size_t i = 0; i < n; ++i) {
        const double delta = (double)rgb[i] - reference[i];
        squared += delta * delta;
    }
    const double rmse = sqrt(squared / (double)n);
    *out = (struct zup_quality){rmse == 0 ? INFINITY : 20 * (log10(peak) - log10(rmse)), rmse,
                               (double)stats->disoccluded / (double)stats->pixels,
                               (double)stats->history_clipped / (double)stats->pixels};
    return ZCONTRACT_OK;
}

enum zcontract_err zup_frame_digest(const float *rgb, size_t capacity,
                                    size_t pixels, uint64_t *out)
{
    if (!rgb || !out || !valid_pixel_count(pixels))
        return ZCONTRACT_INVALID_ARG;
    const size_t n = 3 * pixels;
    if (capacity < n)
        return ZCONTRACT_CAPACITY;
    if (zup_overlap(out, sizeof(*out), rgb, n * sizeof(float)))
        return ZCONTRACT_INVALID_ARG;
    if (!zup_float_range(rgb, n, 0, ZUP_MAX_RGB))
        return ZCONTRACT_OUT_OF_RANGE;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < n; ++i) {
        const unsigned q = (unsigned)(fmin(rgb[i], 1) * 65535 + 0.5);
        const unsigned char bytes[2] = {(unsigned char)(q & 255u), (unsigned char)(q >> 8)};
        const enum zcontract_err err = zcontract_digest_update(&digest, bytes, sizeof(bytes));
        if (err != ZCONTRACT_OK)
            return err;
    }
    *out = zcontract_digest_finish(&digest);
    return ZCONTRACT_OK;
}
