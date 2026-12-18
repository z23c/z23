/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zae_internal.h"

#include <math.h>
#include <string.h>

struct zae_accum {
    double weight[ZAE_HIST_BINS];
    double log_sum[ZAE_HIST_BINS];
};

static float meter_weight(uint32_t x, uint32_t y, uint32_t width, uint32_t height)
{
    double u = ((double)x + 0.5) / (double)width * 2.0 - 1.0;
    double v = ((double)y + 0.5) / (double)height * 2.0 - 1.0;
    double radius2 = u * u + v * v;
    return (float)(0.5 + 0.5 * exp(-2.0 * radius2));
}

static int luminance_bin(double luma, const struct zae_params *params, double *log_out)
{
    double span = (double)params->max_log2_lum - (double)params->min_log2_lum;
    double log_l = luma > 0.0 ? log2(luma) : (double)params->min_log2_lum;
    double clamped = log_l;
    double placed;
    int bin;
    if (clamped < (double)params->min_log2_lum)
        clamped = (double)params->min_log2_lum;
    if (clamped > (double)params->max_log2_lum)
        clamped = (double)params->max_log2_lum;
    *log_out = clamped;
    placed = (clamped - (double)params->min_log2_lum) / span * (double)ZAE_HIST_BINS;
    if (placed >= (double)ZAE_HIST_BINS)
        return ZAE_HIST_BINS - 1;
    if (placed <= 0.0)
        return 0;
    bin = (int)placed;
    if (bin >= ZAE_HIST_BINS)
        return ZAE_HIST_BINS - 1;
    if (bin < 0)
        return 0;
    return bin;
}

static void accumulate_image(struct zae_accum *accum, const float *rgb, uint32_t width,
                             uint32_t height, const struct zae_params *params)
{
    uint32_t y;
    memset(accum, 0, sizeof *accum);
    for (y = 0; y < height; ++y) {
        uint32_t x;
        for (x = 0; x < width; ++x) {
            size_t offset = ((size_t)y * width + x) * 3u;
            double luma = zae_luma(rgb[offset], rgb[offset + 1u], rgb[offset + 2u]);
            double log_l = 0.0;
            double weight = (double)meter_weight(x, y, width, height);
            int bin = luminance_bin(luma, params, &log_l);
            accum->weight[bin] += weight;
            accum->log_sum[bin] += weight * log_l;
        }
    }
}

static enum zcontract_err trimmed_mean(const struct zae_accum *accum, float low, float high,
                                       float *avg_out)
{
    double total = 0.0;
    double low_cut;
    double high_cut;
    double cursor = 0.0;
    double used_w = 0.0;
    double used_log = 0.0;
    double average;
    int i;
    for (i = 0; i < ZAE_HIST_BINS; ++i)
        total += accum->weight[i];
    if (!(total > 0.0))
        return ZCONTRACT_OUT_OF_RANGE;
    low_cut = (double)low * total;
    high_cut = (double)high * total;
    for (i = 0; i < ZAE_HIST_BINS; ++i) {
        double weight = accum->weight[i];
        double next = cursor + weight;
        double take_lo = cursor > low_cut ? cursor : low_cut;
        double take_hi = next < high_cut ? next : high_cut;
        if (take_hi > take_lo && weight > 0.0) {
            double take = take_hi - take_lo;
            used_w += take;
            used_log += accum->log_sum[i] * (take / weight);
        }
        cursor = next;
    }
    if (!(used_w > 0.0))
        return ZCONTRACT_OUT_OF_RANGE;
    average = exp2(used_log / used_w);
    if (!isfinite(average) || average < 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    *avg_out = (float)average;
    return ZCONTRACT_OK;
}

static enum zcontract_err target_ev(float avg_lum, const struct zae_params *params, float *ev_out)
{
    double ev;
    if (!(avg_lum > 0.0f)) {
        *ev_out = params->ev_min;
        return ZCONTRACT_OK;
    }
    ev = log2((double)avg_lum / (double)params->key_value);
    if (!isfinite(ev))
        return ZCONTRACT_OUT_OF_RANGE;
    if (ev < (double)params->ev_min)
        ev = (double)params->ev_min;
    if (ev > (double)params->ev_max)
        ev = (double)params->ev_max;
    *ev_out = (float)ev;
    return ZCONTRACT_OK;
}

enum zcontract_err zae_build_histogram(const float *hdr_rgb, uint32_t width, uint32_t height,
                                       const struct zae_params *params, struct zae_histogram *out)
{
    struct zae_accum accum;
    struct zae_histogram local;
    size_t bytes = 0;
    size_t pixels;
    enum zcontract_err err = zae_check_params(params);
    if (err != ZCONTRACT_OK)
        return err;
    err = zae_image_bytes(width, height, &bytes);
    if (err != ZCONTRACT_OK)
        return err;
    if (!hdr_rgb || !out)
        return ZCONTRACT_INVALID_ARG;
    if (zae_ranges_overlap(hdr_rgb, bytes, out, sizeof *out))
        return ZCONTRACT_DENIED;
    pixels = (size_t)width * (size_t)height;
    err = zae_scan_rgb(hdr_rgb, pixels);
    if (err != ZCONTRACT_OK)
        return err;
    accumulate_image(&accum, hdr_rgb, width, height, params);
    memset(&local, 0, sizeof local);
    memcpy(local.bin_weight, accum.weight, sizeof local.bin_weight);
    err = trimmed_mean(&accum, params->low_percentile, params->high_percentile, &local.avg_lum);
    if (err != ZCONTRACT_OK)
        return err;
    err = target_ev(local.avg_lum, params, &local.target_ev);
    if (err != ZCONTRACT_OK)
        return err;
    *out = local;
    return ZCONTRACT_OK;
}
