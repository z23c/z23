/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZAUTOEXPOSE_H
#define ZAUTOEXPOSE_H

/* Log-luminance histogram auto-exposure, temporal eye adaptation, and
 * physical lens-flare ghosts. Every buffer is caller-owned. A failing call
 * leaves every output byte-identical to its input. */

#include "zcontract/zcontract.h"

#include <stdbool.h>
#include <stdint.h>

#define ZAE_HIST_BINS 64

struct zae_params {
    float min_log2_lum;
    float max_log2_lum;
    float low_percentile;
    float high_percentile;
    float key_value;
    float adapt_up_rate;
    float adapt_down_rate;
    float ev_min;
    float ev_max;
    float ev_compensation;
    float flare_threshold;
    float flare_intensity;
    uint32_t ghost_count;
    float ghost_dispersal;
};

struct zae_histogram {
    double bin_weight[ZAE_HIST_BINS];
    float avg_lum;
    float target_ev;
};

struct zae_state {
    float adapted_ev;
    float target_ev;
    float exposure_scale;
};

/* Defaults: log range [-10, 12], percentiles 0.10 and 0.95, key 0.18,
 * brightening faster than darkening, EV clamp [-16, 16], four ghosts. */
enum zcontract_err zae_params_init(struct zae_params *out);

/* Rec.709 luminance with center weight w = 0.5 + 0.5 * exp(-2 * r^2),
 * r in normalized [-1, 1] pixel-center coordinates. avg_lum is the
 * percentile-trimmed weighted geometric mean. target_ev is
 * log2(avg_lum / key_value) clamped to [ev_min, ev_max]. */
enum zcontract_err zae_build_histogram(const float *hdr_rgb, uint32_t width,
                                       uint32_t height, const struct zae_params *params,
                                       struct zae_histogram *out);

/* Exponential approach. Brightening uses adapt_up_rate, darkening uses
 * adapt_down_rate. camera_cut copies target_ev immediately.
 * exposure_scale = exp2(-adapted_ev + ev_compensation). */
enum zcontract_err zae_adapt_step(struct zae_state *state, float target_ev,
                                  float dt_seconds, bool camera_cut,
                                  const struct zae_params *params);

/* dst_rgb must not overlap src_rgb. Highlights with luminance above
 * flare_threshold deposit chromatic ghosts along the reflection through the
 * image center, plus a short circular halo, then the whole image is scaled. */
enum zcontract_err zae_apply_exposure_and_flare(const float *src_rgb, float *dst_rgb,
                                                uint32_t width, uint32_t height,
                                                float exposure_scale,
                                                const struct zae_params *params);

/* FNV-1a-64 over little-endian int32 samples quantized at 1/4096.
 * +0 and -0 both quantize to 0. */
enum zcontract_err zae_image_digest(const float *rgb, uint32_t width, uint32_t height,
                                    uint64_t *out_digest);

#endif
