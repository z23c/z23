/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZUPSCALE_H
#define ZUPSCALE_H

#include <zcontract/zcontract.h>

#define ZUP_MAX_RGB 65504.0f

struct zup_config {
    uint32_t src_w, src_h, dst_w, dst_h;
    bool reverse_z;
    float depth_threshold, variance_gamma, sharpness;
};

/* Each span is measured in floats. History is opaque and must be swapped
 * only after a successful resolve. Keep dimensions and depth convention fixed
 * between frames, or reset. */
struct zup_history {
    float *data;
    size_t capacity;
};

struct zup_frame_io {
    const float *rgb, *depth, *motion, *reactive;
    size_t rgb_capacity, depth_capacity, motion_capacity, reactive_capacity;
    struct zup_history prev_history, next_history;
    float *output;
    size_t output_capacity;
    float jitter_x, jitter_y;
    bool reset_history;
};

struct zup_stats {
    size_t pixels, disoccluded, history_clipped;
};

struct zup_quality {
    double psnr_db, rmse, disoccluded_ratio, history_clipped_ratio;
};

struct zup_color { double y, co, cg; };
struct zup_motion { float x, y; };
struct zup_jitter { float x, y; uint32_t phases; };

struct zup_config zup_default_config(uint32_t src_w, uint32_t src_h,
                                    uint32_t dst_w, uint32_t dst_h);
size_t zup_history_required_floats(uint32_t dst_w, uint32_t dst_h);
enum zcontract_err zup_jitter_sample(uint32_t src_w, uint32_t dst_w,
                                    uint64_t frame, struct zup_jitter *out);
enum zcontract_err zup_dilate_velocity(const struct zup_config *cfg,
                                      const struct zup_frame_io *io,
                                      uint32_t x, uint32_t y, struct zup_motion *out);
/* Color math helpers take values by value. RGB uses fields y, co, cg as R, G, B.
 * Clip takes a YCoCg box center and nonnegative half-extents. */
struct zup_color zup_rgb_to_ycocg(struct zup_color rgb);
struct zup_color zup_ycocg_to_rgb(struct zup_color ycocg);
struct zup_color zup_clip_aabb(struct zup_color value, struct zup_color mean,
                              struct zup_color extent);

enum zcontract_err zup_resolve(const struct zup_config *cfg,
                               const struct zup_frame_io *io, struct zup_stats *out);
enum zcontract_err zup_metrics(const float *rgb, size_t rgb_capacity,
                               const float *reference, size_t reference_capacity,
                               const struct zup_stats *stats, double peak,
                               struct zup_quality *out);
/* Hash row-major RGB as rounded [0,1] UNORM16, low byte first. */
enum zcontract_err zup_frame_digest(const float *rgb, size_t capacity,
                                    size_t pixels, uint64_t *out);

#endif
