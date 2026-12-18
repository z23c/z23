/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDENOISE_H
#define ZDENOISE_H

#include <stddef.h>
#include <stdint.h>

struct zdn_gbuffer {
    uint32_t width, height;
    const float *depth, *normal, *motion_xy;
};

struct zdn_temporal_cfg {
    float alpha_min, alpha_max, depth_rel_thresh, normal_cos_thresh, variance_gamma;
    uint16_t max_history;
};

struct zdn_atrous_cfg {
    uint32_t step_size;
    float sigma_color, sigma_normal, sigma_depth;
};

/* Row-major packed RGB and XYZ. Motion adds pixel offsets to current coordinates.
   Sized outputs are cleared on failure. Never share output storage with inputs. */
bool zdn_temporal_reproject(const float *cur_rgb, const float *prev_rgb,
                            const struct zdn_gbuffer *cur_gb, const struct zdn_gbuffer *prev_gb,
                            const uint16_t *prev_history, const struct zdn_temporal_cfg *cfg,
                            float *out_rgb, uint16_t *out_history, float *out_variance);

bool zdn_atrous_filter(const float *in_rgb, const float *in_variance, const struct zdn_gbuffer *gb,
                       const struct zdn_atrous_cfg *cfg, float *out_rgb);

/* Scratch capacity in floats, at least 3*out_w*out_h. */
bool zdn_upscale_bilinear_rcas(const float *low_rgb, uint32_t low_w, uint32_t low_h, uint32_t out_w,
                               uint32_t out_h, float sharpness, float *scratch_rgb,
                               size_t scratch_floats, float *out_rgb);

/* Packed linear RGB, unit peak. Identical images give +infinity PSNR.
   Invalid inputs give -1 for RMSE and -infinity for PSNR or SSIM. */
double zdn_metric_rmse(const float *a, const float *b, uint32_t w, uint32_t h);
double zdn_metric_psnr(const float *a, const float *b, uint32_t w, uint32_t h);
double zdn_metric_ssim(const float *a, const float *b, uint32_t w, uint32_t h);

struct zdn_svgf_state {
    double mean, second_moment;
    float rgb[3], depth, normal[3];
    uint32_t mesh_id, history_len;
};
struct zdn_svgf_cfg { float phi_L, phi_N, phi_Z; };

/* One state per input pixel. Previous may be null. Use distinct buffers.
   Scratch holds 5 floats/pixel, output holds 3. All phi values positive. */
bool zdn_svgf_denoise(const float *rgb, const struct zdn_gbuffer *g, const uint32_t *mesh,
                      const struct zdn_svgf_cfg *cfg, const struct zdn_svgf_state *previous,
                      struct zdn_svgf_state *next, float *scratch, size_t scratch_floats,
                      float *out);

struct zdn_jitter { float x, y; };
struct zdn_taa_pixel {
    float rgb[3], depth, normal[3], weight;
};

/* Zero-based frame. Jitter offsets the input sample position in input pixels.
   Motion points to previous unjittered coordinates in input pixels.
   Previous (nullable) and output contain w*h distinct target-resolution pixels. */
struct zdn_jitter zdn_halton_jitter(uint32_t frame_index);
bool zdn_taa_upscale(const float *rgb, const struct zdn_gbuffer *g, struct zdn_jitter jitter,
                     uint32_t w, uint32_t h, const struct zdn_taa_pixel *previous,
                     struct zdn_taa_pixel *out);
#endif
