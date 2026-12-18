/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDOF_H
#define ZDOF_H

#include <stdbool.h>
#include <stdint.h>

/* Caller-owned thin lens. Distances use the units in each field name.
 * focal_length_mm is in (1, 2000], aperture_fstop is in [0.7, 64],
 * focus_distance_m is strictly past the focal length, sensor_height_mm
 * is in (1, 200], max_coc_px is in (0, 64]. blades is 0 for a circular
 * disc or 5..9 for a regular polygon. */
struct zdof_lens {
    double focal_length_mm;
    double aperture_fstop;
    double focus_distance_m;
    double sensor_height_mm;
    double max_coc_px;
    uint32_t blades;
};

/* Near means coc <= -0.5 px, far means coc >= 0.5 px, and the rest are
 * in focus. */
struct zdof_stats {
    float min_coc_px;
    float max_coc_px;
    uint32_t near_pixels;
    uint32_t in_focus_pixels;
    uint32_t far_pixels;
};

/* Signed thin-lens circle of confusion in pixels. Negative is closer than
 * the focus plane. A rejected call leaves *out_signed_coc_px unchanged. */
bool zdof_coc_px(const struct zdof_lens *lens, uint32_t image_height,
                 double depth_m, double *out_signed_coc_px);

/* width and height are 1..256. depth_m and coc_px each hold width*height
 * samples. image_height for the pixel scale is height. */
bool zdof_build_coc_map(const struct zdof_lens *lens, uint32_t width,
                        uint32_t height, const float *depth_m, float *coc_px,
                        struct zdof_stats *stats);

/* Linear HDR gather into caller-owned dst_rgb (width*height*3). coc_scratch
 * receives the signed circle-of-confusion map (width*height). Overlapping
 * ranges, non-finite or negative colour, bad depth, bad lens parameters,
 * and dimensions outside 1..256 leave every output byte unchanged. */
bool zdof_apply(const struct zdof_lens *lens, uint32_t width, uint32_t height,
                const float *src_rgb, const float *depth_m, float *coc_scratch,
                float *dst_rgb);

/* 64-bit FNV-1a of the image quantized to 1/4096 HDR units. Signed zero
 * quantizes to the same code as zero. A rejected view returns 0. */
uint64_t zdof_image_digest(const float *rgb, uint32_t width, uint32_t height);

#endif
