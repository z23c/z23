/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCAPTURE_H
#define ZCAPTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct zcap_frame {
    uint32_t width, height;
    uint8_t *rgb;
    float *depth;
    uint32_t *object_ids;
};

struct zcap_object_stats {
    uint32_t object_id;
    uint32_t pixel_count;
    uint32_t min_x, min_y, max_x, max_y;
    float min_depth, max_depth, coverage_frac;
};

struct zcap_diff_report {
    uint32_t changed_pixels;
    uint8_t max_channel_delta;
    double mse;
    double psnr_db;
    bool identical;
};

bool zcap_clear(struct zcap_frame *frame, const uint8_t rgb[3], float depth_val,
                uint32_t bg_id);
bool zcap_draw_rect(struct zcap_frame *frame, uint32_t x, uint32_t y, uint32_t w,
                    uint32_t h, const uint8_t rgb[3], float depth_val,
                    uint32_t object_id);
bool zcap_query_object(const struct zcap_frame *frame, uint32_t object_id,
                       struct zcap_object_stats *out);
bool zcap_compare_rgb(const struct zcap_frame *a, const struct zcap_frame *b,
                      uint8_t channel_tol, struct zcap_diff_report *out);
bool zcap_encode_ppm(const struct zcap_frame *frame, uint8_t *out_buf,
                     size_t out_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
