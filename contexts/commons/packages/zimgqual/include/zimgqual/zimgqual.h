/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZIMGQUAL_H
#define ZIMGQUAL_H

#include <stddef.h>
#include <stdint.h>

typedef enum ziq_format {
    ZIQ_RGBA8 = 1,
    ZIQ_RGB32F = 2
} ziq_format;

typedef enum ziq_status {
    ZIQ_OK = 0,
    ZIQ_ERR_NULL = 1,
    ZIQ_ERR_DIM = 2,
    ZIQ_ERR_ROI = 3,
    ZIQ_ERR_ALIAS = 4,
    ZIQ_ERR_NAN = 5,
    ZIQ_ERR_RANGE = 6,
    ZIQ_ERR_FORMAT = 7,
    ZIQ_ERR_SIZE = 8
} ziq_status;

/* Packed frames. RGBA8 is 4 bytes per pixel. RGB32F is 3 floats per pixel. */
typedef struct ziq_image {
    const void *data;
    uint32_t width;
    uint32_t height;
    int format;
} ziq_image;

/* Pixel rectangle. A null pointer selects the full frame. */
typedef struct ziq_roi {
    uint32_t x;
    uint32_t y;
    uint32_t w;
    uint32_t h;
} ziq_roi;

typedef struct ziq_error {
    double rmse;
    double psnr_db;
    double mae;
    double hdr_rel;
    double peak;
    uint64_t samples;
} ziq_error;

/* window 0 is rejected. dynamic_range must be finite and positive. */
typedef struct ziq_ssim_config {
    uint32_t window;
    double dynamic_range;
} ziq_ssim_config;

typedef struct ziq_ssim {
    double ssim;
    double min_window_ssim;
    double luminance;
    double contrast;
    double structure;
    uint32_t windows;
} ziq_ssim;

typedef struct ziq_gate {
    double min_ssim;
    double min_psnr_db;
    double max_rmse;
    double max_peak_err;
} ziq_gate;

enum { ZIQ_DIGEST_LEN = 32 };

typedef struct ziq_report {
    ziq_error error;
    ziq_ssim ssim;
    int pass;
    uint8_t digest[ZIQ_DIGEST_LEN];
} ziq_report;

typedef struct ziq_temporal_gate {
    double max_exposure_step;
    double max_flicker;
    double min_adjacent_ssim;
} ziq_temporal_gate;

enum ziq_temporal_failure {
    ZIQ_TEMPORAL_FAIL_EXPOSURE = 1u << 0,
    ZIQ_TEMPORAL_FAIL_FLICKER = 1u << 1,
    ZIQ_TEMPORAL_FAIL_SSIM = 1u << 2
};

typedef struct ziq_temporal_report {
    double mean_luma; /* Average of the per-frame mean log-luminances. */
    double max_exposure_step;
    double peak_flicker;
    double min_adjacent_ssim;
    size_t worst_flicker_frame; /* Zero-based center of the earliest peak triple. */
    uint32_t fail_mask;
    bool passed;
    uint64_t digest;
} ziq_temporal_report;

typedef struct ziq_continuity_report {
    double forward_seam;
    double reverse_seam;
    double forward_mae;
    double reverse_mae;
    double hysteresis;
    bool passed;
    uint64_t digest;
} ziq_continuity_report;

/* At least three matched frames. Both functions leave out untouched on error. */
ziq_status ziq_temporal_eval(const ziq_image *frames, size_t frame_count,
                            const ziq_roi *roi, const ziq_temporal_gate *gate,
                            ziq_temporal_report *out);

ziq_status ziq_lighting_continuity(const ziq_image *forward_a,
                                  const ziq_image *forward_b,
                                  const ziq_image *reverse_a,
                                  const ziq_image *reverse_b,
                                  const ziq_roi *roi, double max_seam_delta,
                                  ziq_continuity_report *out);

ziq_status ziq_error_measure(const ziq_image *test, const ziq_image *reference,
                             const ziq_roi *roi, ziq_error *out);

ziq_status ziq_ssim_measure(const ziq_image *test, const ziq_image *reference,
                            const ziq_roi *roi, const ziq_ssim_config *config,
                            ziq_ssim *out);

ziq_status ziq_heatmap(const ziq_image *test, const ziq_image *reference,
                       const ziq_roi *roi, double amplification,
                       uint8_t *rgb, size_t rgb_bytes);

ziq_status ziq_qualify(const ziq_image *test, const ziq_image *reference,
                       const ziq_roi *roi, const ziq_ssim_config *config,
                       const ziq_gate *gate, double amplification,
                       uint8_t *heatmap, size_t heatmap_bytes,
                       ziq_report *out);

void ziq_digest(const void *bytes, size_t length, uint8_t out[ZIQ_DIGEST_LEN]);

#endif
