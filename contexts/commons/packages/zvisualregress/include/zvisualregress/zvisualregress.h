/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVISUALREGRESS_H
#define ZVISUALREGRESS_H

#include <zcontract/zcontract.h>

/* Tightly packed RGBA8 in row-major order. size is the available byte count. */
typedef struct zvr_frame {
    const uint8_t *data;
    size_t width, height, size;
} zvr_frame;

typedef struct zvr_thresholds {
    double min_psnr_db, min_ssim, max_failed_fraction;
    unsigned max_abs_diff, per_pixel_tol;
} zvr_thresholds;

typedef struct zvr_frame_report {
    double mse, psnr_db, ssim;
    double mean_delta_e, max_delta_e;
    double failed_pixel_fraction;
    size_t failed_pixel_count;
    unsigned max_channel_diff;
    bool passed;
} zvr_frame_report;

typedef struct zvr_temporal_thresholds {
    double max_temporal_jump, max_flicker;
} zvr_temporal_thresholds;

typedef struct zvr_sequence_report {
    double mean_temporal_delta, max_temporal_jump;
    double peak_flicker_index;
    size_t worst_frame_index;
    bool temporally_stable;
} zvr_sequence_report;

/* Mask bytes are 0 (include) or 1 (ignore), one per pixel. Optional buffers
 * use NULL with size zero. Output regions must be disjoint from each other
 * and from input regions, including declared buffer capacities, descriptors
 * and thresholds. Inputs may share storage. Every error preserves both outputs.
 * A fully masked frame vacuously passes with zero compared pixels.
 *
 * Error metrics cover all four channels. SSIM uses 8x8 luminance blocks.
 * Delta E uses CIELAB (D65) and the CIE76 distance over RGB. */
enum zcontract_err zvr_compare_frame(
    const zvr_frame *baseline, const zvr_frame *candidate,
    const uint8_t *mask, size_t mask_size, const zvr_thresholds *thresholds,
    uint8_t *heatmap, size_t heatmap_size, zvr_frame_report *out);

/* Analyze at least three equally sized frames. worst_frame_index is the
 * center frame of the earliest triple with maximum second-difference MAE.
 * No change is written on error. The report must be disjoint from inputs. */
enum zcontract_err zvr_analyze_sequence(
    const zvr_frame *frames, size_t count, const zvr_temporal_thresholds *thresholds,
    zvr_sequence_report *out);

#endif
