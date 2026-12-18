/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvisualregress/zvisualregress.h"

#include <stdio.h>

int main(void)
{
    const uint8_t baseline[] = {24, 56, 64, 255, 32, 64, 72, 255};
    const uint8_t candidate[] = {24, 56, 64, 255, 255, 0, 0, 255};
    const zvr_frame frames[] = {
        {baseline, 2, 1, sizeof baseline},
        {candidate, 2, 1, sizeof candidate},
        {baseline, 2, 1, sizeof baseline}
    };
    const zvr_thresholds spatial_limits = {35.0, 0.95, 0.0, 4, 2};
    const zvr_temporal_thresholds temporal_limits = {20.0, 8.0};
    uint8_t heatmap[sizeof baseline];
    zvr_frame_report spatial;
    zvr_sequence_report temporal;
    enum zcontract_err err = zvr_compare_frame(&frames[0], &frames[1], NULL, 0,
        &spatial_limits, heatmap, sizeof heatmap, &spatial);
    if (err != ZCONTRACT_OK)
        return 1;
    err = zvr_analyze_sequence(frames, 3, &temporal_limits, &temporal);
    if (err != ZCONTRACT_OK)
        return 1;
    printf("mse=%.3f psnr_db=%.3f ssim=%.6f max_delta_e=%.3f failed_pixels=%zu passed=%d\n",
           spatial.mse, spatial.psnr_db, spatial.ssim, spatial.max_delta_e,
           spatial.failed_pixel_count, spatial.passed);
    printf("mean_delta=%.3f max_jump=%.3f peak_flicker=%.3f worst_frame=%zu stable=%d\n",
           temporal.mean_temporal_delta, temporal.max_temporal_jump,
           temporal.peak_flicker_index, temporal.worst_frame_index, temporal.temporally_stable);
    return spatial.passed || temporal.temporally_stable ||
           spatial.failed_pixel_count != 1 || temporal.worst_frame_index != 1 ||
           heatmap[3] != 0 || heatmap[7] != 255;
}
