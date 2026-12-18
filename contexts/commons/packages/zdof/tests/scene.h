/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDOF_SCENE_FILE
#define ZDOF_SCENE_FILE

#include "zdof/zdof.h"

enum { ZDOF_SCENE_W = 40, ZDOF_SCENE_H = 32 };

static void zdof_scene_lens(struct zdof_lens *lens)
{
    lens->focal_length_mm = 50.0;
    lens->aperture_fstop = 1.2;
    lens->focus_distance_m = 3.0;
    lens->sensor_height_mm = 4.0;
    lens->max_coc_px = 16.0;
    lens->blades = 7;
}

static void zdof_scene_fill(float *rgb, float *depth)
{
    for (uint32_t y = 0; y < ZDOF_SCENE_H; y++) {
        for (uint32_t x = 0; x < ZDOF_SCENE_W; x++) {
            uint32_t i = y * ZDOF_SCENE_W + x;
            int foreground = x < 12u;
            depth[i] = foreground ? 3.0f : 12.0f;
            rgb[i * 3u] = foreground ? 0.75f : 0.04f;
            rgb[i * 3u + 1u] = foreground ? 0.12f : 0.07f;
            rgb[i * 3u + 2u] = foreground ? 0.05f : 0.18f;
        }
    }
    uint32_t point = 16u * ZDOF_SCENE_W + 28u;
    rgb[point * 3u] = 20.0f;
    rgb[point * 3u + 1u] = 14.0f;
    rgb[point * 3u + 2u] = 8.0f;
    depth[point] = 12.0f;
}

static uint64_t zdof_scene_digest(void)
{
    enum { N = ZDOF_SCENE_W * ZDOF_SCENE_H };
    float rgb[N * 3];
    float depth[N];
    float coc[N];
    float dst[N * 3];
    struct zdof_lens lens;
    zdof_scene_lens(&lens);
    zdof_scene_fill(rgb, depth);
    if (!zdof_apply(&lens, ZDOF_SCENE_W, ZDOF_SCENE_H, rgb, depth, coc, dst))
        return 0;
    return zdof_image_digest(dst, ZDOF_SCENE_W, ZDOF_SCENE_H);
}

#endif
