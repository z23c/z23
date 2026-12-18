/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDOF_INTERNAL_H
#define ZDOF_INTERNAL_H

#include "zdof/zdof.h"

#include <stddef.h>

struct zdof_span {
    const void *p;
    size_t n;
};

bool zdof_lens_ok(const struct zdof_lens *lens);
bool zdof_depth_finite(const float *depth, uint32_t n);
bool zdof_rgb_finite(const float *rgb, uint32_t n);
bool zdof_overlap(const void *a, size_t a_n, const void *b, size_t b_n);
bool zdof_spans_ok(const struct zdof_span *spans, uint32_t n);
void zdof_fill_coc(const struct zdof_lens *lens, uint32_t width, uint32_t height,
                   const float *depth_m, float *coc_px);
void zdof_summarize(const float *coc_px, uint32_t n, struct zdof_stats *stats);
void zdof_gather_image(const float *src, const float *depth, const float *coc,
                       uint32_t width, uint32_t height, uint32_t blades,
                       float *dst);

#endif
