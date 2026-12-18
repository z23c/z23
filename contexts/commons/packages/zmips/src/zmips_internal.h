/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMIPS_INTERNAL_H
#define ZMIPS_INTERNAL_H

#include "zmips/zmips.h"

struct zmips_span {
    int lo;
    int hi;
    double center;
    double scale;
    double t0;
    double t1;
};

void zmips_load4(const struct zmips_image *src, size_t index, int space,
                 float out[4]);
float zmips_load_a(const struct zmips_image *src, size_t index);
void zmips_store4(struct zmips_image *dst, size_t index, int space,
                  const float in[4]);

int zmips_wrap(int i, int n, int wrap);
void zmips_span(int filter, uint32_t dst_i, uint32_t src_n, uint32_t dst_n,
                struct zmips_span *out);
double zmips_weight(int filter, int j, const struct zmips_span *sp, double beta);

void zmips_reduce(const struct zmips_image *src, int space, int filter, int wrap,
                  double beta, float *horiz, float *tile,
                  uint32_t dst_w, uint32_t dst_h);

float zmips_alpha_scale_at(const float *alpha, size_t count, size_t stride,
                           float cutoff, float target);
float zmips_image_coverage(const struct zmips_image *src, float cutoff);

#endif
