/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMIP_INTERNAL_H
#define ZMIP_INTERNAL_H

#include "zmipgen/zmipgen.h"

void zmip_load4(const struct zmip_view *src, size_t index, int transfer,
                float out[4]);
float zmip_load_alpha(const struct zmip_view *src, size_t index);
void zmip_store4(struct zmip_view *dst, size_t index, int transfer,
                 const float in[4]);

double zmip_lanczos2(double x);
double zmip_kaiser_sinc(double x, double beta);

void zmip_box_reduce(const struct zmip_view *src, int transfer,
                     float *horiz, float *tile,
                     uint32_t dst_w, uint32_t dst_h);
void zmip_sinc_reduce(const struct zmip_view *src, int transfer,
                      int filter, float beta,
                      float *horiz, float *tile,
                      uint32_t dst_w, uint32_t dst_h);

float zmip_alpha_scale_at(const float *alpha, size_t count, size_t stride,
                          float cutoff, float target_coverage);

#endif
