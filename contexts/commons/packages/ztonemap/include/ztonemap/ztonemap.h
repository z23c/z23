/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTONEMAP_H
#define ZTONEMAP_H

#include <stddef.h>

typedef struct { double r, g, b; } ztm_rgb;
typedef struct { size_t bins[64]; } ztm_histogram;

ztm_rgb ztm_agx(ztm_rgb x);
ztm_rgb ztm_aces(ztm_rgb x);
ztm_rgb ztm_agx_reference(ztm_rgb x);
ztm_rgb ztm_aces_reference(ztm_rgb x);
ztm_rgb ztm_aces_hill(ztm_rgb x);

double ztm_pq_oetf(double nits);
double ztm_pq_eotf(double code);
ztm_rgb ztm_to_rec2020(ztm_rgb x);
ztm_rgb ztm_to_srgb(ztm_rgb x);

bool ztm_lut(const ztm_rgb *grid, size_t count, size_t edge, ztm_rgb x, ztm_rgb *out);
bool ztm_meter(const ztm_rgb *pixels, size_t count, ztm_histogram *out);
bool ztm_target(const ztm_histogram *h, double low, double high, double *gain);
double ztm_adapt(double gain, double target, double seconds);

#endif
