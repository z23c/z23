/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNA_INTERNAL_H
#define ZNA_INTERNAL_H

#include "znpcactivity/znpcactivity.h"

#include <stdbool.h>

bool zna_internal_overlap(const void *a, size_t a_size,
                          const void *b, size_t b_size);
enum zna_err zna_internal_validate_drives(const struct zna_drives *drives);
enum zna_err zna_internal_validate_curve(const struct zna_curve *curve);
double zna_internal_curve_value(const struct zna_curve *curve, double input);
double zna_internal_clamp01(double value);

#endif
