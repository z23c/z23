/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRF_INTERNAL_H
#define ZTRF_INTERNAL_H

#include "ztraffic/ztraffic.h"

#include <stdbool.h>

/* Results must match bit for bit across compilers: no fused multiply-add. */
#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif

bool ztrf_within(double x, double lo, double hi);
bool ztrf_overlaps(const void *a, size_t alen, const void *b, size_t blen);
bool ztrf_params_ok(const struct ztrf_idm_params *p);
bool ztrf_car_ok(const struct ztrf_car *car);
bool ztrf_gate_ok(const struct ztrf_gate *gate);
/* Inputs already validated. */
double ztrf_idm_raw(const struct ztrf_idm_params *p, double speed,
                    const struct ztrf_leader *leader);
bool ztrf_must_stop(const struct ztrf_idm_params *p,
                    const struct ztrf_car *car, const struct ztrf_gate *gate);

#endif
