/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZF_PREPARE_H
#define ZF_PREPARE_H
#include "zfeather/zfeather.h"
bool zf_prepare(const zf_model *m, const double *q, const double *qd,
                const double *input, double *out, size_t count, bool dense);
bool zf_finite_matrix(const zf_matrix *a);
#endif
